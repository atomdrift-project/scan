//! Direct evaluator for ONNX `TreeEnsembleClassifier` models (e.g., LightGBM
//! exported via `onnxmltools.convert_lightgbm`).
//!
//! Standard binary LightGBM graphs (`BRANCH_LEQ` splits, `LOGISTIC` or `NONE`
//! post-transform, at most one target-class weight per leaf) are compiled into
//! a 12-byte-per-node DFS pre-order layout ([`CompactLeq`]) with inline leaf
//! weights and branchless child selection. Any other valid
//! `TreeEnsembleClassifier` graph (`SOFTMAX`, other comparison operators, or
//! multi-weight leaves) runs on the exact [`GeneralTree`] evaluator.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result};

use super::onnx_proto::{self, Attribute, Graph, Node};

/// Class-score accumulator size kept on the stack for the general evaluator.
const FAST_TREE_STACK_CLASSES: usize = 8;

/// Loaded `TreeEnsembleClassifier` ready for single-sample scoring.
#[derive(Debug)]
pub(super) struct FastTreeBackend {
    pub(super) n_features: usize,
    kernel: TreeKernel,
}

#[derive(Debug)]
enum TreeKernel {
    CompactLeq(CompactLeq),
    General(GeneralTree),
}

/// 12-byte tree node laid out in DFS pre-order.
///
/// For a branch at index `i`, the true child is always `i + 1` and the false
/// child is `false_id`. Leaves store their target-class weight inline in
/// `value`, avoiding a second indirection into a separate leaf table.
#[derive(Debug, Clone, Copy)]
struct CompactNode {
    /// Split threshold for branches; target-class weight for leaves.
    value: f32,
    /// [`Self::LEAF_SENTINEL`] marks a leaf. Otherwise bits `0..31` hold
    /// `feature_id` (`< FEATURE_MASK`) and bit `31` holds `nan_is_true`.
    feature_and_nan: u32,
    /// Node index of the false child (valid when not a leaf).
    false_id: u32,
}

const _: () = assert!(std::mem::size_of::<CompactNode>() == 12);

impl CompactNode {
    const LEAF_SENTINEL: u32 = u32::MAX;
    const NAN_IS_TRUE_BIT: u32 = 1u32 << 31;
    const FEATURE_MASK: u32 = 0x7FFF_FFFF;

    #[inline]
    const fn branch(feature_id: u32, threshold: f32, nan_is_true: bool) -> Self {
        let flags = if nan_is_true {
            Self::NAN_IS_TRUE_BIT
        } else {
            0
        };
        Self {
            value: threshold,
            feature_and_nan: feature_id | flags,
            false_id: 0,
        }
    }

    #[inline]
    const fn leaf(weight: f32) -> Self {
        Self {
            value: weight,
            feature_and_nan: Self::LEAF_SENTINEL,
            false_id: 0,
        }
    }

    #[inline]
    const fn is_leaf(self) -> bool {
        self.feature_and_nan == Self::LEAF_SENTINEL
    }

    #[inline]
    const fn feature_id(self) -> usize {
        (self.feature_and_nan & Self::FEATURE_MASK) as usize
    }

    #[inline]
    const fn nan_is_true(self) -> bool {
        (self.feature_and_nan & Self::NAN_IS_TRUE_BIT) != 0
    }
}

#[derive(Debug, Clone, Copy)]
enum CompactPostTransform {
    None,
    Logistic,
}

/// Fast path for binary LightGBM classifiers: `BRANCH_LEQ` splits, non-NaN
/// thresholds, single target-class weight per leaf, and `LOGISTIC` or `NONE`
/// post-transform.
struct CompactLeq {
    trees: Vec<u32>,
    nodes: Vec<CompactNode>,
    base_value: f32,
    post_transform: CompactPostTransform,
}

impl std::fmt::Debug for CompactLeq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactLeq")
            .field("trees", &self.trees.len())
            .field("nodes", &self.nodes.len())
            .field("post_transform", &self.post_transform)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastPostTransform {
    None,
    Logistic,
    Softmax,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastCmp {
    Equal,
    NotEqual,
    Less,
    Greater,
    LessEqual,
    GreaterEqual,
}

#[derive(Debug, Clone, Copy)]
enum GeneralTreeNode {
    Branch {
        feature_id: u32,
        threshold: f32,
        true_id: u32,
        false_id: u32,
        cmp: FastCmp,
        nan_is_true: bool,
    },
    Leaf {
        start: u32,
        end: u32,
    },
}

/// Exact fallback evaluator for general `TreeEnsembleClassifier` graphs
/// (`SOFTMAX`, non-`BRANCH_LEQ` comparisons, NaN thresholds, or multi-weight
/// leaves).
struct GeneralTree {
    n_classes: usize,
    trees: Vec<usize>,
    nodes: Vec<GeneralTreeNode>,
    leaves: Vec<(u32, f32)>,
    base_values: Vec<f32>,
    post_transform: FastPostTransform,
    binary_result_layout: bool,
}

impl std::fmt::Debug for GeneralTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneralTree")
            .field("n_classes", &self.n_classes)
            .field("trees", &self.trees.len())
            .field("post_transform", &self.post_transform)
            .finish_non_exhaustive()
    }
}

/// Decoded `TreeEnsembleClassifier` arrays before compiling into a kernel.
struct RawEnsemble {
    n_features: usize,
    n_classes: usize,
    n_trees: usize,
    nodes_featureids: Vec<u32>,
    node_ids: Vec<u32>,
    tree_ids: Vec<u32>,
    true_ids: Vec<u32>,
    false_ids: Vec<u32>,
    node_values: Vec<f32>,
    node_modes: Vec<Option<FastCmp>>,
    nan_is_true: Vec<bool>,
    leaf_node_ids: Vec<u32>,
    leaf_tree_ids: Vec<u32>,
    leaf_class_ids: Vec<u32>,
    leaf_weights: Vec<f32>,
    base_values: Vec<f32>,
    post_transform: FastPostTransform,
    binary_result_layout: bool,
}

/// The `TreeEnsembleClassifier` attributes [`FastTreeBackend::from_graph`]
/// reads, plus the ones that cannot change a score: the class labels only name
/// the classes it counts, and `nodes_hitrates` is a branch-frequency hint.
const KNOWN_ATTRIBUTES: &[&str] = &[
    "base_values",
    "class_ids",
    "class_nodeids",
    "class_treeids",
    "class_weights",
    "classlabels_int64s",
    "classlabels_strings",
    "nodes_falsenodeids",
    "nodes_featureids",
    "nodes_hitrates",
    "nodes_missing_value_tracks_true",
    "nodes_modes",
    "nodes_nodeids",
    "nodes_treeids",
    "nodes_truenodeids",
    "nodes_values",
    "post_transform",
];

impl FastTreeBackend {
    /// Load one `.onnx` `TreeEnsembleClassifier` from disk.
    pub(super) fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading ONNX model {}", path.display()))?;
        Self::from_bytes(&bytes).with_context(|| format!("parsing ONNX model {}", path.display()))
    }

    /// Decode and validate a `TreeEnsembleClassifier` from raw `.onnx` bytes.
    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let graph = onnx_proto::parse_model(bytes)?;
        Self::from_graph(&graph)
    }

    /// Build an evaluator from a parsed ONNX graph, refusing any graph or
    /// attribute that this evaluator does not implement identically.
    pub(super) fn from_graph(graph: &Graph<'_>) -> Result<Self> {
        let raw = parse_raw_ensemble(graph)?;
        let n_features = raw.n_features;
        let kernel = build_kernel(&raw)?;
        Ok(Self { n_features, kernel })
    }

    /// Build the general kernel unconditionally so tests can cross-check
    /// [`CompactLeq`] against [`GeneralTree`] on identical graphs.
    #[cfg(test)]
    pub(super) fn from_graph_general(graph: &Graph<'_>) -> Result<Self> {
        let raw = parse_raw_ensemble(graph)?;
        let n_features = raw.n_features;
        let kernel = build_kernel_general_only(&raw)?;
        Ok(Self { n_features, kernel })
    }

    pub(super) fn tree_count(&self) -> usize {
        match &self.kernel {
            TreeKernel::CompactLeq(c) => c.trees.len(),
            TreeKernel::General(g) => g.trees.len(),
        }
    }

    #[cfg(test)]
    pub(super) fn is_compact(&self) -> bool {
        matches!(self.kernel, TreeKernel::CompactLeq(_))
    }

    /// Score one vector of `n_features` as a probability (tests check
    /// post-transform behavior; production scoring uses [`Self::predict_logit`]).
    #[cfg(test)]
    pub(super) fn predict(&self, features: &[f32]) -> Result<f32> {
        anyhow::ensure!(
            features.len() == self.n_features,
            "feature vector length {} != expected {}",
            features.len(),
            self.n_features
        );
        match &self.kernel {
            TreeKernel::CompactLeq(c) => Ok(c.predict(features)),
            TreeKernel::General(g) => g.predict(features),
        }
    }

    /// The positive class's log-odds: the raw margin before the logistic
    /// post-transform, so scores keep their precision where an f32
    /// probability would round to 1. Graphs without a logistic transform
    /// fall back to the log-odds of their output.
    pub(super) fn predict_logit(&self, features: &[f32]) -> Result<f64> {
        anyhow::ensure!(
            features.len() == self.n_features,
            "feature vector length {} != expected {}",
            features.len(),
            self.n_features
        );
        match &self.kernel {
            TreeKernel::CompactLeq(c) => Ok(c.predict_logit(features)),
            TreeKernel::General(g) => g.predict_logit(features),
        }
    }
}

impl CompactLeq {
    #[inline]
    fn step_no_nan(nodes: &[CompactNode], features: &[f32], idx: usize) -> usize {
        let node = nodes[idx];
        let feature = features[node.feature_id()];
        std::hint::select_unpredictable(feature <= node.value, idx + 1, node.false_id as usize)
    }

    #[inline]
    fn step_with_nan(nodes: &[CompactNode], features: &[f32], idx: usize) -> usize {
        let node = nodes[idx];
        let feature = features[node.feature_id()];
        // Every threshold in CompactLeq is non-NaN, so:
        // - nan_is_true == false: `feature <= threshold` is false on NaN.
        // - nan_is_true == true: `!(feature > threshold)` is true on NaN.
        #[expect(
            clippy::neg_cmp_op_on_partial_ord,
            reason = "intentional NaN-as-true: !(NaN > threshold) is true with a single fcmp"
        )]
        let leq_nan_true = !(feature > node.value);
        let go_true = std::hint::select_unpredictable(
            node.nan_is_true(),
            leq_nan_true,
            feature <= node.value,
        );
        std::hint::select_unpredictable(go_true, idx + 1, node.false_id as usize)
    }

    #[inline]
    fn accumulate(&self, features: &[f32]) -> f32 {
        let mut score = 0.0f32;
        let nodes = &self.nodes;
        let no_nan = features.iter().all(|v| !v.is_nan());
        let (chunks, remainder) = self.trees.as_chunks::<4>();
        if no_nan {
            for &batch in chunks {
                let mut i0 = batch[0] as usize;
                let mut i1 = batch[1] as usize;
                let mut i2 = batch[2] as usize;
                let mut i3 = batch[3] as usize;
                loop {
                    let l0 = nodes[i0].is_leaf();
                    let l1 = nodes[i1].is_leaf();
                    let l2 = nodes[i2].is_leaf();
                    let l3 = nodes[i3].is_leaf();
                    if l0 & l1 & l2 & l3 {
                        break;
                    }
                    if !l0 {
                        i0 = Self::step_no_nan(nodes, features, i0);
                    }
                    if !l1 {
                        i1 = Self::step_no_nan(nodes, features, i1);
                    }
                    if !l2 {
                        i2 = Self::step_no_nan(nodes, features, i2);
                    }
                    if !l3 {
                        i3 = Self::step_no_nan(nodes, features, i3);
                    }
                }
                // Sum in exact tree order so floating-point rounding matches the
                // scalar traversal bit-for-bit.
                score += nodes[i0].value;
                score += nodes[i1].value;
                score += nodes[i2].value;
                score += nodes[i3].value;
            }
            for &root in remainder {
                let mut idx = root as usize;
                while !nodes[idx].is_leaf() {
                    idx = Self::step_no_nan(nodes, features, idx);
                }
                score += nodes[idx].value;
            }
        } else {
            for &batch in chunks {
                let mut i0 = batch[0] as usize;
                let mut i1 = batch[1] as usize;
                let mut i2 = batch[2] as usize;
                let mut i3 = batch[3] as usize;
                loop {
                    let l0 = nodes[i0].is_leaf();
                    let l1 = nodes[i1].is_leaf();
                    let l2 = nodes[i2].is_leaf();
                    let l3 = nodes[i3].is_leaf();
                    if l0 & l1 & l2 & l3 {
                        break;
                    }
                    if !l0 {
                        i0 = Self::step_with_nan(nodes, features, i0);
                    }
                    if !l1 {
                        i1 = Self::step_with_nan(nodes, features, i1);
                    }
                    if !l2 {
                        i2 = Self::step_with_nan(nodes, features, i2);
                    }
                    if !l3 {
                        i3 = Self::step_with_nan(nodes, features, i3);
                    }
                }
                score += nodes[i0].value;
                score += nodes[i1].value;
                score += nodes[i2].value;
                score += nodes[i3].value;
            }
            for &root in remainder {
                let mut idx = root as usize;
                while !nodes[idx].is_leaf() {
                    idx = Self::step_with_nan(nodes, features, idx);
                }
                score += nodes[idx].value;
            }
        }
        score + self.base_value
    }

    #[inline]
    fn predict_logit(&self, features: &[f32]) -> f64 {
        let score = self.accumulate(features);
        match self.post_transform {
            CompactPostTransform::Logistic => f64::from(score),
            CompactPostTransform::None => super::logodds::logit(f64::from(score)),
        }
    }

    #[cfg(test)]
    fn predict(&self, features: &[f32]) -> f32 {
        let score = self.accumulate(features);
        match self.post_transform {
            CompactPostTransform::None => score,
            #[expect(
                clippy::cast_possible_truncation,
                reason = "ONNX LOGISTIC post-transform outputs f32 probabilities"
            )]
            CompactPostTransform::Logistic => super::logodds::expit(f64::from(score)) as f32,
        }
    }
}

impl GeneralTree {
    #[cfg(test)]
    fn predict(&self, features: &[f32]) -> Result<f32> {
        self.with_scores(features, |scores| self.transform(scores))
    }

    fn predict_logit(&self, features: &[f32]) -> Result<f64> {
        self.with_scores(features, |scores| {
            if self.post_transform == FastPostTransform::Logistic {
                let index = usize::from(!self.binary_result_layout);
                return scores
                    .get(index)
                    .map(|&z| f64::from(z))
                    .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier emitted no score"));
            }
            self.transform(scores)
                .map(|p| super::logodds::logit(f64::from(p)))
        })
    }

    fn with_scores<T>(
        &self,
        features: &[f32],
        finish: impl FnOnce(&mut [f32]) -> Result<T>,
    ) -> Result<T> {
        let mut score_buf = [0.0f32; FAST_TREE_STACK_CLASSES];
        let mut score_heap;
        let scores: &mut [f32] = if self.n_classes <= FAST_TREE_STACK_CLASSES {
            &mut score_buf[..self.n_classes]
        } else {
            score_heap = vec![0.0f32; self.n_classes];
            &mut score_heap[..]
        };
        self.accumulate(features, scores)?;
        finish(scores)
    }

    fn accumulate(&self, features: &[f32], scores: &mut [f32]) -> Result<()> {
        for &root in &self.trees {
            let mut node_idx = root;
            loop {
                match self.nodes.get(node_idx) {
                    Some(GeneralTreeNode::Branch {
                        feature_id,
                        threshold,
                        true_id,
                        false_id,
                        cmp,
                        nan_is_true,
                    }) => {
                        let feature = features[*feature_id as usize];
                        node_idx = if fast_compare(*cmp, feature, *threshold, *nan_is_true) {
                            *true_id as usize
                        } else {
                            *false_id as usize
                        };
                    }
                    Some(GeneralTreeNode::Leaf { start, end }) => {
                        for &(class_id, weight) in &self.leaves[*start as usize..*end as usize] {
                            scores[class_id as usize] += weight;
                        }
                        break;
                    }
                    None => {
                        anyhow::bail!("TreeEnsembleClassifier branch points outside node table")
                    }
                }
            }
        }
        for (score, base) in scores.iter_mut().zip(self.base_values.iter()) {
            *score += *base;
        }
        Ok(())
    }

    fn transform(&self, scores: &mut [f32]) -> Result<f32> {
        match self.post_transform {
            FastPostTransform::None => {}
            FastPostTransform::Logistic => {
                for score in scores.iter_mut() {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "ONNX LOGISTIC post-transform outputs f32 probabilities"
                    )]
                    {
                        *score = super::logodds::expit(f64::from(*score)) as f32;
                    }
                }
            }
            FastPostTransform::Softmax => {
                let max = scores.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                let mut sum = 0.0f32;
                for score in scores.iter_mut() {
                    *score = (*score - max).exp();
                    sum += *score;
                }
                if sum != 0.0 {
                    for score in scores.iter_mut() {
                        *score /= sum;
                    }
                }
            }
        }

        if self.binary_result_layout {
            scores
                .first()
                .copied()
                .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier emitted no score"))
        } else {
            scores
                .get(1)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier emitted no positive class"))
        }
    }
}

/// Decode and validate every attribute of the graph's `TreeEnsembleClassifier`.
fn parse_raw_ensemble(graph: &Graph<'_>) -> Result<RawEnsemble> {
    let node = ensemble_node(graph)?;
    // Reject unknown attributes so newer exporter features (e.g.
    // `base_values_as_tensor`) never get silently dropped, and reject
    // duplicate attribute names.
    let mut seen_attrs = HashSet::with_capacity(node.attributes.len());
    for attr in &node.attributes {
        if !KNOWN_ATTRIBUTES.contains(&attr.name) {
            anyhow::bail!(
                "TreeEnsembleClassifier attribute {} is not supported",
                attr.name
            );
        }
        anyhow::ensure!(
            seen_attrs.insert(attr.name),
            "TreeEnsembleClassifier has duplicate attribute {}",
            attr.name
        );
    }

    let n_features = onnx_input_feature_count(graph)?;
    let n_classes = onnx_class_count(node)?;

    let nodes_featureids = attr_u32s(node, "nodes_featureids")?;
    anyhow::ensure!(
        !nodes_featureids.is_empty(),
        "TreeEnsembleClassifier has no nodes"
    );
    let n_nodes = nodes_featureids.len();
    let node_ids = attr_u32s_exact(node, "nodes_nodeids", n_nodes)?;
    let tree_ids = attr_u32s_exact(node, "nodes_treeids", n_nodes)?;
    let true_ids = attr_u32s_exact(node, "nodes_truenodeids", n_nodes)?;
    let false_ids = attr_u32s_exact(node, "nodes_falsenodeids", n_nodes)?;
    let node_values = attr_floats_exact(node, "nodes_values", n_nodes)?;
    let node_modes = attr_modes_exact(node, "nodes_modes", n_nodes)?;
    let nan_is_true = optional_attr_bools(node, "nodes_missing_value_tracks_true", n_nodes)?;

    let leaf_node_ids = attr_u32s(node, "class_nodeids")?;
    anyhow::ensure!(
        !leaf_node_ids.is_empty(),
        "TreeEnsembleClassifier has no class leaves"
    );
    let n_leaves = leaf_node_ids.len();
    let leaf_tree_ids = attr_u32s_exact(node, "class_treeids", n_leaves)?;
    let leaf_class_ids = attr_u32s_exact(node, "class_ids", n_leaves)?;
    let leaf_weights = attr_floats_exact(node, "class_weights", n_leaves)?;

    // Compute min/max across all entries rather than checking first/last so
    // valid ONNX files with unsorted tree or leaf arrays still load cleanly.
    let min_tree = tree_ids.iter().copied().min();
    let max_tree = tree_ids
        .iter()
        .copied()
        .max()
        .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier has no tree ids"))?
        as usize;
    anyhow::ensure!(
        min_tree == Some(0),
        "TreeEnsembleClassifier tree ids must start at 0"
    );
    // Every tree has at least one node, so a larger id is corrupt — and would
    // otherwise size an allocation (or overflow `+ 1`).
    anyhow::ensure!(
        max_tree < n_nodes,
        "TreeEnsembleClassifier tree id {max_tree} exceeds its {n_nodes} nodes"
    );
    let n_trees = max_tree + 1;
    let max_leaf_tree = leaf_tree_ids.iter().copied().max().unwrap_or(0) as usize;
    anyhow::ensure!(
        max_leaf_tree < n_trees,
        "TreeEnsembleClassifier leaf tree id {max_leaf_tree} exceeds tree count {n_trees}"
    );

    // Check feature bounds on branch nodes (leaf nodes never read a feature).
    for (i, mode) in node_modes.iter().enumerate() {
        if mode.is_some() {
            let fid = nodes_featureids[i] as usize;
            anyhow::ensure!(
                fid < n_features,
                "TreeEnsembleClassifier uses feature {fid}, input has {n_features}"
            );
        }
    }
    anyhow::ensure!(
        leaf_class_ids.iter().all(|&cid| (cid as usize) < n_classes),
        "TreeEnsembleClassifier leaf class id exceeds class count"
    );

    let mut base_values = optional_onnx_attr(node, "base_values")
        .map(|attr| onnx_proto::decode_f32s(&attr.floats, "base_values", None))
        .transpose()?
        .unwrap_or_default();
    if base_values.is_empty() {
        base_values.resize(n_classes, 0.0);
    }
    anyhow::ensure!(
        base_values.len() == n_classes,
        "TreeEnsembleClassifier base_values length {} != class count {n_classes}",
        base_values.len(),
    );

    let post_transform = match optional_attr_str(node, "post_transform")? {
        None | Some("NONE") => FastPostTransform::None,
        Some("LOGISTIC") => FastPostTransform::Logistic,
        Some("SOFTMAX") => FastPostTransform::Softmax,
        Some(other) => anyhow::bail!("unsupported post_transform {other}"),
    };
    let binary_result_layout = n_classes < 3 && leaf_class_ids.iter().all(|&cid| cid == 0);

    Ok(RawEnsemble {
        n_features,
        n_classes,
        n_trees,
        nodes_featureids,
        node_ids,
        tree_ids,
        true_ids,
        false_ids,
        node_values,
        node_modes,
        nan_is_true,
        leaf_node_ids,
        leaf_tree_ids,
        leaf_class_ids,
        leaf_weights,
        base_values,
        post_transform,
        binary_result_layout,
    })
}

/// Compile a validated [`RawEnsemble`] into [`TreeKernel::CompactLeq`] when
/// eligible, else [`TreeKernel::General`].
fn build_kernel(raw: &RawEnsemble) -> Result<TreeKernel> {
    build_kernel_impl(raw, true)
}

#[cfg(test)]
fn build_kernel_general_only(raw: &RawEnsemble) -> Result<TreeKernel> {
    build_kernel_impl(raw, false)
}

fn build_kernel_impl(raw: &RawEnsemble, allow_compact: bool) -> Result<TreeKernel> {
    let n_nodes = raw.nodes_featureids.len();
    let sorted_nodes = is_sorted_pairs(&raw.tree_ids, &raw.node_ids);
    let node_order: Vec<usize> = if sorted_nodes {
        Vec::new()
    } else {
        let mut order: Vec<usize> = (0..n_nodes).collect();
        order.sort_by_key(|&i| (raw.tree_ids[i], raw.node_ids[i]));
        order
    };
    let src_idx = |flat: usize| -> usize { if sorted_nodes { flat } else { node_order[flat] } };

    // Verify dense tree ids (0..n_trees) and dense per-tree node ids (0..len).
    let mut tree_offsets = Vec::with_capacity(raw.n_trees);
    let mut current_tree: Option<u32> = None;
    for flat in 0..n_nodes {
        let src = src_idx(flat);
        let tree_id = raw.tree_ids[src];
        if Some(tree_id) != current_tree {
            anyhow::ensure!(
                tree_id as usize == tree_offsets.len(),
                "TreeEnsembleClassifier tree ids are not dense (expected {}, got {tree_id})",
                tree_offsets.len()
            );
            current_tree = Some(tree_id);
            tree_offsets.push(flat);
        }
        let tree_offset = *tree_offsets
            .last()
            .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier missing tree root"))?;
        anyhow::ensure!(
            raw.node_ids[src] as usize == flat - tree_offset,
            "TreeEnsembleClassifier tree {tree_id} node ids are not dense"
        );
    }
    anyhow::ensure!(
        tree_offsets.len() == raw.n_trees,
        "TreeEnsembleClassifier tree count mismatch"
    );

    if allow_compact && let Some(compact) = try_build_compact_leq(raw, &tree_offsets, src_idx)? {
        return Ok(TreeKernel::CompactLeq(compact));
    }
    build_general(raw, &tree_offsets, src_idx).map(TreeKernel::General)
}

/// Build the 12-byte DFS pre-order [`CompactLeq`] kernel directly if the model
/// uses only `BRANCH_LEQ` with non-NaN thresholds, `LOGISTIC`/`NONE`
/// post-transform, and at most one target-class weight per leaf.
fn try_build_compact_leq(
    raw: &RawEnsemble,
    tree_offsets: &[usize],
    src_idx: impl Fn(usize) -> usize,
) -> Result<Option<CompactLeq>> {
    let post_transform = match raw.post_transform {
        FastPostTransform::Logistic => CompactPostTransform::Logistic,
        FastPostTransform::None => CompactPostTransform::None,
        FastPostTransform::Softmax => return Ok(None),
    };
    let target_class = usize::from(!raw.binary_result_layout);
    let n_nodes = raw.nodes_featureids.len();
    if target_class >= raw.n_classes
        || raw.n_features >= CompactNode::FEATURE_MASK as usize
        || n_nodes >= u32::MAX as usize
    {
        return Ok(None);
    }
    for i in 0..n_nodes {
        if let Some(cmp) = raw.node_modes[i]
            && (cmp != FastCmp::LessEqual || raw.node_values[i].is_nan())
        {
            return Ok(None);
        }
    }

    // Map each leaf's (tree_id, node_id) in O(1) directly to its flat node
    // slot, validating every leaf entry points to an actual LEAF node.
    let mut leaf_weights = vec![0.0f32; n_nodes];
    let mut leaf_seen_target = vec![false; n_nodes];
    let target_u32 = u32::try_from(target_class).context("target class exceeds u32")?;
    for i in 0..raw.leaf_node_ids.len() {
        let tree_id = raw.leaf_tree_ids[i] as usize;
        let Some(&start) = tree_offsets.get(tree_id) else {
            anyhow::bail!("TreeEnsembleClassifier has leaves that do not match any node");
        };
        let end = tree_offsets.get(tree_id + 1).copied().unwrap_or(n_nodes);
        let flat = start
            .checked_add(raw.leaf_node_ids[i] as usize)
            .filter(|&idx| idx < end)
            .ok_or_else(|| {
                anyhow::anyhow!("TreeEnsembleClassifier has leaves that do not match any node")
            })?;
        anyhow::ensure!(
            raw.node_modes[src_idx(flat)].is_none(),
            "TreeEnsembleClassifier has leaves that do not match any node"
        );
        if raw.leaf_class_ids[i] == target_u32 {
            // Multiple target-class weights on the same leaf could alter f32
            // summation order; leave that exotic shape to GeneralTree.
            if std::mem::replace(&mut leaf_seen_target[flat], true) {
                return Ok(None);
            }
            leaf_weights[flat] = raw.leaf_weights[i];
        }
    }

    // Single iterative DFS pass per tree: validates acyclicity and tree
    // containment while laying out CompactNodes in DFS pre-order so every
    // branch's true child sits immediately at `idx + 1`.
    let mut trees = Vec::with_capacity(tree_offsets.len());
    let mut nodes: Vec<CompactNode> = Vec::with_capacity(n_nodes);
    let mut seen = vec![false; n_nodes];
    let mut stack: Vec<(usize, Option<usize>)> = Vec::with_capacity(64);
    for (tree, &root) in tree_offsets.iter().enumerate() {
        let end = tree_offsets.get(tree + 1).copied().unwrap_or(n_nodes);
        trees.push(u32::try_from(nodes.len()).context("compact tree root exceeds u32")?);
        stack.push((root, None));
        while let Some((flat, patch_slot)) = stack.pop() {
            if !(root..end).contains(&flat) || std::mem::replace(&mut seen[flat], true) {
                anyhow::bail!("TreeEnsembleClassifier tree {tree} is not a tree");
            }
            let new_idx = nodes.len();
            if let Some(slot) = patch_slot {
                nodes[slot].false_id =
                    u32::try_from(new_idx).context("compact false branch exceeds u32")?;
            }
            let src = src_idx(flat);
            if raw.node_modes[src].is_some() {
                nodes.push(CompactNode::branch(
                    raw.nodes_featureids[src],
                    raw.node_values[src],
                    raw.nan_is_true[src],
                ));
                let true_flat = root
                    .checked_add(raw.true_ids[src] as usize)
                    .context("ONNX true branch index overflow")?;
                let false_flat = root
                    .checked_add(raw.false_ids[src] as usize)
                    .context("ONNX false branch index overflow")?;
                // Push false first so true is popped immediately next at `new_idx + 1`.
                stack.push((false_flat, Some(new_idx)));
                stack.push((true_flat, None));
            } else {
                nodes.push(CompactNode::leaf(leaf_weights[flat]));
            }
        }
    }

    Ok(Some(CompactLeq {
        trees,
        nodes,
        base_value: raw.base_values[target_class],
        post_transform,
    }))
}

fn build_general(
    raw: &RawEnsemble,
    tree_offsets: &[usize],
    src_idx: impl Fn(usize) -> usize,
) -> Result<GeneralTree> {
    let n_nodes = raw.nodes_featureids.len();
    let n_leaves = raw.leaf_node_ids.len();
    let sorted_leaves = is_sorted_pairs(&raw.leaf_tree_ids, &raw.leaf_node_ids);
    let leaf_order: Vec<usize> = if sorted_leaves {
        Vec::new()
    } else {
        let mut order: Vec<usize> = (0..n_leaves).collect();
        order.sort_by_key(|&i| (raw.leaf_tree_ids[i], raw.leaf_node_ids[i]));
        order
    };
    let leaf_src = |pos: usize| -> usize { if sorted_leaves { pos } else { leaf_order[pos] } };

    let mut nodes = Vec::with_capacity(n_nodes);
    let mut leaves = Vec::with_capacity(n_leaves);
    let mut in_leaf_idx = 0usize;

    for (tree, &tree_offset) in tree_offsets.iter().enumerate() {
        let end = tree_offsets.get(tree + 1).copied().unwrap_or(n_nodes);
        for flat in tree_offset..end {
            let src = src_idx(flat);
            if let Some(cmp) = raw.node_modes[src] {
                nodes.push(GeneralTreeNode::Branch {
                    feature_id: raw.nodes_featureids[src],
                    threshold: raw.node_values[src],
                    true_id: u32::try_from(
                        (raw.true_ids[src] as usize)
                            .checked_add(tree_offset)
                            .context("ONNX true branch index overflow")?,
                    )
                    .context("ONNX true branch exceeds compact node capacity")?,
                    false_id: u32::try_from(
                        (raw.false_ids[src] as usize)
                            .checked_add(tree_offset)
                            .context("ONNX false branch index overflow")?,
                    )
                    .context("ONNX false branch exceeds compact node capacity")?,
                    cmp,
                    nan_is_true: raw.nan_is_true[src],
                });
            } else {
                let start = leaves.len();
                let tree_u32 = raw.tree_ids[src];
                let node_u32 = raw.node_ids[src];
                while in_leaf_idx < n_leaves {
                    let li = leaf_src(in_leaf_idx);
                    if raw.leaf_tree_ids[li] != tree_u32 || raw.leaf_node_ids[li] != node_u32 {
                        break;
                    }
                    leaves.push((raw.leaf_class_ids[li], raw.leaf_weights[li]));
                    in_leaf_idx += 1;
                }
                nodes.push(GeneralTreeNode::Leaf {
                    start: u32::try_from(start)
                        .context("ONNX leaf index exceeds compact node capacity")?,
                    end: u32::try_from(leaves.len())
                        .context("ONNX leaf index exceeds compact node capacity")?,
                });
            }
        }
    }

    anyhow::ensure!(
        in_leaf_idx == n_leaves,
        "TreeEnsembleClassifier has leaves that do not match any node"
    );
    check_general_trees(tree_offsets, &nodes)?;

    Ok(GeneralTree {
        n_classes: raw.n_classes,
        trees: tree_offsets.to_vec(),
        nodes,
        leaves,
        base_values: raw.base_values.clone(),
        post_transform: raw.post_transform,
        binary_result_layout: raw.binary_result_layout,
    })
}

/// Every tree must be acyclic and stay within its own slice of `nodes`.
fn check_general_trees(roots: &[usize], nodes: &[GeneralTreeNode]) -> Result<()> {
    let mut seen = vec![false; nodes.len()];
    let mut stack = Vec::with_capacity(64);
    for (tree, &root) in roots.iter().enumerate() {
        let end = roots.get(tree + 1).copied().unwrap_or(nodes.len());
        stack.push(root);
        while let Some(idx) = stack.pop() {
            if !(root..end).contains(&idx) || std::mem::replace(&mut seen[idx], true) {
                anyhow::bail!("TreeEnsembleClassifier tree {tree} is not a tree");
            }
            if let GeneralTreeNode::Branch {
                true_id, false_id, ..
            } = nodes[idx]
            {
                stack.extend([true_id as usize, false_id as usize]);
            }
        }
    }
    Ok(())
}

fn is_sorted_pairs(a: &[u32], b: &[u32]) -> bool {
    a.windows(2)
        .zip(b.windows(2))
        .all(|(aw, bw)| (aw[0], bw[0]) <= (aw[1], bw[1]))
}

/// Whether `name` is an inline initializer holding the single value `1.0`.
fn is_constant_one(graph: &Graph<'_>, name: &str) -> bool {
    const ONNX_FLOAT: i32 = 1;
    graph
        .initializers
        .iter()
        .find(|tensor| tensor.name == name)
        .is_some_and(|tensor| {
            if tensor.has_external_data {
                return false;
            }
            let Ok(dims) = onnx_proto::decode_i64s(&tensor.dims) else {
                return false;
            };
            if !dims.iter().all(|&dim| dim == 1) {
                return false;
            }
            if !tensor.float_data.is_empty() {
                return onnx_proto::decode_f32s(&tensor.float_data, "float_data", None)
                    .is_ok_and(|floats| floats == [1.0]);
            }
            (tensor.data_type == 0 || tensor.data_type == ONNX_FLOAT)
                && tensor.raw_data == 1.0f32.to_le_bytes()
        })
}

/// The graph's single `TreeEnsembleClassifier`, when it reads the graph input
/// directly and its probabilities reach the output through pass-through nodes
/// alone. What happens to the label output is irrelevant; it is never read.
fn ensemble_node<'a>(graph: &'a Graph<'a>) -> Result<&'a Node<'a>> {
    let mut classifiers = graph
        .nodes
        .iter()
        .filter(|node| node.op_type == "TreeEnsembleClassifier");
    let node = classifiers
        .next()
        .ok_or_else(|| anyhow::anyhow!("ONNX graph has no TreeEnsembleClassifier node"))?;
    anyhow::ensure!(
        classifiers.next().is_none(),
        "ONNX graph has multiple TreeEnsembleClassifier nodes"
    );
    let graph_input = graph
        .inputs
        .first()
        .map(|input| input.name)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| anyhow::anyhow!("ONNX graph has no input"))?;
    if node.inputs.len() != 1 || node.inputs[0] != graph_input {
        anyhow::bail!("TreeEnsembleClassifier does not read the graph input directly");
    }
    let prob_output = node
        .outputs
        .get(1)
        .copied()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier has no probabilities output"))?;
    // ONNX nodes are topologically sorted, so one pass follows every tensor
    // derived from the probabilities.
    let mut probabilities: HashSet<&str> = HashSet::from([prob_output]);
    for other in graph
        .nodes
        .iter()
        .filter(|other| !std::ptr::eq(*other, node))
    {
        if !other
            .inputs
            .iter()
            .any(|input| probabilities.contains(input))
        {
            continue;
        }
        let pass_through = match other.op_type {
            "ZipMap" | "Identity" => true,
            // LightGBM's exporter multiplies the probabilities by a constant 1.
            "Mul" => {
                other.inputs.len() == 2
                    && other
                        .inputs
                        .iter()
                        .find(|input| !probabilities.contains(**input))
                        .is_some_and(|factor| is_constant_one(graph, factor))
            }
            _ => false,
        };
        if !pass_through {
            anyhow::bail!(
                "ONNX graph transforms the probabilities with {}, which is not supported",
                other.op_type
            );
        }
        probabilities.extend(other.outputs.iter().copied().filter(|s| !s.is_empty()));
    }
    if let Some(&graph_prob_out) = graph.outputs.get(1)
        && !graph_prob_out.is_empty()
    {
        anyhow::ensure!(
            probabilities.contains(graph_prob_out),
            "ONNX graph probabilities output {graph_prob_out:?} does not come from TreeEnsembleClassifier"
        );
    }
    Ok(node)
}

fn onnx_attr<'a>(node: &'a Node<'a>, name: &str) -> Result<&'a Attribute<'a>> {
    optional_onnx_attr(node, name)
        .ok_or_else(|| anyhow::anyhow!("TreeEnsembleClassifier missing attribute {name}"))
}

fn optional_onnx_attr<'a>(node: &'a Node<'a>, name: &str) -> Option<&'a Attribute<'a>> {
    node.attributes.iter().find(|attr| attr.name == name)
}

fn attr_u32s(node: &Node<'_>, name: &str) -> Result<Vec<u32>> {
    onnx_proto::decode_u32s(&onnx_attr(node, name)?.ints, name, None)
}

fn attr_u32s_exact(node: &Node<'_>, name: &str, expected: usize) -> Result<Vec<u32>> {
    onnx_proto::decode_u32s(&onnx_attr(node, name)?.ints, name, Some(expected))
}

fn attr_floats_exact(node: &Node<'_>, name: &str, expected: usize) -> Result<Vec<f32>> {
    onnx_proto::decode_f32s(&onnx_attr(node, name)?.floats, name, Some(expected))
}

fn attr_modes_exact(node: &Node<'_>, name: &str, expected: usize) -> Result<Vec<Option<FastCmp>>> {
    let raw = &onnx_attr(node, name)?.strings;
    anyhow::ensure!(
        raw.len() == expected,
        "attribute {name} length {} != expected {expected}",
        raw.len()
    );
    let mut out = Vec::with_capacity(expected);
    for bytes in raw {
        out.push(parse_fast_cmp(bytes)?);
    }
    Ok(out)
}

fn optional_attr_str<'a>(node: &'a Node<'a>, name: &str) -> Result<Option<&'a str>> {
    let Some(attr) = optional_onnx_attr(node, name) else {
        return Ok(None);
    };
    let bytes = attr.s.ok_or_else(|| {
        anyhow::anyhow!("TreeEnsembleClassifier attribute {name} has no string payload")
    })?;
    std::str::from_utf8(bytes)
        .map(Some)
        .with_context(|| format!("attribute {name} contains non-UTF8 string"))
}

fn optional_attr_bools(node: &Node<'_>, name: &str, expected: usize) -> Result<Vec<bool>> {
    let Some(attr) = optional_onnx_attr(node, name) else {
        return Ok(vec![false; expected]);
    };
    onnx_proto::decode_bools_exact(&attr.ints, name, expected)
}

fn onnx_class_count(node: &Node<'_>) -> Result<usize> {
    let int_count = optional_onnx_attr(node, "classlabels_int64s")
        .map(|attr| onnx_proto::count_ints(&attr.ints))
        .transpose()?;
    let string_count =
        optional_onnx_attr(node, "classlabels_strings").map(|attr| attr.strings.len());
    match (int_count, string_count) {
        (Some(count), None) | (None, Some(count)) if count > 0 => Ok(count),
        (Some(_), Some(_)) => {
            anyhow::bail!("TreeEnsembleClassifier has both integer and string class labels")
        }
        _ => anyhow::bail!("TreeEnsembleClassifier has no class labels"),
    }
}

fn onnx_input_feature_count(graph: &Graph<'_>) -> Result<usize> {
    const ONNX_FLOAT: i32 = 1;
    let input = graph
        .inputs
        .first()
        .ok_or_else(|| anyhow::anyhow!("ONNX graph has no input"))?;
    anyhow::ensure!(input.has_type, "ONNX input has no type");
    anyhow::ensure!(input.has_tensor_type, "ONNX input is not a tensor");
    anyhow::ensure!(
        input.elem_type == 0 || input.elem_type == ONNX_FLOAT,
        "ONNX input tensor element type {} is not float32",
        input.elem_type
    );
    let shape = input
        .shape
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("ONNX input tensor has no shape"))?;
    anyhow::ensure!(
        shape.len() == 2,
        "ONNX input tensor must be 2-D [N, n_features], got rank {}",
        shape.len()
    );
    match shape[1] {
        onnx_proto::Dim::Value(value) => {
            usize::try_from(value).context("ONNX feature dimension is negative")
        }
        onnx_proto::Dim::Param(param) => {
            anyhow::bail!("ONNX feature dimension is symbolic: {param}")
        }
        onnx_proto::Dim::Unknown => anyhow::bail!("ONNX input has no feature dimension"),
    }
}

fn parse_fast_cmp(mode: &[u8]) -> Result<Option<FastCmp>> {
    match mode {
        b"BRANCH_LEQ" => Ok(Some(FastCmp::LessEqual)),
        b"BRANCH_LT" => Ok(Some(FastCmp::Less)),
        b"BRANCH_GTE" => Ok(Some(FastCmp::GreaterEqual)),
        b"BRANCH_GT" => Ok(Some(FastCmp::Greater)),
        b"BRANCH_EQ" => Ok(Some(FastCmp::Equal)),
        b"BRANCH_NEQ" => Ok(Some(FastCmp::NotEqual)),
        b"LEAF" => Ok(None),
        other => anyhow::bail!(
            "unsupported tree node mode {}",
            String::from_utf8_lossy(other)
        ),
    }
}

fn fast_compare(cmp: FastCmp, feature: f32, threshold: f32, nan_is_true: bool) -> bool {
    if feature.is_nan() {
        return nan_is_true;
    }
    match cmp {
        FastCmp::Equal => feature == threshold,
        FastCmp::NotEqual => feature != threshold,
        FastCmp::Less => feature < threshold,
        FastCmp::Greater => feature > threshold,
        FastCmp::LessEqual => feature <= threshold,
        FastCmp::GreaterEqual => feature >= threshold,
    }
}
