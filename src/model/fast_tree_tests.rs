use super::backend::{Backend, OnnxModel};
use super::fast_tree::FastTreeBackend;
use super::logodds;
use super::onnx_proto::{self, Attribute, FloatChunk, Graph, IntChunk, Node, TensorInit};
use crate::features::EnsembleAggregation;

const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/cli-model.onnx");

fn fixture_graph() -> Graph<'static> {
    onnx_proto::parse_model(FIXTURE).expect("fixture parses")
}

fn tree_node<'a, 'b>(graph: &'a mut Graph<'b>) -> &'a mut Node<'b> {
    graph
        .nodes
        .iter_mut()
        .find(|node| node.op_type == "TreeEnsembleClassifier")
        .expect("fixture has a tree")
}

fn attribute<'a, 'b>(node: &'a mut Node<'b>, name: &str) -> &'a mut Attribute<'b> {
    node.attributes
        .iter_mut()
        .find(|attr| attr.name == name)
        .expect("fixture attribute")
}

fn set_ints(node: &mut Node<'_>, name: &str, ints: &[u64]) {
    attribute(node, name).ints = ints.iter().copied().map(IntChunk::Single).collect();
}

/// Minimal protobuf wire encoder for constructing ONNX test models without
/// external dependencies (mirrors `tests/fixtures/generate_cli_model.py`).
mod pb_encode {
    pub(super) fn varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    pub(super) fn tag_varint(field: u32, v: u64, out: &mut Vec<u8>) {
        varint(u64::from(field) << 3, out);
        varint(v, out);
    }

    pub(super) fn tag_fixed64(field: u32, v: u64, out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | 1, out);
        out.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn tag_fixed32(field: u32, v: f32, out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | 5, out);
        out.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn tag_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
        varint((u64::from(field) << 3) | 2, out);
        varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    pub(super) fn attr_ints(name: &str, ints: &[i64]) -> Vec<u8> {
        let mut packed = Vec::with_capacity(ints.len() * 2);
        for &v in ints {
            varint(v.cast_unsigned(), &mut packed);
        }
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 7, &mut attr);
        tag_bytes(8, &packed, &mut attr);
        attr
    }

    pub(super) fn attr_ints_unpacked(name: &str, ints: &[i64]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 7, &mut attr);
        for &v in ints {
            tag_varint(8, v.cast_unsigned(), &mut attr);
        }
        attr
    }

    pub(super) fn attr_floats(name: &str, floats: &[f32]) -> Vec<u8> {
        let mut packed = Vec::with_capacity(floats.len() * 4);
        for &v in floats {
            packed.extend_from_slice(&v.to_le_bytes());
        }
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 6, &mut attr);
        tag_bytes(7, &packed, &mut attr);
        attr
    }

    pub(super) fn attr_floats_unpacked(name: &str, floats: &[f32]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 6, &mut attr);
        for &v in floats {
            tag_fixed32(7, v, &mut attr);
        }
        attr
    }

    pub(super) fn attr_string(name: &str, value: &[u8]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_bytes(4, value, &mut attr);
        tag_varint(20, 3, &mut attr);
        attr
    }

    pub(super) fn attr_strings(name: &str, values: &[&[u8]]) -> Vec<u8> {
        let mut attr = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut attr);
        tag_varint(20, 8, &mut attr);
        for v in values {
            tag_bytes(9, v, &mut attr);
        }
        attr
    }

    pub(super) enum TestDim<'a> {
        Val(i64),
        Sym(&'a str),
    }

    pub(super) fn value_info_tensor(name: &str, elem_type: u64, dims: &[TestDim<'_>]) -> Vec<u8> {
        let mut shape = Vec::new();
        for d in dims {
            let mut dim = Vec::new();
            match *d {
                TestDim::Val(v) => tag_varint(1, v.cast_unsigned(), &mut dim),
                TestDim::Sym(s) => tag_bytes(2, s.as_bytes(), &mut dim),
            }
            tag_bytes(1, &dim, &mut shape);
        }
        let mut tensor = Vec::new();
        tag_varint(1, elem_type, &mut tensor);
        tag_bytes(2, &shape, &mut tensor);
        let mut ty = Vec::new();
        tag_bytes(1, &tensor, &mut ty);
        let mut vi = Vec::new();
        tag_bytes(1, name.as_bytes(), &mut vi);
        tag_bytes(2, &ty, &mut vi);
        vi
    }

    pub(super) fn wrap_model(graph: &[u8]) -> Vec<u8> {
        let mut model = Vec::new();
        tag_varint(1, 8, &mut model);
        tag_bytes(2, b"test", &mut model);
        tag_bytes(7, graph, &mut model);
        model
    }
}

use pb_encode::TestDim;

/// Helper to build a single-tree classifier with custom node attributes.
fn build_single_tree_model(attrs: &[Vec<u8>], n_features: i64) -> Vec<u8> {
    let mut tree_node = Vec::new();
    pb_encode::tag_bytes(1, b"input", &mut tree_node);
    pb_encode::tag_bytes(2, b"label", &mut tree_node);
    pb_encode::tag_bytes(2, b"probabilities", &mut tree_node);
    pb_encode::tag_bytes(4, b"TreeEnsembleClassifier", &mut tree_node);
    for attr in attrs {
        pb_encode::tag_bytes(5, attr, &mut tree_node);
    }
    let mut graph = Vec::new();
    pb_encode::tag_bytes(1, &tree_node, &mut graph);
    pb_encode::tag_bytes(
        11,
        &pb_encode::value_info_tensor("input", 1, &[TestDim::Sym("N"), TestDim::Val(n_features)]),
        &mut graph,
    );
    pb_encode::tag_bytes(
        12,
        &pb_encode::value_info_tensor("label", 7, &[TestDim::Sym("N")]),
        &mut graph,
    );
    pb_encode::tag_bytes(
        12,
        &pb_encode::value_info_tensor("probabilities", 1, &[TestDim::Sym("N"), TestDim::Val(2)]),
        &mut graph,
    );
    pb_encode::wrap_model(&graph)
}

/// Build a synthetic LightGBM-style ONNX binary classifier (`BRANCH_LEQ`,
/// `LOGISTIC`, `base_values`, `nodes_hitrates`, `nodes_missing_value_tracks_true`,
/// and `Mul` by constant `1.0`).
fn build_synthetic_lgbm_onnx(n_trees: usize, depth: usize, n_features: usize) -> Vec<u8> {
    let nodes_per_tree = (1usize << (depth + 1)) - 1;
    let total_nodes = n_trees * nodes_per_tree;
    let leaves_per_tree = 1usize << depth;
    let total_leaves = n_trees * leaves_per_tree;

    let mut nodes_featureids = Vec::with_capacity(total_nodes);
    let mut nodes_nodeids = Vec::with_capacity(total_nodes);
    let mut nodes_treeids = Vec::with_capacity(total_nodes);
    let mut nodes_truenodeids = Vec::with_capacity(total_nodes);
    let mut nodes_falsenodeids = Vec::with_capacity(total_nodes);
    let mut nodes_values = Vec::with_capacity(total_nodes);
    let mut nodes_hitrates = Vec::with_capacity(total_nodes);
    let mut nodes_modes: Vec<&'static [u8]> = Vec::with_capacity(total_nodes);
    let mut nodes_missing = Vec::with_capacity(total_nodes);

    let mut class_nodeids = Vec::with_capacity(total_leaves);
    let mut class_treeids = Vec::with_capacity(total_leaves);
    let mut class_ids = Vec::with_capacity(total_leaves);
    let mut class_weights = Vec::with_capacity(total_leaves);

    let mut state = 0x1234_5678_9ABC_DEF0_u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let first_leaf = (1usize << depth) - 1;
    for t in 0..n_trees {
        for n in 0..nodes_per_tree {
            nodes_treeids.push(t as i64);
            nodes_nodeids.push(n as i64);
            nodes_hitrates.push(1.0);
            if n < first_leaf {
                let fid = next_u64() % (n_features as u64);
                let thresh = ((next_u64() % 10_000) as f32) / 100.0 - 50.0;
                nodes_featureids.push(fid.cast_signed());
                nodes_truenodeids.push((2 * n + 1) as i64);
                nodes_falsenodeids.push((2 * n + 2) as i64);
                nodes_values.push(thresh);
                nodes_modes.push(b"BRANCH_LEQ");
                nodes_missing.push((next_u64() & 1) as i64);
            } else {
                let w = ((next_u64() % 2000) as f32 - 1000.0) / 10_000.0;
                nodes_featureids.push(0);
                nodes_truenodeids.push(0);
                nodes_falsenodeids.push(0);
                nodes_values.push(0.0);
                nodes_modes.push(b"LEAF");
                nodes_missing.push(0);

                class_treeids.push(t as i64);
                class_nodeids.push(n as i64);
                class_ids.push(1);
                class_weights.push(w);
            }
        }
    }

    let mut tree_node = Vec::new();
    pb_encode::tag_bytes(1, b"input", &mut tree_node);
    pb_encode::tag_bytes(2, b"label", &mut tree_node);
    pb_encode::tag_bytes(2, b"raw_probs", &mut tree_node);
    pb_encode::tag_bytes(4, b"TreeEnsembleClassifier", &mut tree_node);
    pb_encode::tag_bytes(7, b"ai.onnx.ml", &mut tree_node);
    for attr in [
        pb_encode::attr_floats("base_values", &[0.0, -0.35]),
        pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
        pb_encode::attr_ints("nodes_featureids", &nodes_featureids),
        pb_encode::attr_ints("nodes_nodeids", &nodes_nodeids),
        pb_encode::attr_ints("nodes_treeids", &nodes_treeids),
        pb_encode::attr_ints("nodes_truenodeids", &nodes_truenodeids),
        pb_encode::attr_ints("nodes_falsenodeids", &nodes_falsenodeids),
        pb_encode::attr_floats("nodes_values", &nodes_values),
        pb_encode::attr_floats("nodes_hitrates", &nodes_hitrates),
        pb_encode::attr_strings("nodes_modes", &nodes_modes),
        pb_encode::attr_ints("nodes_missing_value_tracks_true", &nodes_missing),
        pb_encode::attr_ints("class_nodeids", &class_nodeids),
        pb_encode::attr_ints("class_treeids", &class_treeids),
        pb_encode::attr_ints("class_ids", &class_ids),
        pb_encode::attr_floats("class_weights", &class_weights),
        pb_encode::attr_string("post_transform", b"LOGISTIC"),
    ] {
        pb_encode::tag_bytes(5, &attr, &mut tree_node);
    }

    let mut mul_node = Vec::new();
    pb_encode::tag_bytes(1, b"raw_probs", &mut mul_node);
    pb_encode::tag_bytes(1, b"one", &mut mul_node);
    pb_encode::tag_bytes(2, b"probabilities", &mut mul_node);
    pb_encode::tag_bytes(4, b"Mul", &mut mul_node);

    let mut init_one = Vec::new();
    pb_encode::tag_varint(1, 1, &mut init_one);
    pb_encode::tag_varint(2, 1, &mut init_one);
    pb_encode::tag_bytes(8, b"one", &mut init_one);
    pb_encode::tag_bytes(9, &1.0f32.to_le_bytes(), &mut init_one);

    let mut graph = Vec::new();
    pb_encode::tag_bytes(1, &tree_node, &mut graph);
    pb_encode::tag_bytes(1, &mul_node, &mut graph);
    pb_encode::tag_bytes(2, b"synthetic-lgbm", &mut graph);
    pb_encode::tag_bytes(5, &init_one, &mut graph);
    pb_encode::tag_bytes(
        11,
        &pb_encode::value_info_tensor(
            "input",
            1,
            &[TestDim::Sym("N"), TestDim::Val(n_features as i64)],
        ),
        &mut graph,
    );
    pb_encode::tag_bytes(
        12,
        &pb_encode::value_info_tensor("label", 7, &[TestDim::Sym("N")]),
        &mut graph,
    );
    pb_encode::tag_bytes(
        12,
        &pb_encode::value_info_tensor("probabilities", 1, &[TestDim::Sym("N"), TestDim::Val(2)]),
        &mut graph,
    );
    pb_encode::wrap_model(&graph)
}

#[test]
fn cli_fixture_loads_as_compact_and_scores_benign() {
    let model = FastTreeBackend::from_bytes(FIXTURE).expect("fixture loads");
    assert!(model.is_compact());
    assert_eq!(model.n_features, 1);
    assert_eq!(model.tree_count(), 1);
    for x in [-1.0, 0.0, 0.5, 1e9, f32::NAN] {
        assert_eq!(model.predict(&[x]).expect("predict"), 0.0);
        assert_eq!(model.predict_logit(&[x]).expect("logit"), f64::NEG_INFINITY);
    }
    // Exact feature length is enforced.
    assert!(model.predict_logit(&[]).is_err());
    assert!(model.predict_logit(&[0.0, 1.0]).is_err());
}

/// The 12-byte DFS pre-order compact kernel must match the general evaluator
/// bit-for-bit across random vectors, NaNs, ±0.0, infinities, and exact splits.
#[test]
fn compact_kernel_matches_general_kernel_bit_for_bit() {
    let bytes = build_synthetic_lgbm_onnx(64, 5, 128);
    let graph = onnx_proto::parse_model(&bytes).expect("parse");
    let compact = FastTreeBackend::from_graph(&graph).expect("compact");
    let general = FastTreeBackend::from_graph_general(&graph).expect("general");
    assert!(compact.is_compact());
    assert!(!general.is_compact());

    let mut state = 0xCAFE_BABE_DEAD_BEEF_u64;
    let mut next_f32 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        match state % 23 {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => f32::NEG_INFINITY,
            3 => -0.0,
            4 => 0.0,
            _ => ((state % 10_000) as f32) / 100.0 - 50.0,
        }
    };
    for _ in 0..100 {
        let x: Vec<f32> = (0..128).map(|_| next_f32()).collect();
        assert_eq!(
            compact.predict_logit(&x).expect("compact").to_bits(),
            general.predict_logit(&x).expect("general").to_bits(),
        );
        assert_eq!(
            compact.predict(&x).expect("compact").to_bits(),
            general.predict(&x).expect("general").to_bits(),
        );
    }
}

/// High log-odds margins (where f32 sigmoid saturates to 1.0) keep full
/// precision through `predict_logit`.
#[test]
fn high_margin_logistic_does_not_saturate() {
    let bytes = build_single_tree_model(
        &[
            pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
            pb_encode::attr_ints("nodes_treeids", &[0]),
            pb_encode::attr_ints("nodes_nodeids", &[0]),
            pb_encode::attr_ints("nodes_featureids", &[999]), // leaf dummy fid >= n_features
            pb_encode::attr_ints("nodes_truenodeids", &[0]),
            pb_encode::attr_ints("nodes_falsenodeids", &[0]),
            pb_encode::attr_floats("nodes_values", &[0.0]),
            pb_encode::attr_strings("nodes_modes", &[b"LEAF"]),
            pb_encode::attr_ints("class_treeids", &[0]),
            pb_encode::attr_ints("class_nodeids", &[0]),
            pb_encode::attr_ints("class_ids", &[1]),
            pb_encode::attr_floats("class_weights", &[42.5]),
            pb_encode::attr_string("post_transform", b"LOGISTIC"),
        ],
        1,
    );
    let model = FastTreeBackend::from_bytes(&bytes).expect("loads");
    assert!(model.is_compact());
    assert_eq!(model.predict_logit(&[0.0]).expect("logit"), 42.5);
    assert_eq!(model.predict(&[0.0]).expect("prob"), 1.0);
}

/// Unpacked proto2-style scalar arrays, completely reversed tree ordering
/// (tree 1 before tree 0), unsorted nodes/leaves, and
/// `nodes_missing_value_tracks_true` decode and evaluate accurately in both
/// kernels.
#[test]
fn unpacked_proto2_and_unsorted_trees_and_nodes_evaluate_exact_margin() {
    // 2 trees, 2 features:
    //   tree 0: f0 <= 1.0 (nan -> true); true leaf (1) = +1.5, false leaf (2) = -0.5
    //   tree 1: f1 <= 2.0 (nan -> false); true leaf (1) = +0.25, false leaf (2) = +0.75
    // Tree 1 appears BEFORE tree 0 in both node and leaf arrays!
    let mut tree_node = Vec::new();
    pb_encode::tag_bytes(1, b"input", &mut tree_node);
    pb_encode::tag_bytes(2, b"label", &mut tree_node);
    pb_encode::tag_bytes(2, b"probabilities", &mut tree_node);
    pb_encode::tag_bytes(4, b"TreeEnsembleClassifier", &mut tree_node);
    for attr in [
        pb_encode::attr_floats_unpacked("base_values", &[0.0, 0.5]),
        pb_encode::attr_strings("classlabels_strings", &[b"benign", b"hostile"]),
        // Order: (t1,n2), (t1,n0), (t1,n1), (t0,n2), (t0,n0), (t0,n1)
        pb_encode::attr_ints_unpacked("nodes_treeids", &[1, 1, 1, 0, 0, 0]),
        pb_encode::attr_ints_unpacked("nodes_nodeids", &[2, 0, 1, 2, 0, 1]),
        pb_encode::attr_ints_unpacked("nodes_featureids", &[0, 1, 0, 0, 0, 0]),
        pb_encode::attr_ints_unpacked("nodes_truenodeids", &[0, 1, 0, 0, 1, 0]),
        pb_encode::attr_ints_unpacked("nodes_falsenodeids", &[0, 2, 0, 0, 2, 0]),
        pb_encode::attr_floats_unpacked("nodes_values", &[0.0, 2.0, 0.0, 0.0, 1.0, 0.0]),
        pb_encode::attr_strings(
            "nodes_modes",
            &[
                b"LEAF",
                b"BRANCH_LEQ",
                b"LEAF",
                b"LEAF",
                b"BRANCH_LEQ",
                b"LEAF",
            ],
        ),
        pb_encode::attr_ints_unpacked("nodes_missing_value_tracks_true", &[0, 0, 0, 0, 1, 0]),
        // Leaves also reversed: tree 1 before tree 0.
        pb_encode::attr_ints_unpacked("class_treeids", &[1, 1, 0, 0]),
        pb_encode::attr_ints_unpacked("class_nodeids", &[2, 1, 2, 1]),
        pb_encode::attr_ints_unpacked("class_ids", &[1, 1, 1, 1]),
        pb_encode::attr_floats_unpacked("class_weights", &[0.75, 0.25, -0.5, 1.5]),
        pb_encode::attr_string("post_transform", b"LOGISTIC"),
    ] {
        pb_encode::tag_bytes(5, &attr, &mut tree_node);
    }

    let mut graph = Vec::new();
    pb_encode::tag_bytes(1, &tree_node, &mut graph);
    pb_encode::tag_bytes(
        11,
        &pb_encode::value_info_tensor("input", 1, &[TestDim::Val(1), TestDim::Val(2)]),
        &mut graph,
    );
    let bytes = pb_encode::wrap_model(&graph);

    let parsed = onnx_proto::parse_model(&bytes).expect("parse");
    let compact = FastTreeBackend::from_graph(&parsed).expect("compact");
    let general = FastTreeBackend::from_graph_general(&parsed).expect("general");
    assert!(compact.is_compact());
    for (x, expected) in [
        ([1.0, 2.0], 2.25),
        ([1.1, 2.1], 0.75),
        ([f32::NAN, f32::NAN], 2.75),
    ] {
        assert_eq!(compact.predict_logit(&x).expect("compact"), expected);
        assert_eq!(general.predict_logit(&x).expect("general"), expected);
    }
}

/// Binary result layout (2 classes, all leaf weights under class_id = 0) works
/// identically for both `CompactLeq` and `GeneralTree`.
#[test]
fn binary_result_layout_scores_class_zero_as_positive() {
    let bytes = build_single_tree_model(
        &[
            pb_encode::attr_floats("base_values", &[0.25, 0.0]),
            pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
            pb_encode::attr_ints("nodes_treeids", &[0, 0, 0]),
            pb_encode::attr_ints("nodes_nodeids", &[0, 1, 2]),
            pb_encode::attr_ints("nodes_featureids", &[0, 0, 0]),
            pb_encode::attr_ints("nodes_truenodeids", &[1, 0, 0]),
            pb_encode::attr_ints("nodes_falsenodeids", &[2, 0, 0]),
            pb_encode::attr_floats("nodes_values", &[0.0, 0.0, 0.0]),
            pb_encode::attr_strings("nodes_modes", &[b"BRANCH_LEQ", b"LEAF", b"LEAF"]),
            pb_encode::attr_ints("class_treeids", &[0, 0]),
            pb_encode::attr_ints("class_nodeids", &[1, 2]),
            pb_encode::attr_ints("class_ids", &[0, 0]),
            pb_encode::attr_floats("class_weights", &[-1.0, 2.0]),
            pb_encode::attr_string("post_transform", b"LOGISTIC"),
        ],
        1,
    );
    let parsed = onnx_proto::parse_model(&bytes).expect("parse");
    let compact = FastTreeBackend::from_graph(&parsed).expect("compact");
    let general = FastTreeBackend::from_graph_general(&parsed).expect("general");
    assert!(compact.is_compact());
    assert_eq!(compact.predict_logit(&[-1.0]).expect("compact"), -0.75);
    assert_eq!(general.predict_logit(&[-1.0]).expect("general"), -0.75);
    assert_eq!(compact.predict_logit(&[1.0]).expect("compact"), 2.25);
    assert_eq!(general.predict_logit(&[1.0]).expect("general"), 2.25);
}

/// Every ONNX branch comparison operator (`LEQ`, `LT`, `GTE`, `GT`, `EQ`, `NEQ`)
/// plus NaN thresholds and multi-weight leaves evaluate accurately.
#[test]
fn all_comparison_modes_nan_threshold_and_multi_weight_leaves() {
    let cases: &[(&[u8], f32, f32, bool)] = &[
        (b"BRANCH_LEQ", 5.0, 5.0, true),
        (b"BRANCH_LEQ", 5.1, 5.0, false),
        (b"BRANCH_LT", 4.9, 5.0, true),
        (b"BRANCH_LT", 5.0, 5.0, false),
        (b"BRANCH_GTE", 5.0, 5.0, true),
        (b"BRANCH_GTE", 4.9, 5.0, false),
        (b"BRANCH_GT", 5.1, 5.0, true),
        (b"BRANCH_GT", 5.0, 5.0, false),
        (b"BRANCH_EQ", 5.0, 5.0, true),
        (b"BRANCH_EQ", 5.1, 5.0, false),
        (b"BRANCH_NEQ", 5.1, 5.0, true),
        (b"BRANCH_NEQ", 5.0, 5.0, false),
        // NaN threshold forces GeneralTree fallback: non-NaN <= NaN is false.
        (b"BRANCH_LEQ", 5.0, f32::NAN, false),
    ];
    for &(mode, input, threshold, expect_true) in cases {
        let bytes = build_single_tree_model(
            &[
                pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
                pb_encode::attr_ints("nodes_treeids", &[0, 0, 0]),
                pb_encode::attr_ints("nodes_nodeids", &[0, 1, 2]),
                pb_encode::attr_ints("nodes_featureids", &[0, 0, 0]),
                pb_encode::attr_ints("nodes_truenodeids", &[1, 0, 0]),
                pb_encode::attr_ints("nodes_falsenodeids", &[2, 0, 0]),
                pb_encode::attr_floats("nodes_values", &[threshold, 0.0, 0.0]),
                pb_encode::attr_strings("nodes_modes", &[mode, b"LEAF", b"LEAF"]),
                pb_encode::attr_ints("nodes_missing_value_tracks_true", &[1, 0, 0]),
                pb_encode::attr_ints("class_treeids", &[0, 0]),
                pb_encode::attr_ints("class_nodeids", &[1, 2]),
                pb_encode::attr_ints("class_ids", &[1, 1]),
                pb_encode::attr_floats("class_weights", &[1.0, -1.0]),
                pb_encode::attr_string("post_transform", b"LOGISTIC"),
            ],
            1,
        );
        let model = FastTreeBackend::from_bytes(&bytes).expect("loads");
        if threshold.is_nan() || mode != b"BRANCH_LEQ" {
            assert!(!model.is_compact());
        }
        let expected = if expect_true { 1.0 } else { -1.0 };
        assert_eq!(
            model.predict_logit(&[input]).expect("score"),
            expected,
            "mode={} input={input} threshold={threshold}",
            String::from_utf8_lossy(mode)
        );
        // NaN input always routes to true because nan_is_true == 1.
        assert_eq!(model.predict_logit(&[f32::NAN]).expect("nan"), 1.0);
    }

    // Multi-weight leaf (two weights for class 1 on node 0) falls back to GeneralTree.
    let multi_weight = build_single_tree_model(
        &[
            pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
            pb_encode::attr_ints("nodes_treeids", &[0]),
            pb_encode::attr_ints("nodes_nodeids", &[0]),
            pb_encode::attr_ints("nodes_featureids", &[0]),
            pb_encode::attr_ints("nodes_truenodeids", &[0]),
            pb_encode::attr_ints("nodes_falsenodeids", &[0]),
            pb_encode::attr_floats("nodes_values", &[0.0]),
            pb_encode::attr_strings("nodes_modes", &[b"LEAF"]),
            pb_encode::attr_ints("class_treeids", &[0, 0]),
            pb_encode::attr_ints("class_nodeids", &[0, 0]),
            pb_encode::attr_ints("class_ids", &[1, 1]),
            pb_encode::attr_floats("class_weights", &[0.75, 1.25]),
            pb_encode::attr_string("post_transform", b"LOGISTIC"),
        ],
        1,
    );
    let model = FastTreeBackend::from_bytes(&multi_weight).expect("loads");
    assert!(!model.is_compact());
    assert_eq!(model.predict_logit(&[0.0]).expect("logit"), 2.0);
}

/// Multi-class `SOFTMAX` (including >8 classes exercising the heap score buffer)
/// runs accurately on `GeneralTree`.
#[test]
fn general_kernel_handles_softmax_and_wide_class_counts() {
    let labels: Vec<i64> = (0..10).collect();
    let bytes = build_single_tree_model(
        &[
            pb_encode::attr_ints("classlabels_int64s", &labels),
            pb_encode::attr_ints("nodes_treeids", &[0, 0, 0]),
            pb_encode::attr_ints("nodes_nodeids", &[0, 1, 2]),
            pb_encode::attr_ints("nodes_featureids", &[0, 0, 0]),
            pb_encode::attr_ints("nodes_truenodeids", &[1, 0, 0]),
            pb_encode::attr_ints("nodes_falsenodeids", &[2, 0, 0]),
            pb_encode::attr_floats("nodes_values", &[5.0, 0.0, 0.0]),
            pb_encode::attr_strings("nodes_modes", &[b"BRANCH_GT", b"LEAF", b"LEAF"]),
            pb_encode::attr_ints("class_treeids", &[0, 0]),
            pb_encode::attr_ints("class_nodeids", &[1, 2]),
            pb_encode::attr_ints("class_ids", &[1, 9]),
            pb_encode::attr_floats("class_weights", &[2.0, 2.0]),
            pb_encode::attr_string("post_transform", b"SOFTMAX"),
        ],
        1,
    );
    let model = FastTreeBackend::from_bytes(&bytes).expect("loads");
    assert!(!model.is_compact());

    // x = 6.0 > 5.0 -> class 1 has score 2.0, 9 other classes have score 0.0.
    let expected_hi = 2.0f32.exp() / (2.0f32.exp() + 9.0);
    assert!((model.predict(&[6.0]).expect("hi") - expected_hi).abs() < 1e-6);

    // x = 5.0 -> class 9 has score 2.0, class 1 has score 0.0.
    let expected_lo = 1.0 / (2.0f32.exp() + 9.0);
    assert!((model.predict(&[5.0]).expect("lo") - expected_lo).abs() < 1e-6);
}

/// Multi-seed `Backend::predict_logit` covers single-member, stack-buffered
/// (<=8), and heap-spilled (>8) paths for both `Mean` and `Median` aggregation.
#[test]
fn ensemble_backend_single_stack_and_heap_aggregation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let make_member = |idx: usize, margin: f32| -> OnnxModel {
        let bytes = build_single_tree_model(
            &[
                pb_encode::attr_ints("classlabels_int64s", &[0, 1]),
                pb_encode::attr_ints("nodes_treeids", &[0]),
                pb_encode::attr_ints("nodes_nodeids", &[0]),
                pb_encode::attr_ints("nodes_featureids", &[0]),
                pb_encode::attr_ints("nodes_truenodeids", &[0]),
                pb_encode::attr_ints("nodes_falsenodeids", &[0]),
                pb_encode::attr_floats("nodes_values", &[0.0]),
                pb_encode::attr_strings("nodes_modes", &[b"LEAF"]),
                pb_encode::attr_ints("class_treeids", &[0]),
                pb_encode::attr_ints("class_nodeids", &[0]),
                pb_encode::attr_ints("class_ids", &[1]),
                pb_encode::attr_floats("class_weights", &[margin]),
                pb_encode::attr_string("post_transform", b"LOGISTIC"),
            ],
            1,
        );
        let path = dir.path().join(format!("m_{idx}.onnx"));
        std::fs::write(&path, bytes).expect("write");
        OnnxModel::load(&path).expect("load")
    };

    // Non-.onnx extension is rejected.
    let bad = dir.path().join("model.txt");
    std::fs::write(&bad, b"stub").expect("write");
    assert!(OnnxModel::load(&bad).is_err());

    // Single member (rest empty).
    let single = Backend {
        first: make_member(0, 1.5),
        rest: Vec::new(),
        aggregation: EnsembleAggregation::Mean,
    };
    assert_eq!(single.n_members(), 1);
    assert_eq!(single.predict_logit(&[0.0]).expect("single"), 1.5);
    assert!(single.predict_logit(&[]).is_err());

    // Stack-buffered 3 members.
    let margins3 = [1.0f32, 3.0, -1.0];
    let stack_med = Backend {
        first: make_member(1, margins3[0]),
        rest: vec![make_member(2, margins3[1]), make_member(3, margins3[2])],
        aggregation: EnsembleAggregation::Median,
    };
    assert_eq!(stack_med.predict_logit(&[0.0]).expect("med3"), 1.0);

    // Heap-spilled 10 members (> STACK_MEMBERS = 8).
    let margins10_f32: Vec<f32> = (0..10_i16).map(|i| f32::from(i) - 4.0).collect();
    let margins10: Vec<f64> = margins10_f32.iter().map(|&m| f64::from(m)).collect();
    let mut members: Vec<OnnxModel> = margins10_f32
        .iter()
        .enumerate()
        .map(|(i, &m)| make_member(10 + i, m))
        .collect();
    let first = members.remove(0);
    let mut heap_backend = Backend {
        first,
        rest: members,
        aggregation: EnsembleAggregation::Mean,
    };
    assert_eq!(heap_backend.n_members(), 10);
    let got_mean = heap_backend.predict_logit(&[0.0]).expect("mean10");
    let want_mean = logodds::mean_probability_logit(&margins10);
    assert!((got_mean - want_mean).abs() < 1e-12);

    heap_backend.aggregation = EnsembleAggregation::Median;
    let got_med = heap_backend.predict_logit(&[0.0]).expect("med10");
    let mut sorted = margins10;
    let want_med = logodds::median_logit(&mut sorted);
    assert!((got_med - want_med).abs() < 1e-12);
}

/// A branch that leads back to its own root or shares a child (DAG) would loop
/// or break tree invariants; both are refused at load.
#[test]
fn cyclic_and_dag_trees_are_refused() {
    let mut graph = fixture_graph();
    let node = tree_node(&mut graph);
    // Node 0 branches to node 1 (a leaf) and back to itself.
    set_ints(node, "nodes_featureids", &[0, 0]);
    set_ints(node, "nodes_nodeids", &[0, 1]);
    set_ints(node, "nodes_treeids", &[0, 0]);
    set_ints(node, "nodes_truenodeids", &[1, 0]);
    set_ints(node, "nodes_falsenodeids", &[0, 0]);
    attribute(node, "nodes_values").floats = vec![FloatChunk::Single(0.5), FloatChunk::Single(0.0)];
    attribute(node, "nodes_modes").strings = vec![b"BRANCH_LEQ", b"LEAF"];
    set_ints(node, "class_nodeids", &[1, 1]);
    let error = FastTreeBackend::from_graph(&graph).expect_err("cycle refused");
    assert!(error.to_string().contains("is not a tree"), "{error}");

    // Diamond/DAG: both true and false branches point to the same leaf node 1.
    set_ints(tree_node(&mut graph), "nodes_falsenodeids", &[1, 0]);
    let error = FastTreeBackend::from_graph(&graph).expect_err("dag refused");
    assert!(error.to_string().contains("is not a tree"), "{error}");
}

/// Non-pass-through probability transforms, multiple classifiers, disconnected
/// graph outputs, and extra inputs are all rejected.
#[test]
fn graph_structure_validation_rejects_unsafe_topologies() {
    // Label Cast is harmless; probability Scaler is rejected.
    let mut graph = fixture_graph();
    let probabilities = tree_node(&mut graph).outputs[1];
    let label = tree_node(&mut graph).outputs[0];
    graph.nodes.push(Node {
        op_type: "Cast",
        inputs: vec![label],
        outputs: vec!["label_cast"],
        attributes: Vec::new(),
    });
    FastTreeBackend::from_graph(&graph).expect("a label cast is harmless");
    graph.nodes.push(Node {
        op_type: "Scaler",
        inputs: vec![probabilities],
        outputs: vec!["scaled"],
        attributes: Vec::new(),
    });
    let error = FastTreeBackend::from_graph(&graph).expect_err("refused");
    assert!(error.to_string().contains("Scaler"), "{error}");

    // Multiple TreeEnsembleClassifier nodes rejected.
    let mut graph = fixture_graph();
    graph.nodes.push(Node {
        op_type: "TreeEnsembleClassifier",
        inputs: vec!["input"],
        outputs: vec!["l2", "p2"],
        attributes: Vec::new(),
    });
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Disconnected graph output[1] rejected.
    let mut graph = fixture_graph();
    graph.outputs[1] = "some_other_tensor";
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Extra input on TreeEnsembleClassifier rejected.
    let mut graph = fixture_graph();
    tree_node(&mut graph).inputs.push("extra");
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Empty probabilities output rejected.
    let mut graph = fixture_graph();
    tree_node(&mut graph).outputs[1] = "";
    assert!(FastTreeBackend::from_graph(&graph).is_err());
}

/// LightGBM's exporter multiplies the probabilities by a constant 1, which
/// changes nothing; non-1 factors, conflicting float_data/raw_data, 3-input
/// Mul, non-float raw_data, and external_data all fail.
#[test]
fn only_a_clean_multiply_by_one_passes() {
    const ONE_BYTES: [u8; 4] = 1.0f32.to_le_bytes();
    let with_mul = |init: TensorInit<'static>, extra_input: Option<&'static str>| {
        let mut graph = fixture_graph();
        let probabilities = tree_node(&mut graph).outputs[1];
        graph.initializers.push(init);
        let mut inputs = vec![probabilities, "factor"];
        if let Some(extra) = extra_input {
            inputs.push(extra);
        }
        graph.nodes.push(Node {
            op_type: "Mul",
            inputs,
            outputs: vec!["scaled"],
            attributes: Vec::new(),
        });
        FastTreeBackend::from_graph(&graph)
    };
    with_mul(
        TensorInit {
            name: "factor",
            float_data: vec![FloatChunk::Single(1.0)],
            ..TensorInit::default()
        },
        None,
    )
    .expect("multiply by inline float 1.0 passes");
    with_mul(
        TensorInit {
            name: "factor",
            data_type: 1,
            raw_data: &ONE_BYTES,
            ..TensorInit::default()
        },
        None,
    )
    .expect("multiply by raw_data float 1.0 passes");
    assert!(
        with_mul(
            TensorInit {
                name: "factor",
                float_data: vec![FloatChunk::Single(2.0)],
                ..TensorInit::default()
            },
            None,
        )
        .is_err()
    );
    // Conflicting float_data [2.0] and raw_data [1.0] must fail.
    assert!(
        with_mul(
            TensorInit {
                name: "factor",
                data_type: 1,
                float_data: vec![FloatChunk::Single(2.0)],
                raw_data: &ONE_BYTES,
                ..TensorInit::default()
            },
            None,
        )
        .is_err()
    );
    // Non-float data_type (INT32 = 6) with raw_data matching 1.0f32 bits must fail.
    assert!(
        with_mul(
            TensorInit {
                name: "factor",
                data_type: 6,
                raw_data: &ONE_BYTES,
                ..TensorInit::default()
            },
            None,
        )
        .is_err()
    );
    // External data initializer must fail.
    assert!(
        with_mul(
            TensorInit {
                name: "factor",
                float_data: vec![FloatChunk::Single(1.0)],
                has_external_data: true,
                ..TensorInit::default()
            },
            None,
        )
        .is_err()
    );
    // 3-input Mul must fail.
    assert!(
        with_mul(
            TensorInit {
                name: "factor",
                float_data: vec![FloatChunk::Single(1.0)],
                ..TensorInit::default()
            },
            Some("factor"),
        )
        .is_err()
    );
}

/// Unknown, duplicate, or type-mismatched attributes and invalid input tensor
/// shapes/types are rejected.
#[test]
fn invalid_attributes_and_input_shapes_are_rejected() {
    // Unknown attribute.
    let mut graph = fixture_graph();
    tree_node(&mut graph).attributes.push(Attribute {
        name: "base_values_as_tensor",
        ..Attribute::default()
    });
    assert!(
        FastTreeBackend::from_graph(&graph)
            .expect_err("unknown attr")
            .to_string()
            .contains("base_values_as_tensor")
    );

    // Duplicate attribute.
    let mut graph = fixture_graph();
    tree_node(&mut graph).attributes.push(Attribute {
        name: "post_transform",
        s: Some(b"NONE"),
        ..Attribute::default()
    });
    tree_node(&mut graph).attributes.push(Attribute {
        name: "post_transform",
        s: Some(b"LOGISTIC"),
        ..Attribute::default()
    });
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Present `post_transform` attribute with no `s` payload must fail.
    let mut graph = fixture_graph();
    tree_node(&mut graph).attributes.push(Attribute {
        name: "post_transform",
        s: None,
        ..Attribute::default()
    });
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Non-float32 input tensor (DOUBLE = 11) must fail.
    let mut graph = fixture_graph();
    graph.inputs[0].elem_type = 11;
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // 3-D input tensor must fail.
    let mut graph = fixture_graph();
    graph.inputs[0].shape = Some(vec![
        onnx_proto::Dim::Value(1),
        onnx_proto::Dim::Value(1),
        onnx_proto::Dim::Value(1),
    ]);
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Symbolic feature dimension must fail.
    let mut graph = fixture_graph();
    graph.inputs[0].shape = Some(vec![onnx_proto::Dim::Value(1), onnx_proto::Dim::Param("F")]);
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Non-dense tree ids (0, 2) must fail.
    let mut graph = fixture_graph();
    let node = tree_node(&mut graph);
    set_ints(node, "nodes_treeids", &[0, 2]);
    set_ints(node, "nodes_nodeids", &[0, 0]);
    set_ints(node, "nodes_featureids", &[0, 0]);
    set_ints(node, "nodes_truenodeids", &[0, 0]);
    set_ints(node, "nodes_falsenodeids", &[0, 0]);
    attribute(node, "nodes_values").floats = vec![FloatChunk::Single(0.0), FloatChunk::Single(0.0)];
    attribute(node, "nodes_modes").strings = vec![b"LEAF", b"LEAF"];
    assert!(FastTreeBackend::from_graph(&graph).is_err());

    // Leaf pointing to a branch node must fail.
    let mut graph = fixture_graph();
    let node = tree_node(&mut graph);
    set_ints(node, "nodes_featureids", &[0, 0, 0]);
    set_ints(node, "nodes_nodeids", &[0, 1, 2]);
    set_ints(node, "nodes_treeids", &[0, 0, 0]);
    set_ints(node, "nodes_truenodeids", &[1, 0, 0]);
    set_ints(node, "nodes_falsenodeids", &[2, 0, 0]);
    attribute(node, "nodes_values").floats = vec![
        FloatChunk::Single(0.0),
        FloatChunk::Single(0.0),
        FloatChunk::Single(0.0),
    ];
    attribute(node, "nodes_modes").strings = vec![b"BRANCH_LEQ", b"LEAF", b"LEAF"];
    set_ints(node, "class_nodeids", &[0, 1]); // node 0 is a BRANCH!
    assert!(FastTreeBackend::from_graph(&graph).is_err());
}

/// Unknown protobuf fields across all 4 wire types are skipped cleanly, and
/// malformed/truncated/overflowing payloads fail cleanly without panicking.
#[test]
fn protobuf_wire_skip_and_malformed_inputs() {
    // Wrap fixture with unknown varint, fixed64, length-delimited, and fixed32 fields.
    let mut padded = Vec::new();
    pb_encode::tag_varint(99, 12345, &mut padded);
    pb_encode::tag_fixed64(100, 0xDEAD_BEEF_CAFE_BABE, &mut padded);
    pb_encode::tag_bytes(101, b"ignored payload", &mut padded);
    pb_encode::tag_fixed32(102, 3.25, &mut padded);
    padded.extend_from_slice(FIXTURE);
    let model = FastTreeBackend::from_bytes(&padded).expect("unknown fields skipped");
    assert_eq!(model.predict(&[0.0]).expect("score"), 0.0);

    // Empty file (no graph).
    assert!(FastTreeBackend::from_bytes(&[]).is_err());
    // Truncated fixture at every single byte boundary.
    for len in 1..FIXTURE.len() {
        let _ = FastTreeBackend::from_bytes(&FIXTURE[..len]);
    }
    // Invalid field number 0.
    assert!(FastTreeBackend::from_bytes(&[0x00, 0x01]).is_err());
    // Unsupported wire types 3, 4, 6, 7.
    for wire in [3u8, 4, 6, 7] {
        assert!(FastTreeBackend::from_bytes(&[(1 << 3) | wire]).is_err());
    }
    // Overlong varint (>10 bytes) and 10th byte > 1.
    assert!(FastTreeBackend::from_bytes(&[0x80; 12]).is_err());
    let mut bad10 = [0x80u8; 10];
    bad10[9] = 0x02;
    assert!(FastTreeBackend::from_bytes(&bad10).is_err());
    // Tag exceeding u32::MAX.
    let mut big_tag = Vec::new();
    pb_encode::varint(1u64 << 35, &mut big_tag);
    assert!(FastTreeBackend::from_bytes(&big_tag).is_err());
    // Wrong wire type for ModelProto.graph (field 7 as varint instead of bytes).
    let mut wrong_wire = Vec::new();
    pb_encode::tag_varint(7, 0, &mut wrong_wire);
    assert!(FastTreeBackend::from_bytes(&wrong_wire).is_err());
    // Misaligned packed float slice (3 bytes).
    let mut bad_floats_attr = Vec::new();
    pb_encode::tag_bytes(1, b"nodes_values", &mut bad_floats_attr);
    pb_encode::tag_bytes(7, &[1, 2, 3], &mut bad_floats_attr);
    let mut graph = fixture_graph();
    attribute(tree_node(&mut graph), "nodes_values").floats = vec![FloatChunk::Packed(&[1, 2, 3])];
    assert!(FastTreeBackend::from_graph(&graph).is_err());
    // Negative u32 attribute value.
    let mut graph = fixture_graph();
    attribute(tree_node(&mut graph), "nodes_featureids").ints =
        vec![IntChunk::Single((-1i64).cast_unsigned())];
    assert!(FastTreeBackend::from_graph(&graph).is_err());
}

/// Installed real bundle sanity check (when SCAN_MODELS_DIR is set): every
/// shipped `.onnx` route loads cleanly via the compact kernel and agrees with
/// the general kernel.
#[test]
#[ignore = "needs SCAN_MODELS_DIR pointing at an installed model bundle"]
fn compact_and_general_agree_on_a_real_bundle() {
    let dir = crate::env::path(crate::env::SCAN_MODELS_DIR).expect("SCAN_MODELS_DIR");
    let models: Vec<_> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "onnx"))
        .collect();
    assert!(!models.is_empty(), "no .onnx under SCAN_MODELS_DIR");
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % 10_000) as f32 / 100.0 - 5.0
    };
    for entry in models {
        let bytes = std::fs::read(entry.path()).expect("read");
        let graph = onnx_proto::parse_model(&bytes).expect("parse");
        let compact = FastTreeBackend::from_graph(&graph).expect("compact");
        let general = FastTreeBackend::from_graph_general(&graph).expect("general");
        assert!(
            compact.is_compact(),
            "{} did not use compact kernel",
            entry.path().display()
        );
        for _ in 0..200 {
            let x: Vec<f32> = (0..compact.n_features).map(|_| next()).collect();
            assert_eq!(
                compact.predict_logit(&x).expect("compact").to_bits(),
                general.predict_logit(&x).expect("general").to_bits(),
                "{}: compact != general",
                entry.path().display()
            );
        }
    }
}
