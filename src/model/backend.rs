//! Running one ONNX `TreeEnsembleClassifier` route member, or an ensemble of
//! multi-seed members.

use std::path::Path;

use anyhow::Result;

use super::fast_tree::FastTreeBackend;
use crate::features::EnsembleAggregation;

/// Maximum ensemble member count kept on the stack during scoring; multi-seed
/// bundles typically carry 3–5 seeds.
const STACK_MEMBERS: usize = 8;

/// One trained route member: a serialized ONNX `TreeEnsembleClassifier` graph
/// scored single-sample, returning the positive-class log-odds. ONNX is the
/// only model format scan loads.
///
/// The graph is `onnxmltools.convert_lightgbm`'s standard output:
/// inputs `("input", float32, [N, n_features])`, outputs
/// `[label (int64, [N]), probabilities (float32, [N, 2])]`. We
/// ignore the label output and use column 1 of probabilities.
#[derive(Debug)]
pub(super) struct OnnxModel(FastTreeBackend);

impl OnnxModel {
    /// Load one `.onnx` member.
    pub(super) fn load(path: &Path) -> Result<Self> {
        if path.extension().and_then(|e| e.to_str()) != Some("onnx") {
            anyhow::bail!(
                "unsupported model file {}; only .onnx is supported",
                path.display(),
            );
        }
        let fast = FastTreeBackend::load(path)?;
        tracing::debug!(
            path = %path.display(),
            features = fast.n_features,
            trees = fast.tree_count(),
            "loaded ONNX tree ensemble"
        );
        Ok(Self(fast))
    }

    /// Positive-class log-odds (raw tree margin before logistic transform).
    #[inline]
    pub(super) fn predict_logit(&self, features: &[f32]) -> Result<f64> {
        self.0.predict_logit(features)
    }

    #[inline]
    pub(super) const fn n_features(&self) -> usize {
        self.0.n_features
    }
}

/// Inference backend powering a loaded [`super::Model`].
///
/// Holds one or more trained models for a route: a single `model.onnx` is
/// `first` with no `rest`; a multi-seed route (`models/seed_NN.onnx`) loads
/// every seed, and `predict_logit` combines scores as specified by the bundle.
///
/// Every member has the same `num_features`; a mismatch is rejected at load.
#[derive(Debug)]
pub(super) struct Backend {
    pub(super) first: OnnxModel,
    pub(super) rest: Vec<OnnxModel>,
    pub(super) aggregation: EnsembleAggregation,
}

impl Backend {
    pub(super) const fn num_features(&self) -> usize {
        self.first.n_features()
    }

    /// The members' combined log-odds: the mean of their probabilities, or
    /// the median, as the bundle specifies, computed without leaving log
    /// space (`super::logodds`). The one length check on the scoring path: a
    /// caller's vector of the wrong length is an error here, not a panic in
    /// a member. Members run serially, in order, so the result is
    /// deterministic.
    pub(super) fn predict_logit(&self, features: &[f32]) -> Result<f64> {
        if features.len() != self.num_features() {
            anyhow::bail!(
                "feature vector length {} != ONNX expected {}",
                features.len(),
                self.num_features()
            );
        }
        if self.rest.is_empty() {
            return self.first.predict_logit(features);
        }
        let n = 1 + self.rest.len();
        let mut stack_buf = [0.0f64; STACK_MEMBERS];
        let mut heap_buf;
        let margins: &mut [f64] = if n <= STACK_MEMBERS {
            &mut stack_buf[..n]
        } else {
            heap_buf = vec![0.0f64; n];
            &mut heap_buf[..]
        };
        margins[0] = self.first.predict_logit(features)?;
        for (slot, member) in margins[1..].iter_mut().zip(&self.rest) {
            *slot = member.predict_logit(features)?;
        }
        Ok(match self.aggregation {
            EnsembleAggregation::Median => super::logodds::median_logit(margins),
            EnsembleAggregation::Mean => super::logodds::mean_probability_logit(margins),
        })
    }

    /// Number of trained members (1 for a single `model.onnx`), for the
    /// load-time log.
    pub(super) fn n_members(&self) -> usize {
        1 + self.rest.len()
    }
}
