//! Integration test for the model-backend dispatch in `scan::model::Model`.
//!
//! Scan loads ONNX models only; a native LightGBM (`.txt`) or XGBoost (`.json`)
//! route is refused. These tests verify that:
//!   * a route containing `model.onnx` loads via the ONNX backend.
//!   * multi-seed `models/seed_*.onnx` load and average correctly.
//!   * a directory with both `model.onnx` and `models/` is ambiguous.
//!   * a native `.txt`/`.json` (or empty) bundle is rejected.
//!
//! Predictions go through `Model::predict_report`, the path a scan takes, on
//! an empty cleave report, against the one-feature fixture bundle.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scan::model::Model;

mod bundle;

/// A loadable bundle to copy routes and seeds from.
fn onnx_bundle() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    bundle::write(dir.path()).expect("write bundle");
    dir
}

/// A bundle with `src`'s spec and config but no model in its `general/`
/// route, for a test to add one.
fn staged(src: &std::path::Path) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("general")).unwrap();
    for file in ["general/feature_spec.json", "config.json"] {
        std::fs::copy(src.join(file), dir.path().join(file)).unwrap();
    }
    dir
}

/// The probability a scan of an empty report gets from `model`.
fn predict(model: &Model) -> f32 {
    let report = cleave::types::CompactReport::default();
    let (decision, _, _) = model.predict_report(&report).expect("predict empty report");
    decision.probability
}

#[test]
fn onnx_bundle_dispatches_to_onnx_backend() {
    let src = onnx_bundle();
    let src = src.path();
    let model = Model::load(src, None, None).expect("load ONNX bundle");
    assert!(model.spec().total_features() > 0);

    let prob = predict(&model);
    assert!(prob.is_finite() && (0.0..=1.0).contains(&prob));
}

#[test]
fn multi_seed_onnx_bundle_loads_and_predicts() {
    // Two seed members loaded from the same source model.onnx — averaging two
    // identical models must produce a probability identical to either member's
    // single prediction (within f32 noise). Confirms the K-member load and
    // predict paths are wired correctly without needing two distinct models.
    let src = onnx_bundle();
    let src = src.path();
    let dir = staged(src);
    let general = dir.path().join("general");
    let models_dir = general.join("models");
    std::fs::create_dir(&models_dir).unwrap();
    let model = src.join("general/model.onnx");
    std::fs::copy(&model, models_dir.join("seed_42.onnx")).unwrap();
    std::fs::copy(&model, models_dir.join("seed_43.onnx")).unwrap();
    // Bystander file — must be ignored, not loaded.
    std::fs::write(models_dir.join("README.md"), b"hi").unwrap();

    let model = Model::load(dir.path(), None, None).expect("load multi-seed bundle");
    let prob = predict(&model);
    assert!(prob.is_finite() && (0.0..=1.0).contains(&prob));

    let single_model = Model::load(src, None, None).expect("load single-model bundle");
    let single_prob = predict(&single_model);
    assert!(
        (prob - single_prob).abs() < 1e-6,
        "K=2 (identical members) prediction {prob} != K=1 prediction {single_prob}"
    );
}

#[test]
fn median_bundle_requires_the_new_spec_format() {
    let src = onnx_bundle();
    let general = src.path().join("general");
    let spec_path = general.join("feature_spec.json");
    let mut spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&spec_path).unwrap()).unwrap();
    spec["ensemble_aggregation"] = "median".into();
    spec["version"] = 23.into();
    std::fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
    let err =
        Model::load(src.path(), None, None).expect_err("legacy formats cannot request a median");
    assert!(format!("{err:#}").contains("median aggregation requires"));

    spec["version"] = 24.into();
    std::fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
    let model = Model::load(src.path(), None, None).expect("load median bundle");
    assert_eq!(model.spec().version(), 24);
    assert!(predict(&model).is_finite());
}

#[test]
fn ambiguous_onnx_legacy_plus_multi_seed_layout_is_rejected() {
    // A bundle with BOTH top-level `model.onnx` and `models/seed_*.onnx` is
    // ambiguous — the deploy should choose one layout. We refuse to guess.
    let src = onnx_bundle();
    let src = src.path();
    let dir = staged(src);
    let general = dir.path().join("general");
    std::fs::copy(src.join("general/model.onnx"), general.join("model.onnx")).unwrap();
    let models_dir = general.join("models");
    std::fs::create_dir(&models_dir).unwrap();
    std::fs::copy(
        src.join("general/model.onnx"),
        models_dir.join("seed_42.onnx"),
    )
    .unwrap();

    let err = Model::load(dir.path(), None, None).expect_err("ambiguous layout must error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("ambiguous"),
        "error should mention 'ambiguous': {msg}"
    );
}

#[test]
fn native_txt_model_is_rejected() {
    // There is no LightGBM/XGBoost loader: a `.txt`/`.json`-only bundle is
    // not loadable. (Resolution happens before the model is parsed, so stub
    // contents are fine.)
    for native in ["model.txt", "model.json"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let general = dir.path().join("general");
        std::fs::create_dir(&general).unwrap();
        std::fs::write(general.join("feature_spec.json"), b"{}").unwrap();
        std::fs::write(general.join(native), b"stub").unwrap();
        let err = Model::load(dir.path(), None, None).expect_err("native model must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("incomplete") || msg.contains("model.onnx"),
            "error should point at the missing model.onnx: {msg}"
        );
    }
}

#[test]
fn empty_bundle_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let err = Model::load(dir.path(), None, None).expect_err("empty dir must error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("incomplete") || msg.contains("missing"),
        "error should mention incomplete/missing: {msg}"
    );
}

#[test]
fn bundle_with_spec_but_no_model_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("general")).unwrap();
    std::fs::write(dir.path().join("general/feature_spec.json"), b"{}").unwrap();
    let err = Model::load(dir.path(), None, None).expect_err("spec-only must error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("model.onnx"),
        "error should mention the missing model.onnx: {msg}"
    );
}

#[test]
fn empty_models_dir_falls_through_to_incomplete_error() {
    // A bundle with `models/` but no recognized seed files (and no legacy
    // model.onnx either) must error out with the same "incomplete" path so the
    // operator gets a clear signal.
    let dir = tempfile::tempdir().expect("tempdir");
    let general = dir.path().join("general");
    std::fs::create_dir(&general).unwrap();
    std::fs::write(general.join("feature_spec.json"), b"{}").unwrap();
    std::fs::create_dir(general.join("models")).unwrap();
    std::fs::write(general.join("models").join("README.md"), b"hi").unwrap();

    let err = Model::load(dir.path(), None, None).expect_err("empty models dir must error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("incomplete") || msg.contains("missing"),
        "error should mention incomplete/missing: {msg}"
    );
}
