use super::*;

/// A benign second opinion as `interpret::blend` hands it over: `outcome` is
/// the class the blend decided, `suspicious`/`hostile` what cleave found.
fn benign_read(
    outcome: Classification,
    ml: Classification,
    fired: Level,
    suspicious: bool,
    hostile: bool,
) -> Graded {
    Graded {
        grade: LlmGrade::Benign,
        outcome,
        corroborated: hostile,
        suspicious_finding: suspicious || hostile,
        readable: true,
        may_soften: !hostile,
        blended: 0.4,
        interpretation: "Legitimate Kubernetes source code".to_owned(),
        model: "m".to_owned(),
        analyzer_directed: false,
        cached: false,
        before: crate::interpret::MlVerdict {
            class: ml,
            prob: 0.47,
            lvl: fired,
        },
    }
}

/// Fold `graded` into a verdict ML reached at `fired`, on the shipped `-l 25`.
fn fold(
    graded: &Graded,
    ml: Classification,
    fired: Level,
) -> (Classification, Level, Option<Blend>) {
    let mut decision = Decision {
        class: ml,
        probability: 0.47,
        threshold: 0.0,
        level: fired,
    };
    let moved = blend(Some(25), 25_000, None, graded, &mut decision);
    (decision.class, decision.level, moved)
}

/// The k8s.io/kubernetes v1.27.3 case and its neighbours: nothing suspicious
/// from cleave, so a benign read clears to just past the suspicious band, by
/// ML's own level.
#[test]
fn a_clean_benign_read_lands_past_the_suspicious_band_by_ml_level() {
    use Classification::{Benign, Hostile, Suspicious};
    for (ml, fired, want) in [
        (Hostile, Level::At(0), 801),
        (Hostile, Level::At(12), 813),
        (Suspicious, Level::At(500), 1301),
    ] {
        let read = benign_read(Benign, ml, fired, false, false);
        let (class, lvl, moved) = fold(&read, ml, fired);
        assert_eq!((class, lvl), (Benign, Level::At(want)), "{ml:?} at {fired}");
        assert!(matches!(moved, Some(Blend::Shifted { from }) if from == ml));
    }
}

/// With a suspicious finding, a benign read clears an L0 one rung, a quarter of
/// the way into the suspicious band; a cleared suspicious keeps the clean rung.
#[test]
fn a_suspicious_finding_keeps_a_benign_read_to_one_rung() {
    use Classification::{Benign, Hostile, Suspicious};
    let read = benign_read(Suspicious, Hostile, Level::At(0), true, false);
    let (class, lvl, _) = fold(&read, Hostile, Level::At(0));
    assert_eq!((class, lvl), (Suspicious, Level::At(61)));

    let read = benign_read(Benign, Suspicious, Level::At(500), true, false);
    let (class, lvl, _) = fold(&read, Suspicious, Level::At(500));
    assert_eq!((class, lvl), (Benign, Level::Clean));
}

/// With a hostile finding, a credible benign read costs an L0 its depth and
/// nothing more; an untrusted one costs it nothing.
#[test]
fn a_hostile_finding_keeps_a_benign_read_l0_on_the_deploy_level() {
    use Classification::Hostile;
    let read = benign_read(Hostile, Hostile, Level::At(0), true, true);
    let (class, lvl, moved) = fold(&read, Hostile, Level::At(0));
    assert_eq!((class, lvl), (Hostile, Level::At(25)));
    assert!(matches!(moved, Some(Blend::Held { to: Level::At(25) })));

    for untrusted in [
        Graded {
            readable: false,
            ..read.clone()
        },
        Graded {
            analyzer_directed: true,
            ..read.clone()
        },
    ] {
        let (class, lvl, moved) = fold(&untrusted, Hostile, Level::At(0));
        assert_eq!((class, lvl), (Hostile, Level::At(0)));
        assert!(moved.is_none());
    }
}

#[test]
fn the_file_gate_and_blend_ignore_a_fetched_alarm() {
    use crate::engine::pipeline::external_ids;
    use crate::engine::retention::parents;
    use cleave::types::{Facts, Rel};
    let Some(dir) = crate::env::path(crate::env::SCAN_MODELS_DIR) else {
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model");
    let mut report = AnalysisReport::new(cleave::TargetInfo::default());
    let root = cleave::FileAnalysis {
        id: 0,
        path: "auto.zip".into(),
        ..Default::default()
    };
    let dep = cleave::FileAnalysis {
        id: 1,
        path: "sdk.zip".into(),
        parent_id: Some(0),
        depth: 1,
        rel: Rel::Fetched,
        ..Default::default()
    };
    let mut child = cleave::FileAnalysis {
        id: 2,
        path: "sdk.zip!!Attach.java".into(),
        parent_id: Some(1),
        depth: 2,
        ..Default::default()
    };
    let finding = cleave::Finding {
        crit: cleave::Criticality::Hostile,
        ..Default::default()
    };
    child.findings.push(finding.clone());
    report.files = vec![root, dep, child];
    let compact = cleave::types::compact::compact_from_files(&report.files, Facts::Full);
    let external = external_ids(&compact.files, &parents(&compact.files));
    let clean = Decision {
        class: Classification::Benign,
        probability: 0.0008397244,
        threshold: 0.6,
        level: Level::Clean,
    };
    let hostile = Decision {
        class: Classification::Hostile,
        probability: 0.9999884,
        threshold: 0.7,
        level: Level::At(185),
    };
    let mut decisions = ScanDecisions {
        artifact: clean,
        dependency: None,
    };
    decisions.include(hostile, external.contains(&2));
    assert_eq!(decisions.artifact, clean);
    assert_eq!(decisions.combined(), hostile);

    let req = ClassifyRequest::new("auto.zip", std::path::Path::new(""), &model);
    let run = |typed: &AnalysisReport| {
        interpret(
            typed,
            &external,
            "sha",
            decisions,
            &req,
            Some(Box::new(|| {})),
        )
    };
    let skipped = run(&report);
    assert_eq!(skipped.gate, Some(LlmGate::NotAdmitted));
    assert!(skipped.pending.is_none() && skipped.context.is_none());

    // The same evidence inside the artifact admits the artifact on its own
    // score. A benign opinion of that artifact cannot clear the dependency.
    report.files[0].findings.push(finding);
    let pending = run(&report).pending.expect("own finding admitted");
    assert_eq!(pending.admitted.levels().fired, Level::Clean);
    assert!(!pending.ctx.contains("Attach.java"));
    let read = benign_read(Classification::Benign, clean.class, clean.level, true, true);
    assert_eq!(
        pending.decisions.interpreted("auto.zip", &model, &read),
        hostile
    );
    let cleared = ScanDecisions {
        artifact: hostile,
        dependency: Some(Decision {
            level: Level::At(200),
            ..hostile
        }),
    };
    let read = benign_read(
        Classification::Benign,
        hostile.class,
        hostile.level,
        false,
        false,
    );
    assert_eq!(
        cleared.interpreted("auto.zip", &model, &read),
        cleared.dependency.expect("still hostile")
    );
}
