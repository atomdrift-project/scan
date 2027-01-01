use super::*;
use crate::engine::juror::hostile_rules;
use cleave::types::Role;

/// Grade `raw` as `classify_report` grades a fetched dependency.
fn grade(raw: &str, label: &str, model: &Model) -> Option<(Decision, MemberEvals)> {
    grade_fully(raw, label, model).map(|g| (g.decision, g.members))
}

fn grade_fully(raw: &str, label: &str, model: &Model) -> Option<DependencyGrade> {
    let report: CompactReport = serde_json::from_str(raw).expect("dependency report parses");
    classify_dependency(&report, label, model, None).expect("not cancelled")
}

/// The former production cutoff. Tests deliberately put evidence beyond it
/// so reintroducing a prefix-only grading policy cannot pass unnoticed.
const FORMER_EMBEDDED_FILE_LIMIT: usize = 100;

/// Grading needs a real model to score against. Point SCAN_MODELS_DIR at a
/// routed bundle (`config.json` and its `general/` route) to run these;
/// without one there is nothing to exercise, so they skip rather than fail.
fn model_bundle() -> Option<std::path::PathBuf> {
    let p = crate::env::path(crate::env::SCAN_MODELS_DIR)?;
    (p.join("model.onnx").is_file() || p.join("config.json").is_file()).then_some(p)
}

/// One dependency node, plus `members` javascript members beneath it.
fn dep_report(members: usize, member_traits: &str) -> String {
    let files: Vec<serde_json::Value> = std::iter::once(serde_json::json!({
        "id": 0, "sha": "d".repeat(64), "type": "npm", "depth": 0, "size": 1,
        "path": "evil-1.0.0.tgz"
    }))
    .chain((0..members).map(|i| {
        let mut f = serde_json::json!({
            "id": i + 1, "sha": format!("{:064x}", i), "type": "javascript",
            "depth": 1, "size": 1, "path": format!("evil-1.0.0.tgz!!lib/{i}.js"),
        });
        if !member_traits.is_empty() {
            f["traits"] = serde_json::from_str(member_traits).unwrap();
        }
        f
    }))
    .collect();
    serde_json::json!({"v": "8", "files": files}).to_string()
}

/// A dependency is graded from its own report and every member receives a
/// verdict, including members beyond the former production cutoff.
#[test]
fn grades_every_dependency_member() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");

    let count = FORMER_EMBEDDED_FILE_LIMIT * 2;
    let raw = dep_report(count, "");
    let (_verdict, members) = grade(&raw, "pkg:npm/evil@1.0.0", &model)
        .expect("a well-formed dependency report must produce a verdict");
    assert_eq!(
        members.len(),
        count,
        "every dependency member must be graded"
    );
    let tail_id = u64::try_from(count).expect("test member count fits u64");
    assert!(
        members.contains_key(&tail_id),
        "the final member, beyond the former cutoff, must have a verdict"
    );
}

/// Exact regression for a large dependency closure: the security-held
/// dependency sidecar comes after hundreds of ordinary dependency nodes.
/// It must receive a verdict and become the member that elevates the parent.
#[test]
fn security_held_dependency_at_high_index_elevates_parent() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");

    // Mirrors the observed Polymarket topology: async-mutex-lock's hostile
    // registry sidecar was node 347, well beyond the former 100-node cap.
    let tail_id = 347u32;
    let files: Vec<serde_json::Value> = std::iter::once(serde_json::json!({
            "id": 0, "path": "parent.tgz", "sha": "p".repeat(64),
            "type": "npm", "size": 1, "depth": 0
        }))
        .chain((1..tail_id).map(|id| serde_json::json!({
            "id": id, "path": format!("ordinary-dependency-{id}.registry.json"),
            "sha": format!("{id:064x}"), "type": "registry", "size": 1,
            "depth": 2, "rel": "registry"
        })))
        .chain(std::iter::once(serde_json::json!({
            "id": tail_id,
            "path": "async-mutex-lock@5.3.1.registry.json",
            "sha": "a".repeat(64), "type": "registry", "size": 768,
            "depth": 2, "rel": "registry",
            // Enough corroborated evidence to clear the hostile floor arm
            // (two anchors, three severe findings, three families), so the
            // verdict does not hinge on how the model reads a registry file.
            "traits": [{
                "id": "objectives/supply-chain/impersonation/registry/publish::registry-takedown-security-hold",
                "crit": 5, "conf": 0.99,
                "desc": "Registry takedown marks package malicious"
            }, {
                "id": "objectives/command-and-control/backdoor/rat::beacon",
                "crit": 5, "conf": 0.95
            }, {
                "id": "objectives/execution/install-hook/npm::postinstall",
                "crit": 4, "conf": 0.9
            }]
        })))
        .collect();
    let report: cleave::types::CompactReport =
        serde_json::from_value(serde_json::json!({"v": "8", "files": files}))
            .expect("compact parent report");

    let needs = model.raw_needs(report.files.iter().map(|f| f.file_type.as_str()));
    let evals: MemberEvals = score_embedded_files(
        &report,
        "parent.tgz",
        needs,
        &ParsedReport::from_compact_report(&report, needs, None),
        &model,
        None,
        &HashMap::new(),
    )
    .expect("not cancelled")
    .into_iter()
    .map(|member| (member.id, member))
    .collect();

    assert_eq!(evals.len(), usize::try_from(tail_id).unwrap());
    let tail = evals
        .get(&u64::from(tail_id))
        .expect("high-index security-held dependency must be graded");
    assert_eq!(tail.classification, Classification::Hostile);
    assert_eq!(
        worst_member(evals.values()).expect("worst member").class,
        Classification::Hostile,
        "the high-index dependency must elevate its benign parent"
    );
}

/// A report that will not parse yields no verdict. The caller then uploads the
/// bytes and posts nothing, leaving hopper to grade it — rather than inventing
/// a benign that would be indistinguishable from a real evaluation.
#[test]
fn declines_to_grade_an_unparseable_report() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");
    let dep = crate::fetch::FetchedDependency {
        locator: "pkg:npm/x@1".to_string(),
        url: "https://reg.test/x-1.tgz".to_string(),
        content_sha: "d".repeat(64),
        size: 1,
        raw: "{not json".to_string(),
    };
    let graded = grade_dependencies(
        vec![dep],
        &[],
        &model,
        None,
        false,
        ::drift::Traits::Kept,
        crate::DriftMode::Off,
        None,
        crate::fetch::FetchPolicy::default(),
        &[],
    )
    .expect("not cancelled");
    assert!(
        graded[0].verdict.is_none(),
        "an unparseable report must yield no verdict",
    );
    assert!(
        graded[0].upload.is_none(),
        "an unparseable report has nothing to upload"
    );
}

/// A member the model cannot score is a gap, never a benign verdict, and a
/// cancelled pass is an error, never a table of fabricated members.
#[test]
fn cancellation_is_an_error_not_a_clean_member_table() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");
    let report: CompactReport = serde_json::from_str(&dep_report(3, "")).unwrap();
    let needs = model.raw_needs(report.files.iter().map(|f| f.file_type.as_str()));
    let cancelled = AtomicBool::new(true);
    assert!(
        score_embedded_files(
            &report,
            "d.tgz",
            needs,
            &ParsedReport::from_compact_report(&report, needs, None),
            &model,
            Some(&cancelled),
            &HashMap::new(),
        )
        .is_err()
    );
}

/// A repeat scan reuses each unchanged member's score and reports exactly what
/// the first scan did; a member whose findings changed is scored again.
#[test]
fn unchanged_members_reuse_their_scores_and_changed_ones_do_not() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");
    let hostile = r#"[{"id":"objectives/command-and-control/backdoor/rat::beacon","crit":5,"conf":0.95,"desc":"Beacons to a controller"}]"#;
    let mut report: CompactReport = serde_json::from_str(&dep_report(4, hostile)).unwrap();
    let root_sha = "5c".repeat(32);
    report.files[0].sha.clone_from(&root_sha);
    let needs = model.raw_needs(report.files.iter().map(|f| f.file_type.as_str()));
    let score = |report: &CompactReport| {
        score_embedded_files(
            report,
            "d.tgz",
            needs,
            &ParsedReport::from_compact_report(report, needs, None),
            &model,
            None,
            &HashMap::new(),
        )
        .expect("not cancelled")
    };

    let first = score(&report);
    let table = ScoreTable::open(&root_sha, &model, needs).expect("analysis cache is on");
    for file in embedded_entries(&report) {
        let key = table.key(file).expect("a compact file serializes");
        assert!(table.get(key).is_some(), "{} was not remembered", file.path);
    }
    assert_eq!(format!("{first:?}"), format!("{:?}", score(&report)));

    let changed = report.files.last_mut().expect("the report has members");
    changed.findings.clear();
    let changed = report.files.last().expect("the report has members");
    let key = table.key(changed).expect("a compact file serializes");
    assert!(
        table.get(key).is_none(),
        "a member whose findings changed must be scored again"
    );
    let rescored = score(&report);
    assert_eq!(rescored.len(), first.len());
    assert!(rescored.last().expect("scored").top_findings.is_empty());
}

/// Only compression between a file and the submitted bytes leaves it where it
/// arrived; an archive, or a fetched payload, does not.
#[test]
fn compression_is_not_a_place() {
    let found = |files: serde_json::Value| {
        let report: CompactReport =
            serde_json::from_value(serde_json::json!({"v": "8", "files": files})).expect("report");
        let mut ids: Vec<_> = only_compressed(&report).into_iter().collect();
        ids.sort_unstable();
        ids
    };
    let file = |id: u32, parent: Option<u32>, file_type: &str, rel: &str| {
        serde_json::json!({"id": id, "pid": parent, "depth": u32::from(parent.is_some()), "path": "f",
            "sha": format!("{id:064}"), "type": file_type, "size": 9, "rel": rel})
    };
    // A child may be listed before its parent, and wrappers may be stacked.
    assert_eq!(
        found(serde_json::json!([
            file(0, None, "gz", "member"),
            file(2, Some(1), "python", "member"),
            file(1, Some(0), "xz", "unpacked"),
            file(3, Some(2), "text", "member"),
            file(4, Some(0), "pe", "fetched"),
        ])),
        [1, 2]
    );
    // A compressed archive can be reported as its compression alone.
    assert!(
        found(serde_json::json!([
            file(0, None, "xz", "member"),
            file(1, Some(0), "shell", "member"),
            file(2, Some(0), "png", "member"),
        ]))
        .is_empty()
    );
    // What sits in an archive was placed there, compressed or not.
    for root in ["tar.gz", "zip"] {
        assert!(
            found(serde_json::json!([
                file(0, None, root, "member"),
                file(1, Some(0), "gz", "member"),
                file(2, Some(1), "python", "member"),
            ]))
            .is_empty()
        );
    }
}

/// A file with no severe finding is graded the same compressed as alone, or
/// more gravely: compressing it must not clear it.
#[test]
fn compressing_a_file_does_not_clear_it() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");
    for file_type in ["c", "text", "data", "pe"] {
        let inner = |id: u32, parent: Option<u32>| {
            serde_json::json!({"id": id, "pid": parent, "depth": u32::from(parent.is_some()),
                "path": "f", "sha": "7c".repeat(32), "type": file_type, "size": 4096})
        };
        let wrapper = serde_json::json!({"id": 0, "path": "f.gz", "sha": "6b".repeat(32),
            "type": "gz", "size": 900});
        let report = |files: Vec<serde_json::Value>| {
            serde_json::json!({"v": "8", "files": files}).to_string()
        };
        let (alone, _) = grade(&report(vec![inner(0, None)]), "f", &model).expect("grades");
        let (_, members) =
            grade(&report(vec![wrapper, inner(1, Some(0))]), "f.gz", &model).expect("grades");
        let member = worst_member(members.values()).expect("one member");
        assert!(
            !decision_outranks(&alone, &member),
            "{file_type}: alone={alone:?} compressed={member:?}"
        );
    }
}

/// Members elevate their container: a dependency whose members carry confident
/// hostile findings must not rank below the same dependency with clean ones.
/// Relative, not absolute — the thresholds are the model's business.
#[test]
fn severe_members_do_not_rank_below_clean_ones() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");

    let (clean, _) = grade(&dep_report(3, ""), "pkg:npm/a@1", &model).expect("clean report grades");
    let (severe, _) = grade(
        &dep_report(
            3,
            r#"[{"id":"objectives/command-and-control/backdoor::a","crit":5,"conf":1.0},
                    {"id":"objectives/exfiltration/credentials::b","crit":5,"conf":0.98}]"#,
        ),
        "pkg:npm/b@1",
        &model,
    )
    .expect("severe report grades");

    assert!(
        !decision_outranks(&clean, &severe),
        "clean members outranked hostile ones: clean={:?} severe={:?}",
        clean.class,
        severe.class,
    );
}

/// The acceptance test for the whole dependency path: what hopper stores for
/// a fetched dependency must be what it stores when the same bytes are
/// scanned directly. Every member reaches hopper with its own verdict: the
/// regression this guards is a dependency whose members were all stored
/// ungraded, because its result was built with an empty evaluation table.
#[test]
fn dependency_upload_grades_every_member() {
    let Some(dir) = model_bundle() else {
        eprintln!("skipping: no model bundle (set SCAN_MODELS_DIR)");
        return;
    };
    let model = Model::load(&dir, None, None).expect("load model bundle");

    let raw = dep_report(
        3,
        r#"[{"id":"objectives/command-and-control/backdoor::a","crit":5,"conf":1.0}]"#,
    );
    let graded = grade_fully(&raw, "pkg:npm/evil@1.0.0", &model).expect("dependency grades");
    let report: CompactReport = serde_json::from_str(&raw).unwrap();
    let kept = kept_members(&report, |id| {
        graded.members.get(&u64::from(id)).map(|m| m.classification)
    });
    let mut doc = UploadDoc::new(&UploadInputs {
        report: &report,
        root: graded.root,
        root_mods: &graded.mods,
        root_skip: &graded.skip,
        members: &graded.members,
        kept: &kept,
        listing: Members::Kept,
        listed: &[],
        records: &[],
        root_purl: None,
        level: model.active_level(),
        grid_max: model.grid_max(),
        fpr_policy: model.fpr_policy(),
        traits: None,
    })
    .expect("a dependency with files yields a document");
    doc.attach_reports(&report);
    let stamp = super::super::UploadStamp {
        at: "2026-06-28T00:00:00Z",
        model: "model-9",
        worker: None,
        ms: None,
    };
    let body = doc.encode(&"d".repeat(64), None, &stamp).expect("encodes");
    let lines: Vec<serde_json::Value> = body
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    assert_eq!(lines[0]["files"], 4, "the dependency and its three members");
    for file in &lines[1..=4] {
        assert!(file["verdict"].is_object(), "every file is graded: {file}");
        assert!(
            file["ml"].is_object(),
            "every file carries the model's reading: {file}"
        );
        assert!(
            file.get("llm").is_none(),
            "dependencies carry no interpretation"
        );
    }
    assert_eq!(
        lines[1]["verdict"]["class"],
        graded.decision.class.to_string(),
        "the dependency's line carries the verdict scan computed for it",
    );
}

/// Selection itself is exhaustive and order-independent. This pure test does
/// not need a model bundle and guards every caller of `embedded_entries`.
#[test]
fn embedded_selection_has_no_count_limit() {
    let count = FORMER_EMBEDDED_FILE_LIMIT * 3;
    let members: Vec<serde_json::Value> = (0..count)
            .map(|i| serde_json::json!({"id": i + 1, "path": format!("m{i}.js"), "sha": "m".repeat(64), "type": "javascript", "size": 1, "depth": 1}))
            .collect();
    let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({
            "v": "8",
            "files": std::iter::once(serde_json::json!({"id": 0, "path": "d.tgz", "sha": "d".repeat(64), "type": "npm", "size": 1, "depth": 0}))
                .chain(members)
                .collect::<Vec<_>>(),
        }))
        .unwrap();
    let entries: Vec<&cleave::types::CompactFile> = embedded_entries(&report).collect();
    assert_eq!(
        entries.len(),
        count,
        "every embedded node must be selected regardless of its position",
    );
    assert_eq!(
        usize::try_from(entries.last().expect("tail member").id).unwrap(),
        count
    );
}

/// A verdict adopted from the corpus is graded by the model's own
/// level rule — the one line that must never be re-implemented — and carries
/// the level onward, with no probability to fabricate.
#[test]
fn an_adopted_verdict_is_graded_by_the_model_level_rule() {
    let grid_max = 25_000;
    // Fires at a level tighter than this deploy's budget: hostile.
    let d = adopted_decision(Level::At(2), Some(25), grid_max).expect("graded");
    assert_eq!(d.class, Classification::Hostile);
    assert_eq!(d.level, Level::At(2));
    assert_eq!(d.probability, 0.0, "no model ran; nothing to report");
    // Fires only far above the budget, inside the suspicious band.
    assert_eq!(
        adopted_decision(Level::At(200), Some(25), grid_max)
            .expect("graded")
            .class,
        Classification::Suspicious
    );
    // Clean is the absence of a level, never the tightest one.
    let clean = adopted_decision(Level::Clean, Some(25), grid_max).expect("graded");
    assert_eq!(clean.class, Classification::Benign);
    assert_eq!(clean.level, Level::Clean);
    // Manual-threshold mode has no level table, so there is no honest class.
    assert!(adopted_decision(Level::At(2), None, grid_max).is_none());
}

/// The backref names a package as malicious, so it has to say what for. A
/// dependency skipped on the corpus's word has no traits in this report to
/// point at — the reason, else its worst finding, is all the evidence there
/// is.
#[test]
fn an_adopted_backref_carries_its_evidence() {
    use crate::corpus_precheck::Verdict;
    use crate::hopper::Finding;
    let finding = |id: &str, desc: &str, crit: u8| Finding {
        id: id.to_string(),
        desc: Some(desc.to_string()),
        crit,
        ..Default::default()
    };
    let verdict = |reason: Option<&str>, findings: Vec<Finding>| Verdict {
        fires_at: Level::At(2),
        reason: reason.map(String::from),
        findings,
        ..Verdict::default()
    };
    assert_eq!(
        adopted_detail(&verdict(Some("steals credentials"), Vec::new())).as_deref(),
        Some("steals credentials")
    );
    // No sentence: the strongest finding stands in, preferring its prose.
    assert_eq!(
        adopted_detail(&verdict(
            None,
            vec![
                finding("feed/osv", "cited by OSV", 4),
                finding("objectives/exfil::env", "", 5),
            ],
        ))
        .as_deref(),
        Some("objectives/exfil::env")
    );
    // Nothing to say is said as nothing, not as an empty clause.
    assert_eq!(adopted_detail(&verdict(Some("  "), Vec::new())), None);
    assert_eq!(adopted_detail(&verdict(None, Vec::new())), None);
}

fn backref(class: Classification) -> DepBackref {
    DepBackref {
        source_sha: Some("s".repeat(64)),
        source_offset: Some(42),
        source_len: 9,
        locator: "pkg:npm/zaboodle@1.49".to_string(),
        dep_sha: "d".repeat(64),
        dep_type: "javascript".to_string(),
        class,
        detail: None,
    }
}

/// `count_findings` reports the root file's own findings, bucketed by
/// criticality — with everything below notable folding into `baseline`.
#[test]
fn finding_counts_bucket_every_criticality() {
    use cleave::types::{Criticality, FindingKind};
    let mut fa = cleave::FileAnalysis {
        id: 0,
        path: "a.py".to_string(),
        file_type: "python".to_string(),
        sha256: "a".repeat(64),
        size: 10,
        ..Default::default()
    };
    for (i, crit) in [
        Criticality::Hostile,
        Criticality::Suspicious,
        Criticality::Notable,
        Criticality::Baseline,
        Criticality::Component,
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = cleave::types::Finding::new(
            format!("objectives/x/y::t{i}"),
            FindingKind::Capability,
            String::new(),
            0.9,
        );
        f.crit = crit;
        fa.findings.push(f);
    }
    let report = cleave::types::compact_from_files(&[fa], cleave::types::Facts::Full);
    assert_eq!(
        count_findings(&report),
        FindingCounts {
            hostile: 1,
            suspicious: 1,
            notable: 1,
            // Baseline and Component both fall through to `baseline`.
            baseline: 2,
        }
    );
}

/// A container, the manifest that declared the dependency, and an unrelated
/// sibling — the shape `inject_dependency_backrefs` walks.
fn compact_fixture() -> cleave::types::CompactReport {
    serde_json::from_value(serde_json::json!({"files": [
            {"id": 0, "size": 1, "type": "npm", "sha": "r".repeat(64), "path": "pkg.tgz",
             "traits": [{"id": "existing/trait", "crit": 1}]},
            {"id": 1, "size": 1, "depth": 1, "type": "json", "sha": "s".repeat(64), "path": "pkg.tgz!!package.json"},
            {"id": 2, "size": 1, "depth": 1, "type": "markdown", "sha": "o".repeat(64), "path": "pkg.tgz!!README.md"},
        ]}))
        .unwrap()
}

/// The wire form of a report, which is what the backref assertions are
/// about: hopper and its front ends read these keys.
fn wire(report: &cleave::types::CompactReport) -> serde_json::Value {
    serde_json::to_value(report).unwrap()
}

#[test]
fn declarer_gets_span_and_structured_dep() {
    let mut report = compact_fixture();
    inject_dependency_backrefs(&mut report, &[backref(Classification::Hostile)]);
    let report_json = wire(&report);

    let t = &report_json["files"][1]["traits"][0];
    assert_eq!(t["id"], "fetch/dependency-verdict");
    assert_eq!(t["crit"], 5, "hostile dependency pins at crit 5");
    assert_eq!(
        t["desc"],
        format!(
            "Malicious dependency: pkg:npm/zaboodle@1.49 | {}",
            "d".repeat(64)
        ),
        "desc stays readable in the traits tab",
    );
    assert_eq!(t["dep"]["locator"], "pkg:npm/zaboodle@1.49");
    assert_eq!(t["dep"]["sha"], "d".repeat(64));
    assert_eq!(t["dep"]["type"], "javascript");
    assert_eq!(
        t["spans"][0][0], 42,
        "declaring file cites the reference byte"
    );
    assert_eq!(
        t["spans"][0][1], 9,
        "span length survives typed-report drop"
    );
}

#[test]
fn ancestor_carries_dep_without_span_and_siblings_stay_clean() {
    let mut report = compact_fixture();
    inject_dependency_backrefs(&mut report, &[backref(Classification::Hostile)]);
    let report_json = wire(&report);

    let root_traits = report_json["files"][0]["traits"].as_array().unwrap();
    assert_eq!(root_traits.len(), 2, "rolled up alongside existing traits");
    let rt = &root_traits[1];
    assert_eq!(rt["id"], "fetch/dependency-verdict");
    assert_eq!(
        rt["dep"]["sha"],
        "d".repeat(64),
        "dep identity rolls up intact"
    );
    assert!(
        rt.get("spans").is_none(),
        "a rolled-up ancestor carries no cross-file span",
    );
    assert!(
        report_json["files"][2].get("traits").is_none(),
        "unrelated sibling is untouched",
    );
}

#[test]
fn suspicious_dependency_pins_at_crit_4() {
    let mut report = compact_fixture();
    inject_dependency_backrefs(&mut report, &[backref(Classification::Suspicious)]);
    let report_json = wire(&report);

    let t = &report_json["files"][1]["traits"][0];
    assert_eq!(t["crit"], 4);
    assert_eq!(
        t["desc"],
        format!(
            "Suspicious dependency: pkg:npm/zaboodle@1.49 | {}",
            "d".repeat(64)
        ),
    );
    assert_eq!(
        t["dep"]["type"], "javascript",
        "dep rides on suspicious too"
    );
}

/// A backref whose declaring file the report does not hold still names a
/// flagged dependency of this artifact: it lands on the root, without a span,
/// instead of vanishing.
#[test]
fn unplaceable_backref_pins_to_the_root() {
    let mut report = compact_fixture();
    let mut b = backref(Classification::Hostile);
    b.source_sha = None;
    let mut elsewhere = backref(Classification::Suspicious);
    elsewhere.source_sha = Some("x".repeat(64));
    inject_dependency_backrefs(&mut report, &[b, elsewhere]);
    let report_json = wire(&report);

    let root_traits = report_json["files"][0]["traits"].as_array().unwrap();
    assert_eq!(root_traits.len(), 3, "both land beside the existing trait");
    for t in &root_traits[1..] {
        assert_eq!(t["id"], "fetch/dependency-verdict");
        assert!(t.get("spans").is_none(), "no declaring byte to cite");
    }
    assert!(report_json["files"][1].get("traits").is_none());
}

#[test]
fn url_locator_flows_through_verbatim() {
    let mut report = compact_fixture();
    let mut b = backref(Classification::Hostile);
    b.locator = "http://x.y.z/x.exe".to_string();
    b.dep_type = "pe".to_string();
    inject_dependency_backrefs(&mut report, &[b]);
    let report_json = wire(&report);

    let t = &report_json["files"][1]["traits"][0];
    assert_eq!(t["dep"]["locator"], "http://x.y.z/x.exe");
    assert_eq!(t["dep"]["type"], "pe");
}

fn file(id: u32, path: &str, ftype: &str, sha: &str, parent: Option<u32>) -> FileAnalysis {
    FileAnalysis {
        id,
        path: path.into(),
        file_type: ftype.into(),
        sha256: sha.into(),
        size: 10,
        parent_id: parent,
        ..Default::default()
    }
}

#[test]
fn flags_orphan_sidecar() {
    // A sidecar with no `pid` describes nothing — the one thing invariant 3
    // rejects. The ordinary parent/member pair around it stays clean.
    let mut orphan = file(2, "reg", "registry", "s2", None);
    orphan.role = Role::Sidecar;
    let report = cleave::types::compact::compact_from_files(
        &[
            file(0, "a.tar", "tar", "s0", None),
            file(1, "a.tar!!x.py", "python", "s1", Some(0)),
            orphan,
        ],
        Facts::Full,
    );
    let integ = validate_report_references("test", &report);
    assert_eq!(integ.orphan_sidecars, 1, "orphan sidecar");
    assert_eq!(integ.dangling_refs, 0, "no dangling refs");
}

#[test]
fn clean_report_has_zero_integrity_counts() {
    // A sidecar that correctly names its parent is fine.
    let mut sidecar = file(1, "reg", "registry", "s1", Some(0));
    sidecar.role = Role::Sidecar;
    let report = cleave::types::compact::compact_from_files(
        &[file(0, "a.tar", "tar", "s0", None), sidecar],
        Facts::Full,
    );
    let integ = validate_report_references("test", &report);
    assert_eq!(integ, super::ReportIntegrity::default());
}

/// The hostile rules a review must answer to are counted from the compact
/// report, which every output format keeps: one rule on two members is one
/// rule, and lesser findings do not count.
#[test]
fn hostile_rules_count_distinct_hostile_ids_in_the_compact_report() {
    let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({"files": [
        {"id": 0, "size": 1, "type": "npm", "sha": "r".repeat(64), "path": "pkg.tgz",
         "traits": [{"id": "objectives/a::x", "crit": 5}, {"id": "anti-static/b", "crit": 4}]},
        {"id": 1, "size": 1, "depth": 1, "type": "js", "sha": "s".repeat(64), "path": "pkg.tgz!!a.js",
         "traits": [{"id": "objectives/a::x", "crit": 5}, {"id": "objectives/c::y", "crit": 5}]},
    ]}))
    .unwrap();
    assert_eq!(hostile_rules(&report), 2);
}

/// A member the model fails on stays in the verdict, unanalyzed rather than
/// clean, and marked so the result is not settled.
#[test]
fn a_member_the_model_fails_on_is_unanalyzed_and_owed() {
    let (decision, scores, skipped) = unscored_reading();
    assert_eq!(decision.level, Level::Manual);
    assert!(scores.is_empty());
    assert!(skipped.iter().any(|s| s.reason == MODEL_FAILED));
    assert!(!any_unscored(&MemberEvals::new()));
}

/// Top findings are ranked, not taken in report order: a hostile finding
/// listed fourth still leads, and a rule's siblings count once.
#[test]
fn top_findings_are_ranked_and_one_per_rule() {
    let finding = |id: &str, crit: u8| cleave::types::CompactTrait {
        id: id.to_owned(),
        criticality: crit,
        ..cleave::types::CompactTrait::default()
    };
    let findings = [
        finding("anti-static/a::x", 4),
        finding("anti-static/a::y", 4),
        finding("anti-static/b::x", 4),
        finding("objectives/c2::beacon", 5),
        finding("anti-static/d::x", 3),
    ];
    let ids: Vec<&str> = ranked_findings(&findings, Criticality::Suspicious, 3)
        .into_iter()
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "objectives/c2::beacon",
            "anti-static/a::x",
            "anti-static/b::x"
        ]
    );
}

#[test]
fn cli_response_fpr_regrades_only_measured_evidence() {
    let measured = Decision {
        class: Classification::Hostile,
        probability: 0.9,
        threshold: 0.8,
        level: Level::At(1000),
    };
    assert_eq!(
        response_class(measured, false, 0, 25000),
        Classification::Benign
    );
    assert_eq!(
        response_class(measured, false, 100, 25000),
        Classification::Suspicious
    );
    assert_eq!(
        response_class(measured, false, 3000, 25000),
        Classification::Hostile
    );
    assert_eq!(
        response_class(measured, true, 0, 25000),
        Classification::Hostile
    );
    assert_eq!(measured.class, Classification::Hostile);
}

#[test]
fn drift_trait_test_caps_root_and_member_features_and_regenerates_the_formula() -> Result<()> {
    use cleave::types::compact::CompactTrait;
    let document = serde_json::json!({"version":9,"files":[
        {"id":0,"path":"example.tar","sha":"ab","size":64,"type":"tar","depth":0,"mol":"stale"},
        {"id":1,"path":"example.tar!!member.js","sha":"cd","size":64,"type":"javascript","depth":1,"mol":"stale"}
    ]});
    let mut report: CompactReport = serde_json::from_value(document)?;
    let id = "micro-behaviors/process/create/exec::fixture";
    for file in &mut report.files {
        file.findings.extend([
            CompactTrait {
                id: id.to_owned(),
                criticality: Criticality::Hostile.rank(),
                confidence: 0.95,
                ..Default::default()
            },
            CompactTrait {
                id: "metadata/base::fixture".to_owned(),
                criticality: Criticality::Baseline.rank(),
                confidence: 0.95,
                ..Default::default()
            },
        ]);
    }
    let mut expected = AnalysisReport::new(cleave::TargetInfo::default());
    expected.findings.push(cleave::Finding {
        id: id.into(),
        crit: Criticality::Notable,
        conf: 0.95,
        ..Default::default()
    });
    let formula = cleave::formula_from_report(&expected);
    assert!(!formula.is_empty());
    apply_drift_trait_test(&mut report, ::drift::Traits::Downgraded);
    for file in &report.files {
        assert_eq!(file.formula.as_deref(), Some(formula.as_str()));
        assert_eq!(file.findings[0].criticality, Criticality::Notable.rank());
        assert_eq!(file.findings[1].criticality, Criticality::Baseline.rank());
    }
    Ok(())
}
