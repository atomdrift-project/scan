use super::*;

fn grade(line: &str) -> Option<char> {
    split_annotation(line).map(|(_, _, sev, _)| sev)
}

#[test]
fn annotation_parser_recognizes_findings_not_source_comments() {
    // Annotations with a location, without one, and at every marker parse to
    // their severity letter…
    assert_eq!(grade("// N 22:21 fetch() API call"), Some('N'));
    assert_eq!(
        grade("// H Anomalous package hides exfiltration"),
        Some('H')
    );
    assert_eq!(grade("  # S 2:2 suspicious thing"), Some('S'));
    assert_eq!(grade("-- B"), Some('B'));
    // …while real source comments that superficially resemble the shape do
    // not (lower-case word, no space after a capital, prose after a colon).
    assert_eq!(grade("// Suspicious behavior handled here"), None);
    assert_eq!(grade("# Note: N is the count"), None);
    assert_eq!(grade("-- hostile is a variable"), None);
    assert_eq!(grade("code();"), None);
}

use crate::engine::MemberEvals;
use crate::engine::pipeline::root_needs_registry_graft;

/// The LLM render with default tuning, for a local (unfetched) root.
fn interpret(
    label: &str,
    sha256: &str,
    registry: Option<&RegistryProvenance>,
    edges: &[FetchRecord],
    deps: &[DepResult],
    registries: &[DependencyRegistry],
    report: &AnalysisReport,
) -> String {
    let primary = Primary {
        label,
        sha256,
        fetch: None,
        registry,
    };
    let fetched = Fetched {
        edges,
        deps,
        registries,
    };
    render_interpret_context(&primary, fetched, report, &ReportIndex::new(report))
}

/// The dependency appendix, with nothing fetched from a registry.
fn appendix(edges: &[FetchRecord], deps: &[DepResult], report: &AnalysisReport) -> Option<String> {
    let fetched = Fetched {
        edges,
        deps,
        registries: &[],
    };
    render_dependency_context(fetched, report, &ReportIndex::new(report))
}

#[test]
fn recategorizing_an_annotation_survives_multibyte_descriptions() {
    // A description opening with a multi-byte character must not split the
    // severity off at a computed byte index that lands inside the character.
    let line = "  // H über-loader resolves imports (objectives/anti-static/obfuscation/string::x)";
    assert_eq!(
        recategorize_annotation(line).as_deref(),
        Some("  // anti-static/obfuscation — über-loader resolves imports"),
    );
    // Multi-byte content anywhere else is fine too, and a whole render of it
    // must not panic: beside source the description goes, over bytes it stays.
    let render = "== PRIMARY x ==\n# S 4:2 naïve café résumé (micro-behaviors/data/encode::y)\n  körper\n# S @16 naïve café résumé (micro-behaviors/data/encode::y)\n  00000010  6b c3 b6\n";
    assert_eq!(
        recategorize_annotations(render),
        "== PRIMARY x ==\n# 4 data/encode\n  körper\n# @16 data/encode — naïve café résumé\n  00000010  6b c3 b6\n",
    );
    // `well-known/` keeps its full depth: the family name is the finding.
    assert_eq!(
            recategorize_annotation(
                "// S Owhit new-tab wallpaper extension identity (well-known/unwanted/newtab-wallpaper-adware/owhit::identity)"
            )
            .as_deref(),
            Some("// unwanted/newtab-wallpaper-adware/owhit — Owhit new-tab wallpaper extension identity"),
        );
    // ...while an objectives/ path is still cut to two, so a technique
    // taxonomy does not turn into a wall of near-identical labels.
    assert_eq!(
        trait_category("objectives/evasion/process/injection/hollowing::x"),
        "evasion/process"
    );
    assert_eq!(
        trait_category("well-known/malware/dropper/nemucod/obfuscation::y"),
        "malware/dropper/nemucod/obfuscation"
    );

    // Non-annotation lines pass through untouched.
    assert_eq!(recategorize_annotation("  let x = 1;"), None);
    assert_eq!(recategorize_annotation("# H no trait id here"), None);
}

#[test]
fn recategorizing_covers_every_annotation_the_render_can_emit() {
    // `interpret::parse_annotation` decides what *is* an annotation, over the
    // marker set `// -- #` and the grades `HSNBCF`. Anything it admits and
    // this does not reaches the grader with its grade letter intact — the one
    // thing presenting observations instead of verdicts exists to prevent.
    assert_eq!(
        recategorize_annotation(
            "-- C .NET set_Item reference (micro-behaviors/data/manipulation::setter)"
        )
        .as_deref(),
        Some("-- data/manipulation — .NET set_Item reference"),
    );
    assert_eq!(
        recategorize_annotation("// F 9:1 packed section (metadata/binary/packer::upx)").as_deref(),
        // The line survives ahead of the category — it locates the finding
        // rather than grading it. The column and the description do not: the
        // source row under the annotation shows both.
        Some("// 9 binary/packer"),
    );
    // Over raw bytes there is no readable row, so the description stays. A
    // packed dropper graded suspicious on categories alone (2026-11-27).
    assert_eq!(
        recategorize_annotation("// F @4096 packed section (metadata/binary/packer::upx)")
            .as_deref(),
        Some("// @4096 binary/packer — packed section"),
    );
    // A third-party signature has no prose and no parenthesized id: the path
    // *is* the body. Left alone, `// H Detects Quasar RAT (third_party/…)`
    // and its bare cousin were the loudest grades still leaking through.
    assert_eq!(
        recategorize_annotation("// H third_party/elastic/Linux_Trojan_Ladvix/linux/trojan/ladvix")
            .as_deref(),
        Some("// elastic/Linux_Trojan_Ladvix"),
    );
    assert_eq!(
        recategorize_annotation("// H Detects Quasar RAT (third_party/SigBase/Quasar/RAT)")
            .as_deref(),
        Some("// SigBase/Quasar — Detects Quasar RAT"),
    );
    // A parenthetical that is prose, not a trait id, still leaves the line be.
    assert_eq!(
        recategorize_annotation("# S writes a file (see below)"),
        None
    );
}

fn decision(level: u16, probability: f32) -> Decision {
    Decision {
        class: Classification::Hostile,
        probability,
        threshold: 0.5,
        level: Level::At(level),
    }
}

fn clean(probability: f32) -> Decision {
    Decision {
        level: Level::Clean,
        ..decision(0, probability)
    }
}

/// The whole point of the ordering: `level` is a false-positive budget, so
/// the dependency that fires at the *strictest* budget is the riskiest.
#[test]
fn lower_level_outranks_higher_level() {
    assert!(
        dep_subject_risk(Some(decision(0, 0.99)), false)
            > dep_subject_risk(Some(decision(3000, 0.99)), false)
    );
}

#[test]
fn probability_breaks_ties_within_a_level() {
    assert!(
        dep_subject_risk(Some(decision(25, 0.97)), false)
            > dep_subject_risk(Some(decision(25, 0.96)), false)
    );
}

/// A clean level never fires, so a graded-clean dependency must rank below
/// an ungraded one carrying a suspicious-or-worse member trait.
#[test]
fn clean_verdict_ranks_below_a_severe_finding() {
    assert!(dep_subject_risk(None, true) > dep_subject_risk(Some(clean(0.01)), false));
}

/// Registry-provenance-only subjects have no risk signal at all.
#[test]
fn ungraded_and_unremarkable_ranks_last() {
    assert!(dep_subject_risk(Some(clean(0.01)), false) > dep_subject_risk(None, false));
    assert!(dep_subject_risk(None, true) > dep_subject_risk(None, false));
}

fn empty_report() -> cleave::AnalysisReport {
    serde_json::from_value(serde_json::json!({"version": "3"})).unwrap()
}

/// A capability finding at a chosen criticality — the only shape these
/// rendering tests need.
fn finding(id: &str, desc: &str, crit: cleave::Criticality) -> cleave::Finding {
    let mut f = cleave::Finding::new(
        id.to_string(),
        cleave::types::FindingKind::Capability,
        desc.to_string(),
        cleave::Finding::default().conf,
    );
    f.crit = crit;
    f
}

/// `fa` with a one-line code window under each finding, as capture leaves a
/// real file: the LLM view draws annotations only beside code, so a fixture
/// without windows renders nothing.
fn windowed(mut fa: cleave::FileAnalysis) -> cleave::FileAnalysis {
    for (i, f) in fa.findings.iter_mut().enumerate() {
        let loc = i as u64 * 64;
        f.evidence = vec![cleave::types::Evidence::new("string", "", "call").with_offset(loc)];
        fa.context.push(cleave::types::ContextLine {
            loc,
            line: Some(i as u64 + 1),
            col: Some(1),
            data: format!("call_{i}()\n").into_bytes(),
        });
    }
    fa
}

/// Members with nothing suspicious to say go first. A suspicious member
/// outranks them, and it is dropped only once nothing weaker is left and the
/// render is still over budget. A dropped container takes its nested members
/// with it. The root stays.
#[test]
fn interpret_render_budget_drops_weakest_members_first() {
    use cleave::types::{Criticality, FindingKind};

    let mut files = Vec::new();
    for (id, depth, parent, crit, n) in [
        (0u32, 0u32, None, Criticality::Notable, 1usize),
        (1, 1, Some(0), Criticality::Suspicious, 1),
        (2, 1, Some(0), Criticality::Notable, 3),
        (4, 1, Some(0), Criticality::Notable, 1),
        (5, 2, Some(4), Criticality::Notable, 4),
    ] {
        let mut fa = cleave::FileAnalysis {
            id,
            path: format!("m{id}.py"),
            file_type: "python".to_string(),
            sha256: format!("{id:064}"),
            size: 100,
            depth,
            parent_id: parent,
            ..Default::default()
        };
        for i in 0..n {
            // One id per finding: the render keeps a trait id once across
            // the whole report, so repeats would empty the members.
            let mut f = cleave::types::Finding::new(
                format!("objectives/execution/shell::m{id}f{i}"),
                FindingKind::Capability,
                format!(
                    "finding {i} on member {id}, padded so the render has weight {}",
                    "x".repeat(64)
                ),
                0.9,
            );
            f.crit = crit;
            fa.findings.push(f);
        }
        files.push(windowed(fa));
    }
    let mut report = empty_report();
    report.files = files;

    let full = budget_primary_context(&mut report.clone(), usize::MAX);
    assert_eq!(full.members_omitted, 0, "an unlimited budget drops nothing");
    // Five files: the most the LLM view renders, so the budget, not the
    // file cap, decides what goes.
    for id in [0, 1, 2, 4, 5] {
        assert!(
            full.text.contains(&format!("m{id}.py")),
            "uncapped render lists m{id}:\n{}",
            full.text
        );
    }

    // A budget nobody can meet keeps the root and sheds every member. The
    // suspicious member outranks the notables, and it still goes: the
    // alternative is a prompt the endpoint refuses whole.
    let tight = budget_primary_context(&mut report.clone(), 1);
    assert!(
        tight.text.contains("m0.py"),
        "root survives: {}",
        tight.text
    );
    assert!(
        !tight.text.contains("m1.py"),
        "suspicious member yields once nothing weaker is left: {}",
        tight.text
    );
    assert_eq!(
        tight.members_omitted, 4,
        "every member went: {}",
        tight.text
    );

    // Just over the line: the member with the least to say (one notable
    // finding) goes first, and its nested child goes with it even though
    // the child alone, with four findings, would have outranked m2.
    // The suspicious member is a stronger rank and stays.
    let over = full.text.len() - 1;
    let capped = budget_primary_context(&mut report, over);
    assert!(capped.text.len() <= over, "{} > {over}", capped.text.len());
    assert!(
        !capped.text.contains("m4.py"),
        "weakest member dropped first: {}",
        capped.text
    );
    assert!(
        !capped.text.contains("m5.py"),
        "nested member follows its container: {}",
        capped.text
    );
    assert!(
        capped.text.contains("m1.py"),
        "suspicious member outranks notables: {}",
        capped.text
    );
    assert!(
        capped.text.contains("m2.py"),
        "notable member kept: {}",
        capped.text
    );
    assert_eq!(capped.members_omitted, 2);
}

/// Once every non-suspicious member is gone, the weakest suspicious member
/// goes and the hostile one stays. That is the smallest relevant prompt: the
/// evidence that changes a grade, not every suspicious file.
#[test]
fn interpret_render_budget_keeps_the_strongest_suspicious_member() {
    let mut report = empty_report();
    let mut root = cleave::FileAnalysis {
        id: 0,
        path: "root.py".to_string(),
        file_type: "python".to_string(),
        sha256: format!("{:064}", 0),
        size: 100,
        ..cleave::FileAnalysis::default()
    };
    root.findings.push(finding(
        "meta/root::note",
        "root note",
        cleave::Criticality::Notable,
    ));
    let mut hostile = cleave::FileAnalysis {
        id: 1,
        path: "keep-hostile.py".to_string(),
        file_type: "python".to_string(),
        sha256: format!("{:064}", 1),
        size: 100,
        depth: 1,
        parent_id: Some(0),
        ..cleave::FileAnalysis::default()
    };
    hostile.findings.push(finding(
        "objectives/keep::hostile",
        "KEEP_HOSTILE",
        cleave::Criticality::Hostile,
    ));
    let mut suspicious = cleave::FileAnalysis {
        id: 2,
        path: "drop-suspicious.py".to_string(),
        file_type: "python".to_string(),
        sha256: format!("{:064}", 2),
        size: 100,
        depth: 1,
        parent_id: Some(0),
        ..cleave::FileAnalysis::default()
    };
    suspicious.findings.push(finding(
        "objectives/drop::suspicious",
        &format!("DROP_SUSPICIOUS {}", "x".repeat(8_000)),
        cleave::Criticality::Suspicious,
    ));
    report.files = vec![windowed(root), windowed(hostile), windowed(suspicious)];

    let mut kept = report.clone();
    kept.files.retain(|f| f.id != 2);
    let fit = budget_primary_context(&mut kept, usize::MAX);
    let capped = budget_primary_context(&mut report, fit.text.len());
    assert!(
        capped.text.len() <= fit.text.len(),
        "{} > {}",
        capped.text.len(),
        fit.text.len()
    );
    assert!(
        capped.text.contains("KEEP_HOSTILE"),
        "hostile member stays: {}",
        capped.text
    );
    assert!(
        !capped.text.contains("DROP_SUSPICIOUS"),
        "weaker suspicious member goes: {}",
        capped.text
    );
}

/// A single file has no member to drop. Its weakest findings go, and the
/// strongest stays, so one huge source file cannot become the whole prompt.
#[test]
fn interpret_render_budget_trims_findings_on_the_root() {
    let mut file = cleave::FileAnalysis {
        id: 0,
        path: "big.py".to_string(),
        file_type: "python".to_string(),
        sha256: "b".repeat(64),
        size: 100,
        ..cleave::FileAnalysis::default()
    };
    file.findings.push(finding(
        "objectives/keep::best",
        "KEEP_BEST",
        cleave::Criticality::Hostile,
    ));
    file.findings.last_mut().unwrap().conf = 0.99;
    for i in 0..40 {
        let mut weak = finding(
            &format!("objectives/noise::n{i}"),
            &format!("NOISE_{i} {}", "y".repeat(500)),
            cleave::Criticality::Suspicious,
        );
        weak.conf = 0.1;
        file.findings.push(weak);
    }
    let mut report = empty_report();
    report.files = vec![windowed(file)];
    let capped = budget_primary_context(&mut report, 2_000);
    assert!(
        capped.text.len() <= 2_000,
        "root trimmed to the budget, len {}",
        capped.text.len()
    );
    assert!(
        capped.text.contains("KEEP_BEST"),
        "strongest finding stays: {}",
        capped.text
    );
    assert!(capped.findings_omitted > 0, "weaker findings were the trim");
}

/// A fetched dependency is the same kind of prompt as the primary. A package
/// of suspicious members must be trimmed into the shared budget rather than
/// appended whole — that is the 2 MB call the endpoint refuses.
#[test]
fn interpret_render_budgets_a_fat_dependency() {
    let mut root = cleave::FileAnalysis {
        id: 0,
        path: "root.tgz".to_string(),
        sha256: "r".repeat(64),
        ..cleave::FileAnalysis::default()
    };
    root.findings.push(finding(
        "root/notable",
        "primary package finding",
        cleave::Criticality::Notable,
    ));
    let dep = cleave::FileAnalysis {
        id: 1,
        parent_id: Some(0),
        depth: 1,
        rel: cleave::types::Rel::Fetched,
        path: "dep.tgz".to_string(),
        sha256: "d".repeat(64),
        ..cleave::FileAnalysis::default()
    };
    // The dependency's hostile evidence sits in a member, as real evidence
    // does: the package archive itself is a container, which the LLM view
    // never spends a slot on. Only the graft root carries `Rel::Fetched`;
    // its members are ordinary, so they belong to the dependency's subject.
    let mut hit = cleave::FileAnalysis {
        id: 2,
        parent_id: Some(1),
        depth: 2,
        path: "dep.tgz!!index.js".to_string(),
        file_type: "javascript".to_string(),
        sha256: "h".repeat(64),
        size: 100,
        score: 100,
        ..cleave::FileAnalysis::default()
    };
    hit.findings.push(finding(
        "dep/hostile",
        "DEP_MEMBER_HIT",
        cleave::Criticality::Hostile,
    ));
    let mut files = vec![windowed(root), dep, windowed(hit)];
    for i in 0..30 {
        let mut member = cleave::FileAnalysis {
            id: 10 + i,
            parent_id: Some(1),
            depth: 2,
            path: format!("dep.tgz!!m{i}.py"),
            file_type: "python".to_string(),
            sha256: format!("{:064x}", i + 3),
            size: 100,
            ..cleave::FileAnalysis::default()
        };
        member.findings.push(finding(
            &format!("objectives/member::m{i}"),
            &format!("MEMBER_{i} {}", "z".repeat(8_000)),
            cleave::Criticality::Suspicious,
        ));
        files.push(windowed(member));
    }
    let mut report = empty_report();
    report.files = files;
    let edge: fletch::fetch::FetchRecord = serde_json::from_value(serde_json::json!({
        "source_sha256": "r".repeat(64),
        "kind": "dependency",
        "locator": "pkg:test/fat@1",
        "content_sha256": "d".repeat(64),
        "fetched_at": 1,
        "served": "network",
        "outcome": "ok",
    }))
    .unwrap();
    let deps = vec![DepResult {
        sha256: "d".repeat(64),
        locator: "pkg:test/fat@1".to_string(),
        url: "https://example.test/fat.tgz".to_string(),
        size: 0,
        provenance: None,
        verdict: Some(Decision {
            class: Classification::Hostile,
            probability: 0.97,
            threshold: 0.5,
            level: Level::Manual,
        }),
        members: MemberEvals::new(),
        upload: None,
    }];
    let ctx = interpret(
        "root.tgz",
        &"r".repeat(64),
        None,
        &[edge],
        &deps,
        &[],
        &report,
    );
    assert!(
        ctx.len() <= INTERPRET_PROMPT_BUDGET_BYTES,
        "prompt {} exceeds {}",
        ctx.len(),
        INTERPRET_PROMPT_BUDGET_BYTES
    );
    assert!(
        ctx.contains("DEP_MEMBER_HIT"),
        "the dependency's own hit stays: {ctx}"
    );
}

/// A report shaped like a real fetched-dependency scan: the sample's
/// manifest declared a reference, and the fetched payload was grafted
/// under a synthetic path with a member of its own.
fn dep_render_fixture() -> (
    Vec<fletch::fetch::FetchRecord>,
    Vec<DepResult>,
    cleave::AnalysisReport,
) {
    let mk_file = |sha: &str, path: &str, findings: Vec<cleave::Finding>| cleave::FileAnalysis {
        sha256: sha.to_string(),
        path: path.to_string(),
        findings,
        ..cleave::FileAnalysis::default()
    };
    let mut report = empty_report();
    report.files = vec![
        mk_file("r".repeat(64).as_str(), "pkg.src.tar.gz", vec![]),
        mk_file("s".repeat(64).as_str(), "pkg.src.tar.gz!!.SRCINFO", vec![]),
        mk_file(
            "d".repeat(64).as_str(),
            "d420381f-dep",
            vec![finding(
                "objectives/persistence/x::implant",
                "drops an implant",
                cleave::Criticality::Hostile,
            )],
        ),
        mk_file(
            "m".repeat(64).as_str(),
            "d420381f-dep!!configure",
            vec![
                finding(
                    "micro-behaviors/net/y::beacon",
                    "beacons out",
                    cleave::Criticality::Suspicious,
                ),
                finding(
                    "meta/z::noise",
                    "notable only",
                    cleave::Criticality::Notable,
                ),
            ],
        ),
    ];
    let edge: fletch::fetch::FetchRecord = serde_json::from_value(serde_json::json!({
        "source_sha256": "s".repeat(64),
        "source_offset": 132,
        "kind": "dependency",
        "locator": "https://example.com/dep-1.0.tar.gz",
        "content_sha256": "d".repeat(64),
        "fetched_at": 1,
        "served": "network",
        "outcome": "ok",
    }))
    .unwrap();
    // The graded dependency, as classify_dependency produced it — the same
    // results the upload path posts, so the render and the record cannot
    // disagree.
    let deps = vec![DepResult {
        sha256: "d".repeat(64),
        locator: "https://example.com/dep-1.0.tar.gz".to_string(),
        url: "https://example.com/dep-1.0.tar.gz".to_string(),
        size: 0,
        provenance: None,
        verdict: Some(Decision {
            class: Classification::Hostile,
            probability: 0.97,
            threshold: 0.5,
            level: Level::Manual,
        }),
        members: MemberEvals::new(),
        upload: None,
    }];
    (vec![edge], deps, report)
}

/// The appendix names the locator, the declaring file + reference kind +
/// byte offset, the fetched bytes' classification, and the dependency's
/// suspicious+ findings in the `# SEV` annotation grammar — while notable
/// findings and the sample's own files stay out of it.
#[test]
fn dependency_context_names_locator_reference_and_elevated_findings() {
    let (edges, deps, report) = dep_render_fixture();
    let ctx = appendix(&edges, &deps, &report).unwrap();
    for want in [
        "== FETCHED DEPENDENCIES ==",
        "dependency: https://example.com/dep-1.0.tar.gz",
        "referenced: declared as a dependency in pkg.src.tar.gz!!.SRCINFO @ byte 132",
        "analyzed above as: d420381f-dep",
        "classification: hostile (p=0.97)",
        "# H objectives/persistence/x::implant — drops an implant [d420381f-dep]",
        "# S micro-behaviors/net/y::beacon — beacons out [d420381f-dep!!configure]",
    ] {
        assert!(ctx.contains(want), "missing {want:?} in:\n{ctx}");
    }
    assert!(
        !ctx.contains("meta/z::noise"),
        "notable findings must stay out of the appendix:\n{ctx}"
    );
    // The interpret gate must see the appendix's elevated markers.
    assert!(
        crate::interpret::sanitize_context(&ctx)
            .lines()
            .any(|l| l.trim_start().starts_with("# H "))
    );
}

/// A dependency scan could not grade says so, rather than printing nothing.
/// The render and the uploaded record share one source for the verdict, so
/// the only way to omit one is for there genuinely not to be one. Reading it
/// from the parent's embedded pass instead, which is bounded by the parent's
/// budget, would let a dependency that pass never reached silently lose its
/// classification line and read as unremarkable.
#[test]
fn dependency_context_says_when_a_dependency_was_not_graded() {
    let (edges, mut deps, report) = dep_render_fixture();
    deps[0].verdict = None;
    let ctx = appendix(&edges, &deps, &report).unwrap();
    assert!(
        ctx.contains("classification: not evaluated"),
        "an ungraded dependency must be named as such, got: {ctx:?}",
    );
}

/// No landed fetches → no appendix; an edge whose fetch failed (no
/// content sha) contributes nothing.
#[test]
fn dependency_context_absent_without_landed_fetches() {
    let (mut edges, deps, report) = dep_render_fixture();
    assert!(appendix(&[], &deps, &report).is_none());
    edges[0].content_sha256 = None;
    assert!(appendix(&edges, &deps, &report).is_none());
}

/// A root that fetched one hostile dependency, with its edge, its verdict,
/// and the registry record grafted beside it.
fn provenance_fixture() -> (
    cleave::AnalysisReport,
    Vec<fletch::fetch::FetchRecord>,
    Vec<DepResult>,
    Vec<crate::fetch::DependencyRegistry>,
) {
    let mut root = cleave::FileAnalysis {
        id: 0,
        path: "root.tgz".to_string(),
        sha256: "r".repeat(64),
        ..cleave::FileAnalysis::default()
    };
    root.findings.push(finding(
        "root/notable",
        "primary package finding",
        cleave::Criticality::Notable,
    ));
    let mut dep = cleave::FileAnalysis {
        id: 1,
        parent_id: Some(0),
        depth: 1,
        rel: cleave::types::Rel::Fetched,
        path: "dep.tgz".to_string(),
        sha256: "d".repeat(64),
        ..cleave::FileAnalysis::default()
    };
    dep.findings.push(finding(
        "dep/hostile",
        "dependency package finding",
        cleave::Criticality::Hostile,
    ));
    let mut registry_file = cleave::FileAnalysis {
        id: 2,
        parent_id: Some(0),
        depth: 1,
        rel: cleave::types::Rel::Registry,
        role: cleave::types::Role::Sidecar,
        path: "dep@1.registry.json".to_string(),
        sha256: "g".repeat(64),
        ..cleave::FileAnalysis::default()
    };
    registry_file.findings.push(finding(
        "registry/new",
        "new package",
        cleave::Criticality::Notable,
    ));
    let mut report = empty_report();
    report.files = vec![windowed(root), windowed(dep), registry_file];
    let edge: fletch::fetch::FetchRecord = serde_json::from_value(serde_json::json!({
        "source_sha256": "r".repeat(64),
        "kind": "dependency",
        "locator": "pkg:test/dep@1",
        "resolved_url": "https://example.test/dep.tgz",
        "content_sha256": "d".repeat(64),
        "fetched_at": 1,
        "served": "cache",
        "outcome": "ok",
    }))
    .unwrap();
    let deps = vec![DepResult {
        sha256: "d".repeat(64),
        locator: "pkg:test/dep@1".to_string(),
        url: "https://example.test/dep.tgz".to_string(),
        size: 0,
        provenance: None,
        verdict: Some(Decision {
            class: Classification::Hostile,
            probability: 0.97,
            threshold: 0.5,
            level: Level::Manual,
        }),
        members: MemberEvals::new(),
        upload: None,
    }];
    let registries = vec![crate::fetch::DependencyRegistry {
        locator: "pkg:test/dep@1".to_string(),
        provenance: crate::provenance::RegistryProvenance::from_record_sources(
            crate::test_registry("test", "dep", "1"),
            &[fletch::fetch::RecordedSource {
                url: "https://registry.example/dep".to_string(),
                status: 200,
                content_type: Some("application/json".to_string()),
                size: 31,
                bytes: Some(br#"{"provider_only":{"kept":true}}"#.to_vec()),
            }],
        ),
        file_id: 2,
        artifact_skip: None,
    }];
    let edges = vec![edge];
    (report, edges, deps, registries)
}

#[test]
fn interpret_context_puts_provenance_before_each_packages_traits() {
    let (report, edges, deps, registries) = provenance_fixture();

    let ctx = interpret(
        "root.tgz",
        &"r".repeat(64),
        None,
        &edges,
        &deps,
        &registries,
        &report,
    );
    // The local root has no fetch record or registry identity, so its block
    // opens straight into its findings; the dependency's provenance leads its.
    let primary_trait = ctx.find("primary package finding").unwrap();
    let dep_header = ctx.find("== DEP pkg:test/dep@1").unwrap();
    let dep_provenance = ctx.get(dep_header..).unwrap().find("provenance=").unwrap() + dep_header;
    let dep_trait = ctx.find("dependency package finding").unwrap();
    assert!(
        !ctx.get(..primary_trait).unwrap().contains("provenance="),
        "{ctx}"
    );
    assert!(primary_trait < dep_header);
    assert!(dep_provenance < dep_trait);
    assert_eq!(ctx.matches("dependency package finding").count(), 1);
    // The record is projected for the grader: identity plus whichever
    // credibility signals the registry supplied, not the full normalized
    // record (see `project_registry_record`) — and never the provider
    // document behind it.
    assert!(
        ctx.contains(r#""record":{"package":"test/dep@1"}"#),
        "{ctx}"
    );
    assert!(
        !ctx.contains("provider_only") && !ctx.contains(r#""raw""#),
        "provider documents must not reach the grader: {ctx}"
    );
    assert!(ctx.contains(r#""source_path":"root.tgz""#));
    assert!(
        !ctx.contains(":null"),
        "sparse records must omit nulls: {ctx}"
    );
}

/// What the terminal nests under a card for `fetched`: each dependency's
/// own card, as plain text.
fn dependency_text(fetched: Fetched<'_>, report: &cleave::AnalysisReport, cleared: bool) -> String {
    let _plain = crate::output::PlainOutput::new();
    let index = ReportIndex::new(report);
    crate::engine::render_cards::dependency_cards(fetched, report, &index, cleared)
        .iter()
        .map(|card| crate::output::strip_ansi(&crate::output::card::render(card, 100)))
        .collect()
}

#[test]
fn a_dependency_card_puts_provenance_before_its_rules() {
    let (report, edges, deps, mut registries) = provenance_fixture();
    let record = &mut registries[0].provenance.record;
    record.age_days = Some(3);
    record.downloads_recent = Some(12_345);
    record.has_install_script = Some(true);
    let fetched = Fetched {
        edges: &edges,
        deps: &deps,
        registries: &registries,
    };
    let terminal = dependency_text(fetched, &report, false);
    // A card like any other: the dependency, its verdict and what it does,
    // the digest of what was fetched; then where it came from, and last the
    // rule that fired.
    let heading = format!(
        "\n  \u{25cf}  pkg:test/dep@1\n     Hostile 97% \u{b7} dependency package finding\n     {}\n",
        "d".repeat(64)
    );
    assert!(terminal.starts_with(&heading), "{terminal}");
    let origin = terminal
        .find("\n     served from https://example.test/dep.tgz\n")
        .unwrap_or_else(|| panic!("an unrecognized download host is named: {terminal}"));
    let registry = terminal
        .find("\n     3d old \u{00b7} 12,345 downloads \u{00b7} install script\n")
        .unwrap_or_else(|| panic!("registry standing and signals share one row: {terminal}"));
    let finding = terminal
        .find("\u{2570} dependency package finding\n")
        .unwrap_or_else(|| panic!("the rule that fired: {terminal}"));
    assert!(origin < registry && registry < finding, "{terminal}");
    assert_eq!(terminal.matches("pkg:test/dep@1").count(), 1);
    // The registry's URLs and the transfer stay in the JSON; so does the
    // registry sidecar's notable whole-file fact.
    assert!(!terminal.contains("registry.example"), "{terminal}");
    assert!(!terminal.contains("new package"), "{terminal}");
    assert!(!terminal.contains("cache"), "{terminal}");
    assert!(!terminal.lines().any(|l| l.ends_with(' ')), "{terminal:?}");

    // A single suspicious finding is visible even when the model grades
    // the dependency benign; notable-only packages remain omitted.
    let mut deps = deps;
    let verdict = deps[0].verdict.as_mut().unwrap();
    verdict.class = Classification::Benign;
    verdict.probability = 0.01;
    let mut report = report;
    report.files[1].findings[0].crit = cleave::Criticality::Suspicious;
    let fetched = Fetched {
        edges: &edges,
        deps: &deps,
        registries: &registries,
    };
    let terminal = dependency_text(fetched, &report, false);
    assert!(terminal.contains("\u{2570} dependency package finding"));
    assert!(
        terminal.contains("pkg:test/dep@1\n     Benign "),
        "{terminal}"
    );
    report.files[1].findings[0].crit = cleave::Criticality::Notable;
    assert_eq!(dependency_text(fetched, &report, false), "");

    // Under a card a review cleared, a dependency the model alone grades
    // hostile is not listed; one with a severe finding still is.
    let mut deps = deps;
    deps[0].verdict.as_mut().unwrap().class = Classification::Hostile;
    let fetched = Fetched {
        edges: &edges,
        deps: &deps,
        registries: &registries,
    };
    // A verdict alone is listed, and says that nothing backs it.
    let alone = dependency_text(fetched, &report, false);
    assert!(
        alone.contains("\u{25cb}  pkg:test/dep@1\n     Hostile ")
            && alone.contains("\u{b7} No behaviour identified\n"),
        "{alone}"
    );
    assert_eq!(
        dependency_text(fetched, &report, true),
        "",
        "not under a ruling"
    );
    report.files[1].findings[0].crit = cleave::Criticality::Suspicious;
    assert_ne!(
        dependency_text(fetched, &report, true),
        "",
        "a severe finding still is"
    );
}

/// The grader sees the package's whole registry identity — every signal a
/// supply-chain judgement leans on — and none of the provider document it
/// was derived from, however large that document is.
#[test]
fn interpret_provenance_carries_identity_and_drops_provider_documents() {
    let root = cleave::FileAnalysis {
        id: 0,
        path: "unload-0.0.1.tgz".to_string(),
        sha256: "r".repeat(64),
        ..cleave::FileAnalysis::default()
    };
    let mut report = empty_report();
    report.files = vec![root];
    let now = i64::try_from(crate::civil::now_secs()).unwrap_or(i64::MAX);
    let day = 86_400;
    let record: fletch::Registry = serde_json::from_value(serde_json::json!({
        "ecosystem": "npm",
        "name": "unload",
        "version": "0.0.1",
        "title": "unload",
        "description": "Run a piece of code when the javascript process is about to exit",
        "author": "pubkey",
        "publisher": "zefixx",
        "publisher_email_domain": "outlook.com",
        "publisher_in_maintainers": false,
        "maintainers": 1,
        "homepage": "https://github.com/pubkey/unload#readme",
        "repository": "git+https://github.com/pubkey/unload.git",
        "license": "MIT",
        "downloads_total": null,
        "downloads_recent": 0,
        "published_at": now - 3 * day,
        "first_published_at": now - 3558 * day,
        "previous_published_at": now - 400 * day,
        "release_count": 17,
        "releases_24h": 2,
        "releases_48h": 3,
        "latest_version": "2.4.1",
        "has_install_script": true,
        "security_hold": true,
        "version_removed": false,
        "deprecated": null,
        "unpacked_size": 12345,
        "file_count": 7,
        "vulnerability_count": 0,
    }))
    .expect("registry record");
    // A 60 KB packument: the kind of provider document that was 30% of every
    // prompt before it was dropped.
    let packument = format!(
            r#"{{"name":"unload","versions":{{{}}}}}"#,
            (0..600)
                .map(|i| format!(r#""{i}.0.0":{{"dist":{{"tarball":"https://registry.npmjs.org/unload/-/unload-{i}.0.0.tgz","shasum":"{}"}}}}"#, "0".repeat(40)))
                .collect::<Vec<_>>()
                .join(",")
        );
    assert!(packument.len() > 60_000);
    let provenance = crate::provenance::RegistryProvenance::from_record_sources(
        record,
        &[fletch::fetch::RecordedSource {
            url: "https://registry.npmjs.org/unload".to_string(),
            status: 200,
            content_type: Some("application/json".to_string()),
            size: packument.len() as u64,
            bytes: Some(packument.into_bytes()),
        }],
    );

    let ctx = interpret(
        "unload-0.0.1.tgz",
        &"r".repeat(64),
        Some(&provenance),
        &[],
        &[],
        &[],
        &report,
    );
    let line = ctx
        .lines()
        .find(|l| l.starts_with("provenance="))
        .expect("primary provenance line");
    let json: serde_json::Value =
        serde_json::from_str(line.trim_start_matches("provenance=")).expect("valid JSON");
    let rec = &json["registry"]["record"];

    // Identity, in words the grader can read.
    assert_eq!(rec["package"], "npm/unload@0.0.1");
    assert_eq!(rec["title"], "unload");
    assert!(
        rec["description"]
            .as_str()
            .unwrap()
            .starts_with("Run a piece of code")
    );
    assert_eq!(rec["publisher"], "zefixx");
    assert_eq!(rec["author"], "pubkey");
    assert_eq!(rec["publisher_email_domain"], "outlook.com");
    assert_eq!(rec["maintainers"], 1);
    assert_eq!(
        rec["repository"],
        "git+https://github.com/pubkey/unload.git"
    );
    assert_eq!(rec["homepage"], "https://github.com/pubkey/unload#readme");
    assert_eq!(rec["license"], "MIT");
    // Usage: a zero download count is a signal and is kept; a null is not.
    assert_eq!(rec["downloads_recent"], 0);
    assert!(rec.get("downloads_total").is_none());
    // Age and cadence, measured at scan time.
    assert_eq!(rec["package_age_days"], 3558);
    assert_eq!(rec["version_age_days"], 3);
    assert_eq!(rec["previous_release_age_days"], 400);
    assert_eq!(rec["release_count"], 17);
    assert_eq!(rec["releases_24h"], 2);
    assert_eq!(rec["releases_48h"], 3);
    assert_eq!(rec["latest_version"], "2.4.1");
    assert_eq!(rec["is_latest"], false);
    // Registry flags: only the ones that are set.
    assert_eq!(rec["has_install_script"], true);
    assert_eq!(rec["security_hold"], true);
    assert!(
        rec.get("version_removed").is_none(),
        "false flags are omitted"
    );
    assert!(rec.get("deprecated").is_none());
    assert!(rec.get("publisher_in_maintainers").is_none());
    assert_eq!(rec["unpacked_size"], 12345);
    assert_eq!(rec["file_count"], 7);
    assert!(
        rec.get("vulnerability_count").is_none(),
        "zero vulnerabilities is not a signal"
    );

    // The provider document is gone, and the line is small however large
    // the document was.
    assert!(json["registry"].get("raw").is_none(), "{line}");
    assert!(
        !ctx.contains("registry.npmjs.org/unload/-/unload-"),
        "{ctx}"
    );
    assert!(
        line.len() < 1_500,
        "provenance line must stay a few hundred tokens, got {} bytes: {line}",
        line.len()
    );
    // Nothing about how or from where the sample was *collected* reaches
    // the grader: a feed or category name would tell it what it is being
    // asked to find.
    for word in ["collector", "category", "feed", "forager", "hopper"] {
        assert!(!line.contains(word), "{word} in {line}");
    }
}

/// Identity survives for artifacts that have no registry at all.
///
/// A PE, a Mach-O or an Office document is never a package: with no
/// `registry.raw` in the prompt they have *only* what
/// the file claims about itself, so the claims cleave lifts out of a
/// version resource, a code signature or `docProps/core.xml` are the whole
/// identity signal a supply-chain judgement can use — a signer that
/// disagrees with the product, an author on a document that arrived from
/// nowhere. They reach the model through cleave's minimal header
/// (`identity_headline`) rather than through `provenance=`, which is
/// exactly why a change to the provenance line could drop them unnoticed.
#[test]
fn interpret_render_carries_file_identity_for_unregistered_artifacts() {
    let identity = |json: serde_json::Value| -> Option<filefacts::Identity> {
        Some(serde_json::from_value(json).expect("identity fixture"))
    };
    let claim = |value: &str, source: &str| serde_json::json!({"value": value, "source": source});

    let mut root = cleave::FileAnalysis {
        id: 0,
        path: "vendor-bundle.zip".to_string(),
        sha256: "r".repeat(64),
        file_type: "zip".to_string(),
        ..cleave::FileAnalysis::default()
    };
    root.findings.push(finding(
        "root/notable",
        "archive with mixed content",
        cleave::Criticality::Notable,
    ));

    // A signed Windows binary: the version resource says one company, the
    // Authenticode chain says another. Both must reach the model.
    let mut pe = cleave::FileAnalysis {
        id: 1,
        parent_id: Some(0),
        depth: 1,
        path: "vendor-bundle.zip/setup.exe".to_string(),
        sha256: "p".repeat(64),
        file_type: "pe".to_string(),
        size: 1_500_000,
        identity: identity(serde_json::json!({
            "name": claim("setup.exe", "pe.version.original_filename"),
            "project": claim("Contoso Updater", "pe.version.product_name"),
            "version": claim("3.5.1", "pe.version.file_version"),
            "organization": claim("Contoso Ltd", "pe.version.company_name"),
            "signer": {
                "common_name": "Vanguard Tech Limited",
                "organization": "Vanguard Tech Limited",
                "source": "pe.signatures[0]",
            },
            "trust": "ca_signed",
            "build_path": claim(
                r"C:\Users\dev\.cargo\registry\src\index.crates.io\serde_json-1.0.114\src\de.rs",
                "strings",
            ),
        })),
        ..cleave::FileAnalysis::default()
    };
    pe.findings.push(finding(
        "pe/notable",
        "imports network APIs",
        cleave::Criticality::Notable,
    ));

    // A macOS dylib: the bundle identifier and the Apple team that signed it.
    let mut macho = cleave::FileAnalysis {
        id: 2,
        parent_id: Some(0),
        depth: 1,
        path: "vendor-bundle.zip/libhelper.dylib".to_string(),
        sha256: "m".repeat(64),
        file_type: "macho".to_string(),
        size: 802_000,
        identity: identity(serde_json::json!({
            "identifier": claim("com.contoso.helper", "macho.bundle_identifier"),
            "version": claim("1.4.0", "macho.bundle_version"),
            "signer": {
                "common_name": "Developer ID Application: Contoso Ltd (AB12CD34EF)",
                "organization": "Contoso Ltd",
                "source": "macho.code_signature",
            },
            "team_id": claim("AB12CD34EF", "macho.code_signature"),
            "trust": "developer_id",
        })),
        ..cleave::FileAnalysis::default()
    };
    macho.findings.push(finding(
        "macho/notable",
        "resolves symbols at runtime",
        cleave::Criticality::Notable,
    ));

    // An Office document: title, the person named as its author, and the
    // application that produced it.
    let mut docx = cleave::FileAnalysis {
        id: 3,
        parent_id: Some(0),
        depth: 1,
        path: "vendor-bundle.zip/invoice.docx".to_string(),
        sha256: "d".repeat(64),
        file_type: "docx".to_string(),
        size: 20_000,
        identity: identity(serde_json::json!({
            "title": claim("Q3 Vendor Invoice", "docprops.core.title"),
            "authors": [{
                "name": "Aleksandr Petrov",
                "role": "author",
                "source": "docprops.core.creator",
            }],
            "organization": claim("Contoso Ltd", "docprops.app.company"),
            "producer": claim("Microsoft Office Word", "docprops.app.application"),
            "trust": "unsigned",
        })),
        ..cleave::FileAnalysis::default()
    };
    docx.findings.push(finding(
        "docx/notable",
        "document contains an external relationship",
        cleave::Criticality::Notable,
    ));

    let mut report = empty_report();
    report.files = [root, pe, macho, docx].into_iter().map(windowed).collect();

    let ctx = interpret(
        "vendor-bundle.zip",
        &"r".repeat(64),
        None,
        &[],
        &[],
        &[],
        &report,
    );

    // Every artifact keeps a header naming what it claims to be. Each claim
    // is checked inside its own member's section: the PE and the document
    // both name "Contoso Ltd", so a whole-render search for one would pass
    // on the other.
    let members = [
        ("setup.exe", "pe"),
        ("libhelper.dylib", "macho"),
        ("invoice.docx", "docx"),
    ];
    let header = |path: &str, kind: &str| {
        ctx.lines()
            .find(|l| l.contains(path) && l.contains(kind))
            .unwrap_or_else(|| panic!("no header for {path} in:\n{ctx}"))
    };
    for (path, kind) in members {
        let header = header(path, kind);
        assert!(
            header.matches('\t').count() >= 2,
            "{path} header lost its identity field: {header:?}"
        );
    }
    let header_at = |path: &str, kind: &str| ctx.find(header(path, kind)).unwrap_or_default();
    let section = |path: &str, kind: &str| {
        let from = header_at(path, kind);
        let to = members
            .iter()
            .map(|(p, k)| header_at(p, k))
            .filter(|&at| at > from)
            .min()
            .unwrap_or(ctx.len());
        ctx.get(from..to).unwrap_or_default()
    };
    let pe = section("setup.exe", "pe");
    let macho = section("libhelper.dylib", "macho");
    let docx = section("invoice.docx", "docx");

    // PE: the signer, and the product it claims to be. A signer that
    // disagrees with the company in the version resource is the finding a
    // reader can only make when both are present.
    assert!(pe.contains("Vanguard Tech Limited"), "PE signer: {pe}");
    assert!(pe.contains("ca-signed"), "PE trust tier: {ctx}");
    // The version resource's file version rides along with the name.
    assert!(pe.contains("3.5.1"), "PE version: {ctx}");
    // What the binary claims about *itself*. The headline can name only
    // one party and picks the signature, so these reach the reader on
    // cleave's `claims` line — and the disagreement between the claimed
    // "Contoso Ltd" and the signing "Vanguard Tech Limited" is a signal
    // that exists only because both are rendered.
    assert!(
        pe.contains(r#"product="Contoso Updater""#),
        "PE product name: {ctx}"
    );
    assert!(pe.contains(r#"company="Contoso Ltd""#), "PE company: {ctx}");
    // The build path leaks the developer account and is rendered beside it.
    assert!(pe.contains("serde_json-1.0.114"), "PE build path: {ctx}");

    // Mach-O: bundle identity, the Apple team, and the bundle version —
    // which the headline drops whenever the identifier is the subject.
    assert!(
        macho.contains("com.contoso.helper"),
        "Mach-O identifier: {ctx}"
    );
    assert!(macho.contains("developer-id"), "Mach-O trust tier: {ctx}");
    assert!(macho.contains(r#"team="AB12CD34EF""#), "Mach-O team: {ctx}");
    assert!(
        macho.contains(r#"version="1.4.0""#),
        "Mach-O bundle version: {ctx}"
    );

    // Office document: title, author, producing application.
    assert!(docx.contains("Q3 Vendor Invoice"), "docx title: {ctx}");
    assert!(docx.contains("Aleksandr Petrov"), "docx author: {ctx}");
    assert!(
        docx.contains("Microsoft Office Word"),
        "docx producer: {ctx}"
    );
    // The company the document claims, which its author outranked in the
    // headline: a document authored outside the company it names is the
    // same shape of tell as the PE above.
    assert!(
        docx.contains(r#"company="Contoso Ltd""#),
        "docx company: {ctx}"
    );

    // None of this is registry provenance: these artifacts have no package
    // record, so no `provenance=` line is drawn at all.
    assert_eq!(ctx.matches("provenance=").count(), 0, "{ctx}");
    assert!(!ctx.contains(r#""registry""#), "{ctx}");
}

#[test]
fn interpret_hides_collector_labels_without_hiding_normal_filenames() {
    let collected = "2026-10-05_fa62c840afadd6d3cde459ef07a915a2_coinminer_quasar-rat";
    assert_eq!(interpret_display_name(collected), "collected-sample");
    assert_eq!(
        interpret_display_name("Trojan-Downloader.Win32.Aphex.060"),
        "collected-sample"
    );
    assert_eq!(
        interpret_display_name("IRC-Worm.Win32.ClickIt.C"),
        "collected-sample"
    );
    assert_eq!(
        interpret_display_name("Trojan-Mailfinder.Win32.Blen.aq"),
        "collected-sample"
    );
    assert_eq!(
        interpret_display_name("Trojan-GameThief.Win32.OnLineGames.thuy"),
        "collected-sample"
    );
    assert_eq!(
        interpret_display_name("report.Win32.tool.exe"),
        "report.Win32.tool.exe"
    );
    assert_eq!(
        interpret_display_name("2026-10-05_backup_ledger.exe"),
        "2026-10-05_backup_ledger.exe"
    );
    let url = "https://example.test/2026-10-05_fa62c840afadd6d3cde459ef07a915a2_ransom";
    assert_eq!(interpret_display_name(url), url);
}

#[test]
fn interpret_shows_the_grader_a_filename_not_its_directories() {
    assert_eq!(
        interpret_display_name("/corpus/hostile/2024/x.whl"),
        "x.whl"
    );
    assert_eq!(
        interpret_display_name(r"C:\\samples\\benign\\setup.exe"),
        "setup.exe"
    );
    assert_eq!(interpret_display_name("dir/sub/"), "sub");
    assert_eq!(interpret_display_name("plain.js"), "plain.js");
    assert_eq!(
        interpret_display_name("https://example.test/a/b.png"),
        "https://example.test/a/b.png"
    );

    let mut report = empty_report();
    report.files = vec![cleave::FileAnalysis {
        id: 0,
        path: "/corpus/samples/benign/x.whl".to_string(),
        file_type: "whl".to_string(),
        sha256: "a".repeat(64),
        ..cleave::FileAnalysis::default()
    }];
    let ctx = interpret(
        "/corpus/samples/benign/x.whl",
        &"a".repeat(64),
        None,
        &[],
        &[],
        &[],
        &report,
    );
    assert!(ctx.contains("== PRIMARY x.whl =="), "{ctx}");
    assert!(!ctx.contains("samples/benign"), "{ctx}");
}

#[test]
fn metadata_only_root_keeps_provenance_without_a_duplicate_graft() {
    let mut report = empty_report();
    report.files = vec![cleave::FileAnalysis {
        id: 0,
        path: "removed@1.registry.json".to_string(),
        file_type: "registry".to_string(),
        sha256: "a".repeat(64),
        ..cleave::FileAnalysis::default()
    }];
    assert!(
        !root_needs_registry_graft(&report),
        "the registry document is already the analyzed root"
    );
    let mut removed = crate::test_registry("test", "removed", "1");
    removed.version_removed = Some(true);
    let provenance = crate::provenance::RegistryProvenance::from_record_sources(
        removed,
        &[fletch::fetch::RecordedSource {
            url: "https://registry.example/removed".to_string(),
            status: 200,
            content_type: Some("application/json".to_string()),
            size: 31,
            bytes: Some(br#"{"provider_only":{"kept":true}}"#.to_vec()),
        }],
    );
    let ctx = interpret(
        "removed@1.registry.json",
        &"a".repeat(64),
        Some(&provenance),
        &[],
        &[],
        &[],
        &report,
    );
    // The record reaches the grader; the provider document behind it does not.
    assert!(ctx.contains(r#""record":{"#), "{ctx}");
    assert!(!ctx.contains("provider_only"), "{ctx}");
    assert_eq!(ctx.matches("== PRIMARY").count(), 1);

    report.files[0].file_type = "npm".to_string();
    assert!(root_needs_registry_graft(&report));
}

#[test]
fn notable_composite_with_registry_source_selects_dependency_provenance() {
    let registry_id = 9;
    let mut artifact = cleave::FileAnalysis {
        id: 4,
        ..cleave::FileAnalysis::default()
    };
    artifact.findings.push(finding(
        "package/composite",
        "",
        cleave::Criticality::Notable,
    ));
    let mut artifact_json = serde_json::to_value(&artifact).unwrap();
    artifact_json["composite_sources"] = serde_json::json!({
        "package/composite": [{"file": registry_id}]
    });
    let artifact: cleave::FileAnalysis = serde_json::from_value(artifact_json).unwrap();
    let registry = cleave::FileAnalysis {
        id: registry_id,
        rel: cleave::types::Rel::Registry,
        role: cleave::types::Role::Sidecar,
        ..cleave::FileAnalysis::default()
    };
    let mut report = empty_report();
    report.files = vec![artifact, registry];
    assert!(provenance_has_notable_match(
        &ReportIndex::new(&report),
        &[4].into_iter().collect(),
        registry_id,
    ));
}
