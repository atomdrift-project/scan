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
        };
        (id.to_owned(), found)
    });
    grade::Grade {
        score: Score {
            verdict,
            probability,
        },
        severe: severe.collect(),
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
    Report::of(("a", "b"), compared, findings, sides, changes).unwrap()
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
    let compared = compared(json!([]));
    let sections = super::patch::sections(&old, &new, &compared).unwrap();
    let paths: Vec<&str> = sections.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths, ["pkg/changelog", "pkg/fresh", "pkg/gone"]);
    assert!(sections.iter().all(|s| s.shown));
    let mut streamed = Vec::new();
    super::patch::write(&old, &new, &compared, &mut streamed).unwrap();
    let buffered: Vec<u8> = sections
        .iter()
        .flat_map(|s| s.text.iter().copied())
        .collect();
    assert_eq!(streamed, buffered);
    let text = String::from_utf8_lossy(&sections[0].text);
    assert!(text.ends_with("@@ -1 +1,2 @@\n+two\n one\n"), "{text}");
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
