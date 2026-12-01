use super::*;

#[test]
fn benign_verdict_leads_the_summary() {
    let mut summary = ScanSummary {
        total_files: 1,
        hostile: 0,
        suspicious: 0,
        dual_use: 0,
        benign: 1,
        errors: 0,
        duration_ms: 1,
        static_flags: 0,
        dependency_attention: crate::engine::DependencyAttention {
            flagged_candidates: 1,
        },
    };
    // A flagged candidate keeps the grade but loses the ✓.
    let line = summary_status_line(&summary);
    assert!(line.contains("1 file scanned, graded benign"), "{line}");
    assert!(line.contains("1 flagged candidate"), "{line}");
    assert!(!line.contains('\u{2713}'), "{line}");
    summary.dependency_attention = Default::default();
    let line = summary_status_line(&summary);
    assert!(line.contains('\u{2713}') && line.contains("1 file scanned, graded benign"));
    summary.total_files = 3;
    summary.benign = 3;
    assert!(summary_status_line(&summary).contains("3 files scanned, all graded benign"));
    summary.static_flags = 1;
    let line = summary_status_line(&summary);
    assert!(line.contains("1 with severe static findings"));
    assert!(!line.contains("scanned") && !line.contains('\u{2713}'));
}

#[test]
fn bloom_mark_from_decision() {
    use crate::bloom_repo::Decision;
    // Skip (known-good) now marks a scanned-anyway file ✓; Unknown is
    // unremarkable (matched neither set) and carries no mark.
    assert_eq!(
        BloomMark::from_decision(Decision::Skip),
        Some(BloomMark::KnownGood)
    );
    assert_eq!(BloomMark::from_decision(Decision::Unknown), None);
    assert_eq!(
        BloomMark::from_decision(Decision::KnownBad),
        Some(BloomMark::KnownBad)
    );
    assert_eq!(
        BloomMark::from_decision(Decision::Conflicted),
        Some(BloomMark::Conflicted)
    );
    assert_eq!(BloomMark::KnownGood.tiny_str(), "known-good");
    assert_eq!(BloomMark::KnownBad.tiny_str(), "known-bad");
    assert_eq!(BloomMark::Conflicted.tiny_str(), "conflicted");
    // Each state is visually distinct.
    assert_ne!(BloomMark::KnownGood.glyph(), BloomMark::KnownBad.glyph());
    assert_ne!(BloomMark::KnownBad.glyph(), BloomMark::Conflicted.glyph());
    assert!(!BloomMark::KnownGood.forces_terminal_display());
    assert!(BloomMark::KnownBad.forces_terminal_display());
    assert!(BloomMark::Sighted.forces_terminal_display());
    assert!(BloomMark::Conflicted.forces_terminal_display());
}

#[test]
fn hash_line_carries_the_bloom_glyph() {
    // The bloom verdict rides the hash line's glyph slot — 🚩 supplants 🧬
    // for a known-bad file — never the verdict badge. (These tests run
    // uncolored, so the line uses the plain text-marker form.)
    let plain = terminal_hash_line("deadbeef", None).expect("hash line");
    let flagged = terminal_hash_line("deadbeef", Some(BloomMark::KnownBad)).expect("hash line");
    assert!(plain.contains("deadbeef"));
    assert!(!plain.contains(BloomMark::KnownBad.glyph()));
    assert!(flagged.contains("deadbeef"));
    assert!(flagged.contains(BloomMark::KnownBad.glyph()));
    // An absent hash renders nothing.
    assert!(terminal_hash_line("", Some(BloomMark::KnownBad)).is_none());
    // The badge itself carries no bloom glyph.
    let (badge, _) = terminal_badge(Classification::Hostile, 0.99, 0.65, Level::At(0), None);
    assert!(!badge.contains(BloomMark::KnownBad.glyph()));
}

#[test]
fn uplink_verdict_renders_as_a_card() {
    // An Uplink verdict reads like a local result: stamp, artifact, hash,
    // findings — the hash marked ⚡ with the analysis day, not 🚩 or 🧬.
    // (These tests run uncolored, so the plain card form is checked.)
    let verdict = crate::corpus_precheck::Verdict {
        fires_at: Level::At(0),
        reason: None,
        findings: vec![crate::hopper::Finding {
            id: "intel/feed/malicious".to_string(),
            crit: 5,
            desc: None,
        }],
        analyzed_at: Some("2026-10-22T08:00:00Z".to_string()),
        engine_version: None,
        traits_version: None,
        traits_at: None,
        feed: None,

        reviewed: None,
        schema: 2,
    };
    let mut out = Vec::new();
    write_remote_verdict(
        &mut out,
        Remote {
            label: "/nonexistent/litellm-1.107.0-py3-none-any.whl",
            sha256: "2befe2a7",
            purl: None,
            verdict: &verdict,
            class: Classification::Hostile,
            bloom_mark: None,
        },
        OutputFormat::Terminal,
    )
    .expect("write");
    let card = String::from_utf8(out).expect("utf-8");
    let lines: Vec<&str> = card.lines().collect();
    assert_eq!(lines[0], "", "a card leads with its blank separator");
    assert!(lines[1].starts_with("HOSTILE["), "{card}");
    assert!(
        lines[1].ends_with("litellm-1.107.0-py3-none-any.whl \u{b7} WHL"),
        "{card}"
    );
    assert_eq!(
        lines[2],
        "2befe2a7  \u{26a1} uplink \u{b7} analyzed 2026-10-22"
    );
    assert!(lines[3].ends_with("intel/feed/malicious"), "{card}");
    assert!(!card.contains(BloomMark::KnownBad.glyph()));
    assert!(card.ends_with('\n') && !card.ends_with("\n\n"));
}

#[test]
fn artifact_line_omits_unknown_metadata() {
    assert!(terminal_artifact_line("pkg:npm/x@1", "", 0, false).ends_with("pkg:npm/x@1"));
    assert!(terminal_artifact_line("a", "", 2048, false).ends_with("a \u{b7} 2.0KB"));
}

#[test]
fn human_size_compact_units() {
    assert_eq!(human_size(0), "");
    assert_eq!(human_size(352), "352B");
    assert_eq!(human_size(5 * 1024 + 400), "5.4KB");
    assert_eq!(human_size(44 * 1024 * 1024 / 10 * 10), "44.0MB");
}

#[test]
fn card_markers_share_one_content_column() {
    for marker in [
        "📦",
        "📄",
        "🧬",
        "🚩",
        "📡",
        "🏴",
        "⚡",
        "🪪",
        "✨",
        "●",
        "●●",
        "●●●",
    ] {
        let prefix = terminal_marker_prefix(1, marker);
        assert_eq!(
            UnicodeWidthStr::width(prefix.as_str()),
            5,
            "marker {marker:?} produced prefix {prefix:?}"
        );
    }
}

#[test]
fn terminal_trait_grid_is_three_rows_and_keeps_location_tail() {
    let traits = [
        TerminalTrait {
            criticality: cleave::Criticality::Hostile,
            description: "Remote terminal agent".to_string(),
            location: "very-long-hash-named-member-that-needs-truncation.py:114".to_string(),
        },
        TerminalTrait {
            criticality: cleave::Criticality::Suspicious,
            description: "Hidden execution".to_string(),
            location: "runner.py:9".to_string(),
        },
        TerminalTrait {
            criticality: cleave::Criticality::Notable,
            description: "Third trait".to_string(),
            location: "manifest.json".to_string(),
        },
        TerminalTrait {
            criticality: cleave::Criticality::Notable,
            description: "Must not render".to_string(),
            location: "fourth.txt".to_string(),
        },
    ];
    // Assert on the plain rendering, whatever the environment thinks about
    // colour: `CLICOLOR_FORCE` outranks the tty check, so on a host that
    // sets it these rows arrive wrapped in escapes and every prefix and
    // suffix assertion below reads a different string than the one under
    // test.
    let _plain = PlainOutput::new();
    let rendered = terminal_trait_rows(&traits, 72);
    assert_eq!(rendered.lines().count(), 3);
    assert!(rendered.lines().next().unwrap().contains("…"));
    assert!(rendered.lines().next().unwrap().ends_with("py:114"));
    assert!(!rendered.contains("Must not render"));
}

/// A row with no location ends at its description: padding it out to an
/// empty location column only leaves trailing blanks on the line.
#[test]
fn trait_row_without_location_has_no_trailing_blanks() {
    let _plain = PlainOutput::new();
    let row = |location: &str| TerminalTrait {
        criticality: cleave::Criticality::Suspicious,
        description: "Contacts remote host".to_string(),
        location: location.to_string(),
    };
    let rendered = terminal_trait_rows(&[row("install.js:3"), row("")], 72);
    let lines: Vec<&str> = rendered.lines().collect();
    assert!(lines[0].ends_with("install.js:3"));
    assert!(lines[1].ends_with("Contacts remote host"), "{:?}", lines[1]);
}

#[test]
fn embedded_branch_uses_two_lines_without_a_closing_rule() {
    // See `terminal_trait_grid_is_three_rows_and_keeps_location_tail`.
    let _plain = PlainOutput::new();
    let body = " \u{25cf}\u{25cf}\u{25cf} Payload behavior";
    let rendered = terminal_embedded_branch(
        Classification::Hostile,
        "embedded base64 @ 11096",
        "shell",
        11_766,
        body,
        true,
    );
    assert_eq!(rendered.lines().count(), 2);
    assert!(rendered.contains("   \u{2514}\u{2500} embedded base64 @ 11096"));
    assert!(rendered.contains("      \u{25cf}\u{25cf}\u{25cf} Payload behavior"));
    assert!(!rendered.contains('\u{2570}'));
}

/// Piped output: each renderer's plain form, byte for byte, and no
/// escape anywhere.
#[test]
fn plain_renderers_emit_grep_able_text() {
    // See `terminal_trait_grid_is_three_rows_and_keeps_location_tail`.
    let _plain = PlainOutput::new();
    let hostile = crate::model::Decision {
        class: Classification::Hostile,
        probability: 0.97,
        threshold: 0.5,
        level: Level::Clean,
    };
    let lines = [
        terminal_artifact_line("pkg.tgz", "npm", 2048, true),
        terminal_identity_line("lodash 4.17.21").unwrap(),
        terminal_registry_line("published 3d ago").unwrap(),
        terminal_trailer(&[crate::explain::Reason {
            feature: "agg:max_crit".to_string(),
            importance: 1.0,
            value: 5.0,
            description: "aggregate: max crit".to_string(),
        }])
        .unwrap(),
        terminal_dependency_heading(),
        terminal_dependency_branch(
            DependencyStatus::Registry("REMOVED"),
            "pkg:cargo/negentropy@0.5.1",
            "",
            "",
            false,
            60,
        ),
        terminal_dependency_branch(
            DependencyStatus::Graded(hostile),
            "pkg:npm/left-pad@1.3.0",
            "package.json",
            "body",
            true,
            60,
        ),
    ];
    assert_eq!(
        lines,
        [
            "pkg.tgz \u{00b7} NPM \u{00b7} 2.0KB",
            "   lodash 4.17.21",
            "   published 3d ago",
            " \u{00b7}   aggregate: max crit",
            " Dependencies",
            " \u{251c}\u{2500} REMOVED       pkg:cargo/negentropy@0.5.1\n",
            " \u{2514}\u{2500} HOSTILE  97%  pkg:npm/left-pad@1.3.0        package.json\n   body\n",
        ]
    );
    assert!(lines.iter().all(|l| !l.contains('\x1b')));
}

/// A branch header fills exactly the width it is given: the location column
/// ends where the finding rows' does, and an over-long locator is cut, never
/// wrapped.
#[test]
fn dependency_branch_header_fits_its_width() {
    let _plain = PlainOutput::new();
    let graded = DependencyStatus::Graded(crate::model::Decision {
        class: Classification::Suspicious,
        probability: 0.7,
        threshold: 0.5,
        level: Level::Clean,
    });
    for locator in [
        "pkg:pypi/ty@0.0.112",
        &format!("https://example.test/{}", "x".repeat(200)),
    ] {
        let rendered = terminal_dependency_branch(graded, locator, "Dockerfile:14", "", true, 80);
        let header = rendered.lines().next().unwrap();
        assert_eq!(header.width(), 80, "{header}");
        assert!(header.ends_with("Dockerfile:14"), "{header}");
        assert!(header.contains("SUSPECT"), "{header}");
    }
}

/// The cause of a verdict rides the rule after the stamp, and the rule keeps
/// its width whether or not there is one.
#[test]
fn rule_note_follows_the_stamp_without_widening_the_rule() {
    let rule = |note| {
        strip_ansi(&terminal_rule(
            Classification::Hostile,
            0.97,
            0.5,
            Level::Clean,
            None,
            note,
            60,
        ))
    };
    let plain = rule(None);
    let noted = rule(Some("via 2 dependencies"));
    assert!(
        noted.contains("97%] \u{2501}\u{2501} via 2 dependencies \u{2501}")
            || noted.contains("97%  \u{2501}\u{2501} via 2 dependencies \u{2501}"),
        "{noted}"
    );
    assert_eq!(noted.width(), plain.width());
}

/// The LLM's sentence prints as it wrote it, whatever its grade: agreement is
/// a review's mark on the stamp, not words added to this line.
#[test]
fn interpretation_is_the_llms_own_sentence() {
    use crate::interpret::{Graded, Interpretation, LlmGrade, MlVerdict};
    let _plain = PlainOutput::new();
    let llm = |grade| {
        Interpretation::Graded(Graded {
            grade,
            outcome: Classification::Hostile,
            blended: 0.9,
            interpretation: "legitimate linter tooling".to_string(),
            model: "m".to_string(),
            analyzer_directed: false,
            before: MlVerdict {
                class: Classification::Hostile,
                prob: 0.9,
                lvl: Level::Manual,
            },
            corroborated: false,
            suspicious_finding: false,
            readable: true,
            may_soften: true,
            cached: false,
        })
    };
    for grade in [LlmGrade::Benign, LlmGrade::Suspicious, LlmGrade::Hostile] {
        let line = terminal_interpretation(Some(&llm(grade))).unwrap();
        assert!(
            line.ends_with("\u{2728} legitimate linter tooling"),
            "{grade:?}: {line}"
        );
    }
    assert!(
        terminal_uplink_reason("legitimate file watcher")
            .ends_with("\u{26a1} legitimate file watcher")
    );
}

/// The home directory reads as `~`, and only as a whole path component; piped
/// output keeps the path whole for the scripts that read it.
#[test]
fn artifact_line_spells_home_as_tilde_on_a_terminal_only() {
    let Some(home) = dirs::home_dir() else {
        return;
    };
    let home = home.to_string_lossy();
    let home = home.trim_end_matches('/');
    if home.is_empty() {
        return;
    }
    let path = format!("{home}/Downloads/x.tgz");
    assert_eq!(home_relative(&path), "~/Downloads/x.tgz");
    let sibling = format!("{home}2/x.tgz");
    assert_eq!(home_relative(&sibling), sibling);
    let _plain = PlainOutput::new();
    assert_eq!(terminal_artifact_line(&path, "", 0, true), path);
}

#[test]
fn a_level_names_both_levelless_states() {
    assert_eq!(Level::At(0).to_string(), "L0");
    assert_eq!(Level::At(250).to_string(), "L250");
    assert_eq!(Level::Clean.to_string(), "clean");
    assert_eq!(Level::Manual.to_string(), "manual");
}

#[test]
fn commas_group_by_threes() {
    assert_eq!(with_commas(0), "0");
    assert_eq!(with_commas(42), "42");
    assert_eq!(with_commas(999), "999");
    assert_eq!(with_commas(1_000), "1,000");
    assert_eq!(with_commas(12_345), "12,345");
    assert_eq!(with_commas(123_456), "123,456");
    assert_eq!(with_commas(1_093_027), "1,093,027");
}

#[test]
fn detection_inventory_keeps_signatures_separate_from_rules() {
    assert_eq!(
        detection_inventory_text(9_099_016, 120_680),
        "\u{00b7} 9,099,016 hashes \u{00b7} 120,680 rules"
    );
}

#[test]
fn display_probability_at_threshold() {
    let thr = 0.65_f32;
    // At zero → 0%
    assert!((display_probability(0.0, thr) - 0.0).abs() < 1e-6);
    // At the deciding threshold → exactly 50%
    assert!((display_probability(thr, thr) - 0.5).abs() < 1e-6);
    // At 1.0 → 100%
    assert!((display_probability(1.0, thr) - 1.0).abs() < 1e-6);
}

#[test]
fn display_probability_monotonic() {
    let thr = 0.65_f32;
    let steps: Vec<f32> = (0..=100).map(|i| i as f32 / 100.0).collect();
    for pair in steps.windows(2) {
        assert!(
            display_probability(pair[1], thr) > display_probability(pair[0], thr),
            "not monotonic at {} -> {}",
            pair[0],
            pair[1],
        );
    }
}

#[test]
fn display_probability_below_threshold_is_under_50() {
    let thr = 0.65_f32;
    assert!(display_probability(thr - 0.01, thr) < 0.5);
    assert!(display_probability(0.5, thr) < 0.5);
}

#[test]
fn display_probability_uses_custom_threshold() {
    let thr = 0.80_f32;
    assert!((display_probability(thr, thr) - 0.5).abs() < 1e-6);
    assert!(display_probability(0.79, thr) < 0.5);
}

#[test]
fn display_confidence_is_absent_for_unflagged_levels() {
    // Every level that is actually on the grid keeps its confidence: 0 is
    // the tightest and most certain, higher levels are looser and less so.
    assert_eq!(display_confidence(Level::At(0)), Some(99));
    assert_eq!(display_confidence(Level::At(5)), Some(78));
    // No level marker at all → no level-derived confidence. Unchanged.
    assert_eq!(display_confidence(Level::Manual), None);
    // A clean level means the sample cleared no calibrated level. The
    // wire value stays 0 (consumers of the JSON `conf` field see no change)
    // but the display must not reuse it: 0% renders as certainty, and the
    // model expressed absence.
    assert_eq!(level_confidence(Level::Clean), Some(0));
    assert_eq!(display_confidence(Level::Clean), None);
}

#[test]
fn unflagged_badge_reports_distance_to_cutoff_not_zero() {
    // Regression: an npm package whose raw probability was 0.998 against a
    // higher cutoff rendered as `BENIGN[0%]`, printed directly above
    // cleave's own hostile finding for the same file. Zero asserted a
    // certainty the model never expressed. The honest number is how near
    // the deciding cutoff the sample actually sat — here, right on it.
    //
    // Asserted with `contains` so the test holds in both the plain and the
    // colored badge form.
    let (unflagged, _) = terminal_badge(Classification::Benign, 0.998, 0.999, Level::Clean, None);
    assert!(
        unflagged.contains("BENIGN") && unflagged.contains("50%"),
        "unflagged badge should show the threshold-relative percentage, got {unflagged:?}"
    );

    // A level that IS on the grid still reports its calibrated confidence,
    // so the fix does not disturb the flagged path.
    let (flagged, _) = terminal_badge(Classification::Hostile, 0.99, 0.65, Level::At(0), None);
    assert!(
        flagged.contains("HOSTILE") && flagged.contains("99%"),
        "flagged badge should keep the level-derived confidence, got {flagged:?}"
    );
}

#[test]
fn parse_ymd_known_dates() {
    assert_eq!(parse_ymd("1970-01-01"), Some(0));
    assert_eq!(parse_ymd("2026-06-29"), Some(1_782_691_200));
    // Malformed input yields no timestamp rather than a wrong guess.
    assert_eq!(parse_ymd("2026-13-01"), None);
    assert_eq!(parse_ymd("not-a-date"), None);
    assert_eq!(parse_ymd("2026-06"), None);
}

#[test]
fn date_round_trips_through_epoch() {
    for date in ["1970-01-01", "2000-02-29", "2026-06-29", "2099-12-31"] {
        let epoch = parse_ymd(date).expect("valid date");
        assert_eq!(fmt_date(epoch), date);
    }
}

#[test]
fn freshness_bands_map_to_verdict_colors() {
    let p = palette();
    let same = |a: Rgb, b: Rgb| a.0 == b.0 && a.1 == b.1 && a.2 == b.2;
    assert!(same(freshness_color(0), p.benign));
    assert!(same(freshness_color(172_800), p.benign)); // exactly 48h → still green
    assert!(same(freshness_color(172_801), p.suspicious)); // just past 48h → yellow
    assert!(same(freshness_color(604_800), p.suspicious)); // exactly a week → yellow
    assert!(same(freshness_color(604_801), p.hostile)); // past a week → red
}

#[test]
fn age_formats_by_unit() {
    assert_eq!(fmt_age(-5), "just now");
    assert_eq!(fmt_age(30), "just now");
    assert_eq!(fmt_age(90), "1m ago");
    assert_eq!(fmt_age(3 * 3600), "3h ago");
    assert_eq!(fmt_age(2 * 86_400 + 5 * 3600), "2d ago");
}

#[test]
fn strip_ansi_removes_color_codes() {
    assert_eq!(strip_ansi("\x1b[38;2;1;2;3mhi\x1b[0m"), "hi");
}

/// An OSC 8 hyperlink goes whole, payload included, with either terminator.
#[test]
fn strip_ansi_removes_osc_sequences() {
    assert_eq!(
        strip_ansi("\x1b]8;;https://evil.test\x07click\x1b]8;;\x07"),
        "click"
    );
    assert_eq!(
        strip_ansi("\x1b]8;;https://evil.test\x1b\\click\x1b]8;;\x1b\\"),
        "click"
    );
}

#[test]
fn elide_keeps_both_ends() {
    // Fits within the width: returned untouched.
    assert_eq!(elide("short", 10, Keep::Ends), "short");
    // A long URL keeps its host prefix and its filename tail around the
    // ellipsis, so the version and extension survive the cut.
    let url =
        "github.com/be5invis/Iosevka/releases/download/v34.7.0/PkgTTF-IosevkaCurlySlab-34.7.0.zip";
    let out = elide(url, 34, Keep::Ends);
    assert_eq!(
        out.chars().count(),
        34,
        "elided name must fill exactly the column"
    );
    assert!(out.starts_with("github.com/"), "host prefix lost: {out}");
    assert!(out.ends_with(".zip"), "filename tail lost: {out}");
    assert!(
        out.contains('\u{2026}'),
        "no ellipsis marking the cut: {out}"
    );
    // Wide characters count double.
    assert!(elide("ああああああああああ", 9, Keep::Ends).width() <= 9);
}

#[test]
fn elide_tail_keeps_the_filename_end() {
    assert_eq!(elide("short.py", 48, Keep::Tail), "short.py");
    let long = "animica/stratum_pool/_data/aicf_rag/chunks/deeply/nested/file.json";
    let tail = elide(long, 20, Keep::Tail);
    assert!(tail.starts_with('\u{2026}'));
    assert!(tail.ends_with("file.json"));
    assert_eq!(tail.chars().count(), 20);
}

#[test]
fn elide_head_fits_display_columns() {
    assert_eq!(elide("abcdef", 4, Keep::Head), "abc\u{2026}");
    assert_eq!(elide("abcdef", 1, Keep::Head), "\u{2026}");
    assert_eq!(elide("abcdef", 0, Keep::Head), "");
    assert!(elide("日本語のパッケージ", 7, Keep::Head).width() <= 7);
}

#[test]
fn only_the_terminal_filters_results() {
    assert!(!OutputFormat::Terminal.emits_every_result());
    for format in [
        OutputFormat::Json,
        OutputFormat::Tiny,
        OutputFormat::Interpret,
    ] {
        assert!(format.emits_every_result(), "{format:?}");
    }
}

#[test]
fn pids_line_lists_a_few_and_counts_the_rest() {
    let _plain = PlainOutput::new();
    assert!(terminal_pids_line(&[1, 2, 3], false).ends_with("pids: 1, 2, 3"));
    let many = terminal_pids_line(&[1, 2, 3, 4, 5, 6, 7], true);
    assert!(many.contains("pids: 1, 2, 3, 4 +3 more"), "{many}");
    assert!(many.ends_with("(deleted)"), "{many}");
}

/// A reviewed verdict's stamp carries the review where a measured one carries
/// its confidence: reviewed when the label is the verdict shown, contested
/// when the rules still hold a cleared file at suspicious, and dual-use under
/// its own word. (Uncolored here, so the plain forms are checked.)
#[test]
fn a_reviewed_stamp_carries_the_review_not_a_confidence() {
    let badge = |class, review| terminal_badge(class, 0.99, 0.65, Level::At(0), Some(review)).0;
    assert_eq!(
        badge(Classification::Hostile, ReviewLabel::Bad),
        "HOSTILE[reviewed]"
    );
    assert_eq!(
        badge(Classification::Benign, ReviewLabel::Good),
        "BENIGN[reviewed]"
    );
    assert_eq!(
        badge(Classification::Suspicious, ReviewLabel::Good),
        "SUSPECT[contested]"
    );
    assert_eq!(
        badge(Classification::Suspicious, ReviewLabel::DualUse),
        "DUAL-USE[reviewed]"
    );
}

/// An Uplink card for a reviewed file leads with the review, keeps the
/// analysis's reason, and names each finding by its rule rather than its id:
/// by the rule's description when the answer carries one, beside its path
/// either way. A cleared file the rules still contest lists only the severe
/// findings.
#[test]
fn a_reviewed_uplink_card_shows_the_reason_and_its_findings() {
    let finding = |id: &str, crit| crate::hopper::Finding {
        id: id.to_string(),
        crit,
        desc: None,
    };
    let card = |label, class| {
        let verdict = crate::corpus_precheck::Verdict {
            fires_at: Level::At(0),
            reason: Some("Proxy with traffic obfuscation".to_string()),
            findings: vec![
                finding("objectives/evasion/timing::masked-dispatch-loader", 4),
                finding("micro-behaviors/fs/path::tmp-dir", 3),
                crate::hopper::Finding {
                    desc: Some("Writes beneath the user's launch agents".to_string()),
                    ..finding("objectives/persistence/launchd::agent-plist", 3)
                },
            ],
            reviewed: Some(label),
            ..Default::default()
        };
        let mut out = Vec::new();
        write_remote_verdict(
            &mut out,
            Remote {
                label: "/nonexistent/sing-box.zip",
                sha256: "3c6d5fbd",
                purl: None,
                verdict: &verdict,
                class,
                bloom_mark: None,
            },
            OutputFormat::Terminal,
        )
        .expect("write");
        String::from_utf8(out).expect("utf-8")
    };

    let dual_use = card(ReviewLabel::DualUse, Classification::Suspicious);
    assert!(dual_use.contains("DUAL-USE[reviewed]"), "{dual_use}");
    assert!(
        dual_use.contains("Proxy with traffic obfuscation"),
        "{dual_use}"
    );
    assert!(dual_use.contains("Masked dispatch loader"), "{dual_use}");
    assert!(dual_use.contains("objectives/evasion/timing"), "{dual_use}");
    assert!(dual_use.contains("Tmp dir"), "{dual_use}");
    let described = dual_use
        .lines()
        .find(|line| line.contains("Writes beneath the user's launch agents"))
        .unwrap_or_else(|| panic!("no described row: {dual_use}"));
    assert!(
        described.ends_with("objectives/persistence/launchd"),
        "{described}"
    );
    assert!(
        !dual_use.contains("by review"),
        "no review sentence: {dual_use}"
    );

    let contested = card(ReviewLabel::Good, Classification::Suspicious);
    assert!(contested.contains("SUSPECT[contested]"), "{contested}");
    assert!(contested.contains("cleared by review"), "{contested}");
    assert!(contested.contains("Masked dispatch loader"), "{contested}");
    assert!(
        !contested.contains("Tmp dir"),
        "hints stay off: {contested}"
    );
}

/// A second file of the same bytes keeps its verdict and its name and points
/// at the first card instead of repeating it, even when the file is named by
/// its own digest.
#[test]
fn a_copy_points_at_the_first_card() {
    let sha = "c3db495d24b0c7a2ec13713307c166906c68930c766286c8b117290b680462e1";
    let label = format!("/nonexistent/{sha}.sample");
    let verdict = crate::corpus_precheck::Verdict {
        fires_at: Level::At(0),
        reason: Some("Packed loader".to_string()),
        findings: vec![crate::hopper::Finding {
            id: "objectives/evasion/timing::masked-dispatch-loader".to_string(),
            crit: 5,
            desc: None,
        }],
        reviewed: Some(ReviewLabel::Bad),
        ..Default::default()
    };
    let mut out = Vec::new();
    write_remote_verdict(
        &mut out,
        Remote {
            label: &label,
            sha256: sha,
            purl: None,
            verdict: &verdict,
            class: Classification::Hostile,
            bloom_mark: None,
        },
        OutputFormat::Terminal,
    )
    .expect("write");
    let card = String::from_utf8(out).expect("utf-8");
    let copy = copy_card(&card, sha, "first.sample").expect("the card has a hash line");
    assert!(copy.starts_with('\n'), "{copy:?}");
    assert!(copy.contains("HOSTILE[reviewed]"), "{copy}");
    assert!(copy.contains(&label), "{copy}");
    assert!(copy.ends_with("same bytes as first.sample\n"), "{copy:?}");
    assert!(!copy.contains("Packed loader"), "{copy}");
    assert!(!copy.contains("Masked dispatch loader"), "{copy}");
    assert_eq!(copy.lines().count(), 3, "{copy:?}");

    assert_eq!(copy_card("no digest here\n", sha, "first"), None);

    // A name too long for the row is cut in the middle, never wrapped.
    let long = copy_card(&card, sha, &format!("{}.gz", "x".repeat(400))).expect("copy");
    let row = long.lines().last().expect("the pointer row");
    assert!(row.contains('\u{2026}') && row.ends_with(".gz"), "{row}");
    assert!(
        UnicodeWidthStr::width(row) <= MAX_ROW_WIDTH,
        "{}",
        UnicodeWidthStr::width(row)
    );
}

/// Files a review ruled dual-use are counted as that in the footer.
#[test]
fn dual_use_is_counted_apart_in_the_summary() {
    let summary = ScanSummary {
        total_files: 3,
        suspicious: 1,
        dual_use: 1,
        benign: 1,
        ..ScanSummary::default()
    };
    let line = strip_ansi(&summary_status_line(&summary));
    assert!(line.contains("1 suspicious"), "{line}");
    assert!(line.contains("1 dual-use"), "{line}");
}
