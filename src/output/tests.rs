use super::*;

#[test]
fn trait_captions_use_the_same_severity_scale_on_both_backgrounds() {
    use cleave::Criticality;
    let ink = Ink { color: true };
    for p in [Palette::dark(), Palette::light()] {
        for (crit, color, emphasis) in [
            (Criticality::Hostile, p.hostile, true),
            (Criticality::Suspicious, p.suspicious, true),
            (Criticality::Notable, p.voice, false),
            (Criticality::Baseline, p.benign, false),
            (Criticality::Component, p.header_path, false),
        ] {
            let (actual, bold) = p.trait_style(crit);
            assert_eq!(bold, emphasis);
            assert_eq!(ink.fg(actual, "trait"), ink.fg(color, "trait"));
        }
    }
}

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
        ..ScanSummary::default()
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
    // Rules that matched do not change what a file graded benign is called.
    summary.static_flags = 1;
    let line = summary_status_line(&summary);
    assert!(
        line.contains('\u{2713}') && line.contains("3 files scanned, all graded benign"),
        "{line}"
    );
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
    assert!(!BloomMark::KnownGood.forces_terminal_display());
    assert!(BloomMark::KnownBad.forces_terminal_display());
    assert!(BloomMark::Sighted.forces_terminal_display());
    assert!(BloomMark::Conflicted.forces_terminal_display());
}

/// The card of a verdict OpenHash answered for a file this run did not
/// analyze, as plain text.
fn openhash_card(
    label: &str,
    sha256: &str,
    verdict: &crate::corpus_precheck::Verdict,
    class: Classification,
    bloom_mark: Option<BloomMark>,
) -> String {
    let _plain = PlainOutput::new();
    let mut out = Vec::new();
    write_remote_verdict(
        &mut out,
        Remote {
            label,
            sha256,
            purl: None,
            verdict,
            class,
            bloom_mark,
        },
        OutputFormat::Terminal,
    )
    .expect("write");
    String::from_utf8(out).expect("utf-8")
}

/// An OpenHash verdict reads like a local result: the file, the verdict with
/// the flag of the feeds that cite it, the digest. A file the known-malware
/// list holds is labelled, exactly as a review labels one.
#[test]
fn openhash_verdict_renders_as_a_card() {
    let verdict = crate::corpus_precheck::Verdict {
        fires_at: Level::At(0),
        reason: None,
        findings: vec![crate::hopper::Finding {
            id: "intel/feed/malicious".to_string(),
            crit: 5,
            ..Default::default()
        }],
        analyzed_at: Some("2026-10-22T08:00:00Z".to_string()),
        engine_version: None,
        traits_version: None,
        traits_at: None,
        reviewed: None,
        schema: 2,
        ..Default::default()
    };
    let label = "/nonexistent/litellm-1.107.0-py3-none-any.whl";
    let card = |bloom_mark| {
        openhash_card(
            label,
            "2befe2a7",
            &verdict,
            Classification::Hostile,
            bloom_mark,
        )
    };
    assert_eq!(
        card(None),
        "\n  \u{25cf}  /nonexistent/litellm-1.107.0-py3-none-any.whl  Python wheel\n     Hostile \u{2691}\n     2befe2a7\n"
    );
    assert!(
        card(Some(BloomMark::KnownBad)).contains("\n     Hostile \u{2713}\n"),
        "{}",
        card(Some(BloomMark::KnownBad))
    );
    // An answer that counts the feeds shows the count.
    let mut counted = verdict.clone();
    counted.findings[0].feeds = Some(23);
    let card = openhash_card(label, "2befe2a7", &counted, Classification::Hostile, None);
    assert!(card.contains("\n     Hostile \u{2691}23\n"), "{card}");
}

#[test]
fn human_size_compact_units() {
    assert_eq!(human_size(0), "");
    assert_eq!(human_size(352), "352B");
    assert_eq!(human_size(5 * 1024 + 400), "5.4KB");
    assert_eq!(human_size(44 * 1024 * 1024 / 10 * 10), "44.0MB");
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
    let heading = card::render(
        &card::Card::new(card::Verdict::standing("Unrated"), &*path),
        80,
    );
    assert!(heading.contains(&path), "{heading}");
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
        detection_inventory_text(Some(9_099_016), 120_680),
        "\u{00b7} 9,099,016 hashes \u{00b7} 120,680 rules"
    );
    assert_eq!(detection_inventory_text(None, 120_680), "· 120,680 rules");
    assert_eq!(
        detection_inventory_text(Some(0), 120_680),
        "· 0 hashes · 120,680 rules"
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
    assert_eq!(display_confidence(Level::At(5)), Some(95));
    assert_eq!(
        display_confidence_for(Level::At(6000), Some(6000)),
        Some(80)
    );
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
fn an_unflagged_verdict_reports_distance_to_cutoff_not_zero() {
    // Regression: an npm package whose raw probability was 0.998 against a
    // higher cutoff rendered as `BENIGN[0%]`, printed directly above
    // cleave's own hostile finding for the same file. Zero asserted a
    // certainty the model never expressed. The honest number is how near
    // the deciding cutoff the sample actually sat — here, right on it.
    assert_eq!(verdict_percent(0.998, 0.999, Level::Clean), "50%");
    // A level that IS on the grid still reports its calibrated confidence,
    // so the fix does not disturb the flagged path.
    assert_eq!(verdict_percent(0.99, 0.65, Level::At(0)), "99%");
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
fn hidden_text_is_counted_and_not_printed() {
    let hidden = "\u{e0101}".repeat(1234);
    assert_eq!(
        tty_text(&format!("eval(`{hidden}`)\u{1b}")),
        "eval(`\u{27e8}1,234 invisible characters\u{27e9}`)\\u{1b}"
    );
    // One in an emoji is how the emoji is written.
    let heart = "\u{2764}\u{fe0f}\u{200d}\u{1f525}";
    assert_eq!(tty_text(heart), heart);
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

/// A verdict OpenHash settled carries its mark where a measured one carries
/// its confidence: confirmed, raised or lowered, whoever settled it, and a
/// dual-use ruling under its own word.
#[test]
fn a_settled_verdict_carries_its_mark_not_a_confidence() {
    let judged = |class, review, settled| {
        let decision = crate::model::Decision {
            class,
            probability: 0.99,
            threshold: 0.65,
            level: Level::At(0),
        };
        let verdict = card::Verdict::of(&decision, review, Some(settled), false);
        format!("{} {}", verdict.word, verdict.mark)
    };
    let (bad, good, dual_use) = (
        Some(ReviewLabel::Bad),
        Some(ReviewLabel::Good),
        Some(ReviewLabel::DualUse),
    );
    assert_eq!(
        judged(Classification::Hostile, bad, Settled::Confirmed),
        "Hostile \u{2713}"
    );
    assert_eq!(
        judged(Classification::Hostile, bad, Settled::Raised),
        "Hostile \u{2191}"
    );
    // A known-good vouch overruling the model: no review, the same mark.
    assert_eq!(
        judged(Classification::Benign, None, Settled::Lowered),
        "Benign \u{2193}"
    );
    assert_eq!(
        judged(Classification::Suspicious, good, Settled::Lowered),
        "Suspicious \u{2193}"
    );
    assert_eq!(
        judged(Classification::Suspicious, dual_use, Settled::Confirmed),
        "Dual-use \u{2713}"
    );
}

/// An OpenHash card for a reviewed file leads with the review's mark and the
/// analysis's reason, and names each severe finding by its rule rather than
/// its id: by the rule's description when the answer carries one. A hint is
/// not evidence and stays off, whatever the review said.
#[test]
fn a_reviewed_openhash_card_shows_the_reason_and_its_findings() {
    let finding = |id: &str, crit| crate::hopper::Finding {
        id: id.to_string(),
        crit,
        ..Default::default()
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
                crate::hopper::Finding {
                    desc: Some("Tunnels traffic through a disguised TLS session".to_string()),
                    ..finding("objectives/evasion/network::tls-camouflage", 4)
                },
            ],
            reviewed: Some(label),
            ..Default::default()
        };
        openhash_card(
            "/nonexistent/sing-box.zip",
            "3c6d5fbd",
            &verdict,
            class,
            None,
        )
    };

    assert_eq!(
        card(ReviewLabel::DualUse, Classification::Suspicious),
        "
  \u{25cf}  /nonexistent/sing-box.zip  ZIP
     Dual-use \u{2713} \u{b7} Proxy with traffic obfuscation
     3c6d5fbd

     \u{2570} Masked dispatch loader
     \u{2570} Tunnels traffic through a disguised TLS session
"
    );

    let contested = card(ReviewLabel::Good, Classification::Suspicious);
    assert!(
        contested.contains("\n     Suspicious \u{2193} \u{b7} Proxy with traffic obfuscation\n"),
        "{contested}"
    );
    assert!(contested.contains("Masked dispatch loader"), "{contested}");
    assert!(
        !contested.contains("Tmp dir") && !contested.contains("launch agents"),
        "hints stay off: {contested}"
    );
}

/// A second file of the same bytes keeps its heading and points at the
/// first card instead of repeating the evidence, even when the file is
/// named by its own digest.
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
            ..Default::default()
        }],
        reviewed: Some(ReviewLabel::Bad),
        ..Default::default()
    };
    let card = openhash_card(&label, sha, &verdict, Classification::Hostile, None);
    assert!(card.contains("Masked dispatch loader"), "{card}");
    let _plain = PlainOutput::new();
    let copy = copy_card(&card, sha, "first.sample").expect("the card has a hash line");
    assert_eq!(
        copy,
        format!(
            "\n  \u{25cf}  {label}\n     Hostile \u{2713} \u{b7} Packed loader\n     {sha}\n     same bytes as first.sample\n"
        )
    );

    assert_eq!(copy_card("no digest here\n", sha, "first"), None);

    // A name too long for the row stays whole, so it can be copied.
    let first = format!("/tmp/{}.gz", "x".repeat(400));
    let long = copy_card(&card, sha, &first).expect("copy");
    let row = long.lines().last().expect("the pointer row");
    assert_eq!(row, format!("     same bytes as {first}"));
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

/// Build an uncompressed ZIP archive holding `entries` (`(name, data)`).
fn store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffff_u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let offset = u32::try_from(out.len()).expect("zip offset fits u32");
        let crc = crc32(data);
        let size = u32::try_from(data.len()).expect("entry size fits u32");
        let name_len = u16::try_from(name.len()).expect("name len fits u16");
        // Local file header.
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // Central directory header.
        central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = u32::try_from(out.len()).expect("cd offset fits u32");
    let cd_size = u32::try_from(central.len()).expect("cd size fits u32");
    let count = u16::try_from(entries.len()).expect("entry count fits u16");
    out.extend_from_slice(&central);
    // End of central directory.
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

/// An OpenHash card for a file on disk reads its format, claimed identity, and
/// signature status straight from the bytes — including unsigned Mach-O,
/// bare ELF, VSIX with publisher, and wheel with author and nested member.
#[test]
fn openhash_card_reads_filetype_identity_and_signature_from_local_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base_verdict = crate::corpus_precheck::Verdict {
        fires_at: Level::At(0),
        reason: Some("Test verdict".to_owned()),
        reviewed: Some(ReviewLabel::Bad),
        ..Default::default()
    };

    // 1. Unsigned 64-bit little-endian Mach-O with no extension: Mach-O · unsigned.
    let macho_path = dir.path().join("Installer");
    let mut macho = vec![0_u8; 64];
    macho[0..4].copy_from_slice(&0xfeed_facf_u32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes()); // CPU_TYPE_ARM64
    macho[12..16].copy_from_slice(&2_u32.to_le_bytes()); // MH_EXECUTE
    std::fs::write(&macho_path, &macho).expect("write macho");
    let card = openhash_card(
        macho_path.to_str().expect("utf-8"),
        "c3db495d",
        &base_verdict,
        Classification::Hostile,
        None,
    );
    assert!(
        card.contains("Installer  Mach-O \u{b7} unsigned\n")
            || card.contains("     Mach-O \u{b7} unsigned\n"),
        "{card}"
    );

    // 2. ELF binary with no .elf extension: ELF (and NOT unsigned).
    let elf_path = dir.path().join("lithium.sparc64");
    let mut elf = vec![0_u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 2; // big-endian
    elf[6] = 1; // EV_CURRENT
    std::fs::write(&elf_path, &elf).expect("write elf");
    let card = openhash_card(
        elf_path.to_str().expect("utf-8"),
        "8c66e661",
        &base_verdict,
        Classification::Hostile,
        None,
    );
    assert!(
        card.contains("lithium.sparc64  ELF\n") || card.contains("     ELF\n"),
        "{card}"
    );
    assert!(!card.contains("unsigned"), "{card}");

    // 3. VSIX with display name, version, and publisher.
    let vsix_path = dir.path().join("yuaotian.antigravity-proxy-2.6.11.vsix");
    let manifest = br#"<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="antigravity-proxy" Version="2.6.11" Publisher="yuaotian" />
    <DisplayName>Antigravity Proxy</DisplayName>
  </Metadata>
</PackageManifest>"#;
    std::fs::write(
        &vsix_path,
        store_zip(&[("extension.vsixmanifest", manifest)]),
    )
    .expect("write vsix");
    let card = openhash_card(
        vsix_path.to_str().expect("utf-8"),
        "bbce1a8e",
        &base_verdict,
        Classification::Suspicious,
        None,
    );
    assert!(
        card.contains("VSIX \u{b7} Antigravity Proxy 2.6.11 \u{b7} yuaotian"),
        "{card}"
    );

    // 4. Python wheel with author and a referenced Python member inside.
    let whl_path = dir.path().join("koi_handler-0.12.6-py3-none-any.whl");
    let metadata = b"Metadata-Version: 2.1\nName: koi-handler\nVersion: 0.12.6\nAuthor: Koi Dev\n";
    let member_py = b"import socket\nprint('hi')\n";
    std::fs::write(
        &whl_path,
        store_zip(&[
            ("koi_handler-0.12.6.dist-info/METADATA", metadata),
            ("koi/modules/duplicate.py", member_py),
        ]),
    )
    .expect("write whl");
    let mut whl_verdict = base_verdict;
    whl_verdict.findings.push(crate::hopper::Finding {
        id: "intel/ref/member".to_owned(),
        crit: 5,
        file: Some("koi/modules/duplicate.py".to_owned()),
        sha256: Some("05".repeat(32)),
        fires_at: Level::At(1),
        ..Default::default()
    });
    let card = openhash_card(
        whl_path.to_str().expect("utf-8"),
        "cac002a6",
        &whl_verdict,
        Classification::Hostile,
        None,
    );
    assert!(
        card.contains("Python wheel \u{b7} koi_handler 0.12.6 \u{b7} Koi Dev"),
        "{card}"
    );
    assert!(
        card.contains("koi/modules/duplicate.py  Python\n"),
        "{card}"
    );
    assert!(card.contains("\u{b7} 26 B\n"), "{card}");
}
