//! Uplink answers captured from a real `atomscan ~/Downloads` run, taken
//! through the client's whole blend: standing as the lookup client judges
//! it, whether it stands in for an analysis, graded at the default level and
//! settled by its review, rendered as the terminal card, and answered as the
//! server's `/v1` decision.
//!
//! The bodies under `testdata/uplink/` are the open API's answers verbatim,
//! fetched 2026-12-01. They are schema 1 and spell a review as a sentence,
//! so each reviewed case is also run in the shape a schema 2 server sends for
//! the same row: the review in `label`, the sentence gone. The two must blend
//! and render identically.

use super::*;
use crate::OutputFormat;
use crate::corpus_precheck::Standing;
use crate::output::{Remote, write_remote_verdict};

/// The moment every case is judged at: the day the answers were captured,
/// so a clean answer's freshness does not depend on when the tests run.
const NOW: &str = "2026-12-01T12:00:00Z";

/// What the blend must make of one captured answer.
struct Case {
    fixture: &'static str,
    class: Classification,
    /// The card's verdict with its mark: `Hostile ✓`, or the word and a
    /// space where a percentage follows.
    verdict: &'static str,
    /// The sentence beside the verdict, when the card has one: the
    /// analysis's reason, and failing that its strongest rule.
    sentence: Option<&'static str>,
    /// Rules listed beneath the heading. A rule that is the sentence is not
    /// listed again.
    rows: usize,
    severity: &'static str,
    decision: &'static str,
    reviewed: Option<&'static str>,
}

const CASES: &[Case] = &[
    Case {
        fixture: "reviewed-bad-pe-installer",
        class: Classification::Hostile,
        verdict: "Hostile \u{2713}",
        sentence: Some("Opaque resource manual pe mapper with fnv hashing"),
        // The hostile rule is the sentence; the suspicious ones beside it
        // are left out.
        rows: 0,
        severity: "hostile",
        decision: "block",
        reviewed: Some("bad"),
    },
    Case {
        fixture: "reviewed-dual-use-no-findings",
        class: Classification::Suspicious,
        verdict: "Dual-use \u{2713}",
        sentence: None,
        rows: 0,
        severity: "dual-use",
        decision: "allow",
        reviewed: Some("dual-use"),
    },
    Case {
        fixture: "reviewed-dual-use-at-level-0",
        class: Classification::Suspicious,
        verdict: "Dual-use \u{2713}",
        sentence: Some("Powershell eval fetch expression"),
        rows: 0,
        severity: "dual-use",
        decision: "allow",
        reviewed: Some("dual-use"),
    },
    Case {
        fixture: "reviewed-dual-use-at-level-25",
        class: Classification::Suspicious,
        verdict: "Dual-use \u{2713}",
        sentence: Some("Python alphabet substitution decode"),
        rows: 0,
        severity: "dual-use",
        decision: "allow",
        reviewed: Some("dual-use"),
    },
    // One hostile rule does not contest a review that cleared the file.
    Case {
        fixture: "reviewed-good-one-hostile-rule",
        class: Classification::Benign,
        verdict: "Benign \u{2713}",
        sentence: None,
        // The hostile rule, without the suspicious ones beside it.
        rows: 1,
        severity: "benign",
        decision: "allow",
        reviewed: Some("good"),
    },
    Case {
        fixture: "flagged-reason-only",
        class: Classification::Hostile,
        verdict: "Hostile ",
        sentence: Some("Exfiltrates credentials, installs backdoor"),
        rows: 0,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
    Case {
        fixture: "flagged-reason-and-findings",
        class: Classification::Hostile,
        verdict: "Hostile ",
        sentence: Some("Foxveil stealer indicators"),
        rows: 3,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
    Case {
        fixture: "flagged-at-level-12",
        class: Classification::Hostile,
        verdict: "Hostile ",
        sentence: Some("obfuscated JS payload execution"),
        rows: 3,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
    Case {
        fixture: "flagged-by-threat-intel",
        class: Classification::Hostile,
        verdict: "Hostile \u{2691}",
        sentence: Some("Teampcp litellm 107 sdist maturin cook tamper"),
        // The hostile rule is the sentence; the suspicious one beside it is
        // left out.
        rows: 0,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
];

fn fixture(name: &str) -> serde_json::Value {
    let path = format!("{}/testdata/uplink/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The verdict the lookup client adopts from `body`, judged at [`NOW`].
fn adopted(body: &serde_json::Value) -> Option<Verdict> {
    let record = serde_json::from_value(body.clone()).expect("a lookup record");
    let now = crate::corpus_precheck::parse_rfc3339_epoch(NOW).expect("a time");
    let max_age = crate::corpus_precheck::DEFAULT_MAX_AGE.as_secs();
    match crate::corpus_precheck::service_standing(record, max_age, now) {
        Standing::Adopt(verdict) => Some(verdict),
        Standing::SkipBenign | Standing::Analyze => None,
    }
}

/// Whether `verdict` is shown in place of an analysis here, for a run that
/// files to no hopper and a file no bloom filter convicts.
fn shown_alone(verdict: &Verdict) -> bool {
    adopts(verdict, None, false)
}

/// The plain terminal card for `verdict`, graded `class`.
fn card(body: &serde_json::Value, verdict: &Verdict, class: Classification) -> String {
    let mut out = Vec::new();
    write_remote_verdict(
        &mut out,
        Remote {
            label: "/Downloads/artifact.zip",
            sha256: body["sha256"].as_str().expect("a digest"),
            purl: body["purl"].as_str(),
            verdict,
            class,
            budget: 25,
            bloom_mark: None,
        },
        OutputFormat::Terminal,
    )
    .expect("write");
    String::from_utf8(out).expect("utf-8")
}

/// The server's `/v1` decision for the same answer, as JSON.
fn decision(
    body: &serde_json::Value,
    verdict: &Verdict,
    class: Classification,
) -> serde_json::Value {
    let sha = body["sha256"].as_str().expect("a digest");
    serde_json::to_value(crate::server::decision::V1Decision::adopted(
        "/Downloads/artifact.zip",
        sha,
        body["purl"].as_str(),
        verdict,
        class,
        25,
    ))
    .expect("serializes")
}

/// `body` as a schema 2 server sends the same row: a legacy review sentence
/// becomes `label` and leaves `reason`.
fn labelled(body: &serde_json::Value) -> Option<serde_json::Value> {
    let label = body["reason"]
        .as_str()
        .and_then(ReviewLabel::from_legacy_reason)?;
    let mut current = body.clone();
    let row = current.as_object_mut()?;
    row.remove("reason");
    row.insert("label".to_owned(), label.as_str().into());
    row.insert("schema".to_owned(), crate::server::decision::SCHEMA.into());
    Some(current)
}

#[test]
fn captured_answers_blend_into_the_card_and_decision_they_should() {
    for case in CASES {
        let body = fixture(case.fixture);
        let shapes = std::iter::once(("captured", body.clone()))
            .chain(labelled(&body).map(|current| ("labelled", current)));
        let mut cards = Vec::new();
        for (shape, body) in shapes {
            let at = format!("{} ({shape})", case.fixture);
            let verdict = adopted(&body).unwrap_or_else(|| panic!("{at}: not adopted"));
            assert!(shown_alone(&verdict), "{at}: analyzed here instead");
            assert_eq!(
                verdict.reviewed.map(ReviewLabel::as_str),
                case.reviewed,
                "{at}: review"
            );
            let class = adopted_class(&verdict, None).expect("a level");
            assert_eq!(class, case.class, "{at}: class");

            let card = card(&body, &verdict, class);
            let lines: Vec<&str> = card.lines().collect();
            // The verdict follows the name, and the identity when that stands
            // on a line of its own beneath a long name.
            let judged = lines
                .iter()
                .skip(2)
                .take(2)
                .map(|line| line.trim_start())
                .find(|line| {
                    ["Hostile", "Suspicious", "Benign", "Dual-use"]
                        .iter()
                        .any(|word| line.starts_with(word))
                })
                .unwrap_or_else(|| panic!("{at}: no verdict line\n{card}"));
            assert!(judged.starts_with(case.verdict), "{at}: verdict\n{card}");
            let sentence = judged.split_once(" \u{b7} ").map(|(_, sentence)| sentence);
            assert_eq!(sentence, case.sentence, "{at}: sentence\n{card}");
            let rows = lines
                .iter()
                .filter(|line| line.trim_start().starts_with('\u{2570}'))
                .count();
            assert_eq!(rows, case.rows, "{at}: rules listed\n{card}");
            for canned in ["by review", "Reviewed as", "AI disagrees", "despite"] {
                assert!(
                    !card.contains(canned),
                    "{at}: {canned:?} on the card\n{card}"
                );
            }

            let wire = decision(&body, &verdict, class);
            assert_eq!(wire["severity"], case.severity, "{at}: severity");
            assert_eq!(wire["decision"], case.decision, "{at}: decision");
            assert_eq!(
                wire["label"].as_str(),
                case.reviewed,
                "{at}: reviewed on the wire"
            );
            assert!(
                wire["reason"]
                    .as_str()
                    .and_then(ReviewLabel::from_legacy_reason)
                    .is_none(),
                "{at}: a review sentence on the wire: {wire}"
            );
            cards.push(card);
        }
        cards.dedup();
        assert_eq!(
            cards.len(),
            1,
            "{}: the two shapes render apart",
            case.fixture
        );
    }
}

/// A threat-feed citation is the verdict's flag, with the count of feeds
/// when the answer carries one; the feed's own words lead only where no rule
/// says what the artifact does.
#[test]
fn a_citation_is_the_verdicts_flag() {
    let body = fixture("flagged-by-threat-intel");
    let mut verdict = adopted(&body).expect("adopted");
    let judged = |verdict: &Verdict| {
        let card = card(&body, verdict, Classification::Hostile);
        card.lines()
            .nth(2)
            .expect("a verdict line")
            .trim_start()
            .to_owned()
    };
    assert_eq!(
        judged(&verdict),
        "Hostile \u{2691} \u{b7} Teampcp litellm 107 sdist maturin cook tamper"
    );
    for finding in &mut verdict.findings {
        if finding.id.starts_with(INTEL_PREFIX) {
            finding.feeds = Some(9);
        }
    }
    assert!(judged(&verdict).starts_with("Hostile \u{2691}9 \u{b7} "));
    verdict.findings.retain(|f| f.id.starts_with(INTEL_PREFIX));
    assert_eq!(
        judged(&verdict),
        "Hostile \u{2691}9 \u{b7} Cited as malicious by 9 independent threat intelligence sources."
    );
}

/// Uplink's known-good filters answer for bytes nothing analyzed: clean, with
/// no engine and no date. The answer is kept, never stands in on the rules'
/// account (the caller decides whether this machine's own filters would pass
/// the file over), and as a juror clears a model's verdict no rule backs.
#[test]
fn a_known_good_vouch_is_kept_and_clears_a_model_only_verdict() {
    let body = fixture("known-good-vouch");
    let verdict = adopted(&body).expect("kept, though it carries no date");
    assert!(verdict.vouches());
    assert!(!shown_alone(&verdict));
    let ml = crate::interpret::LevelContext {
        fired: Level::At(2),
        active: Some(crate::model::DEFAULT_SEVERITY_LEVEL),
        grid_max: 25000,
    };
    // pillow-13.0.0.tar.gz as the model graded it here: hostile at level 2,
    // with no suspicious or hostile rule.
    let local = (Classification::Hostile, Level::At(2));
    assert_eq!(
        weigh(local, &verdict, None, 0, false, ml),
        Some((Classification::Benign, Level::Clean))
    );
}

/// `file`, a 98.6 MB 7z of 14,760 members, as this run and Uplink each read
/// it. Here the archive route's model fired at level 1 with no suspicious or
/// hostile rule on any member; Uplink's analysis three days earlier, under
/// older rules, found nothing. The answer cannot stand in (older rules never
/// clear a file unseen), and as a juror it overturns the verdict only because
/// nothing here names a reason for it.
#[test]
fn a_clean_analysis_overturns_a_verdict_no_rule_backs() {
    let body = fixture("clean-analysis-older-rules");
    let verdict = adopted(&body).expect("a clean analysis three days old is kept");
    assert!(!verdict.vouches());
    assert!(!shown_alone(&verdict));
    let ml = crate::interpret::LevelContext {
        fired: Level::At(1),
        active: Some(crate::model::DEFAULT_SEVERITY_LEVEL),
        grid_max: 25000,
    };
    let local = (Classification::Hostile, Level::At(1));
    assert_eq!(
        weigh(local, &verdict, None, 0, false, ml),
        Some((Classification::Benign, Level::Clean))
    );
    assert_eq!(weigh(local, &verdict, None, 0, true, ml), None);
}

/// An answer that flags a file and says nothing a reader can use is not shown
/// alone: the file is analyzed here, and the answer weighs in as a juror. It
/// raises a file found clean one step, and leaves a hostile one where it is.
#[test]
fn an_unexplained_flag_is_weighed_against_an_analysis() {
    let body = fixture("flagged-unexplained");
    let verdict = adopted(&body).expect("adopted");
    assert!(!shown_alone(&verdict));
    let ml = crate::interpret::LevelContext {
        fired: Level::Clean,
        active: Some(crate::model::DEFAULT_SEVERITY_LEVEL),
        grid_max: 25000,
    };
    let raised = weigh(
        (Classification::Benign, Level::Clean),
        &verdict,
        None,
        0,
        false,
        ml,
    );
    assert_eq!(
        raised.map(|(class, _)| class),
        Some(Classification::Suspicious)
    );
    let hostile = (Classification::Hostile, Level::At(0));
    assert_eq!(weigh(hostile, &verdict, None, 0, true, ml), None);
}
