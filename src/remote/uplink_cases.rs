//! Uplink answers captured from a real `atomscan ~/Downloads` run, taken
//! through the client's whole blend: standing as the lookup client judges
//! it, whether it stands in for an analysis, graded at the default level and
//! settled by its review, rendered as the terminal card, and answered as the
//! server's `/v1` decision.
//!
//! The bodies under `testdata/uplink/` are the open API's answers verbatim,
//! fetched 2026-12-01. They predate the `reviewed` field and still spell a
//! review as a sentence, so each reviewed case is also run in the shape a
//! current server sends for the same row: the label in `reviewed`, the
//! sentence gone. The two must blend and render identically.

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
    /// The card's stamp, up to the name: `HOSTILE[reviewed]`, or the word and
    /// its opening bracket where a percentage follows.
    stamp: &'static str,
    /// The reason line's text, when the card has one.
    reason: Option<&'static str>,
    /// Finding rows on the card.
    rows: usize,
    severity: &'static str,
    decision: &'static str,
    reviewed: Option<&'static str>,
}

const CASES: &[Case] = &[
    Case {
        fixture: "reviewed-bad-pe-installer",
        class: Classification::Hostile,
        stamp: "HOSTILE[reviewed]",
        reason: None,
        rows: 3,
        severity: "hostile",
        decision: "block",
        reviewed: Some("bad"),
    },
    Case {
        fixture: "reviewed-dual-use-no-findings",
        class: Classification::Suspicious,
        stamp: "DUAL-USE[reviewed]",
        reason: None,
        rows: 0,
        severity: "dual-use",
        decision: "allow",
        reviewed: Some("dual-use"),
    },
    Case {
        fixture: "reviewed-dual-use-at-level-0",
        class: Classification::Suspicious,
        stamp: "DUAL-USE[reviewed]",
        reason: None,
        rows: 1,
        severity: "dual-use",
        decision: "allow",
        reviewed: Some("dual-use"),
    },
    Case {
        fixture: "reviewed-dual-use-at-level-25",
        class: Classification::Suspicious,
        stamp: "DUAL-USE[reviewed]",
        reason: None,
        rows: 1,
        severity: "dual-use",
        decision: "allow",
        reviewed: Some("dual-use"),
    },
    // One hostile rule does not contest a review that cleared the file.
    Case {
        fixture: "reviewed-good-one-hostile-rule",
        class: Classification::Benign,
        stamp: "BENIGN[reviewed]",
        reason: None,
        rows: 3,
        severity: "benign",
        decision: "allow",
        reviewed: Some("good"),
    },
    Case {
        fixture: "flagged-reason-only",
        class: Classification::Hostile,
        stamp: "HOSTILE[",
        reason: Some("Exfiltrates credentials, installs backdoor"),
        rows: 0,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
    Case {
        fixture: "flagged-reason-and-findings",
        class: Classification::Hostile,
        stamp: "HOSTILE[",
        reason: Some("Foxveil stealer indicators"),
        rows: 3,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
    Case {
        fixture: "flagged-at-level-12",
        class: Classification::Hostile,
        stamp: "HOSTILE[",
        reason: Some("obfuscated JS payload execution"),
        rows: 3,
        severity: "hostile",
        decision: "block",
        reviewed: None,
    },
    Case {
        fixture: "flagged-by-threat-intel",
        class: Classification::Hostile,
        stamp: "HOSTILE[",
        reason: None,
        rows: 3,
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
    explained(verdict) && stands_in(verdict, None, false, false, false)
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
    ))
    .expect("serializes")
}

/// `body` as a current server sends the same row: a legacy review sentence
/// becomes the `reviewed` label and leaves `reason`.
fn labelled(body: &serde_json::Value) -> Option<serde_json::Value> {
    let label = body["reason"]
        .as_str()
        .and_then(ReviewLabel::from_legacy_reason)?;
    let mut current = body.clone();
    let row = current.as_object_mut()?;
    row.remove("reason");
    row.insert(
        "reviewed".to_owned(),
        serde_json::json!({"label": label.as_str()}),
    );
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
            assert!(lines[1].starts_with(case.stamp), "{at}: stamp\n{card}");
            let reason = lines
                .iter()
                .find_map(|line| line.strip_prefix(" \u{b7}   "));
            assert_eq!(reason, case.reason, "{at}: reason line\n{card}");
            let rows = lines
                .iter()
                .filter(|line| line.starts_with(" \u{25cf}"))
                .count();
            assert_eq!(rows, case.rows, "{at}: finding rows\n{card}");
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
                wire["reviewed"]["label"].as_str(),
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

/// A threat-feed citation keeps the feed's own words on its row.
#[test]
fn a_citation_row_carries_the_feeds_sentence() {
    let body = fixture("flagged-by-threat-intel");
    let verdict = adopted(&body).expect("adopted");
    let card = card(&body, &verdict, Classification::Hostile);
    assert!(
        card.contains("Cited as malicious by 9 independent threat intelligence sources."),
        "{card}"
    );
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
    let raised = weigh((Classification::Benign, Level::Clean), &verdict, None, ml);
    assert_eq!(
        raised.map(|(class, _)| class),
        Some(Classification::Suspicious)
    );
    let hostile = (Classification::Hostile, Level::At(0));
    assert_eq!(weigh(hostile, &verdict, None, ml), None);
}
