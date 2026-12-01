//! The Uplink juror: what Uplink's answer for the same bytes, or a person's
//! review of them, does to the verdict this analysis reached.

use std::collections::HashSet;

use cleave::Criticality;
use cleave::types::CompactReport;

use super::compact_crit;
use super::pipeline::ClassifyRequest;
use crate::hopper::ReviewLabel;
use crate::model::{Classification, Decision, Level};

/// How many distinct hostile rules fired anywhere in `report`, members and
/// fetched dependencies included: what a review that cleared the file has to
/// answer to. One rule firing on a dozen members is one rule.
///
/// Read from the compact report, which every output format keeps; the typed
/// one is released early when nothing renders it.
pub(super) fn hostile_rules(report: &CompactReport) -> usize {
    report
        .files
        .iter()
        .flat_map(|file| &file.findings)
        .filter(|finding| compact_crit(finding) == Criticality::Hostile)
        .map(|finding| finding.id.as_str())
        .collect::<HashSet<_>>()
        .len()
}

/// What the card's banner says of Uplink's part in a verdict it moved from
/// `local` to `shown`, raised or lowered. A review's mark on the stamp already
/// says who settled it, so only a cleared file the rules still contest is
/// spelled out.
pub(super) fn uplink_note(
    review: Option<ReviewLabel>,
    shown: Classification,
    local: Classification,
) -> Option<String> {
    match review {
        Some(ReviewLabel::Good) if shown != Classification::Benign => {
            Some("cleared by review".to_string())
        }
        // Either direction is said: a verdict Uplink lowered under newer
        // rules is no less its doing than one it raised.
        None if shown > local => Some("via Uplink".to_string()),
        None if shown < local => Some("lowered by Uplink".to_string()),
        Some(_) | None => None,
    }
}

/// The Uplink juror: what Atomdrift Uplink says of this file, weighed against
/// `decision` under the installed rules `ours` ([`crate::remote::weigh`]).
/// `ml` is where ML alone fired.
///
/// A file this run flags (suspicious or hostile, or marked by the bloom
/// filters) is asked about; any other is weighed only against an answer this
/// run already holds, so its digest is not sent for nothing. Uplink lends the
/// card its reason when it moved the verdict, or when no LLM was asked. An
/// answer a review settled is not weighed: the review's label decides, against
/// the `hostile` distinct hostile rules that fired here
/// ([`crate::remote::settle`], [`hostile_rules`]).
///
/// Also returns the run's verdict: where the juror moved `decision`, beside
/// the model's numbers, which `decision` keeps as the model and the LLM left
/// them.
pub(super) fn uplink_opinion(
    sha256: &str,
    decision: &Decision,
    ml: Level,
    hostile: usize,
    ours: Option<&crate::corpus_precheck::InstalledTraits>,
    req: &ClassifyRequest<'_>,
) -> (Option<crate::remote::Opinion>, Option<String>, Decision) {
    use crate::output::BloomMark;
    if sha256.is_empty() {
        return (None, None, *decision);
    }
    let marked = req
        .bloom_mark
        .is_some_and(|mark| mark == BloomMark::Sighted || mark.is_known_bad());
    let verdict = if marked || decision.class != Classification::Benign {
        crate::remote::second_opinion(sha256)
    } else {
        crate::remote::remembered(sha256)
    };
    let Some(verdict) = verdict else {
        return (None, None, *decision);
    };
    let levels = crate::interpret::LevelContext {
        fired: ml,
        active: req.model.active_level(),
        grid_max: req.model.grid_max(),
    };
    let local = (decision.class, decision.level);
    let moved_to = match verdict.reviewed {
        Some(label) => crate::remote::settle(local, label, hostile, levels),
        None => crate::remote::weigh(local, &verdict, ours, hostile, levels),
    };
    tracing::info!(
        path = req.label,
        sha256,
        local = ?decision.class,
        remote = ?verdict.fires_at,
        reviewed = ?verdict.reviewed,
        hostile_rules = hostile,
        theirs = verdict.traits_version.as_deref().unwrap_or_default(),
        theirs_at = verdict.traits_at.as_deref().unwrap_or_default(),
        theirs_feed = verdict.feed.as_deref().unwrap_or_default(),
        mine = ours.map_or("", |ours| ours.commit.as_str()),
        mark = ?req.bloom_mark,
        moved_to = ?moved_to,
        "Uplink juror weighed its answer"
    );
    let reason = verdict
        .reason
        .clone()
        .or_else(|| verdict.findings.iter().find_map(|f| f.desc.clone()))
        .filter(|reason| {
            (moved_to.is_some() || req.interpret.is_none()) && !reason.trim().is_empty()
        });
    let (class, level) = moved_to.unwrap_or((decision.class, decision.level));
    let shown = Decision {
        class,
        level,
        ..*decision
    };
    (
        Some(crate::remote::Opinion { verdict, moved_to }),
        reason,
        shown,
    )
}
