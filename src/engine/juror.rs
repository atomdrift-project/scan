//! The OpenHash juror: what OpenHash's answer for the same bytes, or a person's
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

/// What the OpenHash juror concluded for one analysis ([`jury`]).
pub(super) struct Jury {
    /// OpenHash's answer and what it did to the verdict, when it had one.
    pub(super) openhash: Option<crate::remote::Opinion>,
    /// OpenHash's reason, when the card should carry it.
    pub(super) reason: Option<String>,
    /// Why OpenHash gave no answer, when it was asked for one.
    pub(super) warning: Option<String>,
    /// The verdict after the juror: where it moved `decision`, or `decision`.
    pub(super) shown: Decision,
    /// What a review ruled these bytes to be.
    pub(super) review: Option<ReviewLabel>,
    /// What OpenHash's word did to the verdict.
    pub(super) settled: Option<crate::remote::Settled>,
    /// The intel findings OpenHash raised the verdict on, which lead the card.
    pub(super) citations: Vec<crate::hopper::Finding>,
    /// The bloom-filter mark, dropped when a review cleared the file: a review
    /// outranks this machine's older filter snapshot.
    pub(super) bloom_mark: Option<crate::output::BloomMark>,
}

/// Run the OpenHash juror over `compact`, whose verdict is `decision` after
/// the LLM and `model` before it ([`openhash_opinion`]).
pub(super) fn jury(
    compact: &CompactReport,
    decision: &Decision,
    model: &Decision,
    ours: Option<&crate::corpus_precheck::InstalledTraits>,
    req: &ClassifyRequest<'_>,
) -> Jury {
    // Whether anything can say why the verdict is what it is: a suspicious or
    // hostile rule (which prints a file's card whatever its verdict, and so
    // is worth asking OpenHash about), or an LLM that raised it. Without one
    // the verdict is the model's number alone.
    let named = decision.class > model.class
        || compact
            .files
            .iter()
            .flat_map(|file| &file.findings)
            .any(|finding| compact_crit(finding) >= Criticality::Suspicious);
    // A file too short to mean anything shares its digest with countless
    // others: no OpenHash answer, intel feeds included, speaks for it.
    let sha256 = compact
        .files
        .first()
        .filter(|f| f.size >= crate::analysis::MIN_MEANINGFUL_BYTES)
        .map_or("", |f| f.sha.as_str());
    let hostile = hostile_rules(compact);
    let (openhash, reason, shown) =
        openhash_opinion(sha256, decision, model.level, hostile, named, ours, req);
    // Asked about just now, or before the analysis: either way the verdict
    // stands without its word.
    let warning = match openhash {
        Some(_) => None,
        None => crate::remote::warning(sha256),
    };
    let review = openhash
        .as_ref()
        .and_then(|opinion| opinion.verdict.reviewed);
    let settled = openhash.as_ref().and_then(|o| o.settled(shown.class));
    let citations = openhash
        .iter()
        .filter(|_| settled == Some(crate::remote::Settled::Raised))
        .flat_map(|o| &o.verdict.findings)
        .filter(|f| f.id.starts_with(crate::remote::INTEL_PREFIX))
        .cloned()
        .collect();
    let bloom_mark = req.bloom_mark.filter(|_| review != Some(ReviewLabel::Good));
    Jury {
        openhash,
        reason,
        warning,
        shown,
        review,
        settled,
        citations,
        bloom_mark,
    }
}

/// The OpenHash juror: what Atomdrift OpenHash says of this file, weighed against
/// `decision` under the installed rules `ours` ([`crate::remote::weigh`]).
/// `ml` is where ML alone fired.
///
/// A file this run flags (suspicious or hostile, marked by the bloom filters,
/// or `named`: a suspicious or hostile rule fired, which prints its card, or
/// an LLM raised the verdict) is asked about; any other is weighed only
/// against an answer this run already holds, so its digest is not sent for
/// nothing. `named` is also what a lower answer has to get past
/// ([`crate::remote::weigh`]). OpenHash lends the card its reason when it moved the
/// verdict, when no LLM was asked, or when a review stands behind it. An answer a review settled is not
/// weighed: the review's label decides, against the `hostile` distinct hostile
/// rules that fired here ([`crate::remote::settle`], [`hostile_rules`]).
///
/// Also returns the run's verdict: where the juror moved `decision`, beside
/// the model's numbers, which `decision` keeps as the model and the LLM left
/// them.
fn openhash_opinion(
    sha256: &str,
    decision: &Decision,
    ml: Level,
    hostile: usize,
    named: bool,
    ours: Option<&crate::corpus_precheck::InstalledTraits>,
    req: &ClassifyRequest<'_>,
) -> (Option<crate::remote::Opinion>, Option<String>, Decision) {
    use crate::output::BloomMark;
    if sha256.is_empty() || req.drift_traits != ::drift::Traits::Kept {
        return (None, None, *decision);
    }
    let marked = req
        .bloom_mark
        .is_some_and(|mark| mark == BloomMark::Sighted || mark.is_known_bad());
    let verdict = if marked || named || decision.class != Classification::Benign {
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
        None => crate::remote::weigh(local, &verdict, ours, hostile, named, levels),
    };
    tracing::info!(
        path = req.label,
        sha256,
        local = ?decision.class,
        remote = ?verdict.fires_at,
        reviewed = ?verdict.reviewed,
        hostile_rules = hostile,
        named,
        theirs = verdict.traits_version.as_deref().unwrap_or_default(),
        theirs_at = verdict.traits_at.as_deref().unwrap_or_default(),
        mine = ours.map_or("", |ours| ours.commit.as_str()),
        mark = ?req.bloom_mark,
        moved_to = ?moved_to,
        "OpenHash juror weighed its answer"
    );
    // OpenHash's interpretation, and nothing standing in for one: a finding's
    // sentence is shown where the finding is. A reviewed artifact's reason is
    // kept even beside a local interpretation: it is the reviewer's account
    // when they gave one, and outranks what this machine's model read.
    let reason = verdict.reason.clone().filter(|reason| {
        (moved_to.is_some() || req.interpret.is_none() || verdict.reviewed.is_some())
            && !reason.trim().is_empty()
    });
    let (class, level) = moved_to.unwrap_or((decision.class, decision.level));
    let shown = Decision {
        class,
        level,
        ..*decision
    };
    (
        Some(crate::remote::Opinion {
            verdict,
            local: decision.class,
            moved_to,
        }),
        reason,
        shown,
    )
}
