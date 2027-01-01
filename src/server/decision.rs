//! The v1 decision layer: turning a verdict into an answer a firewall can act on.
//!
//! Everything downstream of us is a gate in someone's `npm install`. It does not
//! want a verdict object, it wants to know whether to let the package through —
//! so this module owns the one mapping that answers that, and the wire names for
//! it.
//!
//! The mapping is deliberately a pure function of the stored verdict and the
//! caller's threshold. A verdict's `lvl` is a property of the file and the model,
//! not of anyone's policy (see `model::verdict_for_level`), which is
//! what lets one cached envelope serve every caller whatever threshold they set.
//! Nothing here may consult server state, or that stops being true.

use serde::Serialize;

use crate::model::Level;

/// The budget applied when a caller names none: this server's own operating
/// point.
///
/// Not a number of its own. `--level` already resolves through CLI flag, then
/// the model bundle's baked-in `default_severity_level`, then
/// [`crate::model::DEFAULT_SEVERITY_LEVEL`] — and a second constant beside that
/// chain would be a fourth opinion that drifts from the three. A caller who
/// sends no threshold gets the one this deploy was tuned for, which is the only
/// default that stays true when the model is retuned.
///
/// `None` is manual-threshold mode, where no level table applies at all; the
/// fallback const stands in so the parameter still has a meaning, though
/// [`decide`] answers `Unanalyzed` for such verdicts regardless.
#[must_use]
pub fn default_budget(server_level: Option<u16>) -> u16 {
    server_level.unwrap_or(crate::model::DEFAULT_SEVERITY_LEVEL)
}

pub use crate::model::FprSelection;

/// The grid a stored verdict is read against.
///
/// A stored verdict does not carry the grid it came from, and production grids
/// run to 25000, so the suspicious ceiling is the model's own
/// `suspicious_ceiling(budget, GRID_MAX)` — one rule, not a copy of it.
/// `agrees_with_the_model_grid` pins the two together.
const GRID_MAX: u16 = 25_000;

/// What a caller should do about this package.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Analyzed, and not hostile at the caller's threshold.
    Allow,
    /// Analyzed, and hostile at the caller's threshold.
    Block,
    /// Nobody has analyzed this. Nothing is wrong; there is simply no answer.
    Unanalyzed,
    /// We failed. This says nothing about the package.
    ///
    /// Kept rigorously distinct from [`Self::Unanalyzed`]: a caller may reasonably
    /// install unanalyzed packages while refusing to install anything during an
    /// outage, or exactly the reverse, and collapsing the two takes that choice
    /// away from them.
    Unavailable,
}

impl Severity {
    /// The same grade under its wire name.
    const fn of(class: crate::model::Classification) -> Self {
        match class {
            crate::model::Classification::Benign => Self::Benign,
            crate::model::Classification::Suspicious => Self::Suspicious,
            crate::model::Classification::Hostile => Self::Hostile,
        }
    }
}

/// How bad the artifact is, independent of anyone's threshold.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Fires at no level, or only above the suspicious ceiling.
    Benign,
    /// Fires, but only under a budget looser than the ceiling.
    Suspicious,
    /// Fires at or under the caller's budget.
    ///
    /// The same word [`crate::model::Classification`] uses, deliberately. This
    /// enum exists only because that one serializes as an ordinal and the wire
    /// wants a name — it is not a second opinion about what the grades are, and
    /// `agrees_with_the_model_grid` holds the two together.
    Hostile,
    /// A review ruled it dual-use: legitimate, but capable of misuse. No
    /// level says this; it is a person's label, carried in `label`, and
    /// it is never a block.
    #[serde(rename = "dual-use")]
    DualUse,
}

/// `decided` as a review's ruling leaves it. A dual-use artifact is called
/// that and allowed, whatever level its capabilities fire at; cleared and
/// convicted ones already arrive at the level the review set. An artifact
/// with no level stays unanalyzed.
fn reviewed_as(
    decided: (Decision, Severity),
    review: Option<crate::hopper::ReviewLabel>,
) -> (Decision, Severity) {
    match (decided.0, review) {
        (Decision::Allow | Decision::Block, Some(crate::hopper::ReviewLabel::DualUse)) => {
            (Decision::Allow, Severity::DualUse)
        }
        _ => decided,
    }
}

/// The level a client rescores for a grade that was assigned rather than
/// measured, so the grade never travels as a flag a client must know about.
///
/// `level` stands when it already reads as `class` at the recommended budget.
/// Otherwise the grade moves to the level that says it at every preset a
/// client may pick: hostile fires at every budget, benign at none, and
/// suspicious sits mid-band.
fn assigned_level(class: crate::model::Classification, level: Level, cutoff: Option<u16>) -> Level {
    let (budget, maximum) = match cutoff {
        Some(cutoff) => (cutoff, crate::model::MAX_FPR),
        None => (crate::model::DEFAULT_SEVERITY_LEVEL, GRID_MAX),
    };
    if decide_with_max(level, budget, maximum).1 == Severity::of(class) {
        return level;
    }
    match class {
        crate::model::Classification::Hostile => Level::At(0),
        crate::model::Classification::Benign => Level::Clean,
        crate::model::Classification::Suspicious => Level::At(mid_band(cutoff)),
    }
}

/// The middle of the suspicious band at `cutoff`, where a suspicious grade
/// nothing measured is placed.
fn mid_band(cutoff: Option<u16>) -> u16 {
    crate::model::suspicious_level(cutoff, 0.5, crate::model::MAX_FPR)
}

/// `level`, held at least as strong as mid-band: what an uncorroborated
/// threat-feed sighting is worth, and where a clearing that two or more
/// distinct hostile rules contest is held ([`crate::remote::reviewed_class`]).
fn at_least_suspicious(level: Level, cutoff: Option<u16>) -> Level {
    let mid = mid_band(cutoff);
    match level {
        Level::At(lvl) if lvl <= mid => level,
        _ => Level::At(mid),
    }
}

/// The decision and severity of a file the CLI graded `class`, which a review
/// may have ruled on.
fn graded_as(
    class: crate::model::Classification,
    review: Option<crate::hopper::ReviewLabel>,
) -> (Decision, Severity) {
    let severity = Severity::of(class);
    let decided = if severity == Severity::Hostile {
        Decision::Block
    } else {
        Decision::Allow
    };
    reviewed_as((decided, severity), review)
}

/// The decision and severity for one artifact at one caller's budget.
///
/// The two arguments share a scale and are different things, which is the
/// distinction this whole layer turns on and the one the wire names carry:
/// `fires_at` is measured — the tightest budget at which *this artifact* grades
/// hostile — while `budget` is the caller's chosen pool-adjusted FP level
/// (one FP plus an estimated (L-1)/100M for positive L). Mirrors `verdict_for_level(fired_level,
/// level, ..)`, whose two parameters are that same pair.
///
/// [`Level::Manual`] answers [`Decision::Unanalyzed`] rather than guessing: no
/// level table applies to such a verdict, so no budget can be evaluated against
/// it, and saying so is honest where allowing it would not.
#[must_use]
pub fn decide(fires_at: Level, budget: u16) -> (Decision, Severity) {
    decide_with_max(fires_at, budget, GRID_MAX)
}

fn decide_with_max(fires_at: Level, budget: u16, max_fpr: u16) -> (Decision, Severity) {
    match fires_at {
        Level::Manual => (Decision::Unanalyzed, Severity::Benign),
        Level::At(lvl) if lvl <= budget => (Decision::Block, Severity::Hostile),
        Level::At(lvl) if lvl <= crate::model::suspicious_ceiling(budget, max_fpr) => {
            (Decision::Allow, Severity::Suspicious)
        }
        Level::Clean | Level::At(_) => (Decision::Allow, Severity::Benign),
    }
}

/// `level` as a probability, so `likelihood` never disagrees with the level a
/// client rescores. A conviction is certain.
fn likelihood_of(
    level: Level,
    default_fpr: Option<u16>,
    review: Option<crate::hopper::ReviewLabel>,
) -> Option<f64> {
    if review == Some(crate::hopper::ReviewLabel::Bad) {
        return Some(1.0);
    }
    match level {
        Level::At(_) => crate::engine::level_confidence_for(level, default_fpr)
            .map(|pct| f64::from(pct) / 100.0),
        Level::Clean => Some(0.0),
        Level::Manual => None,
    }
}

/// The version of the decision's shape, sent as `schema` with every one. It
/// rises when what a decision says changes, and from 2 on only by adding: a
/// reader of an earlier schema still reads a later one. A cache in front of
/// us serves an answer only to callers whose `min_schema` it meets. An answer
/// with no `schema` is 1.
///
/// 2: `fires_at` is the level, and `label` and `findings` say why. A review
/// is `label`, never a sentence in `reason`; outside evidence is an `intel/`
/// finding (`intel/feed/…`, `intel/ref/…`); `own_fires_at` and `feed`
/// are gone, since `traits_at` dates rules the same way on every feed.
///
/// 3: a finding says where, never what. A rule's `file` is the path inside
/// the artifact (absent for the artifact itself), beside `off` and `line`; a
/// reference names what it points at (`pkg` or `url`, `sha256`, `fires_at`);
/// a citation counts its `feeds`. `reason` is only the interpreting model's
/// sentence. A digest, or one artifact asked about alone, is answered with
/// what hopper holds rather than the known-good filters' word.
///
/// 4: `ingested_at` says when the bytes were first received, so a reader can
/// keep an answer about long-known bytes longer than one about new ones.
pub const SCHEMA: u8 = 4;

/// One decision, as it goes on the wire.
///
/// The core fields are always present (`null` when unknown and `[]` when empty)
/// so a caller writes one code path against a shape that does not move; optional
/// context fields (`url`, CLI-only keys, `cutoff`, `likelihood`, and boolean
/// markers) are omitted when they do not apply.
#[derive(Clone, Debug, serde::Serialize)]
pub struct V1Decision {
    pub(super) decision: Decision,
    pub(super) purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<String>,
    /// The file a CLI scan was asked about. Absent from the server, whose
    /// callers name artifacts by package, URL or upload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) path: Option<String>,
    /// For a CLI process scan: the PIDs running the binary, and whether it was
    /// deleted from disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pids: Option<Vec<u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) deleted: Option<bool>,
    /// For an artifact that was not analyzed here: what answered for it,
    /// `openhash`, or for a CLI file also `bloom`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) source: Option<&'static str>,
    pub(super) sha256: Option<String>,
    pub(super) severity: Option<Severity>,
    /// The tightest pool-adjusted false-positive level at which
    /// this artifact grades hostile — lower being worse, and `-1` meaning it
    /// fires at none. A property of the file and the model: measured, never
    /// chosen, which is what separates it from the caller's own
    /// `false_positive_budget` that it is compared against. Present so a caller
    /// can tune that budget against real numbers; `null` when there is none.
    pub(super) fires_at: Level,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cutoff: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) likelihood: Option<f64>,
    pub(super) reason: Option<String>,
    /// What this answer went without, for a person to read: that OpenHash was
    /// wanted and why it could not be asked ([`crate::remote::warning`]). The
    /// decision stands on everything else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) warning: Option<String>,
    /// A person's ruling on these bytes: `good`, `bad` or `dual-use`. It
    /// outranks what was measured, and `reason` and `findings` still say what
    /// that was. `null` when no review settled them.
    pub(super) label: Option<crate::hopper::ReviewLabel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) verdict_source: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) evidence: Vec<serde_json::Value>,
    pub(super) findings: Vec<V1Finding>,
    pub(super) engine_version: Option<String>,
    /// The traits revision the verdict was reached under: equal to a reader's
    /// own, it says the reader's rules would reach the same verdict. `null`
    /// when the answer names no analyzer, which a reader must treat as rules
    /// it cannot identify, never as its own.
    pub(super) traits_version: Option<String>,
    /// When those traits were committed (RFC 3339), on whichever feed: how
    /// new the rules are against a reader's own. `null` when the answer does
    /// not say, which a reader must not take for newer.
    pub(super) traits_at: Option<String>,
    pub(super) analyzed_at: Option<String>,
    /// When these bytes were first received (RFC 3339): by hopper, or for an
    /// answer this server holds alone, when it first judged them. How long a
    /// reader may keep the answer grows with it: a sample first seen minutes
    /// ago may yet be found out. `null` when nothing says.
    pub(super) ingested_at: Option<String>,
    /// Inline release-drift outcome when `--drift` ran on this artifact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) drift: Option<crate::drift::ScanDrift>,
    /// [`SCHEMA`].
    pub(super) schema: u8,
}

impl V1Decision {
    /// Nobody has analyzed this artifact. Nothing is wrong; there is simply no
    /// answer, and what a caller does about that is their policy to set.
    #[must_use]
    pub fn unanalyzed(sha: Option<&str>, purl: Option<&str>) -> Self {
        Self::empty(Decision::Unanalyzed, sha, purl)
    }

    /// We could not answer. Deliberately carries no severity, no level and no
    /// findings: this decision is about us, not about the artifact, and a
    /// caller must not be able to read anything into it.
    #[must_use]
    pub fn unavailable(sha: Option<&str>, purl: Option<&str>) -> Self {
        Self::empty(Decision::Unavailable, sha, purl)
    }

    /// What the filters alone justify, for an artifact no stored verdict and no
    /// corpus record covers. `None` when the filters had no opinion.
    ///
    /// `engine_version` and `analyzed_at` stay `None`, which is the whole
    /// contract: an engine is what separates a measurement from a citation, so
    /// a caller (and any cache in front of us) can tell this from a scan we
    /// ran, and
    /// `/v1/analyze` is free to replace it with a real one.
    ///
    /// Levels come from [`crate::lookup::bloom_claim`] — the loosest each tier
    /// can justify, since a filter carries membership and not a measurement.
    pub(super) fn bloom(
        d: crate::bloom_repo::Decision,
        sha: Option<&str>,
        purl: Option<&str>,
        budget: u16,
    ) -> Option<Self> {
        let claim = crate::lookup::bloom_claim(d)?;
        let (decided, severity) = decide(claim.lvl, budget);
        Some(Self {
            severity: Some(severity),
            fires_at: claim.lvl,
            // A known-good filter hit is clean (0.0); non-skip filter hits carry
            // membership rather than a measurement, so likelihood stays omitted.
            likelihood: (claim.lvl == Level::Clean).then_some(0.0),
            reason: claim.finding.as_ref().map(|f| f.desc.to_owned()),
            findings: claim
                .finding
                .as_ref()
                .map(|f| V1Finding::from_bloom(f, purl))
                .into_iter()
                .collect(),
            ..Self::empty(decided, sha, purl)
        })
    }

    pub(super) fn empty(decided: Decision, sha: Option<&str>, purl: Option<&str>) -> Self {
        Self {
            decision: decided,
            purl: purl.map(str::to_owned),
            url: None,
            path: None,
            pids: None,
            deleted: None,
            source: None,
            sha256: sha.map(str::to_owned),
            severity: None,
            fires_at: Level::Manual,
            reason: None,
            warning: None,
            label: None,
            findings: Vec::new(),
            engine_version: None,
            traits_version: None,
            traits_at: None,
            analyzed_at: None,
            ingested_at: None,
            cutoff: None,
            likelihood: None,
            drift: None,
            verdict_source: None,
            evidence: Vec::new(),
            schema: SCHEMA,
        }
    }

    /// Whether this says something about the artifact rather than about us,
    /// and says it because an engine of ours measured it.
    ///
    /// `unanalyzed` reports that nobody has analyzed it, which is precisely what
    /// `/v1/analyze` exists to fix, and `unavailable` reports that we could not
    /// find out. Neither may stand in for a run.
    ///
    /// Nor may a level derived from threat-feed citations, and that one is the
    /// easy miss: it carries a real `decision`, so it reads as a verdict at
    /// every glance. Standing in for the run would mean an artifact nobody has
    /// analyzed never gets analyzed — the caller is told `block`, the corpus
    /// learns nothing, and the gap the derived level papers over stays open for
    /// good. An engine is exactly what separates a measurement from a citation,
    /// so an engine is what is asked for.
    #[must_use]
    pub fn is_verdict(&self) -> bool {
        !matches!(self.decision, Decision::Unanalyzed | Decision::Unavailable)
            && self.engine_version.is_some()
    }

    /// Anything that answers the caller's question, measured or not.
    ///
    /// Wider than [`Self::is_verdict`] on purpose, and the difference is a
    /// policy choice rather than an oversight. `is_verdict` remains the strict
    /// question — is this a measurement of ours — and downstream still asks it
    /// by looking for an engine. This one governs whether `/v1/analyze` may
    /// answer at all, where the operator's judgement is that a fast answer from
    /// what we already know beats spending a slot to rediscover it.
    ///
    /// The cost is real and worth naming: for an artifact nobody has analyzed
    /// and a feed has cited, this answers from the citation and the analysis
    /// never happens, so the corpus does not learn. `?fresh=1` is the escape
    /// hatch for a caller who needs the measurement, and the derived answer
    /// still carries no `engine_version`, so nothing downstream mistakes it for
    /// one.
    ///
    /// `unanalyzed` and `unavailable` are excluded exactly as before: the first is
    /// what `/v1/analyze` exists to fix, the second is a statement about us.
    #[must_use]
    pub fn is_answerable(&self) -> bool {
        !matches!(self.decision, Decision::Unanalyzed | Decision::Unavailable)
            && !self.fires_at.is_manual()
    }

    /// Whether this answer grades its artifact worse than `other` does: a
    /// block over an allow, then the tighter level. Only an answer outranks:
    /// `unanalyzed` and `unavailable` say nothing about the artifact, so they
    /// are never worse than an answer, and an answer is never worse than them.
    #[must_use]
    pub fn outranks(&self, other: &Self) -> bool {
        if !self.is_answerable() || !other.is_answerable() {
            return false;
        }
        match (self.decision, other.decision) {
            (Decision::Block, Decision::Allow) => true,
            (Decision::Allow, Decision::Block) => false,
            _ => match (self.fires_at, other.fires_at) {
                (Level::At(mine), Level::At(theirs)) => mine < theirs,
                (Level::At(_), Level::Clean) => true,
                _ => false,
            },
        }
    }

    /// A verdict this server holds in its own index.
    ///
    /// Takes no digest: a stored verdict always carries its own, and it is the
    /// artifact's identity rather than whatever the caller happened to type.
    #[must_use]
    pub fn stored(v: &crate::lookup::Verdict, purl: Option<&str>, budget: u16) -> Self {
        Self::stored_with_policy(v, purl, FprSelection::Exact(budget))
    }

    /// A verdict this server holds in its own index, graded under `selection`.
    #[must_use]
    pub fn stored_with_policy(
        v: &crate::lookup::Verdict,
        purl: Option<&str>,
        selection: FprSelection,
    ) -> Self {
        let default = v.fpr_policy.map(|p| p.default_fpr);
        let budget = selection.resolve(default);
        let maximum = if default.is_some() {
            crate::model::MAX_FPR
        } else {
            GRID_MAX
        };
        let fires_at = v
            .assigned_class
            .map_or(v.lvl, |class| assigned_level(class, v.lvl, default));
        let (decided, severity) = reviewed_as(decide_with_max(fires_at, budget, maximum), v.label);
        Self {
            decision: decided,
            // The verdict names the artifact it is about; the caller's spelling
            // only fills in what it could not.
            purl: v.purl.clone().or_else(|| purl.map(str::to_owned)),
            url: None,
            path: None,
            pids: None,
            deleted: None,
            source: None,
            sha256: Some(v.sha256.clone()),
            severity: Some(severity),
            fires_at,
            reason: v.why.clone(),
            warning: None,
            label: v.label,
            findings: V1Finding::worth_reporting(v.hits.iter().map(V1Finding::from_hit)),
            engine_version: Some(v.eng.clone()),
            traits_version: v.traits.clone(),
            traits_at: v.traits_at.clone(),
            analyzed_at: Some(v.at.clone()),
            // The index keeps the first verdict filed for these bytes, so its
            // time is when this host first judged them (an explicit refresh
            // restarts it, which only shortens how long the answer is kept).
            ingested_at: Some(v.at.clone()),
            cutoff: default,
            likelihood: likelihood_of(fires_at, default, v.label),
            drift: v.drift.clone(),
            verdict_source: None,
            evidence: Vec::new(),
            schema: SCHEMA,
        }
    }

    /// A record the corpus holds. Decided here rather than there: hopper stores
    /// what an artifact is, and turning that into allow or block is policy this
    /// server owns, so the same budget produces the same answer whichever side
    /// of the index the record came from.
    #[must_use]
    pub fn corpus(
        r: &crate::hopper::Record,
        sha: Option<&str>,
        purl: Option<&str>,
        budget: u16,
    ) -> Self {
        let review = r.review_label();
        let marker = r.decision_marker();
        let mut fires_at = review
            .is_none()
            .then(|| r.assigned_class(marker))
            .flatten()
            .map_or(marker, |class| assigned_level(class, marker, r.default_fpr));
        let contested = review == Some(crate::hopper::ReviewLabel::Good)
            && crate::remote::hostile_rules(&r.findings) >= crate::remote::CONTESTING_HOSTILE_RULES;
        if r.lone_sighting() || contested {
            fires_at = at_least_suspicious(fires_at, r.default_fpr);
        }
        let maximum = if r.default_fpr.is_some() {
            crate::model::MAX_FPR
        } else {
            GRID_MAX
        };
        let (decided, severity) = if r.state == Some(crate::hopper::State::Reference)
            && r.verdict_source.is_some()
            && r.severity.as_deref() == Some("benign")
        {
            (Decision::Allow, Severity::Benign)
        } else {
            reviewed_as(decide_with_max(fires_at, budget, maximum), review)
        };
        let evidence = r
            .evidence
            .iter()
            .map(|item| {
                if item.get("reference").is_some()
                    || item.get("source").and_then(serde_json::Value::as_str) == Some("clamav-db")
                {
                    return item.clone();
                }
                // Private feeds already contribute to the public assessment.
                // Publish their claim without republishing the vendor's details.
                serde_json::json!({"claim": item.get("claim"), "basis": item.get("basis")})
            })
            .collect();
        Self {
            decision: decided,
            purl: r.purl.clone().or_else(|| purl.map(str::to_owned)),
            url: None,
            path: None,
            pids: None,
            deleted: None,
            source: None,
            // Empty is absent. A record standing on threat-feed citations for a
            // package nobody has analyzed names no bytes, and the corpus sends
            // the field as "" rather than omitting it — which would put an
            // empty string where the wire contract says string|null, and where
            // a caller comparing digests to prove two spellings are one thing
            // would find them equal.
            sha256: r
                .sha256
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| sha.map(str::to_owned)),
            severity: Some(severity),
            fires_at,
            cutoff: r.default_fpr,
            likelihood: likelihood_of(fires_at, r.default_fpr, review),
            reason: r.reason.clone(),
            warning: None,
            label: review,
            // What raised the level comes first: when anything did, it is
            // the reason for `fires_at`, and the limit must not cut it.
            findings: V1Finding::worth_reporting(
                r.findings_and_raisers().iter().map(V1Finding::from_corpus),
            ),
            engine_version: r.engine_version.clone(),
            traits_version: r.traits_version.clone().filter(|v| !v.is_empty()),
            traits_at: r.traits_at.clone(),
            analyzed_at: r.analyzed_at.clone(),
            ingested_at: r.ingested_at.clone(),
            drift: None,
            verdict_source: r.verdict_source.clone(),
            evidence,
            schema: SCHEMA,
        }
    }

    /// A file this process analyzed, as the CLI reports it at `path`.
    ///
    /// Decided by the class scan graded the result at, which is the CLI's own
    /// level (`-l`), so the JSON says what the terminal says. The server
    /// reaches the same answer from `fires_at` and its budget; under manual
    /// thresholds, where no budget applies, this still has the class.
    pub(crate) fn scanned(result: &crate::engine::ScanResult, path: &str) -> Self {
        let verdict = crate::lookup::Verdict::from_scan(result, None);
        let review = verdict.label;
        let (decision, severity) = graded_as(result.response_class(), review);
        let cutoff = verdict.fpr_policy.map(|p| p.default_fpr);
        let ruled = matches!(
            review,
            Some(crate::hopper::ReviewLabel::Good | crate::hopper::ReviewLabel::Bad)
        );
        // Under manual thresholds there is no level to rescore, and the class stands.
        let fires_at =
            if verdict.lvl != Level::Manual && (verdict.assigned_class.is_some() || ruled) {
                assigned_level(result.response_class(), verdict.lvl, cutoff)
            } else {
                verdict.lvl
            };
        Self {
            decision,
            purl: verdict.purl,
            url: None,
            path: Some(path.to_owned()),
            pids: result.pids.clone(),
            deleted: result.deleted,
            source: None,
            sha256: Some(verdict.sha256),
            severity: Some(severity),
            fires_at,
            reason: verdict.why,
            warning: result.warning.clone(),
            label: review,
            findings: V1Finding::worth_reporting(verdict.hits.iter().map(V1Finding::from_hit)),
            engine_version: Some(verdict.eng),
            traits_version: verdict.traits,
            traits_at: verdict.traits_at,
            ingested_at: Some(verdict.at.clone()),
            analyzed_at: Some(verdict.at),
            cutoff,
            likelihood: likelihood_of(fires_at, cutoff, review),
            drift: verdict.drift,
            verdict_source: None,
            evidence: Vec::new(),
            schema: SCHEMA,
        }
    }

    /// A file the CLI's filters answered for without analyzing it: known good,
    /// or, in fast mode, in neither set and so left unscanned.
    pub(crate) fn filtered(path: &str, known_good: bool) -> Self {
        let mut d = if known_good {
            Self {
                severity: Some(Severity::Benign),
                fires_at: Level::Clean,
                likelihood: Some(0.0),
                reason: Some("known good".to_owned()),
                ..Self::empty(Decision::Allow, None, None)
            }
        } else {
            Self {
                reason: Some("not in the known sets; not analyzed in fast mode".to_owned()),
                ..Self::empty(Decision::Unanalyzed, None, None)
            }
        };
        d.path = Some(path.to_owned());
        d.source = Some("bloom");
        d
    }

    /// Atomdrift OpenHash's verdict for an artifact, graded at the caller's
    /// `budget`. `None` when it carries no level to grade.
    pub(super) fn openhash(
        sha256: &str,
        purl: Option<&str>,
        verdict: &crate::corpus_precheck::Verdict,
        budget: FprSelection,
    ) -> Option<Self> {
        let budget = budget.resolve(verdict.default_fpr);
        let class = crate::remote::adopted_class(verdict, Some(budget))?;
        Some(Self::adopted(None, sha256, purl, verdict, class))
    }

    /// This decision after a review OpenHash reports ruled its artifact
    /// `label`: the ruling settles the class, against the hostile rules that
    /// fired ([`crate::remote::reviewed_class`]), as it does for an analysis.
    pub(super) fn reviewed(
        mut self,
        label: crate::hopper::ReviewLabel,
        reason: Option<String>,
    ) -> Self {
        use crate::hopper::ReviewLabel;
        use crate::model::Classification;
        let measured = match self.severity {
            Some(Severity::Hostile) => Classification::Hostile,
            Some(Severity::Suspicious | Severity::DualUse) => Classification::Suspicious,
            Some(Severity::Benign) | None => Classification::Benign,
        };
        let hostile =
            crate::remote::distinct_hostile(self.findings.iter().map(|f| (f.id.as_str(), f.crit)));
        let class = crate::remote::reviewed_class(label, measured, hostile);
        let (decision, severity) = graded_as(class, Some(label));
        if matches!(label, ReviewLabel::Good | ReviewLabel::Bad) {
            self.fires_at = assigned_level(class, self.fires_at, self.cutoff);
        }
        self.likelihood = likelihood_of(self.fires_at, self.cutoff, Some(label));
        Self {
            decision,
            severity: Some(severity),
            label: Some(label),
            reason: reason.or(self.reason.take()),
            ..self
        }
    }

    /// An artifact the corpus's verdict was taken for (Atomdrift OpenHash),
    /// graded as `class`: a file the CLI scanned at `path`, or one a server
    /// was asked about.
    pub(crate) fn adopted(
        path: Option<&str>,
        sha256: &str,
        purl: Option<&str>,
        verdict: &crate::corpus_precheck::Verdict,
        class: crate::model::Classification,
    ) -> Self {
        let (decision, severity) = graded_as(class, verdict.reviewed);
        let ruled = matches!(
            verdict.reviewed,
            Some(crate::hopper::ReviewLabel::Good | crate::hopper::ReviewLabel::Bad)
        );
        let fires_at = if verdict.assigned_class.is_some() || ruled {
            assigned_level(class, verdict.fires_at, verdict.default_fpr)
        } else if verdict.uncorroborated_sighting {
            at_least_suspicious(verdict.fires_at, verdict.default_fpr)
        } else {
            verdict.fires_at
        };
        Self {
            decision,
            purl: purl.map(str::to_owned),
            url: None,
            path: path.map(str::to_owned),
            pids: None,
            deleted: None,
            source: Some("openhash"),
            sha256: Some(sha256.to_owned()),
            severity: Some(severity),
            fires_at,
            reason: verdict.reason.clone(),
            warning: None,
            label: verdict.reviewed,
            findings: V1Finding::worth_reporting(
                verdict.findings.iter().map(V1Finding::from_corpus),
            ),
            engine_version: verdict.engine_version.clone(),
            traits_version: verdict.traits_version.clone(),
            traits_at: verdict.traits_at.clone(),
            analyzed_at: verdict.analyzed_at.clone(),
            ingested_at: verdict.ingested_at.clone(),
            cutoff: verdict.default_fpr,
            likelihood: likelihood_of(fires_at, verdict.default_fpr, verdict.reviewed),
            drift: None,
            verdict_source: None,
            evidence: Vec::new(),
            schema: SCHEMA,
        }
    }

    /// A file the CLI could not analyze, and why.
    pub(crate) fn failed(path: &str, error: &str) -> Self {
        Self {
            path: Some(path.to_owned()),
            reason: Some(error.to_owned()),
            ..Self::empty(Decision::Unavailable, None, None)
        }
    }

    /// Attach the reason an `unavailable` came about. `None` leaves the
    /// decision exactly as it was, so the common outage keeps its bare shape.
    #[must_use]
    pub fn because(mut self, reason: Option<&'static str>) -> Self {
        if let Some(reason) = reason {
            self.reason = Some(reason.to_owned());
        }
        self
    }

    /// Answer about the coordinate the caller named, in the spelling they
    /// named it.
    ///
    /// Every key is normalized before it is looked up — PyPI folds `.` and `_`
    /// to `-` per PEP 503, npm scopes are unwrapped, a bare `npm/left-pad` gets
    /// its `pkg:` — and echoing the normalized form back is how
    /// `pkg:pypi/info.gianlucacosta.eos.core@2.0.2` came home answered about
    /// `pkg:pypi/info-gianlucacosta-eos-core@2.0.2`. The same package, and a
    /// caller has no way to know that without implementing PEP 503 themselves.
    ///
    /// That matters most where it is least visible: a lookup may name fifty
    /// packages and the reply is a list, so `purl` is what a caller matches
    /// response to request by. Rewriting the spelling breaks that silently, and
    /// only for the names that happen to contain a `.` or a `_`.
    ///
    /// So the field answers "the package you asked about" and the caller's
    /// bytes are returned unaltered. `sha256` remains the identity, and it is
    /// the field to compare when two spellings must be proven to be one thing.
    #[must_use]
    pub fn asked_about(mut self, asked: Option<&str>) -> Self {
        if let Some(asked) = asked {
            self.purl = Some(asked.to_owned());
        }
        self
    }

    #[must_use]
    pub fn with_url(mut self, url: Option<&str>) -> Self {
        if let Some(url) = url {
            self.url = Some(url.to_owned());
        }
        self
    }
}

/// One finding on the wire.
///
/// Fed from this server's index or from the corpus, which know different
/// amounts about the same thing: a stored hit carries the file and offset it
/// fired on, while the corpus keeps only the trait and its criticality — those
/// details live in the one column a lookup must not read.
///
/// `id` and `crit` are therefore the only fields always present, and the rest
/// are omitted when there is nothing to say rather than sent as null. That is
/// the opposite of the rule the enclosing decision object follows, and the two
/// differ because the questions do. A decision has a FIXED set of things it
/// answers, so a caller writes one code path against nine keys that never move
/// and `"engine_version": null` is itself the answer to "which engine". A
/// finding has no such set: how much is known about one varies by where it came
/// from, four nulls per corpus finding is most of the object, and a reader
/// checking `desc` has to handle absence anyway.
#[derive(Clone, Debug, serde::Serialize)]
pub struct V1Finding {
    pub(super) id: String,
    pub(super) crit: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pkg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) desc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) off: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) line: Option<u64>,
    /// What a reference points at, beyond `pkg`: its URL when it is not a
    /// package, the bytes it resolved to, and their level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sha256: Option<String>,
    #[serde(skip_serializing_if = "Level::is_manual")]
    pub(super) fires_at: Level,
    /// How many independent threat feeds hold it hostile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) feeds: Option<u32>,
}

impl V1Finding {
    pub(super) fn from_hit(h: &crate::lookup::Hit) -> Self {
        let some = |s: &String| (!s.is_empty()).then(|| s.clone());
        Self {
            id: h.id.clone(),
            crit: h.crit,
            file: some(&h.file),
            pkg: some(&h.pkg),
            desc: some(&h.desc),
            off: h.off,
            line: h.line,
            ..Self::bare(h.id.clone(), h.crit)
        }
    }

    /// A finding synthesized from a filter hit. Carries no `file`, `off` or
    /// `line` — a filter knows membership and nothing about where anything
    /// fired — which is the same shape the corpus sends for a citation.
    pub(super) fn from_bloom(c: &crate::lookup::BloomFinding, purl: Option<&str>) -> Self {
        Self {
            id: c.id.to_owned(),
            crit: c.crit,
            file: None,
            pkg: purl.map(str::to_owned),
            desc: Some(c.desc.to_owned()),
            ..Self::bare(c.id.to_owned(), c.crit)
        }
    }

    /// A corpus finding as it arrived: whatever detail the corpus kept goes
    /// out with it.
    pub(crate) fn from_corpus(f: &crate::hopper::Finding) -> Self {
        Self {
            file: f.file.clone(),
            pkg: f.pkg.clone(),
            desc: f.desc.clone(),
            off: f.off,
            line: f.line,
            url: f.url.clone(),
            sha256: f.sha256.clone(),
            fires_at: f.fires_at,
            // A count, or nothing: cited by feeds nobody counted is what the
            // finding's id already says.
            feeds: f.feeds.filter(|feeds| *feeds > 0),
            ..Self::bare(f.id.clone(), f.crit)
        }
    }

    /// A finding that is its id and criticality, and nothing else yet.
    fn bare(id: String, crit: u8) -> Self {
        Self {
            id,
            crit,
            file: None,
            pkg: None,
            desc: None,
            off: None,
            line: None,
            url: None,
            sha256: None,
            fires_at: Level::Manual,
            feeds: None,
        }
    }

    /// The findings worth putting on the wire: the strongest few, worst first.
    ///
    /// The corpus already decides this in a trigger — `crit >= 4`, ordered by
    /// criticality, at most three — and a decision answered from this server's
    /// own index has to land on the same set, or one artifact reads differently
    /// depending on which side of the index happened to answer. Applying it
    /// here rather than trusting each source keeps the two in step by
    /// construction; on corpus records it is a no-op.
    ///
    /// A benign artifact clears the bar with nothing, and that is the intended
    /// answer rather than a gap to fill: ten "Rust test marker" hits explain
    /// nothing about an allow, and listing them invites a caller to read
    /// significance into noise.
    pub(crate) fn worth_reporting(all: impl Iterator<Item = Self>) -> Vec<Self> {
        let mut kept: Vec<Self> = all.filter(|f| f.crit >= REPORT_MIN_CRIT).collect();
        // Stable, so equal criticalities keep the order their source listed
        // them in — the same tiebreak as the trigger's `ORDER BY crit DESC,
        // ord`.
        kept.sort_by_key(|f| std::cmp::Reverse(f.crit));
        kept.truncate(REPORT_LIMIT);
        kept
    }
}

/// Suspicious and above. Below this a trait is an observation, not a reason.
const REPORT_MIN_CRIT: u8 = 4;

/// Enough to show why, few enough to read. Matches the corpus's `LIMIT 3`.
const REPORT_LIMIT: usize = 3;

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored verdict about one artifact, at the default budget.
    fn stored_at(lvl: Level) -> V1Decision {
        let verdict = crate::lookup::Verdict {
            sha256: "a".repeat(64),
            lvl,
            fpr_policy: None,
            assigned_class: None,
            traits: None,
            traits_at: None,
            eng: "3.0.0".into(),
            at: "2026-12-01T00:00:00Z".into(),
            purl: None,
            why: None,
            label: None,
            hits: Vec::new(),
            drift: None,
        };
        V1Decision::stored_with_policy(&verdict, None, FprSelection::Exact(25))
    }

    /// Block over allow, then the tighter level; no answer is never worse
    /// than an answer, nor an answer worse than none.
    #[test]
    fn only_a_worse_answer_outranks() {
        let at = |n| stored_at(Level::At(n));
        assert!(at(3).outranks(&at(30)), "a block outranks an allow");
        assert!(at(3).outranks(&at(10)), "the tighter of two blocks");
        assert!(!at(10).outranks(&at(3)));
        assert!(
            at(900).outranks(&stored_at(Level::Clean)),
            "firing anywhere outranks clean"
        );
        assert!(!stored_at(Level::Clean).outranks(&at(900)));
        assert!(!at(3).outranks(&at(3)), "a tie is not worse");
        let none = V1Decision::unanalyzed(None, None);
        assert!(!at(0).outranks(&none));
        assert!(!none.outranks(&stored_at(Level::Clean)));
    }

    /// The whole point of the layer, and the one line that must never invert.
    #[test]
    fn lower_levels_are_worse() {
        assert_eq!(
            decide(Level::At(2), 25).0,
            Decision::Block,
            "a tight firing level is hostile"
        );
        assert_eq!(
            decide(Level::At(25), 25).0,
            Decision::Block,
            "the budget is inclusive"
        );
        assert_eq!(
            decide(Level::At(26), 25).0,
            Decision::Allow,
            "one past the budget is not"
        );
        assert_eq!(decide(Level::At(20000), 25).0, Decision::Allow);
    }

    /// Clean means "fires at no level". Its wire form, `-1`, compared
    /// numerically is lower than every budget, so a naive `lvl <= budget`
    /// blocks every clean package in the corpus.
    #[test]
    fn the_clean_sentinel_is_not_the_tightest_level() {
        for budget in [0, 1, 25, 25_000] {
            assert_eq!(
                decide(Level::Clean, budget),
                (Decision::Allow, Severity::Benign),
                "the clean sentinel was read as a firing level at budget={budget}",
            );
        }
    }

    /// A verdict with no level table cannot be judged against a budget. Unanalyzed
    /// hands the choice to the caller's policy; allow would make it for them.
    #[test]
    fn manual_threshold_mode_is_unanalyzed_not_allowed() {
        assert_eq!(decide(Level::Manual, 25).0, Decision::Unanalyzed);
        assert_eq!(decide(Level::Manual, 25_000).0, Decision::Unanalyzed);
    }

    #[test]
    fn severity_is_independent_of_the_budget() {
        // Same artifact, two callers: the decision moves, the severity does not.
        assert_eq!(
            decide(Level::At(500), 25),
            (Decision::Allow, Severity::Suspicious)
        );
        assert_eq!(
            decide(Level::At(500), 1000),
            (Decision::Block, Severity::Hostile)
        );
        // The suspicious ceiling is 32× the budget (floor L500), so the
        // default reviews through L800 and a looser caller reviews further.
        assert_eq!(
            decide(Level::At(801), 25),
            (Decision::Allow, Severity::Benign)
        );
        assert_eq!(
            decide(Level::At(800), 25),
            (Decision::Allow, Severity::Suspicious)
        );
        assert_eq!(
            decide(Level::At(2501), 100),
            (Decision::Allow, Severity::Suspicious)
        );
    }

    /// The default follows the deploy rather than restating it. If someone
    /// retunes this server to a looser level, a caller who sends no threshold
    /// must move with it — otherwise the API quietly enforces a policy the
    /// operator stopped running.
    #[test]
    fn the_default_budget_follows_the_server() {
        assert_eq!(default_budget(Some(500)), 500);
        assert_eq!(default_budget(Some(0)), 0);
        assert_eq!(
            default_budget(None),
            crate::model::DEFAULT_SEVERITY_LEVEL,
            "manual-threshold mode falls back to the shipped default",
        );
        // The shipped default is strict on purpose: this number decides whether
        // a build breaks, and a firewall that cries wolf gets switched off.
        assert_eq!(crate::model::DEFAULT_SEVERITY_LEVEL, 25);
        assert_eq!(
            decide(Level::At(50), default_budget(None)).0,
            Decision::Allow
        );
        assert_eq!(
            decide(Level::At(25), default_budget(None)).0,
            Decision::Block
        );
    }

    /// This layer restates a rule that already exists in the model, so it can
    /// drift from it. Pin them together across the grid rather than trusting
    /// two copies of one sentence to stay equal.
    #[test]
    fn agrees_with_the_model_grid() {
        use crate::model::{Classification, verdict_for_level};
        for level in [
            0_u16, 1, 2, 25, 26, 500, 501, 2500, 2501, 3000, 20_000, 25_000,
        ] {
            for budget in [0_u16, 5, 25, 70, 250, 500, 3000] {
                let (decision, severity) = decide(Level::At(level), budget);
                let expected = verdict_for_level(level, budget, GRID_MAX);
                let blocked = decision == Decision::Block;
                assert_eq!(
                    blocked,
                    expected == Classification::Hostile,
                    "level={level} budget={budget}: decision and model disagree",
                );
                let expected_severity = match expected {
                    Classification::Hostile => Severity::Hostile,
                    Classification::Suspicious => Severity::Suspicious,
                    Classification::Benign => Severity::Benign,
                };
                assert_eq!(severity, expected_severity, "level={level} budget={budget}");
            }
        }
    }

    #[test]
    fn benign_catalog_evidence_answers_lookup_without_replacing_analysis() {
        let record: crate::hopper::Record = serde_json::from_value(serde_json::json!({
            "state": "reference",
            "severity": "benign",
            "verdict_source": "nsrl",
            "evidence": [
                {"source": "nsrl", "reference": {"release": "2026.12.1"}},
                {"source": "private-vendor", "note": "private text", "claim": "vulnerable"}
            ],
        }))
        .unwrap();
        let answer = V1Decision::corpus(&record, None, None, 25);
        assert_eq!(answer.severity, Some(Severity::Benign));
        assert_eq!(answer.verdict_source.as_deref(), Some("nsrl"));
        assert!(!answer.is_answerable());
        assert_eq!(answer.fires_at, Level::Manual);
        assert_eq!(answer.evidence[0]["source"], "nsrl");
        assert!(answer.evidence[1].get("source").is_none());
    }

    /// The CLI's decision is the class scan graded the result at, so its JSON
    /// says what its terminal says, and it names the file it was asked about.
    #[test]
    fn a_cli_decision_follows_the_results_own_class() {
        let mut result = crate::engine::fixture_result(&"a".repeat(64), &Default::default());
        result.classification = crate::model::Classification::Hostile;
        result.level = Level::At(12);
        result.model.level = Level::Clean;
        result.fpr_policy = Some(crate::engine::FprPolicy { default_fpr: 3000 });
        result.effective_fpr = Some(2400);
        result.pids = Some(vec![41]);
        let value = serde_json::to_value(V1Decision::scanned(&result, "/tmp/x")).unwrap();
        assert_eq!(value["decision"], "block");
        assert_eq!(value["severity"], "hostile");
        assert_eq!(value["fires_at"], 12);
        assert_eq!(value["cutoff"], 3000);
        assert!(value.get("effective_fpr").is_none());
        assert_eq!(value["path"], "/tmp/x");
        assert_eq!(value["pids"], serde_json::json!([41]));
        assert_eq!(value["sha256"], "a".repeat(64));

        // No grade override rewrites the analysis that will be uploaded.
        result.response_grade = Some((crate::model::Classification::Suspicious, 1));
        let value = serde_json::to_value(V1Decision::scanned(&result, "/tmp/x")).unwrap();
        assert_eq!(value["severity"], "suspicious");
        assert_eq!(result.classification, crate::model::Classification::Hostile);
        result.response_grade = None;

        // Under manual thresholds there is no level, and the class still stands.
        result.classification = crate::model::Classification::Suspicious;
        result.level = Level::Manual;
        result.model.level = Level::Manual;
        result.effective_fpr = None;
        let value = serde_json::to_value(V1Decision::scanned(&result, "/tmp/x")).unwrap();
        assert_eq!(value["decision"], "allow");
        assert_eq!(value["severity"], "suspicious");
        assert!(value["fires_at"].is_null());
    }

    #[test]
    fn an_assigned_class_travels_as_a_level_clients_can_rescore() {
        let mut result = crate::engine::fixture_result(&"a".repeat(64), &Default::default());
        result.classification = crate::model::Classification::Suspicious;
        result.level = Level::At(100);
        result.model.level = Level::Clean;
        result.fpr_policy = Some(crate::engine::FprPolicy { default_fpr: 3000 });
        let stored = crate::lookup::Verdict::from_scan(&result, None);
        let mut record = crate::hopper::Record {
            default_fpr: Some(3000),
            fires_at: Level::At(100),
            own_fires_at: Some(Level::At(100)),
            own_assigned_class: Some("suspicious".into()),
            ..Default::default()
        };
        // Mid-band at the recommendation (9916 under the 32767 cap): benign at
        // level 0, suspicious at level 5, hostile from level 7 — the same as
        // any measured level there.
        for (budget, severity) in [
            (94, Severity::Benign),
            (3000, Severity::Suspicious),
            (32767, Severity::Hostile),
        ] {
            for decision in [
                V1Decision::stored(&stored, None, budget),
                V1Decision::corpus(&record, None, None, budget),
            ] {
                assert_eq!(decision.fires_at, Level::At(9916), "at {budget}");
                assert_eq!(decision.severity, Some(severity), "at {budget}");
                assert!(decision.likelihood.is_some(), "at {budget}");
            }
        }
        record.fires_at = Level::At(0);
        let tightened = V1Decision::corpus(&record, None, None, 0);
        assert_eq!(tightened.fires_at, Level::At(0));
        assert_eq!(tightened.severity, Some(Severity::Hostile));
    }

    /// A warning is there only when there is one, and changes nothing else.
    #[test]
    fn a_warning_travels_beside_the_decision() {
        let mut result = crate::engine::fixture_result(&"a".repeat(64), &Default::default());
        let plain = serde_json::to_value(V1Decision::scanned(&result, "/tmp/x")).unwrap();
        assert!(plain.get("warning").is_none(), "{plain}");
        let warning = "OpenHash not consulted: anonymous quota exceeded";
        result.warning = Some(warning.into());
        let mut warned = serde_json::to_value(V1Decision::scanned(&result, "/tmp/x")).unwrap();
        let said = warned.as_object_mut().unwrap().remove("warning");
        assert_eq!(said, Some(warning.into()));
        assert_eq!(warned, plain);
    }

    /// A file the CLI could not analyze says so and nothing more; the server's
    /// shape carries no CLI fields.
    #[test]
    fn a_failure_says_nothing_about_the_file() {
        let value = serde_json::to_value(V1Decision::failed("/tmp/x", "unreadable")).unwrap();
        assert_eq!(value["decision"], "unavailable");
        assert!(value["severity"].is_null() && value["fires_at"].is_null());
        assert_eq!(value["reason"], "unreadable");
        let server = serde_json::to_value(V1Decision::unanalyzed(None, None)).unwrap();
        for key in ["path", "pids", "deleted", "source"] {
            assert!(server.get(key).is_none(), "{key} is the CLI's");
        }
    }

    /// A file the CLI did not analyze names what answered for it.
    #[test]
    fn a_file_not_analyzed_here_names_its_source() {
        let bloom = serde_json::to_value(V1Decision::filtered("/tmp/x", true)).unwrap();
        assert_eq!(bloom["source"], "bloom");
        assert_eq!(bloom["decision"], "allow");
        assert_eq!(bloom["likelihood"], 0.0);
        let unscanned = serde_json::to_value(V1Decision::filtered("/tmp/x", false)).unwrap();
        assert_eq!(unscanned["decision"], "unanalyzed");
        assert!(unscanned.get("likelihood").is_none());
        let bloom_skip = serde_json::to_value(
            V1Decision::bloom(crate::bloom_repo::Decision::Skip, None, None, 6000).unwrap(),
        )
        .unwrap();
        assert_eq!(bloom_skip["likelihood"], 0.0);
        let bloom_bad = serde_json::to_value(
            V1Decision::bloom(crate::bloom_repo::Decision::KnownBad, None, None, 6000).unwrap(),
        )
        .unwrap();
        assert!(bloom_bad.get("likelihood").is_none());
        let contested = crate::hopper::Record {
            fires_at: Level::Clean,
            label: Some(crate::hopper::ReviewLabel::Good),
            findings: vec![
                crate::hopper::Finding {
                    id: "objectives/a::one".into(),
                    crit: 5,
                    ..Default::default()
                },
                crate::hopper::Finding {
                    id: "objectives/b::two".into(),
                    crit: 5,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        // Held mid-band (144 without a cutoff), so a client rescoring it
        // agrees: suspicious at the default budget, likelihood included, and
        // hostile only to a client loose enough to block at 144.
        let at = |budget| {
            serde_json::to_value(V1Decision::corpus(&contested, None, None, budget)).unwrap()
        };
        assert_eq!(at(25)["severity"], "suspicious");
        assert_eq!(at(25)["fires_at"], 144);
        assert!(at(25)["likelihood"].is_number());
        assert_eq!(at(6000)["severity"], "hostile");
        let verdict = crate::corpus_precheck::Verdict {
            fires_at: Level::At(3),
            ..Default::default()
        };
        let openhash = serde_json::to_value(V1Decision::adopted(
            Some("/tmp/x"),
            &"a".repeat(64),
            None,
            &verdict,
            crate::model::Classification::Hostile,
        ))
        .unwrap();
        assert_eq!(openhash["source"], "openhash");
        assert_eq!(openhash["decision"], "block");
    }

    #[test]
    fn scanned_decision_surfaces_inline_drift_and_steered_reason() {
        let mut plain = crate::engine::envelope::tests::base_result();
        let plain_json = serde_json::to_value(V1Decision::scanned(&plain, "/tmp/x")).unwrap();
        assert!(plain_json.get("drift").is_none());

        plain.classification = crate::model::Classification::Suspicious;
        plain.level = Level::At(133);
        plain.drift = Some(crate::drift::ScanDrift {
            previous: "pkg:npm/foo@1.0.0".into(),
            source: "stored".into(),
            steered: true,
            traits: Some(crate::model::Classification::Benign),
            heuristic: Some(crate::model::Classification::Hostile),
            ml: Some(crate::model::Classification::Suspicious),
            llm: None,
            reason: Some("Patch adds an automatic install hook".into()),
            ..Default::default()
        });
        let with_drift = serde_json::to_value(V1Decision::scanned(&plain, "/tmp/x")).unwrap();
        assert_eq!(with_drift["drift"]["previous"], "pkg:npm/foo@1.0.0");
        assert_eq!(with_drift["drift"]["source"], "stored");
        assert_eq!(with_drift["drift"]["steered"], true);
        assert_eq!(with_drift["drift"]["traits"], "benign");
        assert_eq!(with_drift["drift"]["heuristic"], "hostile");
        assert_eq!(with_drift["drift"]["ml"], "suspicious");
        assert_eq!(with_drift["reason"], "Patch adds an automatic install hook");
    }
}
