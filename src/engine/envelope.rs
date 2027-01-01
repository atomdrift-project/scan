//! The scan result: one analysis, and what each output reads from it.

use cleave::types::{CompactReport, CompactTrait};

use super::hopper::url_package;
use super::{FindingCounts, FloorDecision, PendingLlm, Reason, UploadDoc};
use crate::hopper::ReviewLabel;
use crate::interpret::Interpretation;
use crate::lookup::{Hit, collect_hits};
use crate::model::{Classification, Decision, Level, RouteScore, SkippedRoute};

/// Classification result for a single analyzed file or executable.
///
/// In terminal mode only a subset of results may be shown, but in JSON mode
/// every scanned item is emitted as a `ScanResult`.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// The verdict: the local analysis's, or where an OpenHash juror or a
    /// review moved it (`openhash`), where it was moved to.
    pub classification: Classification,
    /// Dependency attention counts retained even when the report is dropped.
    pub dependency_attention: super::DependencyAttention,
    /// The local model's probability. Not moved with [`Self::classification`]:
    /// a remote opinion carries a level, never a probability.
    pub probability: f32,
    /// The local model's cutoff, the value `probability` was compared against.
    /// With no remote move, that comparison produced `classification`.
    pub threshold: f32,
    /// Level-independent envelope marker (`ml.lvl`): the lowest false-positive
    /// level (pool-adjusted FP scale) at which this file's hostile decision fires.
    /// Independent of the deploy `-l`, so the envelope is identical across
    /// levels and cache-shareable — `-l` only moves the cutoffs that turn
    /// `level` into `classification`.
    pub level: Level,
    /// The loaded bundle's calibrated budget policy for this result.
    pub fpr_policy: Option<super::FprPolicy>,
    /// The budget applied locally, when the model has calibrated levels.
    pub effective_fpr: Option<u16>,
    pub(crate) response_grade: Option<(Classification, u16)>,
    /// Model version identifier (spec version, ABI version, model hash prefix).
    pub version: String,
    /// UTC timestamp of when this analysis was performed (RFC 3339).
    pub analyzed_at: String,
    /// What the result keeps of its cleave report (see [`StoredReport`]).
    /// `None` when the caller had no use for it.
    pub cleave: Option<StoredReport>,
    /// PIDs running this binary (process scan only).
    pub pids: Option<Vec<u32>>,
    /// Whether the binary was deleted from disk (process scan only).
    pub deleted: Option<bool>,
    /// Display path (original filename or scanned path).
    pub path: String,
    /// Finding counts by severity level.
    pub finding_counts: FindingCounts,
    /// Molecular formula.
    pub formula: String,
    /// SHAP explanation reasons.
    pub reasons: Vec<Reason>,
    /// Top findings for display.
    pub top_findings: Vec<TopFinding>,
    /// Detected file type.
    pub file_type: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// SHA-256 hex digest.
    pub sha256: String,
    /// Per-file ML evaluations for archive members, keyed by node id.
    /// See [`MemberEvals`] — the single source of truth for member verdicts.
    pub embedded_files: MemberEvals,
    /// Per-model route scores from the routed ensemble.
    pub model_scores: Vec<RouteScore>,
    /// Applicable model routes skipped by the routed ensemble.
    pub skipped_models: Vec<SkippedRoute>,
    /// Human result card for terminal output, or cleave's annotated context for
    /// the tiny/interpret formats. Built while the typed report is still in scope.
    pub rendered_context: String,
    /// Optional LLM interpretation blended with the ML verdict (`--llm`).
    /// Serialized as the response `llm` section; `None` when interpretation was
    /// disabled or gated out.
    pub interpretation: Option<Interpretation>,
    /// A second opinion still to run; see [`PendingLlm`]. Never serialized.
    pub pending_llm: Option<PendingLlm>,
    /// Whether cleave replayed this analysis from its on-disk cache instead of
    /// running the pipeline. Not serialized — it describes how this run reached
    /// the verdict, not the verdict — but it is what tells an operator whether a
    /// fast response was cached work or a fast file.
    pub analysis_cached: bool,
    /// Wall-clock the LLM second opinion took, in milliseconds; 0 when none
    /// ran. Not serialized. The server subtracts it from the latency it
    /// reports to the router: the endpoint is shared by every server, so its
    /// slowness says nothing about which server to pick.
    pub interpret_ms: u64,
    /// Fetched dependencies to mirror into hopper as their own samples. Empty
    /// unless the scan fetched dependencies; consumed by the upload paths and
    /// never serialized into this result's own envelope.
    pub dependency_results: Vec<DepResult>,
    /// The bloom status flag for a known-bad/conflicted file: drives the inline
    /// 🚩/🏴 mark in the terminal header and the `bloom=` token on the `--format
    /// tiny` line. `None` for unremarkable files; a terminal-UI concern only, so
    /// it is never serialized into the JSON envelope.
    pub bloom_mark: Option<crate::output::BloomMark>,
    /// What Atomdrift OpenHash said of this flagged file, when it held a
    /// verdict: reported in place of this result when it stands, and
    /// otherwise shown beside it as the `openhash` juror of the full result.
    /// Never uploaded: hopper is where OpenHash's verdicts come from.
    pub(crate) openhash: Option<crate::remote::Opinion>,
    /// OpenHash's reason for an older verdict on this flagged file, shown in
    /// place of an LLM interpretation this run did not ask for. Not
    /// serialized; the JSON decision carries it as its `reason`.
    pub openhash_reason: Option<String>,
    /// What this result went without: why OpenHash, wanted for this file,
    /// could not answer (`remote::warning`). Shown in JSON, never
    /// uploaded.
    pub warning: Option<String>,
    /// Where this result's verdict should land on hopper, when that differs
    /// from the ordinary "post under `sha256`" rule. Not serialized — like
    /// [`analysis_cached`](Self::analysis_cached), it describes how this
    /// result reached hopper, not the verdict itself. `Normal` for every
    /// ordinary analysis; only `classify_purl`'s registry-metadata fallback
    /// (real artifact bytes unfetchable) sets the other variants, because
    /// that fallback's own content — the registry's JSON record, not a real
    /// artifact — hashes differently on every fetch and would otherwise mint
    /// hopper a fresh, never-deduplicating row each time it fires.
    pub hopper_route: HopperRoute,
    /// What the model alone concluded, across the root and every member,
    /// before the trait floor and before any interpretation.
    ///
    /// [`classification`](Self::classification) is the verdict; this is the
    /// model's share of it. The two differ exactly when the floor fired on
    /// whichever file decided the verdict. Not serialized: the envelope
    /// reports one verdict, and this is for a caller that reports the model
    /// and the floor as separate opinions rather than as one number.
    ///
    /// On a file the floor raised, [`FloorDecision::model`] holds the model's
    /// own reading; everywhere else the stored decision is already the model's.
    pub model: Decision,
    /// The gravest trait-floor firing anywhere in this artifact, if any.
    ///
    /// `None` means the floor had nothing to add, never that it found the
    /// artifact clean — the floor has no way to say benign. Not serialized,
    /// for the same reason as [`model`](Self::model).
    pub floor: Option<FloorDecision>,
    /// What a hopper upload of this result says: the version 8 body, short of
    /// the run stamp. `None` unless the result was classified for upload.
    /// Never part of the JSON envelope.
    pub upload: Option<UploadDoc>,
    /// Inline release-drift outcome when `--drift` ran on this artifact.
    pub drift: Option<crate::drift::ScanDrift>,
    /// The exit status for a comparison that `--drift` called for and that
    /// could not be made.
    pub undrifted: Option<u8>,
}

/// See [`ScanResult::hopper_route`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum HopperRoute {
    /// Post the verdict under this result's own `sha256`, as always.
    #[default]
    Normal,
    /// Post no verdict: the result judged a registry's metadata standing in
    /// for an artifact that could not be fetched. Its provenance was offered
    /// onto the real content hopper holds under this sha256; the verdict is
    /// never posted there, since it judged other bytes.
    Backfilled(String),
    /// Post nothing to hopper for this result. Hopper has never seen real
    /// content for the requested coordinate, so there is nothing to attach
    /// its provenance to.
    Suppress,
}

/// What a finished result keeps of its cleave report: the worst findings,
/// which the verdict index and the JSON decision report, and the traits
/// revision that produced them.
///
/// The report itself is not kept. The terminal card is rendered and the
/// upload document built before a result leaves the pipeline, and a result
/// lives for the whole job, so holding the report would cost its full size
/// for nothing.
#[derive(Debug, Clone)]
pub struct StoredReport {
    /// The worst findings, attributed to no PURL; see [`Self::hits`].
    hits: Vec<Hit>,
    /// The installed traits the rules came from; `None` for a git checkout.
    installed: Option<crate::corpus_precheck::InstalledTraits>,
    /// A git checkout's revision, as cleave names it (`w`-prefixed when dirty).
    revision: Option<String>,
}

impl StoredReport {
    /// Keep what a finished result needs of `report`, reached under the
    /// installed `traits` (`None` for a git checkout, named by the report).
    #[must_use]
    pub fn new(
        report: &CompactReport,
        traits: Option<&crate::corpus_precheck::InstalledTraits>,
    ) -> Self {
        Self {
            hits: collect_hits(report),
            installed: traits.cloned(),
            revision: report.traits_version.clone(),
        }
    }

    /// The traits revision the report was produced under: what tells a reader
    /// whether another analyzer would reach the same verdict.
    #[must_use]
    pub fn traits_version(&self) -> Option<&str> {
        self.installed
            .as_ref()
            .map(|traits| traits.commit.as_str())
            .or(self.revision.as_deref())
    }

    /// The installed traits the report was produced under; `None` for a git
    /// checkout.
    #[must_use]
    pub fn installed(&self) -> Option<&crate::corpus_precheck::InstalledTraits> {
        self.installed.as_ref()
    }

    /// The worst findings, most critical first. A finding not from a
    /// dependency is attributed to `purl`, the coordinate the artifact was
    /// requested by — which is per request, so it is applied here rather
    /// than when the report was stored.
    #[must_use]
    pub fn hits(&self, purl: Option<&str>) -> Vec<Hit> {
        let mut hits = self.hits.clone();
        if let Some(purl) = purl {
            for hit in hits.iter_mut().filter(|h| h.pkg.is_empty()) {
                purl.clone_into(&mut hit.pkg);
            }
        }
        hits
    }
}

/// A fetched dependency to mirror into hopper as its own sample: the aggregate
/// verdict scan computed for it during the parent analysis, plus its standalone
/// compact cleave report and the registry provenance captured during analysis.
/// Only artifact bytes are recovered lazily from the fetch blob cache at upload
/// time.
#[derive(Debug, Clone)]
pub struct DepResult {
    /// SHA-256 of the dependency's bytes — its identity and `/v1/work/result` key.
    pub sha256: String,
    /// The reference locator (PURL/URL) the bytes were fetched from.
    pub locator: String,
    /// The URL the bytes are credited to
    /// ([`FetchRecord::source_url`](fletch::fetch::FetchRecord::source_url)) —
    /// drives the stored filename/type sniff.
    pub url: String,
    /// Size of the dependency's bytes, recorded in the provenance sidecar.
    pub size: u64,
    /// The exact registry snapshot used during analysis. `None` for URL fetches,
    /// unsupported registries, or failed lookups. Cloning is cheap because the
    /// opaque document is refcounted compact bytes.
    pub provenance: Option<crate::provenance::RegistryProvenance>,
    /// The dependency's aggregate verdict: its container elevated by its worst
    /// member, exactly as a first-hand scan of the same bytes resolves. `None`
    /// when the embedded pass never reached it — its bytes and provenance are
    /// still stored, so hopper can analyze it, but scan posts no verdict it did
    /// not compute. A fabricated one would be indistinguishable from a real
    /// evaluation, and a fabricated *benign* would bless the package in the
    /// known-good bloom filter, suppressing every future fetch of it.
    pub verdict: Option<Decision>,
    /// This dependency's own per-member evaluations, keyed by node id — the same
    /// table a first-hand scan carries in `ScanResult::embedded_files`, and what
    /// `ml.files` is built from.
    ///
    /// Without it every member of a dependency reached hopper with no verdict at
    /// all, while the members of a directly-scanned package got theirs.
    pub members: MemberEvals,
    /// The version 8 body for the dependency's own result, built from its
    /// standalone report. `None` without a verdict, or when the scan was not
    /// classified for upload.
    pub upload: Option<UploadDoc>,
    /// Inline release-drift outcome when `--drift` ran on this dependency.
    pub drift: Option<crate::drift::ScanDrift>,
}

impl DepResult {
    /// The package the bytes are stored under in hopper: the one they were
    /// fetched as, else the one published at their URL.
    pub(crate) fn package(&self) -> Option<String> {
        if self.locator.starts_with("pkg:") {
            return Some(self.locator.clone());
        }
        url_package(&self.locator).or_else(|| url_package(&self.url))
    }
}

/// A representative cleave finding surfaced alongside a classification.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TopFinding {
    /// Finding identifier (e.g. "objectives/evasion/process::injection").
    pub id: String,
    /// Criticality; serialized as its [`cleave::Criticality::rank`]
    /// (0=filtered .. 5=hostile).
    #[serde(serialize_with = "serialize_rank")]
    pub crit: cleave::Criticality,
    /// Cleave-assigned confidence in `[0.0, 1.0]`.
    pub conf: f32,
    /// Human-readable description of the finding.
    pub desc: String,
}

impl From<&CompactTrait> for TopFinding {
    fn from(f: &CompactTrait) -> Self {
        Self {
            id: f.id.clone(),
            crit: super::compact_crit(f),
            conf: f.confidence,
            desc: f.description.clone(),
        }
    }
}

fn serialize_rank<S: serde::Serializer>(
    crit: &cleave::Criticality,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u8(crit.rank())
}

/// Every member evaluation a scan produced, keyed by cleave node id — the
/// single source of truth. `ml.files`, container elevation, dependency
/// verdicts, and the diagnostics views all derive from this table. A node
/// absent here was not evaluated; no consumer may invent a verdict for it
/// (a member can occur in many containers, and hopper mirrors per-member
/// entries into the member's own sample row).
pub type MemberEvals = std::collections::BTreeMap<u64, EmbeddedFile>;

/// A file embedded within an archive or self-extracting executable.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EmbeddedFile {
    /// The cleave `files[].id` of this member — the stable key that ties this
    /// evaluation back to its report node. Paths are not unique (many members
    /// share a basename; fetched payloads collide across pages), so id is the
    /// only safe join key for `ml.files`.
    pub id: u64,
    /// SHA-256 of this member's bytes — the content key sha-keyed consumers
    /// (dependency roll-up, fetch backrefs) join on.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Relative path within the archive (portion after "!!" delimiter).
    pub path: String,
    /// Detected file type.
    pub file_type: String,
    /// Model classification for this embedded file.
    pub classification: Classification,
    /// Raw model probability for this embedded file.
    pub probability: f32,
    /// Cutoff that defined this embedded file's verdict band.
    pub threshold: f32,
    /// Level-independent lowest-firing-level marker for this member. See
    /// [`ScanResult::level`].
    pub level: Level,
    /// Per-model route scores for this embedded file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub model_scores: Vec<RouteScore>,
    /// Applicable model routes skipped for this embedded file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_models: Vec<SkippedRoute>,
    /// Molecular formula for this embedded file.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub formula: String,
    /// Top findings for this embedded file.
    pub top_findings: Vec<TopFinding>,
    /// The independent heuristic reading of this member, when evaluated.
    ///
    /// Not serialized: `ml.files` is a stable wire shape with consumers that
    /// were not compiled against this field. It exists so a caller reporting
    /// the model and the floor as separate opinions can tell which of them
    /// convicted a member — `classification` above is the floored verdict and
    /// does not say which produced it.
    #[serde(skip)]
    pub floor: Option<FloorDecision>,
}

impl EmbeddedFile {
    /// This member's verdict as a [`Decision`], for outranking comparisons.
    pub(super) fn decision(&self) -> Decision {
        Decision {
            class: self.classification,
            probability: self.probability,
            threshold: self.threshold,
            level: self.level,
        }
    }

    /// The `n` gravest evaluations, worst first by the order verdicts
    /// outrank each other in (class, then level, then probability), for
    /// diagnostics displays. Probability alone would rank across routes whose
    /// scores are not on one scale. A view — the table itself is never sorted
    /// or truncated.
    #[must_use]
    pub(crate) fn top_offenders(evals: &MemberEvals, n: usize) -> Vec<&EmbeddedFile> {
        let mut v: Vec<&EmbeddedFile> = evals.values().collect();
        v.sort_by(|a, b| super::verdict::worst_first(&a.decision(), &b.decision()));
        v.truncate(n);
        v
    }
}

impl ScanResult {
    pub(crate) fn response_class(&self) -> Classification {
        self.response_grade
            .map_or(self.classification, |(class, _)| class)
    }

    /// Where it stands against the release before it, for the exit status of
    /// a scan under `--drift`.
    pub(crate) fn standing(&self) -> crate::drift::Standing {
        crate::drift::Standing::of_scan(
            self.response_class(),
            self.review() == Some(ReviewLabel::DualUse),
            self.drift.as_ref(),
        )
    }

    /// The full result: the version 8 body as it is uploaded, but naming no
    /// worker, and with OpenHash's opinion as the `openhash` juror when it was
    /// asked, naming the archive `members` asked for. `None` when the result
    /// was not classified for upload or its body cannot be written.
    #[must_use]
    pub fn full_body(&self, members: super::Members) -> Option<Vec<u8>> {
        let doc = self.upload.as_ref()?;
        let at = super::analyzed_at(&self.analyzed_at);
        let stamp = super::UploadStamp {
            at: &at,
            model: &self.version,
            worker: None,
            ms: None,
        };
        let llm = self.interpretation.as_ref();
        doc.encode_shown(
            &self.sha256,
            llm,
            self.openhash.as_ref(),
            self.warning.as_deref(),
            &stamp,
            members,
        )
    }

    /// What a review ruled this file to be, when OpenHash reported one.
    pub(crate) fn review(&self) -> Option<ReviewLabel> {
        self.openhash
            .as_ref()
            .and_then(|opinion| opinion.verdict.reviewed)
    }

    /// Whether OpenHash's word leaves the file benign: a review or the
    /// known-good filters answered for its findings, where the model only
    /// failed to weigh them.
    pub(crate) fn cleared(&self) -> bool {
        self.classification == Classification::Benign
            && self
                .openhash
                .as_ref()
                .is_some_and(|opinion| opinion.settled(self.classification).is_some())
    }

    /// Static findings that stay worth a look when the model grades benign:
    /// a hostile rule, or [`MIN_SUSPICIOUS_RULES`] suspicious ones.
    pub(crate) fn has_severe_findings(&self) -> bool {
        let weight = RuleWeight::of(
            self.top_findings
                .iter()
                .chain(self.embedded_files.values().flat_map(|m| &m.top_findings)),
        );
        self.finding_counts.hostile > 0
            || usize::try_from(self.finding_counts.suspicious)
                .is_ok_and(|rules| rules >= MIN_SUSPICIOUS_RULES)
            || weight.hostile
            || weight.suspicious >= MIN_SUSPICIOUS_RULES
    }
}

/// Fewest distinct suspicious rules that put a file the model grades benign
/// in front of a reader. One alone is a hint the verdict outweighs; two
/// rules agreeing are worth a look.
pub(crate) const MIN_SUSPICIOUS_RULES: usize = 2;

/// What rules a file's findings name, at the severities that can argue with
/// a benign verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuleWeight {
    /// Some rule is hostile.
    pub(crate) hostile: bool,
    /// Distinct suspicious rules: one that fired in two members counts once.
    pub(crate) suspicious: usize,
}

impl RuleWeight {
    pub(crate) fn of<'a>(findings: impl IntoIterator<Item = &'a TopFinding>) -> Self {
        let mut hostile = false;
        let mut suspicious = std::collections::HashSet::new();
        for finding in findings {
            match finding.crit {
                cleave::Criticality::Hostile => hostile = true,
                cleave::Criticality::Suspicious => {
                    suspicious.insert(finding.id.as_str());
                }
                _ => {}
            }
        }
        Self {
            hostile,
            suspicious: suspicious.len(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn base_result() -> ScanResult {
        ScanResult {
            dependency_attention: super::super::DependencyAttention::default(),
            model: Decision {
                class: Classification::Benign,
                probability: 0.10,
                threshold: 0.65,
                level: Level::Clean,
            },
            floor: None,
            analysis_cached: false,
            interpret_ms: 0,
            classification: Classification::Benign,
            probability: 0.10,
            threshold: 0.65,
            // Benign that never fires at any grid level.
            level: Level::Clean,
            fpr_policy: None,
            effective_fpr: None,
            response_grade: None,
            version: "test".to_string(),
            analyzed_at: "2026-04-16T00:00:00Z".to_string(),
            cleave: None,
            pids: None,
            deleted: None,
            path: "/tmp/x".to_string(),
            finding_counts: FindingCounts::default(),
            formula: String::new(),
            reasons: Vec::new(),
            top_findings: Vec::new(),
            model_scores: Vec::new(),
            skipped_models: Vec::new(),
            file_type: "unknown".to_string(),
            size_bytes: 0,
            sha256: String::new(),
            embedded_files: MemberEvals::new(),
            rendered_context: String::new(),
            interpretation: None,
            pending_llm: None,
            dependency_results: Vec::new(),
            bloom_mark: None,
            openhash: None,
            openhash_reason: None,
            warning: None,
            hopper_route: HopperRoute::Normal,
            upload: None,
            drift: None,
            undrifted: None,
        }
    }

    /// A benign file OpenHash's word settled is cleared: what the footer and
    /// the card filter take as answered for. One OpenHash did not move, or
    /// left flagged, is not.
    #[test]
    fn a_file_openhash_leaves_benign_is_cleared() {
        let mut result = base_result();
        assert!(!result.cleared(), "nobody was asked");
        result.openhash = Some(crate::remote::Opinion {
            verdict: crate::corpus_precheck::Verdict {
                fires_at: Level::Clean,
                ..Default::default()
            },
            local: Classification::Hostile,
            moved_to: Some((Classification::Benign, Level::Clean)),
        });
        assert!(result.cleared(), "the known-good filters lowered it");
        result.classification = Classification::Suspicious;
        assert!(!result.cleared(), "still flagged");
    }

    /// A benign file's findings put it in front of a reader at a hostile
    /// rule, or at two distinct suspicious rules; one suspicious rule, even
    /// fired twice, is outweighed.
    #[test]
    fn one_suspicious_rule_is_outweighed_and_two_are_not() {
        let rule = |id: &str, crit| TopFinding {
            id: id.into(),
            crit,
            conf: 0.9,
            desc: String::new(),
        };
        let mut result = base_result();
        result.finding_counts.suspicious = 1;
        result.top_findings = vec![rule("a::masked", cleave::Criticality::Suspicious)];
        assert!(!result.has_severe_findings());

        result
            .top_findings
            .push(rule("a::masked", cleave::Criticality::Suspicious));
        assert!(!result.has_severe_findings(), "the same rule twice");

        result
            .top_findings
            .push(rule("b::other", cleave::Criticality::Suspicious));
        assert!(result.has_severe_findings());

        result.top_findings = vec![rule("c::backdoor", cleave::Criticality::Hostile)];
        result.finding_counts.suspicious = 0;
        assert!(result.has_severe_findings());
    }
}
