//! The version 8 result upload (`--format json-full`, see `docs/JSON.md`): one
//! zstd stream of JSON lines, a header, one line per distinct file, then one
//! line per report.
//!
//! An [`UploadDoc`] is built in two steps. [`UploadDoc::new`] reads the
//! complete report while it still lists every node: which files the artifact
//! holds and where, what scan concluded about each, and what the artifact
//! points at. [`UploadDoc::attach_reports`] runs after retention and adds a
//! report for each file retention kept. The artifact's verdict can still move
//! after both, when a deferred LLM opinion lands, so lines are written only by
//! [`UploadDoc::encode`].

mod grading;

use std::collections::{BTreeMap, HashMap, HashSet};

use cleave::Criticality;
use cleave::types::{CompactFile, CompactReport, CompactTrait};
use fletch::fetch::{FetchRecord, Outcome};
use fletch::purl::Purl;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use super::retention::{MAX_KEPT_MEMBERS, own_nodes, parents};
use super::verdict::decision_outranks;
use super::{ARCHIVE_DELIMITER, ENGINE_VERSION, EmbeddedFile, FloorDecision, MemberEvals, Members};
use crate::interpret::{Interpretation, LlmAdmission};
use crate::model::{Classification, Decision, Level, RouteScore, SkippedRoute};

/// The body version this module writes.
const VERSION: u8 = 8;

// Hopper's limits on a body. It rejects the whole upload when one is
// exceeded, so each is held here.

/// A verdict or juror object, as serialized.
const MAX_OBJECT: usize = 900;
/// `reason` and `error`, before any further cut an object needs to fit.
const MAX_TEXT: usize = 400;
/// A top finding's description.
const MAX_DESC: usize = 120;
/// File lines in one body.
const MAX_FILES: usize = 1_000_000;
/// Entries in one container's `contents`: the same number as the files one
/// artifact keeps, since no container can hold more distinct kept files than
/// that. Only one file listed under many names reaches it.
const MAX_MEMBERS: usize = MAX_KEPT_MEMBERS;
/// A path in `contents`.
const MAX_PATH: usize = 4096;
/// An `ident` object, as serialized.
const MAX_IDENT: usize = 8192;
/// What one [`shorten`] step is counted on to remove when an identity over
/// [`MAX_IDENT`] is cut: a pass takes the excess over this many steps, and
/// a step that removes less only costs another pass.
const IDENT_STEP_BYTES: usize = 256;
/// A ref's `name`.
const MAX_NAME: usize = 2048;
/// A ref's `version` and `requested`.
const MAX_VERSION: usize = 256;
/// A file's `type`.
const MAX_TYPE: usize = 64;
/// One line, a report included.
const MAX_LINE: usize = 64 << 20;
/// The decompressed body. Hopper accepts more; this is the size scan has
/// always held a result to.
const MAX_BODY: usize = 512 << 20;

/// The keys of a compact file a report never carries: `sha`, `size`, `type`
/// and `ident` are on the file line, and the rest say where the file sat or
/// which run produced it, which would make the same bytes report differently
/// from different archives.
const PLACEMENT_KEYS: [&str; 12] = [
    "id", "pid", "depth", "dp", "path", "rel", "via", "role", "sha", "size", "type", "ident",
];

/// What scan concluded from one file's own reading, before anything it
/// contains is folded in.
#[derive(Debug, Clone, Copy)]
pub(super) struct OwnReading {
    /// The verdict: the model's, raised by the floor when it fired.
    pub verdict: Decision,
    /// The model's reading alone.
    pub model: Decision,
    /// The independent heuristic reading, when evaluated.
    pub floor: Option<FloorDecision>,
}

impl OwnReading {
    /// A member's own reading, as the embedded pass recorded it.
    fn of(member: &EmbeddedFile) -> Self {
        let verdict = member.decision();
        Self {
            verdict,
            model: member.floor.map_or(verdict, |floor| floor.model),
            floor: member.floor,
        }
    }
}

/// A calibrated bundle's default hostile cutoff per 100 million benign files.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct FprPolicy {
    /// The recommended hostile cutoff (serialized as `"cutoff"`).
    #[serde(rename = "cutoff", alias = "default_fpr")]
    pub default_fpr: u16,
}

/// What [`UploadDoc::new`] reads.
pub(super) struct Inputs<'a> {
    /// The complete report, before retention drops the quiet nodes.
    pub report: &'a CompactReport,
    /// The artifact's own reading.
    pub root: OwnReading,
    /// The artifact's route scores and skipped routes.
    pub root_mods: &'a [RouteScore],
    pub root_skip: &'a [SkippedRoute],
    /// The embedded pass's evaluation of each member, by node id.
    pub members: &'a MemberEvals,
    /// The members that get a line, by node id: [`kept_members`].
    pub kept: &'a HashSet<u32>,
    /// Name every own member too, kept or not (`--all-members`). Such lines
    /// are extras: only [`UploadDoc::encode`] asked for every member writes
    /// them, never an upload.
    pub listing: Members,
    /// Members cleave listed, analyzed or not, each to get an extra line
    /// (`--all-members`). Empty otherwise.
    pub listed: &'a [Listed],
    /// The scan's fetch records, which say what a ranged reference resolved
    /// to and what a URL served.
    pub records: &'a [FetchRecord],
    /// The acquisition coordinate, when known for the artifact's bytes.
    pub root_purl: Option<&'a Purl>,
    /// The deploy level every class is graded at; `None` under manual
    /// thresholds.
    pub level: Option<u16>,
    /// Last calibrated level for synthesized review verdicts.
    pub grid_max: u16,
    pub fpr_policy: Option<FprPolicy>,
    /// The installed traits the analysis ran under, which name its ruleset;
    /// `None` for a git checkout, named by the report's own revision.
    pub traits: Option<&'a crate::corpus_precheck::InstalledTraits>,
}

/// A member cleave listed in an archive, analyzed or not.
#[derive(Debug, Clone)]
pub(super) struct Listed {
    /// Archive-relative path, a single `!` between nesting levels, as cleave
    /// records it.
    pub path: String,
    pub file_type: String,
    pub sha256: String,
    pub size: u64,
}

/// Everything a version 8 upload of one artifact says.
///
/// Opaque outside the engine: built by the classify pipeline, written by the
/// uploader. Serializable only so a deferred LLM pass can carry it to another
/// host ([`LlmInput`](super::LlmInput)); that storage form is not the wire
/// form, and changing it means bumping [`LLM_INPUT_FORMAT`](super::LLM_INPUT_FORMAT).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadDoc {
    level: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fpr_policy: Option<FprPolicy>,
    ruleset: String,
    /// When the ruleset's traits were committed (Unix seconds) and the feed
    /// they came from, when the install says: how new the rules are. Rules
    /// run from a git checkout are dated when the scan ran (see [`Self::new`]).
    committed: Option<u64>,
    feed: Option<String>,
    /// File lines; the artifact is first.
    files: Vec<FileEntry>,
    refs: Vec<Ref>,
    /// The node whose report each line carries: the first node of its
    /// sha256. Consumed by [`Self::attach_reports`], so never stored.
    #[serde(skip)]
    report_nodes: HashMap<u32, usize>,
    /// Every node's sha256, for citing a source that has no line. Consumed by
    /// [`Self::attach_reports`], so never stored.
    #[serde(skip)]
    shas: HashMap<u32, String>,
    /// The drift jurors' objects, for the artifact's line: set by whoever
    /// builds the upload around scan's ([`Self::set_juror`]).
    drift: Vec<(Juror, Box<RawValue>)>,
    panel: grading::Panel,
    file_vote: Option<grading::FileVote>,
    /// Third-party scanners' objects, for the artifact's line
    /// ([`Self::set_scanner`]).
    scanners: BTreeMap<Scanner, Box<RawValue>>,
    /// What the LLM gate decided of the artifact ([`Self::set_llm_gate`]);
    /// `None` when no gate ran.
    llm_gate: Option<LlmGate>,
}

/// What the LLM gate ([`crate::interpret::admit`]) decided of an artifact,
/// as the `llm_admission` of its verdict object tells hopper: hopper queues
/// an admitted artifact no LLM has described to be described, so its describe
/// queue holds exactly what scan would send to the LLM. Absent from the object
/// when no gate ran, which hopper reads as "not known".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum LlmGate {
    /// Admitted at [`LlmAdmission::Required`].
    Required,
    /// Admitted at [`LlmAdmission::Optional`].
    Optional,
    /// The gate ran and admitted nothing.
    #[serde(rename = "none")]
    NotAdmitted,
}

impl From<Option<LlmAdmission>> for LlmGate {
    fn from(tier: Option<LlmAdmission>) -> Self {
        match tier {
            Some(LlmAdmission::Required) => Self::Required,
            Some(LlmAdmission::Optional) => Self::Optional,
            None => Self::NotAdmitted,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileEntry {
    sha256: String,
    size: u64,
    file_type: String,
    /// `None` when scan did not evaluate the file.
    judged: Option<Judged>,
    /// What the file says it is (name, version, signer), ready for the wire;
    /// `None` when it says nothing.
    ident: Option<Box<RawValue>>,
    top: Vec<Finding>,
    report: Option<Report>,
    /// Where each immediate member sits: (path, line), ordered by path and
    /// then by the member's sha256, before any cut.
    members: Vec<(String, usize)>,
    /// Named only because every member was asked for (`--all-members`); an
    /// upload leaves it out.
    extra: bool,
}

/// A report line and the sha256 its file line names it by.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Report {
    digest: String,
    text: String,
}

/// What scan concluded about a file and everything in it, and where each
/// reading came from: the sha256 of the contained file whose own bytes
/// carried it, when that was not this file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Judged {
    verdict: Decision,
    /// The juror that decided the verdict.
    by: Juror,
    verdict_in: Option<String>,
    ml: Decision,
    ml_in: Option<String>,
    /// Route scores and skipped routes of the file the model's reading is of.
    mods: Vec<RouteScore>,
    skip: Vec<SkippedRoute>,
    floor: Option<FloorDecision>,
    floor_in: Option<String>,
}

/// A reading and, when a contained node's own bytes carried it, that node's
/// index.
#[derive(Debug, Clone, Copy)]
struct Sourced<T> {
    value: T,
    from: Option<usize>,
}

impl<T> Sourced<T> {
    const fn own(value: T) -> Self {
        Self { value, from: None }
    }
}

/// A node's readings while they are folded up the tree.
#[derive(Debug, Clone, Copy)]
struct Readings {
    verdict: Sourced<Decision>,
    by: Juror,
    ml: Sourced<Decision>,
    floor: Option<Sourced<FloorDecision>>,
}

impl Readings {
    fn own(reading: &OwnReading) -> Self {
        Self {
            verdict: Sourced::own(reading.verdict),
            by: if reading.floor.is_some_and(|f| f.raises_model()) {
                Juror::Floor
            } else {
                Juror::Ml
            },
            ml: Sourced::own(reading.model),
            floor: reading.floor.map(Sourced::own),
        }
    }

    /// Fold in a contained node's readings, each already naming the node its
    /// evidence came from. Each reading is replaced only by a graver one, so
    /// a tie keeps the container's own and then the earliest member's.
    fn absorb(&mut self, child: &Self) {
        if decision_outranks(&child.verdict.value, &self.verdict.value) {
            self.verdict = child.verdict;
            self.by = child.by;
        }
        if decision_outranks(&child.ml.value, &self.ml.value) {
            self.ml = child.ml;
        }
        if let Some(candidate) = child.floor {
            match &mut self.floor {
                Some(current) if current.value.worse_of(candidate.value) == current.value => {}
                slot => *slot = Some(candidate),
            }
        }
    }
}

/// A juror: one component of atomdrift's verdict that states its own opinion
/// of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Juror {
    /// The model.
    Ml,
    /// Explicit package entry-point attribution in the local CLI canary.
    #[cfg(feature = "local-gui-canary")]
    PackageContext,
    /// The trait floor.
    Floor,
    /// Scan's per-file interpreter.
    Llm,
    /// The trait floor over findings from rules about the difference.
    DriftHeuristic,
    /// The interpreter of that difference.
    DriftLlm,
    /// The model's classification of the added and changed members.
    DriftMl,
    /// A ClamAV finding on a PE artifact, recorded under `scanners.clamav`.
    Clamav,
    /// Atomdrift OpenHash, when its juror moved scan's verdict. Only ever in a
    /// document as it is shown: hopper is where OpenHash's verdicts come from,
    /// so an upload carries scan's own verdict and never names it.
    #[serde(rename = "openhash")]
    OpenHash,
}

impl Juror {
    /// The wire name, as serde spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ml => "ml",
            #[cfg(feature = "local-gui-canary")]
            Self::PackageContext => "package_context",
            Self::Floor => "floor",
            Self::Llm => "llm",
            Self::DriftHeuristic => "drift_heuristic",
            Self::DriftLlm => "drift_llm",
            Self::DriftMl => "drift_ml",
            Self::Clamav => "clamav",
            Self::OpenHash => "openhash",
        }
    }
}

/// An external scanner. Only ClamAV findings on PE artifacts can vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Scanner {
    /// ClamAV, by its signature database.
    Clamav,
    /// Chainguard's malcontent, by its YARA rules.
    Malcontent,
    /// Datadog's GuardDog, by its package heuristics: npm, PyPI, Go and
    /// RubyGems packages only.
    Guarddog,
}

/// Why a juror's or a scanner's object cannot go on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpinionError {
    /// Only the drift jurors are set from outside: scan writes its own three.
    NotSettable(Juror),
    /// The object is not a JSON object.
    NotAnObject,
    /// Its `outcome` is not `ok`, `unsupported`, `timeout` or `error`.
    Outcome,
    /// It names no class on the shared scale, or a class beside a failed
    /// outcome.
    Class,
    /// It carries a field hopper reserves (a scanner's `report`).
    Reserved(&'static str),
    /// Serialized, it is over hopper's limit for one object.
    TooLarge(usize),
}

impl std::fmt::Display for OpinionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSettable(juror) => write!(f, "{} is scan's own juror and is not set from outside", juror.as_str()),
            Self::NotAnObject => f.write_str("an opinion must be a JSON object"),
            Self::Outcome => f.write_str("an opinion's outcome is ok, unsupported, timeout or error"),
            Self::Class => f.write_str(
                "an opinion needs a class (benign, suspicious or hostile), or a failed outcome and no class",
            ),
            Self::Reserved(field) => write!(f, "an opinion may not carry {field:?}; hopper reserves it"),
            Self::TooLarge(bytes) => write!(f, "an opinion is {bytes} bytes; the limit is {MAX_OBJECT}"),
        }
    }
}

impl std::error::Error for OpinionError {}

/// `object` as hopper takes an opinion: NULs removed, a class on the shared
/// scale exactly when the outcome is `ok` (or absent), and at most
/// [`MAX_OBJECT`] bytes.
fn opinion(mut object: Value) -> Result<Box<RawValue>, OpinionError> {
    strip_nul(&mut object);
    let fields = object.as_object().ok_or(OpinionError::NotAnObject)?;
    let class = fields.get("class");
    let class_ok = match fields.get("outcome").map(Value::as_str) {
        None | Some(Some("ok")) => matches!(
            class.and_then(Value::as_str),
            Some("benign" | "suspicious" | "hostile")
        ),
        Some(Some("unsupported" | "timeout" | "error")) => class.is_none(),
        Some(_) => return Err(OpinionError::Outcome),
    };
    if !class_ok {
        return Err(OpinionError::Class);
    }
    // A JSON value always serializes; the error is unreachable.
    let raw = serde_json::value::to_raw_value(&object)
        .map_err(|_unwritable| OpinionError::NotAnObject)?;
    if raw.get().len() > MAX_OBJECT {
        return Err(OpinionError::TooLarge(raw.get().len()));
    }
    Ok(raw)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Finding {
    id: String,
    crit: u8,
    /// The rule's one line, as a card shows it: a reader of the stored
    /// verdict has no rules to look the id up in. At most [`MAX_DESC`] bytes,
    /// and left out when the verdict would not fit with it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    desc: String,
}

#[derive(Debug, Clone, Default, Serialize)]
struct Contents<'a> {
    children: Vec<usize>,
    paths: Vec<&'a str>,
}

/// Something the artifact points at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Ref {
    kind: RefKind,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

/// What a body's header says about the run, beyond what the document holds.
#[derive(Debug, Clone, Copy)]
pub struct Stamp<'a> {
    /// When the analysis ran, RFC 3339 UTC.
    pub at: &'a str,
    /// The model bundle version every `ml` object names.
    pub model: &'a str,
    /// The uploading worker's name, which hopper requires of an upload. `None`
    /// for output that is not uploaded.
    pub worker: Option<&'a str>,
    /// How long the analysis took, in milliseconds, when the caller timed it.
    pub ms: Option<u64>,
}

impl UploadDoc {
    /// The ruleset that produced the artifact's uploaded verdict.
    #[must_use]
    pub fn ruleset(&self) -> &str {
        &self.ruleset
    }

    pub(crate) const fn fpr_policy(&self) -> Option<FprPolicy> {
        self.fpr_policy
    }

    pub(crate) fn model_decision(&self) -> Option<Decision> {
        Some(self.files.first()?.judged.as_ref()?.ml)
    }

    pub(crate) const fn effective_fpr(&self) -> Option<u16> {
        self.level
    }

    /// Read the complete report: fold every own node into its containers,
    /// and give the artifact and each kept member a line. `None` when the
    /// report lists no file at all.
    pub(super) fn new(inputs: &Inputs<'_>) -> Option<Self> {
        let nodes = &inputs.report.files;
        let root = nodes.first()?;
        let parents = parents(nodes);
        let own = own_nodes(nodes, &parents);
        let eval = |i: usize| {
            (i != 0)
                .then(|| inputs.members.get(&u64::from(nodes[i].id)))
                .flatten()
        };
        let folded = fold(nodes, &parents, &own, |i| {
            if i == 0 {
                Some(inputs.root)
            } else {
                eval(i).map(OwnReading::of)
            }
        });
        // A file scan did not evaluate carries no verdict, even when
        // something inside it was.
        let judged = |i: usize| -> Option<Judged> {
            if i != 0 && eval(i).is_none() {
                return None;
            }
            let r = folded[i]?;
            let sha = |from: Option<usize>| from.map(|n| nodes[n].sha.clone());
            let (mods, skip) = match r.ml.from.unwrap_or(i) {
                0 => (inputs.root_mods.to_vec(), inputs.root_skip.to_vec()),
                source => eval(source).map_or_else(Default::default, |m| {
                    (m.model_scores.clone(), m.skipped_models.clone())
                }),
            };
            Some(Judged {
                verdict: r.verdict.value,
                by: r.by,
                verdict_in: sha(r.verdict.from),
                ml: r.ml.value,
                ml_in: sha(r.ml.from),
                mods,
                skip,
                floor: r.floor.map(|f| f.value),
                floor_in: r.floor.and_then(|f| sha(f.from)),
            })
        };

        let mut doc = Self {
            level: inputs.level,
            fpr_policy: inputs.fpr_policy,
            // A checkout's rules are its author's working tree, edits nobody
            // committed included, so they are as new as the scan that ran
            // them. Left undated, a verdict from them could never count as
            // newer than an installed ruleset's, and a reader would raise its
            // own verdict only a step toward one these rules convicted.
            committed: inputs
                .traits
                .map_or_else(|| Some(crate::civil::now_secs()), |traits| traits.committed),
            feed: inputs.traits.map(|traits| traits.feed.slug().to_owned()),
            ruleset: inputs
                .traits
                .map(|traits| traits.commit.clone())
                .or_else(|| inputs.report.traits_version.clone())
                .unwrap_or_else(crate::analysis_cache::ruleset_version),
            files: Vec::new(),
            refs: refs(nodes, &own, inputs.records, inputs.root_purl),
            report_nodes: HashMap::new(),
            shas: nodes.iter().map(|n| (n.id, n.sha.clone())).collect(),
            drift: Vec::new(),
            panel: grading::Panel::new(inputs.grid_max),
            file_vote: None,
            scanners: BTreeMap::new(),
            llm_gate: None,
        };
        let mut lines: HashMap<&str, usize> = HashMap::new();
        let mut line_of: Vec<Option<usize>> = vec![None; nodes.len()];
        let mut capped = false;
        let named = (0..nodes.len()).filter(|&i| {
            i == 0
                || (own[i]
                    && !nodes[i].sha.is_empty()
                    && (inputs.listing == Members::All || inputs.kept.contains(&nodes[i].id)))
        });
        for i in named {
            let node = &nodes[i];
            let extra = i != 0 && !inputs.kept.contains(&node.id);
            if let Some(&line) = lines.get(node.sha.as_str()) {
                line_of[i] = Some(line);
                let file = &mut doc.files[line];
                file.extra &= extra;
                if file.judged.is_none() {
                    file.judged = judged(i);
                    file.top = top(&node.findings);
                }
                if file.ident.is_none() {
                    file.ident = identity(node);
                }
                continue;
            }
            if doc.files.len() == MAX_FILES {
                capped = true;
                continue;
            }
            let line = doc.files.len();
            doc.files.push(FileEntry {
                sha256: node.sha.clone(),
                size: node.size,
                file_type: bounded(&node.file_type, MAX_TYPE).to_owned(),
                judged: judged(i),
                ident: identity(node),
                top: top(&node.findings),
                report: None,
                members: Vec::new(),
                extra,
            });
            lines.insert(node.sha.as_str(), line);
            line_of[i] = Some(line);
            doc.report_nodes.insert(node.id, line);
        }
        // Every other copy of a kept file is another place it sits, whether or
        // not the ranking reached that copy.
        for i in 1..nodes.len() {
            if line_of[i].is_none() && own[i] {
                line_of[i] = lines.get(nodes[i].sha.as_str()).copied();
            }
        }
        let mut listed_edges = Vec::new();
        if !inputs.listed.is_empty() {
            let paths: HashMap<&str, usize> = (0..nodes.len())
                .filter_map(|i| Some((nodes[i].path.as_str(), line_of[i]?)))
                .collect();
            capped |= doc.add_listed(
                inputs.listed,
                &root.path,
                &mut lines,
                &paths,
                &mut listed_edges,
            );
        }
        if capped {
            tracing::warn!(
                sha256 = %root.sha,
                limit = MAX_FILES,
                "upload: artifact keeps more files than one result may name; the rest are left out",
            );
        }

        doc.link_members(nodes, &parents, &line_of, listed_edges);
        Some(doc)
    }

    /// Give each line its members, as (path, line) pairs sorted by path:
    /// `listed_edges` from the listing, and every other kept node under the
    /// line of the node that contains it.
    fn link_members(
        &mut self,
        nodes: &[CompactFile],
        parents: &[Option<usize>],
        line_of: &[Option<usize>],
        listed_edges: Vec<(usize, String, usize)>,
    ) {
        let mut edges: Vec<Vec<(String, usize)>> = vec![Vec::new(); self.files.len()];
        for (parent, path, child) in listed_edges {
            edges[parent].push((path, child));
        }
        for i in 1..nodes.len() {
            let (Some(child), Some(parent)) = (line_of[i], parents[i]) else {
                continue;
            };
            let Some(parent_line) = line_of[parent].filter(|&p| p != child) else {
                continue;
            };
            let path = relative(&nodes[i].path, &nodes[parent].path);
            if !path.is_empty() {
                edges[parent_line].push((path.to_owned(), child));
            }
        }
        for (line, mut list) in edges.into_iter().enumerate() {
            list.sort_by(|(a, x), (b, y)| {
                a.as_bytes()
                    .cmp(b.as_bytes())
                    .then_with(|| self.files[*x].sha256.cmp(&self.files[*y].sha256))
            });
            list.dedup();
            self.files[line].members = list;
        }
    }

    /// Give each listed member a line, under the container its path names,
    /// as (container, path, member) edges. Returns whether the file cap left
    /// one out.
    fn add_listed<'a>(
        &mut self,
        listed: &'a [Listed],
        root_path: &str,
        lines: &mut HashMap<&'a str, usize>,
        paths: &HashMap<&str, usize>,
        edges: &mut Vec<(usize, String, usize)>,
    ) -> bool {
        let names: HashSet<&str> = listed.iter().map(|m| m.path.as_str()).collect();
        // The compact form of each listed path, which no node spells.
        let mut listed_paths: HashMap<String, usize> = HashMap::new();
        let mut capped = false;
        for member in listed.iter().filter(|m| !m.sha256.is_empty()) {
            let line = match lines.get(member.sha256.as_str()) {
                Some(&line) => line,
                None if self.files.len() < MAX_FILES => {
                    let line = self.files.len();
                    self.files.push(FileEntry {
                        sha256: member.sha256.clone(),
                        size: member.size,
                        file_type: bounded(&member.file_type, MAX_TYPE).to_owned(),
                        judged: None,
                        ident: None,
                        top: Vec::new(),
                        report: None,
                        members: Vec::new(),
                        extra: true,
                    });
                    lines.insert(&member.sha256, line);
                    line
                }
                None => {
                    capped = true;
                    continue;
                }
            };
            let layers = listing_layers(&member.path, &names);
            let Some((inner, outer)) = layers.split_last() else {
                continue;
            };
            let compact = |layers: &[&str]| {
                std::iter::once(root_path)
                    .chain(layers.iter().copied())
                    .collect::<Vec<_>>()
                    .join(ARCHIVE_DELIMITER)
            };
            let parent = if outer.is_empty() {
                Some(0)
            } else {
                let container = compact(outer);
                paths
                    .get(container.as_str())
                    .or_else(|| listed_paths.get(&container))
                    .copied()
            };
            // A container cleave did not list is unknown; the member is then
            // filed under the artifact at its full archive path.
            let (parent, path) = parent.map_or((0, member.path.as_str()), |p| (p, *inner));
            if parent != line && !path.is_empty() {
                edges.push((parent, path.to_owned(), line));
            }
            listed_paths.entry(compact(&layers)).or_insert(line);
        }
        capped
    }

    /// Add a report line for each judged file `retained` kept. `retained` is
    /// the same report [`Self::new`] read, after retention.
    pub(super) fn attach_reports(&mut self, retained: &CompactReport) {
        let report_nodes = std::mem::take(&mut self.report_nodes);
        let shas = std::mem::take(&mut self.shas);
        let sha_of = |id: u32| shas.get(&id).map(String::as_str);
        let files = &self.files;
        let reports: Vec<(usize, String)> = retained
            .files
            .iter()
            .filter_map(|file| {
                // Hopper reads a report only beside a verdict.
                let &line = report_nodes
                    .get(&file.id)
                    .filter(|&&l| files[l].judged.is_some())?;
                let text = report_line(file, &sha_of)?;
                if text.len() > MAX_LINE {
                    tracing::warn!(
                        sha256 = %file.sha,
                        bytes = text.len(),
                        limit = MAX_LINE,
                        "upload: report longer than one line may be; sent without it",
                    );
                    return None;
                }
                Some((line, text))
            })
            .collect();
        let count = reports.len();
        for (line, text) in reports {
            let digest = crate::digest::hex(&Sha256::digest(text.as_bytes()));
            self.files[line].report = Some(Report { digest, text });
        }
        tracing::debug!(
            sha256 = %self.files.first().map_or("", |f| f.sha256.as_str()),
            files = self.files.len(),
            reports = count,
            refs = self.refs.len(),
            "upload: version 8 document",
        );
    }

    /// The artifact's verdict as it stands: scan's fold of the artifact and
    /// everything inside it, including LLM and drift grading, unless [`Self::decide`] replaced it.
    /// `None` when scan did not judge the artifact.
    #[must_use]
    pub fn verdict(&self) -> Option<Decision> {
        self.artifact_verdict().map(|(verdict, _, _)| verdict)
    }

    /// Whether the merged grade was assigned by a juror rather than
    /// measured by the model.
    pub(crate) fn has_assigned_class(&self) -> bool {
        self.artifact_verdict()
            .is_some_and(|(_, by, _)| by != Juror::Ml)
    }

    /// Record `object` as the artifact's opinion from the drift juror
    /// `juror`, replacing any earlier one. It is written as given, with NULs
    /// removed: the juror's own fields beside `class` on the shared scale, or
    /// a failed `outcome` and no class.
    ///
    /// # Errors
    /// `juror` is one of scan's own, or the object is not one hopper accepts.
    pub fn set_juror(&mut self, juror: Juror, object: Value) -> Result<(), OpinionError> {
        if !matches!(
            juror,
            Juror::DriftHeuristic | Juror::DriftLlm | Juror::DriftMl
        ) {
            return Err(OpinionError::NotSettable(juror));
        }
        let raw = opinion(object)?;
        // External opinions carry their own policy. Drop the cached inputs
        // to our native fold if a caller replaces either opinion.
        self.panel.clear_drift();
        self.drift.retain(|(j, _)| *j != juror);
        self.drift.push((juror, raw));
        Ok(())
    }

    /// Record `object` as what the third-party `scanner` said of the
    /// artifact, replacing any earlier one: its finding beside `class`, or a
    /// failed `outcome` and no class, and its own stamp (`engine`, and
    /// `ruleset` or `db`). A ClamAV alarm on a PE counts once. A scanner the body
    /// does not name keeps its stored opinion on hopper, so a caller sets one
    /// for every scanner it ran, failures included, and none for the rest.
    ///
    /// # Errors
    /// The object is not one hopper accepts.
    pub fn set_scanner(&mut self, scanner: Scanner, object: Value) -> Result<(), OpinionError> {
        if object.get("report").is_some() {
            return Err(OpinionError::Reserved("report"));
        }
        // Postdoc maps signatures to classes. A replacement, including a
        // timeout or clean scan, replaces the vote as well as the wire object.
        let class = object
            .get("class")
            .and_then(Value::as_str)
            .and_then(|c| match c {
                "hostile" => Some(Classification::Hostile),
                "suspicious" => Some(Classification::Suspicious),
                _ => None,
            });
        let raw = opinion(object)?;
        if scanner == Scanner::Clamav && self.files.first().is_some_and(|f| f.file_type == "pe") {
            self.panel.clamav = class;
        }
        self.scanners.insert(scanner, raw);
        Ok(())
    }

    /// Make the artifact's verdict `class` at level `fires_at`, decided by
    /// `by`: the final verdict of whoever folds other jurors' opinions into
    /// scan's. Nothing happens when scan did not judge the artifact.
    pub fn decide(&mut self, class: Classification, fires_at: Level, by: Juror) {
        if let Some(judged) = self.files.first_mut().and_then(|f| f.judged.as_mut()) {
            self.panel.clear_drift();
            self.panel.clamav = None;
            judged.verdict.class = class;
            judged.verdict.level = fires_at;
            judged.by = by;
            judged.verdict_in = None;
        }
    }

    /// Record what the LLM gate decided of the artifact, whether or not the
    /// LLM then ran, for its verdict object's `llm_admission`.
    pub(super) const fn set_llm_gate(&mut self, gate: LlmGate) {
        self.llm_gate = Some(gate);
    }

    /// Let a later opinion move the artifact's verdict. `apply` returns
    /// whether it moved it; the verdict is then the LLM's.
    pub(super) fn blend(&mut self, apply: impl FnOnce(&mut Decision) -> bool) {
        if let Some(judged) = self.files.first_mut().and_then(|f| f.judged.as_mut())
            && apply(&mut judged.verdict)
        {
            judged.by = Juror::Llm;
            judged.verdict_in = None;
        }
    }

    /// The body, uncompressed: the artifact filed under `sha256`, with `llm`
    /// as its LLM opinion. `None` when it cannot be serialized.
    #[must_use]
    pub fn encode(
        &self,
        sha256: &str,
        llm: Option<&Interpretation>,
        stamp: &Stamp<'_>,
    ) -> Option<Vec<u8>> {
        let opinions = Opinions {
            llm,
            ..Opinions::default()
        };
        self.encode_with(sha256, opinions, stamp, Members::Kept)
    }

    /// [`Self::encode`] as it is shown rather than uploaded: with `openhash`
    /// as the artifact's OpenHash juror, naming the `members` asked for: with
    /// [`Members::All`], every one the document holds (`--all-members`). Never uploaded:
    /// hopper is where OpenHash's verdicts come from.
    ///
    /// When the OpenHash juror moved the verdict, the artifact's verdict is shown
    /// where it moved it, decided by OpenHash; the upload keeps scan's own.
    /// `warning` is [`super::ScanResult::warning`], shown where the opinion
    /// would have been.
    #[must_use]
    pub(crate) fn encode_shown(
        &self,
        sha256: &str,
        llm: Option<&Interpretation>,
        openhash: Option<&crate::remote::Opinion>,
        warning: Option<&str>,
        stamp: &Stamp<'_>,
        members: Members,
    ) -> Option<Vec<u8>> {
        let object = openhash.and_then(|opinion| openhash_object(opinion, self.level));
        let opinions = Opinions {
            llm,
            openhash: object.as_deref(),
            warning,
            moved: openhash.and_then(|opinion| opinion.moved_to),
        };
        self.encode_with(sha256, opinions, stamp, members)
    }

    /// The body, without its reports when it would not fit in [`MAX_BODY`]
    /// with them; `None` when it cannot be written, or fits in neither form.
    fn encode_with(
        &self,
        sha256: &str,
        opinions: Opinions<'_>,
        stamp: &Stamp<'_>,
        members: Members,
    ) -> Option<Vec<u8>> {
        let body = self.write(sha256, opinions, stamp, members, true)?;
        if body.len() <= MAX_BODY {
            return Some(body);
        }
        tracing::warn!(
            sha256,
            bytes = body.len(),
            limit = MAX_BODY,
            "upload: result body too large; sending it without reports",
        );
        drop(body);
        let body = self.write(sha256, opinions, stamp, members, false)?;
        if body.len() > MAX_BODY {
            tracing::error!(
                sha256,
                bytes = body.len(),
                limit = MAX_BODY,
                "upload: result body too large even without reports; not sent",
            );
            return None;
        }
        Some(body)
    }

    fn write(
        &self,
        sha256: &str,
        opinions: Opinions<'_>,
        stamp: &Stamp<'_>,
        members: Members,
        with_reports: bool,
    ) -> Option<Vec<u8>> {
        let (at, written) = self.lines(members);
        let mut out = Vec::new();
        let committed = self.committed.map(crate::civil::rfc3339);
        let header = Header {
            v: VERSION,
            scan: ScanStamp {
                engine: ENGINE_VERSION,
                ruleset: &self.ruleset,
                ruleset_at: committed.as_deref(),
                feed: self.feed.as_deref(),
                fpr_policy: self.fpr_policy,
                worker: stamp.worker,
                at: stamp.at,
                ms: stamp.ms,
            },
            files: written,
        };
        push_line(&mut out, &header)?;
        // The report lines follow in the order of the file lines that named
        // one, so each is remembered as its file line is written.
        let mut reports = Vec::new();
        for (i, file) in self.files.iter().enumerate() {
            if at[i].is_none() {
                continue;
            }
            let key = if i == 0 { sha256 } else { file.sha256.as_str() };
            let artifact = if i == 0 {
                opinions
            } else {
                Opinions::default()
            };
            let mut line = self.file_line(i, key, artifact, stamp.model, with_reports);
            line.openhash = artifact.openhash.filter(|_| line.verdict.is_some());
            line.warning = artifact.warning;
            line.contents = self.contents(i, &at);
            if line.report.is_some()
                && let Some(report) = &file.report
            {
                reports.push(report.text.as_str());
            }
            push_line(&mut out, &line)?;
        }
        for report in reports {
            out.extend_from_slice(report.as_bytes());
            out.push(b'\n');
        }
        Some(out)
    }

    /// Each file's line number in a body naming `members`, and how many
    /// lines that is: extras are left out unless every member was asked for.
    fn lines(&self, members: Members) -> (Vec<Option<usize>>, usize) {
        let mut at = vec![None; self.files.len()];
        let mut written = 0usize;
        for (i, file) in self.files.iter().enumerate() {
            if members == Members::All || !file.extra {
                at[i] = Some(written);
                written += 1;
            }
        }
        (at, written)
    }

    /// The members of file `i` that a body whose line numbers are `at` lists,
    /// as (path, file index): those written there, cut to what one result may
    /// carry.
    fn listed<'a>(
        &'a self,
        i: usize,
        at: &[Option<usize>],
    ) -> impl Iterator<Item = (&'a str, usize)> {
        self.files[i]
            .members
            .iter()
            .filter(|(path, child)| at[*child].is_some() && path.len() <= MAX_PATH)
            .take(MAX_MEMBERS)
            .map(|(path, child)| (path.as_str(), *child))
    }

    /// The sha256 of every file an upload lists as another file's member:
    /// each one hopper will file under its container. A file uploaded on its
    /// own that is not among them has no parent in hopper.
    #[must_use]
    pub(crate) fn listed_members(&self) -> HashSet<&str> {
        let (at, _) = self.lines(Members::Kept);
        (0..self.files.len())
            .filter(|&i| at[i].is_some())
            .flat_map(|i| self.listed(i, &at))
            .map(|(_, child)| self.files[child].sha256.as_str())
            .collect()
    }

    /// File `i`'s `contents` in a body whose line numbers are `at`: its
    /// members written there, cut to what one result may carry.
    fn contents(&self, i: usize, at: &[Option<usize>]) -> Option<Contents<'_>> {
        let file = &self.files[i];
        let mut contents = Contents::default();
        for (path, child) in self.listed(i, at) {
            let Some(line) = at[child] else { continue };
            contents.children.push(line);
            contents.paths.push(path);
        }
        let present = file
            .members
            .iter()
            .filter(|(_, child)| at[*child].is_some())
            .count();
        if contents.children.len() < present {
            let long = file
                .members
                .iter()
                .filter(|(path, child)| at[*child].is_some() && path.len() > MAX_PATH)
                .count();
            tracing::warn!(
                sha256 = %file.sha256,
                members = present,
                kept = contents.children.len(),
                paths_too_long = long,
                limit = MAX_MEMBERS,
                "upload: container's member list cut to what one result may carry",
            );
        }
        (!contents.children.is_empty()).then_some(contents)
    }

    fn file_line<'a>(
        &'a self,
        i: usize,
        sha256: &'a str,
        opinions: Opinions<'a>,
        model: &'a str,
        with_reports: bool,
    ) -> FileLine<'a> {
        let llm = opinions.llm;
        let file = &self.files[i];
        let mut line = FileLine {
            sha256,
            size: file.size,
            file_type: &file.file_type,
            verdict: None,
            ml: None,
            floor: None,
            llm: None,
            drift_heuristic: None,
            drift_llm: None,
            drift_ml: None,
            openhash: None,
            warning: None,
            scanners: None,
            report: None,
            ident: file.ident.as_deref(),
            contents: None,
            refs: (i == 0).then_some(self.refs.as_slice()),
        };
        let Some(judged) = &file.judged else {
            return line;
        };
        let moved;
        let judged = match opinions.moved {
            Some((class, level)) => {
                moved = Judged {
                    verdict: Decision {
                        class,
                        level,
                        ..judged.verdict
                    },
                    by: Juror::OpenHash,
                    verdict_in: None,
                    ..judged.clone()
                };
                &moved
            }
            None if i == 0 && self.panel.active() => {
                let Some((verdict, by, within)) = self.artifact_verdict() else {
                    return line;
                };
                moved = Judged {
                    verdict,
                    by,
                    verdict_in: within.map(str::to_owned),
                    ..judged.clone()
                };
                &moved
            }
            None => judged,
        };
        // The LLM's sentence in its own words, whether or not the verdict
        // followed it: a review's agreement travels as its label.
        let reason = match llm {
            Some(Interpretation::Graded(graded)) => graded.interpretation.as_str(),
            Some(Interpretation::Failed(_)) | None => "",
        };
        let (Some(verdict), Some(ml)) = (
            verdict_object(judged, &file.top, reason, self.llm_gate.filter(|_| i == 0)),
            ml_object(judged, model),
        ) else {
            tracing::error!(
                sha256,
                "upload: verdict does not fit hopper's limit; file sent without it",
            );
            return line;
        };
        line.verdict = Some(verdict);
        line.ml = Some(ml);
        line.floor = judged
            .floor
            .as_ref()
            .and_then(|floor| floor_object(floor, judged.floor_in.as_deref()));
        line.llm = llm.and_then(llm_object);
        if i == 0 {
            for (juror, object) in &self.drift {
                match juror {
                    Juror::DriftHeuristic => line.drift_heuristic = Some(object),
                    Juror::DriftLlm => line.drift_llm = Some(object),
                    Juror::DriftMl => line.drift_ml = Some(object),
                    #[cfg(feature = "local-gui-canary")]
                    Juror::PackageContext => {}
                    Juror::Ml | Juror::Floor | Juror::Llm | Juror::Clamav | Juror::OpenHash => {}
                }
            }
            line.scanners = (!self.scanners.is_empty()).then(|| {
                self.scanners
                    .iter()
                    .map(|(&scanner, object)| (scanner, &**object))
                    .collect()
            });
        }
        if with_reports {
            line.report = file.report.as_ref().map(|r| r.digest.as_str());
        }
        line
    }
}

/// Each own node's readings with everything beneath it folded in, by node
/// index. Deepest first, so a container sees its members' finished readings;
/// members at one depth are folded in path order, so the result does not
/// depend on the order cleave listed them.
fn fold(
    nodes: &[CompactFile],
    parents: &[Option<usize>],
    own: &[bool],
    reading: impl Fn(usize) -> Option<OwnReading>,
) -> Vec<Option<Readings>> {
    let fixture_ids = super::retention::fixture_subtree(nodes, parents);
    let mut folded: Vec<Option<Readings>> = (0..nodes.len())
        .map(|i| {
            own[i]
                .then(|| reading(i))
                .flatten()
                .as_ref()
                .map(Readings::own)
        })
        .collect();
    let mut order: Vec<usize> = (1..nodes.len()).filter(|&i| own[i]).collect();
    order.sort_by(|&a, &b| {
        nodes[b]
            .depth
            .cmp(&nodes[a].depth)
            .then_with(|| nodes[a].path.cmp(&nodes[b].path))
            .then_with(|| nodes[a].sha.cmp(&nodes[b].sha))
    });
    for i in order {
        let (Some(parent), Some(mut seen)) = (parents[i], folded[i]) else {
            continue;
        };
        if parent == 0 && fixture_ids.contains(&nodes[i].id) {
            continue;
        }
        // Seen from the container, each reading names where its evidence
        // came from: this node, unless something deeper already carried it.
        seen.verdict.from.get_or_insert(i);
        seen.ml.from.get_or_insert(i);
        if let Some(floor) = &mut seen.floor {
            floor.from.get_or_insert(i);
        }
        match &mut folded[parent] {
            Some(current) => current.absorb(&seen),
            slot => *slot = Some(seen),
        }
    }
    folded
}

/// What a node says it is, when it says anything, as its `ident` object.
///
/// Every string in it came out of the file, so NULs are removed, and a block
/// over [`MAX_IDENT`] gives up list entries (authors, emails, urls, unique
/// ids) before anything else. Dropping the block instead would let a file
/// shed its identity by padding it.
fn identity(node: &CompactFile) -> Option<Box<RawValue>> {
    let ident = node.identity.as_ref().filter(|ident| !ident.is_empty())?;
    let mut value = serde_json::to_value(ident)
        .inspect_err(|e| tracing::warn!(sha256 = %node.sha, error = %e, "upload: identity does not serialize"))
        .ok()?;
    strip_nul(&mut value);
    let mut json = serde_json::to_string(&value).ok()?;
    while json.len() > MAX_IDENT {
        // Several steps per serialization (see `IDENT_STEP_BYTES`), so a long
        // list costs a few passes rather than one per entry. It may land a
        // little under the limit.
        let steps = (json.len() - MAX_IDENT).div_ceil(IDENT_STEP_BYTES);
        for _ in 0..steps {
            if !shorten(&mut value) {
                tracing::warn!(sha256 = %node.sha, bytes = json.len(), "upload: identity cannot be shortened to fit");
                return None;
            }
        }
        json = serde_json::to_string(&value).ok()?;
    }
    RawValue::from_string(json).ok()
}

/// Remove every NUL from every string in `value`, keys included.
fn strip_nul(value: &mut Value) {
    match value {
        Value::String(text) => text.retain(|c| c != '\0'),
        Value::Array(items) => items.iter_mut().for_each(strip_nul),
        Value::Object(map) => {
            let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            for (mut key, mut child) in entries {
                key.retain(|c| c != '\0');
                strip_nul(&mut child);
                map.insert(key, child);
            }
        }
        _ => {}
    }
}

/// Make `value` smaller by one step: drop the last entry of its longest list,
/// else the last entry of its largest map below the top level, else halve its
/// longest string. `false` when nothing is left to shorten.
fn shorten(value: &mut Value) -> bool {
    fn longest_array(value: &mut Value) -> Option<&mut Vec<Value>> {
        match value {
            Value::Array(items) if !items.is_empty() => Some(items),
            Value::Object(map) => map
                .values_mut()
                .filter_map(longest_array)
                .max_by_key(|list| list.len()),
            _ => None,
        }
    }
    if let Some(list) = longest_array(value) {
        list.pop();
        return true;
    }
    if let Value::Object(top) = value
        && let Some(map) = top
            .values_mut()
            .filter_map(Value::as_object_mut)
            .filter(|m| !m.is_empty())
            .max_by_key(|m| m.len())
    {
        let last = map.keys().next_back().cloned();
        if let Some(key) = last {
            map.remove(&key);
            return true;
        }
    }
    let mut longest: Option<&mut String> = None;
    let mut stack = vec![value];
    while let Some(next) = stack.pop() {
        match next {
            Value::String(text) if text.len() > longest.as_ref().map_or(1, |l| l.len()) => {
                longest = Some(text);
            }
            Value::Array(items) => stack.extend(items.iter_mut()),
            Value::Object(map) => stack.extend(map.values_mut()),
            _ => {}
        }
    }
    let Some(text) = longest else {
        return false;
    };
    let keep = bounded(text, text.len() / 2).len();
    text.truncate(keep);
    true
}

/// The archive layers of a listed path.
///
/// cleave joins nesting levels there with a single `!` (`inner.tar!lib/a.so`),
/// and a member's own name may contain `!` too. A `!` is a layer boundary only
/// where the text before it is itself a listed entry: cleave lists every nested
/// archive before its contents.
fn listing_layers<'a>(path: &'a str, listed: &HashSet<&str>) -> Vec<&'a str> {
    let mut layers = Vec::new();
    let mut start = 0;
    for (bang, _) in path.match_indices('!') {
        // `bang` indexes an ASCII '!', so both slices fall on char boundaries.
        if let (Some(container), Some(layer)) = (path.get(..bang), path.get(start..bang))
            && listed.contains(container)
        {
            layers.push(layer);
            start = bang + 1;
        }
    }
    layers.push(path.get(start..).unwrap_or(path));
    layers
}

/// Where `child` sits inside `parent`, from their compact paths.
fn relative<'a>(child: &'a str, parent: &str) -> &'a str {
    match child.strip_prefix(parent) {
        Some(rest) => rest.strip_prefix(ARCHIVE_DELIMITER).unwrap_or(rest),
        None => super::archive_leaf(child),
    }
}

/// At most three of a file's findings at crit 4 or above, ranked
/// ([`super::ranked_findings`]). A dependency's verdict pinned onto the file
/// is not one of its own.
fn top(findings: &[CompactTrait]) -> Vec<Finding> {
    super::ranked_findings(
        findings.iter().filter(|f| f.dep.is_none()),
        Criticality::Suspicious,
        3,
    )
    .into_iter()
    .map(|finding| Finding {
        id: finding.id.clone(),
        crit: super::compact_crit(finding).rank(),
        desc: bounded(&without_nul(&finding.description), MAX_DESC).to_owned(),
    })
    .collect()
}

/// The artifact's references: the union of what its own files declare and
/// what scan fetched from them unprompted, one per distinct (`kind`, `name`,
/// `version`), in that order.
fn refs(
    nodes: &[CompactFile],
    own: &[bool],
    records: &[FetchRecord],
    root_purl: Option<&Purl>,
) -> Vec<Ref> {
    let Some(root) = nodes.first() else {
        return Vec::new();
    };
    let own_shas: HashSet<&str> = nodes
        .iter()
        .zip(own)
        .filter(|(_, own)| **own)
        .map(|(node, _)| node.sha.as_str())
        .collect();
    // Records by index, so the declared pass can mark the ones it cites.
    let mut at: HashMap<(&str, RefKind, u64), usize> = HashMap::new();
    let mut named: HashMap<(&str, RefKind, String), usize> = HashMap::new();
    for (i, record) in records.iter().enumerate() {
        let (Some(source), Some(kind)) =
            (record.source_sha256.as_deref(), RefKind::of(record.kind))
        else {
            continue;
        };
        if let Some(offset) = record.source_offset {
            at.entry((source, kind, offset)).or_insert(i);
        }
        if let Some(name) = bare_name(&record.locator) {
            named.entry((source, kind, name)).or_insert(i);
        }
    }
    let mut cited = vec![false; records.len()];
    let mut refs: Vec<Ref> = nodes
        .iter()
        .zip(own)
        .filter(|(_, own)| **own)
        .flat_map(|(node, _)| node.refs.iter().map(move |r| (node, r)))
        .filter_map(|(node, declared)| {
            let kind = RefKind::named(&declared.kind)?;
            let name = bare_name(&declared.locator)?;
            let at_offset = declared
                .offset
                .and_then(|off| at.get(&(node.sha.as_str(), kind, off)))
                .copied();
            let resolved = at_offset
                .map(|i| &records[i])
                .filter(|r| bare_name(&r.locator).as_ref() == Some(&name));
            let index = at_offset.or_else(|| named.get(&(node.sha.as_str(), kind, name)).copied());
            if let Some(i) = index {
                cited[i] = true;
            }
            let record = index.map(|i| &records[i]);
            let resolved = resolved.or_else(|| record.filter(|r| r.locator == declared.locator));
            if kind == RefKind::Dependency
                && self_dependency(&declared.locator, &root.sha, root_purl, resolved)
            {
                return None;
            }
            reference(kind, &declared.locator, record)
        })
        .collect();
    // Fetched bytes no declaration cites: a URL a text hunt found, an
    // undeclared import, a redirect's destination. Hopper files those bytes
    // as a sample of their own, and this ref is its only edge back here.
    refs.extend(
        records
            .iter()
            .zip(&cited)
            .filter(|(record, cited)| !**cited && record.content_sha256.is_some())
            .filter_map(|(record, _)| {
                let kind = RefKind::of(record.kind)?;
                if !own_shas.contains(record.source_sha256.as_deref()?)
                    || (kind == RefKind::Dependency
                        && self_dependency(&record.locator, &root.sha, root_purl, Some(record)))
                {
                    return None;
                }
                reference(kind, &record.locator, Some(record))
            }),
    );
    refs.sort();
    refs.dedup_by(|a, b| (a.kind, &a.name, &a.version) == (b.kind, &b.name, &b.version));
    refs
}

/// A matching digest settles the question even when the locator differs.
/// Without a fetch, require the same explicit coordinate or GitHub archive ref.
fn self_dependency(
    locator: &str,
    root_sha: &str,
    root_purl: Option<&Purl>,
    fetch: Option<&FetchRecord>,
) -> bool {
    if let Some(fetch) = fetch
        && let Some(sha) = fetch.content_sha256.as_deref()
    {
        return matches!(fetch.outcome, Outcome::Ok | Outcome::Skipped)
            && !root_sha.is_empty()
            && sha == root_sha;
    }
    root_purl.is_some_and(|root| {
        root.version().is_some()
            && (root.typ() == "github" || root.pins_exact_version())
            && root.qualifiers().is_empty()
            && Purl::parse(locator).is_ok_and(|declared| &declared == root)
    })
}

/// One reference, or `None` when it names neither a package nor a URL or
/// does not fit hopper's limits.
fn reference(kind: RefKind, locator: &str, record: Option<&FetchRecord>) -> Option<Ref> {
    let r = if locator.starts_with("https://") || locator.starts_with("http://") {
        Ref {
            kind,
            name: locator.to_owned(),
            version: None,
            requested: None,
            sha256: record.and_then(|r| r.content_sha256.clone()),
        }
    } else {
        let purl = fletch::purl::Purl::parse(locator).ok()?;
        let exact = |p: &fletch::purl::Purl| {
            p.pins_exact_version()
                .then(|| p.version().map(str::to_owned))
                .flatten()
        };
        let declared = exact(&purl);
        Ref {
            kind,
            name: bare(&purl)?,
            // `*`, the `vers` spelling of any version, when the declaration
            // states no constraint at all.
            requested: declared
                .is_none()
                .then(|| purl.requirement().unwrap_or("*").to_owned()),
            version: declared.or_else(|| exact(&fletch::purl::Purl::parse(&record?.locator).ok()?)),
            sha256: record.and_then(|r| r.content_sha256.clone()),
        }
    };
    let fits = r.name.len() <= MAX_NAME
        && r.version.as_ref().is_none_or(|v| v.len() <= MAX_VERSION)
        && r.requested.as_ref().is_none_or(|v| v.len() <= MAX_VERSION);
    fits.then_some(r)
}

/// A package URL's name: type, namespace and name, without its version,
/// qualifiers or subpath.
fn bare(purl: &fletch::purl::Purl) -> Option<String> {
    let namespace = purl.namespace().join("/");
    fletch::purl::Purl::build(
        purl.typ(),
        Some(namespace.as_str()),
        purl.name(),
        None,
        [],
        None,
    )
    .ok()
    .map(|p| p.to_string())
}

/// [`bare`] of a locator, for matching a reference to the fetch it led to.
/// A URL is its own name.
fn bare_name(locator: &str) -> Option<String> {
    if locator.starts_with("https://") || locator.starts_with("http://") {
        return Some(locator.to_owned());
    }
    fletch::purl::Purl::parse(locator)
        .ok()
        .and_then(|p| bare(&p))
}

/// What a reference is, as a stored verdict names it: the kinds hopper keeps.
/// Declared in the order their names sort, which is the order refs are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
enum RefKind {
    #[serde(rename = "cmd")]
    Command,
    #[serde(rename = "dep")]
    Dependency,
    #[serde(rename = "url")]
    UrlFetch,
}

impl RefKind {
    /// The kind of a fetch, when it is one a verdict keeps.
    fn of(kind: filefacts::RefKind) -> Option<Self> {
        match kind {
            filefacts::RefKind::Dependency => Some(Self::Dependency),
            filefacts::RefKind::Command => Some(Self::Command),
            filefacts::RefKind::UrlFetch => Some(Self::UrlFetch),
            _ => None,
        }
    }

    /// The kind of a reference a compact report declares, which names it
    /// as text, when it is one a verdict keeps. A cached report may hold the
    /// long spelling earlier cleave releases wrote.
    fn named(kind: &str) -> Option<Self> {
        match kind {
            "dep" | "dependency" => Some(Self::Dependency),
            "cmd" | "command" => Some(Self::Command),
            "url" | "url_fetch" => Some(Self::UrlFetch),
            _ => None,
        }
    }
}

/// A file's report: its findings and facts, with nothing that says where it
/// sits, and every source in another file cited by that file's sha256. Keys
/// are sorted at every level so the same findings always give the same bytes.
fn report_line<'a>(file: &CompactFile, sha_of: &impl Fn(u32) -> Option<&'a str>) -> Option<String> {
    // Through text, not `serde_json::to_value`: that widens each `f32` to the
    // nearest `f64` (`0.1` becomes `0.10000000149011612`), where the text keeps
    // the shortest spelling the compact report itself is written with.
    let mut value: Value = serde_json::to_string(file)
        .and_then(|text| serde_json::from_str(&text))
        .inspect_err(|e| tracing::error!(sha256 = %file.sha, error = %e, "upload: report does not serialize"))
        .ok()?;
    let object = value.as_object_mut()?;
    for key in PLACEMENT_KEYS {
        object.remove(key);
    }
    if let Some(Value::Array(traits)) = object.get_mut("traits") {
        // A dependency's verdict pinned onto the file is about another
        // artifact. Pinned last, so dropping it moves no `uses` index.
        traits.retain(|t| t.get("dep").is_none());
        for finding in traits.iter_mut() {
            if let Some(Value::Array(sources)) = finding.get_mut("from") {
                sources.retain_mut(|source| cite(source, &file.sha, sha_of));
            }
        }
        if traits.is_empty() {
            object.remove("traits");
        }
    }
    if let Some(Value::Array(refs)) = object.get_mut("refs") {
        for declared in refs.iter_mut() {
            cite(declared, &file.sha, sha_of);
        }
    }
    sort_keys(&mut value);
    serde_json::to_string(&value).ok()
}

/// Replace the scan-local `file` id in `entry` with the cited file's sha256,
/// or with nothing when the file is the report's own. Returns `false` when
/// the id names no file, so the caller can drop the entry.
fn cite<'a>(entry: &mut Value, own: &str, sha_of: &impl Fn(u32) -> Option<&'a str>) -> bool {
    let Some(object) = entry.as_object_mut() else {
        return true;
    };
    let Some(id) = object.remove("file") else {
        return true;
    };
    let Some(sha) = id
        .as_u64()
        .and_then(|id| u32::try_from(id).ok())
        .and_then(sha_of)
    else {
        return false;
    };
    if sha != own {
        object.insert("sha256".to_owned(), Value::String(sha.to_owned()));
    }
    true
}

fn sort_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            for (key, mut child) in entries {
                sort_keys(&mut child);
                map.insert(key, child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(sort_keys),
        _ => {}
    }
}

/// `text` without NULs, which hopper refuses in any verdict or juror object.
fn without_nul(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('\0') {
        std::borrow::Cow::Owned(text.replace('\0', ""))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// The longest prefix of `text` within `max` bytes that ends on a character
/// boundary.
fn bounded(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

/// Serialize the object `make` builds around its free text, cutting the text
/// until the object fits hopper's limit. `None` when it does not fit even
/// with no text at all.
fn fit<'t, T: Serialize>(text: &'t str, make: impl Fn(&'t str) -> T) -> Option<Box<RawValue>> {
    let mut text = bounded(text, MAX_TEXT);
    loop {
        let json = serde_json::to_string(&make(text)).ok()?;
        if json.len() <= MAX_OBJECT {
            return RawValue::from_string(json).ok();
        }
        if text.is_empty() {
            return None;
        }
        // Escaping can make the text cost more than its length, so cut by at
        // least the overflow and keep going until it fits.
        let over = json.len() - MAX_OBJECT;
        text = bounded(text, text.len().saturating_sub(over.max(1)));
    }
}

#[derive(Serialize)]
struct VerdictObject<'a> {
    outcome: &'static str,
    class: &'static str,
    fires_at: Level,
    by: Juror,
    #[serde(rename = "in", skip_serializing_if = "Option::is_none")]
    within: Option<&'a str>,
    /// The artifact's line only, and only when a gate ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    llm_admission: Option<LlmGate>,
    #[serde(skip_serializing_if = "str::is_empty")]
    reason: &'a str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    top: &'a [Finding],
}

fn verdict_object(
    judged: &Judged,
    top: &[Finding],
    reason: &str,
    llm_admission: Option<LlmGate>,
) -> Option<Box<RawValue>> {
    let reason = without_nul(reason);
    let object = |reason, top| VerdictObject {
        outcome: "ok",
        class: judged.verdict.class.as_str(),
        fires_at: judged.verdict.level,
        by: judged.by,
        within: judged.verdict_in.as_deref(),
        llm_admission,
        reason,
        top,
    };
    // Whole when it fits. Otherwise the findings' descriptions go first, since
    // an id still names its finding; then the reason is shortened, and
    // findings are given up only if that is not enough.
    let whole = serde_json::to_string(&object(bounded(&reason, MAX_TEXT), top)).ok()?;
    if whole.len() <= MAX_OBJECT {
        return RawValue::from_string(whole).ok();
    }
    let bare: Vec<Finding> = top
        .iter()
        .map(|finding| Finding {
            desc: String::new(),
            ..finding.clone()
        })
        .collect();
    (0..=bare.len()).rev().find_map(|keep| {
        fit(&reason, |reason| {
            object(reason, bare.get(..keep).unwrap_or_default())
        })
    })
}

#[derive(Serialize)]
struct MlObject<'a> {
    class: &'static str,
    fires_at: Level,
    prob: f32,
    model: &'a str,
    #[serde(rename = "in", skip_serializing_if = "Option::is_none")]
    within: Option<&'a str>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    mods: &'a [RouteScore],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    skip: &'a [SkippedRoute],
}

/// The model's reading, with the route scores of the file it is of. The
/// skipped routes go first, then the scores, if the object is too large.
fn ml_object(judged: &Judged, model: &str) -> Option<Box<RawValue>> {
    let (mods, skip) = (judged.mods.as_slice(), judged.skip.as_slice());
    let (no_mods, no_skip): (&[RouteScore], &[SkippedRoute]) = (&[], &[]);
    [(mods, skip), (mods, no_skip), (no_mods, no_skip)]
        .into_iter()
        .find_map(|(mods, skip)| {
            fit("", |_| MlObject {
                class: judged.ml.class.as_str(),
                fires_at: judged.ml.level,
                prob: judged.ml.probability,
                model,
                within: judged.ml_in.as_deref(),
                mods,
                skip,
            })
        })
}

#[derive(Serialize)]
struct FloorObject<'a> {
    class: &'static str,
    fires_at: Level,
    #[serde(rename = "in", skip_serializing_if = "Option::is_none")]
    within: Option<&'a str>,
    arm: &'static str,
    hostile: u32,
    suspicious: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    families: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conf: Option<f32>,
}

fn floor_object(f: &FloorDecision, within: Option<&str>) -> Option<Box<RawValue>> {
    let corroborated = !matches!(f.arm, super::FloorArm::Clear | super::FloorArm::Review);
    fit("", |_| FloorObject {
        class: f.class.as_str(),
        fires_at: f.level,
        within,
        arm: f.arm.as_str(),
        hostile: f.hostile,
        suspicious: f.suspicious,
        families: corroborated.then_some(f.families),
        conf: corroborated.then_some(f.confidence),
    })
}

/// The artifact's opinions from outside the document: the LLM's, and when it
/// is shown, OpenHash's and the verdict OpenHash's juror moved it to.
#[derive(Clone, Copy, Default)]
struct Opinions<'a> {
    llm: Option<&'a Interpretation>,
    openhash: Option<&'a RawValue>,
    warning: Option<&'a str>,
    moved: Option<(Classification, Level)>,
}

#[derive(Serialize)]
struct OpenHashObject<'a> {
    class: &'static str,
    fires_at: Level,
    #[serde(skip_serializing_if = "str::is_empty")]
    reason: &'a str,
    /// What a review ruled the bytes to be, when one settled them.
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<crate::hopper::ReviewLabel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    analyzed_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    engine: Option<&'a str>,
    /// The rules OpenHash's verdict was reached under, spelled as the header's
    /// `scan.ruleset`: equal, and it is the verdict these rules would reach.
    #[serde(skip_serializing_if = "Option::is_none")]
    ruleset: Option<&'a str>,
    /// OpenHash's findings worth reporting, threat-feed citations among them, as
    /// a decision reports them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<crate::server::decision::V1Finding>,
}

/// OpenHash's opinion as the `openhash` juror, graded at the run's `level`, with
/// what it rests on: when and under which rules it was reached, and its
/// strongest findings. `None` for a verdict with no level.
fn openhash_object(opinion: &crate::remote::Opinion, level: Option<u16>) -> Option<Box<RawValue>> {
    let verdict = &opinion.verdict;
    let class = crate::remote::classification(verdict.fires_at, level)?;
    let reason = without_nul(verdict.reason.as_deref().unwrap_or_default());
    fit(&reason, |reason| OpenHashObject {
        class: class.as_str(),
        fires_at: verdict.fires_at,
        reason,
        label: verdict.reviewed,
        analyzed_at: verdict.analyzed_at.as_deref(),
        engine: verdict.engine_version.as_deref(),
        ruleset: verdict.traits_version.as_deref(),
        findings: crate::server::decision::V1Finding::worth_reporting(
            verdict
                .findings
                .iter()
                .map(crate::server::decision::V1Finding::from_corpus),
        ),
    })
}

#[derive(Serialize)]
struct LlmGraded<'a> {
    class: &'static str,
    conf: f32,
    model: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    reason: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    inject: bool,
}

#[derive(Serialize)]
struct LlmFailed<'a> {
    outcome: &'static str,
    error: &'a str,
    model: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    inject: bool,
}

fn llm_object(llm: &Interpretation) -> Option<Box<RawValue>> {
    match llm {
        Interpretation::Graded(graded) => {
            fit(&without_nul(&graded.interpretation), |reason| LlmGraded {
                class: graded.grade.as_str(),
                conf: graded.blended,
                model: &graded.model,
                reason,
                inject: graded.analyzer_directed,
            })
        }
        Interpretation::Failed(failed) => fit(&without_nul(&failed.error), |error| LlmFailed {
            outcome: "error",
            error,
            model: &failed.model,
            inject: failed.analyzer_directed,
        }),
    }
}

#[derive(Serialize)]
struct Header<'a> {
    v: u8,
    scan: ScanStamp<'a>,
    files: usize,
}

#[derive(Serialize)]
struct ScanStamp<'a> {
    engine: &'a str,
    ruleset: &'a str,
    /// When the ruleset's traits were committed, RFC 3339, when the install
    /// kept the time: never a day rounded, which would misorder two commits.
    #[serde(skip_serializing_if = "Option::is_none")]
    ruleset_at: Option<&'a str>,
    /// The feed those traits came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    feed: Option<&'a str>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    fpr_policy: Option<FprPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker: Option<&'a str>,
    at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ms: Option<u64>,
}

#[derive(Serialize)]
struct FileLine<'a> {
    sha256: &'a str,
    size: u64,
    #[serde(rename = "type")]
    file_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ml: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    floor: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    llm: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drift_heuristic: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drift_llm: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drift_ml: Option<&'a RawValue>,
    /// Atomdrift OpenHash's opinion: in shown output only, never uploaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    openhash: Option<&'a RawValue>,
    /// Why there is no such opinion, when OpenHash was wanted and could not
    /// answer: in shown output only.
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scanners: Option<BTreeMap<Scanner, &'a RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ident: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    contents: Option<Contents<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refs: Option<&'a [Ref]>,
}

fn push_line(out: &mut Vec<u8>, line: &impl Serialize) -> Option<()> {
    serde_json::to_writer(&mut *out, line)
        .inspect_err(|e| tracing::error!(error = %e, "upload: result line does not serialize"))
        .ok()?;
    out.push(b'\n');
    Some(())
}

/// A benign result for the artifact `report` describes, with its upload
/// document built, filed under `sha256`. For tests outside the engine that
/// need a result to upload.
#[cfg(test)]
pub(crate) fn fixture_result(sha256: &str, report: &CompactReport) -> super::ScanResult {
    let mut result = super::envelope::tests::base_result();
    let root = OwnReading {
        verdict: result.model,
        model: result.model,
        floor: None,
    };
    let members = MemberEvals::new();
    let kept = super::retention::kept_members(report, |_| None);
    let mut doc = UploadDoc::new(&Inputs {
        report,
        root,
        root_mods: &[],
        root_skip: &[],
        members: &members,
        kept: &kept,
        listing: Members::Kept,
        listed: &[],
        records: &[],
        root_purl: None,
        level: Some(25),
        grid_max: 32767,
        fpr_policy: None,
        traits: None,
    });
    if let Some(doc) = &mut doc {
        doc.attach_reports(report);
    }
    sha256.clone_into(&mut result.sha256);
    result.upload = doc;
    result
}

#[cfg(test)]
mod tests;
