//! What did a release change, and is it any good?
//!
//! A scan asks what an artifact is. This asks what a release brought: cleave
//! compares the two sides ([`cleave::diff::diff_paths`]), and the verdict is the
//! worst thing the newer one gained, by its own findings or by what the rules
//! found in the difference. What both sides have is not the release's
//! doing: it is told apart, and never raises the verdict. What the newer side
//! no longer has is not counted at all.
//!
//! Both sides are also graded as a scan grades them (`grade`). A file that
//! grades clearly worse than it did is news; one that grades as badly as
//! before is not. Each file is held against its own older self, so that an old
//! problem in one cannot hide a new one in another.
//!
//! Something hostile convicts on its own. Drift also checks combinations
//! of new behaviors and the locations supporting them. A high-confidence
//! objective new to the release can warrant review on multiple matches
//! even when every finding is only notable.
//!
//! A language model can be asked what went undocumented ([`Report::consult`]).
//! It can raise a verdict when its evidence supports the call.
//!
//! The crate knows no scanner, network or terminal. Whoever runs a comparison
//! brings the two sides on disk and a [`Scanner`]:
//!
//! ```ignore
//! let change = Change::measure(old, new, &options)?;
//! let findings = change.findings(&scanner, Traits::Kept)?;
//! let report = change.judge(&scanner, findings)?;
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context as _, Result};
use cleave::diff::{ScopeMask, diff_paths};
use cleave::types::{FileStatus, TraitChange};
use cleave::{AnalysisOptions, AnalysisReport, Criticality, DiffReportV1, DiffSummary, Release};
use serde::{Deserialize, Serialize};

mod config_delta;
mod grade;
mod heuristics;
mod interdiff;
mod llm;
mod pack;
mod patch;
mod proof;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

pub use grade::files;
pub use heuristics::{Heuristic, Reason as HeuristicReason};
pub use llm::{Answer, Opinion, Undocumented};
pub use patch::{
    Delta, DiffLine, EvidenceLocation, FileChange, FindingContext, FindingContexts, MatchedLine,
};
pub use proof::{
    Behavior, Hidden, Hosts, Matches, Place, Proof, Quote, added_hook, carrier, hook_target,
    invisible,
};

/// The start of the commit hash that ends the name of an archive of source, as
/// in `name-<hash>.tar.gz`.
#[must_use]
pub fn commit(name: &str) -> Option<&str> {
    let name = ["tar.gz", "tgz", "zip"]
        .iter()
        .find_map(|end| name.strip_suffix(end)?.strip_suffix('.'))
        .unwrap_or(name);
    let (_, hash) = name.rsplit_once('-')?;
    let whole = hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    hash.get(..7).filter(|_| whole)
}

/// What the root of an archive is called in a diff.
const ROOT: &str = "<root>";
/// Separates an archive from its member in a path.
pub const MEMBER: &str = "!!";
/// The header in which git names the commit it packed. It reads as a file, and
/// is none of the release.
pub const GIT_HEADER: &str = "pax_global_header";
/// How far the model's log-odds must climb to count: twenty times the odds.
///
/// Measured on 2026-12-26 over 3,619 pairs of known incidents and 1,369
/// ordinary npm and PyPI updates. Where the evidence was weak, every attack
/// but one climbed 3.9 or more, and no ordinary update that a lone rule about
/// change had flagged climbed past 2.1.
const CLIMB: f64 = 3.0;
/// A score with no room left to climb. Any rise from here counts.
const HIGH: f32 = 0.9;

/// How bad something is, the least bad first.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Nothing says otherwise.
    #[default]
    Benign,
    /// Worth a look.
    Suspicious,
    /// Malicious.
    Hostile,
}

impl Verdict {
    /// Its name, in lower case.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::Suspicious => "suspicious",
            Self::Hostile => "hostile",
        }
    }
}

/// What a comparison asks of the scanner it runs in.
pub trait Scanner: Sync {
    /// Grade `report` as a scan of it does, applying `traits` before inference.
    ///
    /// # Errors
    /// When it cannot be graded.
    fn grade(&self, file: &Path, report: AnalysisReport, traits: Traits) -> Result<Score>;

    /// Follow what the files under `new` refer to and those under `old` do
    /// not.
    ///
    /// # Errors
    /// When either side cannot be read. A reference that cannot be followed
    /// is [`References::unjudged`].
    fn follow(&self, old: &Path, new: &Path, traits: Traits) -> Result<References>;
}

/// A scan's grade.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Score {
    /// Its word for it.
    pub verdict: Verdict,
    /// Its model's probability.
    pub probability: f32,
    /// What a reviewer said of these very bytes, which `verdict` already
    /// reflects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ruling: Option<Ruling>,
}

/// A person's word on a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ruling {
    /// It does no harm.
    Good,
    /// It is malware.
    Bad,
    /// It is legitimate, and open to misuse.
    DualUse,
}

/// What came of following the release's new references.
#[derive(Debug, Default)]
pub struct References {
    /// The ones that scan as suspicious or hostile, and what following them
    /// showed of the files that refer to them.
    pub found: Vec<Found>,
    /// How many were graded, whatever the grade.
    pub judged: usize,
    /// The ones nothing can be said about.
    pub unjudged: Vec<Unjudged>,
}

/// A new reference nothing can be said about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unjudged {
    /// Where it leads.
    pub locator: String,
    /// Why nothing is known of it.
    pub reason: String,
}

/// One finding of the newer side.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Found {
    /// The rule's id, or where a reference leads.
    pub id: String,
    /// What it says.
    pub desc: String,
    /// How bad that is.
    pub crit: Criticality,
    /// How sure, 0 to 1.
    pub conf: f32,
    /// The file it is about, or empty for the artifact itself.
    pub path: String,
    /// What kind of thing it is about.
    pub about: About,
    /// Whether it is behavior the older side had nothing like, and not one
    /// more rule about behavior it already had. See [`behavior`].
    pub new: bool,
}

/// Whether the rule `id` is about what a file does. The rest describe what a
/// file is, and only a severe one of those says it misbehaves.
#[must_use]
pub fn tells_behavior(id: &str, crit: Criticality) -> bool {
    in_taxonomy(id) || crit >= Criticality::Suspicious
}

/// Whether cleave compares the directory of `id` across the two sides.
pub(crate) fn in_taxonomy(id: &str) -> bool {
    id.starts_with("micro-behaviors/") || id.starts_with("objectives/")
}

/// The directories that tell one behavior from another in a rule's `id`. Four
/// can distinguish an HTTP upload from a download without treating another
/// language or client as a new behavior, and are what cleave compares. A
/// third-party rule's directories name its author, so its whole id counts.
#[must_use]
pub fn behavior(id: &str) -> &str {
    if id.starts_with("third_party/") {
        return id;
    }
    let directory = id.split_once("::").map_or(id, |(directory, _)| directory);
    directory
        .match_indices('/')
        .nth(3)
        .and_then(|(end, _)| directory.get(..end))
        .unwrap_or(directory)
}

/// What a finding is about, the least telling first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum About {
    /// A file, by an ordinary rule.
    File,
    /// Something the release newly refers to, by a scan of it. The finding's
    /// `id` is where it is.
    Reference,
    /// The change itself, by a rule written about change.
    Change,
}

/// What to make of the rules' findings. Anything but `Kept` is a test, of how
/// the model and the LLM judge a release without the rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Traits {
    /// They stand.
    #[default]
    Kept,
    /// The suspicious and hostile ones count as notable: what they say is still
    /// there to be read.
    Downgraded,
    /// Downgraded for grading, with only finding locations shown to the LLM.
    Masked,
    /// All left out, the notable too, whose words can give the answer away.
    Dropped,
}

impl Traits {
    fn is_kept(&self) -> bool {
        *self == Self::Kept
    }

    /// Hold `findings` to this, `crit` being where one says how bad it is.
    fn apply<T>(self, findings: &mut Vec<T>, crit: impl Fn(&mut T) -> &mut Criticality) {
        findings.retain_mut(|finding| {
            let crit = crit(finding);
            if matches!(self, Self::Downgraded | Self::Masked) {
                *crit = (*crit).min(Criticality::Notable);
            }
            self != Self::Dropped
        });
    }
}

/// One side of a comparison.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    /// What to call it: a package, a URL or a path.
    pub name: &'a str,
    /// Where it is: a file or a directory.
    pub path: &'a Path,
}

/// What a release changed: two versions of something, measured against each
/// other.
#[derive(Debug)]
pub struct Change<'a> {
    old: Side<'a>,
    new: Side<'a>,
    options: &'a AnalysisOptions,
    compared: AnalysisReport,
    sections: OnceLock<Vec<patch::Section>>,
}

/// A changed component banner in a native binary. This is an embedded claim,
/// independent of the release version and the verdict.
#[derive(Debug, Serialize)]
pub struct EmbeddedVersion {
    /// Component named in both binaries.
    pub component: String,
    /// Architecture for a universal binary, empty for a single image.
    pub arch: String,
    /// Previous version string.
    pub old: String,
    /// Newly observed version string.
    pub new: String,
}

/// How many symbols one image of a universal binary imports.
#[derive(Debug, Serialize)]
pub struct Imports {
    /// Its architecture.
    pub arch: String,
    /// Before.
    pub old: u64,
    /// Now.
    pub new: u64,
}

/// Everything found in what a release added, worst first.
#[derive(Debug)]
pub struct Findings {
    traits: Traits,
    all: Vec<Found>,
    judged: usize,
    unjudged: Vec<Unjudged>,
}

impl<'a> Change<'a> {
    /// Run a scorer over the added and changed content. For a standalone file,
    /// pass the new file directly. For a package, stage the changed members in
    /// a temporary archive available during the callback.
    ///
    /// # Errors
    /// When the change cannot be read or the callback fails.
    pub fn with_changed_members<T>(
        &self,
        read: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<Option<T>> {
        self.with_members(grade::Version::New, read)
    }

    /// Whether `scored`, the model's score of the changed content, backs a
    /// hostile finding the release gained, or a rule that finds the change
    /// itself suspicious: it leans malicious, and its odds climbed as
    /// [`CLIMB`] asks. Alone a climb is no evidence, since small
    /// ordinary updates climb too. `score_old` is asked only when it matters.
    ///
    /// # Errors
    /// When the old content cannot be read or scored.
    pub fn score_climbed(
        &self,
        scored: f32,
        score_old: impl FnOnce(&Path) -> Result<f32>,
    ) -> Result<bool> {
        let backed = || {
            let mut files = self.compared.diff.iter().flat_map(|diff| &diff.files);
            files.any(|file| {
                let mut gains = file.scopes.traits.iter().flat_map(|traits| &traits.added);
                gains.any(|gain| gain.crit == Criticality::Hostile)
                    || (file.findings.iter()).any(|rule| rule.crit >= Criticality::Suspicious)
            })
        };
        if scored < 0.5 || !backed() {
            return Ok(false);
        }
        // Files the release added had no score.
        let old = self
            .with_members(grade::Version::Old, score_old)?
            .unwrap_or(0.0);
        Ok(log_odds(scored) - log_odds(old) >= CLIMB)
    }

    fn with_members<T>(
        &self,
        version: grade::Version,
        read: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<Option<T>> {
        // What was decoded out of a standalone file is listed beside it, but
        // only an archive has members to stage.
        if self.new.path.is_file()
            && self.compared.diff.as_ref().is_some_and(|diff| {
                diff.files.iter().any(|file| {
                    file.path == ROOT
                        && file.status == FileStatus::Changed
                        && !file
                            .file_type
                            .as_deref()
                            .and_then(filefacts::FileType::from_label)
                            .is_some_and(|kind| kind.is_archive())
                })
            })
        {
            let path = match version {
                grade::Version::Old => self.old.path,
                grade::Version::New => self.new.path,
            };
            return read(path).map(Some);
        }
        grade::with_changes(self.old.path, self.new.path, &self.compared, version, read)
    }

    /// The same deterministic vote used in the CLI. Pass false for a
    /// comparison available only as stored reports.
    #[must_use]
    pub fn heuristic(&self, has_sources: bool) -> Option<Heuristic> {
        heuristics::assess(
            &self.compared,
            has_sources.then_some((self.old.path, self.new.path)),
        )
    }

    /// Whether a stored comparison leaves an agent settings edit that needs
    /// source bytes to compare its configured origins.
    #[must_use]
    pub fn needs_config_sources(&self) -> bool {
        self.compared
            .diff
            .as_ref()
            .is_some_and(|diff| config_delta::needs_sources(diff, self.new.path))
    }

    /// Whether gained objective evidence in an existing source file needs
    /// byte-level verification before it can contribute a vote.
    #[must_use]
    pub fn needs_objective_sources(&self) -> bool {
        self.compared
            .diff
            .as_ref()
            .is_some_and(|diff| heuristics::changed_objectives(diff).next().is_some())
    }

    /// Compare `old` with `new`, analyzing both with `options`.
    ///
    /// # Errors
    /// When a side does not exist or cannot be analyzed.
    pub fn measure(old: Side<'a>, new: Side<'a>, options: &'a AnalysisOptions) -> Result<Self> {
        let compared = diff_paths(old.path, new.path, options, ScopeMask::all(), 0)?;
        Ok(Self::from_comparison(old, new, options, compared))
    }

    /// Compare the original file reports the scanner already computed.
    ///
    /// # Errors
    /// When the comparison rules cannot be loaded.
    pub fn from_reports(
        old: Side<'a>,
        new: Side<'a>,
        options: &'a AnalysisOptions,
        old_report: &AnalysisReport,
        new_report: cleave::diff::DiffInput,
    ) -> Result<Self> {
        let compared = cleave::diff::diff_reports(
            (old.path, old_report),
            (new.path, new_report),
            ScopeMask::all(),
            0,
        )?;
        Ok(Self::from_comparison(old, new, options, compared))
    }

    /// Wrap an already-computed cleave diff report (for example, one built
    /// from a stored baseline result when the raw baseline artifact is
    /// unavailable).
    #[must_use]
    pub fn from_compared(
        old: Side<'a>,
        new: Side<'a>,
        options: &'a AnalysisOptions,
        compared: AnalysisReport,
    ) -> Self {
        Self::from_comparison(old, new, options, compared)
    }

    fn from_comparison(
        old: Side<'a>,
        new: Side<'a>,
        options: &'a AnalysisOptions,
        mut compared: AnalysisReport,
    ) -> Self {
        config_delta::record(&mut compared, old.path, new.path);
        // The sides were read from wherever they are kept; say what was asked.
        if let Some(diff) = &mut compared.diff {
            (diff.old_root, diff.new_root) = (old.name.to_owned(), new.name.to_owned());
            // The digits that a hash starts with are no version.
            if commit(old.name).is_some() && commit(new.name).is_some() {
                diff.release = cleave::Release::default();
            }
        }
        Self {
            old,
            new,
            options,
            compared,
            sections: OnceLock::new(),
        }
    }

    /// cleave's own report of what differs.
    #[must_use]
    pub fn compared(&self) -> &AnalysisReport {
        &self.compared
    }

    /// Consume the comparison and return cleave's underlying diff report.
    #[must_use]
    pub fn into_compared(self) -> AnalysisReport {
        self.compared
    }

    /// The changed text, as one unified diff.
    ///
    /// # Errors
    /// When a side can no longer be read.
    pub fn patch(&self) -> Result<Vec<u8>> {
        let mut patch = Vec::new();
        self.write_patch(&mut patch)?;
        Ok(patch)
    }

    /// Write the unified diff one file at a time.
    /// # Errors
    /// When a side cannot be read or the writer fails.
    pub fn write_patch(&self, mut out: impl Write) -> Result<()> {
        for section in self.sections()? {
            out.write_all(&section.text)?;
        }
        Ok(())
    }

    /// Write the same unified patch without retaining its sections or computing interdiffs.
    ///
    /// # Errors
    /// When a side cannot be read or the writer fails.
    pub fn stream_patch(&self, out: impl Write) -> Result<()> {
        let mut out = std::io::BufWriter::new(out);
        patch::write(self.old.path, self.new.path, self.compared(), &mut out)?;
        out.flush()?;
        Ok(())
    }

    fn sections(&self) -> Result<&[patch::Section]> {
        if let Some(sections) = self.sections.get() {
            return Ok(sections);
        }
        let sections = patch::sections(self.old.path, self.new.path, self.compared())?;
        Ok(self.sections.get_or_init(|| sections))
    }

    /// What the release brought: the findings of what it added, what the rules
    /// about change say of it, and what it newly refers to.
    ///
    /// # Errors
    /// When `scanner` cannot follow references.
    pub fn findings(&self, scanner: &dyn Scanner, traits: Traits) -> Result<Findings> {
        let references = scanner.follow(self.old.path, self.new.path, traits)?;
        let mut all = gained(&self.compared);
        all.extend(references.found);
        traits.apply(&mut all, |f| &mut f.crit);
        all.sort_by(worst_first);
        Ok(Findings {
            traits,
            all,
            judged: references.judged,
            unjudged: references.unjudged,
        })
    }

    /// The verdict on the release, given its `findings`.
    ///
    /// - A hostile finding decides.
    /// - A suspicious one counts when something agrees with it: a finding of
    ///   another kind ([`About`]), or a score that climbed, for a file or for
    ///   the changes alone.
    /// - A score that climbed with no such finding is suspicious at most.
    ///   Nothing it says can be shown to a reader.
    ///
    /// # Errors
    /// When `scanner` cannot grade a side.
    pub fn judge(&self, scanner: &dyn Scanner, findings: Findings) -> Result<Report<'a>> {
        let grade = |side: Side<'_>, wanted: &BTreeSet<&str>| {
            grade::side(side.path, findings.traits, self.options, scanner, wanted)
        };
        let before = grade(self.old, &BTreeSet::new())?;
        // A rule about the change matched nothing itself, but the rules it is
        // made of did.
        let rules = self.compared.diff.iter().flat_map(|diff| &diff.files);
        let parts = rules
            .flat_map(|file| &file.findings)
            .flat_map(|rule| rule.trait_refs.iter().map(cleave::types::Istr::as_str));
        let wanted = (findings.all.iter().map(|f| f.id.as_str()))
            .chain(parts)
            .collect();
        let mut after = grade(self.new, &wanted)?;
        let mut matches = Matches::default();
        for file in after.values_mut() {
            matches.extend(std::mem::take(&mut file.matches));
        }
        let changes = if undecided(&findings.all, &before, &after) {
            grade::changes(
                (self.old.path, self.new.path),
                self.compared(),
                findings.traits,
                self.options,
                scanner,
            )?
        } else {
            None
        };
        let mut report = Report::of(
            (self.old.name, self.new.name),
            &self.compared,
            findings,
            (&before, &after),
            changes.as_ref(),
            Some((self.old.path, self.new.path)),
        )?;
        report.matches = matches;
        tracing::info!(
            old = self.old.name,
            new = self.new.name,
            verdict = report.verdict.as_str(),
            existing = report.existing_verdict.as_str(),
            unit = %report.release.unit,
            changed = report.files.changed,
            added = report.files.added,
            removed = report.files.removed,
            gained = report.findings.len(),
            old_probability = report.old_grade.probability,
            new_probability = report.new_grade.probability,
            changes_probability = report.changes_grade.map(|grade| grade.probability),
            "release compared"
        );
        Ok(report)
    }

    /// What [`Report::consult`] would send, for a person to read.
    ///
    /// # Errors
    /// As [`Self::patch`].
    pub fn transcript(&self, findings: &Findings) -> Result<String> {
        Ok(llm::transcript(
            self.question(&findings.all, findings.traits)?,
        ))
    }

    /// Ask an interpreter about the change, without grading either side.
    /// # Errors
    /// As [`Self::patch`].
    pub fn consult(
        &self,
        findings: &Findings,
        ask: impl Fn(&str, &str) -> Result<String>,
    ) -> Result<Option<Answer>> {
        self.ask(&findings.all, findings.traits, ask)
    }

    fn ask(
        &self,
        findings: &[Found],
        traits: Traits,
        ask: impl Fn(&str, &str) -> Result<String>,
    ) -> Result<Option<Answer>> {
        Ok(self
            .question(findings, traits)?
            .map(|question| llm::ask(&question, ask)))
    }

    fn question(&self, findings: &[Found], traits: Traits) -> Result<Option<llm::Question>> {
        let Some(diff) = &self.compared().diff else {
            return Ok(None);
        };
        let names = (self.old.name, self.new.name);
        Ok(llm::question(
            names,
            &diff.files,
            findings,
            self.sections()?,
            traits,
        ))
    }
}

/// What the release brought, worst first.
#[derive(Debug, Serialize)]
pub struct Report<'a> {
    /// The older side, as it was asked for.
    pub old: &'a str,
    /// The newer side.
    pub new: &'a str,
    /// What the release added.
    pub verdict: Verdict,
    /// How it still grades for what the older one had too.
    pub existing_verdict: Verdict,
    /// What a scan of the older side alone says of its worst file.
    pub old_grade: Score,
    /// The same of the newer side.
    pub new_grade: Score,
    /// Version banners in the artifact itself, of each component that changed
    /// in any image of it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub embedded_versions: Vec<EmbeddedVersion>,
    /// Imports of each image of a universal binary, when any changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<Imports>,
    /// What a scan says of the added and changed files alone. Asked only when
    /// the verdict turns on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes_grade: Option<Score>,
    /// Independent evidence-based vote about what the release introduced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heuristic: Option<Heuristic>,
    /// How large a change the two sides say this is.
    pub release: Release,
    /// What a test did to the findings.
    #[serde(skip_serializing_if = "Traits::is_kept")]
    pub traits: Traits,
    /// How many new references were followed and graded.
    pub references: usize,
    /// The new references that could not be.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unjudged: Vec<Unjudged>,
    /// What the LLM made of the change, when one was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm: Option<Answer>,
    /// How many files it touched.
    pub files: Files,
    /// How much of what the two sides do differs, from 0 to 1, as the release
    /// history at atomdrift.net has it. Each [`behavior`] weighs the severity
    /// times the confidence of its strongest finding, so that a suspicious gain
    /// outweighs many routine ones. Absent when neither side shows any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior_change: Option<f32>,
    /// What the release added.
    pub findings: Vec<Found>,
    /// The suspicious and hostile findings both sides have.
    pub existing: Vec<Found>,
    /// What the findings matched, for [`Change::proof`].
    #[serde(skip)]
    pub matches: Matches,
}

/// How many files the release touched, and left alone.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Files {
    /// Only the newer side has them.
    pub added: u32,
    /// Only the older side has them.
    pub removed: u32,
    /// Both have them, and they differ.
    pub changed: u32,
    /// Both have them alike.
    pub unchanged: u32,
}

impl Files {
    /// cleave's counts, less the archive itself when its members are counted
    /// and what was decoded out of a file, which is no file of its own.
    fn of(diff: &DiffReportV1) -> Self {
        let DiffSummary {
            files_added: added,
            files_removed: removed,
            files_changed: changed,
            files_unchanged: unchanged,
            ..
        } = diff.summary;
        let mut files = Self {
            added,
            removed,
            changed,
            unchanged,
        };
        let opened = diff.files.iter().any(|file| {
            (file.path.strip_prefix(ROOT))
                .is_some_and(|rest| !rest.is_empty() && !rest.contains(patch::DECODED))
        });
        for file in &diff.files {
            let itself = opened && file.path == ROOT && file.status == FileStatus::Changed;
            if !itself && !file.path.contains(patch::DECODED) {
                continue;
            }
            let count = match file.status {
                FileStatus::Added => &mut files.added,
                FileStatus::Removed => &mut files.removed,
                FileStatus::Changed => &mut files.changed,
                FileStatus::Unchanged => &mut files.unchanged,
            };
            *count = count.saturating_sub(1);
        }
        files
    }
}

impl<'a> Report<'a> {
    /// `before` and `after` are each side's own grades, and `changes` that of
    /// what the newer one added and changed, when it was asked for. See
    /// [`Change::judge`].
    fn of(
        (old, new): (&'a str, &'a str),
        compared: &AnalysisReport,
        findings: Findings,
        (before, after): (&grade::Side, &grade::Side),
        changes: Option<&grade::Grade>,
        sources: Option<(&Path, &Path)>,
    ) -> Result<Self> {
        let diff = compared.diff.as_ref().context("cleave compared nothing")?;
        let Findings {
            traits,
            all: findings,
            judged,
            unjudged,
        } = findings;
        let (risen, existing_verdict) = grades(before, after);
        let had: BTreeSet<&String> = before
            .values()
            .flat_map(|file| file.severe.keys())
            .collect();
        // Both sides have it, and no file gained it anew.
        let kept: BTreeMap<&String, &Found> = after
            .values()
            .flat_map(|file| &file.severe)
            .filter(|(id, _)| had.contains(id) && !findings.iter().any(|f| f.id == **id))
            .collect();
        let mut existing: Vec<Found> = kept.into_values().cloned().collect();
        existing.sort_by(worst_first);
        let (old_grade, new_grade) = (grade::worst(before), grade::worst(after));
        let agreed = || {
            seconded(&findings, before, after)
                || changes.is_some_and(|c| climbed(old_grade.probability, c.score.probability))
        };
        let mut verdict = match worst(&findings) {
            Verdict::Suspicious if agreed() => risen.max(Verdict::Suspicious),
            Verdict::Hostile => Verdict::Hostile,
            _ => risen.min(Verdict::Suspicious),
        };
        let heuristic = (traits != Traits::Dropped)
            .then(|| heuristics::assess(compared, sources))
            .flatten();
        if let Some(vote) = &heuristic {
            verdict = verdict.max(vote.verdict);
        }
        if new_grade.ruling == Some(Ruling::Good) {
            verdict = verdict.min(new_grade.verdict);
        }
        Ok(Self {
            old,
            new,
            verdict,
            existing_verdict,
            old_grade,
            new_grade,
            embedded_versions: grade::changed_versions(before, after),
            imports: grade::changed_imports(before, after),
            changes_grade: changes.map(|grade| grade.score),
            heuristic,
            release: diff.release,
            traits,
            references: judged,
            unjudged,
            llm: None,
            files: Files::of(diff),
            behavior_change: grade::behavior_change(before, after),
            findings,
            existing,
            matches: Matches::default(),
        })
    }

    /// Have a language model compare what the publisher says of `change`,
    /// which this report is on, with what it did. `ask` puts a question to it
    /// under a system prompt. Alarms with verified evidence can raise the
    /// verdict to hostile.
    ///
    /// # Errors
    /// As [`Change::patch`]. A model that does not answer is no error: the
    /// verdict stands without it, and `llm` says so.
    pub fn consult(
        &mut self,
        change: &Change<'_>,
        ask: impl Fn(&str, &str) -> Result<String>,
    ) -> Result<()> {
        if let Some(answer) = change.ask(&self.findings, self.traits, ask)? {
            self.heed(answer);
        }
        Ok(())
    }

    /// Weigh what a language model made of the change, as [`Self::consult`]
    /// does. A reviewer who cleared these bytes has the last word.
    pub fn heed(&mut self, answer: Answer) {
        if self.new_grade.ruling != Some(Ruling::Good) {
            self.verdict = self.verdict.max(answer.blend_vote());
        }
        self.llm = Some(answer);
    }

    /// The worst thing found in what the release added, whether or not
    /// anything agreed with it.
    #[must_use]
    pub fn worst_finding(&self) -> Verdict {
        worst(&self.findings)
    }
}

/// The verdict of `findings`, which are worst first.
fn worst(findings: &[Found]) -> Verdict {
    match findings.first().map(|finding| finding.crit) {
        Some(Criticality::Hostile) => Verdict::Hostile,
        Some(Criticality::Suspicious) => Verdict::Suspicious,
        _ => Verdict::Benign,
    }
}

fn log_odds(p: f32) -> f64 {
    let p = f64::from(p).clamp(1e-6, 1.0 - 1e-6);
    (p / (1.0 - p)).ln()
}

/// Whether the odds of `new` are far enough above those of `old` to be news.
fn climbed(old: f32, new: f32) -> bool {
    new > old && (old >= HIGH || log_odds(new) - log_odds(old) >= CLIMB)
}

/// Whether a second signal already stands behind a suspicious finding: one of
/// another kind, or a file whose score climbed.
fn seconded(findings: &[Found], before: &grade::Side, after: &grade::Side) -> bool {
    let kinds: BTreeSet<About> = findings
        .iter()
        .filter(|f| f.crit == Criticality::Suspicious)
        .map(|f| f.about)
        .collect();
    kinds.len() > 1
        || after.iter().any(|(path, new)| {
            before
                .get(path)
                .is_some_and(|old| climbed(old.score.probability, new.score.probability))
        })
}

/// Whether the verdict turns on how the changes grade by themselves.
fn undecided(findings: &[Found], before: &grade::Side, after: &grade::Side) -> bool {
    worst(findings) == Verdict::Suspicious && !seconded(findings, before, after)
}

/// The worst grade a file rose to, and the worst one it already had.
///
/// A rise is a worse grade and a score that climbed. The grade is calibrated
/// for each kind of file, so it alone can worsen while the score falls, when a
/// project starts to ship a wheel in place of a source archive. A file with no
/// older self rose to whatever it is.
fn grades(before: &grade::Side, after: &grade::Side) -> (Verdict, Verdict) {
    let mut worst = (Verdict::Benign, Verdict::Benign);
    for (path, new) in after {
        let new = new.score;
        let (side, verdict) = match before.get(path).map(|old| old.score) {
            Some(old) if new.verdict <= old.verdict => (&mut worst.1, new.verdict),
            Some(old) if !climbed(old.probability, new.probability) => (&mut worst.1, old.verdict),
            _ => (&mut worst.0, new.verdict),
        };
        *side = (*side).max(verdict);
    }
    worst
}

/// Every finding the release brought and everything the rules found in the
/// difference, worst first, each once: under the file it is about when an archive
/// reports it too. A finding that only moved, lost by one file and gained by
/// another, is not new.
fn gained(compared: &AnalysisReport) -> Vec<Found> {
    let Some(diff) = &compared.diff else {
        return Vec::new();
    };
    let lost: BTreeSet<&str> = diff
        .files
        .iter()
        .filter(|file| file.path != ROOT)
        .filter_map(|file| file.scopes.traits.as_ref())
        .flat_map(|traits| traits.removed.iter().map(|t| t.id.as_str()))
        .collect();
    // cleave checks these against the whole older side, unchanged files too.
    let added: BTreeSet<&str> = compared
        .values_tree
        .as_deref()
        .and_then(|values| values.pointer("/delta/behavior_families_added"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let new = |t: &TraitChange| {
        tells_behavior(&t.id, t.crit) && (!in_taxonomy(&t.id) || added.contains(behavior(&t.id)))
    };
    let own = diff.files.iter().flat_map(|file| {
        file.scopes
            .traits
            .iter()
            .flat_map(|traits| &traits.added)
            .filter(|t| t.crit >= Criticality::Notable && !lost.contains(t.id.as_str()))
            .map(|t| Found {
                id: t.id.clone(),
                desc: t.desc.clone(),
                crit: t.crit,
                conf: t.conf,
                path: shown_path(&file.path),
                about: About::File,
                new: new(t),
            })
    });
    let about_the_change = diff.files.iter().flat_map(|file| {
        file.findings.iter().map(|finding| Found {
            id: finding.id.to_string(),
            desc: finding.desc.to_string(),
            crit: finding.crit,
            conf: finding.conf,
            path: shown_path(&file.path),
            about: About::Change,
            new: true,
        })
    });
    let mut findings: BTreeMap<String, Found> = BTreeMap::new();
    for finding in about_the_change.chain(own) {
        match findings.get_mut(&finding.id) {
            // The first file by path wins, and any file over the archive.
            Some(kept) if kept.path.is_empty() && !finding.path.is_empty() => *kept = finding,
            Some(_) => {}
            None => {
                findings.insert(finding.id.clone(), finding);
            }
        }
    }
    let mut findings: Vec<Found> = findings.into_values().collect();
    findings.sort_by(worst_first);
    findings
}

/// Worst first, and of equals the most telling.
fn worst_first(a: &Found, b: &Found) -> std::cmp::Ordering {
    (b.crit, b.about)
        .cmp(&(a.crit, a.about))
        .then(b.conf.total_cmp(&a.conf))
        .then_with(|| a.id.cmp(&b.id))
}

/// A file's path as a reader knows it: empty for the artifact itself.
fn shown_path(path: &str) -> String {
    diff_path(path).to_owned()
}

fn diff_path(path: &str) -> &str {
    path.strip_prefix(ROOT)
        .unwrap_or(path)
        .trim_start_matches('!')
}
