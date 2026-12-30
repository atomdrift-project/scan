//! A compact report parsed once into the per-file and per-finding summaries
//! the writers read.

#![expect(
    clippy::cast_possible_truncation,
    reason = "feature values are narrowed to the model's f32 input dtype"
)]

use rustc_hash::{FxHashMap as HashMap, FxHashSet as HashSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use super::keywords::{self, FileKeywords};
use super::names::{METRIC_EQUIVALENTS, legacy_finding_id};
use super::structure::{
    MetricMap, file_symbols, finding_paths, kv_tokens_with_options, merge_metric_summaries,
};
use super::write::{FileRiskStats, crit_category_tokens};
use super::{CRIT_HOSTILE, CRIT_NOTABLE, CRIT_SUSPICIOUS, MIN_CONFIDENCE, trait_path};

/// The trait-path depth the shared parse summarizes findings at. A route
/// trained at another depth reads a variant rebuilt from the same findings
/// (see [`ParsedReport::at_trait_path_depth`]).
pub(super) const BASE_TRAIT_PATH_DEPTH: usize = 3;

/// The finding fields retained for cross-file aggregation: ID dedup and
/// ATT&CK/MBC code rollups. Keeping just these avoids cloning the whole
/// finding JSON subtree for every file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct RawFinding {
    pub(super) id: String,
    pub(super) conf: f64,
    pub(super) crit: u32,
    pub(super) atk: Option<String>,
    pub(super) mbc: Option<String>,
}

/// Select base paths before filtering against a model vocabulary, as in training.
pub(super) fn ranked_ngram_paths(findings: &[RawFinding], limit: usize) -> Vec<&str> {
    let mut scores: rustc_hash::FxHashMap<&str, f64> = rustc_hash::FxHashMap::default();
    for finding in findings {
        if finding.id.is_empty()
            || finding.conf.is_nan()
            || finding.conf < MIN_CONFIDENCE
            || finding.crit < CRIT_NOTABLE
        {
            continue;
        }
        let path = trait_path(&finding.id);
        let score = if finding.conf.is_finite() {
            f64::from(finding.crit) * f64::from(finding.conf.min(1.0) as f32)
        } else {
            0.0
        };
        scores
            .entry(path)
            .and_modify(|v| *v = v.max(score))
            .or_insert(score);
    }
    let mut ranked: Vec<(&str, f64)> = scores.into_iter().collect();
    if ranked.len() > limit {
        ranked.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
        ranked.truncate(limit);
    }
    let mut paths: Vec<&str> = ranked.into_iter().map(|(path, _)| path).collect();
    paths.sort_unstable();
    paths
}

/// Pre-calculated data for a single file entry in a report.
///
/// Compact placement metadata supplies archive structure. Timestamps and text
/// encodings remain unavailable in the retained-facts contract.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct FileSummary {
    pub(super) id: Option<u32>,
    pub(super) parent: Option<u32>,
    pub(super) depth: u32,
    pub(super) entry_section_nontext: bool,
    pub(super) path: String,
    pub(super) file_type: String,
    pub(super) size_bytes: f64,
    pub(super) import_count: usize,
    pub(super) has_facts: bool,
    pub(super) content_is_empty: bool,
    pub(super) overall_entropy: f64,
    pub(super) metrics: Arc<MetricMap>,
    pub(super) findings: Arc<FindingSummary>,
    pub(super) risk: FileRiskStats,
    // What follows is read from the file once and never changed, and a
    // summary is copied for every depth a route reads and again to score the
    // file on its own, so the copies share it. Copied whole, a 10,400-member
    // APK's summaries were most of each depth's rebuild.
    /// Import tokens (`name` and `lib!name`) for the logic-gap features.
    pub(super) imports: Arc<HashSet<String>>,
    /// Full `kv:` feature names from the metrics block. Empty unless a route
    /// reads the `kv:` family.
    pub(super) kv_tokens: Arc<Vec<String>>,
    /// Normalized import/export/function/AST symbols, sorted and unique.
    /// Empty unless a route reads the `symbol:` family.
    pub(super) symbols: Arc<Vec<String>>,
    /// Findings reduced to the fields used for cross-file aggregation.
    pub(super) raw_findings: Arc<Vec<RawFinding>>,
    pub(super) keywords: Arc<FileKeywords>,
}

/// Which optional feature families are active for this route, so
/// `FileSummary::from_compact` only gathers the inputs they read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawNeeds {
    pub(super) kv: bool,
    pub(super) kv_shape: bool,
    pub(super) kv_split: bool,
    pub(super) symbol: bool,
    pub(super) rule_keywords: bool,
    pub(super) description_keywords: bool,
    pub(super) full_rule_keywords: bool,
    pub(super) context_keywords: bool,
}

impl RawNeeds {
    /// Every optional input: what a parse kept for any route to read gathers.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            kv: true,
            kv_shape: true,
            kv_split: true,
            symbol: true,
            rule_keywords: true,
            description_keywords: true,
            full_rule_keywords: true,
            context_keywords: true,
        }
    }

    /// These needs without the `symbol:` family, by far the largest input and one
    /// few routes read.
    #[must_use]
    pub const fn without_symbols(mut self) -> Self {
        self.symbol = false;
        self
    }

    /// The needs of any of two consumers — used to parse a report once for the
    /// general pass and every route, gathering an input if *any* of them reads it.
    /// `RawNeeds::default()` (no families) is the identity for folding these.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            kv: self.kv || other.kv,
            kv_shape: self.kv_shape || other.kv_shape,
            kv_split: self.kv_split || other.kv_split,
            symbol: self.symbol || other.symbol,
            rule_keywords: self.rule_keywords || other.rule_keywords,
            description_keywords: self.description_keywords || other.description_keywords,
            full_rule_keywords: self.full_rule_keywords || other.full_rule_keywords,
            context_keywords: self.context_keywords || other.context_keywords,
        }
    }
}

/// Reports with fewer files than this are summarized on the calling thread.
const PARALLEL_FILES: usize = 8;

/// A report rebuilt at one trait-path depth: built once, by the first route
/// to read that depth.
pub(super) type DepthVariant = Arc<OnceLock<Arc<ParsedReport>>>;

/// A report parsed into the route-independent summaries the feature writers read.
///
/// Building this is the expensive part of extraction (per-file `FileSummary`
/// construction, cross-file finding/metric aggregation, token sets). It depends
/// only on the report and the union of active families, never on a specific
/// route's vocab — so the general pass and every ML route share one
/// `ParsedReport` instead of each re-summarizing the same report.
#[derive(Debug)]
pub struct ParsedReport {
    pub(super) trait_path_depth: usize,
    /// This parse rebuilt at other trait-path depths, built on first use.
    pub(super) depth_variants: Mutex<HashMap<usize, DepthVariant>>,
    pub(super) summaries: Vec<FileSummary>,
    /// See [`Self::combined`].
    aggregate: OnceLock<Aggregate>,
    /// See [`Self::keywords`]. Shared with this parse at other depths.
    keywords: Arc<OnceLock<Vec<Arc<FileKeywords>>>>,
    pub(super) merged_metrics: Arc<MetricMap>,
    pub(super) formula_str: String,
    pub(super) elements_str: String,
    pub(super) sample_score: i64,
    /// Distinct ATT&CK technique and MBC behavior codes, sorted.
    pub(super) attack_codes: Vec<String>,
    pub(super) mbc_codes: Vec<String>,
}

/// What a parse's files add up to at its trait-path depth.
#[derive(Debug)]
struct Aggregate {
    combined: Arc<FindingSummary>,
    /// Sorted `tier:category[/sub]` tokens for the `crit:` n-grams.
    crit_tokens: Vec<String>,
}

/// The parent pass may omit a fixture or fetched payload. Keep every member
/// for individual scoring, deferring any missing summary until a cache miss.
pub(crate) struct MemberInput<'a> {
    pub(crate) file: &'a cleave::types::CompactFile,
    pub(super) summary: Option<&'a FileSummary>,
    pub(super) depth: usize,
}

impl MemberInput<'_> {
    pub(crate) fn parse(self, needs: RawNeeds) -> ParsedReport {
        let file = self.file;
        let summary = self
            .summary
            .cloned()
            .unwrap_or_else(|| FileSummary::from_compact_at_depth(file, needs, self.depth));
        ParsedReport::from_summaries_at_depth(
            vec![summary],
            Some((file.formula.as_deref().unwrap_or(""), file.risk)),
            self.depth,
        )
    }
}

impl ParsedReport {
    /// The same single file as if it had arrived on its own rather than inside
    /// an archive, or `None` when it did. Nothing about its content changes,
    /// only where it was found.
    pub(crate) fn unplaced(&self) -> Option<Self> {
        let [file] = self.summaries.as_slice() else {
            return None;
        };
        if file.depth == 0 && file.parent.is_none() {
            return None;
        }
        let mut file = file.clone();
        file.depth = 0;
        file.parent = None;
        Some(Self::from_summaries_at_depth(
            vec![file],
            Some((&self.formula_str, self.sample_score)),
            self.trait_path_depth,
        ))
    }

    /// Every file's findings as one summary, at this parse's depth.
    ///
    /// Built by the first route to read it. The shared parse is at one depth
    /// and each route reads its own, so a report all of whose routes read
    /// other depths never reads this one: a 10,400-member APK's general,
    /// archive and APK routes read depths 4, 4 and 5, and the depth-3
    /// summary built with the parse was 60 ms that nothing read, on the
    /// thread carrying the file to its verdict.
    pub(super) fn combined(&self) -> &Arc<FindingSummary> {
        &self.aggregate().combined
    }

    /// Sorted `tier:category[/sub]` tokens for the `crit:` n-grams.
    pub(super) fn crit_tokens(&self) -> &[String] {
        &self.aggregate().crit_tokens
    }

    /// The words of every file, in a few pools when the files are many. A
    /// keyword feature is set by its word in any file, so these are all that
    /// the routes' keyword features read.
    ///
    /// Pooled by the first route to read them, for every depth of this
    /// parse: depth changes no word. Each route looked up every word of
    /// every file in its own vocabulary, 55 ms apiece over a 9,600-member
    /// APK, most of them words it had looked up for another member. The
    /// pools are not merged into one: that is every word hashed again, on
    /// the one thread the routes wait for.
    pub(super) fn keywords(&self) -> &[Arc<FileKeywords>] {
        self.keywords.get_or_init(|| {
            let files = self.summaries.as_slice();
            if files.len() < APART_FILES {
                return files.iter().map(|f| Arc::clone(&f.keywords)).collect();
            }
            let pooled =
                |run: &[FileSummary]| FileKeywords::pooled(run.iter().map(|f| &*f.keywords));
            runs_apart(files, APART_FILES, pooled)
                .into_iter()
                .map(Arc::new)
                .collect()
        })
    }

    fn aggregate(&self) -> &Aggregate {
        self.aggregate.get_or_init(|| {
            // A lone file is its own aggregate: its ID sets are already
            // deduplicated and each of its paths is its own maximum.
            let combined = match self.summaries.as_slice() {
                [file] => Arc::clone(&file.findings),
                _ => Arc::new(summarize_report_summaries(&self.summaries)),
            };
            Aggregate {
                crit_tokens: crit_category_tokens(&combined),
                combined,
            }
        })
    }

    /// How many files the report holds: what its feature extraction scales
    /// with.
    pub(crate) fn file_count(&self) -> usize {
        self.summaries.len()
    }

    /// Whether this report describes exactly one verified zero-byte file.
    pub(crate) fn is_empty_file(&self) -> bool {
        matches!(self.summaries.as_slice(), [file] if file.content_is_empty)
    }

    /// Reuse decoded facts while rebuilding depth-dependent summaries for a
    /// route. The shared default-depth parse remains untouched for other routes.
    ///
    /// The rebuild runs with the lock released, so routes asking for other
    /// depths are not held behind it. Two callers racing for one depth may
    /// both build it; the first insert wins. Blocking the second on the first
    /// instead would park a rayon worker on another's work.
    pub(super) fn at_trait_path_depth(&self, depth: usize) -> Arc<Self> {
        // The map is held only to find the depth's cell: routes scored side
        // by side that read one depth wait for the one build of it, and the
        // build of another depth goes on beside it.
        let variant = Arc::clone(
            self.depth_variants
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(depth)
                .or_default(),
        );
        Arc::clone(variant.get_or_init(|| Arc::new(self.rebuild_at_trait_path_depth(depth))))
    }

    fn rebuild_at_trait_path_depth(&self, depth: usize) -> Self {
        let at_depth = |file: &FileSummary| {
            let mut file = file.clone();
            file.findings = Arc::new(summarize_findings_at_depth(&file.raw_findings, depth));
            file.risk.suspicious_category_breadth = file.findings.suspicious_category_breadth;
            file.risk.hostile_category_breadth = file.findings.hostile_category_breadth;
            file
        };
        // Each file's clone and re-summary reads that file alone, so a large
        // report fans them out: one worker took 0.3 s per depth over a
        // 10,400-member APK, twice per scan (the general pass and its routes
        // read different depths), with the container's verdict waiting on it.
        //
        // A caller outside the pool with a report this large is reading the
        // container while the pool reads its members, and work handed to
        // the pool from outside is the last it takes up: the rebuild then began only once the
        // members were done, 0.2 s late on a 9,600-file APK. Such a caller
        // fans out on threads of its own.
        let summaries: Vec<FileSummary> = if self.summaries.len() < PARALLEL_FILES {
            self.summaries.iter().map(at_depth).collect()
        } else if self.summaries.len() >= crate::model::Model::ROUTES_APART_FILES
            && rayon::current_thread_index().is_none()
        {
            map_apart(&self.summaries, at_depth)
        } else {
            self.summaries.par_iter().map(at_depth).collect()
        };
        // Depth changes how a finding's path is cut and nothing else: metrics
        // and technique codes read fields the cut leaves alone, so the default
        // parse's stand for every depth.
        Self {
            trait_path_depth: depth,
            depth_variants: Mutex::default(),
            summaries,
            aggregate: OnceLock::new(),
            keywords: Arc::clone(&self.keywords),
            merged_metrics: Arc::clone(&self.merged_metrics),
            formula_str: self.formula_str.clone(),
            elements_str: self.elements_str.clone(),
            sample_score: self.sample_score,
            attack_codes: self.attack_codes.clone(),
            mbc_codes: self.mbc_codes.clone(),
        }
    }

    /// Featurize a typed compact report.
    ///
    /// `keep` restricts the pass to the sample's own files by sha — used when
    /// fetched payloads have been grafted in and must not dilute the sample's
    /// own aggregate. `None` featurizes every file. The primary file is the
    /// first entry at depth 0, resolved within whatever subset survives `keep`.
    pub(crate) fn from_compact_report(
        report: &cleave::types::CompactReport,
        needs: RawNeeds,
        keep: Option<&HashSet<String>>,
    ) -> Self {
        Self::from_compact_report_at_depth(report, needs, keep, BASE_TRAIT_PATH_DEPTH)
    }

    pub(crate) fn from_compact_report_at_depth(
        report: &cleave::types::CompactReport,
        needs: RawNeeds,
        keep: Option<&HashSet<String>>,
        depth: usize,
    ) -> Self {
        let files: Vec<&cleave::types::CompactFile> = match keep {
            Some(shas) => report
                .files
                .iter()
                .filter(|f| shas.contains(&f.sha))
                .collect(),
            None => report.files.iter().collect(),
        };
        Self::from_compact_files_at_depth(&files, needs, depth)
    }

    /// Featurize a single compact file entry (an archive member) on its own.
    pub fn from_compact_file(file: &cleave::types::CompactFile, needs: RawNeeds) -> Self {
        // Placement depth belongs to the enclosing archive. When grading this
        // member alone, its own metadata must match its training database row.
        MemberInput {
            file,
            summary: None,
            depth: BASE_TRAIT_PATH_DEPTH,
        }
        .parse(needs)
    }

    /// Each member with the parent's summary of it, to read on its own. The
    /// parent is only borrowed, so the members are read beside the parent's
    /// own routes, not after them. The parent summaries are an ordered
    /// subsequence of the report, even after parallel extraction. Match by
    /// node ID, since identical bytes can occur at several locations.
    pub(crate) fn member_inputs<'a>(
        &'a self,
        members: impl Iterator<Item = &'a cleave::types::CompactFile>,
    ) -> Vec<MemberInput<'a>> {
        let mut summaries = self.summaries.iter().filter(|s| s.depth > 0).peekable();
        members
            .map(|file| MemberInput {
                file,
                summary: summaries.next_if(|s| s.id == Some(file.id)),
                depth: self.trait_path_depth,
            })
            .collect()
    }

    /// Featurize compact files as one report (an archive and its members), with
    /// every input `needs` names: one parse that several routes then project.
    #[must_use]
    pub fn from_compact_files(files: &[&cleave::types::CompactFile], needs: RawNeeds) -> Self {
        Self::from_compact_files_at_depth(files, needs, BASE_TRAIT_PATH_DEPTH)
    }

    /// Like [`Self::from_compact_files`], summarizing findings at `depth` so
    /// routes trained at `depth` (such as the general route) read them directly
    /// without rebuilding a depth variant.
    #[must_use]
    pub(crate) fn from_compact_files_at_depth(
        files: &[&cleave::types::CompactFile],
        needs: RawNeeds,
        depth: usize,
    ) -> Self {
        // Small warm-cache reports are cheaper to summarize serially than to fan
        // out into rayon jobs.
        let file_summaries: Vec<FileSummary> = if files.len() < PARALLEL_FILES {
            files
                .iter()
                .map(|&f| FileSummary::from_compact_at_depth(f, needs, depth))
                .collect()
        } else {
            files
                .par_iter()
                .map(|&f| FileSummary::from_compact_at_depth(f, needs, depth))
                .collect()
        };
        let primary = files
            .iter()
            .copied()
            .find(|f| f.depth == 0)
            .map(|f| (f.formula.as_deref().unwrap_or(""), f.risk));
        Self::from_summaries_at_depth(file_summaries, primary, depth)
    }

    fn from_summaries(file_summaries: Vec<FileSummary>, primary: Option<(&str, i64)>) -> Self {
        Self::from_summaries_at_depth(file_summaries, primary, BASE_TRAIT_PATH_DEPTH)
    }

    fn from_summaries_at_depth(
        file_summaries: Vec<FileSummary>,
        primary: Option<(&str, i64)>,
        trait_path_depth: usize,
    ) -> Self {
        let summaries = if file_summaries.is_empty() {
            vec![FileSummary::default()]
        } else {
            file_summaries
        };
        let (formula_str, elements_str, sample_score) = primary.map_or_else(
            || (String::new(), String::new(), 0),
            |(f, risk)| {
                (
                    f.to_owned(),
                    f.chars()
                        .filter(|c| !('\u{2080}'..='\u{2089}').contains(c))
                        .collect(),
                    risk,
                )
            },
        );

        // Every member is also a one-file report, each of whose metrics is
        // its own maximum.
        let merged_metrics = match summaries.as_slice() {
            [file] => Arc::clone(&file.metrics),
            _ => Arc::new(merge_metric_summaries(&summaries)),
        };
        let mut attack_codes: HashSet<&str> = HashSet::default();
        let mut mbc_codes: HashSet<&str> = HashSet::default();
        // An empty code is no code: collimator skips it, so counting it here would
        // put one technique or behavior more in every count than the model trained on.
        for finding in summaries.iter().flat_map(|s| s.raw_findings.iter()) {
            if let Some(a) = finding.atk.as_deref().filter(|a| !a.is_empty()) {
                attack_codes.insert(a);
            }
            if let Some(m) = finding.mbc.as_deref().filter(|m| !m.is_empty()) {
                mbc_codes.insert(m);
            }
        }
        let sorted = |codes: HashSet<&str>| {
            let mut codes: Vec<String> = codes.into_iter().map(str::to_string).collect();
            codes.sort();
            codes
        };
        let attack_codes = sorted(attack_codes);
        let mbc_codes = sorted(mbc_codes);
        Self {
            trait_path_depth,
            depth_variants: Mutex::default(),
            summaries,
            aggregate: OnceLock::new(),
            keywords: Arc::default(),
            merged_metrics,
            formula_str,
            elements_str,
            sample_score,
            attack_codes,
            mbc_codes,
        }
    }
}

/// One file's summary, detached from the sample it sat in: what a store keeps
/// to featurize the file again, in any sample that holds it, without its report.
///
/// A file's summary depends on its own report, type, size and digest alone.
/// Where it sat (its index, parent, depth and path) is the reader's to supply,
/// as [`Placement`]. A document gathered with [`RawNeeds`] `n` featurizes as the
/// report does for every route whose needs `n` includes: a route never reads an
/// input it has no slot for.
///
/// The serialized form is this build's: it follows the summary's fields, so a
/// store is read only by the build that wrote it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileDocument {
    summary: FileSummary,
    formula: Option<String>,
    risk: i64,
}

/// Where a [`FileDocument`]'s file sits in the sample being featurized.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    /// The file's index in the sample's files.
    pub id: u32,
    /// The containing file's index, for a file inside another.
    pub parent: Option<u32>,
    /// Archive nesting depth; 0 for the sample itself.
    pub depth: u32,
    /// Display path, members joined with `!!`.
    pub path: &'a str,
}

impl FileDocument {
    /// Summarize one compact file entry, gathering every input `needs` names.
    /// The entry's own placement is not kept.
    #[must_use]
    pub fn from_compact_file(file: &cleave::types::CompactFile, needs: RawNeeds) -> Self {
        let mut summary = FileSummary::from_compact(file, needs);
        summary.id = None;
        summary.parent = None;
        summary.depth = 0;
        summary.path = String::new();
        Self {
            summary,
            formula: file.formula.clone(),
            risk: file.risk,
        }
    }

    /// The file's risk score, as its report gave it.
    #[must_use]
    pub const fn risk(&self) -> i64 {
        self.risk
    }

    /// The file's type, as summarized.
    #[must_use]
    pub fn file_type(&self) -> &str {
        &self.summary.file_type
    }

    /// The file's keyword words, for every source.
    #[must_use]
    pub fn keywords(&self) -> &FileKeywords {
        &self.summary.keywords
    }

    /// The file's size in bytes, as summarized.
    #[must_use]
    pub const fn size_bytes(&self) -> f64 {
        self.summary.size_bytes
    }

    fn placed(self, place: &Placement<'_>) -> FileSummary {
        let mut summary = self.summary;
        summary.id = Some(place.id);
        summary.parent = place.parent;
        summary.depth = place.depth;
        place.path.clone_into(&mut summary.path);
        summary
    }
}

impl ParsedReport {
    /// [`Self::from_compact_files`] over documents put back where they sat.
    #[must_use]
    pub fn from_documents(files: Vec<(FileDocument, Placement<'_>)>) -> Self {
        let primary = files
            .iter()
            .find(|(_, place)| place.depth == 0)
            .map(|(doc, _)| (doc.formula.clone().unwrap_or_default(), doc.risk));
        let summaries = files
            .into_iter()
            .map(|(doc, place)| doc.placed(&place))
            .collect();
        Self::from_summaries(
            summaries,
            primary
                .as_ref()
                .map(|(formula, risk)| (formula.as_str(), *risk)),
        )
    }

    /// [`Self::from_compact_file`] over a document: an archive member on its own.
    #[must_use]
    pub fn from_member_document(doc: FileDocument, place: &Placement<'_>) -> Self {
        let formula = doc.formula.clone().unwrap_or_default();
        let risk = doc.risk;
        Self::from_summaries(vec![doc.placed(place)], Some((&formula, risk)))
    }
}

impl FileSummary {
    /// Summarize one compact file entry at [`BASE_TRAIT_PATH_DEPTH`].
    pub(super) fn from_compact(file: &cleave::types::CompactFile, needs: RawNeeds) -> Self {
        Self::from_compact_at_depth(file, needs, BASE_TRAIT_PATH_DEPTH)
    }

    /// Summarize one compact file entry at `depth`.
    pub(super) fn from_compact_at_depth(
        file: &cleave::types::CompactFile,
        needs: RawNeeds,
        depth: usize,
    ) -> Self {
        // Python reads Cleave's shortest decimal JSON rendering of each f32,
        // not its exact binary value promoted to f64. The latter both drops
        // confidence 0.65 at the gate and perturbs soft-presence tree inputs.
        // Cache the small set of distinct confidences within each file.
        let mut confidences = HashMap::default();
        let raw_findings: Vec<RawFinding> = file
            .findings
            .iter()
            .map(|f| RawFinding {
                id: legacy_finding_id(&f.id).into_owned(),
                conf: *confidences
                    .entry(f.confidence.to_bits())
                    .or_insert_with(|| {
                        f.confidence
                            .to_string()
                            .parse::<f64>()
                            .unwrap_or_else(|_| f64::from(f.confidence))
                    }),
                crit: u32::from(f.criticality),
                atk: f.attack.clone(),
                mbc: f.mbc.clone(),
            })
            .collect();
        let facts = &file.facts;
        let findings = summarize_findings_at_depth(&raw_findings, depth);

        let size_bytes = file.size as f64;
        let size_kb = (size_bytes / 1024.0).max(1.0) as f32;
        let denom = findings.filtered_finding_count.max(1) as f32;
        let max_crit = findings.sample_paths.values().copied().max().unwrap_or(0);

        let risk = FileRiskStats {
            suspicious_ratio: findings.suspicious_finding_count as f32 / denom,
            hostile_ratio: findings.hostile_finding_count as f32 / denom,
            suspicious_findings: findings.suspicious_finding_count,
            hostile_findings: findings.hostile_finding_count,
            suspicious_density: findings.suspicious_finding_count as f32 / size_kb,
            hostile_density: findings.hostile_finding_count as f32 / size_kb,
            suspicious_category_breadth: findings.suspicious_category_breadth,
            hostile_category_breadth: findings.hostile_category_breadth,
            max_crit,
        };

        let metrics_value = facts
            .metrics
            .as_ref()
            .map(|m| &m.0)
            .filter(|v| v.is_object());
        let metrics = numeric_metrics(metrics_value);
        let overall_entropy = metrics
            .get("binary")
            .and_then(|m| m.get("overall_entropy"))
            .copied()
            .unwrap_or(0.0);

        let imports: HashSet<String> = facts
            .imports
            .iter()
            .flat_map(|imp| import_tokens_from_parts(&imp.library, &imp.name))
            .collect();

        Self {
            keywords: Arc::new(keywords::file_keywords(file, needs)),
            id: Some(file.id),
            parent: file.parent,
            depth: file.depth,
            entry_section_nontext: metrics_value
                .and_then(|v| v.get("pe"))
                .and_then(|v| v.get("entry_section"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|v| !v.is_empty() && v != ".text"),
            path: file.path.clone(),
            file_type: file.file_type.clone(),
            size_bytes,
            import_count: facts.imports.len(),
            has_facts: !facts.is_empty(),
            // Require both size and digest to confirm empty content.
            content_is_empty: file.size == 0
                && file.sha == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            overall_entropy,
            metrics: Arc::new(metrics),
            findings: Arc::new(findings),
            risk,
            imports: Arc::new(imports),
            kv_tokens: Arc::new(if needs.kv {
                kv_tokens_with_options(metrics_value, needs.kv_shape, needs.kv_split)
            } else {
                Vec::new()
            }),
            symbols: Arc::new(if needs.symbol {
                file_symbols(facts)
            } else {
                Vec::new()
            }),
            raw_findings: Arc::new(raw_findings),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct FindingSummary {
    pub(super) sample_paths: HashMap<String, u32>,
    pub(super) path_confidences: HashMap<String, f64>,
    pub(super) path_scores: HashMap<String, f64>,
    pub(super) finding_confidences: Vec<f64>,
    pub(super) filtered_finding_count: u32,
    pub(super) notable_finding_count: u32,
    pub(super) suspicious_finding_count: u32,
    pub(super) hostile_finding_count: u32,
    pub(super) unique_suspicious_ids: usize,
    pub(super) unique_hostile_ids: usize,
    pub(super) suspicious_category_breadth: usize,
    pub(super) hostile_category_breadth: usize,
    pub(super) third_party_max_crit: u32,
    pub(super) third_party_count: u32,
    pub(super) well_known_max_crit: u32,
    pub(super) well_known_hostile: u32,
    pub(super) well_known_suspicious: u32,
    pub(super) has_yara: bool,
}

/// Borrow numeric/categorical facts under old and new metric spellings.
/// Missing aliases are filled; explicit values and malformed groups win.
pub(super) fn metric_fields(
    source: Option<&serde_json::Value>,
) -> impl Iterator<Item = (&str, &str, &serde_json::Value)> {
    let groups = source.and_then(serde_json::Value::as_object);
    let original = groups
        .into_iter()
        .flat_map(|groups| groups.iter())
        .flat_map(|(group, fields)| {
            fields.as_object().into_iter().flat_map(move |fields| {
                fields
                    .iter()
                    .map(move |(key, value)| (group.as_str(), key.as_str(), value))
            })
        });
    let aliases = METRIC_EQUIVALENTS.iter().flat_map(move |equivalents| {
        let value = equivalents
            .iter()
            .find_map(|&(group, key)| groups?.get(group)?.as_object()?.get(key));
        equivalents.iter().filter_map(move |&(group, key)| {
            let groups = groups?;
            if let Some(fields) = groups.get(group)
                && fields.as_object()?.contains_key(key)
            {
                return None;
            }
            Some((group, key, value?))
        })
    });
    original.chain(aliases)
}

/// Keep numbers and booleans (`true` → 1.0), dropping strings/nulls.
pub(super) fn numeric_metrics(source: Option<&serde_json::Value>) -> MetricMap {
    let mut result = MetricMap::default();
    for (group, key, value) in metric_fields(source) {
        if let Some(number) = value
            .as_f64()
            .or_else(|| value.as_bool().map(|b| if b { 1.0 } else { 0.0 }))
        {
            result
                .entry(group.to_owned())
                .or_default()
                .insert(key.to_owned(), number);
        }
    }
    result
}

/// The tokens a `(library, name)` import pair contributes: the bare name and
/// the `lib!name` form, each subject to training's per-token `len >= 2`
/// gate.
pub(super) fn import_tokens_from_parts(lib: &str, name: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(2);
    if name.len() >= 2 {
        out.push(name.to_string());
    }
    let combined = if !lib.is_empty() && !name.is_empty() {
        format!("{lib}!{name}")
    } else if name.is_empty() {
        lib.to_string()
    } else {
        name.to_string()
    };
    if combined.len() >= 2 && !out.contains(&combined) {
        out.push(combined);
    }
    out
}

#[cfg(test)]
pub(super) fn summarize_findings(findings: &[RawFinding]) -> FindingSummary {
    summarize_findings_at_depth(findings, BASE_TRAIT_PATH_DEPTH)
}

fn summarize_findings_at_depth(findings: &[RawFinding], depth: usize) -> FindingSummary {
    let mut summary = FindingSummary::default();
    let mut suspicious_ids: HashSet<&str> = HashSet::default();
    let mut hostile_ids: HashSet<&str> = HashSet::default();

    for finding in findings {
        let fid = finding.id.as_str();
        if fid.is_empty() {
            continue;
        }
        let conf = finding.conf;
        if conf < MIN_CONFIDENCE {
            continue;
        }

        summary.filtered_finding_count += 1;
        summary.finding_confidences.push(conf);
        let crit_ord = finding.crit;

        if crit_ord >= CRIT_NOTABLE {
            summary.notable_finding_count += 1;
        }
        if crit_ord >= CRIT_SUSPICIOUS {
            summary.suspicious_finding_count += 1;
            suspicious_ids.insert(fid);
        }
        if crit_ord >= CRIT_HOSTILE {
            summary.hostile_finding_count += 1;
            hostile_ids.insert(fid);
        }

        let top = fid.split('/').next().unwrap_or("");
        match top {
            "third_party" => {
                summary.third_party_count += 1;
                summary.third_party_max_crit = summary.third_party_max_crit.max(crit_ord);
                if fid.starts_with("third_party/yara") {
                    summary.has_yara = true;
                }
            }
            "well-known" => {
                summary.well_known_max_crit = summary.well_known_max_crit.max(crit_ord);
                if crit_ord >= CRIT_HOSTILE {
                    summary.well_known_hostile += 1;
                } else if crit_ord >= CRIT_SUSPICIOUS {
                    summary.well_known_suspicious += 1;
                }
            }
            _ => {}
        }

        let score = if conf.is_finite() {
            f64::from(crit_ord) * f64::from(conf.clamp(0.0, 1.0) as f32)
        } else {
            0.0
        };
        for path in finding_paths(fid, depth) {
            raise(&mut summary.path_scores, path, score, f64::max);
            raise(&mut summary.sample_paths, path, crit_ord, u32::max);
            raise(&mut summary.path_confidences, path, conf, f64::max);
        }
    }

    summary.unique_suspicious_ids = suspicious_ids.len();
    summary.unique_hostile_ids = hostile_ids.len();
    (
        summary.suspicious_category_breadth,
        summary.hostile_category_breadth,
    ) = category_breadth(&summary.sample_paths);
    summary
}

/// Raise `map[key]` to `max(map[key], value)`, inserting `value` when absent.
///
/// `entry(key.to_owned())` would allocate a fresh `String` on every call
/// whether or not the key exists. Most findings share path prefixes, so
/// hitting an existing entry is the common case: `get_mut` and a conditional
/// `insert` pay for the allocation only on first insert.
fn raise<T: Copy>(map: &mut HashMap<String, T>, key: &str, value: T, max: impl Fn(T, T) -> T) {
    match map.get_mut(key) {
        Some(v) => *v = max(*v, value),
        None => {
            map.insert(key.to_owned(), value);
        }
    }
}

/// Distinct top-level categories reached at suspicious and at hostile
/// criticality.
pub(super) fn category_breadth(sample_paths: &HashMap<String, u32>) -> (usize, usize) {
    let mut susp_cats: HashSet<&str> = HashSet::default();
    let mut host_cats: HashSet<&str> = HashSet::default();
    for (path, &max_ord) in sample_paths {
        if max_ord >= CRIT_SUSPICIOUS {
            susp_cats.insert(path.split('/').next().unwrap_or(""));
        }
        if max_ord >= CRIT_HOSTILE {
            host_cats.insert(path.split('/').next().unwrap_or(""));
        }
    }
    (susp_cats.len(), host_cats.len())
}

/// What a run of a report's files adds up to. How many distinct IDs they
/// hold is known only of all the files together, so those are kept as sets
/// until [`Tally::finish`].
///
/// The IDs borrow from the files: one `String` per qualifying finding per
/// criticality tier is not allocated.
#[derive(Default)]
struct Tally<'a> {
    combined: FindingSummary,
    suspicious_ids: HashSet<&'a str>,
    hostile_ids: HashSet<&'a str>,
}

impl<'a> Tally<'a> {
    fn of(files: &'a [FileSummary]) -> Self {
        let mut tally = Self::default();
        for file in files {
            tally.add(&file.findings);
            // Re-scan raw findings to deduplicate unique IDs across files,
            // as training does in a second pass over every finding.
            for finding in file.raw_findings.iter() {
                let fid = finding.id.as_str();
                if fid.is_empty() || finding.conf < MIN_CONFIDENCE {
                    continue;
                }
                if finding.crit >= CRIT_SUSPICIOUS {
                    tally.suspicious_ids.insert(fid);
                }
                if finding.crit >= CRIT_HOSTILE {
                    tally.hostile_ids.insert(fid);
                }
            }
        }
        tally
    }

    /// Add what one file's findings, or a later run's, come to.
    fn add(&mut self, more: &FindingSummary) {
        let all = &mut self.combined;
        all.filtered_finding_count += more.filtered_finding_count;
        all.notable_finding_count += more.notable_finding_count;
        all.suspicious_finding_count += more.suspicious_finding_count;
        all.hostile_finding_count += more.hostile_finding_count;
        all.third_party_count += more.third_party_count;
        all.well_known_hostile += more.well_known_hostile;
        all.well_known_suspicious += more.well_known_suspicious;
        all.third_party_max_crit = all.third_party_max_crit.max(more.third_party_max_crit);
        all.well_known_max_crit = all.well_known_max_crit.max(more.well_known_max_crit);
        all.has_yara |= more.has_yara;
        for (path, &max_ord) in &more.sample_paths {
            raise(&mut all.sample_paths, path, max_ord, u32::max);
        }
        for (path, &conf) in &more.path_confidences {
            raise(&mut all.path_confidences, path, conf, f64::max);
        }
        for (path, &score) in &more.path_scores {
            raise(&mut all.path_scores, path, score, f64::max);
        }
        all.finding_confidences
            .extend(more.finding_confidences.iter().copied());
    }

    /// Add the tally of the files that follow these.
    fn append(&mut self, later: Self) {
        self.add(&later.combined);
        self.suspicious_ids.extend(later.suspicious_ids);
        self.hostile_ids.extend(later.hostile_ids);
    }

    fn finish(self) -> FindingSummary {
        let mut combined = self.combined;
        combined.unique_suspicious_ids = self.suspicious_ids.len();
        combined.unique_hostile_ids = self.hostile_ids.len();
        (
            combined.suspicious_category_breadth,
            combined.hostile_category_breadth,
        ) = category_breadth(&combined.sample_paths);
        combined
    }
}

/// Fewest files to a run of a report's files summed beside its other runs
/// (see [`runs_apart`]): as many as put a report's routes on threads of
/// their own. A shorter run is summed sooner than a thread starts.
pub(super) const APART_FILES: usize = crate::model::Model::ROUTES_APART_FILES;

fn summarize_report_summaries(summaries: &[FileSummary]) -> FindingSummary {
    // The first route to read a depth builds this with the others waiting
    // for it and the file's verdict for them: one thread took 60 ms over a
    // 9,600-member APK. Every sum, maximum and set here comes out the same
    // whatever runs it is taken in, and the confidences keep the files'
    // order.
    let mut runs = runs_apart(summaries, APART_FILES, Tally::of).into_iter();
    let mut all = runs.next().unwrap_or_default();
    for run in runs {
        all.append(run);
    }
    all.finish()
}

/// `f` of every item, in order, computed on a few threads of this call's
/// own rather than the pool's.
fn map_apart<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    let run = |run: &[T]| run.iter().map(&f).collect::<Vec<U>>();
    let mut all = Vec::with_capacity(items.len());
    all.extend(runs_apart(items, 1, run).into_iter().flatten());
    all
}

/// `f` of each of a few runs of `items`, in order, each on a thread of this
/// call's own rather than the pool's. A run is at least `least` items long
/// unless it is the last, and a lone run is `f`'s here.
pub(super) fn runs_apart<'a, T: Sync, U: Send>(
    items: &'a [T],
    least: usize,
    f: impl Fn(&'a [T]) -> U + Sync,
) -> Vec<U> {
    const THREADS: usize = 16;
    let threads = if rayon::current_thread_index().is_some() {
        rayon::current_num_threads().min(THREADS)
    } else {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(THREADS))
    };
    let run = items.len().div_ceil(threads).max(least).max(1);
    if items.len() <= run {
        return vec![f(items)];
    }
    std::thread::scope(|scope| {
        let runs: Vec<_> = items
            .chunks(run)
            .map(|run| scope.spawn(|| f(run)))
            .collect();
        runs.into_iter()
            .map(|run| {
                run.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_file_matches_full_aggregation_at_each_depth() {
        let file = serde_json::from_value(serde_json::json!({
            "id": 1, "sha": "fixture", "path": "fixture", "type": "go", "size": 1,
            "facts": {"metrics": {"binary": {"overall_entropy": 5.2}}},
            "traits": [
                {"id": "a/b/c/d::x", "crit": 5, "conf": 0.95},
                {"id": "a/b/c/d::x", "crit": 4, "conf": 0.8},
                {"id": "a/b/e::y", "crit": 4, "conf": 0.1},
                {"id": "third_party/yara::z", "crit": 5, "conf": 0.9}
            ]
        }))
        .expect("compact fixture");
        let report = ParsedReport::from_compact_file(&file, RawNeeds::all());
        let deep = report.at_trait_path_depth(4);
        for parsed in [&report, &deep] {
            assert!(!parsed.merged_metrics.is_empty());
            assert_eq!(
                **parsed.combined(),
                summarize_report_summaries(&parsed.summaries)
            );
            assert_eq!(
                *parsed.merged_metrics,
                merge_metric_summaries(&parsed.summaries)
            );
        }
    }

    /// A report large enough to be summed in runs side by side comes to
    /// what its files sum to one after another, and its pooled keywords to
    /// every file's.
    #[test]
    fn a_large_report_sums_in_runs_as_it_does_in_order() {
        let files: Vec<cleave::types::CompactFile> = (0..APART_FILES * 3 + 7)
            .map(|i| {
                serde_json::from_value(serde_json::json!({
                    "id": i, "sha": format!("sha{i}"), "path": format!("member{i}"),
                    "type": "go", "size": 1,
                    "facts": {"metrics": {"binary": {"overall_entropy": (i * 37 % 800) as f64 / 100.0},
                                          format!("group{}", i % 3): {"count": i}}},
                    "traits": [
                        {"id": format!("a/b{}/c::shared", i % 5), "crit": 3 + i % 3,
                         "conf": 0.66 + (i % 30) as f64 / 100.0, "desc": format!("word{} common", i % 11)},
                        {"id": format!("x/y/z::only{i}"), "crit": 5, "conf": 0.9, "desc": "rare"},
                        {"id": "third_party/yara::z", "crit": 4 + i % 2, "conf": 0.7 + (i % 7) as f64 / 100.0}
                    ]
                }))
                .expect("compact fixture")
            })
            .collect();
        let files: Vec<&cleave::types::CompactFile> = files.iter().collect();
        let report = ParsedReport::from_compact_files(&files, RawNeeds::all());
        assert!(report.summaries.len() >= APART_FILES);

        let in_order = Tally::of(&report.summaries).finish();
        assert!(in_order.unique_hostile_ids > APART_FILES);
        assert_eq!(summarize_report_summaries(&report.summaries), in_order);
        assert_eq!(**report.combined(), in_order);

        let mut metrics = MetricMap::default();
        for file in &report.summaries {
            super::super::structure::raise_metrics(&mut metrics, &file.metrics);
        }
        assert!(metrics.len() >= 4);
        assert_eq!(*report.merged_metrics, metrics);

        fn words<'a>(pools: impl Iterator<Item = &'a FileKeywords>) -> Vec<&'a str> {
            let described = super::super::spec::KeywordSource::Description;
            let mut words: Vec<&str> = pools.flat_map(|pool| pool.words(described)).collect();
            words.sort_unstable();
            words.dedup();
            words
        }
        let every_file = words(report.summaries.iter().map(|f| &*f.keywords));
        assert!(every_file.len() > 11);
        let pools = report.keywords();
        let max_pools = report.summaries.len().div_ceil(APART_FILES);
        assert!((1..=max_pools).contains(&pools.len()));
        assert_eq!(words(pools.iter().map(|pool| &**pool)), every_file);
        let deep = report.at_trait_path_depth(4);
        assert!(std::ptr::eq(deep.keywords(), pools));
    }
}
