//! What a fetch says on the terminal: live progress while it works, and
//! afterwards only the rows that need a reader's attention.

use std::collections::HashSet;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cleave::types::ARCHIVE_DELIMITER;
use fletch::fetch::{Coverage, FetchError, FetchRecord, Outcome, Served, Unresolved};
use fletch::{RefKind, RefLocator, Reference, Registry};
use reqwest::Url;

use crate::deptree::{DepTree, Status};
use crate::hosts;
use crate::output::{Ink, Rgb, palette};

use super::age_gate::SkipReason;
use super::registry::registry_summary;
use super::{Coordinate, SECS_PER_DAY, coverage_text, locator};

/// Where the fetch phase's progress is surfaced.
///
/// `Off` — machine output (JSON/tiny/server): nothing is printed; the edges ride
/// the report. `Stream` — the fetch work is folded into the active scan bar; only
/// actionable per-reference outcomes are logged above it. `Tree` — the live,
/// in-place dependency tree that takes over stderr for an interactive
/// single-artifact scan (see
/// [`crate::deptree`]), listing the whole known set up front and animating each
/// row through its lifecycle.
///
/// Either way the same rows are left on the terminal when the phase ends:
/// the actionable ones. The tree is progress, and is erased.
///
/// The methods take `&self` so the fetch completion callback — invoked
/// concurrently from fletch's pool — can share one reporter with the sequential
/// orchestration.
pub(super) enum Reporter {
    Off,
    Stream {
        external_dependencies: AtomicUsize,
        external_urls: AtomicUsize,
        budget_notice: AtomicBool,
        /// Every row printed, in order: what [`Reporter::finish`] returns.
        shown: std::sync::Mutex<String>,
    },
    Tree {
        tree: DepTree,
        budget_notice: AtomicBool,
        /// As the stream's, printed once the tree is erased.
        shown: std::sync::Mutex<String>,
    },
}

/// Rows already printed in this run, as `outcome + target`. One dependency
/// named by many manifests, or by every copy of an artifact a run analyzes,
/// is one fact, not one line each.
static PRINTED: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

impl Reporter {
    /// Choose a channel: the live tree when it can own the terminal, else the
    /// stream when progress is requested, else off.
    pub(super) fn new(progress: bool) -> Self {
        if !progress {
            return Self::Off;
        }
        DepTree::activate().map_or_else(
            || Self::Stream {
                external_dependencies: AtomicUsize::new(0),
                external_urls: AtomicUsize::new(0),
                budget_notice: AtomicBool::new(false),
                shown: std::sync::Mutex::default(),
            },
            |tree| Self::Tree {
                tree,
                budget_notice: AtomicBool::new(false),
                shown: std::sync::Mutex::default(),
            },
        )
    }

    /// Mark the to-fetch set in flight. The stream folds its counts into the
    /// active scan bar; the tree animates each row in place.
    pub(super) fn fetching(&self, refs: &[Reference]) {
        match self {
            Self::Stream {
                external_dependencies,
                external_urls,
                ..
            } => {
                let urls = refs.iter().filter(|r| r.kind == RefKind::UrlFetch).count();
                let dependencies = refs.len().saturating_sub(urls);
                external_dependencies.fetch_add(dependencies, Ordering::Relaxed);
                external_urls.fetch_add(urls, Ordering::Relaxed);
                crate::engine::external_fetch_started(dependencies, urls);
            }
            Self::Tree { tree, .. } => {
                for r in refs {
                    tree.set(locator(r), Status::Fetching);
                }
            }
            Self::Off => {}
        }
    }

    /// A fetch landed: move its row to "analyzing" (bytes in hand, scan pending)
    /// or settle it (skipped/failed/budget). Tree only — keyed on the original
    /// reference, so a locator refined during fetch still matches the row. Called
    /// live per completion and again authoritatively after the batch; both are
    /// idempotent.
    pub(super) fn landed(&self, r: &Reference, rec: &FetchRecord) {
        if let Self::Tree { tree, .. } = self {
            if matches!(rec.outcome, Outcome::BudgetExceeded) || !terminal_fetch_row_visible(rec) {
                tree.set(locator(r), Status::Hidden);
            } else {
                tree.set(locator(r), landed_state(rec));
            }
        }
    }

    /// Say an actionable fetch outcome: above the scan bar as it happens
    /// (stream), or once the tree is erased. The tree already moved this row
    /// in [`Reporter::landed`].
    ///
    /// Successful rows are intentionally omitted; failures and pin
    /// mismatches remain visible because they need attention. A reference
    /// the budget stopped short of is logged, once.
    pub(super) fn report(&self, rec: &FetchRecord, budget_notice: &str) {
        if matches!(rec.outcome, Outcome::BudgetExceeded) {
            if let Self::Stream {
                budget_notice: emitted,
                ..
            }
            | Self::Tree {
                budget_notice: emitted,
                ..
            } = self
                && !emitted.swap(true, Ordering::Relaxed)
            {
                tracing::debug!(
                    message = budget_notice,
                    "fetch budget exceeded; remaining references skipped"
                );
            }
            return;
        }
        if !terminal_fetch_row_visible(rec) {
            match &rec.outcome {
                Outcome::Failed(why) => tracing::debug!(
                    locator = %rec.locator,
                    url = rec.resolved_url.as_deref(),
                    status = ?rec.status,
                    why = %why,
                    absent = artifact_absent(rec),
                    "fetch: failed on the network; no row shown"
                ),
                Outcome::Skipped if rec.content_sha256.is_some() => tracing::debug!(
                    locator = %rec.locator,
                    content_sha = ?rec.content_sha256,
                    "fetch: verdict already stands in the corpus"
                ),
                _ => {}
            }
            return;
        }
        // This is the attention channel: only failures, pin trouble and
        // flagged candidates — a finding about something this artifact may
        // load — earn a line.
        if matches!(rec.outcome, Outcome::Ok) && !candidate_flagged(rec) {
            return;
        }
        if self.claim_row(rec) {
            self.say(&fetch_rows(rec));
        }
    }

    /// Remember `rows` (whole lines) as left on the terminal. The stream
    /// prints them now, above the scan bar; the tree holds the terminal, so
    /// its rows wait for [`Reporter::finish`].
    fn say(&self, rows: &str) {
        let shown = match self {
            Self::Off => return,
            Self::Stream { shown, .. } => {
                crate::engine::print_above_bar(|| eprint!("{rows}"));
                shown
            }
            Self::Tree { shown, .. } => shown,
        };
        shown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_str(rows);
    }

    /// Whether this row is the first of its kind, claiming it if so. A row is
    /// its outcome over its target, because that pair is the whole of what the
    /// line says: one dependency named by many manifests fails identically
    /// once per manifest, and a monorepo would spend most of its output
    /// restating it. Claimed for the run ([`PRINTED`]). `Off` prints nothing,
    /// and claims nothing.
    pub(super) fn claim_row(&self, rec: &FetchRecord) -> bool {
        if matches!(self, Self::Off) {
            return true;
        }
        PRINTED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(format!("{:?}\x1f{}", rec.outcome, fetch_target(rec)))
    }

    /// A payload finished analysis: settle its row to the final fetch glyph
    /// (tree only).
    pub(super) fn analyzed(&self, r: &Reference, rec: &FetchRecord) {
        if let Self::Tree { tree, .. } = self {
            tree.set(locator(r), done_state(rec));
        }
    }

    /// A dependency was skipped at the age gate: a settled row in the live
    /// tree for a known-good coordinate or a withdrawn version, which the
    /// tree was not told about (`announce` sees only the kept set). An
    /// aged-out dependency, the common case, gets none. No skip is left on
    /// the terminal: each is logged where it is decided.
    pub(super) fn skipped(&self, r: &Reference, reg: &Registry, now: u64, reason: SkipReason) {
        if let Self::Tree { tree, .. } = self
            && !matches!(reason, SkipReason::AgedOut)
        {
            tree.add(locator(r), &dep_display_name(r), "");
            tree.set(locator(r), skip_state(reg, now, reason));
        }
    }

    /// Close out the phase: the stream stops counting, the tree is erased
    /// and its actionable rows printed in its place. Returns what the phase
    /// leaves on stderr, so a replay of the scan can show it again.
    pub(super) fn finish(&self) -> String {
        let take = |shown: &std::sync::Mutex<String>| {
            std::mem::take(&mut *shown.lock().unwrap_or_else(PoisonError::into_inner))
        };
        match self {
            Self::Off => String::new(),
            Self::Stream {
                external_dependencies,
                external_urls,
                shown,
                ..
            } => {
                let dependencies = external_dependencies.swap(0, Ordering::Relaxed);
                let urls = external_urls.swap(0, Ordering::Relaxed);
                crate::engine::external_fetch_finished(dependencies, urls);
                take(shown)
            }
            Self::Tree { tree, shown, .. } => {
                tree.finish();
                let left = take(shown);
                eprint!("{left}");
                left
            }
        }
    }
}

/// The fetch log's colours, by role, from the terminal theme's palette.
pub(super) fn live() -> Rgb {
    palette().live
}
fn good() -> Rgb {
    palette().benign
}
fn caution() -> Rgb {
    palette().suspicious
}
fn failed() -> Rgb {
    palette().hostile
}
fn muted() -> Rgb {
    palette().dim
}
pub(super) fn label() -> Rgb {
    palette().label
}

/// The source manifest's path as the dep tree shows it: where it sits inside
/// the scanned artifact, which the tree's one artifact need not name on every
/// row. `demo.zip!!vexium-1.0.tgz!!package/package.json` →
/// `vexium-1.0.tgz/package/package.json`, deeper archive boundaries becoming
/// `/`. A bare path with no archive nesting (a plain manifest scanned
/// directly) shows just its basename.
pub(super) fn manifest_relpath(path: &str) -> String {
    match path.split_once(ARCHIVE_DELIMITER) {
        Some((_, inside)) => inside.replace(ARCHIVE_DELIMITER, "/"),
        None => path.rsplit(['/', '\\']).next().unwrap_or(path).to_string(),
    }
}

/// A compact, human display name for a reference: `name version` for a PURL
/// (scope preserved, e.g. `@biomejs/cli-darwin-arm64 2.5.0`), or the URL with
/// its scheme trimmed. This is what the tree shows in place of the full registry
/// URL the streamed log prints.
pub(super) fn dep_display_name(r: &Reference) -> String {
    match &r.locator {
        RefLocator::Purl(p) => purl_display(p),
        RefLocator::Url(u) | RefLocator::Path(u) => u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))
            .unwrap_or(u)
            .to_string(),
        _ => String::new(),
    }
}

/// Render a PURL as `name version`. `pkg:npm/%40scope/pkg@1.2.3` becomes
/// `@scope/pkg 1.2.3`; a versionless coordinate shows just the name. Falls back
/// to the raw PURL for anything that doesn't parse.
pub(super) fn purl_display(purl: &str) -> String {
    let Some(coordinate) = Coordinate::of(purl) else {
        return purl.to_string();
    };
    let name = coordinate
        .decoded_path()
        .unwrap_or_else(|| coordinate.path.to_owned());
    match coordinate.version.filter(|v| !v.is_empty()) {
        Some(version) => format!("{name} {version}"),
        None => name,
    }
}

/// Whether a fetch put bytes in our hands: a clean fetch, bytes whose hash
/// contradicted the declared pin, or bytes carrying a pin Fletch cannot verify.
/// All three are worth scanning — the two pin outcomes most of all — while an
/// unresolved, skipped, budget-capped, or failed fetch has nothing to scan.
pub(super) fn delivered_bytes(rec: &FetchRecord) -> bool {
    matches!(
        rec.outcome,
        Outcome::Ok | Outcome::PinMismatch | Outcome::UnverifiablePin
    )
}

/// What a fetch is shown and filed under: the URL it resolved to, or the bare
/// locator when it never resolved to one.
#[must_use]
pub fn fetch_target(rec: &FetchRecord) -> &str {
    rec.resolved_url.as_deref().unwrap_or(&rec.locator)
}

/// The tree state for a fetch the moment it lands: "analyzing" when bytes are in
/// hand and a scan will follow (an `Ok`, a pin mismatch, or an unverifiable pin —
/// each pin outcome settles to its own glyph once analyzed), else the settled
/// fetch glyph.
pub(super) fn landed_state(rec: &FetchRecord) -> Status {
    if delivered_bytes(rec) {
        Status::Analyzing
    } else {
        done_state(rec)
    }
}

/// The settled tree state for a fetch: the shared [`fetch_row`] glyph/colour,
/// with the detail column (a size, or a failure note) as its trailing text.
pub(super) fn done_state(rec: &FetchRecord) -> Status {
    if !terminal_fetch_row_visible(rec) {
        return Status::Hidden;
    }
    let row = fetch_row(rec);
    Status::Done {
        glyph: row.glyph,
        color: row.color,
        detail: row
            .detail
            .unwrap_or_else(|| rec.size.map_or(String::new(), crate::output::human_size)),
    }
}

/// The settled tree state for an age-gate skip: a glyph, and a concise
/// reason as the detail.
fn skip_state(reg: &Registry, now: u64, reason: SkipReason) -> Status {
    let age_days = reg.age_secs(now).unwrap_or(0) / SECS_PER_DAY;
    let (glyph, color, detail) = match reason {
        SkipReason::KnownGood => ('\u{2713}', good(), "known-good".to_string()),
        SkipReason::Removed => ('\u{00b7}', muted(), "removed".to_string()),
        SkipReason::AgedOut => ('\u{00b7}', muted(), format!("{age_days}d old")),
    };
    Status::Done {
        glyph,
        color,
        detail,
    }
}

/// Print and log a package's normalized registry metadata for the one-shot
/// `pkg`/`url` scan path, so the operator sees the registry's own account of an
/// artifact (age, author, popularity, deprecation) beside the scan of its bytes.
pub fn report_registry(reg: &Registry, progress: bool) {
    tracing::info!(
        ecosystem = %reg.ecosystem,
        package = %reg.name,
        version = %reg.version,
        age_days = reg.age_days,
        author = reg.author.as_deref(),
        downloads = reg.downloads_recent.or(reg.downloads_total),
        deprecated = reg.deprecated.as_deref(),
        "package registry metadata"
    );
    if !progress {
        return;
    }
    eprintln!(
        "\n  {}  {} {}",
        Ink::stderr().fg(live(), "\u{24d8}"),
        Ink::stderr().fg(label(), "registry"),
        Ink::stderr().fg(muted(), reg.ecosystem.as_str())
    );
    let parts = registry_summary(reg);
    if !parts.is_empty() {
        eprintln!(
            "    {}",
            Ink::stderr().fg(muted(), &parts.join("  \u{00b7}  "))
        );
    }
}

/// One fetched reference as its stderr rows (whole lines; empty when the row
/// is not shown), distinguishing a live network fetch from a cache hit and
/// naming the actual URL that was (or would be) retrieved. Only the
/// interactive terminal path prints them; JSON/server callers stay silent.
pub(super) fn fetch_rows(rec: &FetchRecord) -> String {
    if !terminal_fetch_row_visible(rec) {
        return String::new();
    }
    let row = fetch_row(rec);
    // A redirect lands the payload elsewhere — name the host, dimmed. Only the
    // host: a release-asset redirect carries a time-limited SAS token and JWT in
    // its query, which are noise on the line and a credential better kept out of
    // terminals and logs.
    let redirect = rec
        .final_url
        .as_deref()
        .filter(|f| Some(*f) != rec.resolved_url.as_deref())
        .and_then(|f| Url::parse(f).ok())
        .map(|f| {
            format!(
                "  {}",
                Ink::stderr().fg(muted(), &format!("\u{2192} {}", hosts::authority(&f)))
            )
        })
        .unwrap_or_default();
    let column = row
        .detail
        .unwrap_or_else(|| rec.size.map_or(String::new(), crate::output::human_size));
    let mut rows = format!(
        "    {} {}  {}{redirect}\n",
        Ink::stderr().fg(row.color, &format!("{} {:<6}", row.glyph, row.label)),
        Ink::stderr().fg(muted(), &format!("{column:>10}")),
        crate::output::tty_text(fetch_target(rec))
    );
    if candidate_flagged(rec) {
        rows.push_str("      ");
        rows.push_str(&crate::output::tty_text(&coverage_text(rec)));
        rows.push('\n');
    }
    rows
}

/// Whether one fetch outcome deserves a terminal row. An unresolved locator,
/// a non-target reference (a source repo, an unclassified string) and a
/// coverage gap (a reference that could not be fetched or analyzed) say
/// nothing about whether the artifact being scanned is safe, so they get no
/// row; their [`FetchRecord`]s stay for machine output and diagnostics. A
/// flagged candidate is a finding, and always shows.
///
/// A corpus hit (see [`corpus_hit_record`](super::merge::corpus_hit_record)) is quiet for the same reason: the
/// corpus already judged those bytes, so there is nothing here to look at.
///
/// A network failure is quiet too: a server that refused, timed out, broke
/// the connection or answered with an error status says something about that
/// server, not about the file being scanned, and a URL scraped from a font's
/// copyright notice or a decade-old changelog fails that way often. Only a
/// failure on this machine (disk, a fault in fletch, a response too big to
/// examine) still earns a row.
pub(super) fn terminal_fetch_row_visible(rec: &FetchRecord) -> bool {
    if candidate_flagged(rec) {
        return true;
    }
    match &rec.outcome {
        Outcome::Unresolved(_) | Outcome::Skipped => false,
        Outcome::Failed(why) => !matches!(
            why,
            FetchError::Refused(_)
                | FetchError::Status(_)
                | FetchError::Timeout
                | FetchError::Transport(_)
        ),
        _ => true,
    }
}

/// Whether an unverified provider candidate for `rec` carried suspicious or
/// hostile static findings.
fn candidate_flagged(rec: &FetchRecord) -> bool {
    rec.coverage
        .iter()
        .any(|fact| matches!(fact, Coverage::CandidateFlagged { .. }))
}

/// Attention counts survive dropping the full report for terminal output.
/// Candidate issues concern the retrieved candidate, not the importing file.
pub(crate) fn dependency_attention(records: &[FetchRecord]) -> crate::engine::DependencyAttention {
    let flagged = records
        .iter()
        .filter(|record| candidate_flagged(record))
        .count();
    crate::engine::DependencyAttention {
        flagged_candidates: u32::try_from(flagged).unwrap_or(u32::MAX),
    }
}

/// Whether every fetch reached an answer that asking again would not change.
/// A transport failure, a registry reply that could not be read, an exhausted
/// budget and a reference the run stopped short of are all accidents of this
/// run: a result built on one must not stand in for the next run's.
pub(crate) fn settled(records: &[FetchRecord]) -> bool {
    let unsettled = |record: &&FetchRecord| {
        match &record.outcome {
        Outcome::BudgetExceeded | Outcome::Unresolved(Unresolved::InvalidResponse) => true,
        Outcome::Failed(_) => !artifact_absent(record),
        _ => record.coverage.iter().any(|fact| {
            matches!(fact, Coverage::Pending { reason, .. } if reason == super::session::FETCH_TIMEOUT)
        }),
    }
    };
    let mut all = true;
    for record in records.iter().filter(unsettled) {
        tracing::debug!(
            locator = %record.locator,
            outcome = ?record.outcome,
            status = ?record.status,
            coverage = ?record.coverage,
            "fetch not settled: a later run may answer differently"
        );
        all = false;
    }
    all
}

/// Whether a failed fetch failed because the artifact is simply not there:
/// `404` (never published, or a name the registry doesn't carry) or `410`
/// (withdrawn). Neither says anything about the artifact being scanned — a
/// manifest naming a package no registry ever had is a fact about the manifest
/// — so a later run will get the same answer. Every other failure (transport,
/// timeout, `5xx`, a `403` that may be an authenticated mirror) is a fetch that
/// *should* have worked, and leaves the result unsettled.
pub(super) fn artifact_absent(rec: &FetchRecord) -> bool {
    rec.status.is_some_and(gone_status)
}

/// Whether an HTTP status says the artifact is not there: `404` (never
/// published, or a name the source does not carry) or `410` (withdrawn).
pub(super) const fn gone_status(status: u16) -> bool {
    matches!(status, 404 | 410)
}

/// How one fetch outcome reads in the terminal: a glyph and short label in one
/// colour, and the detail that replaces the size column when the fetch
/// delivered no bytes.
pub(super) struct FetchRow {
    glyph: char,
    pub(super) label: &'static str,
    color: Rgb,
    pub(super) detail: Option<String>,
}

impl FetchRow {
    pub(super) const fn new(glyph: char, label: &'static str, color: Rgb) -> Self {
        Self {
            glyph,
            label,
            color,
            detail: None,
        }
    }

    pub(super) fn detail(mut self, detail: String) -> Self {
        self.detail = Some(detail);
        self
    }
}

/// The display row for a fetch outcome. Shared by the streamed log
/// ([`fetch_rows`]) and the live tree, so a dependency reads the same either
/// way: a *fetched* dep the local bloom filters vouch for (or flag) is relabeled
/// `known` instead of `live`/`cache`; `skip`/`fail` rows are left as-is.
pub(super) fn fetch_row(rec: &FetchRecord) -> FetchRow {
    if candidate_flagged(rec) {
        return FetchRow::new('\u{26a0}', "flag", caution()).detail("candidate flagged".into());
    }
    match &rec.outcome {
        Outcome::PinMismatch => {
            FetchRow::new('\u{2716}', "pin!", failed()).detail("hash mismatch".to_string())
        }
        Outcome::UnverifiablePin => {
            FetchRow::new('\u{25cb}', "pin?", caution()).detail("pin unverifiable".to_string())
        }
        Outcome::Ok if rec.served == Some(Served::StaleCache) => {
            FetchRow::new('\u{25cf}', "stale", caution())
        }
        Outcome::Ok => bloom_fetch_verdict(rec).unwrap_or_else(|| {
            if rec.is_cached() {
                FetchRow::new('\u{25cf}', "cache", good())
            } else {
                FetchRow::new('\u{2b07}', "live", live())
            }
        }),
        Outcome::BudgetExceeded => {
            FetchRow::new('\u{25cb}', "budget", caution()).detail("over fetch budget".to_string())
        }
        Outcome::Unresolved(_) => {
            FetchRow::new('\u{00b7}', "skip", muted()).detail("unresolved".to_string())
        }
        // Never rendered — every `Skipped` is hidden (see
        // `terminal_fetch_row_visible`) — but the match must still name it.
        Outcome::Skipped => {
            FetchRow::new('\u{00b7}', "skip", muted()).detail("not a target".to_string())
        }
        Outcome::Failed(why) => {
            FetchRow::new('\u{2716}', "fail", failed()).detail(failure_detail(why))
        }
        // An outcome newer than this build: say so rather than guess.
        _ => FetchRow::new('\u{00b7}', "?", muted()).detail("unrecognized outcome".to_string()),
    }
}

/// A bloom verdict for a fetched artifact, as a [`fetch_rows`] row override:
/// every known state renders as the `known` label, distinguished by glyph —
/// 🚩 known-bad, 🏴 conflicted, 👁 sighted by somebody else (all still scanned;
/// the flag also rides the result header), green ✓ known-good (fetched here
/// only because a pulled/fresh exception forced a re-scan). `None` when bloom
/// is disabled or the artifact is in neither set.
///
/// The digest and the PURL both name this one artifact, so both are handed to
/// the filters together and `burton` combines them: the worst claim against
/// either wins, and the green tick requires every key to agree, so a blessed
/// coordinate never shows clean while its digest is cited by threat
/// intelligence.
fn bloom_fetch_verdict(rec: &FetchRecord) -> Option<FetchRow> {
    use crate::bloom_repo::Decision;
    let lookup = crate::bloom_repo::global()?;

    let digest = rec
        .content_sha256
        .as_deref()
        .and_then(burton::parse_sha256_hex);
    let purl = rec
        .locator
        .starts_with("pkg:")
        .then_some(rec.locator.as_str());
    if digest.is_none() && purl.is_none() {
        return None;
    }

    let (glyph, color) = match lookup.decide_any(purl, digest.as_ref()) {
        Decision::Conflicted => ('\u{1f3f4}', caution()), // 🏴
        Decision::KnownBad => ('\u{1f6a9}', failed()),    // 🚩
        Decision::SightedHostile | Decision::SightedSuspicious => ('\u{1f441}', caution()), // 👁
        Decision::Skip => ('\u{2713}', good()),
        Decision::Unknown | Decision::Unavailable => return None,
    };
    Some(FetchRow::new(glyph, "known", color))
}

/// The compact failure note for a failed fetch — the HTTP status when the
/// server answered with one (the common, informative case), else the kind of
/// failure without its detail, which runs long.
pub(super) fn failure_detail(why: &FetchError) -> String {
    match why {
        FetchError::Status(status) => format!("HTTP {status}"),
        FetchError::Refused(_) => "refused".to_string(),
        FetchError::Transport(_) => "transport".to_string(),
        FetchError::Internal(_) => "internal error".to_string(),
        // Too large, timed out, or a failure this scan predates: its own
        // message is short.
        _ => why.to_string(),
    }
}
