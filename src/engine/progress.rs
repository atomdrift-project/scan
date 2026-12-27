//! Terminal progress: the multi-file bar, the single-artifact spinner, and
//! the hook other stderr writers use to print above them.

use std::collections::HashSet;
use std::io::{IsTerminal as _, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use unicode_width::UnicodeWidthStr as _;

use crate::output::{ERASE_LINE, Ink, Keep, elide, palette, tty_text};

pub(crate) const SPINNER: &[char] = &[
    '\u{2800}', '\u{2801}', '\u{2809}', '\u{2819}', '\u{281B}', '\u{281E}', '\u{2816}', '\u{2812}',
    '\u{2810}', '\u{2800}',
];

/// Heartbeat redraw cadence. A background thread redraws on this interval so
/// the spinner keeps animating — and the long-tail notice can appear — even
/// while no file completes (a single slow analysis can stall for minutes).
/// Shared with [`crate::deptree`], whose live tree animates on the same cadence.
pub(crate) const PROGRESS_TICK: Duration = Duration::from_millis(125);

/// Files-remaining threshold below which a stall counts as the "long tail".
const TAIL_FILES: u32 = 4;

/// How long the tail must sit without a file completing before the bar says
/// the scan is grinding, not hung.
const TAIL_STALL: Duration = Duration::from_millis(150);

/// Time constant of the recent-throughput average behind the ETA: progress
/// this old counts for about a third as much as progress now.
const PACE_WINDOW_SECS: f64 = 45.0;

/// Shortest run that supports an ETA; the first files mostly time startup.
const MIN_ETA_ELAPSED: Duration = Duration::from_secs(5);

/// Fewest recently completed files, after decay, that support an ETA.
const MIN_ETA_FILES: f64 = 3.0;

/// How long no file may complete before the bar reports that, not an ETA.
const ETA_STALL: Duration = Duration::from_secs(30);

/// The long-tail reassurance text (plain; colorized at render time).
const TAIL_MESSAGE: &str =
    "\u{2014} on the final long tail of difficult reverse engineering; please be patient\u{2026}";

/// Erase to the end of the line — clears a wider previous frame (a longer ETA,
/// or the notice once it's gone) without padding.
const ERASE_TO_EOL: &str = "\x1b[K";

/// Columns of the bar itself.
const BAR_WIDTH: usize = 20;

/// Columns the bar line spends before its stats: margin, spinner, bar, gaps.
const BAR_LINE_PREFIX: usize = BAR_WIDTH + 5;

/// Narrowest notice worth showing; below it the bar renders alone.
const MIN_NOTICE_WIDTH: usize = 12;

/// Columns of a member path the spinner shows, its file name end kept.
const SPINNER_MEMBER_WIDTH: usize = 48;

/// Write a redraw to stderr. Progress is cosmetic: a failed redraw must not
/// stop the scan, so its write errors are ignored — here, and nowhere else.
fn draw_stderr(text: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = stderr
        .write_all(text.as_bytes())
        .and_then(|()| stderr.flush());
}

/// Lock a progress mutex. Both guard drawing state only, so a holder that
/// panicked leaves nothing to repair: carry on with the inner value.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Build the dim, space-prefixed notice that fits within `budget` visible
/// columns, truncating with an ellipsis. Empty when there isn't room for a
/// meaningful slice (a very narrow terminal) — the bar alone still renders.
fn fit_notice(msg: &str, budget: usize) -> String {
    if budget < MIN_NOTICE_WIDTH {
        return String::new();
    }
    format!(
        " {}",
        Ink::stderr().fg(palette().dim, &elide(msg, budget, Keep::Head))
    )
}

/// Shared progress state. Lives behind an `Arc` so the heartbeat thread can hold
/// a clone independent of the `Progress` handle the scan loop borrows.
struct Inner {
    analyzed: AtomicU32,
    external_dependencies: AtomicU32,
    external_urls: AtomicU32,
    total: u32,
    start: Instant,
    /// Elapsed millis at the most recent `increment`; lets `render` measure how
    /// long the count has been frozen.
    last_advance_ms: AtomicU64,
    /// Spinner frame counter, advanced once per render so the spinner animates
    /// on the heartbeat regardless of completions.
    tick: AtomicU32,
    /// Terminal width (columns), sampled once at construction. Caps the
    /// long-tail notice so the bar line never wraps — a wrapped line couldn't be
    /// erased in place by the redraw/clear.
    term_cols: usize,
    /// Set when the scan is done: the heartbeat thread exits and no further
    /// render runs, so a late redraw can never clobber the final summary line.
    stopped: AtomicBool,
    /// Serialises renders from the rayon workers and the heartbeat thread; their
    /// `\r`-prefixed writes must never interleave. Guards the recent pace, which
    /// each render brings up to date.
    draw_lock: Mutex<Pace>,
}

/// Recent throughput: completed files and the seconds they took, both decayed
/// exponentially so that old progress stops steering the ETA.
#[derive(Debug, Default)]
struct Pace {
    files: f64,
    secs: f64,
    /// Completed files and elapsed time at the last observation.
    done: u32,
    at: Duration,
}

impl Pace {
    /// Account for the progress made since the last observation.
    fn observe(&mut self, done: u32, elapsed: Duration) {
        let secs = elapsed.saturating_sub(self.at).as_secs_f64();
        let keep = (-secs / PACE_WINDOW_SECS).exp();
        self.files = self.files * keep + f64::from(done.saturating_sub(self.done));
        self.secs = self.secs * keep + secs;
        self.done = done;
        self.at = elapsed;
    }

    /// Files per second, or `None` while the sample is too small to trust.
    fn rate(&self) -> Option<f64> {
        (self.at >= MIN_ETA_ELAPSED && self.files >= MIN_ETA_FILES).then(|| self.files / self.secs)
    }
}

/// The active terminal progress bar, published so incidental stderr writers —
/// chiefly actionable fetch failures/skips — can print *above* the bar instead
/// of grafting onto or racing its `\r`-parked line. Only the single-process
/// terminal CLI ever installs a bar; server/JSON modes run none and leave this
/// `None`. A `Weak` so a finished bar is never kept alive.
static ACTIVE_BAR: Mutex<Option<Weak<Inner>>> = Mutex::new(None);

/// The live bar, if any. The registry lock is released on return, so a caller
/// can take the bar's `draw_lock` without holding both (no ordering cycle).
fn active_bar() -> Option<Arc<Inner>> {
    lock(&ACTIVE_BAR).as_ref().and_then(Weak::upgrade)
}

/// Whether an interactive scan progress bar currently owns the terminal. The
/// live dependency tree ([`crate::deptree`]) defers to it: a multi-file scan's
/// bar owns external-fetch status, so only a single-artifact scan — where no bar
/// is live — takes over stderr with an in-place tree.
pub(crate) fn bar_active() -> bool {
    active_bar().is_some() || browser_active()
}

/// Whether the `--tui` results browser owns the terminal. It stands in for
/// the bar: it shows the fetch status, and nothing may draw in place beneath
/// it. (Lines printed "above the bar" need nothing more while it is open:
/// stderr is captured into the browser's log.)
fn browser_active() -> bool {
    #[cfg(unix)]
    return crate::tui::active();
    #[cfg(not(unix))]
    return false;
}

/// Add one file's active external-reference work to the main scan bar. The
/// counters are process-wide only while that bar is alive; concurrent files
/// contribute to the same compact status note.
pub(crate) fn external_fetch_started(dependencies: usize, urls: usize) {
    #[cfg(unix)]
    if let Some(browser) = crate::tui::shared() {
        browser.external_started(dependencies, urls);
    }
    adjust_external(dependencies, urls, u32::saturating_add);
}

/// Remove one file's external-reference work from the main scan bar.
pub(crate) fn external_fetch_finished(dependencies: usize, urls: usize) {
    #[cfg(unix)]
    if let Some(browser) = crate::tui::shared() {
        browser.external_finished(dependencies, urls);
    }
    adjust_external(dependencies, urls, u32::saturating_sub);
}

fn adjust_external(dependencies: usize, urls: usize, op: fn(u32, u32) -> u32) {
    let Some(inner) = active_bar() else { return };
    for (counter, n) in [
        (&inner.external_dependencies, dependencies),
        (&inner.external_urls, urls),
    ] {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        counter.update(Ordering::Relaxed, Ordering::Relaxed, |count| op(count, n));
    }
}

/// Run `print` (which writes one or more *complete* newline-terminated lines to
/// stderr) so its output lands cleanly above the progress bar rather than
/// interleaving with it. When a live bar is active, the bar line is erased and
/// `print` runs under the bar's `draw_lock`, so neither the heartbeat thread nor
/// a parallel worker can repaint the bar between the erase and the write; the
/// bar redraws itself on the next `increment`/heartbeat tick, beneath the lines
/// just printed. With no active bar (server/JSON modes, or after the scan ends)
/// the closure simply runs. Callers must not already hold `draw_lock`.
pub(crate) fn print_above_bar(print: impl FnOnce()) {
    // A print that itself logs (see [`LogWriter`]) is already above the bar,
    // under the lock: taking it again would deadlock.
    if PRINTING_ABOVE_BAR.get() {
        print();
        return;
    }
    let Some(inner) = active_bar() else {
        print();
        return;
    };
    let _guard = lock(&inner.draw_lock);
    // Erase the bar only if it's still live; once stopped, `finish` already
    // cleared the line and the cursor is at a fresh column 0.
    if !inner.stopped.load(Ordering::Relaxed) {
        draw_stderr(ERASE_LINE);
    }
    PRINTING_ABOVE_BAR.set(true);
    print();
    PRINTING_ABOVE_BAR.set(false);
}

thread_local! {
    /// Whether this thread is inside [`print_above_bar`]'s `print`.
    static PRINTING_ABOVE_BAR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Where log lines go: stderr, above any live progress bar. A bare stderr
/// writer appends each event to the bar's `\r`-parked line, so a warning
/// reads as the tail of the progress display and the next redraw strands it
/// there. The log formatter hands over one whole event per `write`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, event: &[u8]) -> std::io::Result<usize> {
        let mut written = Ok(());
        print_above_bar(|| written = std::io::stderr().lock().write_all(event));
        written.map(|()| event.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

impl Inner {
    fn draw(&self) {
        let mut pace = lock(&self.draw_lock);
        if self.stopped.load(Ordering::Relaxed) {
            return;
        }
        self.render(&mut pace);
    }

    fn render(&self, pace: &mut Pace) {
        let done = self.analyzed.load(Ordering::Relaxed);
        let external_dependencies = self.external_dependencies.load(Ordering::Relaxed);
        let external_urls = self.external_urls.load(Ordering::Relaxed);
        let elapsed = self.start.elapsed();

        let frame = SPINNER[self.tick.fetch_add(1, Ordering::Relaxed) as usize % SPINNER.len()];
        let filled = (done as usize * BAR_WIDTH / self.total.max(1) as usize).min(BAR_WIDTH);
        // ━━━╸ then ─── for the remainder; a full bar has no tip.
        let tip = if filled < BAR_WIDTH { "\u{2578}" } else { "" };
        let filled_str = format!("{}{tip}", "\u{2501}".repeat(filled));
        let dim_str = "\u{2500}".repeat(BAR_WIDTH.saturating_sub(filled + 1));

        let stalled = elapsed.saturating_sub(Duration::from_millis(
            self.last_advance_ms.load(Ordering::Relaxed),
        ));
        pace.observe(done, elapsed);
        let stats = progress_stats(done, self.total, pace.rate(), stalled);

        // Long-tail reassurance: when only a few files remain and the count has
        // not moved for a while, the scan is almost certainly deep in a slow
        // reverse-engineering pass, not hung. Appended to the bar line (not a
        // separate line) so the bar's own clear erases it — the note shows while
        // the tail is stalled and vanishes the instant a file completes or the
        // scan ends. Capped to the terminal width so it can never wrap.
        let left = self.total.saturating_sub(done);
        let note_text = external_fetch_note(external_dependencies, external_urls).or_else(|| {
            ((1..=TAIL_FILES).contains(&left) && stalled >= TAIL_STALL)
                .then(|| TAIL_MESSAGE.to_string())
        });
        let used = BAR_LINE_PREFIX + stats.chars().count();
        let note = note_text.map_or_else(String::new, |text| {
            fit_notice(&text, self.term_cols.saturating_sub(used + 1))
        });

        let (ink, p) = (Ink::stderr(), palette());
        draw_stderr(&format!(
            "\r {} {}{}  {}{note}{ERASE_TO_EOL}",
            ink.fg(p.live, frame.encode_utf8(&mut [0; 4])),
            ink.fg(p.bar, &filled_str),
            ink.fg(p.dot_sep, &dim_str),
            ink.fg(p.label, &stats),
        ));
    }
}

/// Right-hand progress text. An ETA needs a trustworthy recent `rate` and files
/// still completing: during a stall it would only climb, so say how long the
/// count has been stuck instead.
fn progress_stats(done: u32, total: u32, rate: Option<f64>, stalled: Duration) -> String {
    if stalled >= ETA_STALL && done < total {
        let stuck = format_coarse(stalled.as_secs());
        return format!("{done}/{total}  no file finished for {stuck}");
    }
    let Some(rate) = rate else {
        return format!("{done}/{total}  Estimating\u{2026}");
    };
    let eta = format_eta(f64::from(total.saturating_sub(done)) / rate);
    // A slow scan would otherwise read "0/s".
    let precision = usize::from(rate < 10.0);
    format!("{done}/{total}  {rate:.precision$}/s  {eta} left")
}

/// Compact status text for external work currently shared by the scan's
/// concurrent workers. Keep it short enough to coexist with the file counter.
pub(crate) fn external_fetch_note(dependencies: u32, urls: u32) -> Option<String> {
    fn noun(count: u32, singular: &str, plural: &str) -> String {
        format!("{count} {}", if count == 1 { singular } else { plural })
    }

    match (dependencies, urls) {
        (0, 0) => None,
        (0, urls) => Some(format!("fetching {}", noun(urls, "URL", "URLs"))),
        (dependencies, 0) => Some(format!(
            "fetching {}",
            noun(dependencies, "dependency", "dependencies")
        )),
        (dependencies, urls) => Some(format!(
            "fetching {} · {}",
            noun(dependencies, "dependency", "dependencies"),
            noun(urls, "URL", "URLs")
        )),
    }
}

/// A single-artifact scan has no file-count denominator to fill a progress bar,
/// but the analysis of one archive can still take many seconds (extraction,
/// disassembly, per-member scoring) with nothing on screen. This is a minimal
/// animated spinner for that gap — `⠙ scanning demo.zip · 12s` redrawn in place
/// on stderr — so the scan visibly *works* rather than appearing to hang. It is
/// deliberately not a [`Progress`] bar and never registers in `ACTIVE_BAR`, so
/// the live dependency tree still takes over stderr during the fetch phase.
pub(crate) struct Spinner {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Spinner {
    /// Start spinning next to `label`, or `None` when stderr isn't a terminal
    /// (piped/redirected output draws nothing, matching the progress bar).
    pub(crate) fn start(label: &str) -> Option<Self> {
        if !std::io::stderr().is_terminal() {
            return None;
        }
        let label = tty_text(label).into_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let started = Instant::now();
        let thread = std::thread::Builder::new()
            .name("scan-spinner".into())
            .spawn(move || {
                let mut tick = 0usize;
                // The distinct archive members seen entering analysis. cleave
                // fans members across the rayon pool and names each on a
                // per-thread breadcrumb; sampling those each tick lets us show a
                // live count and the member currently in hand — real progress
                // through a deeply nested archive, where one file expands to
                // thousands of members with nothing else to count. It undercounts
                // members that begin and finish between two samples, so the count
                // is prefixed `~`. Members are kept as hashes, not paths: a
                // count needs only identity, and a 100k-member image would
                // otherwise hold every path for the life of the scan.
                let hasher = std::hash::RandomState::new();
                let mut seen: HashSet<u64> = HashSet::new();
                let mut current = String::new();
                while !flag.load(Ordering::Relaxed) {
                    let frame = SPINNER[tick % SPINNER.len()];
                    // One sample of the per-thread breadcrumbs: grow the distinct
                    // member set (the live count) and show the oldest in-flight
                    // member (most likely the slow one holding up the scan).
                    let members = cleave::breadcrumb::snapshot();
                    for crumb in &members {
                        if crumb.analyzer == "member" {
                            seen.insert(std::hash::BuildHasher::hash_one(&hasher, &crumb.target));
                        }
                    }
                    if let Some(oldest) = members.iter().find(|c| c.analyzer == "member") {
                        current.clone_from(&oldest.target);
                    }
                    let member = tty_text(&current);
                    let members = (!seen.is_empty()).then(|| (seen.len(), &*member));
                    draw_stderr(&spinner_line(
                        frame,
                        &label,
                        members,
                        started.elapsed().as_secs(),
                        cleave::output::terminal_width(),
                    ));
                    tick += 1;
                    // `drop` unparks this thread, so stopping costs no tick.
                    std::thread::park_timeout(PROGRESS_TICK);
                }
            })
            .ok()?;
        Some(Self {
            stop,
            thread: Some(thread),
        })
    }
}

/// One spinner frame, `⠋  scanning <label>  ~N members  <member>  12s`,
/// fitted to `cols` terminal columns. A line that wraps cannot be erased in
/// place — [`ERASE_LINE`] clears only the row the cursor is on — so every
/// redraw would leave the wrapped rows behind. The frame, the count and the
/// elapsed time are always shown; the label is cut before the member path's
/// share, and the member path is dropped when too little room is left.
/// `members` is the count seen so far and the member in hand, `None` until
/// one has been seen.
fn spinner_line(
    frame: char,
    label: &str,
    members: Option<(usize, &str)>,
    secs: u64,
    cols: usize,
) -> String {
    const SCANNING: &str = "scanning ";
    let elapsed = format!("{secs}s");
    let count = members.map(|(n, _)| format!("~{n} members"));
    // " ⠋  scanning " and "  12s", "  ~N members" when there is a count, and
    // the last column left free: filling it parks the cursor past the edge,
    // which some terminals treat as a wrap.
    let fixed = 4 + SCANNING.len() + 2 + elapsed.len() + count.as_ref().map_or(0, |c| 2 + c.len());
    let room = cols.saturating_sub(fixed + 1);
    let member = members.map_or("", |(_, m)| m);
    let reserve = if member.is_empty() {
        0
    } else {
        2 + member.width().min(SPINNER_MEMBER_WIDTH)
    };
    let label = elide(
        label,
        room.saturating_sub(reserve).max(room / 2),
        Keep::Ends,
    );
    let room = room.saturating_sub(label.width());
    let member = if !member.is_empty() && room >= 2 + MIN_NOTICE_WIDTH {
        elide(member, (room - 2).min(SPINNER_MEMBER_WIDTH), Keep::Tail)
    } else {
        String::new()
    };

    let (ink, p) = (Ink::stderr(), palette());
    let mut detail = String::new();
    if let Some(count) = count {
        detail.push_str("  ");
        detail.push_str(&ink.fg(p.dim, &count));
    }
    if !member.is_empty() {
        detail.push_str("  ");
        detail.push_str(&ink.fg(p.very_dim, &member));
    }
    format!(
        "{ERASE_LINE} {}  {}{detail}  {}",
        ink.fg(p.live, frame.encode_utf8(&mut [0; 4])),
        ink.fg(p.label, &format!("{SCANNING}{label}")),
        ink.fg(p.very_dim, &elapsed),
    )
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            // A spinner that panicked has nothing left to draw, and the scan
            // must not fail over its animation.
            let _ = thread.join();
        }
        // Erase the spinner line so the next output starts clean.
        draw_stderr(ERASE_LINE);
    }
}

/// Progress bar handle held by the scan loop. Dropping it (or calling `finish`
/// / `quiesce`) stops the background heartbeat thread; dropping it joins it.
pub(crate) struct Progress {
    inner: Arc<Inner>,
    heartbeat: Option<JoinHandle<()>>,
}

impl Progress {
    pub(crate) fn new(total: u32) -> Self {
        let inner = Arc::new(Inner {
            analyzed: AtomicU32::new(0),
            external_dependencies: AtomicU32::new(0),
            external_urls: AtomicU32::new(0),
            total,
            start: Instant::now(),
            last_advance_ms: AtomicU64::new(0),
            tick: AtomicU32::new(0),
            term_cols: cleave::output::terminal_width(),
            stopped: AtomicBool::new(false),
            draw_lock: Mutex::default(),
        });
        // Publish this bar so fetch status can join it and actionable failures
        // can print above it (see `print_above_bar`). The terminal CLI runs one
        // bar at a time; this one unpublishes itself on drop.
        *lock(&ACTIVE_BAR) = Some(Arc::downgrade(&inner));
        // A spawn failure costs only the heartbeat: the per-file redraws still
        // drive the bar.
        let beat = Arc::clone(&inner);
        let heartbeat = std::thread::Builder::new()
            .name("scan-progress".into())
            .spawn(move || {
                loop {
                    std::thread::park_timeout(PROGRESS_TICK);
                    if beat.stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    beat.draw();
                }
            })
            .ok();
        Self { inner, heartbeat }
    }

    pub(crate) fn increment(&self) {
        self.inner.analyzed.fetch_add(1, Ordering::Relaxed);
        let ms = crate::duration_ms(self.inner.start.elapsed());
        self.inner.last_advance_ms.store(ms, Ordering::Relaxed);
        self.inner.draw();
    }

    /// Erase the bar, run `print` (which writes a file's result to stdout), then
    /// redraw the bar beneath it — all while holding the draw lock so the
    /// heartbeat thread cannot repaint the bar between the erase and the write.
    /// Without the leading erase the result is grafted onto the bar line the
    /// last render left on screen (cursor parked at its end, no newline).
    pub(crate) fn around_result<T>(&self, print: impl FnOnce() -> T) -> T {
        let inner = &self.inner;
        let mut pace = lock(&inner.draw_lock);
        draw_stderr(ERASE_LINE);
        let printed = print();
        if !inner.stopped.load(Ordering::Relaxed) {
            inner.render(&mut pace);
        }
        printed
    }

    /// Stop the heartbeat without printing anything, for callers that render
    /// their own final line in the bar's place (e.g. `ps`).
    pub(crate) fn quiesce(&self) {
        // Halt the heartbeat and wait out any in-flight render, so the caller
        // can write a final line the ticker can no longer overwrite.
        self.inner.stopped.store(true, Ordering::Relaxed);
        drop(lock(&self.inner.draw_lock));
        if let Some(heartbeat) = &self.heartbeat {
            heartbeat.thread().unpark();
        }
    }

    /// Stop the heartbeat and erase the progress bar, leaving the cursor at the
    /// start of its now-blank line so the caller can write the closing summary in
    /// its place. The bar deliberately prints no completion line of its own — the
    /// summary is the single end statement (one verdict, one duration), so a
    /// separate "N files in Xs" line here would only repeat it.
    pub(crate) fn finish(&self) {
        self.quiesce();
        draw_stderr(ERASE_LINE);
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        // Safety net: stop the heartbeat even on an early return or error that
        // skipped `finish`/`quiesce`.
        self.inner.stopped.store(true, Ordering::Relaxed);
        if let Some(heartbeat) = self.heartbeat.take() {
            heartbeat.thread().unpark();
            // A heartbeat that panicked only stopped redrawing; nothing to recover.
            let _ = heartbeat.join();
        }
        // Unpublish, so a later `print_above_bar` doesn't erase a bar that no
        // longer owns the terminal — but only if the published bar is this one.
        let mut active = lock(&ACTIVE_BAR);
        if active
            .as_ref()
            .is_some_and(|bar| bar.as_ptr() == Arc::as_ptr(&self.inner))
        {
            *active = None;
        }
    }
}

/// An estimated time remaining, no more precise than an estimate deserves.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "`secs` is a positive ETA, and the cast saturates"
)]
pub(crate) fn format_eta(secs: f64) -> String {
    if secs < 1.0 {
        "<1s".to_string()
    } else {
        format!("~{}", format_coarse(secs.round() as u64))
    }
}

/// `45s`, `22m` or `1h57m`: seconds only below a minute.
fn format_coarse(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs.saturating_add(30) / 60;
    if mins < 60 {
        format!("{mins}m")
    } else {
        format!("{}h{:02}m", mins / 60, mins % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pace fed `rate` files per second, one observation a second.
    fn run(pace: &mut Pace, rate: u32, secs: u64) {
        for _ in 0..secs {
            pace.observe(pace.done + rate, pace.at + Duration::from_secs(1));
        }
    }

    #[test]
    fn eta_waits_for_a_real_sample() {
        let mut pace = Pace::default();
        run(&mut pace, 0, 20);
        assert_eq!(pace.rate(), None, "elapsed time alone is not a rate");
        assert_eq!(
            progress_stats(0, 100, pace.rate(), Duration::from_secs(20)),
            "0/100  Estimating\u{2026}"
        );

        let mut pace = Pace::default();
        run(&mut pace, 50, 2);
        assert_eq!(pace.rate(), None, "too early to trust");
        run(&mut pace, 50, 3);
        assert!(pace.rate().is_some());
    }

    #[test]
    fn a_steady_pace_is_measured_exactly() {
        let mut pace = Pace::default();
        run(&mut pace, 4, 600);
        let rate = pace.rate().unwrap();
        // Each step credits its files at its end, so allow a small bias.
        assert!((rate - 4.0).abs() < 0.1, "{rate}");
    }

    #[test]
    fn eta_follows_recent_throughput_not_the_lifetime_average() {
        let mut pace = Pace::default();
        run(&mut pace, 100, 600);
        run(&mut pace, 2, 300);
        let rate = pace.rate().unwrap();
        assert!(rate < 3.0, "lifetime average would be about 67/s: {rate}");
    }

    /// Issue #36: a scan stuck for two hours showed an ever-growing ETA.
    #[test]
    fn a_stall_replaces_the_eta() {
        let stats = |secs| progress_stats(20_575, 22_873, Some(4.19), Duration::from_secs(secs));
        assert_eq!(stats(29), "20575/22873  4.2/s  ~9m left");
        assert_eq!(stats(30), "20575/22873  no file finished for 30s");
        assert_eq!(stats(7_055), "20575/22873  no file finished for 1h58m");
    }

    #[test]
    fn eta_precision_falls_with_its_length() {
        for (secs, want) in [
            (0.4, "<1s"),
            (59.4, "~59s"),
            (59.6, "~1m"),
            (1_336.0, "~22m"),
            (3_599.0, "~1h00m"),
            (39_320.0, "~10h55m"),
        ] {
            assert_eq!(format_eta(secs), want);
        }
    }

    /// Dropping an older bar must not unpublish the newer one.
    #[test]
    fn a_dropped_bar_unpublishes_only_itself() {
        let first = Progress::new(2);
        let second = Progress::new(2);
        // The bar registry itself, not `bar_active`, which a results browser
        // published by a concurrent test would also make true.
        drop(first);
        assert!(
            active_bar().is_some(),
            "the newer bar is still the live one"
        );
        drop(second);
        assert!(active_bar().is_none());
    }

    /// An open results browser owns the terminal as a bar does: the live
    /// dependency tree must stay quiet, and fetch counts reach the browser.
    #[cfg(unix)]
    #[test]
    fn bar_active_while_browser_is_published() {
        let shared = crate::tui::Shared::for_test(Vec::new());
        let guard = crate::tui::publish_for_test(std::sync::Arc::clone(&shared));
        assert!(bar_active());
        external_fetch_started(1, 2);
        assert_eq!(
            shared.status().external.as_deref(),
            Some("fetching 1 dependency · 2 URLs")
        );
        external_fetch_finished(1, 2);
        assert_eq!(shared.status().external, None);
        drop(guard);
        assert!(!crate::tui::active());
    }

    #[test]
    fn external_fetch_note_stays_compact_and_grammatical() {
        assert_eq!(external_fetch_note(0, 0), None);
        assert_eq!(
            external_fetch_note(1, 1).as_deref(),
            Some("fetching 1 dependency · 1 URL")
        );
        assert_eq!(
            external_fetch_note(0, 2).as_deref(),
            Some("fetching 2 URLs")
        );
    }

    /// The spinner line must never wrap: a wrapped frame cannot be erased, so
    /// each redraw would stack another row on screen.
    #[test]
    fn spinner_line_fits_the_terminal() {
        let label = "c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2.zip";
        let member = format!("{label}→{label}");
        for cols in [40, 80, 100, 120, 160, 300] {
            for members in [None, Some((1, member.as_str())), Some((12_345, ""))] {
                let line =
                    crate::output::strip_ansi(&spinner_line(SPINNER[1], label, members, 123, cols));
                let line = line.trim_start_matches('\r');
                assert!(line.width() < cols, "{cols} cols: {line:?}");
                assert!(
                    line.ends_with("123s"),
                    "elapsed time always shown: {line:?}"
                );
            }
        }
    }

    #[test]
    fn spinner_line_keeps_a_short_label_whole() {
        let line = crate::output::strip_ansi(&spinner_line(
            SPINNER[1],
            "demo.zip",
            Some((3, "demo.zip→lib/a.js")),
            2,
            120,
        ));
        assert!(
            line.contains("scanning demo.zip  ~3 members  demo.zip→lib/a.js  2s"),
            "{line:?}"
        );
    }
}
