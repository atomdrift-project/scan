//! The `--tui` results browser: a full-screen view of a multi-file terminal
//! scan's flagged results, drawn with ratatui while the scan runs.
//!
//! The engine renders every card exactly as the streaming output does; the
//! browser only shows those finished cards. Everything a normal run would have
//! written to the terminal is kept, in order, in a [`log::Log`] and written to
//! the real stdout and stderr when the browser closes, so the scrollback ends
//! up as it would have without `--tui`.

pub(crate) mod app;
pub(crate) mod capture;
pub(crate) mod log;
pub(crate) mod view;

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine as _;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::crossterm::{execute, terminal};

use crate::Classification;
use crate::ScanSummary;
use app::{Action, App, Key};
use capture::StderrCapture;
use log::{Card, Log};
use view::{CardCache, Status};

/// How long a "copied" note stays in the footer.
const FLASH: Duration = Duration::from_secs(2);

/// The browser in this process, if one is open: what the engine's progress
/// hooks and the interrupt handler reach for.
static ACTIVE: Mutex<Option<Arc<Shared>>> = Mutex::new(None);

/// Lock, carrying on past a poisoned mutex: everything behind these locks is
/// display state, and the exit path must run even after a panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where held-back stderr comes from.
enum Source {
    /// fd 2, redirected into a pipe.
    Capture(StderrCapture),
    /// Canned drains, one per call, for tests that have no terminal.
    #[cfg(test)]
    Fake(Mutex<std::collections::VecDeque<Vec<u8>>>),
}

impl Source {
    fn drain(&self) -> Vec<u8> {
        match self {
            Self::Capture(capture) => capture.drain(),
            #[cfg(test)]
            Self::Fake(queue) => lock(queue).pop_front().unwrap_or_default(),
        }
    }

    fn restore(&self) {
        match self {
            // Nowhere to report a failure: the terminal is already in doubt.
            Self::Capture(capture) => {
                let _ = capture.restore();
            }
            #[cfg(test)]
            Self::Fake(_) => {}
        }
    }
}

/// What the scan and the browser thread share.
pub(crate) struct Shared {
    log: Mutex<Log>,
    source: Source,
    /// Whether this process put the terminal in raw mode on the alternate
    /// screen, which teardown must undo.
    screen: bool,
    title: String,
    total: u32,
    started: Instant,
    done: AtomicU32,
    external_dependencies: AtomicU32,
    external_urls: AtomicU32,
    /// The scan's final tally, once it has finished.
    summary: Mutex<Option<ScanSummary>>,
    /// The scan's Ctrl-C flag, read to show "cancelling…".
    cancel: Arc<AtomicBool>,
    teardown: Once,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("total", &self.total)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl Shared {
    fn new(
        source: Source,
        screen: bool,
        title: String,
        total: u32,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            log: Mutex::new(Log::default()),
            source,
            screen,
            title,
            total,
            started: Instant::now(),
            done: AtomicU32::new(0),
            external_dependencies: AtomicU32::new(0),
            external_urls: AtomicU32::new(0),
            summary: Mutex::new(None),
            cancel,
            teardown: Once::new(),
        }
    }

    /// A browser state with no terminal, its stderr drains canned.
    #[cfg(test)]
    pub(crate) fn for_test(drains: Vec<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self::new(
            Source::Fake(Mutex::new(drains.into())),
            false,
            "test".into(),
            10,
            Arc::new(AtomicBool::new(false)),
        ))
    }

    /// The held output.
    pub(crate) fn log(&self) -> MutexGuard<'_, Log> {
        lock(&self.log)
    }

    /// Move whatever stderr holds into the log.
    fn pull(&self) {
        let held = self.source.drain();
        self.log().push_stderr(&held);
    }

    /// Hold a card. Stderr written before it is logged before it: the writer
    /// printed it first, and the browser thread may not have drained it yet.
    pub(crate) fn card(&self, card: Card) {
        let held = self.source.drain();
        let mut log = self.log();
        log.push_stderr(&held);
        log.push_card(card);
    }

    /// One more file analyzed.
    pub(crate) fn increment(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    /// A file began fetching external references.
    pub(crate) fn external_started(&self, dependencies: usize, urls: usize) {
        self.adjust_external(dependencies, urls, u32::saturating_add);
    }

    /// A file finished fetching external references.
    pub(crate) fn external_finished(&self, dependencies: usize, urls: usize) {
        self.adjust_external(dependencies, urls, u32::saturating_sub);
    }

    fn adjust_external(&self, dependencies: usize, urls: usize, op: fn(u32, u32) -> u32) {
        for (counter, n) in [
            (&self.external_dependencies, dependencies),
            (&self.external_urls, urls),
        ] {
            let n = u32::try_from(n).unwrap_or(u32::MAX);
            counter.update(Ordering::Relaxed, Ordering::Relaxed, |c| op(c, n));
        }
    }

    /// What the header and footer show now. Until the scan's own tally
    /// arrives, the verdict counts are those of the cards shown so far.
    pub(crate) fn status(&self) -> Status {
        let (mut hostile, mut suspicious, mut errors) = (0, 0, 0);
        if let Some(summary) = lock(&self.summary).as_ref() {
            (hostile, suspicious, errors) = (summary.hostile, summary.suspicious, summary.errors);
        } else {
            for card in self.log().cards() {
                match card.class {
                    Classification::Hostile => hostile += 1,
                    Classification::Suspicious => suspicious += 1,
                    Classification::Benign => {}
                }
            }
        }
        Status {
            title: self.title.clone(),
            done: self.done.load(Ordering::Relaxed),
            total: self.total,
            elapsed: self.started.elapsed(),
            external: crate::engine::external_fetch_note(
                self.external_dependencies.load(Ordering::Relaxed),
                self.external_urls.load(Ordering::Relaxed),
            ),
            hostile,
            suspicious,
            errors,
            flash: None,
        }
    }

    fn finished(&self) -> bool {
        lock(&self.summary).is_some()
    }

    /// Give the terminal back and write everything held, once: leave the
    /// alternate screen and raw mode, point fd 2 back at the terminal, take
    /// the last of the held stderr, then replay the log to `out` and `err`.
    pub(crate) fn teardown_with(&self, out: &mut dyn Write, err: &mut dyn Write) {
        self.teardown.call_once(|| {
            if self.screen {
                let _ = execute!(
                    io::stdout(),
                    terminal::LeaveAlternateScreen,
                    ratatui::crossterm::cursor::Show
                );
                let _ = terminal::disable_raw_mode();
            }
            let held = self.source.drain();
            self.source.restore();
            // A panic while drawing can arrive here on the very thread that
            // holds the log, where waiting would hang the process: wait a
            // little for another thread to let go, never for ourselves.
            let Some(mut log) = (0..50).find_map(|_| match self.log.try_lock() {
                Ok(log) => Some(log),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                    None
                }
            }) else {
                let _ = err.write_all(&held);
                return;
            };
            log.push_stderr(&held);
            // The scan is over or the process is leaving: nothing to do about
            // a failed write but stop writing.
            let _ = log.replay(out, err);
        });
    }

    /// Teardown onto the process's real stdout and stderr.
    fn teardown(&self) {
        self.teardown_with(&mut io::stdout(), &mut io::stderr());
    }
}

/// Whether a results browser owns the terminal now.
pub(crate) fn active() -> bool {
    lock(&ACTIVE).is_some()
}

/// The open browser's shared state, if any.
pub(crate) fn shared() -> Option<Arc<Shared>> {
    lock(&ACTIVE).clone()
}

/// Close the browser for an exit that cannot wait (a second Ctrl-C): restore
/// the terminal and write the held output. Does nothing without a browser.
pub(crate) fn teardown_now() {
    // Unpublished before the teardown runs, so nothing it does (a panic, a
    // log line) can reach for the registry while it is held.
    let taken = lock(&ACTIVE).take();
    if let Some(shared) = taken {
        shared.teardown();
    }
}

/// Publish `shared` as the open browser for a test, unpublishing it when the
/// returned guard drops.
#[cfg(test)]
pub(crate) fn publish_for_test(shared: Arc<Shared>) -> impl Drop {
    struct Unpublish;
    impl Drop for Unpublish {
        fn drop(&mut self) {
            lock(&ACTIVE).take();
        }
    }
    *lock(&ACTIVE) = Some(shared);
    Unpublish
}

/// The open results browser, held by the scan.
#[derive(Debug)]
pub(crate) struct Browser {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Browser {
    /// Take over the terminal for a scan of `total` files: hold stderr, enter
    /// raw mode on the alternate screen, and start drawing.
    pub(crate) fn start(total: u32, title: String, cancel: Arc<AtomicBool>) -> io::Result<Self> {
        // Decide stderr's colour while fd 2 is still the terminal: it is
        // decided once, and a pipe would turn it off for the replay too.
        let _ = crate::output::Ink::stderr();
        let capture = StderrCapture::start()?;
        if let Err(e) = terminal::enable_raw_mode() {
            let _ = capture.restore();
            return Err(e);
        }
        let shared = Arc::new(Shared::new(
            Source::Capture(capture),
            true,
            title,
            total,
            cancel,
        ));
        if let Err(e) = execute!(io::stdout(), terminal::EnterAlternateScreen) {
            shared.teardown();
            return Err(e);
        }
        *lock(&ACTIVE) = Some(Arc::clone(&shared));
        install_panic_hook();
        let thread = std::thread::Builder::new().name("scan-tui".into()).spawn({
            let shared = Arc::clone(&shared);
            move || {
                if let Err(e) = run(&shared) {
                    tracing::warn!(error = %e, "results browser stopped drawing");
                }
            }
        });
        match thread {
            Ok(thread) => Ok(Self {
                shared,
                thread: Some(thread),
            }),
            Err(e) => {
                teardown_now();
                Err(e)
            }
        }
    }

    /// Hold a card for the list and the exit replay.
    pub(crate) fn card(&self, card: Card) {
        self.shared.card(card);
    }

    /// One more file analyzed.
    pub(crate) fn increment(&self) {
        self.shared.increment();
    }

    /// The scan is over: show its tally, wait for the user to leave, then
    /// give the terminal back and write everything held.
    pub(crate) fn finish(mut self, summary: &ScanSummary) {
        *lock(&self.shared.summary) = Some(summary.clone());
        if let Some(thread) = self.thread.take() {
            // A drawing thread that panicked already ran the panic hook's
            // teardown; there is nothing to wait for.
            let _ = thread.join();
        }
        teardown_now();
    }
}

impl Drop for Browser {
    /// An early return or error that skipped [`Self::finish`] must still
    /// give the terminal back.
    fn drop(&mut self) {
        teardown_now();
    }
}

/// Run the teardown before Rust's panic message, from any thread, so the
/// message lands on a working terminal after the held output.
fn install_panic_hook() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            teardown_now();
            previous(info);
        }));
    });
}

/// The terminal's key, as the browser understands it.
fn key_of(code: KeyCode, modifiers: KeyModifiers) -> Option<Key> {
    Some(match code {
        KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => Key::CtrlC,
        KeyCode::Up | KeyCode::Char('k') => Key::Up,
        KeyCode::Down | KeyCode::Char('j') => Key::Down,
        KeyCode::Home | KeyCode::Char('g') => Key::Home,
        KeyCode::End | KeyCode::Char('G') => Key::End,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown | KeyCode::Char(' ') => Key::PageDown,
        KeyCode::Char('f') => Key::Filter,
        KeyCode::Char('c') => Key::Copy,
        KeyCode::Char('q') | KeyCode::Esc => Key::Quit,
        _ => return None,
    })
}

/// The browser thread: drain, draw, read keys, until the user leaves a
/// finished scan.
fn run(shared: &Shared) -> io::Result<()> {
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    terminal.hide_cursor()?;
    let mut app = App::default();
    let mut cache = CardCache::default();
    let mut flash: Option<(String, Instant)> = None;
    loop {
        shared.pull();
        if shared.cancel.load(Ordering::Relaxed) {
            app.mark_cancelling();
        }
        if shared.finished() {
            app.mark_done();
        }
        let mut status = shared.status();
        status.flash = flash
            .as_ref()
            .filter(|(_, at)| at.elapsed() < FLASH)
            .map(|(note, _)| note.clone());
        {
            let log = shared.log();
            app.sync(&log);
            terminal.draw(|frame| view::draw(frame, &app, &log, &mut cache, &status))?;
        }
        if !event::poll(crate::engine::PROGRESS_TICK)? {
            continue;
        }
        let Event::Key(press) = event::read()? else {
            continue;
        };
        if press.kind != KeyEventKind::Press {
            continue;
        }
        let Some(key) = key_of(press.code, press.modifiers) else {
            continue;
        };
        match app.handle(key) {
            Action::None => {}
            Action::Exit => return Ok(()),
            Action::Cancel | Action::Interrupt => crate::interrupt::interrupt_from_terminal(),
            Action::Copy(sha) => {
                // OSC 52: the terminal sets its clipboard, over SSH too.
                let encoded = base64::engine::general_purpose::STANDARD.encode(&sha);
                let mut out = io::stdout();
                out.write_all(format!("\x1b]52;c;{encoded}\x07").as_bytes())?;
                out.flush()?;
                flash = Some(("copied SHA-256".into(), Instant::now()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Classification;
    use crate::tui::log::Card;

    fn card(label: &str) -> Card {
        Card {
            sha256: format!("sha-{label}"),
            label: label.to_owned(),
            class: Classification::Hostile,
            bytes: format!("card{label}\n").into_bytes(),
        }
    }

    /// The exit path can be reached twice (a second Ctrl-C racing the normal
    /// close, or a panic during it); the held output is written once.
    #[test]
    fn teardown_runs_once() {
        let shared = Shared::for_test(Vec::new());
        shared.card(card("A"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shared.teardown_with(&mut out, &mut err);
        shared.teardown_with(&mut out, &mut err);
        assert_eq!(out, b"cardA\n");
    }

    /// A notice printed just before a card was printed before it, so it must
    /// be logged before it, even though the browser thread has not drained
    /// the pipe yet.
    #[test]
    fn card_drains_stderr_first() {
        let shared = Shared::for_test(vec![b"note\n".to_vec()]);
        shared.card(card("A"));
        // Both streams into one writer, as on a terminal: order is visible.
        let both = std::cell::RefCell::new(Vec::new());
        struct Both<'a>(&'a std::cell::RefCell<Vec<u8>>);
        impl std::io::Write for Both<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        shared.teardown_with(&mut Both(&both), &mut Both(&both));
        assert_eq!(both.into_inner(), b"note\ncardA\n");
    }

    /// Stderr held at teardown is written after everything before it.
    #[test]
    fn teardown_keeps_late_stderr() {
        let shared = Shared::for_test(vec![Vec::new(), b"late\n".to_vec()]);
        shared.card(card("A"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shared.teardown_with(&mut out, &mut err);
        assert_eq!(err, b"late\n");
    }

    #[test]
    fn status_counts_cards_until_the_summary_arrives() {
        let shared = Shared::for_test(Vec::new());
        shared.card(card("A"));
        shared.increment();
        shared.external_started(2, 0);
        let status = shared.status();
        assert_eq!((status.done, status.hostile, status.errors), (1, 1, 0));
        assert_eq!(status.external.as_deref(), Some("fetching 2 dependencies"));
        shared.external_finished(2, 0);
        assert_eq!(shared.status().external, None);
    }
}
