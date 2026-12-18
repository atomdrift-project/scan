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

/// How often held stderr is moved from the pipe into the log: often enough
/// that a writer filling the 64 KiB pipe barely waits.
const DRAIN_TICK: Duration = Duration::from_millis(10);

/// How long teardown waits for the log, and a closing browser for its
/// threads, before going on without them.
const CLOSE_WAIT: Duration = Duration::from_millis(500);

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
    Fake {
        drains: Mutex<std::collections::VecDeque<Vec<u8>>>,
        calls: Mutex<Vec<String>>,
    },
}

impl Source {
    fn drain(&self) -> Vec<u8> {
        match self {
            Self::Capture(capture) => capture.drain(),
            #[cfg(test)]
            Self::Fake { drains, calls } => {
                lock(calls).push("drain".into());
                lock(drains).pop_front().unwrap_or_default()
            }
        }
    }

    fn restore(&self) {
        match self {
            // Nowhere to report a failure: the terminal is already in doubt.
            Self::Capture(capture) => {
                let _ = capture.restore();
            }
            #[cfg(test)]
            Self::Fake { calls, .. } => lock(calls).push("restore".into()),
        }
    }

    /// The drains and restores so far, in order.
    #[cfg(test)]
    fn calls(&self) -> Vec<String> {
        match self {
            Self::Capture(_) => Vec::new(),
            Self::Fake { calls, .. } => lock(calls).clone(),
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
    /// Set first thing in teardown: no frame is drawn and no stderr drained
    /// into the pipe's log after it.
    closed: AtomicBool,
    /// Whether the log has been written out. Read and set only with the log
    /// held, so a card either joins the replay or is written straight out.
    replayed: AtomicBool,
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
            closed: AtomicBool::new(false),
            replayed: AtomicBool::new(false),
        }
    }

    /// A browser state with no terminal, its stderr drains canned.
    #[cfg(test)]
    pub(crate) fn for_test(drains: Vec<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self::new(
            Source::Fake {
                drains: Mutex::new(drains.into()),
                calls: Mutex::new(Vec::new()),
            },
            false,
            "test".into(),
            10,
            Arc::new(AtomicBool::new(false)),
        ))
    }

    /// A browser state with no terminal that holds the real fd 2.
    #[cfg(test)]
    pub(crate) fn capturing_for_test() -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self::new(
            Source::Capture(StderrCapture::start()?),
            false,
            "test".into(),
            10,
            Arc::new(AtomicBool::new(false)),
        )))
    }

    /// Whether teardown has begun.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Write the held output, unless it has been already: the second half
    /// of a teardown that could not take the log in time.
    pub(crate) fn replay_with(&self, out: &mut dyn Write, err: &mut dyn Write) {
        self.replay_locked(&mut self.log(), out, err);
    }

    fn replay_locked(&self, log: &mut Log, out: &mut dyn Write, err: &mut dyn Write) {
        if !self.replayed.swap(true, Ordering::SeqCst) {
            // The scan is over or the process is leaving: nothing to do about
            // a failed write but stop writing.
            let _ = log.replay(out, err);
        }
    }

    /// The log, waiting at most [`CLOSE_WAIT`]: a panic while drawing can
    /// reach teardown on the very thread that holds it.
    fn log_within_close_wait(&self) -> Option<MutexGuard<'_, Log>> {
        let started = Instant::now();
        loop {
            match self.log.try_lock() {
                Ok(log) => return Some(log),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    return Some(poisoned.into_inner());
                }
                Err(std::sync::TryLockError::WouldBlock) if started.elapsed() < CLOSE_WAIT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(std::sync::TryLockError::WouldBlock) => return None,
            }
        }
    }

    /// The held output.
    pub(crate) fn log(&self) -> MutexGuard<'_, Log> {
        lock(&self.log)
    }

    /// Move whatever stderr holds into the log, or straight out once the
    /// log has been written.
    fn pull(&self) {
        let mut log = self.log();
        let held = self.source.drain();
        if self.replayed.load(Ordering::SeqCst) {
            let _ = io::stderr().write_all(&held);
        } else {
            log.push_stderr(&held);
        }
    }

    /// Hold a card. Stderr written before it is logged before it: the writer
    /// printed it first, and the drainer may not have reached it yet. Once
    /// the log has been written, the card is written straight out instead.
    pub(crate) fn card(&self, card: Card) {
        let mut log = self.log();
        let held = self.source.drain();
        if self.replayed.load(Ordering::SeqCst) {
            let _ = io::stderr().write_all(&held);
            let mut out = io::stdout();
            let _ = out.write_all(&card.bytes);
            let _ = out.flush();
        } else {
            log.push_stderr(&held);
            log.push_card(card);
        }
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

    /// Give the terminal back and write everything held, once: stop the
    /// browser thread drawing, leave the alternate screen and raw mode, point
    /// fd 2 back at the terminal, take the last of the held stderr, then
    /// replay the log to `out` and `err`. If the log cannot be had in time,
    /// the replay is left to [`Self::replay_with`].
    pub(crate) fn teardown_with(&self, out: &mut dyn Write, err: &mut dyn Write) {
        self.teardown.call_once(|| {
            self.closed.store(true, Ordering::SeqCst);
            // The browser thread draws only with the log held, after checking
            // `closed`: once teardown holds it, no frame follows.
            let log = self.log_within_close_wait();
            if self.screen {
                let _ = execute!(
                    io::stdout(),
                    terminal::LeaveAlternateScreen,
                    ratatui::crossterm::cursor::Show
                );
                let _ = terminal::disable_raw_mode();
            }
            // Restored before the last drain: whatever reached the pipe is
            // in it now, and no new writer can reach it.
            self.source.restore();
            let held = self.source.drain();
            match log {
                Some(mut log) => {
                    log.push_stderr(&held);
                    self.replay_locked(&mut log, out, err);
                }
                None => {
                    let _ = err.write_all(&held);
                }
            }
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
    /// The drawing thread, then the stderr drainer.
    threads: Vec<JoinHandle<()>>,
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
        let mut browser = Self {
            shared,
            threads: Vec::new(),
        };
        // On an error, dropping `browser` gives the terminal back.
        browser.threads.push(spawn_drainer(&browser.shared)?);
        browser.threads.insert(
            0,
            std::thread::Builder::new().name("scan-tui".into()).spawn({
                let shared = Arc::clone(&browser.shared);
                move || after_run(&shared, run(&shared))
            })?,
        );
        Ok(browser)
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
        // The drawing thread returns when the user leaves, or at its next
        // frame once a teardown elsewhere (a panic, a second Ctrl-C) closed
        // the browser. One that panicked has nothing to wait for.
        if !self.threads.is_empty() {
            let _ = self.threads.remove(0).join();
        }
        // Dropping `self` does the rest.
    }
}

impl Drop for Browser {
    /// However the scan ends (finished, an early error, a panic unwinding
    /// through it), give the terminal back, stop both threads, and write
    /// whatever teardown could not.
    fn drop(&mut self) {
        close(&self.shared);
        let started = Instant::now();
        for thread in self.threads.drain(..) {
            // Both threads notice `closed` within a tick; one stuck writing
            // to a hung terminal is left behind rather than hanging the exit.
            while !thread.is_finished() && started.elapsed() < CLOSE_WAIT {
                std::thread::sleep(Duration::from_millis(5));
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
        self.shared
            .replay_with(&mut io::stdout(), &mut io::stderr());
        // A write already under way when teardown drained the pipe lands
        // in it afterwards; with the log written, this passes it straight on.
        self.shared.pull();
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

/// Keep stderr's pipe drained on a thread that never writes to it.
/// Stderr writers, the browser thread's Ctrl-C notice among them, then only
/// ever wait for this thread, never for the drawing they would interrupt.
fn spawn_drainer(shared: &Arc<Shared>) -> io::Result<JoinHandle<()>> {
    let shared = Arc::clone(shared);
    std::thread::Builder::new()
        .name("scan-tui-stderr".into())
        .spawn(move || {
            while !shared.is_closed() {
                shared.pull();
                std::thread::sleep(DRAIN_TICK);
            }
        })
}

/// What the browser thread does when drawing ends: on an error, give the
/// terminal back now rather than leave it in raw mode on a frozen screen.
fn after_run(shared: &Arc<Shared>, result: io::Result<()>) {
    if let Err(e) = result {
        close(shared);
        tracing::warn!(error = %e, "results browser stopped drawing");
    }
}

/// Unpublish `shared` if it is the open browser, then tear it down.
fn close(shared: &Arc<Shared>) {
    let taken = {
        let mut active = lock(&ACTIVE);
        if active
            .as_ref()
            .is_some_and(|open| Arc::ptr_eq(open, shared))
        {
            active.take()
        } else {
            None
        }
    };
    drop(taken);
    shared.teardown();
}

/// The next key pressed, waiting at most one progress tick.
fn next_key() -> io::Result<Option<Key>> {
    if !event::poll(crate::engine::PROGRESS_TICK)? {
        return Ok(None);
    }
    let Event::Key(press) = event::read()? else {
        return Ok(None);
    };
    if press.kind != KeyEventKind::Press {
        return Ok(None);
    }
    Ok(key_of(press.code, press.modifiers))
}

/// The browser thread on the real terminal.
fn run(shared: &Shared) -> io::Result<()> {
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    terminal.hide_cursor()?;
    run_with(shared, &mut terminal, next_key)
}

/// The browser thread: drain, draw, read keys, until the user leaves a
/// finished scan.
fn run_with<B: ratatui::backend::Backend>(
    shared: &Shared,
    terminal: &mut Terminal<B>,
    mut next_key: impl FnMut() -> io::Result<Option<Key>>,
) -> io::Result<()>
where
    B::Error: Send + Sync + 'static,
{
    let mut app = App::default();
    let mut cache = CardCache::default();
    let mut flash: Option<(String, Instant)> = None;
    loop {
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
            if shared.is_closed() {
                return Ok(());
            }
            app.sync(&log);
            terminal
                .draw(|frame| view::draw(frame, &app, &log, &mut cache, &status))
                .map_err(io::Error::other)?;
        }
        let Some(key) = next_key()? else {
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

    /// Restoring fd 2 before the last drain means nothing written during
    /// teardown is stranded in the pipe.
    #[test]
    fn teardown_restores_fd2_before_its_last_drain() {
        let shared = Shared::for_test(Vec::new());
        shared.teardown_with(&mut Vec::new(), &mut Vec::new());
        let calls = shared.source.calls();
        assert_eq!(calls.last().map(String::as_str), Some("drain"));
        assert!(calls.contains(&"restore".to_owned()), "calls: {calls:?}");
    }

    /// The browser thread prints to stderr (the Ctrl-C notice) while a
    /// flood has filled the pipe; a drainer of its own keeps it unblocked.
    #[test]
    fn stderr_writers_never_wait_on_the_browser_thread() {
        const TOTAL: usize = 256 * 1024;
        let _serial = capture::CAPTURE_TEST
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let shared = Shared::capturing_for_test().expect("start capture");
        let drainer = spawn_drainer(&shared).expect("drainer");
        let (sent, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let chunk = [b'x'; 1024];
            for _ in 0..TOTAL / chunk.len() {
                let _ = io::stderr().write_all(&chunk);
            }
            let _ = sent.send(());
        });
        let finished = done.recv_timeout(Duration::from_secs(5)).is_ok();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shared.teardown_with(&mut out, &mut err);
        let _ = drainer.join();
        assert!(finished, "a stderr writer blocked on a full pipe");
        assert_eq!(err.iter().filter(|&&b| b == b'x').count(), TOTAL);
    }

    /// Once teardown has run, the browser thread draws nothing more: the
    /// terminal is back in the shell's hands.
    #[test]
    fn no_frame_is_drawn_after_teardown() {
        let shared = Shared::for_test(Vec::new());
        shared.card(card("A"));
        shared.teardown_with(&mut Vec::new(), &mut Vec::new());
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(40, 10)).expect("terminal");
        let result = run_with(&shared, &mut terminal, || {
            panic!("read a key after teardown")
        });
        assert!(result.is_ok());
        let blank = ratatui::buffer::Buffer::empty(ratatui::layout::Rect::new(0, 0, 40, 10));
        assert_eq!(terminal.backend().buffer(), &blank);
    }

    /// A panic while drawing holds the log past teardown's wait; the cards
    /// held then and after are still written once the log is free.
    #[test]
    fn cards_survive_a_teardown_that_could_not_take_the_log() {
        let shared = Shared::for_test(Vec::new());
        shared.card(card("A"));
        let (out, err) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        std::thread::scope(|scope| {
            let guard = shared.log();
            scope.spawn(|| shared.teardown_with(&mut *lock(&out), &mut *lock(&err)));
            std::thread::sleep(Duration::from_millis(800));
            drop(guard);
        });
        assert!(lock(&out).is_empty());
        shared.card(card("B"));
        shared.replay_with(&mut *lock(&out), &mut *lock(&err));
        shared.replay_with(&mut *lock(&out), &mut *lock(&err));
        assert_eq!(*lock(&out), b"cardA\ncardB\n");
    }

    /// A browser thread that fails to draw gives the terminal back rather
    /// than leaving it in raw mode on the alternate screen.
    #[test]
    fn a_failed_browser_thread_gives_the_terminal_back() {
        let shared = Shared::for_test(Vec::new());
        after_run(&shared, Err(io::Error::other("draw failed")));
        assert!(shared.is_closed());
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
