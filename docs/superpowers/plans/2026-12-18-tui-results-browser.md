# Interactive results browser (`--tui`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `atomscan <paths> --tui`, a full-screen ratatui browser over a multi-file scan's flagged results that prints exactly today's output on exit.

**Architecture:** A new `src/tui/` module owns the terminal while a scan runs. The engine keeps rendering cards to ANSI strings as today; under `--tui`, `Session::write_card` hands them to the browser instead of stdout, and fd 2 is captured into the browser's ordered log, so every stderr writer is covered without touching call sites. The existing progress hooks (`bar_active`, `print_above_bar`, `adjust_external`) learn about the browser. On exit the log is replayed to the real stdout/stderr.

**Tech Stack:** Rust 2024, ratatui (crossterm backend), ansi-to-tui, libc (already a unix dependency).

**Spec:** `docs/superpowers/specs/2026-12-17-tui-results-browser-design.md`

## Global Constraints

- Rust 1.97 minimum supported version, resolver 3: add crates with `cargo add`, which picks versions within it.
- New crates from crates.io only; `cargo deny check` must pass (`deny.toml` license allow-list).
- Workspace lints: no `unwrap`/`expect`/`panic`/`todo`; every `unsafe` block has a `// SAFETY:` comment; `missing_docs` warns.
- `make lint` (fmt, clippy `-D warnings`, rustdoc) and `make test` pass after every task.
- Non-`--tui` runs and all machine formats produce byte-identical output to before.
- v1 is unix-only (fd capture uses `dup2`); on other platforms `--tui` prints the not-available notice and runs normally. *(Plan-time narrowing of the spec's Windows note: no way to build or test Windows here.)*

## Review Focus

1. A panic while the browser is open: terminal and fd 2 restored, kept output printed, then the panic message. Test in Task 6 (`teardown_runs_once`).
2. A file label containing terminal control bytes (`\x1b[2J`, `\r`): the list must show it sanitised (`output::tty_text`), never emit the raw bytes. Test in Task 5.
3. A scan flagging thousands of files: rendering touches only the selected card (lazy ANSI conversion, cached), and selection stays O(1). Test in Task 4.
4. A stderr flood (`--verbose`, a burst far over the 64 KiB pipe buffer): drained on every tick and before every card, so writers never block forever and nothing is lost. Test in Task 3.
5. Resizing to a very small or very large terminal: drawing never panics. Test in Task 5.

---

### Task 1: `--tui` flag, config, and eligibility

**Files:**
- Modify: `src/main.rs` (`Run::Path` gains `tui`; the `Run::Path` arm decides eligibility)
- Modify: `src/engine/mod.rs` (`ScanConfig` field + builder)
- Test: `src/main/tests.rs`, `src/engine/mod.rs` tests

**Interfaces:**
- Produces: `ScanConfig::with_tui(self, on: bool) -> Self` (const), `ScanConfig::tui(&self) -> bool`.
- Produces: `fn tui_refusal(format: OutputFormat, stdin_tty: bool, stdout_tty: bool) -> Option<&'static str>` in `src/main.rs`: `None` when the browser may open, else the reason.

- [ ] **Step 1: Write failing tests**
  - `tui_is_a_path_scan_flag`: parsing `["scan", "--tui", "/tmp/a"]` through `with_default_subcommand` yields `Run::Path { tui: true, .. }`; without the flag, `tui == false`.
  - `tui_refusal_reasons`: `tui_refusal(Terminal, true, true) == None` (on unix); `tui_refusal(Json, true, true) == Some("--tui needs the terminal format")`; `tui_refusal(Terminal, false, true) == Some("--tui needs a terminal on stdin and stdout")`; same for `(Terminal, true, false)`. On non-unix every call returns `Some("--tui is not available on this platform yet")`.
  - `scan_config_carries_tui`: `ScanConfig::new(..).with_tui(true).tui()` is true; default false.
- [ ] **Step 2: Run them, expect compile failures** — `cargo test --bin atomscan tui_ ; cargo test --lib scan_config_carries_tui`
- [ ] **Step 3: Implement.** `/// Open the interactive results browser (unix, terminal format, interactive stdin/stdout).` on `#[arg(long)] tui: bool`. In the `Run::Path` arm: if `tui` and `tui_refusal(...)` is `Some(reason)`, `eprintln!("{reason}; showing normal output")` and leave it off; else `.with_tui(tui)`. Update the existing `Run::Path { .. }` destructuring in tests.
- [ ] **Step 4: Run tests, expect PASS**
- [ ] **Step 5: Commit** `add --tui flag and eligibility check`

### Task 2: Dependencies and the ordered output log

**Files:**
- Modify: `Cargo.toml` (`[target.'cfg(unix)'.dependencies]`: `ratatui`, `ansi-to-tui`)
- Create: `src/tui/mod.rs` (module docs + `pub(crate) mod log;` etc.), `src/tui/log.rs`
- Modify: `src/lib.rs` (`#[cfg(unix)] pub(crate) mod tui;`)

**Interfaces:**
- Produces in `src/tui/log.rs`:
  - `pub(crate) struct Card { pub sha256: String, pub label: String, pub class: Classification, pub bytes: Vec<u8> }`
  - `pub(crate) enum Entry { Card(Card), Stderr(Vec<u8>) }`
  - `pub(crate) struct Log { entries: Vec<Entry> }` with `push_card(&mut self, Card)`, `push_stderr(&mut self, &[u8])` (no-op on empty), `cards(&self) -> impl Iterator<Item = &Card>`, `card(&self, n: usize) -> Option<&Card>` (n-th card), `card_count(&self) -> usize`, `last_stderr_line(&self) -> Option<&str>` (last non-empty line of the most recent stderr entry, lossy UTF-8, ANSI stripped via `output::strip_ansi`), `replay(&self, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()>`.
  - `card_count`/`card(n)` must be O(1): keep a `Vec<usize>` of card entry indices.

- [ ] **Step 1: `cargo add --target 'cfg(unix)' ratatui ansi-to-tui`**, then `cargo tree -i ratatui` shows one ratatui; `cargo deny check licenses` passes.
- [ ] **Step 2: Write failing tests** in `src/tui/log.rs`:
  - `replay_keeps_order_and_streams`: push stderr `b"banner\n"`, card A (`b"cardA\n"`), stderr `b"note\n"`, card B → `out == b"cardA\ncardB\n"`, `err == b"banner\nnote\n"`, and a single shared `Vec` passed as both writers equals `b"banner\ncardA\nnote\ncardB\n"`.
  - `cards_are_indexed`: after the above, `card_count() == 2`, `card(1).label == "B"`, `card(2).is_none()`.
  - `last_stderr_line_is_plain`: after `push_stderr(b"\x1b[33mwarn: x\x1b[0m\n\n")`, returns `Some("warn: x")`.
- [ ] **Step 3: Run, expect FAIL; implement; run, expect PASS.**
- [ ] **Step 4: Commit** `add tui output log and dependencies`

### Task 3: Stderr capture (unix)

**Files:**
- Create: `src/tui/capture.rs`

**Interfaces:**
- Produces: `pub(crate) struct StderrCapture { saved: OwnedFd, read: File }` with `start() -> io::Result<Self>` (pipe; read end `O_NONBLOCK`; `dup` fd 2 into `saved`; `dup2` write end onto fd 2), `drain(&self) -> Vec<u8>` (read until `WouldBlock`), `restore(&self) -> io::Result<()>` (`dup2(saved, 2)`; idempotent).
- `Drop` calls `restore`.

- [ ] **Step 1: Write failing tests** (unix; each holds a `static CAPTURE_TEST: Mutex<()>` since fd 2 is process-wide):
  - `captures_and_restores`: `start`, `std::io::stderr().write_all(b"probe-123\n")`, `drain()` contains `b"probe-123"`; after `restore`, a further write does not appear in `drain()`.
  - `flood_does_not_deadlock`: writer thread writes 256 KiB to `std::io::stderr()` in 1 KiB chunks while the test thread drains in a loop with 1 ms sleeps until 256 KiB of `b'x'` is collected or 5 s pass; assert ≥ 256 KiB collected.
- [ ] **Step 2: Run, expect FAIL; implement with `libc::{pipe, dup, dup2, fcntl}`, each `unsafe` with `// SAFETY:`; run, expect PASS.**
- [ ] **Step 3: Commit** `add stderr capture for the tui`

### Task 4: Browser state

**Files:**
- Create: `src/tui/app.rs`

**Interfaces:**
- Consumes: `Log`, `Card` (Task 2).
- Produces:
  - `pub(crate) enum Filter { All, Hostile, Suspicious }` with `next()`; `Suspicious` admits `Classification::Suspicious` only.
  - `pub(crate) enum Phase { Scanning, ConfirmQuit, Cancelling, Done }`
  - `pub(crate) enum Key { Up, Down, Home, End, PageUp, PageDown, Filter, Copy, Quit, CtrlC }`
  - `pub(crate) enum Action { None, Copy(String), Cancel, Interrupt, Exit }` — `Cancel` = first-Ctrl-C semantics via `q`; `Interrupt` = forward Ctrl-C to `interrupt.rs`; `Exit` = leave the browser.
  - `pub(crate) struct App { pub filter: Filter, pub phase: Phase, selected: Option<usize> /* card index */, follow: bool, pub scroll: u16, visible: Vec<usize> }` with `sync(&mut self, log: &Log)` (append newly arrived matching cards to `visible`; if `follow`, select the last), `handle(&mut self, key: Key) -> Action`, `selected_card<'l>(&self, log: &'l Log) -> Option<&'l Card>`, `visible(&self) -> &[usize]`, `selected_row(&self) -> Option<usize>`, `mark_cancelling()`, `mark_done()`.
  - Key rules: Up/Down/Home/End move selection, set `follow = (row == last)`, reset `scroll`; PageUp/PageDown change `scroll` by 10 (saturating); Filter cycles and rebuilds `visible`, keeping the selected card if it still matches; Copy → `Copy(sha256)` of selection; Quit → `Done`: `Exit`; `Scanning`: `ConfirmQuit`; `ConfirmQuit`: `Cancel` and phase `Cancelling`; `Cancelling`: `None`; CtrlC → `Interrupt` in any phase except `Done`, where it is `Exit`. Any key other than Quit in `ConfirmQuit` returns to `Scanning` (then is handled normally).
- [ ] **Step 1: Write failing tests**: `follows_newest_until_moved`, `moving_to_last_resumes_follow`, `filter_keeps_selection_when_it_matches`, `filter_drops_to_last_when_selection_hidden`, `quit_needs_confirmation_while_scanning` (Quit → `None` + `ConfirmQuit`; Quit → `Cancel` + `Cancelling`; Quit → `None`), `quit_exits_when_done`, `ctrl_c_interrupts_until_done`, `copy_yields_selected_sha`, `ten_thousand_cards_end_is_instant` (sync 10 000 cards, `End` then `Up` select rows 9 999 / 9 998; whole test under 200 ms).
- [ ] **Step 2: Run, expect FAIL; implement; run, expect PASS.**
- [ ] **Step 3: Commit** `add tui browser state`

### Task 5: Drawing

**Files:**
- Create: `src/tui/view.rs`

**Interfaces:**
- Consumes: `App`, `Log`, `Card`, `Phase`, `Filter`.
- Produces: `pub(crate) struct Status { pub title: String, pub done: u32, pub total: u32, pub elapsed: Duration, pub external: Option<String>, pub hostile: u32, pub suspicious: u32, pub errors: u32 }` and `pub(crate) fn draw(frame: &mut Frame<'_>, app: &App, log: &Log, cache: &mut CardCache, status: &Status)`; `pub(crate) struct CardCache` (`HashMap<usize, Text<'static>>`, converting with `ansi_to_tui::IntoText` on first use; a conversion error shows the card with ANSI stripped).
- Layout (top to bottom): header 1 row; list `Constraint::Percentage(33)` with at least 3 rows, bordered top+bottom only; card pane `Constraint::Min(1)`, no side borders, `Paragraph` with `.scroll((app.scroll, 0))`, no wrap; footer 1 row.
- Header: `"{title} · {done}/{total} files · ETA {format_eta}"` while scanning (no ETA before the first file, like `progress_stats`), `"… · cancelling…"` when cancelling, `"… · {done} files · {elapsed}"` when done. Footer left: `"{hostile} hostile · {suspicious} suspicious · {errors} errors"`, then `log.last_stderr_line()` dim, then key hints right-aligned; in `ConfirmQuit` the footer reads `"Press q again to stop the scan, any other key to keep going"`.
- List rows: `"● Hostile  {label}"` / `"◐ Sus      {label}"` / `"○ Benign   {label}"` coloured with `output::class_color`, label through `output::tty_text`, selected row reversed.
- [ ] **Step 1: Write failing tests** using `ratatui::backend::TestBackend`: `header_shows_progress` (80×20, done 3 / total 10 → buffer row 0 contains `"3/10 files"`), `header_shows_cancelling`, `list_and_card_render` (two cards, the second selected → its label in the list and its card text in the pane), `control_bytes_in_labels_are_sanitised` (label `"a\x1b[2Jb\rc"` → no `\x1b` or `\r` in any buffer cell), `draws_at_extreme_sizes` (1×1, 20×5, 300×100: no panic), `confirm_quit_footer`.
- [ ] **Step 2: Run, expect FAIL; implement; run, expect PASS.**
- [ ] **Step 3: Commit** `add tui drawing`

### Task 6: Browser runtime, teardown, and interrupt hook

**Files:**
- Modify: `src/tui/mod.rs`
- Modify: `src/interrupt.rs`

**Interfaces:**
- Consumes: Tasks 2–5.
- Produces in `src/tui/mod.rs`:
  - `pub(crate) struct Browser` with `start(total: u32, title: String, cancel: Arc<AtomicBool>) -> io::Result<Browser>`: first call `crate::output::Ink::stderr()` once (its `LazyLock` must record the real terminal, or the replayed stderr loses colour), then start `StderrCapture`, enter raw mode + alternate screen on stdout, install a panic hook (teardown, then the previous hook), publish itself in a `static ACTIVE: Mutex<Option<Weak<Shared>>>`, spawn the `scan-tui` thread (poll crossterm events with `PROGRESS_TICK` timeout; on each loop drain capture into the log, `app.sync`, draw).
  - `card(&self, card: Card)` (drains capture first, then pushes, so order matches the writer), `increment(&self)`, `adjust_external(dependencies: i64, urls: i64)`, `finish(self, summary: &ScanSummary) -> io::Result<()>` (marks done with summary counts, waits for the thread to exit on the user's quit, then teardown).
  - `pub(crate) fn active() -> bool`, `pub(crate) fn teardown_now()` (for the second-Ctrl-C exit: no-op without a browser).
  - Teardown, guarded by a `Once` in `Shared`: leave alternate screen, disable raw mode, restore fd 2, final drain, replay the log to the real stdout/stderr, flush.
  - Ctrl-C key → `crate::interrupt::interrupt_from_terminal()`. `Action::Cancel` → the same call. `Action::Copy(sha)` → write `"\x1b]52;c;{base64(sha)}\x07"` to stdout and note "copied" in the footer.
- Produces in `src/interrupt.rs`: `pub(crate) fn interrupt_from_terminal()` = today's `interrupted()`; `interrupted()` calls `crate::tui::teardown_now()` (cfg unix) before `std::process::exit(130)`.
- [ ] **Step 1: Write failing tests**: `teardown_runs_once` (call the teardown routine twice on a `Shared` built with a fake terminal-free mode; replay happens once — expose `Shared::teardown_with(out, err)` for this), `card_drains_stderr_first` (a `Shared` with an injected `drain` closure returning `b"note\n"`: after `card(A)` the log replays as `note` then `cardA`), `interrupt_from_terminal_cancels_live_scans` (arm a scan, call it, flag set).
- [ ] **Step 2: Run, expect FAIL; implement; run, expect PASS.**
- [ ] **Step 3: Commit** `add tui runtime and teardown`

### Task 7: Engine wiring, docs, and an end-to-end smoke run

**Files:**
- Modify: `src/engine/run.rs` (`Session` gains `browser: Option<Browser>`; start/finish; `write_card` gains `class: Classification`; `advance`)
- Modify: `src/engine/progress.rs` (`bar_active`, `print_above_bar`, `adjust_external`)
- Modify: `docs/results.md`, `README.md` (usage line for `--tui`), `CHANGELOG.md` (Unreleased entry)

**Interfaces:**
- Consumes: `Browser` (Task 6), `ScanConfig::tui()` (Task 1).
- Behaviour:
  - Where `run.rs` today prints the banner and creates `Progress` (`format == Terminal && total > 1`): if `config.tui()`, start `Browser` (title `format!("Atomdrift Scan v{} [{}]", env!("CARGO_PKG_VERSION"), cleave::rules_label())`, as the banner; on error log a warning and fall back to `Progress`), *then* `print_banner` so the banner is captured; else as today. If `config.tui()` and `total <= 1`: `eprintln!("--tui needs more than one file; showing normal output")`.
  - `write_card(&self, sha, label, class, card)`: compute the final bytes (copy-card logic unchanged), then `browser.card(...)` or `write_stdout`.
  - `advance`: `browser.increment()` as well as `progress.increment()`.
  - `finish`: if a browser exists, `browser.finish(&summary)` (after `self.tally.summary`, before `print_summary`); errors are logged, never fatal.
  - `bar_active()` is also true while `tui::active()`; `print_above_bar` with a browser runs `print()` directly (fd 2 is captured); `adjust_external` also forwards to the browser.
- [ ] **Step 1: Write failing test** in `src/engine/run/tests.rs` or `progress.rs` tests: `bar_active_while_browser_is_published` using the `Shared` test constructor from Task 6.
- [ ] **Step 2: Run, expect FAIL; implement; run, expect PASS.**
- [ ] **Step 3: `make lint && make test`**, expect clean.
- [ ] **Step 4: Smoke run under a pty**: `(sleep 15; printf q) | script -q /tmp/tui-smoke.txt target/release/atomscan --offline --mode slow --follow=none --show all --tui <corpus-dir>`; expect exit status as a non-`--tui` run, and the tail of `/tmp/tui-smoke.txt` (after the alternate-screen exit) to contain the same cards and summary as `atomscan --offline --mode slow --follow=none --show all <corpus-dir>`.
- [ ] **Step 5: Commit** `wire the tui browser into path scans`
