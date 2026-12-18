# Interactive results browser (`--tui`)

## Intent

Scanning a large tree can produce many flagged files, and today's
streaming output leaves them scattered through scrollback. `--tui` adds an
opt-in, full-screen ratatui browser that collects flagged results live and
lets the user move between them, while keeping everything the current
output guarantees: cards in scrollback afterwards, pipe-friendly output,
and the same exit codes.

## Goals

- `atomscan <paths> --tui` (and `atomscan path <paths> --tui`) opens a
  full-screen browser while the scan runs.
- Flagged results appear in a list as they are found. The selected result's
  card is shown in full, exactly as the terminal output renders it today.
- Progress (done/total, ETA, external fetches) shows in the header instead
  of the stderr bar.
- On exit the terminal is restored, and everything a normal terminal scan
  would have printed is printed, in order and on the same streams: cards
  on stdout; banner, notices, logs and the summary line on stderr.
- Exit codes are unchanged.

## Non-goals

- Replacing or restyling the streaming output. It stays the default and is
  untouched for non-`--tui` runs.
- `--tui` for `ps`, `sys`, `url`, `purl`, `render`, `serve`, `validate`,
  `rules`. v1 covers scans of paths only.
- Re-rendering cards for the pane: cards are shown as already rendered.
- Mouse support.

## Anti-goals

- Losing results: quitting the browser must never leave the user without
  the cards (they print on exit).
- A garbled terminal: raw mode and the alternate screen must be restored on
  normal exit, Ctrl-C, error, and panic.
- Changing any machine format (`json`, `json-full`, `tiny`, `interpret`) or
  the exit status.
- Log lines or notices written straight to the terminal while the browser
  owns it.

## Constraints

- Rust 1.97 minimum supported version and resolver 3 (`Cargo.toml`); new
  crates must resolve within it.
- `deny.toml` license allow-list and `unknown-registry = "deny"`; new crates
  come from crates.io like the existing ones.
- Cards reach the screen as finished ANSI strings: `Session::write_card` /
  `write_result` in `src/engine/run.rs`, and replays store the same strings.
- Cards are rendered at the full terminal width (`output::card_width()` uses
  cleave's `terminal_width()`).
- Progress and above-bar notices live in `src/engine/progress.rs`
  (`Progress`, `print_above_bar`, `LogWriter`); Ctrl-C is handled by
  `src/interrupt.rs` via the `ctrlc` crate, which raw mode bypasses.
- Workspace lints deny `unwrap`/`expect`/`panic`, and every `unsafe` needs
  a `// SAFETY:` comment.

## Approaches

1. **New opt-in browser that displays existing cards (chosen).** The browser
   is a sink for the finished card strings and the progress counters. It
   converts each card's ANSI to ratatui text and shows it. All card
   rendering is reused, so the browser and the printed output can't drift
   apart. Costs two new dependencies (ratatui, ansi-to-tui).
2. **Rewrite the card renderer as ratatui widgets.** Native styling and
   resizing, but duplicates or replaces ~8,000 lines of renderer
   (`output.rs`, `output/card.rs`, `engine/render_cards.rs`,
   `engine/render_context.rs`), and replays store rendered strings, so they
   would need a second path. Rejected: large and high-risk for no
   user-visible gain.
3. **Replace the streaming output with ratatui everywhere.** Rejected: it
   gives up piping, `grep`, and scrollback, which the current output is
   built around.

The user approved approach 1 with the design below.

## Design

### What the user sees

```text
┌ Atomdrift Scan v3.0.0 · oss feed ──────────── 1,204/3,900 files · ETA 41s ┐
│ ● Hostile  ~/Downloads/nemesiis.vb                                         │
│▶● Hostile  ~/Downloads/lithium.sparc64                                     │
│ ◐ Sus      ~/Downloads/tool.zip                                            │
├────────────────────────────────────────────────────────────────────────────┤
│ ●  ~/Downloads/lithium.sparc64  ELF                                        │
│    Hostile ✓ · DDoS bot, miner, dropper                                    │
│    8c66e661…cdff60 · 2.0 MB                                                │
│                                                                            │
│    0x139987 │ 0033312e 35392e32 32302e39 33000000  .31.59.220.93...         │
│             ╰ ELF heartbeat, IP literals and DDoS mode table               │
├────────────────────────────────────────────────────────────────────────────┤
│ 3 flagged · 0 errors │ ↑↓ select  PgUp/PgDn scroll  f filter  c copy  q quit│
└────────────────────────────────────────────────────────────────────────────┘
```

- **Header:** version and feed, then done/total and ETA while scanning, and
  the elapsed time once finished.
- **List (top, about a third of the height):** one row per card written,
  in arrival order, with the verdict mark and colour the cards use, and
  the label. A card that `write_card` turns into a "copy of" card is
  listed too. The list follows the newest row until the user moves the
  selection.
- **Card pane (bottom, full width):** the selected card, converted from
  its ANSI string. It has no side borders (horizontal rules above and
  below only), so the full terminal width is available and cards display
  exactly as rendered: `card_width()` already fits them to that width.
  Vertical scroll, no wrapping. *(Builder-check call: the mockup's side
  borders on this pane are illustrative only.)*
- **Footer:** counts by verdict and errors, plus key hints. The latest
  notice or log line shows here briefly.

### Keys

| Key | Action |
| --- | --- |
| `↑`/`↓`, `k`/`j` | Move the selection |
| `Home`/`End`, `g`/`G` | First / last row |
| `PgUp`/`PgDn`, `Space` | Scroll the card pane |
| `f` | Cycle the verdict filter: all → hostile → suspicious → all |
| `c` | Copy the selected file's SHA-256 (OSC 52, works over SSH) |
| `q`, `Esc` | Quit once the scan is done. While scanning, the first press asks for confirmation; the second cancels the scan the way a first Ctrl-C does |
| `Ctrl-C` | First press: cancel the scan as today (forwarded to `src/interrupt.rs`). Second press: exit immediately, as today, but only after the terminal is restored and the kept output is printed |

**Cancelling.** After the first cancel the browser stays open with a
"cancelling…" header while in-flight files finish, and the user can keep
browsing. When the scan returns, the browser waits for `q` as for a
finished scan. A second Ctrl-C (today `std::process::exit(130)` straight
from `interrupted()`) must first run the browser's teardown: restore the
terminal, print the kept output, then exit 130. `interrupt.rs` gets a
registered "before exit" hook for this. *(Builder-check call.)*

### When the browser is used

- Only with `--tui`, and only when the format is `terminal`, the command
  is a scan of paths covering more than one file (the case that today gets
  the progress bar), and both stdin and stdout are terminals. A scan of a
  single named file (`Targets::alone()`, with its spinner and live
  dependency tree from `src/deptree.rs`) has nothing to browse, so `--tui`
  is ignored there. *(Builder-check call.)*
- Otherwise `--tui` is ignored and the scan runs with today's output, with
  one line on stderr saying why.
- A scan that ends with nothing flagged still shows the browser (empty
  list, final counts) until the user quits.

### How it fits in

- A new module `src/tui/` owns the terminal: a thread drawing at the
  existing 125 ms progress tick, using ratatui's crossterm backend and the
  alternate screen.
- `Session` gets an optional handle to the browser. When present:
  `write_card` sends `(sha, label, verdict, card string)` to the browser
  instead of writing stdout. `Progress` is not created; its counters (and
  external-fetch notes) go to the browser instead.
- **Nothing else reaches the screen while the browser is open, and
  nothing is lost.** The browser keeps one ordered log of everything a
  normal run would have written: cards (stdout), and the banner,
  above-bar notices, fetch rows, replayed notes, `LogWriter` lines and the
  interrupt notice (stderr). Each log entry remembers its stream. The
  footer shows the latest stderr entry. Writers that call `eprintln!`
  directly instead of going through `print_above_bar` must not draw over
  the browser either: capture stderr at the file-descriptor level for the
  browser's lifetime (unix: `dup2` onto a pipe drained into the log;
  Windows: the equivalent `SetStdHandle` redirection), rather than
  rerouting each call site. *(Builder-check call.)*
- Anything that keys off "a progress bar is active" to stay quiet
  (`bar_active()`, used by the dependency tree and fetch rows) must treat
  an open browser the same way.
- On exit, in this order: leave the alternate screen and raw mode, restore
  stderr, then replay the log in order, each entry to its own stream
  (cards to stdout, the rest to stderr), then the summary line
  (`output::print_summary`, which writes stderr as today), then return the
  summary so the exit code is computed as today. The result is the same
  output, on the same streams, as a non-`--tui` run.
- Panics and errors: install a panic hook that restores the terminal
  before the default hook runs; drop of the browser handle also restores
  it.

### New dependencies

- `ratatui` (crossterm backend, its default) and `ansi-to-tui`, from
  crates.io as with the existing dependencies. Versions are whatever
  resolves under Rust 1.97; both licenses must pass `deny.toml`.

## Left to the builder

- Exact list row format and colours (match the card palette in
  `output.rs`).
- How the browser handle is threaded into `Session` and `Progress`.
- Whether the card pane caches converted text per card (likely yes).
- Tests: the state machine (selection, filter, follow-newest, quit
  confirmation, cancelling) as unit tests on plain state; rendering via
  ratatui's `TestBackend`; the exit replay producing the same stdout and
  stderr as a non-`--tui` run for the same input (ignoring progress-bar
  redraws and timings).
