//! Terminal and JSON output formatting: the colour palette, the card and
//! summary renderers, and the helpers every terminal writer shares. Supports
//! dark and light terminal backgrounds.

use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::sync::{LazyLock, OnceLock};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::OutputFormat;
pub use crate::civil::parse_ymd;
use crate::civil::{SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MINUTE};
#[cfg(test)]
use crate::engine::level_confidence;
use crate::engine::{ScanResult, ScanSummary, level_confidence_for};
use crate::hopper::ReviewLabel;
use crate::model::{Classification, Level, RouteScore};
use crate::remote::Settled;

pub(crate) mod card;

impl OutputFormat {
    /// Whether every scanned file is written, whatever `--show` says. JSON,
    /// tiny and interpret are payloads for programs and LLMs, which need the
    /// complete stream; `--show` filters only what a person reads.
    #[must_use]
    pub(crate) const fn emits_every_result(self) -> bool {
        !matches!(self, Self::Terminal)
    }

    /// Whether this is one of the JSON formats.
    pub(crate) const fn is_json(self) -> bool {
        matches!(self, Self::Json | Self::JsonFull)
    }
}

/// Return to column 0 and erase the line: how the progress bar, the spinner
/// and the dependency tree clear what they drew.
pub(crate) const ERASE_LINE: &str = "\r\x1b[2K";

/// Whether `c` can rewrite or disguise what a terminal shows: a C0/C1
/// control (ESC opens CSI/OSC sequences that move the cursor, erase lines,
/// write the clipboard or plant links) or a bidi override/isolate, which
/// reorders the text around it.
pub(crate) fn tty_hostile(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// How many [`::drift::invisible`] characters an emoji can have in a row.
const EMOJI_JOINERS: usize = 2;

/// `text` safe to print to a terminal: every [`tty_hostile`] character is
/// shown as its `\u{…}` escape instead of being interpreted, and a run of
/// [`::drift::invisible`] ones as how many there are. File names,
/// paths, package names and URLs come from hostile samples; a member named
/// `a\x1b[1A\x1b[2K✓ clean.js` must not erase the verdict printed above it.
pub(crate) fn tty_text(text: &str) -> std::borrow::Cow<'_, str> {
    if !text
        .chars()
        .any(|c| tty_hostile(c) || ::drift::invisible(c))
    {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        let run = 1 + rest
            .clone()
            .take_while(|next| ::drift::invisible(*next))
            .count();
        if ::drift::invisible(c) && run > EMOJI_JOINERS {
            let _ = write!(
                out,
                "\u{27e8}{} invisible characters\u{27e9}",
                with_commas(run as u64)
            );
            rest.nth(run - 2);
        } else if tty_hostile(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Which part of a too-wide text [`elide`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Keep {
    /// The start: prose, where the opening words carry the meaning.
    Head,
    /// Both ends around a central cut: a URL or package path, whose host and
    /// file name are both telling.
    Ends,
    /// The end: a member path, whose file name is the telling part.
    Tail,
}

/// `text` fitted to `width` terminal columns, an ellipsis marking the cut.
/// Measured in display columns, so wide characters count double and a fitted
/// line never wraps. Returned whole when it already fits.
pub(crate) fn elide(text: &str, width: usize, keep: Keep) -> String {
    /// The leading chars of `chars` that fit in `columns`.
    fn fit(chars: impl Iterator<Item = char>, columns: usize) -> Vec<char> {
        let mut used = 0;
        chars
            .take_while(|c| {
                used += c.width().unwrap_or(0);
                used <= columns
            })
            .collect()
    }
    if text.width() <= width {
        return text.to_owned();
    }
    let Some(budget) = width.checked_sub(1) else {
        return String::new();
    };
    let (head, tail) = match keep {
        Keep::Head => (budget, 0),
        Keep::Tail => (0, budget),
        Keep::Ends => (budget / 2, budget - budget / 2),
    };
    let mut out: String = fit(text.chars(), head).into_iter().collect();
    out.push('\u{2026}');
    out.extend(fit(text.chars().rev(), tail).into_iter().rev());
    out
}

/// Remove ANSI escape sequences: CSI (`ESC [ … <final>`), OSC (`ESC ] … BEL`
/// or `ESC ] … ESC \`, such as an OSC 8 hyperlink) and any other lone `ESC`.
/// Only the sequence itself goes: text after a non-SGR sequence (`ESC [2J`) is
/// kept, not eaten up to the next `m`. For measuring and re-cutting text this
/// program coloured; text from a sample is escaped with [`tty_text`] instead.
pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            // CSI: parameters, then a final byte in '@'..='~'.
            Some('[') => {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            // OSC: a payload ended by BEL or by the string terminator `ESC \`.
            Some(']') => {
                chars.next();
                while let Some(n) = chars.next() {
                    if n == '\x07' {
                        break;
                    }
                    if n == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// RGB color tuple.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rgb(pub(crate) u8, pub(crate) u8, pub(crate) u8);

/// Terminal background theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    /// Dark terminal background (default).
    Dark,
    /// Light/white terminal background.
    Light,
}

/// Color palette tuned for a specific background theme. Every coloured
/// terminal line takes its colours from here, so a theme is one table.
///
/// "Graphite & Vermilion": an editorial palette set in OKLCH. The verdicts
/// come from the warm side of the wheel (vermilion, saffron) against a
/// viridian, OpenHash speaks in cerulean opposite them, and every neutral is
/// graphite tinted toward the same warm hue, so the greys belong with the
/// accents. The light theme is the same hues darkened to hold their
/// contrast on white.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Palette {
    // Classification colors — high-vis on both backgrounds.
    pub(crate) hostile: Rgb,
    pub(crate) suspicious: Rgb,
    pub(crate) benign: Rgb,
    /// A review's dual-use ruling: its own yellow, apart from suspicious
    /// saffron, because no analysis grades it — a person labelled it.
    pub(crate) dual_use: Rgb,

    // Live activity: the progress bar, spinners, in-flight fetches.
    pub(crate) live: Rgb,
    pub(crate) bar: Rgb,

    // UI chrome.
    pub(crate) dot_sep: Rgb,
    pub(crate) label: Rgb,
    pub(crate) dim: Rgb,
    pub(crate) very_dim: Rgb,
    pub(crate) path_name: Rgb,
    pub(crate) header_path: Rgb,
    pub(crate) warning: Rgb,

    // The result card.
    /// A matched line of code, on its verdict's wash: the brightest ink.
    pub(crate) hit: Rgb,
    /// What OpenHash says of an artifact: its sentence.
    pub(crate) voice: Rgb,
    /// What settled a verdict, or how sure it is: ✓ ↑ ↓ ⚑ or a percentage.
    pub(crate) mark: Rgb,
    /// Facts noted beside a verdict, and what a card left out.
    pub(crate) note: Rgb,
    /// The gutter's rule between a line's number and its code.
    pub(crate) rule: Rgb,
    /// The background this palette is drawn for: what a card's rail and a
    /// matched line's wash mix their verdict's colour into.
    pub(crate) canvas: Rgb,
    /// How much of the verdict's colour a card's rail keeps, in percent.
    pub(crate) rail_mix: u8,
    /// How much of the verdict's colour a matched line's wash keeps.
    pub(crate) wash_mix: u8,
}

impl Palette {
    /// Cleave's severity hues, adjusted for the active terminal background.
    pub(crate) fn trait_style(&self, crit: cleave::Criticality) -> (Rgb, bool) {
        use cleave::Criticality;
        match crit {
            Criticality::Hostile => (self.hostile, true),
            Criticality::Suspicious => (self.suspicious, true),
            Criticality::Notable => (self.voice, false),
            Criticality::Baseline => (self.benign, false),
            _ => (self.header_path, false),
        }
    }

    const fn dark() -> Self {
        Self {
            hostile: Rgb(239, 91, 54),
            suspicious: Rgb(234, 176, 47),
            benign: Rgb(76, 172, 145),
            dual_use: Rgb(202, 194, 86),

            live: Rgb(97, 173, 228),
            bar: Rgb(72, 148, 201),

            dot_sep: Rgb(49, 45, 42),
            label: Rgb(162, 157, 153),
            dim: Rgb(138, 133, 129),
            very_dim: Rgb(92, 87, 84),
            path_name: Rgb(246, 241, 237),
            header_path: Rgb(200, 195, 191),
            warning: Rgb(174, 177, 100),

            hit: Rgb(253, 247, 243),
            voice: Rgb(97, 173, 228),
            mark: Rgb(240, 197, 81),
            note: Rgb(126, 121, 118),
            rule: Rgb(59, 55, 52),
            canvas: Rgb(23, 19, 16),
            rail_mix: 50,
            wash_mix: 14,
        }
    }

    const fn light() -> Self {
        Self {
            hostile: Rgb(203, 56, 13),
            suspicious: Rgb(182, 119, 3),
            benign: Rgb(32, 121, 99),
            dual_use: Rgb(133, 125, 11),

            live: Rgb(25, 110, 169),
            bar: Rgb(41, 122, 182),

            dot_sep: Rgb(214, 208, 203),
            label: Rgb(92, 87, 83),
            dim: Rgb(115, 109, 105),
            very_dim: Rgb(157, 151, 146),
            path_name: Rgb(35, 30, 27),
            header_path: Rgb(71, 65, 61),
            warning: Rgb(120, 121, 43),

            hit: Rgb(17, 12, 9),
            voice: Rgb(25, 110, 169),
            mark: Rgb(177, 112, 0),
            note: Rgb(109, 104, 99),
            rule: Rgb(201, 195, 190),
            canvas: Rgb(254, 249, 245),
            rail_mix: 55,
            wash_mix: 12,
        }
    }
}

impl Rgb {
    /// This colour mixed into `under`, keeping `percent` of this one.
    pub(crate) fn over(self, under: Self, percent: u8) -> Self {
        let mix = |top: u8, bottom: u8| {
            let (top, bottom, keep) = (
                u16::from(top),
                u16::from(bottom),
                u16::from(percent.min(100)),
            );
            u8::try_from((top * keep + bottom * (100 - keep)) / 100).unwrap_or(u8::MAX)
        };
        Self(
            mix(self.0, under.0),
            mix(self.1, under.1),
            mix(self.2, under.2),
        )
    }
}

/// The terminal's own theme, asked once and remembered: its answer, else
/// dark. Only ask on a terminal that answers; the query blocks on one that
/// does not.
pub fn detect_theme() -> Theme {
    static DETECTED: OnceLock<Theme> = OnceLock::new();
    *DETECTED.get_or_init(|| {
        // Terminal queries must only be attempted on a real TTY. Without one,
        // the read blocks indefinitely or the kernel sends SIGTTIN.
        if std::io::stderr().is_terminal()
            && let Ok(terminal_colorsaurus::ColorScheme::Light) =
                terminal_colorsaurus::color_scheme(terminal_colorsaurus::QueryOptions::default())
        {
            Theme::Light
        } else {
            Theme::Dark
        }
    })
}

/// The active theme's palette; see [`crate::settings::Settings::theme`].
pub(crate) fn palette() -> &'static Palette {
    static DARK: Palette = Palette::dark();
    static LIGHT: Palette = Palette::light();

    match crate::settings::current().theme.unwrap_or(Theme::Dark) {
        Theme::Dark => &DARK,
        Theme::Light => &LIGHT,
    }
}

#[cfg(test)]
thread_local! {
    /// Set by [`PlainOutput`]: this thread renders without colour.
    static PLAIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Renders on this thread without colour (and at a fixed 100-column card width)
/// while held, whatever the environment or controlling terminal says, so tests
/// assert on deterministic plain text even on a TTY or under `CLICOLOR_FORCE`.
/// Per thread, so parallel tests are untouched; dropping it restores the prior
/// setting.
#[cfg(test)]
pub(crate) struct PlainOutput(bool);

#[cfg(test)]
impl PlainOutput {
    pub(crate) fn new() -> Self {
        Self(PLAIN.replace(true))
    }
}

#[cfg(test)]
impl Drop for PlainOutput {
    fn drop(&mut self) {
        PLAIN.set(self.0);
    }
}

/// Column width for terminal cards: the controlling terminal's width, or a
/// fixed 100 columns under [`PlainOutput`] so card tests do not depend on the
/// runner's PTY dimensions.
pub(crate) fn card_width() -> usize {
    #[cfg(test)]
    if PLAIN.get() {
        return 100;
    }
    cleave::output::terminal_width()
}

/// Whether stdout, where results go, may carry ANSI colour. Decided as the
/// `colored` crate decides it, which is also how cleave paints the context it
/// renders: `CLICOLOR_FORCE` forces colour on, `NO_COLOR` forces it off, and
/// otherwise stdout must be a terminal and `CLICOLOR` not `0`.
pub(crate) fn color_enabled() -> bool {
    #[cfg(test)]
    if PLAIN.get() {
        return false;
    }
    colored::control::SHOULD_COLORIZE.should_colorize()
}

/// Paints text for one output stream: truecolor when that stream takes
/// colour, plain otherwise.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ink {
    color: bool,
}

impl Ink {
    /// For stdout, where result cards go.
    pub(crate) fn stdout() -> Self {
        Self {
            color: color_enabled(),
        }
    }

    /// For stderr, where progress, banners, warnings and summaries go: colour
    /// only when [`color_enabled`] allows it at all — `NO_COLOR` and
    /// `CLICOLOR=0` hold for both streams — and stderr is itself a terminal,
    /// so `atomscan … 2> log` writes no escapes into the log.
    pub(crate) fn stderr() -> Self {
        static TERMINAL: LazyLock<bool> = LazyLock::new(|| std::io::stderr().is_terminal());
        Self {
            color: color_enabled() && *TERMINAL,
        }
    }

    /// Never coloured: text for programs and LLMs.
    pub(crate) const fn plain() -> Self {
        Self { color: false }
    }

    /// `text` in truecolor foreground, or plain.
    pub(crate) fn fg(self, Rgb(r, g, b): Rgb, text: &str) -> String {
        if self.color {
            format!("\x1b[38;2;{r};{g};{b}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    /// `text` in bold truecolor foreground, or plain.
    pub(crate) fn fg_bold(self, Rgb(r, g, b): Rgb, text: &str) -> String {
        if self.color {
            format!("\x1b[1;38;2;{r};{g};{b}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    /// `text` in truecolor foreground on a truecolor background, or plain.
    pub(crate) fn fg_on(self, Rgb(r, g, b): Rgb, Rgb(br, bg, bb): Rgb, text: &str) -> String {
        if self.color {
            format!("\x1b[38;2;{r};{g};{b};48;2;{br};{bg};{bb}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
}

/// `text` in truecolor foreground for stdout, or plain when stdout takes no
/// colour.
pub(crate) fn fg(rgb: Rgb, text: &str) -> String {
    Ink::stdout().fg(rgb, text)
}

/// `text` in bold truecolor foreground for stdout, or plain when stdout takes
/// no colour.
pub(crate) fn fg_bold(rgb: Rgb, text: &str) -> String {
    Ink::stdout().fg_bold(rgb, text)
}

/// Rescale raw model probability for display.
///
/// `threshold` is the deciding cutoff (the value `raw` was compared against).
/// Below the cutoff is mapped into the bottom 50%, above it into the top 50%.
fn display_probability(raw: f32, threshold: f32) -> f32 {
    if raw <= threshold {
        // [0, threshold] → [0%, 50%]
        (raw / threshold.max(f32::EPSILON)) * 0.5
    } else {
        // [threshold, 1.0] → [50%, 100%]
        0.5 + ((raw - threshold) / (1.0 - threshold).max(f32::EPSILON)) * 0.5
    }
}

/// Level-derived confidence for DISPLAY, or `None` when the level carries no
/// confidence worth showing.
///
/// [`level_confidence`] maps [`Level::Clean`] — "cleared no calibrated level
/// at all" — onto `Some(0)`. That is a defensible wire value, but rendering it
/// prints ` BENIGN    0% `, which reads as *maximum* confidence in benign. The
/// model never said that. It said the sample cleared no calibrated level,
/// which is the same state as carrying no level marker: unknown, not certain.
/// A file just under a strict cutoff would otherwise read `BENIGN[0%]` above
/// cleave's own hostile finding for it. Returning `None` routes it through the
/// no-level path — the threshold-relative percentage — so the badge shows how
/// near the cutoff the sample sat.
///
/// Display-only by construction: the JSON `conf` field keeps calling
/// [`level_confidence`], so the machine-readable shape is unchanged.
fn display_confidence_for(level: Level, default_fpr: Option<u16>) -> Option<u8> {
    match level {
        Level::Clean => None,
        other => level_confidence_for(other, default_fpr),
    }
}

#[cfg(test)]
fn display_confidence(level: Level) -> Option<u8> {
    display_confidence_for(level, None)
}

/// Fixed per-class anchor color: red hostile, yellow suspicious, green benign.
/// The verdict stamp and card rules use this — the word names the verdict, so
/// the hue must match it exactly; confidence nuance lives in the percentage.
pub(crate) fn class_color(classification: Classification) -> Rgb {
    let p = palette();
    match classification {
        Classification::Hostile => p.hostile,
        Classification::Suspicious => p.suspicious,
        Classification::Benign => p.benign,
    }
}

/// A verdict's percentage, as every badge and branch prints it: the level's
/// calibrated confidence when it carries one, otherwise where the probability
/// sat relative to its cutoff. One scale everywhere, so a dependency's number
/// reads against the banner's.
fn verdict_percent_for(
    probability: f32,
    threshold: f32,
    level: Level,
    default_fpr: Option<u16>,
) -> String {
    display_confidence_for(level, default_fpr).map_or_else(
        || {
            format!(
                "{:.0}%",
                display_probability(probability, threshold) * 100.0
            )
        },
        |conf| format!("{conf}%"),
    )
}

#[cfg(test)]
fn verdict_percent(probability: f32, threshold: f32, level: Level) -> String {
    verdict_percent_for(probability, threshold, level, None)
}

/// Human-compact byte size for headers: `352B`, `5.4KB`, `1.2MB`. Empty for 0
/// so callers can skip the segment entirely.
pub(crate) fn human_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    match bytes {
        0 => String::new(),
        b if b >= GB => format!("{:.1}GB", b as f64 / GB as f64),
        b if b >= MB => format!("{:.1}MB", b as f64 / MB as f64),
        b if b >= KB => format!("{:.1}KB", b as f64 / KB as f64),
        b => format!("{b}B"),
    }
}

/// `label` with the home directory spelled `~`: the same path, a dozen
/// columns shorter on every card of a directory scan.
fn home_relative(label: &str) -> std::borrow::Cow<'_, str> {
    let home = dirs::home_dir();
    let home = home
        .as_deref()
        .and_then(std::path::Path::to_str)
        .unwrap_or_default()
        .trim_end_matches('/');
    match label.strip_prefix(home) {
        Some(rest) if !home.is_empty() && rest.starts_with('/') => format!("~{rest}").into(),
        _ => label.into(),
    }
}

/// Format a route-score list as `route=raw` tokens, using each route's raw
/// model output rather than the probability the verdict reports. Per-route
/// verdicts are intentionally omitted: blend-driven routes have no
/// individually-attributable classification (see `policy_route_class`).
fn format_route_scores(scores: &[RouteScore]) -> String {
    scores
        .iter()
        .map(|s| format!("{}={:.6}", s.model, s.raw))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Write the ML diagnostics behind a grade (`--extra`) beneath its card: the
/// level, each route's raw score and the routes skipped, the SHAP features
/// behind the top-level featurization, and the routing of the worst archive
/// members. Leads with the level: it is the only place the rung a benign
/// file fired on is legible.
///
/// Members carry route scores but no SHAP reasons (reasons exist only for the
/// top-level file); to attribute a member's hit, scan the extracted member
/// directly so it becomes the top-level file.
///
/// # Errors
/// Writing to `out` failed.
pub(crate) fn write_extra(out: &mut dyn std::io::Write, r: &ScanResult) -> std::io::Result<()> {
    /// SHAP features listed, by importance.
    const MAX_REASONS: usize = 12;
    /// Archive members listed, worst first.
    const MAX_MEMBERS: usize = 10;
    writeln!(out, "  level: {}", r.level)?;
    if !r.model_scores.is_empty() {
        writeln!(
            out,
            "  routes (raw): {}",
            format_route_scores(&r.model_scores)
        )?;
    }
    if !r.skipped_models.is_empty() {
        let skipped: Vec<String> = r
            .skipped_models
            .iter()
            .map(|s| format!("{}:{}", s.model, s.reason))
            .collect();
        writeln!(out, "  skipped: {}", skipped.join(" "))?;
    }
    if !r.reasons.is_empty() {
        writeln!(out, "  shap (top features by importance):")?;
        for reason in r.reasons.iter().take(MAX_REASONS) {
            writeln!(
                out,
                "    imp={:.4} val={:.4}  {}  [{}]",
                reason.importance, reason.value, reason.feature, reason.description,
            )?;
        }
    }
    // A view of the evaluation table; the table itself is complete.
    for ef in crate::engine::EmbeddedFile::top_offenders(&r.embedded_files, MAX_MEMBERS) {
        if !ef.model_scores.is_empty() {
            writeln!(
                out,
                "  embedded {} ({} {}): routes (raw) {}",
                tty_text(&ef.path),
                ef.file_type,
                ef.level,
                format_route_scores(&ef.model_scores),
            )?;
        }
    }
    Ok(())
}

/// A bloom-filter verdict that stands instead of analysis. Known-bad and
/// conflicted are flags, not short-circuits: they are scanned, and ride the
/// result as a [`BloomMark`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum BloomVerdict {
    /// Matched the known-good set — the scan was skipped.
    KnownGood,
    /// In neither set; left unscanned because the mode is `fast`.
    Unscanned,
}

/// The inline bloom provenance marker for a *scanned* file — the glyph plus its
/// label, anchored to the field that produced the match (the SHA-256 line for a
/// content match, the coordinate line for a PURL match) so the "why" is legible.
/// A file matched known-good yet still scanned (one the operator named)
/// carries the ✓ marker; unknown files carry none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BloomMark {
    /// Matched the known-good set but was scanned anyway (a file the operator
    /// named) — ✓.
    KnownGood,
    /// Matched the known-bad set — 🚩.
    KnownBad,
    /// Matched an outside threat-intelligence claim rather than a measurement
    /// of ours — 📡. Marked apart from [`Self::KnownBad`] because the two say
    /// different things: one is what we found, the other is what somebody else
    /// reported. Still scanned, exactly as known-bad is.
    Sighted,
    /// In both the good and bad sets — 🏴; treated as known-bad, still scanned.
    Conflicted,
}

impl BloomMark {
    /// The marker from a raw bloom decision. `None` for unknown — an unremarkable
    /// file that matched neither set carries no mark. Known-good maps to the ✓
    /// marker; callers that short-circuit a known-good simply never reach this
    /// with `Skip`.
    #[must_use]
    pub(crate) const fn from_decision(decision: crate::bloom_repo::Decision) -> Option<Self> {
        match decision {
            crate::bloom_repo::Decision::Skip => Some(Self::KnownGood),
            crate::bloom_repo::Decision::KnownBad => Some(Self::KnownBad),
            crate::bloom_repo::Decision::SightedHostile
            | crate::bloom_repo::Decision::SightedSuspicious => Some(Self::Sighted),
            crate::bloom_repo::Decision::Conflicted => Some(Self::Conflicted),
            crate::bloom_repo::Decision::Unknown | crate::bloom_repo::Decision::Unavailable => None,
        }
    }

    /// Whether this mark must bypass the terminal's ordinary classification
    /// filter. A known-good file that was rescanned and remained benign is still
    /// quiet; bad, sighted, and conflicted claims must be surfaced even when the
    /// model itself rates the bytes benign.
    pub(crate) const fn forces_terminal_display(self) -> bool {
        !matches!(self, Self::KnownGood)
    }

    /// Whether this mark convicts: our own corpus holds the bytes as bad
    /// (known-bad, or conflicted, which answers as known-bad). The filters
    /// are built from review labels, so a card shows it as it shows one.
    pub(crate) const fn is_known_bad(self) -> bool {
        matches!(self, Self::KnownBad | Self::Conflicted)
    }

    /// The machine token for the `--format tiny` verdict line.
    pub(crate) const fn tiny_str(self) -> &'static str {
        match self {
            Self::KnownGood => "known-good",
            Self::KnownBad => "known-bad",
            Self::Sighted => "sighted",
            Self::Conflicted => "conflicted",
        }
    }
}

/// Report a bloom decision as a real result, not a debug line: a decision on
/// the output stream in either JSON format, a themed one-liner on stderr
/// otherwise.
pub(crate) fn print_bloom_verdict(
    label: &str,
    verdict: BloomVerdict,
    format: OutputFormat,
) -> std::io::Result<()> {
    // Both JSON formats: a file with no analysis has no full result, only
    // its decision.
    if format.is_json() {
        let decision = crate::server::decision::V1Decision::filtered(
            label,
            matches!(verdict, BloomVerdict::KnownGood),
        );
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, &decision)?;
        return out.write_all(b"\n");
    }

    let p = palette();
    let ink = Ink::stderr();
    let (icon, name, reason) = match verdict {
        BloomVerdict::KnownGood => (
            ink.fg(p.benign, "\u{2713}"),
            ink.fg(p.benign, "known-good"),
            "skipping scan",
        ),
        BloomVerdict::Unscanned => (
            ink.fg(p.warning, "!"),
            ink.fg(p.very_dim, "unscanned"),
            "not in known sets (fast mode)",
        ),
    };
    writeln!(
        std::io::stderr().lock(),
        " {icon}  {name} {}  {}",
        ink.fg(p.very_dim, reason),
        ink.fg(p.header_path, &tty_text(label)),
    )
}

/// One artifact Atomdrift OpenHash judged, as it is written.
#[derive(Clone, Copy)]
pub(crate) struct Remote<'a> {
    /// The name it is shown under.
    pub(crate) label: &'a str,
    pub(crate) sha256: &'a str,
    pub(crate) purl: Option<&'a str>,
    pub(crate) verdict: &'a crate::corpus_precheck::Verdict,
    /// The verdict graded at this run's level.
    pub(crate) class: Classification,
    /// The file's bloom mark, which a known-bad file keeps.
    pub(crate) bloom_mark: Option<BloomMark>,
}

/// Write one artifact Atomdrift OpenHash judged, in place of a local
/// result.
///
/// Either JSON format gets a decision, as for an analysis, carrying what the
/// service said: the level, the digest it describes, when and by what it was
/// analyzed, and its strongest findings. The terminal gets the same card a
/// local analysis does. The LLM-facing formats get one line, naming a
/// review's label and the first finding.
///
/// # Errors
/// Writing to `out` failed.
pub(crate) fn write_remote_verdict(
    out: &mut impl std::io::Write,
    remote: Remote<'_>,
    format: OutputFormat,
) -> std::io::Result<()> {
    let Remote {
        label,
        sha256,
        purl,
        verdict,
        class,
        bloom_mark,
    } = remote;
    // Both JSON formats: a file with no analysis has no full result, only
    // its decision.
    if format.is_json() {
        let decision =
            crate::server::decision::V1Decision::adopted(Some(label), sha256, purl, verdict, class);
        serde_json::to_writer(&mut *out, &decision)?;
        return out.write_all(b"\n");
    }
    if format == OutputFormat::Terminal {
        return out.write_all(remote_card(remote).as_bytes());
    }
    let name = class.to_string();
    let p = palette();
    let (icon, color) = match class {
        Classification::Hostile => ("\u{2717}", p.hostile),
        Classification::Suspicious => ("!", p.warning),
        Classification::Benign => ("\u{2713}", p.benign),
    };
    let when = verdict
        .analyzed_at
        .as_deref()
        .and_then(|at| at.get(..10))
        .map(|day| format!(" \u{b7} analyzed {}", tty_text(day)))
        .unwrap_or_default();
    let why = verdict
        .findings
        .first()
        .map(|f| format!(" \u{b7} {}", tty_text(&f.id)))
        .unwrap_or_default();
    let mark = bloom_mark
        .map(|mark| format!(" \u{b7} {}", mark.tiny_str()))
        .unwrap_or_default();
    let reviewed = verdict
        .reviewed
        .map(|label| format!(" \u{b7} reviewed {}", label.as_str()))
        .unwrap_or_default();
    writeln!(
        out,
        " {}  {} {}  {}",
        fg(color, icon),
        fg(color, &name),
        fg(p.very_dim, &format!("OpenHash{when}{reviewed}{why}{mark}")),
        fg(p.header_path, &tty_text(label)),
    )
}

/// The terminal card for an OpenHash verdict, laid out as a local result's:
/// name, verdict and reason, SHA-256, then what the answer says fired and
/// what the artifact points at.
///
/// Nothing was analyzed here, so the card shows what the answer carries: a
/// rule has its lines when the service kept them and its name otherwise, and
/// the level alone gives the confidence.
fn remote_card(remote: Remote<'_>) -> String {
    let Remote {
        label,
        sha256,
        purl,
        verdict,
        class,
        bloom_mark,
    } = remote;
    let review = verdict.reviewed;
    // Nothing was analyzed here for a review to confirm or overrule, so it is
    // marked against the answer's own rules: lowered where they still hold a
    // cleared file above benign.
    let settled = review.map(|label| {
        if label == ReviewLabel::Good && class != Classification::Benign {
            Settled::Lowered
        } else {
            Settled::Confirmed
        }
    });
    let decision = crate::model::Decision {
        class,
        probability: 0.0,
        threshold: 1.0,
        level: verdict.fires_at,
    };
    let labelled_bad = bloom_mark.is_some_and(BloomMark::is_known_bad);
    let mut card = card::Card::new(
        card::Verdict::of_with_default(
            &decision,
            review,
            settled,
            labelled_bad,
            verdict.default_fpr,
        ),
        label,
    );
    // The answer says where each rule matched; a file this machine holds
    // also gives its format, claimed identity, signature, and matched lines
    // without running a full analysis.
    let local = crate::engine::LocalBytes::new(std::path::Path::new(label));
    let (file_type, local_identity) = local.artifact_facts(label);
    card.file_type = file_type;
    card.identity = local_identity
        .or_else(|| purl.filter(|purl| *purl != label).map(str::to_owned))
        .unwrap_or_default();
    card.sha256 = sha256.to_owned();
    card.size = std::fs::metadata(label)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map_or(0, |meta| meta.len());
    // What each thing it points at does is in OpenHash's answer for that thing.
    let known = crate::remote::referenced(&verdict.findings, card::MAX_NESTED);
    card.cite(&verdict.findings, &|finding| local.excerpt(finding), &known);
    for nested in &mut card.nested {
        if nested.relation == "file inside" {
            let (size, file_type, identity) = local.member_facts(&nested.name);
            if nested.size == 0 {
                nested.size = size;
            }
            if nested.file_type.is_empty() {
                nested.file_type = file_type;
            }
            if nested.identity.is_empty()
                && let Some(identity) = identity
            {
                nested.identity = identity;
            }
        }
    }
    if bloom_mark == Some(BloomMark::Sighted) {
        card.verdict.feeds.get_or_insert(0);
    }
    card.conclude(
        class,
        verdict.reason.as_deref(),
        settled.is_some() || labelled_bad,
    );
    card::render(&card, card_width())
}

/// The card of a file whose bytes this run already showed a card for, under
/// the name `first`: `card` down to its hash line, then a pointer to that
/// card where the reason and evidence would only repeat. `None` when `card`
/// has no line for `sha256`; it is then shown whole.
pub(crate) fn copy_card(card: &str, sha256: &str, first: &str) -> Option<String> {
    /// A top-level card's text column.
    const INDENT: usize = 5;
    let hash_line = card.lines().position(|line| {
        strip_ansi(line)
            .split_whitespace()
            .any(|word| word == sha256)
    })?;
    let mut out: String = card.split_inclusive('\n').take(hash_line + 1).collect();
    // The first name whole, never cut, so it can be copied.
    let _ = writeln!(
        out,
        "{}{}",
        " ".repeat(INDENT),
        fg(
            palette().note,
            &format!("same bytes as {}", tty_text(first))
        )
    );
    Some(out)
}

/// The line a process scan adds beneath a running binary's card: the PIDs
/// running it, the first few when there are many, and whether the binary has
/// since been deleted from disk.
pub(crate) fn terminal_pids_line(pids: &[u32], deleted: bool) -> String {
    /// More PIDs than this are summarised as a count.
    const MAX_LISTED: usize = 5;
    let listed = if pids.len() <= MAX_LISTED {
        pids.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        let shown = MAX_LISTED - 1;
        let first: Vec<String> = pids.iter().take(shown).map(u32::to_string).collect();
        format!("{} +{} more", first.join(", "), pids.len() - shown)
    };
    let p = palette();
    let deleted = if deleted {
        format!("  {}", fg_bold(p.hostile, "(deleted)"))
    } else {
        String::new()
    };
    format!("     {}{deleted}", fg(p.note, &format!("pids: {listed}")))
}

/// A rule's name in words, for a finding that arrived without its
/// description: `objectives/evasion/timing::masked-dispatch-loader` reads
/// `Masked dispatch loader`. An id that names no rule is shown as it is.
fn rule_name(id: &str) -> String {
    let Some((_, name)) = id.rsplit_once("::") else {
        return id.to_owned();
    };
    let mut words = name.replace(['-', '_'], " ");
    if let Some(first) = words.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    words
}

/// Print the scan's closing line, set off by a blank line above and below.
pub(crate) fn print_summary(summary: &ScanSummary) {
    eprintln!();
    eprintln!("  {}", summary_status_line(summary));
    eprintln!();
}

/// The one-line scan verdict without its indent or the blank lines
/// [`print_summary`] adds: what was scanned and how long it took, then a
/// count for each kind of result a reader has a card for. Shared with `ps`,
/// which overwrites its progress bar with this line. A scan that found
/// nothing says so in words.
#[must_use]
pub(crate) fn summary_status_line(summary: &ScanSummary) -> String {
    let p = palette();
    let ink = Ink::stderr();
    let elapsed = format_elapsed(summary.duration_ms);

    if summary.total_files == 0 {
        let msg = if summary.errors > 0 {
            format!(
                "no files scanned, {}",
                ink.fg(p.header_path, &format!("{} errors", summary.errors)),
            )
        } else {
            "no scannable files found".to_string()
        };
        return format!(
            "{}  {msg}  {}",
            ink.fg(p.warning, "!"),
            ink.fg(p.very_dim, &elapsed),
        );
    }

    let plural = |n: u32| if n == 1 { "" } else { "s" };
    let ScanSummary {
        total_files,
        hostile,
        suspicious,
        dual_use,
        errors,
        dependency_attention: crate::engine::DependencyAttention { flagged_candidates },
        ..
    } = *summary;
    let candidates = format!(
        "{flagged_candidates} flagged candidate{}",
        plural(flagged_candidates)
    );

    // A clean verdict leads the line whatever else the scan has to report. A
    // flagged dependency candidate swaps the ✓ for a warning mark but still
    // states the grade.
    if hostile == 0 && suspicious == 0 && dual_use == 0 && errors == 0 {
        let verdict = match total_files {
            1 => "1 file scanned, graded benign".to_string(),
            n => format!("{} files scanned, all graded benign", with_commas(n.into())),
        };
        if flagged_candidates == 0 {
            return format!(
                "{}  {verdict}  {}",
                ink.fg(p.benign, "\u{2713}"),
                ink.fg(p.very_dim, &elapsed),
            );
        }
        return format!(
            "{}  {verdict}  {}  {}  {}",
            ink.fg(p.warning, "!"),
            ink.fg(p.dot_sep, "\u{00b7}"),
            ink.fg(p.warning, &candidates),
            ink.fg(p.very_dim, &elapsed),
        );
    }

    let files = format!(
        "{} file{}",
        with_commas(total_files.into()),
        plural(total_files)
    );
    let mut parts = vec![ink.fg(p.dim, &files), ink.fg(p.dim, &elapsed)];
    for (n, color, text) in [
        (hostile, p.hostile, format!("{hostile} hostile")),
        (suspicious, p.suspicious, format!("{suspicious} suspicious")),
        (dual_use, p.dual_use, format!("{dual_use} dual-use")),
        (errors, p.header_path, format!("{errors} errors")),
        (flagged_candidates, p.warning, candidates),
    ] {
        if n > 0 {
            parts.push(ink.fg_bold(color, &text));
        }
    }
    parts.join(&ink.fg(p.very_dim, " \u{00b7} "))
}

/// Warn that a process scan skipped `count` processes it may not inspect.
pub(crate) fn print_permission_warning(count: u32) {
    let p = palette();
    let ink = Ink::stderr();
    eprintln!(
        " {}  {}\n",
        ink.fg(p.suspicious, "\u{26A0}"),
        ink.fg(
            p.header_path,
            &format!(
                "Skipping {count} processes due to insufficient permissions — re-run as root for full coverage"
            ),
        ),
    );
}

/// Print the scan banner shared by every scanning subcommand (`ps`, directory,
/// multi-path): the atom mark, version, the rule feed and revision in use, and
/// the two detection inventories already resident in memory. SHA-256/PURL Bloom entries stay distinct from executable
/// trait/composite/YARA rules instead of inflating a misleading "rules" total.
pub(crate) fn print_banner(counts: crate::engine::DetectionCounts) {
    let p = palette();
    let ink = Ink::stderr();
    eprintln!();
    eprintln!(
        " \u{269b}\u{fe0f} {} {}",
        ink.fg_bold(
            p.path_name,
            &format!(
                "Atomdrift Scan v{} [{}]",
                env!("CARGO_PKG_VERSION"),
                cleave::rules_label()
            )
        ),
        ink.fg(
            p.very_dim,
            &detection_inventory_text(counts.hashes_and_purls, counts.rules)
        ),
    );
}

pub(crate) fn detection_inventory_text(hashes_and_purls: Option<u64>, rules: u64) -> String {
    let rules = format!("· {} rules", with_commas(rules));
    match hashes_and_purls {
        Some(n) => format!("· {} hashes {rules}", with_commas(n)),
        None => rules,
    }
}

/// Format an integer with `,` thousands separators (e.g. `1093027` → `1,093,027`).
pub(crate) fn with_commas(n: u64) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, c) in digits.char_indices() {
        if i != 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn format_elapsed(ms: u64) -> String {
    let seconds = ms / 1000;
    match seconds {
        0 => format!("{ms}ms"),
        1..60 => format!("{:.1}s", ms as f64 / 1000.0),
        60..3600 => format!("{}m {:02}s", seconds / 60, seconds % 60),
        _ => format!("{}h {:02}m", seconds / 3600, seconds / 60 % 60),
    }
}

/// One detection source in `scan version`: a named rule family with its headline
/// metric, the content version that identifies it, and the upstream build time.
#[derive(Debug)]
pub struct SourceRow {
    /// Family name shown in the first column (`blooms`, `atomics`, …).
    pub label: &'static str,
    /// Headline tally — a rule count, formatted with thousands separators when
    /// [`Self::metric`] is `None`.
    pub count: u64,
    /// Pre-formatted metric that overrides `count` when set (e.g. ML models
    /// shown as `"64 x 229"` — model count by feature dimensionality).
    pub metric: Option<String>,
    /// Short content identity — `v1`, a commit, or empty when none applies.
    pub version: String,
    /// Upstream build time (Unix seconds), if known: when the source was
    /// *published*, not when it was fetched locally.
    pub epoch: Option<i64>,
}

/// Render `scan version`: which rules edition is in use and the split
/// signature/rule inventory, then one aligned row per detection source with
/// its count, version, and upstream age.
///
/// `edition` is already styled for the terminal (see
/// `cleave::traits_repo::Edition::styled`).
pub fn print_version(
    scan_version: &str,
    edition: &str,
    hashes_and_purls: u64,
    rules: u64,
    rows: &[SourceRow],
) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    let p = palette();
    let now = i64::try_from(crate::civil::now_secs()).unwrap_or(i64::MAX);

    writeln!(out)?;
    writeln!(
        out,
        " \u{269b}\u{fe0f} {} {} {edition} {}",
        fg_bold(p.path_name, &format!("Atomdrift Scan v{scan_version}")),
        fg(p.very_dim, "\u{00b7}"),
        fg(
            p.very_dim,
            &detection_inventory_text(Some(hashes_and_purls), rules)
        ),
    )?;
    writeln!(out)?;

    let metrics: Vec<String> = rows
        .iter()
        .map(|r| r.metric.clone().unwrap_or_else(|| with_commas(r.count)))
        .collect();
    let label_w = rows.iter().map(|r| r.label.len()).max().unwrap_or(0);
    let metric_w = metrics.iter().map(String::len).max().unwrap_or(0);
    let version_w = rows.iter().map(|r| r.version.len()).max().unwrap_or(0);

    for (r, metric) in rows.iter().zip(&metrics) {
        let (date, age, freshness) = match r.epoch {
            Some(e) => (fmt_date(e), fmt_age(now - e), freshness_color(now - e)),
            None => ("\u{2014}".to_string(), String::new(), p.very_dim),
        };
        writeln!(
            out,
            "   {}  {}  {}  {}  {}",
            fg(p.dim, &format!("{:<label_w$}", r.label)),
            fg(p.path_name, &format!("{metric:>metric_w$}")),
            fg(p.very_dim, &format!("{:<version_w$}", r.version)),
            fg(freshness, &format!("{date:<10}")),
            fg(freshness, &age),
        )?;
    }
    writeln!(out)
}

/// Format an upstream Unix timestamp as a UTC `YYYY-MM-DD` date.
fn fmt_date(epoch: i64) -> String {
    let (y, m, d) = crate::civil::from_days(epoch.div_euclid(SECS_PER_DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Render an age in seconds as a compact "just now / Nm / Nh / Nd ago" string.
fn fmt_age(secs: i64) -> String {
    let s = secs.max(0);
    if s < SECS_PER_MINUTE {
        "just now".to_string()
    } else if s < SECS_PER_HOUR {
        format!("{}m ago", s / SECS_PER_MINUTE)
    } else if s < SECS_PER_DAY {
        format!("{}h ago", s / SECS_PER_HOUR)
    } else {
        format!("{}d ago", s / SECS_PER_DAY)
    }
}

/// Staleness color for a source's age: green within 48h, yellow within a week,
/// red beyond. Reuses the classification palette so freshness reads the same way
/// a verdict does.
fn freshness_color(secs: i64) -> Rgb {
    const FRESH: i64 = 2 * SECS_PER_DAY;
    const CURRENT: i64 = 7 * SECS_PER_DAY;
    let p = palette();
    match secs.max(0) {
        age if age <= FRESH => p.benign,
        age if age <= CURRENT => p.suspicious,
        _ => p.hostile,
    }
}

#[cfg(test)]
mod tests;
