//! The terminal card: one artifact, its verdict, and the evidence for it.
//!
//! ```text
//!   ●  solana-vigil-v0.1.0.zip  Go module
//!      Hostile 99% · Embedded SSH backdoor and persistence
//!      241b96e3ec019b572f79bc248a4a3fc30cc6a859f254f9e8610a16d7e6114a37
//!
//!      internal/agent/agent.go
//!        53 │ "di9udWxsIHx8IHByaW50ZiAnJXNcbicgIiRLIiA+PiAiJEEvYXV0aG9y…
//!           │ → printf '%s\n' "$K" >> "$A/authorized_keys" 2>/dev/null
//!           ╰ Concealed SSH key installation
//!
//!      ○  pkg:golang/example.com/dep@v1.0.0
//!         Hostile 91% · No behaviour identified
//!         c1a3314a0f8707442ca5a3598729dc2b18c8f592c83eccdabb16f5aa505ed9d4
//! ```
//!
//! Read top-down: what the file is, what it is judged to be and why in one
//! sentence, the digest to search for, then the proof. Each rule sits beneath
//! the source lines it matched, under the file that holds them. A dependency
//! is a card of its own, one level in. Nothing here says how a verdict was
//! computed; the JSON formats carry that.

use std::collections::HashMap;
use std::fmt::Write as _;

use cleave::Criticality;
use unicode_width::UnicodeWidthStr;

use super::{
    Ink, Keep, Rgb, class_color, color_enabled, elide, fg, fg_bold, home_relative, palette,
    rule_name, tty_text, verdict_percent_for,
};
use crate::hopper::{Finding, ReviewLabel};
use crate::model::{Classification, Decision, Level};
use crate::remote::{INTEL_PREFIX, Settled, reference_kind};

/// Widest a card grows; a narrower terminal caps it sooner. Past this a line
/// of code is skimmed, not read.
pub(crate) const MAX_WIDTH: usize = 120;

/// Columns a top-level card keeps clear on its left.
const MARGIN: usize = 2;

/// Columns from a card's margin to its text: the dot and two spaces. A nested
/// card's margin is its parent's text column.
const DOT_WIDTH: usize = 3;

/// Most things a card nests; the rest are counted.
pub(crate) const MAX_NESTED: usize = 5;

/// The mark a verdict OpenHash lowered carries.
const LOWERED: &str = "\u{2193}";

/// The mark a labelled or confirmed verdict carries where a confidence would
/// be: ✓.
const CONFIRMED: &str = "\u{2713}";

/// What a card says the artifact is, and how sure.
#[derive(Debug, Clone)]
pub(crate) struct Verdict {
    /// `Hostile`, `Suspicious`, `Benign` or `Dual-use`; for a dependency
    /// nothing graded, the registry's word on it.
    pub(crate) word: &'static str,
    pub(crate) ink: Rgb,
    /// A confidence (`99%`), or what settled the verdict: ✓ labelled or
    /// confirmed, ↑ raised, ↓ lowered. Empty when nothing graded it.
    pub(crate) mark: String,
    /// Threat feeds citing the artifact; `Some(0)` when it is cited and the
    /// count is not known.
    pub(crate) feeds: Option<u32>,
}

impl Verdict {
    /// The verdict of an analysis. A `review` that ruled the artifact
    /// dual-use names it that; what `settled` the verdict takes the
    /// confidence's place, as does a label that holds the artifact bad
    /// (`labelled_bad`: a review's, or the known-malware list built from
    /// them).
    pub(crate) fn of(
        decision: &Decision,
        review: Option<ReviewLabel>,
        settled: Option<Settled>,
        labelled_bad: bool,
    ) -> Self {
        Self::of_with_default(decision, review, settled, labelled_bad, None)
    }

    pub(crate) fn of_with_default(
        decision: &Decision,
        review: Option<ReviewLabel>,
        settled: Option<Settled>,
        labelled_bad: bool,
        default_fpr: Option<u16>,
    ) -> Self {
        let (word, ink) = if review == Some(ReviewLabel::DualUse) {
            ("Dual-use", palette().dual_use)
        } else {
            let word = match decision.class {
                Classification::Hostile => "Hostile",
                Classification::Suspicious => "Suspicious",
                Classification::Benign => "Benign",
            };
            (word, class_color(decision.class))
        };
        let mark = match settled {
            Some(Settled::Raised) => "\u{2191}".to_owned(),
            Some(Settled::Lowered) => LOWERED.to_owned(),
            Some(Settled::Confirmed) => CONFIRMED.to_owned(),
            None if labelled_bad && decision.class > Classification::Benign => CONFIRMED.to_owned(),
            None => verdict_percent_for(
                decision.probability,
                decision.threshold,
                decision.level,
                default_fpr,
            ),
        };
        Self {
            word,
            ink,
            mark,
            feeds: None,
        }
    }

    /// A standing nothing graded: a registry's `Removed`, or `Unrated`.
    pub(crate) fn standing(word: &'static str) -> Self {
        Self {
            word,
            ink: palette().warning,
            mark: String::new(),
            feeds: None,
        }
    }
}

/// One source line a rule matched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Line {
    /// Its 1-based line number, in a text file.
    pub(crate) number: Option<u64>,
    /// Where it starts in the file, for bytes that have no lines: `text` is
    /// then a row of a hex dump.
    pub(crate) offset: Option<u64>,
    /// The line as written. Empty when only what it decodes to is known.
    pub(crate) text: String,
    /// What an encoded line decodes to, which is then what the rule matched.
    pub(crate) decoded: Option<String>,
    /// The column of the match, in characters, within `decoded` when there
    /// is one and `text` otherwise: a line too long to show is cut around it.
    pub(crate) focus: usize,
}

/// The same sixteen-byte evidence row for Scan and Drift.
pub(crate) fn hex_row(bytes: &[u8]) -> String {
    let row = bytes.get(..16).unwrap_or(bytes);
    let mut hex = String::new();
    for (index, byte) in row.iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            hex.push(' ');
        }
        let _ = write!(hex, "{byte:02x}");
    }
    let seen: String = row
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            }
        })
        .collect();
    format!("{hex:<35}  {seen}")
}

/// One rule that fired, beneath the lines it matched.
#[derive(Debug, Clone)]
pub(crate) struct Trait {
    pub(crate) lines: Vec<Line>,
    pub(crate) description: String,
    pub(crate) criticality: Criticality,
}

/// The rules that fired in one file of the artifact.
#[derive(Debug, Clone, Default)]
pub(crate) struct Evidence {
    /// The file's path inside the artifact; empty for the artifact itself.
    pub(crate) path: String,
    pub(crate) traits: Vec<Trait>,
}

/// One artifact as the terminal shows it.
#[derive(Debug, Clone)]
pub(crate) struct Card {
    pub(crate) verdict: Verdict,
    /// Nothing specific backs the verdict: a hollow dot, regular weight.
    pub(crate) weak: bool,
    /// The file, package or URL.
    pub(crate) name: String,
    /// What format the artifact is, in words (`Mach-O`, `ELF`, `VSIX`,
    /// `Python wheel`); empty when unknown or not a file.
    pub(crate) file_type: String,
    /// What it claims to be, or where it was declared; may be empty.
    pub(crate) identity: String,
    /// What it does, in a sentence; may be empty.
    pub(crate) sentence: String,
    /// Empty when the bytes were never seen.
    pub(crate) sha256: String,
    /// How many bytes it is; 0 when not known.
    pub(crate) size: u64,
    /// Facts about the artifact that are not findings: its registry
    /// standing, where its bytes were served from.
    pub(crate) notes: Vec<String>,
    pub(crate) evidence: Vec<Evidence>,
    /// What it depends on or holds that carries a verdict of its own.
    pub(crate) nested: Vec<Self>,
    /// What closes the card: what was left out.
    pub(crate) trailer: Vec<String>,
    /// What a nested card is to the one holding it (`dependency`,
    /// `download`); empty for an artifact that was scanned itself.
    pub(crate) relation: &'static str,
    /// What threat feeds say of the artifact, when they cite it.
    citation: String,
}

impl Card {
    /// A card with a verdict and a name, and nothing else yet.
    pub(crate) fn new(verdict: Verdict, name: impl Into<String>) -> Self {
        Self {
            verdict,
            weak: false,
            name: name.into(),
            file_type: String::new(),
            identity: String::new(),
            sentence: String::new(),
            sha256: String::new(),
            size: 0,
            notes: Vec::new(),
            evidence: Vec::new(),
            nested: Vec::new(),
            trailer: Vec::new(),
            relation: "",
            citation: String::new(),
        }
    }

    /// Add what an answer's findings say, each where a reader looks for it:
    /// a rule under the file it fired in, a hostile thing the artifact
    /// points at as a card of its own, and a threat-feed citation as the
    /// verdict's flag. A rule below suspicious is a hint, not evidence, and
    /// is left out, as is one this build cannot rank.
    ///
    /// An answer says where a rule matched, never what is there: `excerpt`
    /// reads that place from the artifact when this machine holds it. A
    /// place nothing could be read from is named instead (`agent.go:53`).
    /// Nor does it say what a thing it points at does: `known` is what
    /// OpenHash holds for each, by the digest or package the finding names
    /// ([`crate::remote::referenced`]).
    pub(crate) fn cite(
        &mut self,
        findings: &[Finding],
        excerpt: &dyn Fn(&Finding) -> Option<Line>,
        known: &HashMap<String, crate::corpus_precheck::Verdict>,
    ) {
        for finding in findings {
            let described = finding.desc.as_deref().map(str::trim).unwrap_or_default();
            if let Some(kind) = reference_kind(&finding.id) {
                self.nested.push(reference(kind, finding, known));
            } else if finding.id.starts_with(INTEL_PREFIX) {
                let feeds = finding.feeds.unwrap_or(0);
                self.verdict.feeds = Some(self.verdict.feeds.map_or(feeds, |n| n.max(feeds)));
                if self.citation.is_empty() {
                    described.clone_into(&mut self.citation);
                }
            } else if let Some(criticality) = crate::engine::crit_from_rank(finding.crit)
                .filter(|criticality| *criticality >= Criticality::Suspicious)
            {
                let read = excerpt(finding);
                let file = finding
                    .file
                    .as_deref()
                    .unwrap_or_default()
                    .replace(cleave::types::ARCHIVE_DELIMITER, "/");
                let path = match finding.line.filter(|_| read.is_none()) {
                    Some(line) if file.is_empty() => format!("line {line}"),
                    Some(line) => format!("{file}:{line}"),
                    None => file,
                };
                let mut found = Trait {
                    lines: read.into_iter().collect(),
                    description: if described.is_empty() {
                        rule_name(&finding.id)
                    } else {
                        described.to_owned()
                    },
                    criticality,
                };
                match self.evidence.iter_mut().find(|e| e.path == path) {
                    Some(evidence) => {
                        // A line shows the first rule that matched it, and a
                        // place named without its line is one place: a rule
                        // with nowhere new to point adds nothing to read.
                        let shown = |line: &Line| {
                            let mut lines = evidence.traits.iter().flat_map(|t| &t.lines);
                            lines.any(|l| (l.number, l.offset) == (line.number, line.offset))
                        };
                        let placed = !found.lines.is_empty() || finding.line.is_some();
                        found.lines.retain(|line| !shown(line));
                        if placed && found.lines.is_empty() {
                            continue;
                        }
                        evidence.traits.push(found);
                    }
                    None => self.evidence.push(Evidence {
                        path,
                        traits: vec![found],
                    }),
                }
            }
        }
    }

    /// Settle what the card leads with and how much weight it carries, once
    /// its evidence is attached. The sentence is what was `said` of the
    /// artifact when that explains its verdict, and otherwise the strongest
    /// thing shown: a rule, a citation, what it depends on. A benign verdict
    /// leads with nothing that argues against it. A suspicious or hostile
    /// one that nothing shown explains, and that nobody else `vouched` for,
    /// is weak and says so.
    pub(crate) fn conclude(&mut self, class: Classification, said: Option<&str>, vouched: bool) {
        // Beside a hostile rule, a lesser one adds nothing a reader acts on.
        let hostile = |t: &Trait| t.criticality >= Criticality::Hostile;
        if self.evidence.iter().flat_map(|e| &e.traits).any(hostile) {
            for evidence in &mut self.evidence {
                evidence.traits.retain(hostile);
            }
            self.evidence.retain(|e| !e.traits.is_empty());
        }
        let said = said.map(str::trim).filter(|said| !said.is_empty());
        let grave = class > Classification::Benign;
        self.weak = grave
            && !vouched
            && said.is_none()
            && !self.has_traits()
            && self.verdict.feeds.is_none()
            && self.nested.iter().all(|nested| nested.weak);
        self.sentence = if let Some(said) = said {
            said.to_owned()
        } else if !grave {
            String::new()
        } else if let Some(rule) = self.lead() {
            rule
        } else if !self.citation.is_empty() {
            self.citation.clone()
        } else if let Some(nested) = self.nested.first() {
            format!("{} {}", nested.verdict.word, nested.relation)
        } else if !self.weak {
            String::new()
        } else if self.relation.is_empty() {
            "Resembles malware; no behaviour identified".to_owned()
        } else {
            "No behaviour identified".to_owned()
        };
    }

    /// The first rule shown, in its own words. One with no file or line to
    /// place it is the whole of what it says, so it leaves the evidence
    /// rather than be said a second time beneath the sentence.
    fn lead(&mut self) -> Option<String> {
        let at = self.evidence.iter().position(|e| !e.traits.is_empty())?;
        let evidence = self.evidence.get_mut(at)?;
        let rule = evidence.traits.first()?;
        if !evidence.path.is_empty() || !rule.lines.is_empty() {
            return Some(rule.description.clone());
        }
        let rule = evidence.traits.remove(0).description;
        if evidence.traits.is_empty() {
            self.evidence.remove(at);
        }
        Some(rule)
    }

    /// Whether a rule that fired is shown on the card itself.
    pub(crate) fn has_traits(&self) -> bool {
        self.evidence.iter().any(|e| !e.traits.is_empty())
    }
}

/// The card of something hostile an artifact points at or holds, from the
/// finding that names it and what OpenHash holds for it in `known`: named by
/// its package, URL or digest (read out of the finding's sentence when no
/// field carries one), at its level, and saying what it does in the words of
/// its own analysis. An analysis that named nothing says so; with nothing
/// known of it, it says nothing, since what it does is held elsewhere, not
/// unidentified.
fn reference(
    kind: &str,
    finding: &Finding,
    known: &HashMap<String, crate::corpus_precheck::Verdict>,
) -> Card {
    let p = palette();
    let described = finding.desc.as_deref().unwrap_or_default();
    let digest = finding.digest();
    let inside = finding
        .file
        .as_deref()
        .map(|file| file.replace(cleave::types::ARCHIVE_DELIMITER, "/"));
    let name = [
        finding.locator(),
        inside.as_deref(),
        digest,
        Some(described),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|name| !name.is_empty())
    .unwrap_or(&finding.id);
    let held = digest
        .and_then(|digest| known.get(&digest.to_ascii_lowercase()))
        .or_else(|| finding.locator().and_then(|locator| known.get(locator)));
    // Its own account: what its analysis said of it, else its strongest rule.
    let account = held.and_then(|verdict| {
        let said = verdict.reason.as_deref().map(str::trim);
        said.filter(|said| !said.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                let rule = verdict
                    .findings
                    .iter()
                    .filter(|f| !f.id.starts_with(INTEL_PREFIX))
                    .max_by_key(|f| f.crit)?;
                let desc = rule.desc.as_deref().map(str::trim).unwrap_or_default();
                Some(if desc.is_empty() {
                    rule_name(&rule.id)
                } else {
                    desc.to_owned()
                })
            })
    });
    let level = match finding.fires_at {
        Level::Manual => held.map_or(Level::Manual, |verdict| verdict.fires_at),
        level => level,
    };
    let verdict = Verdict {
        word: "Hostile",
        ink: p.hostile,
        mark: match level {
            Level::Manual => String::new(),
            level => verdict_percent_for(0.0, 1.0, level, held.and_then(|v| v.default_fpr)),
        },
        feeds: finding.feeds,
    };
    let mut card = Card::new(verdict, name);
    card.relation = match kind {
        "dep" | "dependency" => "dependency",
        "cmd" | "command" => "install command",
        "url" | "url_fetch" => "download",
        "member" => "file inside",
        _ => "reference",
    };
    // The digest names the card when nothing else does; it is not repeated.
    if let Some(digest) = digest.filter(|digest| *digest != name) {
        digest.clone_into(&mut card.sha256);
    }
    card.conclude(
        Classification::Hostile,
        account.as_deref(),
        finding.feeds.is_some(),
    );
    if held.is_none() {
        card.sentence.clear();
    }
    card
}

/// `card` as terminal text fitted to `width` columns: led by the blank line
/// that sets it off from what came before, ended by a newline. Everything a
/// sample supplied is escaped ([`tty_text`]) before it is measured or
/// printed.
///
/// In colour, a rail runs down the card's first column in its verdict's
/// colour, mixed into the background: a card reads as one block, and its
/// verdict shows wherever it is scrolled to.
pub(crate) fn render(card: &Card, width: usize) -> String {
    let mut body = String::new();
    write_card(&mut body, card, MARGIN, width.min(MAX_WIDTH));
    frame(&body, card.verdict.ink)
}

/// Shared leading space and verdict rail for Scan and Drift.
pub(crate) fn frame(body: &str, color: Rgb) -> String {
    let mut out = String::from("\n");
    if !color_enabled() {
        out.push_str(body);
        return out;
    }
    let p = palette();
    let rail = fg(color.over(p.canvas, p.rail_mix), "\u{258f}");
    for line in body.lines() {
        let _ = writeln!(out, "{rail}{}", line.strip_prefix(' ').unwrap_or(line));
    }
    out
}

fn write_card(out: &mut String, card: &Card, margin: usize, width: usize) {
    let p = palette();
    let pad = " ".repeat(margin + DOT_WIDTH);
    let room = width.saturating_sub(margin + DOT_WIDTH);
    let verdict = &card.verdict;

    let dot = if card.weak { "\u{25cb}" } else { "\u{25cf}" };
    let (named, identity) = title(&card.name, &card.file_type, &card.identity, room);
    let _ = writeln!(
        out,
        "{}{}  {named}",
        " ".repeat(margin),
        fg_bold(verdict.ink, dot),
    );
    if let Some(identity) = identity {
        let _ = writeln!(out, "{pad}{identity}");
    }

    // One mark: the strongest reason the verdict stands. A label, then a
    // verdict OpenHash lowered, then threat feeds, then a raise or the
    // confidence.
    let mark = match verdict.feeds {
        Some(_) if verdict.mark == CONFIRMED || verdict.mark == LOWERED => verdict.mark.clone(),
        Some(0) => "\u{2691}".to_owned(),
        Some(feeds) => format!("\u{2691}{feeds}"),
        None => verdict.mark.clone(),
    };
    // The word in the verdict's colour; the mark in its own, being what
    // settled the verdict rather than the verdict.
    let paint = |ink: Rgb, text: &str| {
        if card.weak {
            fg(ink, text)
        } else {
            fg_bold(ink, text)
        }
    };
    let mut head = verdict.word.to_owned();
    let mut judged = paint(verdict.ink, verdict.word);
    if !mark.is_empty() {
        let _ = write!(head, " {mark}");
        let _ = write!(judged, " {}", paint(p.mark, &mark));
    }
    let sentence = tty_text(card.sentence.trim());
    if sentence.is_empty() {
        let _ = writeln!(out, "{pad}{judged}");
    } else {
        let left = room.saturating_sub(head.width() + 3);
        let _ = writeln!(
            out,
            "{pad}{judged}{}{}",
            fg(p.very_dim, " \u{b7} "),
            fg(p.voice, &elide(&sentence, left, Keep::Head)),
        );
    }

    // The bytes' own facts on one quiet line: the digest, then their size
    // when the line has room for it.
    if !card.sha256.is_empty() {
        let mut facts = digest(&card.sha256);
        let size = size(card.size);
        if !size.is_empty() && card.sha256.width() + 3 + size.width() <= room {
            let _ = write!(facts, "{}{}", fg(p.very_dim, " \u{b7} "), fg(p.dim, &size));
        }
        let _ = writeln!(out, "{pad}{facts}");
    }
    for note in &card.notes {
        let _ = writeln!(
            out,
            "{pad}{}",
            fg(p.note, &elide(&tty_text(note), room, Keep::Head))
        );
    }

    for evidence in &card.evidence {
        out.push('\n');
        write_evidence(out, evidence, verdict.ink, &pad, room);
    }
    for nested in &card.nested {
        out.push('\n');
        write_card(out, nested, margin + DOT_WIDTH, width);
    }
    if !card.trailer.is_empty() {
        out.push('\n');
    }
    for line in &card.trailer {
        let _ = writeln!(
            out,
            "{pad}{}",
            fg(p.note, &elide(&tty_text(line), room, Keep::Head))
        );
    }
}

/// The card's first line after its dot: the name, bright and whole, then
/// its format and what it claims to be when those fit beside it. The name
/// is never cut, however wide, because it is copied to be pasted: a terminal
/// wraps it rather than lose a folder. On a terminal it is spelled from `~`;
/// piped output keeps the real path for scripts.
///
/// Format and identity with no room beside the name are too important to
/// drop: they are returned together to stand on their own line beneath.
fn title(name: &str, file_type: &str, identity: &str, room: usize) -> (String, Option<String>) {
    let p = palette();
    let name = if color_enabled() {
        tty_text(&home_relative(name)).into_owned()
    } else {
        tty_text(name).into_owned()
    };
    let file_type = tty_text(file_type.trim());
    let identity = tty_text(identity.trim());
    let mut out = fg_bold(p.path_name, &name);
    let has_type = !file_type.is_empty();
    let meta = match (has_type, identity.is_empty()) {
        (false, true) => return (out, None),
        (true, true) => file_type.into_owned(),
        (false, false) => identity.into_owned(),
        (true, false) => format!("{file_type} \u{b7} {identity}"),
    };
    let style = |text: &str| {
        if has_type {
            quiet_typed(text)
        } else {
            quiet(text)
        }
    };
    // Beside the name only whole: a signer cut short says less than one on a
    // line of its own.
    if name.width() + 2 + meta.width() <= room {
        let _ = write!(out, "  {}", style(&meta));
        return (out, None);
    }
    (out, Some(style(&elide(&meta, room, Keep::Head))))
}

/// A line of facts in the card's quiet tone, its ` · ` separators fainter
/// still, as the digest line draws them.
fn quiet(text: &str) -> String {
    let p = palette();
    text.split(" \u{b7} ")
        .map(|part| fg(p.dim, part))
        .collect::<Vec<_>>()
        .join(&fg(p.very_dim, " \u{b7} "))
}

/// A line of facts led by the artifact's format: the type one step crisper
/// than the identity claims beside it, its ` · ` separators fainter still.
fn quiet_typed(text: &str) -> String {
    let p = palette();
    let mut parts = text.split(" \u{b7} ");
    let first = parts.next().unwrap_or_default();
    let mut out = fg(p.label, first);
    for part in parts {
        let _ = write!(out, "{}{}", fg(p.very_dim, " \u{b7} "), fg(p.dim, part));
    }
    out
}

/// A byte size as a person says it: `352 B`, `5.4 KB`, `513 KB`, `44 MB`.
/// A decimal only while it says something, under 10 of a unit. Empty for 0,
/// a size not known. (Live progress keeps [`super::human_size`], whose fixed
/// precision holds a bar's width steady.)
fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    match bytes {
        0 => String::new(),
        1..1024 => format!("{bytes} B"),
        _ => {
            let mut size = bytes as f64 / 1024.0;
            let mut unit = 0;
            while size >= 1023.5 && unit + 1 < UNITS.len() {
                size /= 1024.0;
                unit += 1;
            }
            let digits = usize::from(size < 9.95);
            format!("{size:.digits$} {}", UNITS[unit])
        }
    }
}

/// The SHA-256, quiet, and on a terminal a link to what is known of it:
/// the one thing on a card that is safe to click.
fn digest(sha256: &str) -> String {
    let shown = fg(palette().dim, &tty_text(sha256));
    let hex = sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if hex && color_enabled() {
        format!("\x1b]8;;https://sha256.is/{sha256}\x1b\\{shown}\x1b]8;;\x1b\\")
    } else {
        shown
    }
}

/// The files and rules behind a verdict drawn in `ink`: each matched line
/// sits on a faint wash of that colour, in the brightest ink, so the eye
/// finds the evidence before it reads anything.
fn write_evidence(out: &mut String, evidence: &Evidence, ink: Rgb, pad: &str, room: usize) {
    let p = palette();
    let wash = ink.over(p.canvas, p.wash_mix);
    let matched = |text: &str| Ink::stdout().fg_on(p.hit, wash, text);
    let gutter = |number: &str| format!("{} {}", fg(p.very_dim, number), fg(p.rule, "\u{2502}"));
    if !evidence.path.is_empty() {
        // A file inside the artifact heads its lines in one quiet tone:
        // below the card's own name, above the code. Whole, like the name,
        // so it can be copied.
        let _ = writeln!(out, "{pad}{}", fg(p.header_path, &tty_text(&evidence.path)));
    }
    // Where a line sits: its number, or for bytes their offset.
    let place = |line: &Line| match (line.number, line.offset) {
        (Some(number), _) => number.to_string(),
        (None, Some(offset)) => format!("{offset:#x}"),
        (None, None) => String::new(),
    };
    // The gutter holds the longest of them, four columns at least, so the
    // code of every rule in the file starts on one column.
    let digits = evidence
        .traits
        .iter()
        .flat_map(|t| &t.lines)
        .map(|line| place(line).len())
        .fold(4, usize::max);
    // The number, a space, the rule, a space.
    let code_room = room.saturating_sub(digits + 3);
    let blank = " ".repeat(digits);
    let any_lines = evidence.traits.iter().any(|t| !t.lines.is_empty());
    for found in &evidence.traits {
        let description = tty_text(found.description.trim());
        let (rule_ink, bold) = p.trait_style(found.criticality);
        let paint = |text: &str| {
            if bold {
                fg_bold(rule_ink, text)
            } else {
                fg(rule_ink, text)
            }
        };
        // With no line to show anywhere in the file, a rule hangs off the
        // file itself; otherwise every rule hangs in the gutter.
        if !any_lines {
            let _ = writeln!(
                out,
                "{pad}{} {}",
                fg(rule_ink, "\u{2570}"),
                paint(&elide(&description, room.saturating_sub(2), Keep::Head)),
            );
            continue;
        }
        for line in &found.lines {
            let decoded = line.decoded.as_deref().map(tty_text);
            if !line.text.is_empty() {
                let number = place(line);
                // An encoded line is context for what it decodes to.
                let shown = match decoded {
                    Some(_) => fg(p.dim, &excerpt(&tty_text(&line.text), 0, code_room)),
                    None => matched(&excerpt(&tty_text(&line.text), line.focus, code_room)),
                };
                let _ = writeln!(
                    out,
                    "{pad}{} {shown}",
                    gutter(&format!("{number:>digits$}")),
                );
            }
            if let Some(decoded) = decoded {
                let _ = writeln!(
                    out,
                    "{pad}{} {} {}",
                    gutter(&blank),
                    fg(p.very_dim, "\u{2192}"),
                    matched(&excerpt(&decoded, line.focus, code_room.saturating_sub(2))),
                );
            }
        }
        let _ = writeln!(
            out,
            "{pad}{blank} {} {}",
            fg(rule_ink, "\u{2570}"),
            paint(&elide(&description, code_room, Keep::Head)),
        );
    }
}

/// `text` cut to `width` columns around its `focus` column: whole when it
/// fits, from its start when the match is near it, and otherwise from a
/// third of a row before the match, so what leads into it is still read.
fn excerpt(text: &str, focus: usize, width: usize) -> String {
    let lead = width / 3;
    if text.width() <= width || focus <= lead {
        return elide(text, width, Keep::Head);
    }
    let tail: String = text.chars().skip(focus - lead).collect();
    format!(
        "\u{2026}{}",
        elide(&tail, width.saturating_sub(1), Keep::Head)
    )
}

#[cfg(test)]
mod tests {
    use super::super::{PlainOutput, strip_ansi};
    use super::*;
    use crate::model::Level;

    fn hostile() -> Verdict {
        let decision = Decision {
            class: Classification::Hostile,
            probability: 0.99,
            threshold: 0.65,
            level: Level::At(0),
        };
        Verdict::of(&decision, None, None, false)
    }

    fn line(number: u64, text: &str) -> Line {
        Line {
            number: Some(number),
            text: text.to_owned(),
            ..Line::default()
        }
    }

    /// The whole shape at once: heading, proof under its file with each rule
    /// beneath its lines, a nested dependency, and the closing note.
    #[test]
    fn a_card_reads_top_down() {
        let _plain = PlainOutput::new();
        let mut card = Card::new(hostile(), "vigil.zip");
        card.identity = "Go module".into();
        card.sentence = "Embedded SSH backdoor".into();
        card.sha256 = "ab".repeat(32);
        card.evidence = vec![Evidence {
            path: "internal/agent/run.go".into(),
            traits: vec![
                Trait {
                    lines: vec![line(14, "if os.Geteuid() != 0 {")],
                    description: "Root-only drop".into(),
                    criticality: Criticality::Hostile,
                },
                Trait {
                    lines: vec![Line {
                        number: Some(53),
                        text: "\"di9udWxs\" +".into(),
                        decoded: Some("printf >> authorized_keys".into()),
                        ..Line::default()
                    }],
                    description: "Concealed key install".into(),
                    criticality: Criticality::Suspicious,
                },
            ],
        }];
        let mut dependency = Card::new(hostile(), "pkg:pypi/evil@1.0.0");
        dependency.weak = true;
        dependency.sentence = "No behaviour identified".into();
        dependency.sha256 = "cd".repeat(32);
        card.nested = vec![dependency];
        card.trailer = vec!["1 more flagged dependency".into()];

        let expected = format!(
            "
  \u{25cf}  vigil.zip  Go module
     Hostile 99% \u{b7} Embedded SSH backdoor
     {root}

     internal/agent/run.go
       14 \u{2502} if os.Geteuid() != 0 {{
          \u{2570} Root-only drop
       53 \u{2502} \"di9udWxs\" +
          \u{2502} \u{2192} printf >> authorized_keys
          \u{2570} Concealed key install

     \u{25cb}  pkg:pypi/evil@1.0.0
        Hostile 99% \u{b7} No behaviour identified
        {dependency}

     1 more flagged dependency
",
            root = "ab".repeat(32),
            dependency = "cd".repeat(32),
        );
        assert_eq!(render(&card, 80), expected);
    }

    /// No line passes the width it was fitted to, whatever the sample put in
    /// its name, its code or its rule.
    #[test]
    fn every_line_fits_the_width() {
        let long = "x".repeat(400);
        let mut card = Card::new(hostile(), format!("/tmp/{long}.zip"));
        card.identity = long.clone();
        card.sentence = long.clone();
        card.sha256 = "ab".repeat(32);
        card.size = u64::MAX;
        card.notes = vec![long.clone()];
        card.evidence = vec![Evidence {
            path: format!("a/{long}.js"),
            traits: vec![Trait {
                lines: vec![Line {
                    number: Some(123_456),
                    text: long.clone(),
                    decoded: Some(long.clone()),
                    focus: 300,
                    offset: None,
                }],
                description: long.clone(),
                criticality: Criticality::Hostile,
            }],
        }];
        card.nested = vec![card.clone()];
        card.trailer = vec![long];
        for width in [80, 100, 200] {
            for row in strip_ansi(&render(&card, width)).lines() {
                // Paths are never cut; every other row is.
                if row.contains("/tmp/") || row.contains("a/x") {
                    continue;
                }
                assert!(row.width() <= width.min(MAX_WIDTH), "{width}: {row}");
            }
        }
    }

    /// A path is copied to be pasted, so the card never cuts one: the name
    /// and the file its lines come from stay whole however narrow the
    /// terminal, and the identity moves to its own line instead.
    #[test]
    fn paths_are_never_cut() {
        let _plain = PlainOutput::new();
        let name = "/Applications/Shure/MOTIV Mix/MOTIV Mix.app/Contents/Resources/phoenix-server/config/FD.dat";
        let member = "Contents/Resources/phoenix-server/node_modules/some-package/lib/index.js";
        let mut card = Card::new(hostile(), name);
        card.identity = "FD.dat \u{b7} unsigned".into();
        card.evidence = vec![Evidence {
            path: member.into(),
            traits: vec![],
        }];
        let shown = render(&card, 60);
        assert!(shown.contains(&format!("\u{25cf}  {name}\n")), "{shown}");
        assert!(shown.contains(&format!("{member}\n")), "{shown}");
        assert!(shown.contains("     FD.dat \u{b7} unsigned\n"), "{shown}");
        assert!(!shown.contains('\u{2026}'), "{shown}");
    }

    /// An identity with no room beside a long name stands whole on a line of
    /// its own beneath it, before the verdict, rather than being cut short.
    #[test]
    fn an_identity_too_long_for_the_title_line_gets_its_own() {
        let _plain = PlainOutput::new();
        let mut card = Card::new(
            hostile(),
            "/Applications/Additions/Signal.app/Contents/MacOS/Signal",
        );
        card.identity = "signal-desktop \u{b7} signed by Signal Messenger, LLC".into();
        let shown = render(&card, 80);
        let lines: Vec<&str> = shown.lines().collect();
        assert_eq!(
            lines[1],
            "  \u{25cf}  /Applications/Additions/Signal.app/Contents/MacOS/Signal"
        );
        assert_eq!(
            lines[2],
            "     signal-desktop \u{b7} signed by Signal Messenger, LLC"
        );
        assert!(lines[3].starts_with("     Hostile 99%"), "{shown}");

        card.name = "/bin/ls".into();
        card.identity = "ls 487.60.2 \u{b7} signed by Apple Inc.".into();
        let shown = render(&card, 80);
        assert!(
            shown.contains(
                "\u{25cf}  /bin/ls  ls 487.60.2 \u{b7} signed by Apple Inc.\n     Hostile"
            ),
            "{shown}"
        );
    }

    /// Format leads identity beside the name, and moves with it onto its own
    /// line beneath when the two together would crowd the path.
    #[test]
    fn file_type_leads_identity_and_wraps_with_it() {
        let _plain = PlainOutput::new();
        let mut card = Card::new(hostile(), "~/Downloads/Installer");
        card.file_type = "Mach-O".into();
        card.identity = "com.foxveil.Installer \u{b7} ad-hoc signed".into();
        let wide = render(&card, 100);
        assert!(
            wide.contains(
                "\u{25cf}  ~/Downloads/Installer  Mach-O \u{b7} com.foxveil.Installer \u{b7} ad-hoc signed\n"
            ),
            "{wide}"
        );
        let narrow = render(&card, 55);
        assert!(
            narrow.contains(
                "\u{25cf}  ~/Downloads/Installer\n     Mach-O \u{b7} com.foxveil.Installer \u{b7} ad-hoc signed\n"
            ),
            "{narrow}"
        );

        // Format alone, with no identity claims.
        card.identity.clear();
        let bare = render(&card, 80);
        assert!(
            bare.contains("\u{25cf}  ~/Downloads/Installer  Mach-O\n"),
            "{bare}"
        );
    }

    /// A size reads as a person says it, with a decimal only while it says
    /// something.
    #[test]
    fn a_size_reads_as_a_person_says_it() {
        for (bytes, said) in [
            (0, ""),
            (352, "352 B"),
            (5 * 1024 + 400, "5.4 KB"),
            (525_722, "513 KB"),
            (1_048_000, "1023 KB"),
            (1_048_575, "1.0 MB"),
            (14_050_000, "13 MB"),
            (3 << 40, "3.0 TB"),
        ] {
            assert_eq!(size(bytes), said, "{bytes}");
        }
    }

    /// The size follows the digest on its quiet line, and is left out where
    /// the line has no room for it rather than wrapping the digest.
    #[test]
    fn the_digest_line_carries_the_size_where_it_fits() {
        let _plain = PlainOutput::new();
        let mut card = Card::new(hostile(), "fsevents-1.0.6.tgz");
        card.sha256 = "b7".repeat(32);
        card.size = 1_153_434;
        let digest = "b7".repeat(32);
        assert!(
            render(&card, 80).contains(&format!("\n     {digest} \u{b7} 1.1 MB\n")),
            "{}",
            render(&card, 80)
        );
        assert!(render(&card, 72).contains(&format!("\n     {digest}\n")));
        card.size = 0;
        assert!(render(&card, 80).contains(&format!("\n     {digest}\n")));
    }

    /// A rail and a wash are a verdict's colour mixed into the background.
    #[test]
    fn a_colour_mixes_into_another_by_the_share_it_keeps() {
        let (red, black) = (Rgb(240, 90, 50), Rgb(20, 20, 20));
        let Rgb(r, g, b) = red.over(black, 50);
        assert_eq!((r, g, b), (130, 55, 35));
        let Rgb(r, g, b) = red.over(black, 100);
        assert_eq!((r, g, b), (240, 90, 50));
        let Rgb(r, g, b) = red.over(black, 0);
        assert_eq!((r, g, b), (20, 20, 20));
    }

    /// A long line is cut around the match, not from its start: minified
    /// code is one line, and the match is rarely in its first columns.
    #[test]
    fn a_long_line_is_cut_around_the_match() {
        let text = format!("{}eval(payload){}", "a".repeat(200), "b".repeat(200));
        let cut = excerpt(&text, 200, 60);
        assert!(cut.starts_with('\u{2026}') && cut.ends_with('\u{2026}'));
        assert!(cut.contains("eval(payload)"), "{cut}");
        assert_eq!(cut.width(), 60);
        assert_eq!(excerpt("short", 3, 60), "short");
        assert!(excerpt(&text, 5, 60).starts_with("aaaa"));
    }

    /// A sample's bytes never reach the terminal as control sequences, in
    /// any slot of the card.
    #[test]
    fn what_a_sample_supplies_is_escaped() {
        let bell = "a\x1b[2Kb";
        let mut card = Card::new(hostile(), bell);
        card.file_type = bell.into();
        card.identity = bell.into();
        card.sentence = bell.into();
        card.sha256 = bell.into();
        card.notes = vec![bell.into()];
        card.evidence = vec![Evidence {
            path: bell.into(),
            traits: vec![Trait {
                lines: vec![Line {
                    text: bell.into(),
                    decoded: Some(bell.into()),
                    ..Line::default()
                }],
                description: bell.into(),
                criticality: Criticality::Hostile,
            }],
        }];
        card.trailer = vec![bell.into()];
        let _plain = PlainOutput::new();
        let rendered = render(&card, 100);
        assert!(!rendered.contains('\x1b'), "{rendered:?}");
        assert_eq!(rendered.matches("a\\u{1b}[2Kb").count(), 11, "{rendered}");
    }

    /// One mark: a label, a lowered verdict, a feed citation (with its count
    /// when that is known), then a raise or the confidence. A weak verdict
    /// has a hollow dot.
    #[test]
    fn the_verdict_line_carries_its_marks() {
        let _plain = PlainOutput::new();
        let decision = Decision {
            class: Classification::Hostile,
            probability: 0.99,
            threshold: 0.65,
            level: Level::At(0),
        };
        let head = |verdict: Verdict, weak: bool| {
            let mut card = Card::new(verdict, "x");
            card.weak = weak;
            render(&card, 80)
        };
        let labelled = Verdict::of(&decision, None, None, true);
        assert!(head(labelled.clone(), false).contains("\u{25cf}  x\n     Hostile \u{2713}\n"));
        let cited = Verdict {
            feeds: Some(3),
            ..labelled
        };
        assert!(head(cited, false).contains("\u{25cf}  x\n     Hostile \u{2713}\n"));
        let raised = Verdict::of(&decision, None, Some(Settled::Raised), false);
        assert!(head(raised.clone(), true).contains("\u{25cb}  x\n     Hostile \u{2191}\n"));
        let cited = Verdict {
            feeds: Some(3),
            ..raised
        };
        assert!(head(cited.clone(), false).contains("     Hostile \u{2691}3\n"));
        let uncounted = Verdict {
            feeds: Some(0),
            ..cited
        };
        assert!(head(uncounted, false).contains("     Hostile \u{2691}\n"));
        let measured = Verdict {
            feeds: Some(2),
            ..Verdict::of(&decision, None, None, false)
        };
        assert!(head(measured, false).contains("     Hostile \u{2691}2\n"));
        let dual = Verdict::of(
            &decision,
            Some(ReviewLabel::DualUse),
            Some(Settled::Confirmed),
            false,
        );
        assert!(head(dual, false).contains("Dual-use \u{2713}\n"));
        // A label does not confirm a verdict the analysis did not reach.
        let benign = Decision {
            class: Classification::Benign,
            probability: 0.1,
            ..decision
        };
        assert!(
            !Verdict::of(&benign, None, None, true)
                .mark
                .contains(CONFIRMED)
        );
        assert!(head(Verdict::standing("Removed"), false).contains("     Removed\n"));
    }

    /// What an answer says an artifact points at is a card of its own: by
    /// the fields that name it, and for an answer that has only a sentence,
    /// by the package, URL or digest the sentence names. Its confidence is
    /// its level's, and what it does is what its own analysis said; with
    /// nothing known of it, it says nothing.
    #[test]
    fn a_reference_is_a_nested_card() {
        let _plain = PlainOutput::new();
        let known_as =
            |finding: Finding, known: &HashMap<String, crate::corpus_precheck::Verdict>| {
                let mut card = Card::new(hostile(), "x");
                card.cite(&[finding], &|_| None, known);
                card.conclude(Classification::Hostile, None, false);
                render(&card, 100)
            };
        let reference = |finding: Finding| known_as(finding, &HashMap::new());
        let whole = reference(Finding {
            id: "intel/ref/dep".into(),
            crit: 5,
            desc: Some("Depends on hostile pkg:npm/evil@1.0.0".into()),
            pkg: Some("pkg:npm/evil@1.0.0".into()),
            sha256: Some("cd".repeat(32)),
            fires_at: Level::At(25),
            feeds: Some(4),
            ..Finding::default()
        });
        assert_eq!(
            whole,
            format!(
                "
  \u{25cf}  x
     Hostile 99% \u{b7} Hostile dependency

     \u{25cf}  pkg:npm/evil@1.0.0
        Hostile \u{2691}4
        {}
",
                "cd".repeat(32)
            )
        );
        let sentence_only = reference(Finding {
            id: "intel/ref/url".into(),
            crit: 5,
            desc: Some("Downloads https://evil.test/a.sh, which atomscan holds hostile.".into()),
            ..Finding::default()
        });
        assert_eq!(
            sentence_only,
            "
  \u{25cb}  x
     Hostile 99% \u{b7} Hostile download

     \u{25cb}  https://evil.test/a.sh
        Hostile
"
        );

        // A member a schema 2 answer names only in its sentence, which
        // OpenHash holds a verdict for: named by its digest, at that verdict's
        // level, saying what its strongest rule found.
        let member = "05".repeat(32);
        let held = crate::corpus_precheck::Verdict {
            fires_at: Level::At(1),
            findings: vec![
                Finding {
                    id: "objectives/c2/reverse-shell/dev-tcp::python-devtcp-output".into(),
                    crit: 4,
                    ..Finding::default()
                },
                Finding {
                    id: "objectives/c2/reverse-shell/dev-tcp::python-interpolated-devtcp-shell"
                        .into(),
                    crit: 5,
                    ..Finding::default()
                },
            ],
            ..Default::default()
        };
        let contained = Finding {
            id: "intel/ref/member".into(),
            crit: 5,
            desc: Some(format!("Contains {member}, which atomscan holds hostile.")),
            ..Finding::default()
        };
        let known = HashMap::from([(member.clone(), held.clone())]);
        assert_eq!(
            known_as(contained.clone(), &known),
            format!(
                "
  \u{25cf}  x
     Hostile 99% \u{b7} Hostile file inside

     \u{25cf}  {member}
        Hostile 99% \u{b7} Python interpolated devtcp shell
"
            )
        );
        // An analysis that named nothing says so.
        let unnamed = crate::corpus_precheck::Verdict {
            fires_at: Level::At(1),
            ..Default::default()
        };
        let known = HashMap::from([(member.clone(), unnamed)]);
        assert!(
            known_as(contained.clone(), &known)
                .contains("Hostile 99% \u{b7} No behaviour identified\n")
        );
        // Its own analysis's sentence, when it has one, says it instead.
        let explained = crate::corpus_precheck::Verdict {
            reason: Some("Reverse shell to a fixed host".into()),
            ..held
        };
        let known = HashMap::from([(member, explained)]);
        assert!(
            known_as(contained, &known)
                .contains("Hostile 99% \u{b7} Reverse shell to a fixed host\n")
        );
    }

    /// An answer names where a rule matched. A place read from the file is
    /// shown as its line, or for a binary as a row of bytes at their
    /// offset; a place nothing could be read from is named beside the file.
    /// Beside a hostile rule, a suspicious one is left out.
    #[test]
    fn a_rule_is_shown_at_the_place_the_answer_names() {
        let _plain = PlainOutput::new();
        let findings = [
            Finding {
                id: "objectives/persistence/ssh::key".into(),
                crit: 5,
                desc: Some("Installs an SSH key".into()),
                file: Some("internal/agent.go".into()),
                off: Some(5037),
                line: Some(53),
                ..Finding::default()
            },
            Finding {
                id: "objectives/evasion/pack::upx".into(),
                crit: 5,
                desc: Some("Packed executable".into()),
                file: Some("bin/payload".into()),
                off: Some(0x10_ffbe),
                ..Finding::default()
            },
            Finding {
                id: "objectives/persistence/agent::twice".into(),
                crit: 5,
                desc: Some("Starts the agent twice".into()),
                file: Some("internal/agent.go".into()),
                off: Some(5050),
                line: Some(53),
                ..Finding::default()
            },
        ];
        let shown = |excerpt: &dyn Fn(&Finding) -> Option<Line>| {
            let mut card = Card::new(hostile(), "x");
            card.cite(&findings, excerpt, &HashMap::new());
            card.conclude(Classification::Hostile, Some("Backdoor"), false);
            render(&card, 100)
        };
        let read = shown(&|finding| {
            Some(match finding.line {
                Some(number) => line(number, "printf >> authorized_keys"),
                None => Line {
                    offset: finding.off,
                    text: "4d5a9000 03000000  MZ......".into(),
                    ..Line::default()
                },
            })
        });
        assert_eq!(
            read,
            "
  \u{25cf}  x
     Hostile 99% \u{b7} Backdoor

     internal/agent.go
       53 \u{2502} printf >> authorized_keys
          \u{2570} Installs an SSH key

     bin/payload
     0x10ffbe \u{2502} 4d5a9000 03000000  MZ......
              \u{2570} Packed executable
"
        );
        assert_eq!(
            shown(&|_| None),
            "
  \u{25cf}  x
     Hostile 99% \u{b7} Backdoor

     internal/agent.go:53
     \u{2570} Installs an SSH key

     bin/payload
     \u{2570} Packed executable
"
        );
        // A suspicious rule on a line a hostile rule already shows adds
        // nothing a reader acts on.
        let mut beside = findings.to_vec();
        beside[2].crit = 4;
        let mut card = Card::new(hostile(), "x");
        card.cite(&beside, &|_| None, &HashMap::new());
        card.conclude(Classification::Hostile, Some("Backdoor"), false);
        assert!(!render(&card, 100).contains("Starts the agent twice"));
    }

    /// The digest is a link on a terminal and plain text in a pipe, and
    /// only a real digest is ever put in a URL.
    #[test]
    fn the_digest_links_only_when_it_is_one() {
        let sha = "ab".repeat(32);
        let _plain = PlainOutput::new();
        assert_eq!(digest(&sha), sha);
        assert_eq!(digest("not-a-digest"), "not-a-digest");
    }
}
