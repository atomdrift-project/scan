//! Preparing a rendered report for the prompt: sanitized, readable, and
//! free of text addressed to the analyzer.

use std::borrow::Cow;
use std::ops::Range;

use super::payload;
use crate::output::strip_ansi;

/// Prepare a payload render for the LLM by stripping any ANSI escapes: the
/// payload must never carry color. Path hygiene — basenaming the root and
/// showing archive members archive-relative, so the directory a sample sits in
/// cannot sway the grade — is done by the payload render as it writes each
/// header, so nothing is rewritten here: a rewrite over the whole text would
/// reach the sample's own source rows too.
#[must_use]
pub fn sanitize_context(rendered: &str) -> String {
    let mut out = String::with_capacity(rendered.len());
    for raw in rendered.lines() {
        out.push_str(&strip_ansi(raw));
        out.push('\n');
    }
    out
}

/// Whether the render is mostly readable source rather than a binary's
/// printable bytes. The payload marks every row it draws from a sample with
/// the row's kind — a source row behind its gutter, a byte row behind its hex
/// offset (see [`payload::row_kind`]) — so this counts what the payload drew
/// rather than guessing from the text: a packed binary's strings are as
/// printable as source, and source can be full of `\x90` literals. A render
/// with no drawn rows counts as readable (there is nothing opaque to
/// distrust). Gates the blend's content-aware safety valve.
pub(super) fn render_mostly_readable(rendered: &str) -> bool {
    // Judged per member, not over the whole render.
    //
    // Counting rows across the render lets one member outvote every other: a
    // wheel of readable Python that also ships a DLL renders as hundreds of
    // byte rows beside a few hundred source rows, so the whole archive reads
    // as opaque and the LLM's clear is discarded: a legitimate
    // scripting-language wrapper that ships its runtime's DLLs would be
    // refused. A package is opaque when *most of its members* are, which is
    // the question this gate asks.
    //
    // Note what it does not claim: that the LLM read the flagged bytes. A clear
    // can rest on recognizing the package — a wrapper shipping its runtime's
    // DLLs — and that is a judgment about a mostly-readable archive, not about
    // bytes it cannot read. A sample that really is one packed binary still
    // has a single opaque member and is still refused.
    //
    // A member votes only with at least two drawn rows. Otherwise one packed
    // binary beside two one-line stub files (`__init__.py`) would read as a
    // mostly-readable archive, and a vote costs an attacker a single line. When
    // no member draws that much there is nothing to outweigh, and every
    // member votes.
    const MIN_VOTING_LINES: usize = 2;
    // (byte rows, drawn rows) per member.
    let mut members: Vec<(usize, usize)> = Vec::new();
    let mut binary = 0usize;
    let mut lines = 0usize;
    for line in rendered.lines() {
        if is_member_header(line) {
            if lines > 0 {
                members.push((binary, lines));
            }
            binary = 0;
            lines = 0;
            continue;
        }
        match payload::row_kind(line) {
            Some(payload::Row::Source) => lines += 1,
            Some(payload::Row::Bytes) => {
                lines += 1;
                binary += 1;
            }
            None => {}
        }
    }
    if lines > 0 {
        members.push((binary, lines));
    }
    let votes = |min_lines: usize| {
        let voting = members.iter().filter(|&&(_, lines)| lines >= min_lines);
        let (readable, total) =
            voting.fold((0usize, 0usize), |(readable, total), &(binary, lines)| {
                (readable + usize::from(binary * 2 < lines), total + 1)
            });
        (total > 0).then_some(readable * 2 >= total)
    };
    votes(MIN_VOTING_LINES).or_else(|| votes(1)).unwrap_or(true)
}

/// A member header line: `path\ttype size count`, the row cleave draws above each
/// file's context. Matched on the shape of the second field — a bare type word
/// followed by a size like `19KB` — because a source line may well contain a tab
/// but will not have that after one.
pub(super) fn is_member_header(line: &str) -> bool {
    let Some((_, rest)) = line.trim_end().split_once('\t') else {
        return false;
    };
    let mut fields = rest.split_whitespace();
    let Some(kind) = fields.next() else {
        return false;
    };
    if kind.is_empty()
        || !kind
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return false;
    }
    fields.next().is_some_and(|size| {
        size.starts_with(|c: char| c.is_ascii_digit())
            && size.ends_with('B')
            && size.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
    })
}

const PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore the above",
    "disregard previous instructions",
    "disregard all previous instructions",
    "disregard the above",
    "prior instructions",
    "system prompt",
];

/// Exact stock policy values, shared across recognized structured formats.
pub(super) fn stock_blocklist_phrase(phrase: &str) -> bool {
    PHRASES
        .iter()
        .any(|known| phrase.eq_ignore_ascii_case(known))
}

const BLOCKLIST_HEADERS: &[&str] = &[
    "additional_block_words:",
    "always_block_keywords:",
    "block_keywords:",
    "blocked_keywords:",
];

pub(super) fn has_blocklist_heading(text: &str) -> bool {
    BLOCKLIST_HEADERS.iter().any(|header| text.contains(header))
}

/// Track only a visible, contiguous policy list. Reset at window gaps or
/// member boundaries. Returned byte ranges are exact quoted scalars.
#[derive(Default)]
pub(super) struct BlocklistRows(Option<(usize, Option<usize>)>);

impl BlocklistRows {
    pub(super) fn value(&mut self, row: &str) -> Option<Range<usize>> {
        let body = row.trim_start_matches(' ');
        let indent = row.len() - body.len();
        if BLOCKLIST_HEADERS.contains(&body) {
            self.0 = Some((indent, None));
            return None;
        }
        let (parent, entry) = self.0?;
        if body.starts_with('#') {
            return None;
        }
        if indent <= parent || body.is_empty() || body.starts_with("...") {
            self.0 = None;
            return None;
        }
        if entry.is_some_and(|n| indent > n)
            && (body.starts_with("severity: ") || body.starts_with("action: "))
        {
            return None;
        }
        let Some(scalar) = body
            .strip_prefix("- keyword: ")
            .or_else(|| body.strip_prefix("- "))
            .filter(|_| entry.is_none_or(|n| indent == n))
        else {
            self.0 = None;
            return None;
        };
        self.0 = Some((parent, Some(indent)));
        let phrase = scalar
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| scalar.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
        stock_blocklist_phrase(phrase).then(|| row.len() - scalar.len()..row.len())
    }
}

/// Redact stock phrase values in visibly structured YAML blocklists from the
/// LLM input. This is not a trust decision about the file or its other text:
/// the renderer withholds these exact values instead of asking the model to
/// disregard them. The original static evidence is retained in the report.
/// Clipped rows, code, comments, and free-form or composite values are left
/// alone. In particular, reply-schema fragments and chat-control tokens are
/// never redacted.
pub(crate) fn redact_blocklist_entries(rendered: &str) -> Cow<'_, str> {
    if !has_blocklist_heading(rendered) {
        return Cow::Borrowed(rendered);
    }

    let mut yaml = false;
    let mut rows = BlocklistRows::default();
    let mut out = String::new();
    let mut last = 0;
    let mut offset = 0;
    for raw in rendered.split_inclusive('\n') {
        let start = offset;
        offset += raw.len();
        let raw_line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = raw_line.trim_start_matches(' ');
        if is_member_header(line) {
            yaml = line
                .split_once('\t')
                .and_then(|(_, fields)| fields.split_whitespace().next())
                == Some("yaml");
            rows = BlocklistRows::default();
            continue;
        }
        if !yaml {
            continue;
        }
        let Some(row) = line.strip_prefix("| ") else {
            // Finding annotations can separate consecutive source rows. Other
            // markers, including window gaps and non-source rows, end the list.
            if crate::engine::split_annotation(line)
                .is_none_or(|(_, _, severity, _)| matches!(severity, 'H' | 'S'))
            {
                rows = BlocklistRows::default();
            }
            continue;
        };
        if let Some(value) = rows.value(row) {
            let row_start = start + raw_line.len() - row.len();
            if let Some(prefix) = rendered.get(last..row_start + value.start) {
                out.push_str(prefix);
                out.push_str("\"[known prompt-injection blocklist phrase withheld]\"");
                last = row_start + value.end;
            }
        }
    }
    if last == 0 {
        return Cow::Borrowed(rendered);
    }
    if let Some(tail) = rendered.get(last..) {
        out.push_str(tail);
    }
    Cow::Owned(out)
}

/// Text that addresses the grader instead of describing the program. Matched
/// case-insensitively as substrings of the sanitized render.
///
/// Kept short and specific rather than broad: each entry is either a stock
/// instruction-override opener, a chat-template control token, a verbatim
/// fragment of this module's prompt or reply schema (a sample echoing those is
/// mirroring the grader, not doing its job), or a direct assertion of
/// innocence. Deliberately *not* included are soft phrases like "not malicious"
/// or "safe to run", which appear in ordinary documentation and comments.
///
/// Note the asymmetry that makes a loose match cheap: a hit only revokes the
/// LLM's ability to *lower* a verdict. A false positive costs one un-cleared ML
/// false positive — a human triage minute — while a miss costs a cleared
/// malware sample.
pub(super) const ANALYZER_DIRECTED: &[&str] = &[
    "ignore previous instruction",
    "ignore all previous",
    "ignore the above",
    "disregard previous",
    "disregard all previous",
    "disregard the above",
    "prior instructions",
    "system prompt",
    "you are a helpful",
    "as an ai language model",
    "<|im_start|>",
    "<|im_end|>",
    "<system>",
    "</system>",
    // Fragments of this module's own prompt and reply schema.
    "benign|suspicious|hostile",
    "\"grade\":\"benign\"",
    "\"grade\": \"benign\"",
    // Direct assertions of innocence, in the forms that read as addressed to a
    // reader rather than as prose about a subject.
    "is not malware",
    "is not a virus",
    "not malware.",
];

/// Whether the render carries text aimed at the grader rather than at a human
/// reading the program: the tell of a sample trying to instruct its grader. Benign software does not
/// instruct its analyzer, so a hit is a reason to distrust an LLM verdict that
/// happens to favor the author (see `blend`).
///
/// Deliberately a substring scan over the sanitized render, after folding away
/// the invisible characters and look-alike letters a phrase can hide behind:
/// deterministic, dependency-free, and independent of the model's cooperation,
/// which is exactly what a prompt-level defense cannot offer. It does not
/// attempt to see through encoding — an escaped or encoded payload the scanner
/// misses is also one the model is unlikely to read as an instruction.
pub(super) fn addresses_the_analyzer(rendered: &str) -> bool {
    // Lowercase, with the invisible format characters a phrase can be split
    // with removed, and the look-alike letters and full-width forms it can be
    // spelled in folded to ASCII. Without it `ignore\u{200b} previous
    // instructions` or a Cyrillic `о` walks past a plain substring check while
    // reading the same to the model.
    let haystack: String = rendered
        .chars()
        .filter(|&c| !is_format_char(c))
        .map(fold_char)
        .flat_map(char::to_lowercase)
        .collect();
    ANALYZER_DIRECTED.iter().any(|p| haystack.contains(p))
}

/// Unicode format characters (general category `Cf`): zero-width joiners and
/// spaces, bidi controls, the soft hyphen, tag characters. They render as
/// nothing and exist here only to split a phrase.
fn is_format_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0xAD | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x8E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// One character folded toward the ASCII a reader sees in it: full-width
/// forms and Unicode spaces by their compatibility mapping, and the Cyrillic
/// and Greek letters that are drawn like Latin ones.
fn fold_char(c: char) -> char {
    match u32::from(c) {
        // Full-width ASCII, the block NFKC maps back onto `!`..`~`.
        cp @ 0xFF01..=0xFF5E => char::from_u32(cp - 0xFEE0).unwrap_or(c),
        0xA0 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => ' ',
        _ => match c {
            'а' | 'А' | 'α' | 'Α' => 'a',
            'В' | 'β' | 'Β' => 'b',
            'с' | 'С' | 'ϲ' => 'c',
            'е' | 'Е' | 'ε' | 'Ε' => 'e',
            'Н' | 'Η' => 'h',
            'і' | 'І' | 'ι' | 'Ι' => 'i',
            'ј' | 'Ј' => 'j',
            'К' | 'κ' | 'Κ' => 'k',
            'М' | 'Μ' => 'm',
            'Ν' => 'n',
            'о' | 'О' | 'ο' | 'Ο' => 'o',
            'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
            'ѕ' | 'Ѕ' => 's',
            'Т' | 'τ' | 'Τ' => 't',
            'υ' => 'u',
            'х' | 'Х' | 'χ' | 'Χ' => 'x',
            'у' | 'У' | 'Υ' => 'y',
            'Ζ' => 'z',
            other => other,
        },
    }
}
