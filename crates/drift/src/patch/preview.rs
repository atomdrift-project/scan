//! A short, numbered excerpt of the strongest hunk in each requested file.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::Result;

use crate::{About, Change, Found, diff_path, llm};
use cleave::Criticality;
use cleave::types::{FileDiffEntry, FileStatus};

pub(super) const MAX_BYTES: usize = 1024 * 1024;
/// The largest older binary searched for the bytes a finding matched.
const MAX_BASELINE: u64 = 64 * 1024 * 1024;
/// How many of a finding's spans are looked up. cleave records no more.
const SPANS: usize = 8;
/// How many matched lines show a finding.
const ROWS: usize = 3;

/// A line in a unified diff, without the leading diff marker.
#[derive(Debug, PartialEq, Eq)]
pub struct DiffLine {
    /// One-based position in the baseline, absent for additions.
    pub old: Option<usize>,
    /// One-based position in the new release, absent for deletions.
    pub new: Option<usize>,
    /// Untrusted source text, bounded for display.
    pub text: String,
}

/// Context for findings keyed by their original path and rule ID.
pub type FindingContexts<'a> = BTreeMap<(&'a str, &'a str), FindingContext>;

/// Evidence for one finding in a comparison.
#[derive(Debug, PartialEq, Eq)]
pub enum FindingContext {
    /// The added lines this finding matched, never a line around them.
    Source(Vec<MatchedLine>),
    /// Matched spans in the new file, when no added line can be shown.
    Locations(Vec<EvidenceLocation>),
}

/// An added line that a finding matched.
#[derive(Debug, PartialEq, Eq)]
pub struct MatchedLine {
    /// One-based position in the new release.
    pub line: usize,
    /// Where `text` starts in the line: past zero only for a long line, which
    /// a minified file can hold many unrelated matches in.
    pub column: usize,
    /// Untrusted source text, bounded for display.
    pub text: String,
}

/// One recorded evidence location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceLocation {
    /// New-side byte offset, relative to the original finding path.
    pub offset: usize,
    /// Up to one hex row from the matching offset. Empty for an unavailable window.
    pub bytes: Vec<u8>,
    /// The new symbol or string found here, when that is what matched.
    pub addition: Option<String>,
    /// The one-byte XOR key that hides `addition` in the file, if one does.
    pub xor: Option<u8>,
    /// Whether the older file lacks what matched, when that is known.
    pub added: Option<bool>,
}

impl FindingContext {
    /// Whether the older file already held everything this finding matched, so
    /// that the release did not bring it.
    fn is_unchanged(&self) -> bool {
        match self {
            Self::Source(_) => false,
            // A full list may be a part of a longer one.
            Self::Locations(rows) => {
                (1..SPANS).contains(&rows.len()) && rows.iter().all(|r| r.added == Some(false))
            }
        }
    }
}

impl Change<'_> {
    /// Clear [`Found::new`] on what matched only bytes the older file had. A
    /// rule can start to fire on them when something else in the file changes.
    ///
    /// # Errors
    /// When a source side can no longer be read.
    pub fn recheck_new(&self, findings: &mut [Found]) -> Result<()> {
        let wanted: Vec<&Found> = (findings.iter())
            .filter(|f| f.new && f.about == About::File)
            .collect();
        let contexts = self.finding_contexts(&wanted)?;
        let stale: std::collections::BTreeSet<_> = contexts
            .iter()
            .filter(|(_, context)| context.is_unchanged())
            .map(|((path, id), _)| ((*path).to_owned(), (*id).to_owned()))
            .collect();
        for f in findings.iter_mut().filter(|f| f.about == About::File) {
            if f.new && stale.contains(&(f.path.clone(), f.id.clone())) {
                tracing::debug!(id = %f.id, path = %f.path, "not new: the older file held it");
                f.new = false;
            }
        }
        Ok(())
    }

    /// Look up the evidence of selected findings without displaying an
    /// unrelated hunk. Reads each selected source pair once.
    ///
    /// # Errors
    /// When a source side can no longer be read.
    pub fn finding_contexts<'a>(&self, findings: &[&'a Found]) -> Result<FindingContexts<'a>> {
        let mut result = FindingContexts::new();
        let Some(diff) = &self.compared().diff else {
            return Ok(result);
        };
        if findings.is_empty() {
            return Ok(result);
        }
        let mut sources = BTreeMap::new();
        for file in &diff.files {
            let path = diff_path(&file.path);
            let mut binary = None;
            for finding in findings.iter().filter(|f| f.path == path) {
                let mut spans = spans(file, finding).take(SPANS).collect::<Vec<_>>();
                spans.sort_unstable();
                spans.dedup();
                if spans.is_empty() {
                    continue;
                }
                let key = (finding.path.as_str(), finding.id.as_str());
                let decoded = file.path.contains(super::DECODED);
                let native = matches!(file.file_type.as_deref(), Some("elf" | "macho" | "pe"));
                let direct_binary = native && !decoded && !file.path.contains(crate::MEMBER);
                let locations = if direct_binary {
                    let (reader, before) = binary.get_or_insert_with(|| {
                        let on_disk = |side: &Path| {
                            if file.path == crate::ROOT {
                                side.to_path_buf()
                            } else {
                                side.join(&file.path)
                            }
                        };
                        let before = if file.status == FileStatus::Added {
                            Some(Vec::new())
                        } else {
                            let old = on_disk(self.old.path);
                            old.metadata()
                                .is_ok_and(|m| m.len() <= MAX_BASELINE)
                                .then(|| std::fs::read(old).ok())
                                .flatten()
                        };
                        (std::fs::File::open(on_disk(self.new.path)).ok(), before)
                    });
                    locations(file, &spans, before.as_deref(), |offset, bytes| {
                        let file = reader.as_mut()?;
                        file.seek(SeekFrom::Start(offset as u64)).ok()?;
                        file.read(bytes).ok()
                    })
                } else {
                    locations(file, &spans, None, |_, _| None)
                };
                result.insert(key, FindingContext::Locations(locations));
                if !decoded && !direct_binary && finding.about != About::Reference {
                    sources
                        .entry(finding.path.as_str())
                        .or_insert_with(Vec::new)
                        .push((key, spans));
                }
            }
        }
        if sources.is_empty() {
            return Ok(result);
        }
        let paths = sources.keys().copied().collect::<Vec<_>>();
        super::visit(
            self.old.path,
            self.new.path,
            self.compared(),
            (Some(&paths), Some(MAX_BYTES)),
            |file, name, before, after| {
                let (Some(file), Some(super::Content::Bytes(after))) = (file, after) else {
                    return Ok(());
                };
                let path = diff_path(&file.path);
                let Some(requests) = sources.get(path) else {
                    return Ok(());
                };
                // No older file lacks everything. One that cannot be read says
                // nothing of what was added.
                let absent = before.is_none();
                let before = before.and_then(super::bytes);
                if super::is_binary(&after) {
                    let old = if absent {
                        Some(&[][..])
                    } else {
                        before.as_deref()
                    };
                    for (key, spans) in requests {
                        let found = locations(file, spans, old, |offset, bytes| {
                            after.get(offset..)?.read(bytes).ok()
                        });
                        result.insert(*key, FindingContext::Locations(found));
                    }
                    return Ok(());
                }
                if absent {
                    // All of a new file was added, whatever its size.
                    let text = String::from_utf8_lossy(&after);
                    let lines = text.lines().enumerate();
                    let added = lines
                        .filter(|(_, line)| !line.trim().is_empty())
                        .map(|(index, line)| (index + 1, line))
                        .collect();
                    show(&added, &after, requests, &mut result);
                    return Ok(());
                }
                if after.len() > MAX_BYTES
                    || before.as_ref().is_some_and(|bytes| bytes.len() > MAX_BYTES)
                {
                    return Ok(());
                }
                let mut patch = Vec::new();
                let cached = self
                    .sections
                    .get()
                    .and_then(|sections| sections.iter().find(|section| section.path == name));
                let bytes = if let Some(section) = cached {
                    section.text.as_slice()
                } else {
                    super::section(name, before.as_deref(), Some(&after), &mut patch)?;
                    patch.as_slice()
                };
                if bytes.len() > MAX_BYTES {
                    return Ok(());
                }
                let patch = String::from_utf8_lossy(bytes);
                show(&additions(&patch), &after, requests, &mut result);
                Ok(())
            },
        )?;
        Ok(result)
    }
}

fn spans<'a>(file: &'a FileDiffEntry, finding: &'a Found) -> impl Iterator<Item = [usize; 2]> + 'a {
    let change = file
        .findings
        .iter()
        .find(|row| finding.about == About::Change && row.id.as_str() == finding.id);
    let traits = file.scopes.traits.iter().flat_map(|scope| &scope.added);
    change
        .into_iter()
        .flat_map(super::finding_byte_spans)
        .chain(
            traits
                .filter(move |row| {
                    (finding.about == About::File && row.id == finding.id)
                        || change.is_some_and(|change| {
                            change.trait_refs.iter().any(|id| id.as_str() == row.id)
                        })
                })
                .flat_map(super::trait_spans),
        )
}

fn locations(
    file: &FileDiffEntry,
    spans: &[[usize; 2]],
    before: Option<&[u8]>,
    mut read: impl FnMut(usize, &mut [u8]) -> Option<usize>,
) -> Vec<EvidenceLocation> {
    spans
        .iter()
        .map(|&[offset, len]| {
            // Read past a short match: a row of hex to show, and enough to
            // tell which string it is the start of.
            let mut buffer = [0; 192];
            let count = read(offset, &mut buffer).unwrap_or(0);
            let captured = &buffer[..count];
            let addition = (|| {
                let bytes = captured.get(..len)?;
                let fragment = std::str::from_utf8(bytes).ok()?;
                if fragment.is_empty() || fragment.chars().any(char::is_control) {
                    return None;
                }
                let symbols = file.scopes.symbols.iter().flat_map(|s| &s.added);
                let strings = file.scopes.strings.iter().flat_map(|s| &s.added);
                symbols
                    .map(|row| row.symbol.as_str())
                    .find(|symbol| {
                        *symbol == fragment || fragment.strip_prefix('_') == Some(*symbol)
                    })
                    .or_else(|| {
                        strings
                            .map(|row| row.value.as_str())
                            .find(|value| *value == fragment)
                    })
                    .map(str::to_owned)
            })();
            // Offsets move between builds, so only the bytes themselves can
            // tell. Found anywhere in the older file, they may not be new.
            let matched = captured.get(..len).unwrap_or(captured);
            let added = if addition.is_some() {
                Some(true)
            } else {
                before
                    .filter(|_| !matched.is_empty())
                    .map(|old| memchr::memmem::find(old, matched).is_none())
            };
            let hidden = (addition.is_none() && added == Some(true))
                .then(|| {
                    let strings = file.scopes.strings.iter().flat_map(|s| &s.added);
                    unmask(captured, strings.map(|row| row.value.as_str()))
                })
                .flatten();
            let (addition, xor) = match hidden {
                Some((text, _, key)) => (Some(text.to_owned()), Some(key)),
                None => (addition, None),
            };
            EvidenceLocation {
                offset,
                bytes: captured.iter().copied().take(16).collect(),
                addition,
                xor,
                added,
            }
        })
        .collect()
}

/// Which of `strings` the start of `bytes` is part of under a one-byte XOR
/// key, how far into it, and that key. They must agree to the end of the string or of `bytes`:
/// paths can share a long start. Only a short agreement can be an accident.
pub(crate) fn unmask<'a>(
    bytes: &[u8],
    strings: impl Iterator<Item = &'a str>,
) -> Option<(&'a str, usize, u8)> {
    const SHORTEST: usize = 8;
    let first = *bytes.first()?;
    for string in strings {
        for at in 0..string.len() {
            let tail = &string.as_bytes()[at..];
            if tail.len() < SHORTEST {
                break;
            }
            let key = first ^ tail[0];
            if key != 0
                && bytes.len() >= SHORTEST
                && tail.iter().zip(bytes).all(|(a, b)| a ^ b == key)
            {
                return Some((string, at, key));
            }
        }
    }
    None
}

/// A finding's path and rule, and where it matched.
type Request<'a> = ((&'a str, &'a str), Vec<[usize; 2]>);

/// Record the added lines each request matched, where there are any.
fn show<'a>(
    added: &BTreeMap<usize, &str>,
    after: &[u8],
    requests: &[Request<'a>],
    result: &mut FindingContexts<'a>,
) {
    for (key, spans) in requests {
        let rows = matched_additions(added, after, spans);
        if !rows.is_empty() {
            result.insert(*key, FindingContext::Source(rows));
        } else if let Some(FindingContext::Locations(rows)) = result.get_mut(key) {
            // Every added line is known, and it matched none of them.
            rows.iter_mut().for_each(|row| row.added = Some(false));
        }
    }
}

/// Each added line that is not blank, by its number in the new file.
fn additions(patch: &str) -> BTreeMap<usize, &str> {
    let mut starts = patch
        .match_indices("\n@@ ")
        .map(|(start, _)| start + 1)
        .peekable();
    let mut added = BTreeMap::new();
    while let Some(start) = starts.next() {
        let end = starts.peek().copied().unwrap_or(patch.len());
        let hunk = patch.get(start..end).unwrap_or_default();
        added.extend(llm::hunk_additions(hunk).filter_map(|(_, line, raw)| {
            let text = raw.strip_prefix('+')?;
            (!text.trim().is_empty()).then_some((line?, text))
        }));
    }
    added
}

/// The added lines that `spans` of the new file touch, in order.
fn matched_additions(
    added: &BTreeMap<usize, &str>,
    after: &[u8],
    spans: &[[usize; 2]],
) -> Vec<MatchedLine> {
    let mut rows = BTreeMap::new();
    for span in spans {
        for range in super::evidence_lines(after, std::slice::from_ref(span)) {
            let first = *range.start();
            for (&line, text) in added.range(range).take(ROWS) {
                let column = if line == first {
                    let before = after.get(..span[0]).unwrap_or_default();
                    memchr::memrchr(b'\n', before).map_or(span[0], |end| span[0] - end - 1)
                } else {
                    0
                };
                rows.entry(line).or_insert_with(|| clip(text, column));
            }
        }
    }
    rows.into_iter()
        .take(ROWS)
        .map(|(line, (column, text))| MatchedLine { line, column, text })
        .collect()
}

/// A long line from just before `column`, and where that is.
fn clip(text: &str, column: usize) -> (usize, String) {
    const WIDTH: usize = 160;
    if text.len() <= WIDTH {
        return (0, text.to_owned());
    }
    let start = text.floor_char_boundary(column.saturating_sub(16));
    let start = if start < 32 { 0 } else { start };
    let end = text.floor_char_boundary(start.saturating_add(WIDTH));
    let left = if start == 0 { "" } else { "…" };
    let right = if end == text.len() { "" } else { "…" };
    let shown = text.get(start..end).unwrap_or_default();
    (start, format!("{left}{shown}{right}"))
}

/// A release rule can identify a line without proving a model's claim.
/// Fall back to a gained trait when the rule has no location of its own.
pub(super) fn location(file: &FileDiffEntry, bytes: &[u8]) -> Option<usize> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let offset = file
        .findings
        .iter()
        .filter(|f| f.crit >= Criticality::Suspicious)
        .max_by_key(|f| f.crit)
        .and_then(|f| super::finding_byte_spans(f).next())
        .or_else(|| {
            file.scopes
                .traits
                .iter()
                .flat_map(|t| &t.added)
                .filter(|t| t.crit >= Criticality::Notable && !t.spans.is_empty())
                .max_by_key(|t| (t.crit, !t.id.starts_with("metadata/")))
                .and_then(|t| super::trait_spans(t).next())
        })?[0];
    if super::is_binary(bytes) {
        return None;
    }
    Some(1 + memchr::memchr_iter(b'\n', bytes.get(..offset)?).count())
}

impl Change<'_> {
    /// A few lines per finding path, or every edit where those are few. Use the
    /// empty path for the artifact itself.
    /// Binary files, large changes and unavailable excerpts are omitted.
    ///
    /// # Errors
    /// When a side can no longer be read.
    pub fn excerpts(&self, paths: &[&str]) -> Result<BTreeMap<String, Vec<DiffLine>>> {
        let mut out = BTreeMap::new();
        if paths.is_empty() {
            return Ok(out);
        }
        // Never fill the model's complete patch cache with a partial preview.
        let selected;
        let sections = if let Some(all) = self.sections.get() {
            all
        } else {
            selected =
                super::sections_for(self.old.path, self.new.path, self.compared(), Some(paths))?;
            &selected
        };
        for section in sections {
            let path = if section.path == "artifact" && paths.contains(&"") {
                ""
            } else {
                &section.path
            };
            if !section.shown || !paths.contains(&path) || section.text.len() > MAX_BYTES {
                continue;
            }
            let text = String::from_utf8_lossy(&section.text);
            if let Some(lines) = few(&text) {
                out.insert(path.to_owned(), lines);
                continue;
            }
            let hint = section.preview_line.map(|line| line..=line);
            let evidence = if section.behavior_lines.is_empty() {
                hint.as_slice()
            } else {
                &section.behavior_lines
            };
            if let Some((hunk, focus)) = llm::leading_hunk(&text, &section.flow_lines, evidence)
                && let Some(lines) = numbered(hunk, focus)
            {
                out.insert(path.to_owned(), lines);
            }
        }
        Ok(out)
    }
}

/// Every edit of `patch`, when they are few and short enough to show.
fn few(patch: &str) -> Option<Vec<DiffLine>> {
    const MOST: usize = 12;
    const WIDEST: usize = 160;
    let (mut old, mut new) = (0, 0);
    let mut edits = Vec::new();
    for raw in patch.lines().skip_while(|line| !line.starts_with("@@ -")) {
        if let Some(header) = raw.strip_prefix("@@ -") {
            (old, new) = starts(header)?;
            continue;
        }
        let (mark, text) = raw.split_at_checked(1)?;
        if !matches!(mark, "-" | "+" | " ") {
            continue; // e.g. a missing final newline
        }
        if mark != " " {
            if edits.len() == MOST || text.len() > WIDEST {
                return None;
            }
            edits.push(DiffLine {
                old: (mark == "-").then_some(old),
                new: (mark == "+").then_some(new),
                text: text.to_owned(),
            });
        }
        old += usize::from(mark != "+");
        new += usize::from(mark != "-");
    }
    (!edits.is_empty()).then_some(edits)
}

/// The first line of a hunk in each release, by what follows its `@@ -`.
fn starts(header: &str) -> Option<(usize, usize)> {
    let start = |range: &str| range.split([',', ' ']).next()?.parse::<usize>().ok();
    let (old, new) = header.split_once(" +")?;
    Some((start(old)?, start(new)?))
}

fn numbered(hunk: &str, focus: usize) -> Option<Vec<DiffLine>> {
    let mut lines = hunk.lines();
    let (mut old, mut new) = starts(lines.next()?.strip_prefix("@@ -")?)?;
    let mut result = Vec::with_capacity(3);
    let mut reached = false;
    for (index, raw) in lines.enumerate() {
        let (mark, text) = raw.split_at_checked(1)?;
        if !matches!(mark, "-" | "+" | " ") {
            continue; // e.g. a missing final newline
        }
        let target = if focus == 0 {
            mark != " "
        } else {
            index + 1 == focus
        };
        // Retain one borrowed context line before the target. Copy only
        // the lines actually displayed, even for a large added file.
        if !reached && !target {
            result.clear();
        }
        result.push((
            (mark != "+").then_some(old),
            (mark != "-").then_some(new),
            text,
        ));
        if reached {
            break;
        }
        reached = target;
        old = old.checked_add(usize::from(mark != "+"))?;
        new = new.checked_add(usize::from(mark != "-"))?;
    }
    // Clip a long replacement around the first differing byte before
    // truncating either side. Minified lines often share kilobytes of prefix.
    let change = result.windows(2).enumerate().find_map(|(index, pair)| {
        let [(_, None, before), (None, _, after)] = pair else {
            return None;
        };
        if before.len().max(after.len()) < 100 {
            return None;
        }
        let common = before
            .bytes()
            .zip(after.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        Some((index, common))
    });
    reached.then(|| {
        result
            .into_iter()
            .enumerate()
            .map(|(index, (old, new, text))| DiffLine {
                old,
                new,
                text: if let Some((pair, at)) = change
                    && (pair..=pair + 1).contains(&index)
                    && text.len() >= 100
                {
                    let start = text.floor_char_boundary(at.saturating_sub(16));
                    let end = text.ceil_char_boundary(at.saturating_add(36));
                    let left = if start == 0 { "" } else { "…" };
                    let right = if end == text.len() { "" } else { "…" };
                    format!("{left}{}{right}", text.get(start..end).unwrap_or_default())
                } else {
                    text.get(..text.floor_char_boundary(4096))
                        .unwrap_or_default()
                        .to_owned()
                },
            })
            .collect()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_few_edits_are_all_shown_and_many_are_not() {
        let patch = "--- a/m\n+++ b/m\n@@ -2,3 +2,3 @@\n a\n-v1\n+v2\n@@ -50,2 +50,3 @@\n b\n+--- new\n c\n";
        let all = few(patch).unwrap_or_default();
        let told: Vec<_> = (all.iter())
            .map(|line| (line.old, line.new, line.text.as_str()))
            .collect();
        assert_eq!(
            told,
            [
                (Some(3), None, "v1"),
                (None, Some(3), "v2"),
                (None, Some(51), "--- new"),
            ]
        );
        let many = format!("@@ -1,0 +1,13 @@\n{}", "+x\n".repeat(13));
        assert_eq!(few(&many), None);
        let wide = format!("@@ -1,0 +1,1 @@\n+{}\n", "x".repeat(200));
        assert_eq!(few(&wide), None);
    }

    #[test]
    fn follows_the_evidence_and_counts_the_two_sides_independently() {
        let text = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n@@ -11,3 +14,3 @@\n context\n-old\n\\ No newline at end of file\n+new\n tail\n";
        let (hunk, focus) = llm::leading_hunk(text, &[], std::slice::from_ref(&(15..=15))).unwrap();
        let rows = numbered(hunk, focus).unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| (r.old, r.new, r.text.as_str()))
                .collect::<Vec<_>>(),
            [
                (Some(12), None, "old"),
                (None, Some(15), "new"),
                (Some(13), Some(16), "tail")
            ]
        );
    }

    #[test]
    fn minified_replacements_show_the_change_even_beyond_the_preview_limit() {
        let pad = "界".repeat(2000);
        let hunk = format!("@@ -1 +1 @@\n-{pad}old{pad}\n+{pad}new{pad}\n");
        let rows = numbered(&hunk, 2).unwrap();
        assert!(rows[0].text.contains("old"));
        assert!(rows[1].text.contains("new"));
        assert!(
            rows.iter()
                .all(|r| r.text.len() < 64 && r.text.starts_with('…'))
        );
    }

    #[test]
    fn a_deletion_needs_no_added_line() {
        let rows = numbered("@@ -8 +7,0 @@\n-gone\n", 0).unwrap();
        assert_eq!(rows[0].old, Some(8));
        assert_eq!(rows[0].new, None);
    }

    #[test]
    fn hidden_text_is_shown_as_the_string_it_decodes_to() {
        let hide = |text: &str| text.bytes().map(|b| b ^ 0x7a).collect::<Vec<_>>();
        let strings = [
            "/a/long/shared/start/of/one",
            "auth_id=%s;auth_token=%s",
            "/a/long/shared/start/of/another",
            "/short",
        ];
        let find = |bytes: &[u8]| unmask(bytes, strings.into_iter());
        assert_eq!(
            find(&hide("id=%s;auth_token=%s\0more")),
            Some((strings[1], 5, 0x7a))
        );
        // A match near the end stops with the string.
        assert_eq!(
            find(&hide("token=%s\0other bytes")),
            Some((strings[1], 16, 0x7a))
        );
        assert_eq!(find(&hide("oken=%s\0other bytes")), None);
        assert_eq!(find(&hide("/short\0another")), None);
        let other = hide("/a/long/shared/start/of/another\0");
        assert_eq!(find(&other), Some((strings[2], 0, 0x7a)));
        // Text that is not hidden needs no key.
        assert_eq!(find(b"auth_id=%s;auth_token=%s"), None);
        assert_eq!(find(b""), None);
    }

    #[test]
    fn a_finding_shows_just_the_added_lines_it_matched() {
        let pad = "x".repeat(4000);
        let after = format!("kept\nnew one\n\n{pad}evil(){pad}\nnew two\n");
        let patch = format!(
            "--- a/f\n+++ b/f\n@@ -1 +1,5 @@\n kept\n+new one\n+\n+{pad}evil(){pad}\n+new two\n"
        );
        let added = additions(&patch);
        let lines = |text: &str, len| {
            let spans = [[after.find(text).unwrap(), len]];
            matched_additions(&added, after.as_bytes(), &spans)
                .into_iter()
                .map(|row| (row.line, row.text))
                .collect::<Vec<_>>()
        };
        assert_eq!(lines("kept", 4), []);
        assert_eq!(lines("new two", 3), [(5, "new two".to_owned())]);
        let long = lines("evil", 4);
        assert!(long[0].1.contains("evil()") && long[0].1.len() < 200);
        // The blank line between is left out.
        let across = lines("new one", "new one\n\nxx".len());
        assert_eq!(across.iter().map(|l| l.0).collect::<Vec<_>>(), [2, 4]);
    }
}
