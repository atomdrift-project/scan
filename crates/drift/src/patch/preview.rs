//! A short, numbered excerpt of the strongest hunk in each requested file.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

use anyhow::Result;

use crate::{About, Change, Found, diff_path, llm};
use cleave::Criticality;
use cleave::types::{FileDiffEntry, SymbolKind};

pub(super) const MAX_BYTES: usize = 1024 * 1024;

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
    /// Lines of the unified diff intersecting this finding.
    Source(Vec<DiffLine>),
    /// Matched spans in the new file, with a recorded addition when available.
    Locations(Vec<EvidenceLocation>),
}

/// One recorded evidence location.
#[derive(Debug, PartialEq, Eq)]
pub struct EvidenceLocation {
    /// New-side byte offset, relative to the original finding path.
    pub offset: usize,
    /// Up to one hex row from the matching offset. Empty for an unavailable window.
    pub bytes: Vec<u8>,
    /// Recorded new symbol or string intersecting the finding, if any.
    pub addition: Option<(&'static str, String)>,
}

impl Change<'_> {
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
                let mut spans = spans(file, finding).take(8).collect::<Vec<_>>();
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
                    let reader = binary.get_or_insert_with(|| {
                        let path = if file.path == crate::ROOT {
                            self.new.path.to_path_buf()
                        } else {
                            self.new.path.join(&file.path)
                        };
                        std::fs::File::open(path).ok()
                    });
                    locations(file, &spans, |offset, bytes| {
                        let file = reader.as_mut()?;
                        file.seek(SeekFrom::Start(offset as u64)).ok()?;
                        file.read(bytes).ok()
                    })
                } else {
                    locations(file, &spans, |_, _| None)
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
                let before = before.and_then(super::bytes);
                if super::is_binary(&after) {
                    for (key, spans) in requests {
                        result.insert(
                            *key,
                            FindingContext::Locations(locations(file, spans, |offset, bytes| {
                                after.get(offset..)?.read(bytes).ok()
                            })),
                        );
                    }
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
                for (key, spans) in requests {
                    let ranges = super::evidence_lines(&after, spans);
                    if let Some(rows) = associated_lines(&patch, &ranges) {
                        result.insert(*key, FindingContext::Source(rows));
                    }
                }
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
    mut read: impl FnMut(usize, &mut [u8]) -> Option<usize>,
) -> Vec<EvidenceLocation> {
    spans
        .iter()
        .take(3)
        .map(|&[offset, len]| {
            // Match the original span, but keep a full row even for a short
            // import, a non-text match, or a span longer than our read bound.
            let mut buffer = [0; 192];
            let size = len.clamp(16, buffer.len());
            let count = read(offset, &mut buffer[..size]).unwrap_or(0);
            let captured = &buffer[..count];
            let addition = (|| {
                let bytes = captured.get(..len)?;
                let fragment = std::str::from_utf8(bytes).ok()?;
                if fragment.is_empty() || fragment.chars().any(char::is_control) {
                    return None;
                }
                if let Some(symbol) =
                    file.scopes
                        .symbols
                        .iter()
                        .flat_map(|s| &s.added)
                        .find(|row| {
                            row.symbol == fragment
                                || fragment.strip_prefix('_') == Some(row.symbol.as_str())
                        })
                {
                    let kind = match symbol.kind {
                        SymbolKind::Import => "import",
                        SymbolKind::Export => "export",
                    };
                    return Some((kind, symbol.symbol.clone()));
                }
                file.scopes
                    .strings
                    .iter()
                    .flat_map(|s| &s.added)
                    .find(|row| row.value == fragment)
                    .map(|row| ("string", row.value.clone()))
            })();
            EvidenceLocation {
                offset,
                bytes: captured.iter().copied().take(16).collect(),
                addition,
            }
        })
        .collect()
}

fn associated_lines(
    patch: &str,
    ranges: &[std::ops::RangeInclusive<usize>],
) -> Option<Vec<DiffLine>> {
    if ranges.is_empty() {
        return None;
    }
    let mut starts = patch
        .match_indices("\n@@ ")
        .map(|(start, _)| start + 1)
        .peekable();
    while let Some(start) = starts.next() {
        let hunk = patch.get(start..starts.peek().copied().unwrap_or(patch.len()))?;
        if let Some((focus, _, _)) = llm::hunk_additions(hunk).find(|(_, line, _)| {
            line.is_some_and(|line| ranges.iter().any(|range| range.contains(&line)))
        }) {
            return numbered(hunk, focus);
        }
    }
    None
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
    /// A few lines per finding path. Use the empty path for the artifact itself.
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

fn numbered(hunk: &str, focus: usize) -> Option<Vec<DiffLine>> {
    let mut lines = hunk.lines();
    let header = lines.next()?.strip_prefix("@@ -")?;
    let start = |range: &str| range.split([',', ' ']).next()?.parse::<usize>().ok();
    let (a, b) = header.split_once(" +")?;
    let (mut old, mut new) = (start(a)?, start(b)?);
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
}
