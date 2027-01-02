//! The changed text of a release, as one unified diff.
//!
//! For a person to read. The findings are not made from it, so a file that
//! cannot be shown here is named and never silently left out.

use std::borrow::Cow;
use std::cell::{Ref, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, Read as _, Write};
use std::ops::RangeInclusive;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use cleave::types::{FileDiffEntry, FileStatus};
use cleave::{ArchiveMembers, Criticality};

use crate::{MEMBER, ROOT, diff_path, interdiff};

mod inventory;
pub use inventory::{Delta, FileChange};
mod preview;
pub(crate) use preview::unmask;
pub use preview::{DiffLine, EvidenceLocation, FindingContext, FindingContexts, MatchedLine};

mod deb;
mod jvm;

/// Separates a file from something decoded out of it.
pub(crate) const DECODED: &str = "##";
/// A diff is quadratic at worst. Past this it settles for coarser hunks,
/// which still turn the old file into the new one.
pub(crate) const PATIENCE: Duration = Duration::from_secs(5);

/// The most excerpts of long lines taken from one file.
const WINDOWS: usize = 3;
/// How much of one piece of evidence such an excerpt shows, and of the line
/// on each side of it.
const WINDOW_EVIDENCE: usize = 240;
const WINDOW_CONTEXT: usize = 120;

/// One file's part of the patch, by its path as a reader knows it.
#[derive(Debug)]
pub(crate) struct Section {
    pub(crate) path: String,
    pub(crate) text: Vec<u8>,
    /// Whether `text` is the change, and not only word that there is one.
    pub(crate) shown: bool,
    /// Newly visible strings from a binary.
    pub(crate) binary_hints: Vec<String>,
    /// Verified new calls and surrounding JVM instructions.
    pub(crate) jvm_method: Option<String>,
    /// The first line of the publisher's description in package metadata.
    pub(crate) description_line: Option<usize>,
    /// New-side lines owning evidence for a gained flow trait.
    pub(crate) flow_lines: Vec<RangeInclusive<usize>>,
    /// New-side lines supporting a strong finding about the change.
    pub(crate) behavior_lines: Vec<RangeInclusive<usize>>,
    /// New evidence inside lines too long to show, the gravest first.
    pub(crate) windows: Vec<Window>,
    /// Location for readers only. Never counts as model corroboration.
    pub(crate) preview_line: Option<usize>,
    /// When the file is itself a patch, its change told for each file it
    /// patches. Easier to follow than `text`, which is then a diff of a diff.
    pub(crate) patched: Vec<Section>,
}

/// The text around new evidence in one long line, as a minified bundle has.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) line: usize,
    pub(crate) text: String,
    /// Whether a citation of it can corroborate an opinion.
    pub(crate) corroborates: bool,
}

/// The unified diff of every changed, added and removed text file, by file.
///
/// The comparison says which files its rules saw a change in, and pairs them.
/// Any other file, a changelog say, is held against its older self here.
pub(crate) fn sections(
    old: &Path,
    new: &Path,
    compared: &cleave::AnalysisReport,
) -> Result<Vec<Section>> {
    sections_for(old, new, compared, None)
}

#[allow(clippy::too_many_lines)] // Collect the evidence, then read changed members once.
fn sections_for(
    old: &Path,
    new: &Path,
    compared: &cleave::AnalysisReport,
    selected: Option<&[&str]>,
) -> Result<Vec<Section>> {
    let mut embedded = HashMap::<String, Vec<usize>>::new();
    let mut native = HashMap::<String, Vec<[usize; 2]>>::new();
    let mut scripts = HashMap::<String, Vec<ScriptSpan>>::new();
    let mut java = HashMap::<String, Vec<Vec<jvm::Evidence<'_>>>>::new();
    let mut release_gains = None;
    if selected.is_none()
        && let Some(diff) = &compared.diff
    {
        for file in &diff.files {
            if matches!(file.file_type.as_deref(), Some("class" | "java_class")) {
                let spans: Vec<_> = file
                    .findings
                    .iter()
                    .filter(|finding| finding.crit >= Criticality::Suspicious)
                    .map(jvm_evidence)
                    .filter(|spans| spans.len() >= 2)
                    .take(8)
                    .collect();
                if !spans.is_empty() {
                    java.insert(crate::shown_path(&file.path), spans);
                }
            }
            if matches!(file.file_type.as_deref(), Some("elf" | "macho" | "pe"))
                && !file.path.contains(DECODED)
            {
                let spans: Vec<_> = file
                    .scopes
                    .traits
                    .iter()
                    .flat_map(|traits| &traits.added)
                    .filter(|gain| gain.crit >= cleave::Criticality::Notable)
                    .flat_map(trait_spans)
                    .take(24)
                    .collect();
                if !spans.is_empty() {
                    native.insert(crate::shown_path(&file.path), spans);
                }
            }
            if file.status == FileStatus::Added
                && let Some((parent, offset)) = file.path.rsplit_once("##shell@0x")
                && let Ok(offset) = usize::from_str_radix(offset, 16)
            {
                let offsets = embedded.entry(crate::shown_path(parent)).or_default();
                if offsets.len() < 8 {
                    offsets.push(offset);
                }
            }
            if file.status == FileStatus::Added
                && let Some((parent, offset)) = file.path.rsplit_once("##javascript@0x")
                && let Ok(base) = usize::from_str_radix(offset, 16)
            {
                let release_gains = release_gains.get_or_insert_with(|| {
                    let mut by_path = HashMap::<String, HashSet<String>>::new();
                    for finding in crate::gained(compared) {
                        by_path.entry(finding.path).or_default().insert(finding.id);
                    }
                    by_path
                });
                let Some(gains) = release_gains.get(&crate::shown_path(&file.path)) else {
                    continue;
                };
                let spans = file
                    .scopes
                    .traits
                    .iter()
                    .flat_map(|traits| &traits.added)
                    .filter(|gain| gains.contains(&gain.id))
                    .filter_map(|gain| {
                        let [offset, len] = trait_spans(gain).next()?;
                        Some(ScriptSpan {
                            base,
                            start: base.checked_add(offset)?,
                            len,
                            criticality: gain.crit,
                            confidence: gain.conf,
                        })
                    })
                    .take(24);
                scripts
                    .entry(crate::shown_path(parent))
                    .or_default()
                    .extend(spans);
            }
        }
    }
    let mut out = Vec::new();
    let scope = (selected, Some(preview::MAX_BYTES));
    visit(old, new, compared, scope, |file, name, before, after| {
        // A terminal preview never needs a whole large source or an interdiff.
        if selected.is_some() && [before.as_ref(), after.as_ref()].into_iter().any(
            |side| matches!(side, Some(Content::Bytes(bytes)) if bytes.len() > preview::MAX_BYTES),
        ) {
            return Ok(());
        }
        let mut text = Vec::new();
        let mut patched = Vec::new();
        let flow_key = if name == "artifact" { "" } else { name };
        let jvm_method = match (java.remove(flow_key), before.as_ref(), after.as_ref()) {
            (Some(spans), None, Some(Content::Bytes(new))) => {
                jvm::changed_method(None, new, &spans)
            }
            (Some(spans), Some(Content::Bytes(old)), Some(Content::Bytes(new))) => {
                jvm::changed_method(Some(old), new, &spans)
            }
            _ => None,
        };
        let mut binary_hints =
            if selected.is_none() && name.ends_with(".class") && jvm_method.is_none() {
                java_hints(before.as_ref(), after.as_ref())
            } else {
                native.remove(flow_key).map_or_else(Vec::new, |spans| {
                    native_strings(before.as_ref(), after.as_ref(), &spans)
                })
            };
        if binary_hints.is_empty()
            && let Some(offsets) = embedded.get(flow_key)
        {
            binary_hints = embedded_shell(before.as_ref(), after.as_ref(), offsets);
        }
        if let Some(spans) = scripts.remove(flow_key) {
            binary_hints.extend(script_lines(before.as_ref(), after.as_ref(), spans));
        }
        let (flow_lines, behavior_lines, preview_line) = match (file, &after) {
            (Some(file), Some(Content::Bytes(bytes))) => (
                evidence_lines(bytes, &flow_spans(file)),
                evidence_lines(bytes, &corroborating_spans(file)),
                preview::location(file, bytes),
            ),
            _ => (Vec::new(), Vec::new(), None),
        };
        let windows = match (file, &after) {
            (Some(file), Some(Content::Bytes(new))) if selected.is_none() => {
                let old = match &before {
                    Some(Content::Bytes(old)) => &old[..],
                    _ => &[],
                };
                evidence_windows(file, old, new)
            }
            _ => Vec::new(),
        };
        let description_line = package_description_line(name, after.as_ref());
        let shown = changed(
            name,
            before,
            after,
            &mut text,
            selected.is_none().then_some(&mut patched),
        )?;
        if !text.is_empty() {
            out.push(Section {
                path: name.to_owned(),
                text,
                shown,
                binary_hints,
                jvm_method,
                description_line,
                flow_lines,
                behavior_lines,
                windows,
                preview_line,
                patched,
            });
        }
        Ok(())
    })?;
    Ok(out)
}

fn package_description_line(path: &str, content: Option<&Content<'_>>) -> Option<usize> {
    let wheel = path
        .rsplit_once('/')
        .is_some_and(|(dir, name)| dir.ends_with(".dist-info") && name == "METADATA");
    if !wheel && path.rsplit(['/', '!']).next() != Some("PKG-INFO") {
        return None;
    }
    let Some(Content::Bytes(bytes)) = content else {
        return None;
    };
    let header = bytes.get(..bytes.len().min(64 * 1024))?;
    let start = [b"\n\n".as_slice(), b"\r\n\r\n"]
        .into_iter()
        .filter_map(|separator| {
            memchr::memmem::find(header, separator).map(|end| end + separator.len())
        })
        .min()?;
    Some(memchr::memchr_iter(b'\n', &header[..start]).count() + 1)
}

struct ScriptSpan {
    base: usize,
    start: usize,
    len: usize,
    criticality: Criticality,
    confidence: f32,
}

/// Show complete printable lines around added JavaScript findings in a
/// binary. A decoded offset can refer to encoded bytes, so check the slice
/// and leave out lines already present anywhere in the older binary.
fn script_lines(
    before: Option<&Content<'_>>,
    after: Option<&Content<'_>>,
    mut spans: Vec<ScriptSpan>,
) -> Vec<String> {
    let old = match before {
        Some(Content::Bytes(bytes)) => &bytes[..],
        None => &[],
        _ => return Vec::new(),
    };
    let Some(Content::Bytes(new)) =
        after.filter(|content| matches!(content, Content::Bytes(bytes) if is_binary(bytes)))
    else {
        return Vec::new();
    };
    spans.sort_by(|a, b| {
        b.criticality
            .cmp(&a.criticality)
            .then(b.confidence.total_cmp(&a.confidence))
    });
    let mut seen = HashSet::new();
    spans
        .into_iter()
        .filter_map(|span| {
            let end = span.start.checked_add(span.len)?;
            let lower = span.start.saturating_sub(160).max(span.base);
            let prefix = new.get(lower..span.start)?;
            let suffix = new.get(span.start..new.len().min(end.saturating_add(160)))?;
            let start = memchr::memrchr2(b'\n', 0, prefix)
                .map(|i| lower + i + 1)
                .or_else(|| (lower == span.base).then_some(lower))?;
            let stop = memchr::memchr2(b'\n', 0, suffix)?;
            let stop = span.start + stop;
            if stop - start > 180 || stop < end {
                return None;
            }
            let line = std::str::from_utf8(new.get(start..stop)?).ok()?.trim();
            (line.len() >= 8
                && line.bytes().all(|b| matches!(b, b' '..=b'~' | b'\t'))
                && seen.insert(line)
                && memchr::memmem::find(old, line.as_bytes()).is_none())
            .then(|| line.to_owned())
        })
        .take(4)
        .collect()
}

fn trait_spans(change: &cleave::types::TraitChange) -> impl Iterator<Item = [usize; 2]> {
    change.spans.iter().filter_map(|&[start, len]| {
        Some([usize::try_from(start).ok()?, usize::try_from(len).ok()?])
    })
}

fn finding_byte_spans(finding: &cleave::Finding) -> impl Iterator<Item = [usize; 2]> {
    cleave::types::finding_spans(finding)
        .into_iter()
        .filter_map(|[start, len]| Some([usize::try_from(start).ok()?, usize::try_from(len).ok()?]))
}

fn jvm_evidence(finding: &cleave::Finding) -> Vec<jvm::Evidence<'_>> {
    let mut evidence = Vec::new();
    for [offset, len] in finding_byte_spans(finding) {
        if len == 0 {
            continue;
        }
        let mut symbols = finding
            .evidence
            .iter()
            .filter(|item| item.method == "symbol" && item.offsets.contains(&(offset as u64)))
            .filter_map(|item| item.value.rsplit_once('.'))
            .peekable();
        if symbols.peek().is_none() {
            evidence.push(jvm::Evidence {
                offset,
                symbol: None,
            });
        } else {
            evidence.extend(symbols.map(|symbol| jvm::Evidence {
                offset,
                symbol: Some(symbol),
            }));
        }
    }
    evidence
}

/// Corroborate an addition through the gained evidence cited by a diff rule.
/// Suspicious rules need an explicitly cited data-flow trait.
fn corroborating_spans(file: &cleave::types::FileDiffEntry) -> Vec<[usize; 2]> {
    let mut spans = Vec::new();
    for finding in &file.findings {
        if finding
            .id
            .strip_prefix("objectives/execution/interpreter/eval/request-input")
            .is_some_and(|suffix| suffix.starts_with("::") || suffix.starts_with('/'))
        {
            spans.extend(finding_byte_spans(finding));
        } else {
            let cited = |gain: &&cleave::types::TraitChange| {
                finding.trait_refs.iter().any(|id| id.as_str() == gain.id)
            };
            match finding.crit {
                Criticality::Hostile => spans.extend(
                    file.scopes
                        .traits
                        .iter()
                        .flat_map(|traits| &traits.added)
                        .filter(cited)
                        .flat_map(trait_spans),
                ),
                Criticality::Suspicious => {
                    spans.extend(gained_flows(file).filter(cited).flat_map(trait_spans));
                }
                _ => {}
            }
        }
    }
    // High-confidence gained `objectives/*` findings (crit >= suspicious,
    // matching grading's 0.76 confidence bar) on added lines also corroborate
    // a drift LLM citation on the same hunk (backdoors, RCEs, webshells,
    // loaders, SSH implants — not just the narrow HTTP/stdin flow whitelist).
    for gain in file
        .scopes
        .traits
        .iter()
        .flat_map(|traits| &traits.added)
        .filter(|gain| {
            gain.crit >= Criticality::Suspicious
                && gain.conf >= 0.76
                && gain.id.starts_with("objectives/")
        })
    {
        spans.extend(trait_spans(gain));
    }
    spans
}

fn flow_spans(file: &cleave::types::FileDiffEntry) -> Vec<[usize; 2]> {
    let mut spans: Vec<_> = gained_flows(file).flat_map(trait_spans).collect();
    if spans.is_empty() && !file.findings.is_empty() && gained_flows(file).next().is_some() {
        // Older reports carry locations on the diff finding. A single
        // reference to the gained flow keeps those locations attributable.
        spans.extend(
            file.findings
                .iter()
                .filter(|finding| {
                    let [reference] = finding.trait_refs.as_slice() else {
                        return false;
                    };
                    gained_flows(file).any(|gain| gain.id == reference.as_str())
                })
                .flat_map(finding_byte_spans),
        );
    }
    spans
}

/// Expose printable evidence Cleave attributed to a new-side finding. The
/// comparison only says the bytes are new to this file.
fn native_strings(
    before: Option<&Content<'_>>,
    after: Option<&Content<'_>>,
    spans: &[[usize; 2]],
) -> Vec<String> {
    let old = match before {
        Some(Content::Bytes(bytes)) => &bytes[..],
        None => &[],
        _ => return Vec::new(),
    };
    let Some(Content::Bytes(new)) = after else {
        return Vec::new();
    };
    let mut selected: Vec<&str> = Vec::new();
    for &[start, len] in spans {
        if !(8..=256).contains(&len) {
            continue;
        }
        let Some(bytes) = new.get(start..start.saturating_add(len)) else {
            continue;
        };
        if !bytes
            .iter()
            .all(|b| matches!(b, b' '..=b'~' | b'\r' | b'\n' | b'\t'))
        {
            continue;
        }
        let Ok(value) = std::str::from_utf8(bytes) else {
            continue;
        };
        if selected.iter().any(|seen| seen.contains(value))
            || memchr::memmem::find(old, bytes).is_some()
        {
            continue;
        }
        selected.push(value);
        if selected.len() == 4 {
            break;
        }
    }
    selected.into_iter().map(|s| s.trim().to_owned()).collect()
}

pub(crate) fn gained_flows(
    file: &cleave::types::FileDiffEntry,
) -> impl Iterator<Item = &cleave::types::TraitChange> {
    const SHELL_PIPELINE: &str = "micro-behaviors/process/deploy/interpreter-stdin/network";
    const DIRECTORIES: &[&str] = &[
        "micro-behaviors/communications/http/request/credential-body-flow",
        "micro-behaviors/communications/http/request/environment-body-flow",
        "micro-behaviors/communications/http/request/header-body-flow",
        SHELL_PIPELINE,
        "objectives/execution/interpreter-stdin/network/shell/process-call",
    ];
    file.scopes
        .traits
        .iter()
        .flat_map(|traits| &traits.added)
        .filter(|gain| gain.crit >= Criticality::Notable && gain.conf >= 0.76)
        .filter(|gain| {
            DIRECTORIES.iter().any(|prefix| {
                // Broad pipeline traits also match command strings printed by
                // programs. Outside shell source, require a process-call flow.
                if *prefix == SHELL_PIPELINE
                    && !matches!(
                        file.file_type.as_deref(),
                        Some("shell" | "batch" | "powershell")
                    )
                {
                    return false;
                }
                gain.id
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/') || rest.starts_with("::"))
            })
        })
}

fn evidence_lines(bytes: &[u8], spans: &[[usize; 2]]) -> Vec<RangeInclusive<usize>> {
    // Visit both endpoints in order so the source is searched only once.
    let mut endpoints = Vec::with_capacity(spans.len() * 2);
    let mut ranges = Vec::with_capacity(spans.len());
    for &[first, len] in spans {
        let Some(last) = len.checked_sub(1).and_then(|len| first.checked_add(len)) else {
            continue;
        };
        if last >= bytes.len() {
            continue;
        }
        let index = ranges.len();
        ranges.push([0, 0]);
        endpoints.extend([(first, index, 0), (last, index, 1)]);
    }
    endpoints.sort_unstable();
    let mut newlines = memchr::memchr_iter(b'\n', bytes).peekable();
    let mut line = 1;
    for (offset, index, side) in endpoints {
        while newlines.next_if(|newline| *newline < offset).is_some() {
            line += 1;
        }
        ranges[index][side] = line;
    }
    ranges
        .into_iter()
        .map(|[first, last]| first..=last)
        .collect()
}

/// Show what the gravest new findings rest on where their line is too long for
/// an excerpt of the patch. Evidence the older file also has is left out.
fn evidence_windows(file: &FileDiffEntry, old: &[u8], new: &[u8]) -> Vec<Window> {
    if is_binary(new) {
        return Vec::new();
    }
    let mut gains: Vec<_> = file
        .scopes
        .traits
        .iter()
        .flat_map(|traits| &traits.added)
        .filter(|gain| gain.crit >= Criticality::Suspicious)
        .collect();
    if gains.is_empty() {
        return Vec::new();
    }
    gains.sort_by(|a, b| b.crit.cmp(&a.crit).then(b.conf.total_cmp(&a.conf)));
    let corroborating: HashSet<_> = corroborating_spans(file).into_iter().collect();
    let mut windows = Vec::new();
    let mut shown: Vec<std::ops::Range<usize>> = Vec::new();
    for span in gains.into_iter().flat_map(trait_spans).take(64) {
        let [start, len] = span;
        let end = start.saturating_add(len.min(WINDOW_EVIDENCE));
        let Some(evidence) = new.get(start..end).filter(|bytes| !bytes.is_empty()) else {
            continue;
        };
        let line = memchr::memrchr(b'\n', &new[..start]).map_or(0, |at| at + 1);
        let stop = memchr::memchr(b'\n', &new[start..]).map_or(new.len(), |at| start + at);
        if stop - line <= crate::llm::LONG_LINE
            || shown.iter().any(|range| range.contains(&start))
            || memchr::memmem::find(old, evidence).is_some()
        {
            continue;
        }
        let range = start.saturating_sub(WINDOW_CONTEXT).max(line)
            ..end.saturating_add(WINDOW_CONTEXT).min(stop);
        windows.push(Window {
            line: memchr::memchr_iter(b'\n', &new[..start]).count() + 1,
            text: String::from_utf8_lossy(&new[range.clone()]).into_owned(),
            corroborates: corroborating.contains(&span),
        });
        shown.push(range);
        if windows.len() == WINDOWS {
            break;
        }
    }
    windows
}

/// Read a plain, NUL-terminated string at a leaf offset reported by Cleave.
/// Reject old copies at any offset, since linking can move a string unchanged.
fn embedded_shell(
    before: Option<&Content<'_>>,
    after: Option<&Content<'_>>,
    offsets: &[usize],
) -> Vec<String> {
    let old = match before {
        Some(Content::Bytes(bytes)) => &bytes[..],
        None => &[],
        _ => return Vec::new(),
    };
    let Some(Content::Bytes(new)) = after else {
        return Vec::new();
    };
    if !new.starts_with(b"\x7fELF") {
        return Vec::new();
    }
    let strings: Vec<_> = offsets
        .iter()
        .filter_map(|&offset| {
            let window = new.get(offset..new.len().min(offset.saturating_add(1024)))?;
            let end = memchr::memchr(0, window)?;
            let text = std::str::from_utf8(&window[..end]).ok()?;
            (end >= 8
                && text
                    .bytes()
                    .all(|b| matches!(b, b' '..=b'~' | b'\n' | b'\r' | b'\t'))
                && memchr::memmem::find(old, text.as_bytes()).is_none())
            .then(|| text.to_owned())
        })
        .collect();
    if strings.is_empty() {
        return new_http_urls(old, new);
    }
    strings
}

/// Parse a bounded HTTP literal beginning at the supplied offset.
pub(super) fn http_literal(rest: &[u8]) -> Option<(&str, &str)> {
    if !rest.starts_with(b"https://") && !rest.starts_with(b"http://") {
        return None;
    }
    let end = rest
        .iter()
        .take(181)
        .position(|b| !matches!(b, b'!'..=b'~') || matches!(b, b'"' | b'\'' | b'<' | b'>'))?;
    let url = std::str::from_utf8(&rest[..end]).ok()?;
    let (_, destination) = url.split_once("://")?;
    let host = destination.split(['/', '?', '#', ':']).next()?;
    host.contains('.').then_some((url, host))
}

/// A binary can contain a URL even when a reported leaf has no direct text
/// at its offset. A URL is a lead for interpretation, with no execution claim.
fn new_http_urls(old: &[u8], new: &[u8]) -> Vec<String> {
    let mut seen = HashSet::new();
    memchr::memmem::find_iter(new, b"http")
        .take(32)
        .filter_map(|offset| {
            let (url, _) = http_literal(&new[offset..])?;
            (seen.insert(url) && memchr::memmem::find(old, url.as_bytes()).is_none())
                .then(|| url.to_owned())
        })
        .take(4)
        .collect()
}

fn java_hints(before: Option<&Content<'_>>, after: Option<&Content<'_>>) -> Vec<String> {
    let Some(Content::Bytes(new)) = after.filter(|_| !matches!(before, Some(Content::Unreadable)))
    else {
        return Vec::new();
    };
    let mut seen: HashSet<_> = match before {
        Some(Content::Bytes(old)) => java_constants(old).collect(),
        _ => HashSet::new(),
    };
    java_constants(new)
        .filter(|part| seen.insert(part))
        .take(24)
        .map(str::to_owned)
        .collect()
}

fn java_constants(class: &[u8]) -> impl Iterator<Item = &str> {
    let count = (|| {
        class.strip_prefix(b"\xca\xfe\xba\xbe")?;
        Some(u16::from_be_bytes(class.get(8..10)?.try_into().ok()?))
    })();
    let mut remaining = count.unwrap_or_default().saturating_sub(1);
    let mut pool = class
        .get(10..class.len().min(512 * 1024))
        .unwrap_or_default();
    std::iter::from_fn(move || {
        while remaining > 0 {
            let (&tag, tail) = pool.split_first()?;
            remaining -= 1;
            let size = match tag {
                1 => {
                    let (len, text) = tail.split_at_checked(2)?;
                    let size = u16::from_be_bytes(len.try_into().ok()?) as usize;
                    let (value, rest) = text.split_at_checked(size)?;
                    pool = rest;
                    if (4..=180).contains(&size) && value.iter().all(|b| matches!(b, b' '..=b'~')) {
                        return std::str::from_utf8(value).ok();
                    }
                    continue;
                }
                3 | 4 | 9..=12 | 17 | 18 => 4,
                5 | 6 => {
                    remaining = remaining.checked_sub(1)?;
                    8
                }
                7 | 8 | 16 | 19 | 20 => 2,
                15 => 3,
                _ => return None,
            };
            pool = tail.get(size..)?;
        }
        None
    })
}

pub(crate) fn write(
    old: &Path,
    new: &Path,
    compared: &cleave::AnalysisReport,
    out: &mut impl Write,
) -> Result<()> {
    visit(
        old,
        new,
        compared,
        (None, None),
        |_, name, before, after| {
            changed(name, before, after, out, None)?;
            Ok(())
        },
    )
}

pub(crate) fn visit(
    old: &Path,
    new: &Path,
    compared: &cleave::AnalysisReport,
    (selected, max_bytes): (Option<&[&str]>, Option<usize>),
    mut emit: impl FnMut(
        Option<&FileDiffEntry>,
        &str,
        Option<Content<'_>>,
        Option<Content<'_>>,
    ) -> io::Result<()>,
) -> Result<()> {
    let Some(diff) = &compared.diff else {
        return Ok(());
    };
    let debs = diff
        .files
        .iter()
        .filter(|file| file.file_type.as_deref() == Some("deb") && !file.path.contains(MEMBER))
        .map(|file| file.path.as_str())
        .collect();
    let (old, new) = readers_with_debs(old, new, &debs, selected)?;
    // Modified pairs already identify both sides. Only a one-sided entry
    // needs an index to recover a member absent from the compact report.
    let indexed = selected.is_none_or(|paths| {
        diff.files.iter().any(|f| {
            matches!(f.status, FileStatus::Added | FileStatus::Removed)
                && paths.contains(&crate::shown_path(&f.path).as_str())
        })
    });
    let (before, after) = if indexed {
        (old.paths(), new.paths())
    } else {
        Default::default()
    };
    let mut seen = BTreeSet::new();
    for file in &diff.files {
        // What was decoded out of a file changes with the file itself.
        if file.status == FileStatus::Unchanged || file.path.contains(DECODED) {
            continue;
        }
        let name = crate::shown_path(&file.path);
        if let Some(paths) = selected {
            if !paths.contains(&name.as_str()) {
                continue;
            }
            // Skip oversized standalone files before reading their contents.
            // Archive members are bounded after extraction.
            if let Some(limit) = max_bytes
                && !file.path.contains(MEMBER)
                && [&old, &new].into_iter().any(|reader| {
                    reader
                        .on_disk(&file.path)
                        .metadata()
                        .is_ok_and(|m| m.len() > limit as u64)
                })
            {
                continue;
            }
        } else {
            seen.insert(&file.path);
        }
        // A file found inside another that is text is shown by that one.
        if let Some((outer, _)) = file.path.rsplit_once(MEMBER)
            && outer.contains(MEMBER)
            && [&old, &new].into_iter().any(|side| {
                side.nested(outer)
                    .is_ok_and(|entry| matches!(*entry, Nested::Text))
            })
        {
            continue;
        }
        // A newly reported finding can put an existing member on just one
        // side of the report. Use the archive index to recover its baseline.
        let pair = (
            (file.status != FileStatus::Added || before.contains(&file.path))
                .then(|| old.read(&file.path)),
            (file.status != FileStatus::Removed || after.contains(&file.path))
                .then(|| new.read(&file.path)),
        );
        let name = if name.is_empty() { "artifact" } else { &name };
        emit(Some(file), name, pair.0.transpose()?, pair.1.transpose()?)?;
    }
    if selected.is_some() {
        return Ok(());
    }
    for path in before.union(&after).filter(|path| !seen.contains(path)) {
        if before.contains(path) && after.contains(path) && old.same_member(path, &new) {
            continue;
        }
        let there = |side: &BTreeSet<String>| side.contains(path);
        let a = there(&before).then(|| old.read(path)).transpose()?;
        let b = there(&after).then(|| new.read(path)).transpose()?;
        let name = crate::shown_path(path);
        let name = if name.is_empty() { "artifact" } else { &name };
        emit(None, name, a, b)?;
    }
    Ok(())
}

/// Render the unified diff for one file. Interdiffs are only needed for
/// interpretation, where a change to a patch is shown by its target files.
fn changed(
    name: &str,
    before: Option<Content<'_>>,
    after: Option<Content<'_>>,
    out: &mut impl Write,
    patched: Option<&mut Vec<Section>>,
) -> io::Result<bool> {
    match (before, after) {
        (Some(Content::Archive), _) | (_, Some(Content::Archive)) => Ok(false),
        (Some(Content::Unreadable), _) | (_, Some(Content::Unreadable)) => {
            writeln!(out, "Not shown: {name}")?;
            Ok(false)
        }
        (before, after) => {
            let (before, after) = (before.and_then(bytes), after.and_then(bytes));
            if let Some(patched) = patched
                && is_patch(name)
            {
                *patched = patched_files(name, before.as_deref(), after.as_deref());
            }
            section(name, before.as_deref(), after.as_deref(), out)
        }
    }
}

fn is_patch(name: &str) -> bool {
    [".patch", ".diff"].iter().any(|end| name.ends_with(end)) || name.contains("/patches/")
}

/// The change of the patch `name`, for each file it patches. Empty when the
/// patch cannot be read in full.
fn patched_files(name: &str, before: Option<&[u8]>, after: Option<&[u8]>) -> Vec<Section> {
    let (before, after) = (before.unwrap_or_default(), after.unwrap_or_default());
    interdiff::files(before, after)
        .unwrap_or_default()
        .into_iter()
        .map(|(file, hunks)| {
            let path = format!("{name}{MEMBER}{file}");
            let mut text = format!("--- a/{path}\n+++ b/{path}\n").into_bytes();
            text.extend(hunks);
            Section {
                path,
                text,
                shown: true,
                binary_hints: Vec::new(),
                jvm_method: None,
                description_line: None,
                flow_lines: Vec::new(),
                behavior_lines: Vec::new(),
                windows: Vec::new(),
                preview_line: None,
                patched: Vec::new(),
            }
        })
        .collect()
}

/// What a path in a diff holds on one side.
pub(crate) enum Content<'a> {
    Bytes(Cow<'a, [u8]>),
    Archive,
    /// In an archive this cannot open, or nested inside another.
    Unreadable,
}

fn bytes(content: Content<'_>) -> Option<Cow<'_, [u8]>> {
    match content {
        Content::Bytes(bytes) => Some(bytes),
        Content::Archive | Content::Unreadable => None,
    }
}

/// One file's part of the patch, and whether it is text that shows the
/// change. An absent side is `/dev/null`.
fn section(
    name: &str,
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    out: &mut impl Write,
) -> io::Result<bool> {
    let label = |side: &str, there: bool| {
        if there {
            format!("{side}/{name}")
        } else {
            "/dev/null".to_owned()
        }
    };
    let labels = (label("a", old.is_some()), label("b", new.is_some()));
    let (old, new) = (old.unwrap_or_default(), new.unwrap_or_default());
    if old == new {
        return Ok(false);
    }
    if is_binary(old) || is_binary(new) {
        writeln!(out, "Binary files {} and {} differ", labels.0, labels.1)?;
        return Ok(false);
    }
    let diff = similar::TextDiff::configure()
        .timeout(PATIENCE)
        .diff_lines(old, new);
    diff.unified_diff()
        .context_radius(3)
        .header(&labels.0, &labels.1)
        .to_writer(out)?;
    Ok(true)
}

/// As `git` decides it: a NUL near the start.
pub(crate) fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8000)].contains(&0)
}

/// The most read out of one compressed file in an archive.
const MAX_GZIP: u64 = 64 << 20;

/// Reads one side's files by the paths a diff gives them.
pub(crate) struct Reader<'a> {
    root: &'a Path,
    /// Every file, by its path under `root`.
    files: Vec<String>,
    /// Those that are archives this can open.
    archives: HashMap<String, Opened>,
    /// Inner archives are opened once, on demand for paths in the diff.
    nested: RefCell<HashMap<String, Nested>>,
    debs: HashMap<String, deb::Deb>,
}

enum Nested {
    Text,
    /// One compressed file, which a diff takes for an archive of it.
    Gzip(Vec<u8>),
    Archive {
        members: ArchiveMembers,
        _file: tempfile::NamedTempFile,
    },
    Unreadable,
}

struct Opened {
    members: ArchiveMembers,
    /// What `members` reads, when that is not the file itself.
    _file: Option<tempfile::NamedTempFile>,
    /// Every member's name in the archive, by the path a diff gives it.
    names: BTreeMap<String, String>,
}

/// Readers of the two sides of a comparison, opening any `.deb` packages
/// listed in `diff`.
pub(crate) fn readers_for<'a>(
    old: &'a Path,
    new: &'a Path,
    diff: &cleave::DiffReportV1,
) -> Result<(Reader<'a>, Reader<'a>)> {
    let debs = diff_debs(diff);
    readers_with_debs(old, new, &debs, None)
}

/// Reader for the newer side alone, when the older side came from a stored
/// report rather than bytes on disk.
pub(crate) fn reader_for_new<'a>(new: &'a Path, diff: &cleave::DiffReportV1) -> Result<Reader<'a>> {
    let debs = diff_debs(diff);
    Reader::open(new, None, &debs, None)
}

fn diff_debs(diff: &cleave::DiffReportV1) -> HashSet<&str> {
    diff.files
        .iter()
        .filter(|file| file.file_type.as_deref() == Some("deb") && !file.path.contains(MEMBER))
        .map(|file| file.path.as_str())
        .collect()
}

fn readers_with_debs<'a>(
    old: &'a Path,
    new: &'a Path,
    debs: &HashSet<&str>,
    selected: Option<&[&str]>,
) -> Result<(Reader<'a>, Reader<'a>)> {
    fn wrapper_members(names: &[String]) -> Vec<&str> {
        names
            .iter()
            .map(String::as_str)
            .filter(|name| *name != crate::GIT_HEADER)
            .collect()
    }

    let mut old = Reader::open(old, None, debs, selected)?;
    let mut new = Reader::open(new, Some(&old), debs, selected)?;
    for (file, a) in &mut old.archives {
        let Some(b) = new.archives.get_mut(file) else {
            continue;
        };
        let names = |side: &Opened| side.names.values().cloned().collect::<Vec<_>>();
        let (a_names, b_names) = (names(a), names(b));
        // A tar's global PAX header is outside its wrapper directory and can
        // prevent the reader from finding the same wrapper as the scan.
        let aliases = cleave::diff::archive_root_aliases(
            &wrapper_members(&a_names),
            &wrapper_members(&b_names),
        );
        for (side, names) in [(a, a_names), (b, b_names)] {
            side.names = names
                .into_iter()
                .map(|name| {
                    let path = cleave::diff::alias_member(&name, &aliases);
                    (path.unwrap_or_else(|| name.clone()), name)
                })
                .collect();
        }
    }
    Ok((old, new))
}

impl<'a> Reader<'a> {
    fn open(
        root: &'a Path,
        baseline: Option<&Self>,
        debs: &HashSet<&str>,
        selected: Option<&[&str]>,
    ) -> Result<Self> {
        let mut side = Self {
            root,
            files: Vec::new(),
            archives: HashMap::new(),
            nested: RefCell::new(HashMap::new()),
            debs: HashMap::new(),
        };
        for on_disk in crate::grade::files(root)? {
            let file = match on_disk.strip_prefix(root) {
                Ok(inside) if inside != Path::new("") => inside.to_string_lossy().into_owned(),
                _ => ROOT.to_owned(),
            };
            if file != ROOT
                && selected.is_some_and(|paths| !paths.iter().any(|path| split(path).0 == file))
            {
                continue;
            }
            let previous = baseline.and_then(|side| side.archives.get(&file));
            let inner = extension_zip(&on_disk)?;
            let archive = (inner.as_ref()).map_or(on_disk.as_path(), |file| file.path());
            let members = match previous {
                Some(previous) => ArchiveMembers::open_comparing(archive, &previous.members)?,
                None => ArchiveMembers::open(archive)?,
            };
            if let Some(members) = members {
                let names = members.names();
                // Not every archive marks a directory with a slash.
                let parents: HashSet<&str> = (names.iter())
                    .filter_map(|name| Some(name.rsplit_once('/')?.0))
                    .collect();
                let names = (names.iter())
                    .filter(|name| !name.ends_with('/') && !name.contains('!'))
                    .filter(|name| !parents.contains(name.as_str()))
                    .map(|name| (name.clone(), name.clone()))
                    .collect();
                let opened = Opened {
                    members,
                    _file: inner,
                    names,
                };
                side.archives.insert(file.clone(), opened);
            } else if debs.contains(file.as_str())
                && let Some(package) =
                    deb::Deb::open(&on_disk, baseline.and_then(|side| side.debs.get(&file)))?
            {
                side.debs.insert(file.clone(), package);
            }
            side.files.push(file);
        }
        Ok(side)
    }

    fn on_disk(&self, file: &str) -> std::path::PathBuf {
        if file == ROOT {
            self.root.to_path_buf()
        } else {
            self.root.join(file)
        }
    }

    pub(crate) fn read(&self, path: &str) -> Result<Content<'_>> {
        if let Some((container, member)) = path.rsplit_once(MEMBER)
            && container.contains(MEMBER)
        {
            return self.read_nested(container, member);
        }
        let (file, member) = split(path);
        let Some(member) = member else {
            if self.debs.contains_key(file) {
                return Ok(Content::Archive);
            }
            let on_disk = self.on_disk(file);
            if cleave::detect_file_type(&on_disk).is_ok_and(|kind| kind.is_archive()) {
                return Ok(Content::Archive);
            }
            return Ok(Content::Bytes(Cow::Owned(std::fs::read(&on_disk)?)));
        };
        if let Some(package) = self.debs.get(file) {
            return Ok(package
                .member(member)?
                .map_or(Content::Unreadable, Content::Bytes));
        }
        let Some(opened) = self.archives.get(file) else {
            return Ok(Content::Unreadable);
        };
        let name = opened.names.get(member).or_else(|| {
            // When `old` came from a stored report, diff paths may use an
            // aliased wrapper directory (`old-ver/foo` vs `new-ver/foo`).
            let (_, tail) = member.split_once('/')?;
            let mut matches = opened.names.iter().filter_map(|(k, v)| {
                k.split_once('/')
                    .is_some_and(|(_, k_tail)| k_tail == tail)
                    .then_some(v)
            });
            let first = matches.next()?;
            matches.next().is_none().then_some(first)
        });
        let Some(name) = name else {
            return Ok(Content::Unreadable);
        };
        Ok(opened
            .members
            .member_view(name)?
            .map_or(Content::Unreadable, Content::Bytes))
    }

    fn read_nested(&self, container: &str, member: &str) -> Result<Content<'_>> {
        let nested = self.nested(container)?;
        let members = match &*nested {
            Nested::Archive { members, .. } => members,
            Nested::Gzip(bytes) => return Ok(Content::Bytes(Cow::Owned(bytes.clone()))),
            Nested::Text | Nested::Unreadable => return Ok(Content::Unreadable),
        };
        Ok(members
            .member(member)?
            .map_or(Content::Unreadable, |bytes| {
                Content::Bytes(Cow::Owned(bytes))
            }))
    }

    fn nested(&self, container: &str) -> Result<Ref<'_, Nested>> {
        if !self.nested.borrow().contains_key(container) {
            let entry = self.open_nested(container)?;
            self.nested.borrow_mut().insert(container.to_owned(), entry);
        }
        Ref::filter_map(self.nested.borrow(), |cache| cache.get(container))
            .map_err(|_cache| anyhow::anyhow!("nested archive cache entry missing"))
    }

    fn open_nested(&self, container: &str) -> Result<Nested> {
        // Declared source fragments use the same separator. Only real
        // containers open here, and a miss is cached too.
        if container.matches(MEMBER).count() > 4 {
            return Ok(Nested::Unreadable);
        }
        let Content::Bytes(bytes) = self.read(container)? else {
            return Ok(Nested::Unreadable);
        };
        if !is_binary(&bytes) {
            return Ok(Nested::Text);
        }
        if bytes.starts_with(&[0x1f, 0x8b]) {
            let mut packed = flate2::read::MultiGzDecoder::new(&*bytes).take(MAX_GZIP + 1);
            let mut plain = Vec::new();
            let header = packed.by_ref().take(512).read_to_end(&mut plain);
            let tar = plain.get(257..262) == Some(b"ustar");
            if !tar && header.is_ok() {
                // One that is damaged further on, or too large to keep, is as
                // good as unreadable.
                let rest = packed.read_to_end(&mut plain);
                return Ok(if rest.is_ok() && plain.len() as u64 <= MAX_GZIP {
                    Nested::Gzip(plain)
                } else {
                    Nested::Unreadable
                });
            }
        }
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(&bytes)?;
        Ok(
            ArchiveMembers::open(file.path())?.map_or(Nested::Unreadable, |members| {
                Nested::Archive {
                    members,
                    _file: file,
                }
            }),
        )
    }

    fn same_member(&self, path: &str, other: &Self) -> bool {
        let (file, Some(member)) = split(path) else {
            return false;
        };
        if let (Some(before), Some(after)) = (self.debs.get(file), other.debs.get(file)) {
            return before.same_member(member, after);
        }
        let (Some(before), Some(after)) = (self.archives.get(file), other.archives.get(file))
        else {
            return false;
        };
        let (Some(old_name), Some(new_name)) = (before.names.get(member), after.names.get(member))
        else {
            return false;
        };
        before
            .members
            .same_member(old_name, &after.members, new_name)
    }

    /// The path a diff gives each member whose own name it does not use, as
    /// where the directory that holds them all names the version.
    pub(crate) fn aliases(&self) -> HashMap<String, String> {
        let renamed = self.archives.iter().flat_map(|(file, opened)| {
            let inside =
                move |member: &str| diff_path(&format!("{file}{MEMBER}{member}")).to_owned();
            (opened.names.iter())
                .filter(|(path, name)| path != name)
                .map(move |(path, name)| (inside(name), inside(path)))
        });
        renamed.collect()
    }

    /// Every file and member of this side, by the path a diff gives it.
    pub(crate) fn paths(&self) -> BTreeSet<String> {
        let mut paths = BTreeSet::new();
        for file in &self.files {
            if let Some(package) = self.debs.get(file) {
                paths.extend(package.names().map(|m| format!("{file}{MEMBER}{m}")));
                continue;
            }
            match self.archives.get(file) {
                Some(opened) => {
                    paths.extend(opened.names.keys().map(|m| format!("{file}{MEMBER}{m}")));
                }
                None => {
                    paths.insert(file.clone());
                }
            }
        }
        paths
    }
}

/// The ZIP archive in a Chrome extension, whose signatures come before it.
fn extension_zip(path: &Path) -> Result<Option<tempfile::NamedTempFile>> {
    let mut file = std::fs::File::open(path)?;
    let mut head = [0; 16];
    let read = io::Read::read(&mut file, &mut head)?;
    let word = |at: usize| {
        u64::from(u32::from_le_bytes([
            head[at],
            head[at + 1],
            head[at + 2],
            head[at + 3],
        ]))
    };
    if read < head.len() || !head.starts_with(b"Cr24") {
        return Ok(None);
    }
    let start = match word(4) {
        2 => 16 + word(8) + word(12),
        3 => 12 + word(8),
        _ => return Ok(None),
    };
    io::Seek::seek(&mut file, io::SeekFrom::Start(start))?;
    let mut zip = tempfile::NamedTempFile::new()?;
    io::copy(&mut file, &mut zip)?;
    Ok(Some(zip))
}

/// A diff's path as the file on disk and the member of it.
fn split(path: &str) -> (&str, Option<&str>) {
    match path.split_once(MEMBER) {
        Some((file, member)) => (file, Some(member)),
        None => (path, None),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_chrome_extension_is_read_past_its_signatures() -> Result<()> {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        zip.start_file("rules.json", zip::write::SimpleFileOptions::default())?;
        zip.write_all(b"[1]")?;
        let zip = zip.finish()?.into_inner();
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a.crx");
        // The header may itself hold what looks like the start of an archive.
        let signed = b"PK\x03\x04sig";
        for head in [[3, 7, 0].as_slice(), &[2, 3, 4]] {
            let words = head.iter().filter(|word| **word != 0);
            let words: Vec<u8> = words.flat_map(|word| u32::to_le_bytes(*word)).collect();
            std::fs::write(&path, [b"Cr24", words.as_slice(), signed, &zip].concat())?;
            let side = Reader::open(&path, None, &HashSet::new(), None)?;
            let Content::Bytes(bytes) = side.read("<root>!!rules.json")? else {
                panic!("not read");
            };
            assert_eq!(&*bytes, b"[1]");
        }
        // One cut short holds nothing, and is no reason to stop.
        std::fs::write(&path, b"Cr24\x03\0\0\0\xff\xff\xff\xff0000")?;
        assert!(Reader::open(&path, None, &HashSet::new(), None).is_ok());
        Ok(())
    }

    #[test]
    fn evidence_offsets_map_to_source_lines() {
        let lines = evidence_lines(b"one\ntwo\nthree\n", &[[8, 5], [2, 4], [30, 8], [0, 0]]);
        assert_eq!(lines, [3..=3, 1..=2]);
    }

    #[test]
    fn a_single_source_diff_finding_supplies_missing_flow_spans() {
        let id = "micro-behaviors/communications/http/request/credential-body-flow::send";
        let mut file: cleave::types::FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path": "example.sh",
            "status": "changed",
            "scopes": {"traits": {"added": [{
                "id": id,
                "crit": "notable",
                "trait_section": "micro-behaviors"
            }]}}
        }))
        .unwrap();
        file.findings.push(cleave::Finding {
            trait_refs: vec![id.into()],
            precomputed_spans: Some(vec![[12, 5]]),
            ..Default::default()
        });
        assert_eq!(flow_spans(&file), [[12, 5]]);

        file.findings[0].trait_refs.push("another-trait".into());
        assert!(flow_spans(&file).is_empty());
    }

    #[test]
    fn source_process_flow_uses_only_new_behavior_locations() {
        let file: cleave::types::FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path": "Module.java",
            "status": "changed",
            "scopes": {"traits": {"added": [
                {"id": "objectives/execution/interpreter-stdin/network/shell/process-call::example",
                 "crit": "suspicious", "trait_section": "objectives", "spans": [[12, 5]]},
                {"id": "micro-behaviors/communications/http::unrelated",
                 "crit": "notable", "trait_section": "micro-behaviors", "spans": [[24, 4]]}
            ], "removed": [
                {"id": "objectives/execution/interpreter-stdin/network/shell/process-call::old",
                 "crit": "suspicious", "trait_section": "objectives", "spans": [[1, 5]]}
            ]}}
        }))
        .unwrap();
        assert_eq!(flow_spans(&file), [[12, 5]]);
    }

    #[test]
    fn hostile_diff_corroboration_uses_only_cited_gains() {
        let mut file: cleave::types::FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path": "module.txt",
            "status": "changed",
            "scopes": {"traits": {"added": [
                {"id": "test::cited", "crit": "notable", "trait_section": "metadata", "spans": [[12, 5]]},
                {"id": "test::unrelated", "crit": "notable", "trait_section": "metadata", "spans": [[24, 4]]}
            ]}}
        })).unwrap();
        file.findings.push(cleave::Finding {
            crit: cleave::Criticality::Hostile,
            trait_refs: vec!["test::cited".into(), "test::unchanged".into()],
            precomputed_spans: Some(vec![[1, 1]]),
            ..Default::default()
        });
        assert_eq!(corroborating_spans(&file), [[12, 5]]);
        file.findings[0].crit = cleave::Criticality::Suspicious;
        assert!(corroborating_spans(&file).is_empty());
    }

    #[test]
    fn suspicious_diff_corroboration_requires_a_cited_gained_flow_with_locations() {
        let id = "micro-behaviors/communications/http/request/credential-body-flow::send";
        let mut file: cleave::types::FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path": "module.js",
            "status": "changed",
            "scopes": {"traits": {"added": [{
                "id": id, "crit": "notable", "trait_section": "micro-behaviors", "spans": [[12, 5]]
            }]}}
        }))
        .unwrap();
        file.findings.push(cleave::Finding {
            crit: Criticality::Suspicious,
            precomputed_spans: Some(vec![[1, 1]]),
            ..Default::default()
        });
        assert!(corroborating_spans(&file).is_empty());
        file.findings[0].trait_refs.push(id.into());
        assert_eq!(corroborating_spans(&file), [[12, 5]]);
        file.scopes.traits.as_mut().unwrap().added[0].spans.clear();
        assert!(corroborating_spans(&file).is_empty());
    }

    #[test]
    fn confident_gained_severe_objectives_corroborate_hunks() {
        let file: cleave::types::FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path": "src/s_bsd.c",
            "status": "changed",
            "scopes": {"traits": {"added": [
                {"id": "objectives/evasion/masquerade/source-review::logging-named-macro-runs-commands", "crit": "hostile", "conf": 0.95, "trait_section": "objectives", "spans": [[40, 12]]},
                {"id": "objectives/execution/shell::low-conf", "crit": "suspicious", "conf": 0.50, "trait_section": "objectives", "spans": [[60, 8]]},
                {"id": "micro-behaviors/process/exec::exec", "crit": "suspicious", "conf": 0.95, "trait_section": "micro-behaviors", "spans": [[80, 6]]}
            ]}}
        }))
        .unwrap();
        assert_eq!(corroborating_spans(&file), [[40, 12]]);
    }

    #[test]
    fn printed_pipeline_traits_need_a_process_call_outside_shell_source() {
        let mut file: cleave::types::FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path": "src/index.js", "status": "added", "file_type": "javascript",
            "scopes": {"traits": {"added": [
                {"id": "micro-behaviors/process/deploy/interpreter-stdin/network::curl-pipe-shell", "crit": "notable", "conf": 0.95, "trait_section": "micro-behaviors", "spans": [[20, 24]]},
                {"id": "objectives/execution/interpreter-stdin/network/shell/process-call::fixture", "crit": "notable", "conf": 0.95, "trait_section": "objectives", "spans": [[40, 30]]}
            ]}}
        })).unwrap();
        assert_eq!(flow_spans(&file), [[40, 30]]);
        file.file_type = Some("shell".to_owned());
        assert_eq!(flow_spans(&file), [[20, 24], [40, 30]]);
    }

    #[test]
    fn binary_evidence_contains_only_new_printable_spans() {
        let before = Content::Bytes(Cow::Borrowed(b"old text\0"));
        let after = Content::Bytes(Cow::Borrowed(b"new text\0old text\0\xffdata"));
        let spans = [[0, 8], [9, 8], [17, 8], [99, 100]];
        assert_eq!(
            native_strings(Some(&before), Some(&after), &spans),
            ["new text"]
        );
        assert!(native_strings(Some(&Content::Unreadable), Some(&after), &spans).is_empty());
    }

    fn patch(old: Option<&[u8]>, new: Option<&[u8]>) -> String {
        let mut out = Vec::new();
        section("a.js", old, new, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_changed_file_is_a_unified_diff() {
        assert_eq!(
            patch(Some(b"one\ntwo\n"), Some(b"one\nthree\n")),
            "--- a/a.js\n+++ b/a.js\n@@ -1,2 +1,2 @@\n one\n-two\n+three\n"
        );
    }

    #[test]
    fn an_absent_side_is_dev_null() {
        assert!(patch(None, Some(b"x\n")).starts_with("--- /dev/null\n+++ b/a.js\n"));
        assert!(patch(Some(b"x\n"), None).starts_with("--- a/a.js\n+++ /dev/null\n"));
    }

    #[test]
    fn reads_a_changed_file_inside_a_nested_tar() -> Result<()> {
        fn tar_bytes(name: &str, contents: &[u8]) -> Result<Vec<u8>> {
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(contents.len() as u64);
            tar.append_data(&mut header, name, contents)?;
            Ok(tar.into_inner()?)
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("example.gem");
        let inner = tar_bytes("lib/example.rb", b"example\n")?;
        std::fs::write(&path, tar_bytes("data.tar", &inner)?)?;
        let reader = Reader::open(&path, None, &HashSet::new(), None)?;
        let bytes = super::bytes(reader.read("<root>!!data.tar!!lib/example.rb")?);
        assert_eq!(bytes.as_deref(), Some(b"example\n".as_slice()));
        Ok(())
    }

    #[test]
    fn a_directory_of_an_archive_is_not_one_of_its_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a.tar");
        let mut tar = tar::Builder::new(std::fs::File::create(&path)?);
        for (name, kind, contents) in [
            ("lib/core", tar::EntryType::Directory, ""),
            ("lib/core/a.dart", tar::EntryType::Regular, "a\n"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(0o644);
            header.set_size(contents.len() as u64);
            tar.append_data(&mut header, name, contents.as_bytes())?;
        }
        tar.finish()?;
        let reader = Reader::open(&path, None, &HashSet::new(), None)?;
        let paths = reader.paths();
        assert!(
            paths.iter().any(|path| path.ends_with("lib/core/a.dart")),
            "{paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.ends_with("lib/core")),
            "{paths:?}"
        );
        Ok(())
    }

    #[test]
    fn shows_only_new_java_constants() {
        let old = Content::Bytes(Cow::Borrowed(
            b"\xca\xfe\xba\xbe\0\0\0\x3d\0\x02\x01\0\x06shared",
        ));
        let new = Content::Bytes(Cow::Borrowed(
            b"\xca\xfe\xba\xbe\0\0\0\x3d\0\x05\x01\0\x06shared\x05\0\0\0\0\0\0\0\0\x01\0\x06verify",
        ));
        assert_eq!(java_hints(Some(&old), Some(&new)), ["verify"]);
        assert!(java_hints(Some(&Content::Unreadable), Some(&new)).is_empty());
    }

    #[test]
    fn script_lines_keep_new_complete_lines_and_skip_relocated_ones() {
        let old = Content::Bytes(Cow::Borrowed(b"\x7fELF\0old();\n"));
        let bytes = b"\x7fELF\0const node = makeOverlay();\nold();\n";
        let new = Content::Bytes(Cow::Borrowed(bytes));
        let span = |text: &[u8]| ScriptSpan {
            base: 5,
            start: memchr::memmem::find(bytes, text).unwrap(),
            len: text.len(),
            criticality: Criticality::Notable,
            confidence: 0.9,
        };
        assert_eq!(
            script_lines(
                Some(&old),
                Some(&new),
                vec![span(b"old"), span(b"makeOverlay")],
            ),
            ["const node = makeOverlay();"],
        );
    }

    #[test]
    fn shows_only_new_embedded_shell_strings() {
        let old = Content::Bytes(Cow::Borrowed(b"\x7fELF\0echo same\0"));
        let new = Content::Bytes(Cow::Borrowed(b"\x7fELF\0\0echo same\0echo new\0"));
        assert_eq!(
            embedded_shell(Some(&old), Some(&new), &[6, 16, 99]),
            ["echo new"]
        );
        assert!(embedded_shell(Some(&Content::Unreadable), Some(&new), &[16]).is_empty());
    }

    #[test]
    fn finds_new_binary_urls_when_a_leaf_offset_is_unreadable() {
        let old = Content::Bytes(Cow::Borrowed(b"\x7fELF\0https://old.example/a\0"));
        let new = Content::Bytes(Cow::Borrowed(
            b"\x7fELF\0https://old.example/a\0https://new.example/b\0",
        ));
        assert_eq!(
            embedded_shell(Some(&old), Some(&new), &[999]),
            ["https://new.example/b"]
        );
    }

    #[test]
    fn a_binary_is_named_and_not_shown() {
        assert_eq!(
            patch(Some(b"\0\x01"), Some(b"\0\x02")),
            "Binary files a/a.js and b/a.js differ\n"
        );
        assert_eq!(patch(Some(b"\0"), Some(b"\0")), "");
    }
}
