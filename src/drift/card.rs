//! The terminal's account of a comparison. Verdict first, then the evidence
//! behind it, then the scale of the release.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;

use ::drift::{
    About, Answer, Change, DiffLine, EvidenceLocation, FindingContext, FindingContexts, Found,
    Report, Traits, Verdict,
};
use cleave::types::{FileDiffEntry, FileStatus};
use cleave::{Criticality, Unit};
use unicode_width::UnicodeWidthStr;

use super::classification;
use crate::output::{
    Ink, Keep, Rgb, card, card_width, class_color, elide, palette, tty_text, with_commas,
};

mod examples;
mod metrics;

const FILES: usize = 3;
const BEHAVIORS_PER_FILE: usize = 6;
const LIMIT: usize = 10;
const PAD: &str = "     ";

pub(super) fn render(
    report: &Report<'_>,
    change: Option<&Change<'_>>,
    llm_configured: bool,
    ink: Ink,
) -> String {
    let width = card_width().min(card::MAX_WIDTH).saturating_sub(PAD.len());
    let mut card = Card {
        body: String::new(),
        ink,
        width,
    };
    let color = card.headline(report);
    card.opinion(report.llm.as_ref(), llm_configured);
    let compared = change.map(Change::compared);
    let files = compared
        .and_then(|c| c.diff.as_ref())
        .map_or(&[][..], |d| d.files.as_slice());
    let paths = select(report, files);
    let behavior_limit = if paths.len() == 1 {
        LIMIT
    } else {
        BEHAVIORS_PER_FILE
    };
    let displayed: Vec<_> = paths
        .iter()
        .map(|path| {
            let (findings, omitted) = file_behaviors(report, path, behavior_limit);
            (path, findings, omitted)
        })
        .collect();
    let selected: Vec<_> = displayed
        .iter()
        .flat_map(|(_, findings, _)| findings.iter().copied())
        .collect();
    let fallback: Vec<_> = displayed
        .iter()
        .filter(|(_, findings, _)| findings.is_empty())
        .map(|(path, _, _)| **path)
        .collect();
    let contexts = change.map(|c| c.finding_contexts(&selected)).transpose();
    let previews = change.map(|c| c.excerpts(&fallback)).transpose();
    if contexts.is_err() || previews.is_err() {
        card.line(palette().note, "Could not read some diff context");
    }
    let mut contexts = contexts.ok().flatten().unwrap_or_default();
    let excerpts = previews.ok().flatten().unwrap_or_default();
    for (path, findings, omitted) in displayed {
        let file = files.iter().find(|f| name(f) == *path);
        let rows = excerpts.get(*path).map_or(&[][..], Vec::as_slice);
        let added_traits = path.is_empty() && findings.iter().any(|f| f.about == About::File);
        card.file_header(path, file, added_traits);
        let start = card.body.len();
        if let Some(file) = file {
            card.native_identity(file, &report.embedded_versions);
        }
        card.source_context(rows, line_digits(rows));
        if added_traits {
            if card.body.len() > start {
                card.body.push('\n');
            }
            card.line(palette().path_name, "Added traits");
        }
        card.behavior_context(&findings, &mut contexts, omitted);
    }
    let hidden = report
        .findings
        .iter()
        .filter(|f| f.crit >= Criticality::Suspicious && !paths.contains(&carrier(&f.path)))
        .count();
    if hidden > 0 {
        card.line(
            palette().note,
            &format!("+{hidden} risk findings in other files · see -f json"),
        );
    }
    card.summary(report, files, &paths);
    // Give the cited member first choice of the bounded symbol sample.
    let focus = report.heuristic.as_ref().map(|vote| vote.path.as_str());
    let first = focus.and_then(|path| files.iter().find(|file| name(file) == path));
    card.examples(
        first
            .into_iter()
            .chain(files.iter().filter(|file| Some(name(file)) != focus)),
    );
    card.metrics(files);
    card::frame(&card.body, color)
}

struct Card {
    body: String,
    ink: Ink,
    width: usize,
}

impl Card {
    fn line(&mut self, color: Rgb, text: &str) {
        let text = elide(&tty_text(text), self.width, Keep::Head);
        let _ = writeln!(self.body, "{PAD}{}", self.ink.fg(color, &text));
    }

    fn sentence(&mut self, color: Rgb, label: &str, text: &str, voice: Rgb) {
        let room = self.width.saturating_sub(label.width() + 3);
        let label = self.ink.fg_bold(
            color,
            &elide(label, self.width.saturating_sub(3), Keep::Head),
        );
        let text = self
            .ink
            .fg(voice, &elide(&tty_text(text), room, Keep::Head));
        let _ = writeln!(self.body, "{PAD}{label} · {text}");
    }

    fn headline(&mut self, report: &Report<'_>) -> Rgb {
        let p = palette();
        let existing = report.existing_verdict;
        let (verdict, label) = match (report.verdict, existing) {
            (Verdict::Benign, Verdict::Hostile) => (existing, "STILL HOSTILE"),
            (Verdict::Benign, Verdict::Suspicious) => (existing, "STILL SUSPICIOUS"),
            (Verdict::Benign, _) => (Verdict::Benign, "Benign"),
            (Verdict::Suspicious, _) => (Verdict::Suspicious, "Suspicious"),
            (Verdict::Hostile, _) => (Verdict::Hostile, "Hostile"),
        };
        let color = class_color(classification(verdict));
        let unit = report.release.unit;
        let tag = match unit {
            Unit::Unknown => String::new(),
            Unit::Same => "  same version".into(),
            Unit::Patch | Unit::Minor | Unit::Major if report.release.steps > 1 => {
                format!("  {} +{}", unit.as_str(), report.release.steps)
            }
            _ => format!("  {}", unit.as_str()),
        };
        let title = title(
            report.old,
            report.new,
            self.width.saturating_sub(tag.width()),
        );
        let _ = writeln!(
            self.body,
            "  {}  {}{}",
            self.ink.fg_bold(color, "●"),
            self.ink.fg_bold(p.header_path, &title),
            self.ink.fg(p.dim, &tag)
        );
        let strongest = report
            .findings
            .first()
            .filter(|f| f.crit >= Criticality::Suspicious);
        let reason = match report.verdict {
            Verdict::Benign if report.worst_finding() > Verdict::Benign => {
                "too little to call suspicious"
            }
            Verdict::Benign if report.findings.iter().any(useful) => "New behaviors recorded",
            Verdict::Benign => "Nothing suspicious was added",
            Verdict::Suspicious => report.heuristic.as_ref().map_or_else(
                || strongest.map_or("This release needs review", |f| f.desc.as_str()),
                |vote| {
                    if matches!(
                        vote.reason,
                        ::drift::HeuristicReason::AddedFileObjective
                            | ::drift::HeuristicReason::ChangedFileObjective
                            | ::drift::HeuristicReason::NewObjective
                            | ::drift::HeuristicReason::LinkedObjectives
                    ) && let Some(profile) = vote.profile.as_deref()
                        && let Some(finding) = report
                            .findings
                            .iter()
                            .find(|f| f.id == profile && !f.desc.is_empty())
                    {
                        return finding.desc.as_str();
                    }
                    vote.reason.description()
                },
            ),
            Verdict::Hostile => strongest
                .filter(|f| f.crit == Criticality::Hostile)
                .map(|f| f.desc.as_str())
                .or_else(|| {
                    report
                        .heuristic
                        .as_ref()
                        .filter(|v| v.verdict == Verdict::Hostile)
                        .map(|v| v.reason.description())
                })
                .unwrap_or("This release added hostile behavior"),
        };
        self.sentence(color, label, reason, p.voice);
        if let Some(vote) = &report.heuristic {
            let label = match unit {
                Unit::Patch => "Heuristics · Unusual for a patch",
                Unit::Same => "Heuristics · Same version",
                _ => "Heuristics",
            };
            let detail = if let Some(detail) = &vote.detail {
                elide(
                    &tty_text(detail),
                    self.width.saturating_sub(label.width() + 3),
                    Keep::Head,
                )
            } else if vote.reason.description() == reason {
                vote.trigger_path.as_deref().map_or_else(
                    || {
                        if vote.path.is_empty() {
                            if vote.reason == ::drift::HeuristicReason::NativeImplant {
                                "New implant profile and reconstructed strings".into()
                            } else {
                                "Evidence in the artifact".into()
                            }
                        } else {
                            elide(
                                &tty_text(&vote.path),
                                self.width.saturating_sub(label.width() + 3),
                                Keep::Tail,
                            )
                        }
                    },
                    |path| format!("New hook in {path}"),
                )
            } else {
                vote.reason.description().into()
            };
            self.sentence(
                class_color(classification(vote.verdict)),
                label,
                &detail,
                p.label,
            );
        } else if let Some(f) = report
            .findings
            .iter()
            .find(|f| f.about == About::Change && f.crit >= Criticality::Suspicious)
        {
            let context = match unit {
                Unit::Patch => "Unusual for a patch",
                Unit::Same => "Changed at the same version",
                _ => "Release change",
            };
            if f.desc != reason {
                self.sentence(p.suspicious, context, &f.desc, p.label);
            } else if matches!(unit, Unit::Patch | Unit::Same) {
                self.line(p.suspicious, context);
            }
        }
        if existing > Verdict::Benign {
            let why = report
                .existing
                .first()
                .map_or_else(String::new, |f| format!(": {}", f.desc));
            self.line(
                class_color(classification(existing)),
                &format!("! {} before this release too{why}", existing.as_str()),
            );
        }
        let test = match report.traits {
            Traits::Kept => None,
            Traits::Downgraded => Some("suspicious and hostile findings count as notable"),
            Traits::Masked => Some("finding names and severity are masked in the LLM prompt"),
            Traits::Dropped => Some("every finding is left out"),
        };
        if let Some(test) = test {
            self.line(p.note, &format!("TEST: {test}"));
        }
        color
    }

    fn opinion(&mut self, answer: Option<&Answer>, configured: bool) {
        let p = palette();
        let Some(answer) = answer else {
            let status = if configured {
                "Skipped. No qualifying behavior changes."
            } else {
                "No endpoint configured. Using built-in heuristics."
            };
            self.sentence(p.label, "LLM", status, p.label);
            return;
        };
        match answer {
            Answer::Error(error) => self.line(p.note, &format!("LLM gave no opinion: {error}")),
            Answer::Opinion(opinion) => {
                let summary = if opinion.summary.trim().is_empty() {
                    opinion
                        .changes
                        .first()
                        .map_or("No summary", |c| c.description.as_str())
                } else {
                    opinion.summary.trim()
                };
                let label = format!("LLM {}", answer.verdict().as_str());
                self.sentence(
                    class_color(classification(answer.verdict())),
                    &label,
                    summary,
                    p.label,
                );
                if opinion.silent_patch {
                    self.line(p.note, "Possible undocumented security fix");
                }
            }
        }
    }

    fn file_header(&mut self, path: &str, file: Option<&FileDiffEntry>, added_traits: bool) {
        let p = palette();
        self.body.push('\n');
        if added_traits
            || path.is_empty()
                && file.is_some_and(|f| {
                    f.identity.is_some()
                        && matches!(f.file_type.as_deref(), Some("pe" | "elf" | "macho"))
                })
        {
            return;
        }
        let label = if path.is_empty() { "Artifact" } else { path };
        let status = match file.map(|f| f.status) {
            Some(FileStatus::Added) => "  added",
            Some(FileStatus::Removed) => "  removed",
            _ => "",
        };
        let label = elide(
            &tty_text(label),
            self.width.saturating_sub(status.len()),
            Keep::Tail,
        );
        let _ = writeln!(
            self.body,
            "{PAD}{}{}",
            self.ink.fg_bold(p.path_name, &label),
            self.ink.fg(p.dim, status)
        );
    }

    fn native_identity(&mut self, file: &FileDiffEntry, versions: &[::drift::EmbeddedVersion]) {
        let Some(kind @ ("macho" | "pe" | "elf")) = file.file_type.as_deref() else {
            return;
        };
        let p = palette();
        if let Some(identity) = &file.identity {
            let summary = |id: &filefacts::Identity| {
                let mut text = crate::engine::artifact_identity_summary(Some(id), kind, "")?;
                if let Some(team) = id
                    .team_id
                    .as_ref()
                    .filter(|t| t.verified && !t.value.is_empty())
                {
                    let _ = write!(text, " ({})", team.value);
                }
                Some(text)
            };
            let old = identity.old.as_ref().and_then(summary);
            let new = identity.new.as_ref().and_then(summary);
            let label = crate::engine::display_file_type(kind);
            if file.status == FileStatus::Changed && old != new {
                self.delta_row(
                    &label,
                    false,
                    old.as_deref().unwrap_or("No recorded identity"),
                );
                self.delta_row(
                    &" ".repeat(label.width()),
                    true,
                    new.as_deref().unwrap_or("No recorded identity"),
                );
            } else if let Some(id) = new.or(old) {
                self.sentence(p.label, &label, &id, p.voice);
            }
            let date = |id: &filefacts::Identity| {
                id.signer
                    .as_ref()?
                    .signed_at
                    .as_deref()?
                    .get(..10)
                    .map(str::to_owned)
            };
            if let (Some(old), Some(new)) = (
                identity.old.as_ref().and_then(date),
                identity.new.as_ref().and_then(date),
            ) && old != new
            {
                self.sentence(p.label, "Signed", &format!("{old} → {new}"), p.label);
            }
        }
        if name(file).is_empty() {
            for version in versions.iter().take(3) {
                let mut label = version.component.clone();
                if !version.arch.is_empty() {
                    let _ = write!(label, " ({})", version.arch);
                }
                let label = tty_text(&label);
                let pair = format!("{} → {}", version.old, version.new);
                let distance = git_distance(&version.old, &version.new);
                match distance {
                    Some(delta)
                        if label.width() + pair.width() + delta.width() + 6 <= self.width =>
                    {
                        self.sentence(p.label, &label, &format!("{pair}  {delta}"), p.voice);
                    }
                    _ => {
                        self.sentence(p.label, &label, &pair, p.voice);
                        if let Some(delta) = distance {
                            self.line(p.dim, &format!("  {delta}"));
                        }
                    }
                }
            }
        }
        if let Some((old, new)) = file
            .scopes
            .kv
            .iter()
            .flat_map(|s| &s.changed)
            .filter(|row| {
                row.new.path.starts_with("macho.") && row.new.path.ends_with(".install_name")
            })
            .find_map(|row| Some((row.old.value.as_str()?, row.new.value.as_str()?)))
        {
            self.delta_row("Dylib ID", false, old);
            self.delta_row("        ", true, new);
        }
    }

    fn delta_row(&mut self, label: &str, added: bool, text: &str) {
        let p = palette();
        let color = if added { p.benign } else { p.hostile };
        let mark = if added { "+ " } else { "− " };
        let wash = color.over(p.canvas, p.wash_mix);
        let text = elide(
            &tty_text(text),
            self.width.saturating_sub(label.width() + 5),
            Keep::Ends,
        );
        let _ = writeln!(
            self.body,
            "{PAD}{} {} {}{}",
            self.ink.fg(p.label, label),
            self.ink.fg(p.rule, "│"),
            self.ink.fg_on(color, wash, mark),
            self.ink.fg_on(p.hit, wash, &text)
        );
    }

    fn source_context(&mut self, rows: &[DiffLine], width: usize) {
        for row in rows {
            self.source(row, width);
        }
    }

    fn behavior_context<'a>(
        &mut self,
        findings: &[&'a Found],
        contexts: &mut FindingContexts<'a>,
        omitted: usize,
    ) {
        // Preserve risk order within each view. Offsets from a decoded
        // payload and the containing file are different coordinate systems.
        let p = palette();
        let mut paths = HashSet::new();
        for first in findings {
            if !paths.insert(&first.path) {
                continue;
            }
            if let Some((_, decoded)) = first.path.split_once("##") {
                self.sentence(p.label, "Decoded", decoded, p.header_path);
            } else if paths.len() > 1 {
                self.line(p.label, "Source");
            }
            let mut groups: Vec<(Option<FindingContext>, Vec<&Found>)> = Vec::new();
            for finding in findings.iter().copied().filter(|f| f.path == first.path) {
                let mut evidence = contexts.remove(&(finding.path.as_str(), finding.id.as_str()));
                if let Some(next) = &mut evidence
                    && let Some(captions) = groups.iter_mut().find_map(|(block, captions)| {
                        merge(block.as_mut()?, next).then_some(captions)
                    })
                {
                    captions.push(finding);
                } else {
                    groups.push((evidence, vec![finding]));
                }
            }
            // All hunks in a file share the same number columns.
            let line_width = groups
                .iter()
                .filter_map(|(block, _)| match block {
                    Some(FindingContext::Source(rows)) => Some(line_digits(rows)),
                    _ => None,
                })
                .max()
                .unwrap_or(2);
            let digits = groups
                .iter()
                .filter_map(|(block, _)| match block {
                    Some(FindingContext::Locations(rows)) => rows
                        .iter()
                        .filter(|r| !r.bytes.is_empty())
                        .map(|r| format!("{:#x}", r.offset).len())
                        .max(),
                    _ => None,
                })
                .max()
                .unwrap_or(1);
            for (evidence, captions) in groups {
                let (gutter, offsets) = match evidence {
                    Some(FindingContext::Source(rows)) => {
                        self.source_context(&rows, line_width);
                        (2 * line_width + 1, String::new())
                    }
                    Some(FindingContext::Locations(rows)) => {
                        (digits, self.locations(&rows, digits))
                    }
                    None => {
                        // A reference ID can be the only place naming the new dependency.
                        if let Some(f) = captions.first()
                            && f.about == About::Reference
                            && !f.desc.is_empty()
                        {
                            self.line(p.header_path, &format!("  {}", f.id));
                        }
                        (1, String::new())
                    }
                };
                for (index, finding) in captions.iter().enumerate() {
                    self.caption(finding, gutter, if index == 0 { &offsets } else { "" });
                }
            }
        }
        if omitted > 0 {
            self.line(
                p.dim,
                &format!("    +{omitted} more findings · see -f json-full"),
            );
        }
    }

    fn locations(&mut self, rows: &[EvidenceLocation], digits: usize) -> String {
        let p = palette();
        let mut offsets = Vec::new();
        let mut shown_raw = false;
        for item in rows {
            // Keep every confirmed addition. A single unmarked byte window
            // gives context for a signature with several raw matches.
            if item.bytes.is_empty() || (shown_raw && item.addition.is_none()) {
                offsets.push(format!("{:#x}", item.offset));
                continue;
            }
            let offset = format!("{:>digits$}", format!("{:#x}", item.offset));
            let text = card::hex_row(&item.bytes);
            if let Some((kind, value)) = &item.addition {
                self.delta_row(&offset, true, &text);
                if value.len() > 16 {
                    self.line(p.label, &format!("{:digits$} │   {kind}  {value}", ""));
                }
            } else {
                shown_raw = true;
                let wash = p.note.over(p.canvas, p.wash_mix);
                let text = elide(&text, self.width.saturating_sub(digits + 5), Keep::Ends);
                let _ = writeln!(
                    self.body,
                    "{PAD}{} {}   {}",
                    self.ink.fg(p.label, &offset),
                    self.ink.fg(p.rule, "│"),
                    self.ink.fg_on(p.hit, wash, &text)
                );
            }
        }
        if shown_raw && !offsets.is_empty() {
            self.line(
                p.label,
                &format!("{:digits$} │   also at {}", "", offsets.join(", ")),
            );
            return String::new();
        }
        offsets.join(", ")
    }

    fn caption(&mut self, finding: &Found, gutter: usize, offsets: &str) {
        let p = palette();
        let (color, bold) = p.trait_style(finding.crit);
        let description = if finding.desc.is_empty() {
            &finding.id
        } else {
            &finding.desc
        };
        let caption = elide(
            &tty_text(&format!("{:gutter$} ╰ {description}", "")),
            self.width,
            Keep::Head,
        );
        let painted = if bold {
            self.ink.fg_bold(color, &caption)
        } else {
            self.ink.fg(color, &caption)
        };
        if !offsets.is_empty() && caption.width() + offsets.len() + 3 <= self.width {
            let _ = writeln!(
                self.body,
                "{PAD}{painted}   {}",
                self.ink.fg(p.label, offsets)
            );
        } else {
            let _ = writeln!(self.body, "{PAD}{painted}");
            if !offsets.is_empty() {
                self.line(p.label, &format!("{:gutter$}   {offsets}", ""));
            }
        }
    }

    fn source(&mut self, row: &DiffLine, n: usize) {
        let p = palette();
        let number =
            |side: Option<usize>| side.map_or_else(|| " ".repeat(n), |v| format!("{v:>n$}"));
        let label = format!("{} {}", number(row.old), number(row.new));
        let text = row.text.replace('\t', "    ");
        if row.old.is_some() && row.new.is_some() {
            let text = elide(
                &tty_text(&text),
                self.width.saturating_sub(label.width() + 5),
                Keep::Ends,
            );
            let _ = writeln!(
                self.body,
                "{PAD}{} {}   {}",
                self.ink.fg(p.label, &label),
                self.ink.fg(p.rule, "│"),
                self.ink.fg(p.dim, &text)
            );
        } else {
            self.delta_row(&label, row.old.is_none(), &text);
        }
    }
}

/// Join only windows sharing actual evidence. Keep the diff's ordering,
/// even when the highest-risk finding came later in the source.
fn merge(block: &mut FindingContext, next: &mut FindingContext) -> bool {
    match (block, next) {
        (FindingContext::Source(a), FindingContext::Source(b)) => {
            fn join(a: &mut Vec<DiffLine>, b: &mut Vec<DiffLine>) -> bool {
                let Some(start) = a.iter().position(|line| Some(line) == b.first()) else {
                    return false;
                };
                let shared = (a.len() - start).min(b.len());
                if a[start..start + shared] != b[..shared] {
                    return false;
                }
                a.extend(b.drain(shared..));
                true
            }
            if join(a, b) {
                return true;
            }
            if join(b, a) {
                std::mem::swap(a, b);
                return true;
            }
            false
        }
        (FindingContext::Locations(a), FindingContext::Locations(b)) => {
            if !b.iter().any(|row| a.contains(row)) {
                return false;
            }
            if a.iter().chain(b.iter()).any(|row| row.bytes.is_empty()) {
                return a == b;
            }
            b.retain(|row| !a.contains(row));
            a.append(b);
            true
        }
        _ => false,
    }
}

fn line_digits(rows: &[DiffLine]) -> usize {
    rows.iter()
        .flat_map(|row| [row.old, row.new])
        .flatten()
        .max()
        .unwrap_or(1)
        .to_string()
        .len()
        .max(2)
}

fn file_behaviors<'a>(report: &'a Report<'_>, path: &str, limit: usize) -> (Vec<&'a Found>, usize) {
    let mut chosen = Vec::new();
    let mut families = HashSet::new();
    // The corroborating profile should win over a weaker member of
    // the same family, even if their confidence scores are identical.
    let profiles = report
        .heuristic
        .as_ref()
        .into_iter()
        .flat_map(|h| h.profile.iter().chain(&h.supporting_profile))
        .filter_map(|id| {
            report
                .findings
                .iter()
                .find(|f| &f.id == id && carrier(&f.path) == path)
        });
    // Show the execution site on the manifest, then favor objectives over
    // incidental primitives at equal (downgraded) severity.
    let hook = report
        .heuristic
        .as_ref()
        .and_then(|h| h.trigger_path.as_deref())
        == Some(path);
    let local = || report.findings.iter().filter(|f| carrier(&f.path) == path);
    let lifecycle = hook
        .then(|| local().find(|f| display_family(&f.id) == "metadata/package/scripts/lifecycle"))
        .flatten();
    let leading = |f: &&Found| {
        f.crit >= Criticality::Suspicious
            || f.about != About::File
            || f.id.starts_with("objectives/")
    };
    for finding in profiles
        .chain(lifecycle)
        .chain(local().filter(leading))
        .chain(local().filter(|f| !leading(f) && useful(f)))
    {
        let family = display_family(&finding.id);
        if !families.insert(family) {
            continue;
        }
        if chosen.len() < limit {
            chosen.push(finding);
        }
    }
    let omitted = families.len().saturating_sub(chosen.len());
    (chosen, omitted)
}

fn carrier(path: &str) -> &str {
    path.split_once("##").map_or(path, |(file, _)| file)
}

fn display_family(id: &str) -> &str {
    let directory = id.split_once("::").map_or(id, |(directory, _)| directory);
    directory
        .match_indices('/')
        .nth(3)
        .and_then(|(end, _)| directory.get(..end))
        .unwrap_or(directory)
}

fn useful(f: &Found) -> bool {
    f.crit >= Criticality::Suspicious
        || f.about != About::File
        || f.id.starts_with("micro-behaviors/")
        || f.id.starts_with("objectives/")
}

fn name(file: &FileDiffEntry) -> &str {
    file.path
        .strip_prefix("<root>")
        .unwrap_or(&file.path)
        .trim_start_matches('!')
}

fn added_hook(kv: &cleave::types::KvChange) -> Option<(&str, &str)> {
    let hook = kv.path.strip_prefix("npm.scripts.")?;
    matches!(
        hook,
        "preinstall" | "install" | "postinstall" | "prepare" | "prepublish"
    )
    .then_some((hook, kv.value.as_str()?))
}

// Follow only literal, manifest-relative filenames in a new script.
// This is a display hint, never a reason to raise a verdict.
fn hook_target<'a>(manifest: &str, files: &'a [FileDiffEntry]) -> Option<&'a str> {
    let file = files.iter().find(|f| name(f) == manifest)?;
    let directory = manifest
        .rfind('/')
        .and_then(|end| manifest.get(..=end))
        .unwrap_or_default();
    let tokens: HashSet<_> = file
        .scopes
        .kv
        .as_ref()?
        .added
        .iter()
        .filter_map(added_hook)
        .flat_map(|(_, command)| command.split_ascii_whitespace().skip(1))
        .take(32)
        .map(|token| token.strip_prefix("./").unwrap_or(token))
        .collect();
    files.iter().find_map(|f| {
        let path = name(f);
        (matches!(f.status, FileStatus::Added | FileStatus::Changed)
            && path != manifest
            && tokens.contains(path.strip_prefix(directory)?))
        .then_some(path)
    })
}

/// Findings already arrive in risk order. A quiet comparison still gets a
/// representative hunk, without letting the archive wrapper displace a member.
fn select<'a>(report: &'a Report<'_>, files: &'a [FileDiffEntry]) -> Vec<&'a str> {
    let mut paths = Vec::new();
    let cited = match &report.llm {
        Some(Answer::Opinion(o)) => o.verified_hostile_path.as_deref(),
        _ => None,
    };
    let heuristic = report.heuristic.as_ref().into_iter().flat_map(|vote| {
        let hook = vote.trigger_path.as_deref();
        let target = hook
            .filter(|_| cited.is_none())
            .and_then(|path| hook_target(path, files));
        [hook, target, Some(vote.path.as_str())]
            .into_iter()
            .flatten()
    });
    let findings = &report.findings;
    let primary = |f: &&Found| {
        f.crit >= Criticality::Suspicious
            || f.about != About::File
            || (!f.path.is_empty() && f.id.starts_with("objectives/"))
    };
    let ranked = findings
        .iter()
        .filter(primary)
        .chain(findings.iter().filter(|f| !primary(f) && useful(f)));
    for path in cited
        .into_iter()
        .chain(heuristic)
        .chain(ranked.map(|f| carrier(&f.path)))
    {
        if !paths.contains(&path) {
            paths.push(path);
            if paths.len() == FILES {
                break;
            }
        }
    }
    if paths.is_empty() {
        paths.extend(
            files
                .iter()
                .filter(|f| f.status != FileStatus::Unchanged && !f.path.contains("##"))
                .map(name)
                .filter(|s| !s.is_empty() || files.len() == 1)
                .take(1),
        );
    }
    paths
}

/// Git describe counts reachable commits since the named tag. With no
/// history we can compare those counts, but cannot establish ancestry.
fn git_distance(old: &str, new: &str) -> Option<String> {
    fn describe(text: &str) -> Option<(&str, u64, &str)> {
        let (base, hash) = text.rsplit_once("-g")?;
        let (tag, count) = base.rsplit_once('-')?;
        if tag.is_empty()
            || !(7..=64).contains(&hash.len())
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || !count.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        Some((tag, count.parse().ok()?, hash))
    }
    let (a, before, left) = describe(old)?;
    let (b, after, right) = describe(new)?;
    if a != b || before == after || left.starts_with(right) || right.starts_with(left) {
        return None;
    }
    let amount = before.abs_diff(after);
    let unit = if amount == 1 { "commit" } else { "commits" };
    Some(format!("≈{} {unit}", with_commas(amount)))
}

fn title(old: &str, new: &str, width: usize) -> String {
    fn package(s: &str) -> &str {
        s.strip_prefix("pkg:").unwrap_or(s)
    }
    let (old, new) = match (package(old).rsplit_once('@'), package(new).rsplit_once('@')) {
        (Some((name, a)), Some((other, b)))
            if name == other && !name.contains(':') && !a.contains('/') && !b.contains('/') =>
        {
            let versions = tty_text(&format!("{a} → {b}")).into_owned();
            if versions.width() + 3 < width {
                let name = elide(&tty_text(name), width - versions.width() - 2, Keep::Ends);
                return format!("{name}  {versions}");
            }
            return elide(&versions, width, Keep::Ends);
        }
        _ => short_names(old, new),
    };
    let room = width.saturating_sub(3);
    let old = elide(&tty_text(old), room / 2, Keep::Ends);
    let new = elide(&tty_text(new), room.saturating_sub(old.width()), Keep::Ends);
    format!("{old} → {new}")
}

/// Both sides by file name alone, where that tells two local paths apart.
fn short_names<'a>(old: &'a str, new: &'a str) -> (&'a str, &'a str) {
    let name = |side: &'a str| {
        let path = Path::new(side);
        path.exists().then(|| path.file_name()?.to_str()).flatten()
    };
    match (name(old), name(new)) {
        (Some(a), Some(b)) if a != b => (a, b),
        (Some(_), Some(_)) if old != new => {
            let new_path = Path::new(new);
            Path::new(old)
                .ancestors()
                .skip(1)
                .find_map(|prefix| {
                    let a = Path::new(old).strip_prefix(prefix).ok()?.to_str()?;
                    let b = new_path.strip_prefix(prefix).ok()?.to_str()?;
                    (!a.is_empty() && !b.is_empty()).then_some((a, b))
                })
                .unwrap_or((old, new))
        }
        _ => (old, new),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_changed_script_relative_to_the_manifest_can_follow_a_hook() -> anyhow::Result<()> {
        let mut files: Vec<FileDiffEntry> = serde_json::from_value(serde_json::json!([
            {"path":"<root>!!pkg/manifest", "status":"changed", "scopes":{"kv":{"added":[
                {"path":"npm.scripts.install","value":"runner ./entry"},
                {"path":"npm.scripts.test","value":"runner unrelated"}
            ]}}},
            {"path":"<root>!!other/entry","status":"added","scopes":{}},
            {"path":"<root>!!pkg/unrelated","status":"added","scopes":{}},
            {"path":"<root>!!pkg/entry","status":"added","scopes":{}}
        ]))?;
        assert_eq!(hook_target("pkg/manifest", &files), Some("pkg/entry"));
        files.pop();
        assert_eq!(hook_target("pkg/manifest", &files), None);
        Ok(())
    }

    #[test]
    fn package_identity_and_versions_stay_together() {
        assert_eq!(
            title("pkg:npm/widget@1.0.2", "npm/widget@1.0.3", 60),
            "npm/widget  1.0.2 → 1.0.3"
        );
        assert_eq!(
            title("pkg:npm/a@1", "pkg:npm/b@2", 60),
            "pkg:npm/a@1 → pkg:npm/b@2"
        );
    }

    #[test]
    fn git_distance_is_only_an_estimate_for_builds_from_the_same_tag() {
        let first = "release-a-100-gabcdef1";
        let last = "release-a-2557-g1234567";
        assert_eq!(git_distance(first, last).as_deref(), Some("≈2,457 commits"));
        assert_eq!(git_distance(last, first), git_distance(first, last));
        assert_eq!(
            git_distance(first, "release-a-101-g0123456").as_deref(),
            Some("≈1 commit")
        );
        for other in [
            "release-b-2557-g1234567",
            "release-a-2557-gabcdef12",
            "release-a-2557-ginvalid",
            "release-a-100-g1234567",
            "release-a-2557-g1234567-dirty",
            "1.2.3",
            "r2557",
        ] {
            assert_eq!(git_distance(first, other), None, "{other}");
        }
    }

    #[test]
    fn a_lost_native_identity_and_a_changed_component_are_separate_diffs() -> anyhow::Result<()> {
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        let file: FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path":"<root>", "status":"changed", "file_type":"macho",
            "identity":{"changed":true,"old":{"trust":"unsigned","name":{"source":"macho.install_name","value":"library.dylib","verified":false}}},
            "scopes":{}
        }))?;
        card.native_identity(
            &file,
            &[::drift::EmbeddedVersion {
                component: "Codec".into(),
                arch: "x86_64".into(),
                old: "A-12".into(),
                new: "A-13".into(),
            }],
        );
        assert!(
            card.body.contains("Mach-O │ − library.dylib"),
            "{}",
            card.body
        );
        assert!(card.body.contains("│ + No recorded identity"));
        assert!(card.body.contains("Codec (x86_64) · A-12 → A-13"));
        Ok(())
    }

    #[test]
    fn binary_findings_share_the_scan_byte_row_and_only_confirmed_additions_get_a_plus() {
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        let finding = |name: &str| Found {
            id: name.to_owned(),
            path: String::new(),
            about: About::File,
            desc: name.to_owned(),
            crit: Criticality::Notable,
            conf: 0.9,
        };
        let profile = finding("Profile");
        let import = finding("Import");
        let symbol = || ::drift::EvidenceLocation {
            offset: 0x1111,
            bytes: b"send\0".to_vec(),
            addition: Some(("import", "send".into())),
        };
        let raw = ::drift::EvidenceLocation {
            offset: 0x2222,
            bytes: vec![0x1b, 0, 0x80, 0x7f],
            addition: None,
        };
        let mut contexts = FindingContexts::from([
            (
                ("", "Profile"),
                FindingContext::Locations(vec![symbol(), raw]),
            ),
            (("", "Import"), FindingContext::Locations(vec![symbol()])),
        ]);
        card.behavior_context(&[&profile, &import], &mut contexts, 0);
        assert_eq!(card.body.matches("0x1111 │ + 73656e64 00").count(), 1);
        assert!(card.body.contains("0x2222 │   1b00807f"));
        assert!(card.body.contains("send."));
        assert!(card.body.contains("╰ Profile"));
        assert!(card.body.contains("╰ Import"));
        assert!(!card.body.contains('\x1b'));
    }

    #[test]
    fn overlapping_hunks_are_printed_once_in_source_order() {
        let hunk = |first| {
            FindingContext::Source(
                (first..first + 3)
                    .map(|n| DiffLine {
                        old: None,
                        new: Some(n),
                        text: "same text on different lines".to_owned(),
                    })
                    .collect(),
            )
        };
        let mut combined = hunk(5);
        assert!(merge(&mut combined, &mut hunk(4)));
        assert!(merge(&mut combined, &mut hunk(5)));
        assert!(!merge(&mut combined, &mut hunk(12)));
        assert!(matches!(combined, FindingContext::Source(rows)
            if rows.iter().filter_map(|r| r.new).eq(4..=7)));
    }

    #[test]
    fn source_gutters_align_across_hunks_in_the_same_file() {
        let finding = |id: &str| Found {
            path: "package.json".into(),
            id: id.into(),
            desc: id.into(),
            crit: Criticality::Notable,
            conf: 1.,
            about: About::File,
        };
        let first = finding("First");
        let last = finding("Last");
        let hunk = |n| {
            FindingContext::Source(vec![DiffLine {
                old: None,
                new: Some(n),
                text: "new line".into(),
            }])
        };
        let mut contexts = FindingContexts::from([
            (("package.json", "First"), hunk(9)),
            (("package.json", "Last"), hunk(103)),
        ]);
        let mut card = Card {
            body: String::new(),
            ink: Ink::plain(),
            width: 75,
        };
        card.behavior_context(&[&first, &last], &mut contexts, 0);
        let gutters: Vec<_> = card
            .body
            .lines()
            .map(|line| line.find(['│', '╰']))
            .collect();
        assert_eq!(gutters, [Some(PAD.len() + 8); 4], "{}", card.body);
    }

    #[test]
    fn decoded_views_keep_their_own_offsets_and_use_one_heading_each() {
        let finding = |path: &str, desc: &str| Found {
            id: format!("long/internal/rule/path::{desc}"),
            path: path.to_owned(),
            about: About::File,
            desc: desc.to_owned(),
            crit: Criticality::Suspicious,
            conf: 0.9,
        };
        let a = finding("app.js##first", "First finding");
        let b = finding("app.js##second", "Another view");
        let c = finding("app.js##first", "Second finding");
        let plain = finding("app.js", "Without context");
        let mut contexts = FindingContexts::new();
        for (f, offset) in [(&a, 12), (&b, 12), (&c, 13)] {
            contexts.insert(
                (f.path.as_str(), f.id.as_str()),
                FindingContext::Locations(vec![EvidenceLocation {
                    offset,
                    bytes: Vec::new(),
                    addition: None,
                }]),
            );
        }
        let mut card = Card {
            body: String::new(),
            ink: Ink::plain(),
            width: 75,
        };
        card.behavior_context(&[&a, &b, &c, &plain], &mut contexts, 0);
        assert_eq!(card.body.matches("Decoded · first").count(), 1);
        assert!(card.body.contains("First finding   0xc"));
        assert!(card.body.contains("Second finding   0xd"));
        assert!(card.body.contains("Another view   0xc"));
        assert!(card.body.contains("╰ Without context"));
        assert!(!card.body.contains("long/internal"));
        assert!(!card.body.contains("matched offset"));
    }

    #[test]
    fn binary_preview_keeps_all_added_bytes_and_summarizes_secondary_offsets() {
        let mut card = Card {
            body: String::new(),
            ink: Ink::plain(),
            width: 75,
        };
        let raw = |offset| EvidenceLocation {
            offset,
            bytes: vec![65],
            addition: None,
        };
        let added = |offset| EvidenceLocation {
            addition: Some(("string", "A".into())),
            ..raw(offset)
        };
        let offsets = card.locations(&[raw(1), added(2), raw(3), added(4)], 3);
        assert!(offsets.is_empty());
        assert!(card.body.contains("0x1 │   41"));
        assert_eq!(card.body.matches("│ + 41").count(), 2);
        assert!(card.body.contains("also at 0x3"));
    }

    #[test]
    fn narrow_cards_fit_and_never_replay_control_sequences() {
        let mut card = Card {
            body: String::new(),
            width: 35,
            ink: Ink::plain(),
        };
        card.sentence(
            palette().note,
            "LLM suspicious",
            "A new \x1b[2Jhost is mentioned in the install script",
            palette().label,
        );
        card.source(
            &DiffLine {
                old: None,
                new: Some(128),
                text: "\x1b[2J\t変数 \u{202e} = 'this is a long string'".into(),
            },
            3,
        );
        assert!(!card.body.contains(['\x1b', '\u{202e}']));
        assert!(card.body.lines().all(|s| s.width() <= 40), "{}", card.body);
    }
}
