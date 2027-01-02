//! The terminal's account of a comparison, for a reader who doubts it: the
//! verdict, what was measured, then each new behavior with the lines that
//! prove it. One fact to a line, and no line that cannot be checked.

use std::fmt::Write as _;
use std::path::Path;

use ::drift::{
    About, Answer, Change, GIT_HEADER, Proof, Report, Ruling, Traits, Verdict, hook_target,
};
use cleave::types::{FileDiffEntry, FileStatus};
use cleave::{Criticality, Unit};
use unicode_width::UnicodeWidthStr;

use super::{Standing, classification};
use crate::output::{
    Ink, Keep, Rgb, card, card_width, class_color, elide, palette, tty_text, with_commas,
};

mod evidence;
mod measured;

/// How many behaviors, and how many files, are shown.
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
    let p = palette();
    let mut unread = false;
    let proof = (change
        .map(|change| change.proof(report, limit(report)))
        .transpose())
    .unwrap_or_else(|error| {
        tracing::warn!(%error, "cannot quote the release");
        unread = true;
        None
    })
    .unwrap_or_else(|| Proof {
        // With no sides to read, a finding still has its say.
        unproven: (report.findings.iter())
            .filter(|f| f.new || f.crit >= Criticality::Suspicious)
            .collect(),
        ..Proof::default()
    });
    let color = card.headline(report, &proof);
    if unread {
        card.line(p.note, "Could not read the releases to quote them");
    }
    if let Some(answer) = &report.llm {
        card.opinion(answer);
    } else if llm_configured {
        let why = "Skipped. No qualifying behavior changes.";
        card.sentence(p.label, "LLM", why, p.label);
    }
    let files = (change.and_then(|change| change.compared().diff.as_ref()))
        .map_or(&[][..], |diff| diff.files.as_slice());
    if let Some(root) = files.iter().find(|file| name(file).is_empty()) {
        card.section(|card| card.native_identity(root, report));
    }
    card.section(|card| card.measured(report, files));
    if let Some(hosts) = &proof.hosts {
        card.section(|card| card.hosts(hosts, &proof.names, report.new));
    }
    card.behaviors(report, &proof);
    // Nothing quoted leaves what the judges point at, or any change, to show.
    let quiet = proof.behaviors.is_empty();
    let excerpts = change
        .filter(|_| quiet)
        .map(|change| (change, select(report, files)))
        .and_then(|(change, paths)| change.excerpts(&paths).ok());
    if let Some(change) = change {
        let mut cited: Vec<&str> = Vec::new();
        for quote in proof.behaviors.iter().flat_map(|shown| &shown.quotes) {
            if !cited.contains(&quote.path.as_str()) {
                cited.push(&quote.path);
            }
        }
        match change.files(&cited, limit(report)) {
            Ok(changed) => card.section(|card| {
                card.files(report, &changed, excerpts.as_ref().filter(|_| quiet));
            }),
            Err(error) => tracing::warn!(%error, "cannot list the changed files"),
        }
    }
    card.section(|card| card.unquoted(report, &proof, files));
    card::frame(&card.body, color)
}

struct Card {
    body: String,
    ink: Ink,
    width: usize,
}

impl Card {
    /// What `fill` writes, after a blank line if it writes anything.
    fn section(&mut self, fill: impl FnOnce(&mut Self)) {
        self.body.push('\n');
        let start = self.body.len();
        fill(self);
        if self.body.len() == start {
            self.body.pop();
        }
    }

    fn heading(&mut self, text: &str, aside: &str) {
        let p = palette();
        let text = elide(&tty_text(text), self.width, Keep::Head);
        let room = self.width.saturating_sub(text.width() + 2);
        let aside = elide(&tty_text(aside), room, Keep::Head);
        let _ = write!(self.body, "{PAD}{}", self.ink.fg_bold(p.path_name, &text));
        if !aside.is_empty() {
            let _ = write!(self.body, "  {}", self.ink.fg(p.dim, &aside));
        }
        self.body.push('\n');
    }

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

    fn headline(&mut self, report: &Report<'_>, proof: &Proof<'_>) -> Rgb {
        let p = palette();
        let existing = report.existing_verdict;
        // The word for the exit status, so that the two cannot disagree.
        let (verdict, label) = match Standing::of_report(report) {
            Standing::Clean => (Verdict::Benign, "Benign"),
            Standing::KnownDualUse => (Verdict::Suspicious, "STILL DUAL-USE"),
            Standing::KnownSuspicious => (Verdict::Suspicious, "STILL SUSPICIOUS"),
            Standing::KnownHostile => (Verdict::Hostile, "STILL HOSTILE"),
            Standing::NewDualUse => (Verdict::Suspicious, "Dual-use"),
            Standing::NewSuspicious => (Verdict::Suspicious, "Suspicious"),
            Standing::NewHostile => (Verdict::Hostile, "Hostile"),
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
            self.ink.fg_bold(color, mark(verdict)),
            self.ink.fg_bold(p.header_path, &title),
            self.ink.fg(p.dim, &tag)
        );
        // Lead with the claim that the lines below prove best.
        let worst = report
            .findings
            .first()
            .filter(|f| f.crit >= Criticality::Suspicious);
        let strongest = (proof.behaviors.iter())
            .filter(|shown| worst.is_some_and(|worst| shown.found.crit == worst.crit))
            .filter(|shown| shown.found.about == About::File)
            // Of equals, the one that is listed first.
            .rev()
            .max_by(|a, b| a.strength.total_cmp(&b.strength))
            .map(|shown| shown.found)
            .or(worst);
        let reason = match report.verdict {
            Verdict::Benign if report.worst_finding() > Verdict::Benign => {
                "too little to call suspicious"
            }
            Verdict::Benign if report.findings.iter().any(|f| f.new) => {
                "Nothing suspicious was added"
            }
            Verdict::Benign => "No new behaviors",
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
        self.sentence(color, label, reason.trim_end_matches('.'), p.voice);
        // Whoever reads of an attack will doubt it, and can check.
        if !proof.behaviors.is_empty() && !calm(report) {
            let single = report.files.added + report.files.changed + report.files.unchanged == 1;
            let (subject, older) = match versions(report.old, report.new) {
                Some((old, _)) => (old.to_owned(), old.to_owned()),
                None if single => ("The older file".into(), "the older file".into()),
                None => ("The older release".into(), "the older release".into()),
            };
            if report.old_grade.verdict == Verdict::Benign {
                self.line(p.label, &format!("{subject} was benign"));
            }
            let older = if proof.whole {
                older
            } else {
                "the older version of its file".into()
            };
            let claim = format!("Every + line below is absent from {older}");
            self.line(p.label, &claim);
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
        for (name, grade) in [
            (report.old, &report.old_grade),
            (report.new, &report.new_grade),
        ] {
            if grade.ruling == Some(Ruling::DualUse) {
                self.line(p.label, &format!("A reviewer ruled {name} dual-use"));
            }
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

    fn opinion(&mut self, answer: &Answer) {
        let p = palette();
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

    /// What a native file says it is, and what it is built from.
    fn native_identity(&mut self, file: &FileDiffEntry, report: &Report<'_>) {
        let Some(kind @ ("macho" | "pe" | "elf")) = file.file_type.as_deref() else {
            return;
        };
        let p = palette();
        if let Some(identity) = &file.identity {
            let claims = |id: &Option<filefacts::Identity>| {
                id.as_ref()
                    .map_or_else(Default::default, |id| claims(id, kind))
            };
            let (old, new) = (claims(&identity.old), claims(&identity.new));
            let edited = file.status == FileStatus::Changed;
            let label = crate::engine::display_file_type(kind);
            self.fact(&label, edited.then_some(&old.0), &new.0);
            // Only what is not signed by anyone needs the other word.
            let who = |text: &str| text.strip_prefix("signed by ").map(str::to_owned);
            match (who(&old.1), who(&new.1)) {
                (Some(a), Some(b)) => self.fact("Signed by", edited.then_some(&a), &b),
                (None, Some(b)) if old.1.is_empty() && !edited => self.fact("Signed by", None, &b),
                _ => self.fact("Signature", edited.then_some(&old.1), &new.1),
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
                let earlier = match (day(&old), day(&new)) {
                    (Some(a), Some(b)) if b < a => {
                        format!("  signed {} before the older file", count(a - b, "day"))
                    }
                    _ => String::new(),
                };
                self.noted("Signed", &format!("{old} → {new}"), &earlier, p.suspicious);
            }
        }
        for version in report.embedded_versions.iter().take(4) {
            let mut label = version.component.clone();
            if !version.arch.is_empty() {
                let _ = write!(label, " ({})", version.arch);
            }
            let (text, note) = if version.old == version.new {
                (version.new.clone(), "  unchanged".to_owned())
            } else {
                let note = git_distance(&version.old, &version.new);
                (
                    format!("{} → {}", version.old, version.new),
                    note.map_or_else(String::new, |note| format!("  {note}")),
                )
            };
            self.noted(&label, &text, &note, p.dim);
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
            self.replaced("Dylib ID", old, new);
        }
    }

    /// What a file says of itself, and what it said before if that differs.
    fn fact(&mut self, label: &str, old: Option<&String>, new: &str) {
        let told = |text: &str| {
            if text.is_empty() {
                "none recorded".to_owned()
            } else {
                text.to_owned()
            }
        };
        match old {
            Some(old) if old != new => self.replaced(label, &told(old), &told(new)),
            _ if !new.is_empty() => {
                let p = palette();
                self.sentence(p.label, label, new, p.voice);
            }
            _ => {}
        }
    }

    /// A fact and a note on it.
    fn noted(&mut self, label: &str, text: &str, note: &str, color: Rgb) {
        let p = palette();
        let label = tty_text(label);
        let room = self.width.saturating_sub(label.width() + note.width() + 3);
        let text = elide(&tty_text(text), room, Keep::Ends);
        let _ = writeln!(
            self.body,
            "{PAD}{} · {}{}",
            self.ink.fg_bold(p.label, &label),
            self.ink.fg(p.voice, &text),
            self.ink.fg(color, note)
        );
    }

    /// A fact that one side says differently than the other.
    fn replaced(&mut self, label: &str, old: &str, new: &str) {
        self.delta_row(label, false, old, "");
        self.delta_row(&" ".repeat(label.width()), true, new, "");
    }

    /// One changed line: what its gutter says, its text, and a note after it.
    fn delta_row(&mut self, label: &str, added: bool, text: &str, note: &str) {
        let p = palette();
        let color = if added { p.benign } else { p.hostile };
        let mark = if added { "+ " } else { "− " };
        let wash = color.over(p.canvas, p.wash_mix);
        let note = if note.is_empty() {
            String::new()
        } else {
            format!("  {note}")
        };
        // An excerpt already starts near its match, which the middle would cut.
        let keep = if text.starts_with('…') {
            Keep::Head
        } else {
            Keep::Ends
        };
        let room = self.width.saturating_sub(label.width() + note.width() + 5);
        let text = elide(&tty_text(text), room, keep);
        let _ = writeln!(
            self.body,
            "{PAD}{} {} {}{}{}",
            self.ink.fg(p.label, label),
            self.ink.fg(p.rule, "│"),
            self.ink.fg_on(color, wash, mark),
            self.ink.fg_on(p.hit, wash, &text),
            self.ink.fg(p.dim, &note)
        );
    }
}

/// The shape of a verdict, so that it does not rest on color alone.
const fn mark(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Hostile => "◆",
        Verdict::Suspicious => "■",
        Verdict::Benign => "○",
    }
}

/// What a native file says it is, and what its signature says.
fn claims(identity: &filefacts::Identity, kind: &str) -> (String, String) {
    let text = crate::engine::artifact_identity_summary(Some(identity), kind, "");
    let text = text.unwrap_or_default();
    let (what, signature) = match text.rsplit_once(" · ") {
        Some((what, signature)) => (what, signature),
        None if text.contains("signed") => ("", text.as_str()),
        None => (text.as_str(), ""),
    };
    let mut signature = signature.to_owned();
    if let Some(team) = (identity.team_id.as_ref())
        .filter(|team| !signature.is_empty() && team.verified && !team.value.is_empty())
    {
        let _ = write!(signature, " ({})", team.value);
    }
    (what.to_owned(), signature)
}

/// The day number of a `YYYY-MM-DD` date, to tell how far apart two are.
fn day(date: &str) -> Option<i64> {
    let mut parts = date.split('-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
    // Count from March, so that a leap day ends its year.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    Some(365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + day)
}

fn count(n: i64, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// Whether there is nothing to act on, which is best said in few words.
fn calm(report: &Report<'_>) -> bool {
    Standing::of_report(report) == Standing::Clean
}

/// The most listed of anything.
fn limit(report: &Report<'_>) -> usize {
    if calm(report) { LIMIT / 2 } else { LIMIT }
}

/// The versions in the names of the two sides, where both have one and they
/// differ.
fn versions<'a>(old: &'a str, new: &'a str) -> Option<(&'a str, &'a str)> {
    fn version(side: &str) -> Option<&str> {
        const ENDS: [&str; 13] = [
            ".tgz", ".tar.gz", ".tar.xz", ".tar.bz2", ".zip", ".whl", ".crate", ".gem", ".crx",
            ".vsix", ".xpi", ".jar", ".nupkg",
        ];
        let name = side.rsplit('/').next()?;
        let bare = |text| {
            (ENDS.iter())
                .find_map(|end| str::strip_suffix(text, end))
                .unwrap_or(text)
        };
        // Source at a commit is known by the start of its hash.
        if let Some((_, hash)) = bare(name).rsplit_once('-')
            && hash.len() == 40
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return hash.get(..7);
        }
        let text = match name.rsplit_once('@') {
            Some((package, version)) if !package.is_empty() => version,
            // WordPress puts a dot before it, and any other a dash.
            _ => ['-', '.'].iter().find_map(|mark| {
                (name.match_indices(*mark))
                    .filter_map(|(at, _)| name.get(at + 1..))
                    .find(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            })?,
        };
        let text = bare(text);
        // A wheel also names what it runs on.
        let wheel = name.ends_with(".whl");
        let text = text.split('-').next().filter(|_| wheel).unwrap_or(text);
        let plain = |c: char| c.is_ascii_alphanumeric() || ".+_-".contains(c);
        (text.contains('.') && text.len() <= 24 && text.chars().all(plain)).then_some(text)
    }
    let pair = (version(old)?, version(new)?);
    (pair.0 != pair.1).then_some(pair)
}

fn name(file: &FileDiffEntry) -> &str {
    file.path
        .strip_prefix("<root>")
        .unwrap_or(&file.path)
        .trim_start_matches('!')
}

/// The files the judges point at, or else any change, for an excerpt when no
/// finding shows a line.
fn select<'a>(report: &'a Report<'_>, files: &'a [FileDiffEntry]) -> Vec<&'a str> {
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
    let mut paths = Vec::new();
    for path in cited.into_iter().chain(heuristic) {
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    if paths.is_empty() {
        // The archive wrapper does not stand in for a member.
        paths.extend(
            files
                .iter()
                .filter(|f| f.status != FileStatus::Unchanged && !f.path.contains("##"))
                .map(name)
                .filter(|s| *s != GIT_HEADER)
                .find(|s| !s.is_empty() || files.len() == 1),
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
        let score = ::drift::Score {
            verdict: Verdict::Benign,
            probability: 0.0,
            ruling: None,
        };
        let version = |arch: &str, new: &str| ::drift::EmbeddedVersion {
            component: "Codec".into(),
            arch: arch.into(),
            old: "A-12".into(),
            new: new.into(),
        };
        let report = Report {
            old: "a",
            new: "b",
            verdict: Verdict::Benign,
            existing_verdict: Verdict::Benign,
            old_grade: score,
            new_grade: score,
            embedded_versions: vec![version("arm64", "A-12"), version("x86_64", "A-13")],
            imports: Vec::new(),
            changes_grade: None,
            heuristic: None,
            release: cleave::Release::default(),
            traits: Traits::Kept,
            references: 0,
            unjudged: Vec::new(),
            llm: None,
            files: ::drift::Files {
                added: 0,
                removed: 0,
                changed: 1,
                unchanged: 0,
            },
            behavior_change: None,
            findings: Vec::new(),
            existing: Vec::new(),
            matches: ::drift::Matches::default(),
        };
        card.native_identity(&file, &report);
        let rows: Vec<_> = card.body.lines().map(str::trim).collect();
        assert_eq!(
            rows,
            [
                "Mach-O │ − library.dylib",
                "│ + none recorded",
                "Signature │ − unsigned",
                "│ + none recorded",
                "Codec (arm64) · A-12  unchanged",
                "Codec (x86_64) · A-12 → A-13",
            ]
        );
        Ok(())
    }

    #[test]
    fn a_version_is_read_from_a_package_or_a_file_name() {
        for (old, new, pair) in [
            ("npm/a@1.0", "pkg:npm/a@1.1", Some(("1.0", "1.1"))),
            (
                "a-b.10.8.6.zip",
                "a-b-10.8.7.zip",
                Some(("10.8.6", "10.8.7")),
            ),
            (
                "a_b-1.0-py3-none-any.whl",
                "a_b-1.1-cp312-cp312-win_amd64.whl",
                Some(("1.0", "1.1")),
            ),
            (
                "/x/@b-cli-2026.3.0.tgz",
                "cli-2026.4.0-rc.1.tar.gz",
                Some(("2026.3.0", "2026.4.0-rc.1")),
            ),
            (
                "x/a-bbafb9ae5af90cf8a727263e0deb669b645d17e7.tar.gz",
                "a-3a46189921a61f0c8603ed182b00b2a14ebad071.tar.gz",
                Some(("bbafb9a", "3a46189")),
            ),
            ("a-1.0/lib.so", "a-1.1/lib.so", None),
            ("npm/@scope/a", "npm/@scope/a@1.1", None),
            ("npm/a@1.0", "npm/a@1.0", None),
        ] {
            assert_eq!(versions(old, new), pair, "{old} {new}");
        }
    }

    #[test]
    fn days_are_counted_across_months_and_leap_years() {
        let apart = |a, b| day(b).unwrap() - day(a).unwrap();
        assert_eq!(apart("2023-03-13", "2023-04-05"), 23);
        assert_eq!(apart("2024-02-28", "2024-03-01"), 2);
        assert_eq!(apart("2023-02-28", "2023-03-01"), 1);
        assert_eq!(apart("2023-12-31", "2024-01-01"), 1);
        assert_eq!(day("today"), None);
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
        card.delta_row("name", true, "\x1b[2J\t変数 \u{202e} = 'a long string'", "");
        assert!(!card.body.contains(['\x1b', '\u{202e}']));
        assert!(card.body.lines().all(|s| s.width() <= 40), "{}", card.body);
    }
}
