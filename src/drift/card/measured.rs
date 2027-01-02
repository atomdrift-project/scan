//! The figures a release is judged by, and the files it touched. Only the
//! figures that say something: an ordinary release has most of them too.

use super::{Card, PAD, calm, limit, name, versions};
use crate::output::{Keep, elide, palette, tty_text, with_commas};
use ::drift::{Delta, DiffLine, FileChange, Report, carrier};
use cleave::types::{FileDiffEntry, FileStatus, SymbolKind};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use unicode_width::UnicodeWidthStr;

/// A change smaller than this share of what it was is no news.
const SLIGHT: f64 = 0.05;
/// No one writes a line this long.
const LONG_LINE: f64 = 10_000.0;

#[derive(Default)]
struct Row {
    label: String,
    old: String,
    new: String,
    note: String,
    /// Whether an ordinary release would not have it.
    odd: bool,
}

impl Card {
    pub(super) fn measured(&mut self, report: &Report<'_>, files: &[FileDiffEntry]) {
        let mut rows = Vec::new();
        if let Some(share) = report.behavior_change.filter(|share| *share > 0.0) {
            rows.push(Row {
                label: "Behavior changed, by risk weight".into(),
                new: percent(share),
                ..Row::default()
            });
        }
        let root = files.iter().find(|file| name(file).is_empty());
        let single = files.iter().all(|file| name(file).is_empty());
        let metric = |key: &str| {
            let changed = root?.scopes.metrics.as_ref()?.changed.iter();
            (changed.filter(|row| row.new.path == key))
                .find_map(|row| Some((row.old.value.as_f64()?, row.new.value.as_f64()?)))
                .filter(|(old, new)| old != new)
        };
        let notable = |(old, new): &(f64, f64)| *old == 0.0 || ((new - old) / old).abs() >= SLIGHT;
        if let Some((old, new)) = metric("file.size").filter(notable) {
            rows.push(Row {
                label: if single { "File size" } else { "Package size" }.into(),
                old: size(old),
                new: size(new),
                note: growth(old, new),
                ..Row::default()
            });
        }
        // The longest line is measured per file, and only odd in a new one.
        let longest = files
            .iter()
            .filter(|file| file.status == FileStatus::Added && carrier(&file.path) == file.path)
            .filter_map(|file| {
                let added = &file.scopes.metrics.as_ref()?.added;
                let value = |key| {
                    (added.iter().find(|row| row.path == key)).and_then(|row| row.value.as_f64())
                };
                let length = value("text.max_line_length").filter(|n| *n >= LONG_LINE)?;
                Some((length, value("text.lines"), file))
            })
            .max_by(|a, b| a.0.total_cmp(&b.0));
        if let Some((length, lines, file)) = longest {
            let base = name(file).rsplit('/').next().unwrap_or_default();
            rows.push(Row {
                label: format!("Longest line in new {base}"),
                new: size(length),
                note: if lines == Some(1.0) {
                    "the whole file".into()
                } else {
                    String::new()
                },
                odd: true,
                ..Row::default()
            });
        }
        let number = |label: &str, key: &str| {
            metric(key).filter(notable).map(|(old, new)| Row {
                label: label.into(),
                old: whole(old),
                new: whole(new),
                note: if old == 0.0 {
                    String::new()
                } else {
                    growth(old, new)
                },
                ..Row::default()
            })
        };
        rows.extend(
            number("Executable files", "archive.executable_count").map(|row| Row {
                note: String::new(),
                ..row
            }),
        );
        rows.extend(root.and_then(owner));
        if report.imports.is_empty() {
            rows.extend(number("Imports", "imports.count"));
        } else {
            rows.extend(imports(report, root));
        }
        rows.extend(number("Strings", "binary.string_count"));
        rows.extend(number(
            "High-entropy strings",
            "binary.high_entropy_string_count",
        ));
        rows.extend(number("URLs", "strings.url_count"));
        rows.extend(number(
            "Unused dependencies",
            "consistency.unused_runtime_deps",
        ));
        if rows.is_empty() {
            return;
        }

        let p = palette();
        let titles = versions(report.old, report.new).unwrap_or(("before", "after"));
        let fit = |cells: &mut dyn Iterator<Item = usize>| cells.max().unwrap_or(0);
        let first = fit(&mut rows.iter().map(|row| tty_text(&row.label).width()))
            .clamp(32, 40)
            .min(self.width / 2);
        let old = fit(&mut rows.iter().map(|row| row.old.width())).max(titles.0.width());
        let new = fit(&mut rows.iter().map(|row| row.new.width())).max(titles.1.width());
        let _ = writeln!(
            self.body,
            "{PAD}{}{}",
            self.ink
                .fg_bold(p.path_name, &format!("{:<w$}", "Measured", w = first + 2)),
            self.ink.fg(
                p.label,
                &format!("  {:>old$}  {:>new$}", titles.0, titles.1)
            )
        );
        for row in rows {
            let label = elide(&tty_text(&row.label), first, Keep::Ends);
            let gap = " ".repeat(first.saturating_sub(label.width()));
            let room = self.width.saturating_sub(first + old + new + 9);
            let note = elide(&row.note, room, Keep::Head);
            let note = match (note.is_empty(), row.odd) {
                (true, _) => String::new(),
                (_, true) => format!("   {}", self.ink.fg_bold(p.suspicious, &note)),
                (_, false) => format!("   {}", self.ink.fg(p.dim, &note)),
            };
            let value = format!(
                "  {}{}",
                right(&tty_text(&row.old), old),
                right(&tty_text(&row.new), new + 2)
            );
            let _ = writeln!(
                self.body,
                "{PAD}  {}{gap}{}{note}",
                self.ink.fg(p.header_path, &label),
                self.ink.fg(p.path_name, &value),
            );
        }
    }

    /// One file to a line: its name, what became of it, and how much of it.
    pub(super) fn files(
        &mut self,
        report: &Report<'_>,
        changed: &[FileChange],
        excerpts: Option<&BTreeMap<String, Vec<DiffLine>>>,
    ) {
        let f = report.files;
        let total = u64::from(f.added) + u64::from(f.changed) + u64::from(f.unchanged);
        // A lone artifact was named at the top.
        if changed.iter().all(|file| file.path.is_empty()) {
            for lines in excerpts.into_iter().flat_map(BTreeMap::values) {
                self.excerpt("line ", lines);
            }
            return;
        }
        let p = palette();
        let aside = format!(
            "{} of {}",
            with_commas(changed.len() as u64),
            with_commas(total.max(changed.len() as u64))
        );
        // Of several harmless edits, no one line says more than the list.
        let excerpts = excerpts.filter(|_| changed.len() == 1 || !calm(report));
        let limit = limit(report);
        let whole = changed.len() <= limit && excerpts.is_none();
        self.heading("Files changed", if whole { "" } else { &aside });
        let excerpts = excerpts.filter(|all| all.values().any(|lines| lines.iter().any(edits)));
        for (path, lines) in excerpts.into_iter().flatten() {
            let path = if path.is_empty() {
                "line "
            } else {
                &format!("{path}:")
            };
            self.excerpt(path, lines);
        }
        // Lines that say it all need no table under them.
        if let (Some(excerpts), [file]) = (excerpts, changed) {
            let shown = (excerpts.values().flatten())
                .filter(|line| line.old.is_none() || line.new.is_none())
                .count();
            if matches!(file.delta, Delta::Lines(added, removed) if added + removed == shown) {
                return;
            }
        }
        let shown = changed.get(..limit).unwrap_or(changed);
        let amounts: Vec<String> = shown.iter().map(amount).collect();
        let last = amounts.iter().map(|text| text.width()).max().unwrap_or(0);
        let widest = (shown.iter().map(|file| tty_text(&file.path).width()))
            .max()
            .unwrap_or(0);
        let first = widest.min(self.width.saturating_sub(last + 14));
        for (file, amount) in shown.iter().zip(&amounts) {
            let (how, color) = match file.status {
                FileStatus::Added => ("new", p.benign),
                FileStatus::Removed => ("removed", p.hostile),
                _ => ("edited", p.label),
            };
            let path = elide(&tty_text(&file.path), first, Keep::Tail);
            let gap = " ".repeat(first.saturating_sub(path.width()));
            let _ = writeln!(
                self.body,
                "{PAD}  {}{gap}  {}  {}",
                self.ink.fg(p.header_path, &path),
                self.ink.fg(color, &format!("{how:<7}")),
                self.ink.fg(p.path_name, &right(amount, last))
            );
        }
        if changed.len() > limit {
            let more = with_commas((changed.len() - limit) as u64);
            self.line(p.dim, &format!("  {more} more"));
        }
    }

    /// The edits among `lines`, the place of each that does not follow another
    /// beside it.
    fn excerpt(&mut self, path: &str, lines: &[DiffLine]) {
        let p = palette();
        let mut above = None;
        let rows: Vec<(String, &DiffLine)> = (lines.iter())
            .filter(|line| edits(line))
            .map(|line| {
                let at = line.new.or(line.old).unwrap_or_default();
                let follows = above.is_some_and(|above: usize| at.abs_diff(above) <= 1);
                above = Some(at);
                let label = if follows {
                    String::new()
                } else {
                    tty_text(&format!("{path}{at}")).into_owned()
                };
                (elide(&label, self.width / 2, Keep::Tail), line)
            })
            .collect();
        let gutter = rows
            .iter()
            .map(|(label, _)| label.width())
            .max()
            .unwrap_or(0);
        for (label, line) in rows {
            let added = line.old.is_none();
            let color = if added { p.benign } else { p.hostile };
            let wash = color.over(p.canvas, p.wash_mix);
            let text = line.text.trim().trim_end_matches(',').replace('\t', " ");
            let room = self.width.saturating_sub(gutter + 6);
            let text = elide(&tty_text(&text), room, Keep::Head);
            let _ = writeln!(
                self.body,
                "{PAD}  {}  {}{}",
                self.ink.fg(
                    p.label,
                    &format!(
                        "{label}{}",
                        " ".repeat(gutter.saturating_sub(label.width()))
                    )
                ),
                self.ink.fg_on(color, wash, if added { "+ " } else { "− " }),
                self.ink.fg_on(p.hit, wash, &text)
            );
        }
    }
}

/// Whether `line` is on one side only, and says something.
fn edits(line: &DiffLine) -> bool {
    (line.old.is_none() || line.new.is_none()) && !line.text.trim().is_empty()
}

fn right(text: &str, width: usize) -> String {
    format!("{}{text}", " ".repeat(width.saturating_sub(text.width())))
}

/// How much is read of one file in an archive.
const MOST_READ: u64 = 64 * 1024 * 1024;

fn amount(file: &FileChange) -> String {
    #[allow(clippy::cast_precision_loss)]
    let bytes = |n: u64| match n {
        MOST_READ => "over 64 MiB".to_owned(),
        n => size(n as f64),
    };
    match (file.status, file.delta) {
        _ if file.size.is_none() => "not read".into(),
        (FileStatus::Added | FileStatus::Removed, _) => bytes(file.size.unwrap_or_default()),
        (_, Delta::Lines(added, removed)) => {
            let lines = |n: usize| with_commas(n as u64);
            let noun = if added + removed == 1 {
                "line"
            } else {
                "lines"
            };
            match (added, removed) {
                (n, 0) => format!("+{} {noun}", lines(n)),
                (0, n) => format!("−{} {noun}", lines(n)),
                (a, b) => format!("+{} −{} {noun}", lines(a), lines(b)),
            }
        }
        (_, Delta::Bytes(0)) => "same size".into(),
        (_, Delta::Bytes(n)) => {
            let sign = if n > 0 { '+' } else { '−' };
            format!("{sign}{}", bytes(n.unsigned_abs()))
        }
    }
}

/// Who an archive says packed it, when that is not who did before.
fn owner(root: &FileDiffEntry) -> Option<Row> {
    let kv = root.scopes.kv.as_ref()?;
    let names = |rows: &[cleave::types::KvChange]| {
        let mut names: Vec<String> = rows
            .iter()
            .filter(|row| row.path.starts_with("archive.builder.unames["))
            .filter_map(|row| row.value.as_str().map(str::to_owned))
            .filter(|name| !name.is_empty())
            .collect();
        names.sort();
        names.dedup();
        names.join(" ")
    };
    let (old, new) = (names(&kv.removed), names(&kv.added));
    (!new.is_empty()).then(|| Row {
        label: "Archive owner name".into(),
        old: if old.is_empty() { "none".into() } else { old },
        new,
        odd: true,
        ..Row::default()
    })
}

/// The imports of each image. They are built from one source, so that one
/// grew alone is worth a second look.
fn imports(report: &Report<'_>, root: Option<&FileDiffEntry>) -> Vec<Row> {
    let moved = report
        .imports
        .iter()
        .filter(|row| row.old != row.new)
        .count();
    let odd = moved < report.imports.len();
    let symbols = root.and_then(|root| root.scopes.symbols.as_ref());
    let count = |rows: &[cleave::types::SymbolChange]| {
        (rows.iter().filter(|row| row.kind == SymbolKind::Import)).count() as u64
    };
    let (added, removed) =
        symbols.map_or((0, 0), |scope| (count(&scope.added), count(&scope.removed)));
    let mut images: Vec<_> = report.imports.iter().collect();
    images.sort_by_key(|row| row.old == row.new);
    images
        .into_iter()
        .map(|row| Row {
            label: format!("Imports, {}", row.arch),
            old: with_commas(row.old),
            new: with_commas(row.new),
            note: if row.old == row.new {
                "no change".into()
            } else if moved == 1 && row.old + added == row.new + removed {
                format!("+{added} −{removed}")
            } else {
                String::new()
            },
            odd,
        })
        .collect()
}

/// A share of the whole. A trace of change is not none.
fn percent(share: f32) -> String {
    if share > 0.0 && share < 0.01 {
        return "<1%".to_owned();
    }
    format!("{:.0}%", share * 100.0)
}

fn growth(old: f64, new: f64) -> String {
    let change = (new - old) / old * 100.0;
    let sign = if change < 0.0 { '−' } else { '+' };
    let change = change.abs();
    // Not all of it is gone while some is left.
    let most = old > new && new > 0.0 && change > 99.0;
    if (change < 15.0 || most) && change.fract() != 0.0 {
        let change = if most { change.min(99.9) } else { change };
        format!("{sign}{change:.1}%")
    } else {
        format!("{sign}{}%", whole(change))
    }
}

fn whole(n: f64) -> String {
    let text = format!("{n:.0}");
    text.parse().map_or(text, with_commas)
}

fn size(bytes: f64) -> String {
    const KIB: f64 = 1024.0;
    if bytes >= KIB * KIB {
        format!("{:.1} MiB", bytes / (KIB * KIB))
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes / KIB)
    } else if bytes == 1.0 {
        "1 byte".into()
    } else {
        format!("{bytes:.0} bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Ink;

    fn rows(report: &Report<'_>, files: serde_json::Value) -> anyhow::Result<Vec<String>> {
        let files: Vec<FileDiffEntry> = serde_json::from_value(files)?;
        let mut card = Card {
            body: String::new(),
            width: 95,
            ink: Ink::plain(),
        };
        card.measured(report, &files);
        Ok((card.body.lines())
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect())
    }

    #[test]
    fn only_figures_that_say_something_are_measured() -> anyhow::Result<()> {
        let metric = |path: &str, old: f64, new: f64| serde_json::json!({"old":{"path":path,"value":old},"new":{"path":path,"value":new}});
        let files = serde_json::json!([
            {"path":"<root>","status":"changed","scopes":{
                "metrics":{"changed":[
                    metric("file.size", 2048.0, 4096.0),
                    metric("archive.executable_count", 0.0, 2.0),
                    metric("archive.timing.mtime_unique_count", 1.0, 7.0),
                    metric("strings.url_count", 100.0, 101.0),
                ]},
                "kv":{"added":[
                    {"path":"archive.builder.unames[]=kali","namespace":"archive","value":"kali"}
                ]}
            }},
            {"path":"<root>!!a.js","status":"added","scopes":{"metrics":{"added":[
                {"path":"text.max_line_length","value":50000},{"path":"text.lines","value":1}
            ]}}}
        ]);
        let mut report = crate::drift::tests::report();
        report.behavior_change = Some(0.004);
        assert_eq!(
            rows(&report, files)?,
            [
                "Measured before after",
                "Behavior changed, by risk weight <1%",
                "Package size 2.0 KiB 4.0 KiB +100%",
                "Longest line in new a.js 48.8 KiB the whole file",
                "Executable files 0 2",
                "Archive owner name none kali",
            ]
        );
        report.behavior_change = None;
        let quiet = serde_json::json!([{"path":"<root>","status":"changed","scopes":{}}]);
        assert!(rows(&report, quiet)?.is_empty());
        Ok(())
    }

    #[test]
    fn an_image_that_changed_alone_leads() -> anyhow::Result<()> {
        let mut report = crate::drift::tests::report();
        let imports = |arch: &str, old, new| ::drift::Imports {
            arch: arch.into(),
            old,
            new,
        };
        report.behavior_change = None;
        report.imports = vec![imports("arm64", 100, 100), imports("x86_64", 104, 105)];
        let files = serde_json::json!([{"path":"<root>","status":"changed","scopes":{"symbols":{
            "added":[{"symbol":"a","kind":"import"},{"symbol":"b","kind":"import"}],
            "removed":[{"symbol":"c","kind":"import"}]
        }}}]);
        assert_eq!(
            rows(&report, files)?,
            [
                "Measured before after",
                "Imports, x86_64 104 105 +2 −1",
                "Imports, arm64 100 100 no change",
            ]
        );
        Ok(())
    }

    #[test]
    fn a_trace_of_change_is_not_rounded_to_none() {
        for (share, text) in [(0.0, "0%"), (0.004, "<1%"), (0.946, "95%"), (1.0, "100%")] {
            assert_eq!(percent(share), text);
        }
    }
}
