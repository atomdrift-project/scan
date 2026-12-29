//! Named examples from the existing comparison. Never reopen the artifact.
use super::{Card, LIMIT, PAD, added_hook, name};
use crate::output::{Keep, elide, palette, tty_text, with_commas};
use cleave::types::{FileDiffEntry, FileStatus, SymbolKind};
use filefacts::stng::{self, StringKind};
use std::fmt::Write as _;
use unicode_width::UnicodeWidthStr;

use ::drift::Report;

impl Card {
    pub(super) fn summary(&mut self, report: &Report<'_>, files: &[FileDiffEntry], paths: &[&str]) {
        let p = palette();
        let f = report.files;
        let touched = u64::from(f.added) + u64::from(f.changed) + u64::from(f.removed);
        let total = touched + u64::from(f.unchanged);

        let noun = if total == 1 { "file" } else { "files" };
        let mut label = format!(
            "{} of {} {noun} changed",
            with_commas(touched),
            with_commas(total)
        );
        if f.added > 0 || f.removed > 0 {
            let _ = write!(label, "  (+{} −{})", f.added, f.removed);
        }
        if touched == paths.len() as u64 + 1
            && !paths.is_empty()
            && let Some(other) = files
                .iter()
                .filter(|f| f.status != FileStatus::Unchanged)
                .map(name)
                .find(|s| !s.is_empty() && !paths.contains(s))
        {
            let _ = write!(label, "    Other file  {other}");
        }
        // A single artifact is already named above its evidence.
        let single = total == 1 && touched == 1 && files.len() == 1 && name(&files[0]).is_empty();
        if !single {
            self.body.push('\n');
            self.line(p.path_name, &label);
        }
        if report.references > 0 {
            self.line(
                p.label,
                &format!("  References checked  {}", report.references),
            );
        }
        if !report.unjudged.is_empty() {
            self.line(
                p.note,
                &format!("  Unchecked references  {}", report.unjudged.len()),
            );
        }
    }

    pub(super) fn examples<'a>(&mut self, files: impl IntoIterator<Item = &'a FileDiffEntry>) {
        let mut imports = Sample::default();
        let mut exports = Sample::default();
        let mut strings = Sample::default();
        let mut hooks = Vec::new();
        for file in files {
            let path = name(file);
            for kv in file.scopes.kv.iter().flat_map(|s| &s.added) {
                if let Some((hook, _)) = added_hook(kv)
                    && !hooks.contains(&hook)
                {
                    hooks.push(hook);
                }
            }
            if let Some(symbols) = &file.scopes.symbols {
                for sym in &symbols.added {
                    let sample = match sym.kind {
                        SymbolKind::Import => &mut imports,
                        SymbolKind::Export => &mut exports,
                    };
                    sample.added += 1;
                    if sample.rows.len() < LIMIT {
                        sample.add(&sym.symbol, path, sym.library.as_deref(), 1);
                    }
                }
                for sym in &symbols.removed {
                    match sym.kind {
                        SymbolKind::Import => imports.removed += 1,
                        SymbolKind::Export => exports.removed += 1,
                    }
                }
            }
            if let Some(scope) = &file.scopes.strings {
                strings.removed += scope.removed.len();
                strings.added += scope.added.len();
                for row in &scope.added {
                    if strings.full() {
                        break;
                    }
                    let text = row.value.as_str();
                    strings.add(text, path, None, rank(text));
                }
            }
        }
        if !hooks.is_empty() {
            self.body.push('\n');
            self.line(palette().path_name, "New install hooks");
            for hook in hooks {
                self.line(palette().label, &format!("  + {hook}"));
            }
        }
        // Leave room for both directions when both have examples.
        let n_imports = (LIMIT - exports.rows.len().min(LIMIT / 2)).min(imports.rows.len());
        self.sample("Strings", &strings, LIMIT);
        self.sample("Imported symbols", &imports, n_imports);
        self.sample("Exported symbols", &exports, LIMIT - n_imports);
    }

    fn sample(&mut self, label: &str, sample: &Sample<'_>, limit: usize) {
        if sample.added == 0 && sample.removed == 0 {
            return;
        }
        let p = palette();
        self.body.push('\n');
        let mut counts = String::new();
        if sample.added > 0 {
            let _ = write!(counts, "+{}", with_commas(sample.added as u64));
        }
        if sample.removed > 0 {
            if !counts.is_empty() {
                counts.push_str("  ");
            }
            let _ = write!(counts, "−{}", with_commas(sample.removed as u64));
        }
        let n = sample.rows.len().min(limit);
        if n < sample.added {
            let _ = write!(counts, "  ·  {n} additions shown");
        }
        self.sentence(p.path_name, label, &counts, p.label);
        // Measure only the displayed examples, after escaping terminal
        // controls and before painting. Reserve a column for each detail
        // present in this sample, even when an individual row lacks it.
        let rows: Vec<_> = sample
            .rows
            .iter()
            .take(n)
            .map(|row| {
                [
                    tty_text(row.value),
                    tty_text(row.library.unwrap_or_default()),
                    tty_text(row.path),
                ]
            })
            .collect();
        let widest = |i: usize| rows.iter().map(|r| r[i].width()).max().unwrap_or(0);
        let room = self.width.saturating_sub(4);
        let reserve = |i| match widest(i) {
            0 => 0,
            width => (width + 3).min(room / 3),
        };
        let path_room = reserve(2);
        let name_width = widest(0).min(room - reserve(1) - path_room);
        let library = name_width + 3;
        let lib_width = widest(1).min(room.saturating_sub(library + path_room));
        let path = if lib_width == 0 {
            library
        } else {
            library + lib_width + 3
        };
        for [value, lib, file] in rows {
            let name_room = if lib.is_empty() && file.is_empty() {
                room
            } else {
                name_width
            };
            let value = elide(&value, name_room, Keep::Ends);
            let _ = write!(
                self.body,
                "{PAD}  {} {}",
                self.ink.fg(p.benign, "+"),
                self.ink.fg(p.voice, &value)
            );
            let mut used = value.width();
            for (text, start, width, keep, color) in [
                (lib, library, lib_width, Keep::Ends, p.header_path),
                (file, path, room.saturating_sub(path), Keep::Tail, p.label),
            ] {
                if text.is_empty() || width == 0 {
                    continue;
                }
                let shown = elide(&text, width, keep);
                let gap = start.saturating_sub(used);
                let _ = write!(self.body, "{:gap$}{}", "", self.ink.fg(color, &shown));
                used = start + shown.width();
            }
            self.body.push('\n');
        }
    }
}

#[derive(Default)]
struct Sample<'a> {
    added: usize,
    removed: usize,
    rows: Vec<Example<'a>>,
}

struct Example<'a> {
    value: &'a str,
    path: &'a str,
    library: Option<&'a str>,
    rank: u8,
}

impl<'a> Sample<'a> {
    fn full(&self) -> bool {
        self.rows.len() == LIMIT && self.rows.last().is_some_and(|row| row.rank == 3)
    }

    fn add(&mut self, value: &'a str, path: &'a str, library: Option<&'a str>, rank: u8) {
        if rank == 0
            || self
                .rows
                .iter()
                .any(|r| r.value == value && r.library == library)
        {
            return;
        }
        let at = self.rows.partition_point(|row| row.rank >= rank);
        if at < LIMIT {
            self.rows.insert(
                at,
                Example {
                    value,
                    path,
                    library,
                    rank,
                },
            );
            self.rows.truncate(LIMIT);
        }
    }
}

// As in cleave diff, favor recognized strings over arbitrary printable
// data. Count all additions, including those unsuitable for a preview.
fn rank(text: &str) -> u8 {
    if text.chars().nth(5).is_none() || text.trim().is_empty() {
        return 0;
    }
    if text.starts_with("https://") || text.starts_with("http://") {
        return if reqwest::Url::parse(text).is_ok_and(|url| {
            url.host_str().is_some_and(|h| h.len() > 1)
                && url.username().is_empty()
                && url.password().is_none()
        }) {
            3
        } else {
            0
        };
    }
    // A host and path without a scheme is common in embedded URL tables.
    if let Some((host, _)) = text.split_once('/')
        && host.contains('.')
        && stng::canonicalize_hostname(host).is_some()
    {
        return 3;
    }
    match stng::classify_string(text) {
        Some(StringKind::ApiKey | StringKind::Jwt | StringKind::Garbage) => 0,
        Some(
            StringKind::Url
            | StringKind::Hostname
            | StringKind::Ip
            | StringKind::IpPort
            | StringKind::ShellCmd
            | StringKind::SuspiciousPath
            | StringKind::Registry,
        ) => 3,
        Some(kind) if kind.is_classifier_output() => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Ink;

    #[test]
    fn native_ledger_shows_actual_symbol_and_metric_changes() -> anyhow::Result<()> {
        let file: FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path":"<root>", "file_type":"macho", "status":"changed",
            "scopes":{
                "symbols":{
                    "added":[{"symbol":"a","kind":"import"},{"symbol":"b","kind":"export"}],
                    "removed":[{"symbol":"c","kind":"import"}]
                },
                "metrics":{"changed":[
                    {"old":{"path":"binary.string_count","value":7401.0},"new":{"path":"binary.string_count","value":8181.0}},
                    {"old":{"path":"binary.high_entropy_string_count","value":10},"new":{"path":"binary.high_entropy_string_count","value":13}}
                ]}
            }
        }))?;
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        card.metrics(std::slice::from_ref(&file));
        card.examples(&[file]);
        let rows: Vec<_> = card
            .body
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(
            rows,
            [
                "Changed metrics",
                "High-entropy strings 10 → 13 ▲ 30.0%",
                "Strings 7,401 → 8,181 ▲ 10.5%",
                "Imported symbols · +1 −1",
                "+ a",
                "Exported symbols · +1",
                "+ b"
            ]
        );
        Ok(())
    }

    #[test]
    fn the_same_hook_on_the_archive_and_manifest_appears_once() -> anyhow::Result<()> {
        let entry = |path: &str| {
            serde_json::json!({
                "path":path,"status":"changed","scopes":{"kv":{"added":[{"path":"npm.scripts.preinstall","value":"install"}]}}
            })
        };
        let files: Vec<FileDiffEntry> = serde_json::from_value(serde_json::json!([
            entry("<root>"),
            entry("<root>!!package.json")
        ]))?;
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        card.examples(&files);
        assert_eq!(card.body.matches("preinstall").count(), 1);
        Ok(())
    }

    #[test]
    fn native_url_fragments_do_not_count_as_endpoints() -> anyhow::Result<()> {
        let file: FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path":"<root>","file_type":"macho","status":"changed",
            "scopes":{"strings":{"added":[{"value":"https://H"},{"value":"https://"},{"value":"https://test.example/path"}]}}
        }))?;
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        card.examples(&[file]);
        assert!(card.body.contains("https://test.example/path"));
        assert_eq!(card.body.matches("https://").count(), 1);
        Ok(())
    }

    #[test]
    fn symbols_split_the_preview_and_lend_unused_rows() -> anyhow::Result<()> {
        use serde_json::json;
        for (imports, exports, expected) in [(12, 12, 5), (12, 2, 8), (1, 12, 1)] {
            let symbols: Vec<_> = (0..imports)
                .map(|n| json!({"kind":"import","symbol":format!("in{n}")}))
                .chain((0..exports).map(|n| json!({"kind":"export","symbol":format!("out{n}")})))
                .collect();
            let file: FileDiffEntry = serde_json::from_value(json!({
                "path":"<root>", "status":"changed", "scopes":{"symbols":{"added":symbols}}
            }))?;
            let mut card = Card {
                body: String::new(),
                width: 80,
                ink: Ink::plain(),
            };
            card.examples(&[file]);
            assert_eq!(card.body.matches("+ in").count(), expected);
            assert_eq!(card.body.matches("+ out").count(), 10 - expected);
        }
        Ok(())
    }

    #[test]
    fn names_libraries_and_member_paths_align_by_display_width() {
        let mut sample = Sample {
            added: 3,
            ..Sample::default()
        };
        sample.add("短", "src/a", Some("one"), 1);
        sample.add("longer", "src/b", None, 1);
        sample.add("mid", "src/c", Some("second"), 1);
        let mut card = Card {
            body: String::new(),
            ink: Ink::plain(),
            width: 75,
        };
        card.sample("Imported symbols", &sample, LIMIT);
        let columns = |needle| {
            card.body
                .lines()
                .filter_map(|l| l.split_once(needle).map(|(prefix, _)| prefix.width()))
                .collect::<Vec<_>>()
        };
        assert_eq!(columns("one"), columns("second"));
        let paths = columns("src/");
        assert_eq!(paths.len(), 3);
        assert!(paths.iter().all(|&n| n == paths[0]), "{}", card.body);
        assert!(!card.body.lines().any(|l| l.ends_with(' ')));
    }

    #[test]
    fn samples_have_separate_limits_and_include_late_evidence_safely() -> anyhow::Result<()> {
        use serde_json::json;
        let mut strings: Vec<_> = (0..20)
            .map(|n| json!({"value":format!("sample text {n}")}))
            .collect();
        strings.push(json!({"value":"https://example.org/added"}));
        strings.push(json!({"value":"https://example.org/added"}));
        strings.push(json!({"value":"example.net/api/status"}));
        let symbols: Vec<_> = (0..20)
            .map(|n| json!({"kind":"import","symbol":format!("func{n}"),"library":"libtest"}))
            .collect();
        let file: FileDiffEntry = serde_json::from_value(json!({
            "path":"<root>!!dir/\u{1b}[2Jdemo", "status":"changed", "scopes":{
                "symbols":{"added":symbols},"strings":{"added":strings,"removed":[{"value":"https://removed.example/"}]}
            }
        }))?;
        let mut card = Card {
            body: String::new(),
            width: 72,
            ink: Ink::plain(),
        };
        card.examples(&[file]);
        let (strings, symbols) = card
            .body
            .split_once("Imported symbols ·")
            .ok_or_else(|| anyhow::anyhow!("no symbols"))?;
        assert_eq!(symbols.matches("  + ").count(), 10);
        assert_eq!(strings.matches("  + ").count(), 10);
        assert_eq!(strings.matches("example.org").count(), 1);
        assert!(!strings.contains("removed.example"));
        assert!(strings.contains("example.net/api/status"));
        assert!(strings.contains("+23  −1"));
        assert!(symbols.contains("libtest"));
        assert!(!card.body.contains('\u{1b}'));
        assert!(card.body.lines().all(|line| line.width() <= 72 + PAD.len()));
        Ok(())
    }
}
