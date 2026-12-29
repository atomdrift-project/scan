//! The largest measured changes across the entire comparison. Only the
//! rows we will print are kept, even for archives with thousands of files.

use super::{Card, LIMIT, PAD, name};
use crate::output::{Keep, elide, palette, tty_text, with_commas};
use cleave::types::FileDiffEntry;
use std::fmt::Write as _;
use unicode_width::UnicodeWidthStr;

struct Metric<'a> {
    key: &'a str,
    path: &'a str,
    before: Option<f64>,
    after: Option<f64>,
    rank: f64,
    copies: usize,
}

impl<'a> Metric<'a> {
    fn consider(
        top: &mut Vec<Self>,
        file: &'a FileDiffEntry,
        key: &'a str,
        before: Option<f64>,
        after: Option<f64>,
    ) {
        // Same relative magnitude as cleave diff. Reserve places for
        // two-sided changes before comparing one-sided measurements.
        let rank = match (before, after) {
            (Some(a), Some(b)) if a != b => {
                if a == 0.0 {
                    1.0
                } else {
                    ((b - a) / a).abs()
                }
            }
            (None, Some(n)) | (Some(n), None) if n != 0.0 => n.abs(),
            _ => return,
        };
        let paired = before.is_some() && after.is_some();
        let at = top.partition_point(|row| {
            let both = row.before.is_some() && row.after.is_some();
            (both, row.rank) >= (paired, rank)
        });
        // Identical deltas in generated files should occupy one row.
        if let Some(row) = top
            .iter_mut()
            .find(|row| row.key == key && row.before == before && row.after == after)
        {
            row.copies += 1;
        } else if at < LIMIT {
            top.insert(
                at,
                Self {
                    key,
                    path: name(file),
                    before,
                    after,
                    rank,
                    copies: 1,
                },
            );
            top.truncate(LIMIT);
        }
    }

    fn values(&self) -> (String, String, String) {
        let size = matches!(
            self.key,
            "file.size"
                | "archive.uncompressed_size"
                | "macho.code_signature_size"
                | "strings.bytes"
                | "binary.peak_region_bytes"
                | "binary.code_size"
                | "binary.overlay_size"
        );
        // Keep the same unit on both sides. A missing measurement and
        // a measured zero each have a distinct representation.
        // Do not display a nonzero baseline as 0.0 KiB (or MiB).
        let scale = size.then(|| {
            let delta = (self.after.unwrap_or_default() - self.before.unwrap_or_default()).abs();
            [self.before, self.after]
                .into_iter()
                .flatten()
                .filter(|n| *n > 0.)
                .fold(delta, f64::min)
        });
        let value = |n| {
            if self.key == "text.digit_ratio" {
                format!("{:.2}%", n * 100.)
            } else {
                amount(n, scale)
            }
        };
        match (self.before, self.after) {
            (Some(a), Some(b)) => (value(a), value(b), percentage(a, self.rank)),
            (None, Some(b)) => (String::new(), format!("now {}", value(b)), String::new()),
            (Some(a), None) => (String::new(), format!("was {}", value(a)), String::new()),
            _ => Default::default(),
        }
    }

    fn label(&self) -> &str {
        match self.key {
            "strings.url_count" => "URLs",
            "imports.count" => "Imports",
            "exports.count" => "Exports",
            "binary.high_entropy_string_count" => "High-entropy strings",
            "binary.string_count" => "Strings",
            "binary.peak_region_bytes" => "Peak entropy region",
            "binary.string_length_stddev" => "String length σ",
            "macho.code_signature_size" => "Signature size",
            "macho.fat_slice_import_ratio" => "Slice import ratio",
            "archive.script_count" => "Scripts",
            "archive.executable_count" => "Executables",
            "consistency.unused_runtime_deps" => "Unused dependencies",
            "ast.call_count" => "Function calls",
            "ast.max_array_length" => "Largest array",
            "ast.op.add" => "Addition operators",
            "ast.op.sub" => "Subtraction operators",
            "functions.one_liners" => "One-line functions",
            "strings.max_length" => "Longest string",
            "strings.empty_count" => "Empty strings",
            "strings.bytes" => "String data",
            "strings.avg_length" => "Mean string length",
            "text.tab_count" => "Tabs",
            "text.max_whitespace_run" => "Longest whitespace run",
            "comments.empty" => "Empty comments",
            "text.lines" => "Source lines",
            "text.lines_over_200" => "Lines over 200 chars",
            "text.max_line_length" => "Longest line",
            "text.avg_line_length" => "Mean line length",
            "text.last_line_length" => "Final line length",
            "text.line_length_stddev" => "Line length σ",
            "text.digit_ratio" => "Digit share",
            "text.repeated_char_sequences" => "Repeated character runs",
            "text.ascii_art_lines" => "ASCII art lines",
            "text.space_count" => "Spaces",
            "archive.member_count" => "Archive members",
            "archive.directory_count" => "Directories",
            "archive.timing.mtime_unique_count" => "Distinct mtimes",
            "archive.timing.mtime_spread_seconds" => "Mtime span (s)",
            "archive.uncompressed_size" => "Unpacked size",
            "file.size" => "File size",
            _ => self.key,
        }
    }
}

fn biggest(files: &[FileDiffEntry]) -> Vec<Metric<'_>> {
    let mut top = Vec::with_capacity(LIMIT + 1);
    for file in files {
        let Some(metrics) = &file.scopes.metrics else {
            continue;
        };
        for row in &metrics.changed {
            if let (Some(a), Some(b)) = (row.old.value.as_f64(), row.new.value.as_f64()) {
                Metric::consider(&mut top, file, &row.new.path, Some(a), Some(b));
            }
        }
    }
    if top.len() < LIMIT {
        for file in files {
            let Some(metrics) = &file.scopes.metrics else {
                continue;
            };
            for row in &metrics.added {
                Metric::consider(&mut top, file, &row.path, None, row.value.as_f64());
            }
            for row in &metrics.removed {
                Metric::consider(&mut top, file, &row.path, row.value.as_f64(), None);
            }
        }
    }
    // Keep the same ten largest changes. Read structural changes before
    // character counts, without promoting one-sided values over deltas.
    top.sort_by_key(|row| {
        (
            row.before.is_none() || row.after.is_none(),
            matches!(
                row.key,
                "text.tab_count"
                    | "text.max_whitespace_run"
                    | "comments.empty"
                    | "text.space_count"
                    | "text.digit_ratio"
                    | "text.ascii_art_lines"
                    | "text.repeated_char_sequences"
                    | "text.lines_over_200"
            ),
        )
    });
    top
}

impl Card {
    pub(super) fn metrics(&mut self, files: &[FileDiffEntry]) {
        let top = biggest(files);
        let Some(first) = top.first() else {
            return;
        };
        let p = palette();
        self.body.push('\n');
        let shared = top.len() > 1
            && !first.path.is_empty()
            && top
                .iter()
                .all(|row| row.path == first.path && row.copies == 1);
        if shared {
            self.sentence(p.path_name, "Changed metrics", first.path, p.header_path);
        } else {
            self.line(p.path_name, "Changed metrics");
        }
        let values: Vec<_> = top.iter().map(Metric::values).collect();
        let before = values.iter().map(|v| v.0.width()).max().unwrap_or(0);
        let after = values.iter().map(|v| v.1.width()).max().unwrap_or(0);
        let percent = values.iter().map(|v| v.2.width()).max().unwrap_or(0);
        // Include the two spaces before the arrow in the column budget.
        let delta_width = match (before, percent) {
            (0, _) => 0,
            (_, 0) => 3,
            _ => percent + 4,
        };
        let value_width = after + if before == 0 { 0 } else { before + 3 };
        let width = top
            .iter()
            .map(|r| tty_text(r.label()).width())
            .max()
            .unwrap_or(0)
            .min(32)
            .min(self.width / 3)
            .min(
                self.width
                    .saturating_sub(value_width + delta_width + 4)
                    .max(8),
            );
        let room = self.width.saturating_sub(width + 4);
        let delta_width = if room >= delta_width + 5 {
            delta_width
        } else {
            0
        };
        let value_room = (room - delta_width).min(value_width);
        for (row, (old, new, change)) in top.iter().zip(values) {
            let label = elide(&tty_text(row.label()), width, Keep::Ends);
            let pad = " ".repeat(width.saturating_sub(label.width()));
            let value = if old.is_empty() {
                new
            } else {
                format!("{old} → {new:>after$}")
            };
            let value = elide(&value, value_room, Keep::Ends);
            let value = format!("{value:>value_room$}");
            let mut detail = if shared {
                String::new()
            } else {
                row.path.to_owned()
            };
            if row.copies > 1 {
                if detail.is_empty() {
                    detail.push_str("artifact");
                }
                let _ = write!(detail, "  +{} more", row.copies - 1);
            }
            let _ = write!(
                self.body,
                "{PAD}  {}{pad}  {}",
                self.ink.fg(p.header_path, &label),
                self.ink.fg(p.path_name, &value)
            );
            let mut used = 0;
            if delta_width > 0
                && let (Some(a), Some(b)) = (row.before, row.after)
            {
                let (arrow, color) = if b > a {
                    ("▲", p.benign)
                } else {
                    ("▼", p.hostile)
                };
                let delta = if change.is_empty() {
                    arrow.to_owned()
                } else {
                    format!("{arrow} {change:>percent$}")
                };
                used = 2 + delta.width();
                let _ = write!(self.body, "  {}", self.ink.fg(color, &delta));
            }
            // Use an empty percentage cell before shortening a file path.
            let remaining = room - value_room - used;
            let detail = elide(&tty_text(&detail), remaining.saturating_sub(2), Keep::Tail);
            if !detail.is_empty() {
                let gap = (delta_width + 2 - used).min(remaining.saturating_sub(detail.width()));
                let _ = write!(self.body, "{:gap$}{}", "", self.ink.fg(p.label, &detail));
            }
            self.body.push('\n');
        }
    }
}

fn amount(n: f64, bytes: Option<f64>) -> String {
    let (scale, unit) = match bytes {
        Some(d) if d >= 1024. * 1024. => (1024. * 1024., " MiB"),
        Some(d) if d >= 1024. => (1024., " KiB"),
        Some(_) => (1., " B"),
        None => (1., ""),
    };
    let n = n / scale;
    if n.fract() == 0. {
        let number = format!("{n:.0}");
        let grouped = number.parse::<u64>().map_or(number, with_commas);
        format!("{grouped}{unit}")
    } else if bytes.is_some() {
        format!("{n:.1}{unit}")
    } else if n.abs() < 0.001 {
        format!("{n:.2e}")
    } else {
        let number = format!("{n:.3}");
        number
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

// Zero has a ranking weight but no defined percentage change.
fn percentage(before: f64, rank: f64) -> String {
    if before == 0. {
        return String::new();
    }
    let percent = rank * 100.;
    if percent < 0.1 {
        return "<0.1%".to_owned();
    }
    if percent < 100. {
        format!("{percent:.1}%")
    } else {
        format!("{}%", amount(percent.round(), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Ink;

    #[test]
    fn the_ledger_omits_unchanged_and_does_not_sum_file_metrics() -> anyhow::Result<()> {
        let file: FileDiffEntry = serde_json::from_value(serde_json::json!({
            "path":"<root>!!lib/a.js", "status":"changed",
            "scopes":{"metrics":{"added":[{"path":"strings.url_count","value":2}],"changed":[
                {"old":{"path":"text.lines","value":41},"new":{"path":"text.lines","value":42}},
                {"old":{"path":"imports.count","value":1},"new":{"path":"imports.count","value":1}},
                {"old":{"path":"file.size","value":2048},"new":{"path":"file.size","value":1024}}
            ]}}
        }))?;
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        card.metrics(&[file]);
        assert_eq!(card.body.trim().lines().count(), 4);
        assert!(card.body.contains("Changed metrics · lib/a.js"));
        assert_eq!(card.body.matches("lib/a.js").count(), 1);
        assert!(card.body.contains("now 2"));
        assert!(!card.body.contains("0 → 2"));
        let rows: Vec<_> = card.body.lines().filter(|s| s.contains('→')).collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].find('→'), rows[1].find('→'));
        assert_eq!(rows[0].find('▼'), rows[1].find('▲'));
        assert_eq!(rows[0].find('%'), rows[1].find('%'));
        assert!(rows[1].ends_with("42  ▲  2.4%"), "{}", card.body);
        assert!(
            card.body.contains("2 KiB → 1 KiB  ▼ 50.0%"),
            "{}",
            card.body
        );
        assert!(!card.body.contains("Imports"));
        Ok(())
    }

    #[test]
    fn zero_and_missing_baselines_have_no_invented_percentage() -> anyhow::Result<()> {
        let files: Vec<FileDiffEntry> = serde_json::from_value(serde_json::json!([{
            "path":"<root>", "status":"changed", "scopes":{"metrics":{
                "changed":[
                    {"old":{"path":"new","value":0},"new":{"path":"new","value":50}},
                    {"old":{"path":"gone","value":20},"new":{"path":"gone","value":0}},
                    {"old":{"path":"large","value":1},"new":{"path":"large","value":22}}
                ],
                "removed":[{"path":"text.lines","value":5}]
            }}
        }]))?;
        for width in [35, 75, 115] {
            let mut card = Card {
                body: String::new(),
                width,
                ink: Ink::plain(),
            };
            card.metrics(&files);
            assert!(card.body.lines().all(|s| s.width() <= width + PAD.len()));
            assert!(
                card.body.lines().any(|s| s.ends_with("50  ▲")),
                "{}",
                card.body
            );
            assert!(card.body.contains("▼   100%"));
            assert!(card.body.contains("▲ 2,100%"));
            assert!(card.body.contains("was 5"));
            assert_eq!(card.body.matches('%').count(), 2);
        }
        Ok(())
    }

    #[test]
    fn small_nonzero_sizes_remain_visible_after_large_increases() {
        let metric = Metric {
            key: "strings.bytes",
            path: "",
            before: Some(19.),
            after: Some(2436.),
            rank: 2417. / 19.,
            copies: 1,
        };
        let (old, new, _) = metric.values();
        assert_eq!((old.as_str(), new.as_str()), ("19 B", "2,436 B"));
    }

    #[test]
    fn character_counts_move_down_only_after_the_top_ten_are_selected() -> anyhow::Result<()> {
        use serde_json::json;
        let changes: Vec<_> = (1..=11)
            .map(|n| {
                let key = if n == 11 {
                    "text.space_count".to_owned()
                } else {
                    format!("metric{n}")
                };
                json!({"old":{"path":key,"value":1},"new":{"path":key,"value":n+1}})
            })
            .collect();
        let files: Vec<FileDiffEntry> = serde_json::from_value(json!([{
            "path":"<root>","status":"changed","scopes":{"metrics":{"changed":changes}}
        }]))?;
        let top = biggest(&files);
        assert_eq!(top.len(), 10);
        assert_eq!(top[0].key, "metric10");
        assert_eq!(top[9].label(), "Spaces");
        assert!(!top.iter().any(|m| m.key == "metric1"));
        Ok(())
    }

    #[test]
    fn top_ten_cover_all_files_and_prioritize_measured_deltas() -> anyhow::Result<()> {
        use serde_json::json;
        let change = |key: &str, a: f64, b: f64| {
            json!({
                "old":{"path":key, "value":a}, "new":{"path":key, "value":b}
            })
        };
        let rows: Vec<_> = (1..=12)
            .map(|n| change(&format!("future.metric{n}"), 2., 2. + f64::from(n)))
            .collect();
        let file = |path: &str, changes: serde_json::Value| {
            json!({
                "path":path, "status":"changed", "scopes":{"metrics":{
                    "changed": changes,
                    "added":[{"path":"file.size","value":1000000}],
                    "removed":[{"path":"text.lines","value":999999}]
                }}
            })
        };
        let files: Vec<FileDiffEntry> = serde_json::from_value(json!([
            file("first", json!(rows)),
            file("copy", json!([change("future.metric12", 2., 14.)])),
            file(
                "last",
                json!([
                    change("late", 0.1, 1.2),
                    change("zero", 0., 100.),
                    change("fall", 1., -7.)
                ])
            )
        ]))?;
        let top = biggest(&files);
        assert_eq!(top.len(), 10);
        assert_eq!(top[0].key, "late");
        assert_eq!(top[0].path, "last");
        assert_eq!(top[1].key, "fall");
        assert_eq!(top[2].copies, 2);
        assert_eq!(top[9].key, "future.metric5");
        assert!(
            top.iter()
                .all(|row| row.before.is_some() && row.after.is_some())
        );
        assert_eq!(biggest(&files[2..])[2].rank, 1.0);
        let mut card = Card {
            body: String::new(),
            width: 80,
            ink: Ink::plain(),
        };
        card.metrics(&files);
        assert_eq!(card.body.matches('→').count(), 10);
        assert!(card.body.contains("first  +1 more"));
        assert!(!card.body.contains("future.metric4"));
        Ok(())
    }
}
