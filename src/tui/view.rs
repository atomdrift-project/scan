//! Drawing the browser: header, the list of flagged files, the selected card,
//! and the footer.

use std::collections::HashMap;
use std::time::Duration;

use ansi_to_tui::IntoText as _;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};

use crate::Classification;
use crate::output::{Rgb, class_color, palette, tty_text};
use crate::tui::app::{App, Filter, Phase};
use crate::tui::log::{Card, Log};

/// Key hints, right-aligned in the footer.
const HINTS: &str = "↑↓ select  PgUp/PgDn scroll  f filter  c copy  q quit";

/// What the header and footer report, sampled by the browser thread.
#[derive(Debug, Clone, Default)]
pub(crate) struct Status {
    /// Version and feed, as the banner names them.
    pub(crate) title: String,
    /// Files analyzed so far.
    pub(crate) done: u32,
    /// Files the scan will analyze.
    pub(crate) total: u32,
    /// Time since the scan started.
    pub(crate) elapsed: Duration,
    /// External fetches in flight, as the progress bar words them.
    pub(crate) external: Option<String>,
    /// Hostile files so far.
    pub(crate) hostile: u32,
    /// Suspicious files so far.
    pub(crate) suspicious: u32,
    /// Files that failed to scan.
    pub(crate) errors: u32,
    /// A short-lived note from the browser itself ("copied SHA-256"), shown in
    /// place of the latest stderr line.
    pub(crate) flash: Option<String>,
}

/// Cards converted from ANSI to ratatui text, by card index, converted on
/// first show so a scan with thousands of cards converts only those viewed.
#[derive(Debug, Default)]
pub(crate) struct CardCache {
    texts: HashMap<usize, Text<'static>>,
}

impl CardCache {
    fn text(&mut self, index: usize, card: &Card) -> &Text<'static> {
        self.texts.entry(index).or_insert_with(|| {
            card.bytes.into_text().unwrap_or_else(|_| {
                Text::raw(crate::output::strip_ansi(&String::from_utf8_lossy(
                    &card.bytes,
                )))
            })
        })
    }
}

fn color(Rgb(r, g, b): Rgb) -> Color {
    Color::Rgb(r, g, b)
}

/// The list's verdict column for `class`.
const fn mark(class: Classification) -> &'static str {
    match class {
        Classification::Hostile => "● Hostile  ",
        Classification::Suspicious => "◐ Sus      ",
        Classification::Benign => "○ Benign   ",
    }
}

/// The header line.
fn header(app: &App, status: &Status) -> String {
    let Status {
        title, done, total, ..
    } = status;
    let tail = match app.phase {
        Phase::Done => format!(
            "{done} files · {}",
            crate::output::format_elapsed(crate::duration_ms(status.elapsed))
        ),
        Phase::Cancelling => format!("{done}/{total} files · cancelling…"),
        Phase::Scanning | Phase::ConfirmQuit if *done == 0 => {
            format!("{done}/{total} files · estimating…")
        }
        Phase::Scanning | Phase::ConfirmQuit => {
            let rate = f64::from(*done) / status.elapsed.as_secs_f64().max(0.001);
            let eta = f64::from(total.saturating_sub(*done)) / rate.max(0.001);
            format!(
                "{done}/{total} files · ETA {}",
                crate::engine::format_eta(eta)
            )
        }
    };
    let external = status
        .external
        .as_ref()
        .map_or_else(String::new, |note| format!(" · {note}"));
    format!(" {title} · {tail}{external}")
}

/// Draw the whole browser into `frame`.
pub(crate) fn draw(
    frame: &mut Frame<'_>,
    app: &App,
    log: &Log,
    cache: &mut CardCache,
    status: &Status,
) {
    let p = palette();
    let area = frame.area();
    let list_height = (area.height / 3).max(3);
    let [top, list_area, card_area, bottom] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(list_height),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);

    frame.render_widget(
        Paragraph::new(header(app, status)).style(
            Style::default()
                .fg(color(p.path_name))
                .add_modifier(Modifier::BOLD),
        ),
        top,
    );

    // The list, windowed around the selection so drawing costs only the rows
    // on screen however many cards there are.
    let filter = match app.filter {
        Filter::All => "all",
        Filter::Hostile => "hostile",
        Filter::Suspicious => "suspicious",
    };
    let block = Block::default()
        .borders(Borders::TOP | Borders::BOTTOM)
        .border_style(Style::default().fg(color(p.very_dim)))
        .title(format!(" {} flagged · {filter} ", app.visible().len()));
    let rows = usize::from(block.inner(list_area).height).max(1);
    let selected = app.selected_row().unwrap_or(0);
    let start = (selected + 1).saturating_sub(rows);
    let items: Vec<ListItem<'_>> = app
        .visible()
        .iter()
        .skip(start)
        .take(rows)
        .filter_map(|&index| log.card(index))
        .map(|card| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    mark(card.class),
                    Style::default().fg(color(class_color(card.class))),
                ),
                Span::raw(tty_text(&card.label).into_owned()),
            ]))
        })
        .collect();
    let mut state =
        ListState::default().with_selected(app.selected_row().map(|row| row.saturating_sub(start)));
    frame.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED)),
        list_area,
        &mut state,
    );

    // The selected card, full width, as the streaming output renders it.
    let card_block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(Style::default().fg(color(p.very_dim)));
    let body = match (app.selected_index(), app.selected_card(log)) {
        (Some(index), Some(card)) => {
            Paragraph::new(cache.text(index, card).clone()).scroll((app.scroll, 0))
        }
        _ => Paragraph::new(if app.phase == Phase::Done {
            " Nothing flagged."
        } else {
            " Flagged files will appear here as they are found."
        })
        .style(Style::default().fg(color(p.dim))),
    };
    frame.render_widget(body.block(card_block), card_area);

    // Footer: counts and the latest notice, key hints on the right.
    if app.phase == Phase::ConfirmQuit {
        frame.render_widget(
            Paragraph::new(" Press q again to stop the scan, any other key to keep going").style(
                Style::default()
                    .fg(color(p.suspicious))
                    .add_modifier(Modifier::BOLD),
            ),
            bottom,
        );
        return;
    }
    let hints_width = u16::try_from(HINTS.chars().count() + 1).unwrap_or(u16::MAX);
    let [left, right] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(hints_width)]).areas(bottom);
    let mut spans = vec![Span::raw(format!(
        " {} hostile · {} suspicious · {} errors",
        status.hostile, status.suspicious, status.errors
    ))];
    if let Some(notice) = status.flash.clone().or_else(|| log.last_stderr_line()) {
        spans.push(Span::styled(
            format!("  {}", tty_text(&notice)),
            Style::default().fg(color(p.dim)),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), left);
    frame.render_widget(
        Paragraph::new(HINTS).style(Style::default().fg(color(p.very_dim))),
        right,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Classification;
    use crate::tui::app::{App, Key, Phase};
    use crate::tui::log::{Card, Log};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::time::Duration;

    fn status(done: u32, total: u32) -> Status {
        Status {
            title: "Atomdrift Scan v3.0.0 [oss]".into(),
            done,
            total,
            elapsed: Duration::from_secs(4),
            external: None,
            hostile: 2,
            suspicious: 1,
            errors: 0,
            flash: None,
        }
    }

    fn card(label: &str, body: &str) -> Card {
        Card {
            sha256: format!("sha-{label}"),
            label: label.to_owned(),
            class: Classification::Hostile,
            bytes: body.as_bytes().to_vec(),
        }
    }

    /// Draw once at `w`×`h` and return the screen, one string per row.
    fn screen(w: u16, h: u16, app: &App, log: &Log, status: &Status) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
        let mut cache = CardCache::default();
        terminal
            .draw(|frame| draw(frame, app, log, &mut cache, status))
            .expect("draw");
        let buffer = terminal.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buffer[(x, y)].symbol()).collect())
            .collect()
    }

    #[test]
    fn header_shows_progress() {
        let rows = screen(80, 20, &App::default(), &Log::default(), &status(3, 10));
        assert!(rows[0].contains("3/10 files"), "{:?}", rows[0]);
        assert!(rows[0].contains("Atomdrift Scan"), "{:?}", rows[0]);
    }

    #[test]
    fn header_shows_cancelling_and_done() {
        let mut app = App::default();
        app.mark_cancelling();
        let rows = screen(80, 20, &app, &Log::default(), &status(3, 10));
        assert!(rows[0].contains("cancelling"), "{:?}", rows[0]);
        app.mark_done();
        let rows = screen(80, 20, &app, &Log::default(), &status(10, 10));
        assert!(rows[0].contains("10 files"), "{:?}", rows[0]);
        assert!(!rows[0].contains("/10"), "{:?}", rows[0]);
    }

    #[test]
    fn list_and_card_render() {
        let mut log = Log::default();
        log.push_card(card("first.sh", "FIRST-CARD-BODY\n"));
        log.push_card(card("second.sh", "\x1b[31mSECOND-CARD-BODY\x1b[0m\n"));
        let mut app = App::default();
        app.sync(&log);
        let rows = screen(80, 20, &app, &log, &status(2, 2)).join("\n");
        assert!(
            rows.contains("first.sh") && rows.contains("second.sh"),
            "{rows}"
        );
        assert!(rows.contains("SECOND-CARD-BODY"), "{rows}");
        assert!(!rows.contains("FIRST-CARD-BODY"), "{rows}");
        assert!(
            !rows.contains("[31m"),
            "ANSI is converted, not shown: {rows}"
        );
    }

    #[test]
    fn control_bytes_in_labels_are_sanitised() {
        let mut log = Log::default();
        // A name from a hostile sample: an erase sequence, and a bidi
        // override that would reorder what follows it on screen.
        log.push_card(card("a\x1b[2Jb\u{202e}c", "body\n"));
        let mut app = App::default();
        app.sync(&log);
        let rows = screen(80, 20, &app, &log, &status(1, 1)).join("");
        assert!(
            !rows.contains('\x1b') && !rows.contains('\u{202e}'),
            "{rows:?}"
        );
        // Shown, not silently dropped: the reader sees the name is odd.
        assert!(
            rows.contains(r"\u{1b}") && rows.contains(r"\u{202e}"),
            "{rows:?}"
        );
    }

    #[test]
    fn draws_at_extreme_sizes() {
        let mut log = Log::default();
        log.push_card(card("x", "body\n"));
        let mut app = App::default();
        app.sync(&log);
        for (w, h) in [(1, 1), (20, 5), (300, 100)] {
            screen(w, h, &app, &log, &status(1, 1));
        }
    }

    #[test]
    fn confirm_quit_footer() {
        let mut app = App::default();
        app.handle(Key::Quit);
        assert_eq!(app.phase, Phase::ConfirmQuit);
        let rows = screen(100, 20, &app, &Log::default(), &status(1, 10));
        assert!(
            rows[19].contains("Press q again to stop the scan"),
            "{:?}",
            rows[19]
        );
    }

    #[test]
    fn footer_counts_and_latest_notice() {
        let mut log = Log::default();
        log.push_stderr(b"fetch failed: left-pad\n");
        let rows = screen(120, 20, &App::default(), &log, &status(1, 10));
        assert!(rows[19].contains("2 hostile"), "{:?}", rows[19]);
        assert!(
            rows[19].contains("fetch failed: left-pad"),
            "{:?}",
            rows[19]
        );
    }
}
