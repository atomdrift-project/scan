//! The browser's state, kept apart from drawing and the terminal so every
//! rule about selection, filtering and quitting is testable on plain data.

use crate::Classification;
use crate::tui::log::{Card, Log};

/// Lines one PgUp/PgDn moves the card pane.
const PAGE: u16 = 10;

/// Which verdicts the list shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Filter {
    /// Every card.
    #[default]
    All,
    /// Hostile cards only.
    Hostile,
    /// Suspicious cards only.
    Suspicious,
}

impl Filter {
    /// The filter `f` moves to: all → hostile → suspicious → all.
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::All => Self::Hostile,
            Self::Hostile => Self::Suspicious,
            Self::Suspicious => Self::All,
        }
    }

    /// Whether a card with this verdict is listed.
    pub(crate) fn admits(self, class: Classification) -> bool {
        match self {
            Self::All => true,
            Self::Hostile => class == Classification::Hostile,
            Self::Suspicious => class == Classification::Suspicious,
        }
    }
}

/// Where the scan, and the user's wish to leave it, stand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Phase {
    /// The scan is running.
    #[default]
    Scanning,
    /// `q` was pressed once while scanning; a second press stops the scan.
    ConfirmQuit,
    /// The scan was asked to stop and is finishing the files in hand.
    Cancelling,
    /// The scan is over; the browser waits for `q`.
    Done,
}

/// A key the browser acts on, already translated from the terminal's events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    /// Previous row.
    Up,
    /// Next row.
    Down,
    /// First row.
    Home,
    /// Last row.
    End,
    /// Scroll the card pane up.
    PageUp,
    /// Scroll the card pane down.
    PageDown,
    /// Cycle the verdict filter.
    Filter,
    /// Copy the selected file's SHA-256.
    Copy,
    /// `q` or Esc.
    Quit,
    /// Ctrl-C, which raw mode delivers as a key.
    CtrlC,
}

/// What the browser must do after a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// Nothing beyond redrawing.
    None,
    /// Put this SHA-256 on the clipboard.
    Copy(String),
    /// Stop the scan, as a first Ctrl-C would.
    Cancel,
    /// Hand a Ctrl-C to the process's interrupt handling.
    Interrupt,
    /// Close the browser.
    Exit,
}

/// The browser's state.
#[derive(Debug)]
pub(crate) struct App {
    /// The verdicts listed.
    pub(crate) filter: Filter,
    /// The scan's progress towards the exit.
    pub(crate) phase: Phase,
    /// Lines the card pane is scrolled down.
    pub(crate) scroll: u16,
    /// Every card's verdict and digest, by card index, as far as synced.
    cards: Vec<(Classification, String)>,
    /// The card indices the filter admits, in arrival order.
    visible: Vec<usize>,
    /// The selected position in `visible`.
    selected: Option<usize>,
    /// Whether the selection moves to each new card.
    follow: bool,
}

impl Default for App {
    fn default() -> Self {
        Self {
            filter: Filter::default(),
            phase: Phase::default(),
            scroll: 0,
            cards: Vec::new(),
            visible: Vec::new(),
            selected: None,
            follow: true,
        }
    }
}

impl App {
    /// Take in the cards that arrived since the last sync.
    pub(crate) fn sync(&mut self, log: &Log) {
        let listed = self.visible.len();
        for index in self.cards.len()..log.card_count() {
            let Some(card) = log.card(index) else { break };
            self.cards.push((card.class, card.sha256.clone()));
            if self.filter.admits(card.class) {
                self.visible.push(index);
            }
        }
        // Only a newly listed card moves a followed selection, so a card
        // being read keeps its scroll from frame to frame.
        if self.follow && self.visible.len() != listed {
            self.select(self.visible.len().checked_sub(1));
        }
    }

    /// Act on one key.
    pub(crate) fn handle(&mut self, key: Key) -> Action {
        if self.phase == Phase::ConfirmQuit && key != Key::Quit {
            self.phase = Phase::Scanning;
        }
        let last = self.visible.len().checked_sub(1);
        match key {
            Key::Up => self.select(self.selected.map(|row| row.saturating_sub(1))),
            Key::Down => self.select(self.selected.map(|row| row + 1).min(last)),
            Key::Home => self.select(last.map(|_| 0)),
            Key::End => self.select(last),
            Key::PageUp => self.scroll = self.scroll.saturating_sub(PAGE),
            Key::PageDown => self.scroll = self.scroll.saturating_add(PAGE),
            Key::Filter => self.refilter(self.filter.next()),
            Key::Copy => {
                return self
                    .selected_index()
                    .and_then(|index| self.cards.get(index))
                    .map_or(Action::None, |(_, sha)| Action::Copy(sha.clone()));
            }
            Key::Quit => {
                return match self.phase {
                    Phase::Scanning => {
                        self.phase = Phase::ConfirmQuit;
                        Action::None
                    }
                    Phase::ConfirmQuit => {
                        self.phase = Phase::Cancelling;
                        Action::Cancel
                    }
                    Phase::Cancelling => Action::None,
                    Phase::Done => Action::Exit,
                };
            }
            Key::CtrlC => {
                return if self.phase == Phase::Done {
                    Action::Exit
                } else {
                    Action::Interrupt
                };
            }
        }
        Action::None
    }

    /// The scan was asked to stop, by a key or by Ctrl-C.
    pub(crate) fn mark_cancelling(&mut self) {
        if matches!(self.phase, Phase::Scanning | Phase::ConfirmQuit) {
            self.phase = Phase::Cancelling;
        }
    }

    /// The scan is over.
    pub(crate) fn mark_done(&mut self) {
        self.phase = Phase::Done;
    }

    /// The card indices listed, in order.
    pub(crate) fn visible(&self) -> &[usize] {
        &self.visible
    }

    /// The selected position in [`Self::visible`].
    pub(crate) fn selected_row(&self) -> Option<usize> {
        self.selected
    }

    /// The selected card's index in the log.
    pub(crate) fn selected_index(&self) -> Option<usize> {
        self.visible.get(self.selected?).copied()
    }

    /// The selected card.
    pub(crate) fn selected_card<'l>(&self, log: &'l Log) -> Option<&'l Card> {
        log.card(self.selected_index()?)
    }

    /// Select `row` (clamped to the list), following new cards only when it
    /// is the last one, and show the card from its top.
    fn select(&mut self, row: Option<usize>) {
        let last = self.visible.len().checked_sub(1);
        self.selected = row.min(last);
        self.follow = self.selected == last;
        self.scroll = 0;
    }

    /// Switch to `filter`, keeping the selected card if it is still listed.
    fn refilter(&mut self, filter: Filter) {
        let kept = self.selected_index();
        self.filter = filter;
        self.visible = (0..self.cards.len())
            .filter(|&index| filter.admits(self.cards[index].0))
            .collect();
        let row = kept
            .and_then(|index| self.visible.iter().position(|&i| i == index))
            .or(self.visible.len().checked_sub(1));
        self.select(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Classification;
    use crate::tui::log::{Card, Log};

    fn log_of(classes: &[Classification]) -> Log {
        let mut log = Log::default();
        for (i, &class) in classes.iter().enumerate() {
            log.push_card(Card {
                sha256: format!("sha{i}"),
                label: format!("file{i}"),
                class,
                bytes: Vec::new(),
            });
        }
        log
    }

    use Classification::{Hostile as H, Suspicious as S};

    #[test]
    fn follows_newest_until_moved() {
        let mut log = log_of(&[H, H]);
        let mut app = App::default();
        app.sync(&log);
        assert_eq!(app.selected_row(), Some(1));
        app.handle(Key::Up);
        assert_eq!(app.selected_row(), Some(0));
        log.push_card(Card {
            sha256: "sha2".into(),
            label: "file2".into(),
            class: H,
            bytes: Vec::new(),
        });
        app.sync(&log);
        assert_eq!(app.selected_row(), Some(0), "a moved selection stays put");
        assert_eq!(app.visible().len(), 3);
    }

    #[test]
    fn moving_to_last_resumes_follow() {
        let mut log = log_of(&[H, H]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::Home);
        app.handle(Key::End);
        log.push_card(Card {
            sha256: "sha2".into(),
            label: "file2".into(),
            class: H,
            bytes: Vec::new(),
        });
        app.sync(&log);
        assert_eq!(app.selected_row(), Some(2));
    }

    #[test]
    fn filter_keeps_selection_when_it_matches() {
        let log = log_of(&[S, H, S, H]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::Up); // card 2 (S)
        app.handle(Key::Up); // card 1 (H)
        app.handle(Key::Filter); // Hostile only: cards 1, 3
        assert_eq!(app.filter, Filter::Hostile);
        assert_eq!(app.visible(), &[1, 3]);
        assert_eq!(
            app.selected_card(&log).map(|c| c.sha256.as_str()),
            Some("sha1")
        );
    }

    #[test]
    fn filter_drops_to_last_when_selection_hidden() {
        let log = log_of(&[S, H, S, H]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::Up); // card 2 (S)
        app.handle(Key::Filter); // Hostile only
        assert_eq!(
            app.selected_card(&log).map(|c| c.sha256.as_str()),
            Some("sha3")
        );
        app.handle(Key::Filter); // Suspicious only: cards 0, 2
        assert_eq!(app.filter, Filter::Suspicious);
        assert_eq!(app.visible(), &[0, 2]);
        app.handle(Key::Filter); // back to all
        assert_eq!(app.filter, Filter::All);
        assert_eq!(app.visible().len(), 4);
    }

    #[test]
    fn filter_with_nothing_matching_selects_nothing() {
        let log = log_of(&[H]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::Filter); // Hostile
        app.handle(Key::Filter); // Suspicious: none
        assert!(app.visible().is_empty());
        assert_eq!(app.selected_row(), None);
        assert!(app.selected_card(&log).is_none());
        assert_eq!(app.handle(Key::Copy), Action::None);
    }

    #[test]
    fn quit_needs_confirmation_while_scanning() {
        let mut app = App::default();
        assert_eq!(app.handle(Key::Quit), Action::None);
        assert_eq!(app.phase, Phase::ConfirmQuit);
        assert_eq!(app.handle(Key::Quit), Action::Cancel);
        assert_eq!(app.phase, Phase::Cancelling);
        assert_eq!(app.handle(Key::Quit), Action::None);
        assert_eq!(app.phase, Phase::Cancelling);
    }

    #[test]
    fn another_key_withdraws_the_quit() {
        let mut app = App::default();
        app.handle(Key::Quit);
        assert_eq!(app.handle(Key::Down), Action::None);
        assert_eq!(app.phase, Phase::Scanning);
    }

    #[test]
    fn quit_exits_when_done() {
        let mut app = App::default();
        app.mark_done();
        assert_eq!(app.handle(Key::Quit), Action::Exit);
    }

    #[test]
    fn cancelling_waits_then_quits_like_done() {
        let mut app = App::default();
        app.mark_cancelling();
        assert_eq!(app.phase, Phase::Cancelling);
        app.mark_done();
        assert_eq!(app.handle(Key::Quit), Action::Exit);
    }

    #[test]
    fn ctrl_c_interrupts_until_done() {
        let mut app = App::default();
        assert_eq!(app.handle(Key::CtrlC), Action::Interrupt);
        app.mark_cancelling();
        assert_eq!(app.handle(Key::CtrlC), Action::Interrupt);
        app.mark_done();
        assert_eq!(app.handle(Key::CtrlC), Action::Exit);
    }

    #[test]
    fn copy_yields_selected_sha() {
        let log = log_of(&[H, S]);
        let mut app = App::default();
        app.sync(&log);
        assert_eq!(app.handle(Key::Copy), Action::Copy("sha1".into()));
    }

    #[test]
    fn page_keys_scroll_and_moving_resets() {
        let log = log_of(&[H, H]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::PageDown);
        app.handle(Key::PageDown);
        assert_eq!(app.scroll, 20);
        app.handle(Key::PageUp);
        assert_eq!(app.scroll, 10);
        app.handle(Key::Up);
        assert_eq!(app.scroll, 0);
        app.handle(Key::PageUp);
        assert_eq!(app.scroll, 0, "scroll saturates at the top");
    }

    /// The browser syncs before every frame; a followed card must stay
    /// scrolled until a newer card actually arrives.
    #[test]
    fn followed_card_keeps_its_scroll_until_a_new_card() {
        let mut log = log_of(&[H]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::PageDown);
        app.sync(&log);
        assert_eq!(app.scroll, 10);
        log.push_card(Card {
            sha256: "new".into(),
            label: "new".into(),
            class: H,
            bytes: Vec::new(),
        });
        app.sync(&log);
        assert_eq!((app.selected_row(), app.scroll), (Some(1), 0));
    }

    #[test]
    fn ten_thousand_cards_end_is_instant() {
        let started = std::time::Instant::now();
        let log = log_of(&vec![H; 10_000]);
        let mut app = App::default();
        app.sync(&log);
        app.handle(Key::Home);
        app.handle(Key::End);
        assert_eq!(app.selected_row(), Some(9_999));
        app.handle(Key::Up);
        assert_eq!(app.selected_row(), Some(9_998));
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
    }
}
