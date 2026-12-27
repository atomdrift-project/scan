//! What the browser holds back from the terminal: every card and every stderr
//! write, in the order a normal run would have shown them.

use std::io::{self, Write};

use crate::Classification;

/// One result card, as the engine rendered it for stdout.
#[derive(Debug, Clone)]
pub(crate) struct Card {
    /// The file's SHA-256, for copying.
    pub(crate) sha256: String,
    /// The path (or label) the card is for, as shown in the list.
    pub(crate) label: String,
    /// The verdict the card shows.
    pub(crate) class: Classification,
    /// The card itself: ANSI text exactly as stdout would have received it.
    pub(crate) bytes: Vec<u8>,
}

/// One thing a normal run would have written, and to which stream.
#[derive(Debug)]
enum Entry {
    /// A card, for stdout.
    Card(Card),
    /// Bytes written to stderr: the banner, notices, log lines.
    Stderr(Vec<u8>),
}

/// The ordered record of everything held back while the browser is open.
#[derive(Debug, Default)]
pub(crate) struct Log {
    entries: Vec<Entry>,
    /// Positions in `entries` of the cards, so the n-th card is found at once.
    cards: Vec<usize>,
}

impl Log {
    /// Keep a card for stdout.
    pub(crate) fn push_card(&mut self, card: Card) {
        self.cards.push(self.entries.len());
        self.entries.push(Entry::Card(card));
    }

    /// Keep bytes written to stderr. Nothing to keep is no entry.
    pub(crate) fn push_stderr(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.entries.push(Entry::Stderr(bytes.to_vec()));
        }
    }

    /// The cards, in the order they arrived.
    pub(crate) fn cards(&self) -> impl Iterator<Item = &Card> {
        self.cards.iter().filter_map(|&i| match &self.entries[i] {
            Entry::Card(card) => Some(card),
            Entry::Stderr(_) => None,
        })
    }

    /// The `n`-th card to arrive, counting from zero.
    pub(crate) fn card(&self, n: usize) -> Option<&Card> {
        match self.entries.get(*self.cards.get(n)?)? {
            Entry::Card(card) => Some(card),
            Entry::Stderr(_) => None,
        }
    }

    /// How many cards have arrived.
    pub(crate) fn card_count(&self) -> usize {
        self.cards.len()
    }

    /// The last non-empty line of the most recent stderr write, as plain text
    /// for the footer.
    pub(crate) fn last_stderr_line(&self) -> Option<String> {
        let bytes = self.entries.iter().rev().find_map(|entry| match entry {
            Entry::Stderr(bytes) => Some(bytes),
            Entry::Card(_) => None,
        })?;
        let text = crate::output::strip_ansi(&String::from_utf8_lossy(bytes));
        text.lines()
            .rev()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(str::to_owned)
    }

    /// Write every entry, in order, to the stream it was meant for.
    pub(crate) fn replay(&self, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
        for entry in &self.entries {
            match entry {
                Entry::Card(card) => {
                    out.write_all(&card.bytes)?;
                    out.flush()?;
                }
                Entry::Stderr(bytes) => {
                    err.write_all(bytes)?;
                    err.flush()?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Classification;

    fn card(label: &str, bytes: &[u8]) -> Card {
        Card {
            sha256: format!("sha-{label}"),
            label: label.to_owned(),
            class: Classification::Hostile,
            bytes: bytes.to_vec(),
        }
    }

    fn sample() -> Log {
        let mut log = Log::default();
        log.push_stderr(b"banner\n");
        log.push_card(card("A", b"cardA\n"));
        log.push_stderr(b"note\n");
        log.push_card(card("B", b"cardB\n"));
        log
    }

    /// Each entry goes back to the stream it was meant for, in order.
    #[test]
    fn replay_keeps_order_and_streams() {
        let log = sample();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        log.replay(&mut out, &mut err).expect("replay");
        assert_eq!(out, b"cardA\ncardB\n");
        assert_eq!(err, b"banner\nnote\n");

        // One writer standing in for a terminal shared by both streams.
        let shared = std::cell::RefCell::new(Vec::new());
        struct Shared<'a>(&'a std::cell::RefCell<Vec<u8>>);
        impl std::io::Write for Shared<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        log.replay(&mut Shared(&shared), &mut Shared(&shared))
            .expect("replay");
        assert_eq!(shared.into_inner(), b"banner\ncardA\nnote\ncardB\n");
    }

    #[test]
    fn cards_are_indexed() {
        let log = sample();
        assert_eq!(log.card_count(), 2);
        assert_eq!(log.card(1).map(|c| c.label.as_str()), Some("B"));
        assert!(log.card(2).is_none());
        let labels: Vec<_> = log.cards().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, ["A", "B"]);
    }

    /// The footer shows the latest stderr line as plain text.
    #[test]
    fn last_stderr_line_is_plain() {
        let mut log = sample();
        log.push_stderr(b"\x1b[33mwarn: x\x1b[0m\n\n");
        assert_eq!(log.last_stderr_line().as_deref(), Some("warn: x"));
    }

    #[test]
    fn empty_stderr_is_not_an_entry() {
        let mut log = Log::default();
        log.push_stderr(b"");
        assert!(log.last_stderr_line().is_none());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        log.replay(&mut out, &mut err).expect("replay");
        assert!(out.is_empty() && err.is_empty());
    }
}
