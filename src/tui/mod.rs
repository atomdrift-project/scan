//! The `--tui` results browser: a full-screen view of a multi-file terminal
//! scan's flagged results, drawn with ratatui while the scan runs.
//!
//! The engine renders every card exactly as the streaming output does; the
//! browser only shows those finished cards. Everything a normal run would have
//! written to the terminal is kept, in order, in a [`log::Log`] and written to
//! the real stdout and stderr when the browser closes, so the scrollback ends
//! up as it would have without `--tui`.

pub(crate) mod app;
pub(crate) mod capture;
pub(crate) mod log;
pub(crate) mod view;
