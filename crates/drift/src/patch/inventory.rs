//! Which files a release touched, and how much of each.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use anyhow::Result;
use cleave::types::FileStatus;

use super::{Content, PATIENCE, bytes, is_binary, preview::MAX_BYTES, visit};
use crate::{Change, GIT_HEADER, MEMBER};

/// A file that is not the same in both releases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    /// Its path. Empty for the artifact itself.
    pub path: String,
    /// What became of it.
    pub status: FileStatus,
    /// Its size, before a removal and after any other change. Unknown for what
    /// cannot be read out of its archive.
    pub size: Option<u64>,
    /// How much of it changed, when both releases have it.
    pub delta: Delta,
}

/// How much of a file changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delta {
    /// Lines that came and went.
    Lines(usize, usize),
    /// Bytes that it grew by, where lines would say nothing or take too long.
    Bytes(i64),
}

/// How long the lines of a file are, on average, when nobody wrote them.
const MINIFIED: usize = 500;
/// The most text kept to count lines in.
const MAX_KEPT: usize = 32 * MAX_BYTES;

impl Change<'_> {
    /// Every file that differs. Those in `first` lead, and then the new ones.
    /// The first `limit` are counted in lines where they have any.
    ///
    /// # Errors
    /// When a side can no longer be read.
    pub fn files(&self, first: &[&str], limit: usize) -> Result<Vec<FileChange>> {
        let mut files = Vec::new();
        let mut room = MAX_KEPT;
        let (old, new) = (self.old.path, self.new.path);
        visit(old, new, self.compared(), (None, None), |_, name, a, b| {
            let archive = |side: &Option<Content<'_>>| matches!(side, Some(Content::Archive));
            let header = name.rsplit(MEMBER).next() == Some(GIT_HEADER);
            if header || archive(&a) || archive(&b) {
                return Ok(());
            }
            let present = (a.is_some(), b.is_some());
            let (a, b) = (a.and_then(bytes), b.and_then(bytes));
            let status = match present {
                (false, _) => FileStatus::Added,
                (_, false) => FileStatus::Removed,
                // Two that cannot be read are not known to be the same.
                _ if a.is_some() && a == b => return Ok(()),
                _ => FileStatus::Changed,
            };
            let size = |side: &Option<Cow<'_, [u8]>>| side.as_ref().map(|bytes| bytes.len());
            let (was, is) = (size(&a), size(&b));
            let grew = is.unwrap_or(0) as i64 - was.unwrap_or(0) as i64;
            // Lines are counted once it is known which files are shown.
            let texts = match (status, a, b) {
                (FileStatus::Changed, Some(a), Some(b))
                    if a.len().max(b.len()) <= MAX_BYTES
                        && a.len() + b.len() <= room
                        && !is_binary(&a)
                        && !is_binary(&b) =>
                {
                    room -= a.len() + b.len();
                    Some((a.into_owned(), b.into_owned()))
                }
                _ => None,
            };
            let size = if status == FileStatus::Removed {
                was
            } else {
                is
            };
            let file = FileChange {
                path: if name == "artifact" { "" } else { name }.to_owned(),
                status,
                size: size.map(|size| size as u64),
                delta: Delta::Bytes(grew),
            };
            files.push((file, texts));
            Ok(())
        })?;
        // The artifact itself is listed only when nothing in it is.
        if files.len() > 1 {
            files.retain(|(file, _)| !file.path.is_empty());
        }
        // An archive speaks for what is in it that came or went with it, or
        // that cannot be read out of it.
        let listed: HashMap<String, FileStatus> = (files.iter())
            .map(|(file, _)| (file.path.clone(), file.status))
            .collect();
        files.retain(|(file, _)| {
            let mut around = (file.path.match_indices(MEMBER))
                .filter_map(|(at, _)| listed.get(file.path.get(..at)?));
            !around.any(|archive| *archive != FileStatus::Changed || file.size.is_none())
        });
        // One that only changed did so for what is listed in it.
        let inside: HashSet<String> = (files.iter())
            .filter_map(|(file, _)| file.path.rsplit_once(MEMBER))
            .map(|(archive, _)| archive.to_owned())
            .collect();
        files.retain(|(file, _)| !inside.contains(&file.path));
        files.sort_by_cached_key(|(file, _)| {
            let cited = first.iter().position(|path| *path == file.path);
            (
                cited.is_none(),
                file.status != FileStatus::Added,
                file.status != FileStatus::Changed,
                file.path.clone(),
            )
        });
        for (file, texts) in files.iter_mut().take(limit) {
            let Some((a, b)) = texts else { continue };
            // Of a minified file, one line can be all of it.
            let lines = memchr::memchr_iter(b'\n', b).count() + 1;
            if b.len() / lines > MINIFIED {
                continue;
            }
            let diff = similar::TextDiff::configure()
                .timeout(PATIENCE)
                .diff_lines(a.as_slice(), b.as_slice());
            let count = |tag| {
                diff.iter_all_changes()
                    .filter(|row| row.tag() == tag)
                    .count()
            };
            file.delta = Delta::Lines(
                count(similar::ChangeTag::Insert),
                count(similar::ChangeTag::Delete),
            );
        }
        Ok(files.into_iter().map(|(file, _)| file).collect())
    }
}
