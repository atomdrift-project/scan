//! The changed text of a release, as one unified diff.
//!
//! For a person to read. The findings are not made from it, so a file that
//! cannot be shown here is named and never silently left out.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use cleave::ArchiveMembers;
use cleave::types::FileStatus;

use crate::{MEMBER, ROOT, interdiff};

/// Separates a file from something decoded out of it.
pub(crate) const DECODED: &str = "##";
/// A diff is quadratic at worst. Past this it settles for coarser hunks,
/// which still turn the old file into the new one.
pub(crate) const PATIENCE: Duration = Duration::from_secs(5);

/// One file's part of the patch, by its path as a reader knows it.
#[derive(Debug)]
pub(crate) struct Section {
    pub(crate) path: String,
    pub(crate) text: Vec<u8>,
    /// Whether `text` is the change, and not only word that there is one.
    pub(crate) shown: bool,
    /// When the file is itself a patch, its change told for each file it
    /// patches. Easier to follow than `text`, which is then a diff of a diff.
    pub(crate) patched: Vec<Section>,
}

/// The unified diff of every changed, added and removed text file, by file.
///
/// The comparison says which files its rules saw a change in, and pairs them.
/// Any other file, a changelog say, is held against its older self here.
pub(crate) fn sections(
    old: &Path,
    new: &Path,
    compared: &cleave::AnalysisReport,
) -> Result<Vec<Section>> {
    let mut out = Vec::new();
    let Some(diff) = &compared.diff else {
        return Ok(out);
    };
    let (old, new) = readers(old, new)?;
    let (before, after) = (old.paths(), new.paths());
    let mut seen = BTreeSet::new();
    for file in &diff.files {
        // What was decoded out of a file changes with the file itself.
        if file.status == FileStatus::Unchanged || file.path.contains(DECODED) {
            continue;
        }
        let there = |status| file.status != status;
        let pair = (
            there(FileStatus::Added).then(|| old.read(&file.path)),
            there(FileStatus::Removed).then(|| new.read(&file.path)),
        );
        seen.insert(&file.path);
        let name = crate::shown_path(&file.path);
        // A file found inside another that is text is shown by that one.
        if let Some((outer, _)) = file.path.rsplit_once(MEMBER)
            && outer.contains(MEMBER)
            && [&old, &new]
                .into_iter()
                .any(|side| matches!(side.read(outer), Ok(Content::Bytes(b)) if !is_binary(&b)))
        {
            continue;
        }
        out.extend(changed(&name, pair.0.transpose()?, pair.1.transpose()?));
    }
    for path in before.union(&after).filter(|path| !seen.contains(path)) {
        let there = |side: &BTreeSet<String>| side.contains(path);
        let a = there(&before).then(|| old.read(path)).transpose()?;
        let b = there(&after).then(|| new.read(path)).transpose()?;
        out.extend(changed(&crate::shown_path(path), a, b));
    }
    Ok(out)
}

/// The section of one file, or `None` when it is the same on both sides or an
/// archive, which is shown by its members.
fn changed(name: &str, before: Option<Content>, after: Option<Content>) -> Option<Section> {
    let name = if name.is_empty() { "artifact" } else { name };
    let mut text = Vec::new();
    let mut patched = Vec::new();
    let shown = match (before, after) {
        (Some(Content::Archive), _) | (_, Some(Content::Archive)) => return None,
        (Some(Content::Unreadable), _) | (_, Some(Content::Unreadable)) => {
            text.extend_from_slice(format!("Not shown: {name}\n").as_bytes());
            false
        }
        (before, after) => {
            let (before, after) = (before.and_then(bytes), after.and_then(bytes));
            if is_patch(name) {
                patched = patched_files(name, before.as_deref(), after.as_deref());
            }
            section(name, before, after, &mut text)
        }
    };
    (!text.is_empty()).then(|| Section {
        path: name.to_owned(),
        text,
        shown,
        patched,
    })
}

fn is_patch(name: &str) -> bool {
    [".patch", ".diff"].iter().any(|end| name.ends_with(end)) || name.contains("/patches/")
}

/// The change of the patch `name`, for each file it patches. Empty when the
/// patch cannot be read in full.
fn patched_files(name: &str, before: Option<&[u8]>, after: Option<&[u8]>) -> Vec<Section> {
    let (before, after) = (before.unwrap_or_default(), after.unwrap_or_default());
    interdiff::files(before, after)
        .unwrap_or_default()
        .into_iter()
        .map(|(file, hunks)| {
            let path = format!("{name}{MEMBER}{file}");
            let mut text = format!("--- a/{path}\n+++ b/{path}\n").into_bytes();
            text.extend(hunks);
            Section {
                path,
                text,
                shown: true,
                patched: Vec::new(),
            }
        })
        .collect()
}

/// What a path in a diff holds on one side.
pub(crate) enum Content {
    Bytes(Vec<u8>),
    Archive,
    /// In an archive this cannot open, or nested inside another.
    Unreadable,
}

fn bytes(content: Content) -> Option<Vec<u8>> {
    match content {
        Content::Bytes(bytes) => Some(bytes),
        Content::Archive | Content::Unreadable => None,
    }
}

/// One file's part of the patch, and whether it is text that shows the
/// change. An absent side is `/dev/null`.
fn section(name: &str, old: Option<Vec<u8>>, new: Option<Vec<u8>>, out: &mut Vec<u8>) -> bool {
    let label = |side: &str, there: bool| {
        if there {
            format!("{side}/{name}")
        } else {
            "/dev/null".to_owned()
        }
    };
    let labels = (label("a", old.is_some()), label("b", new.is_some()));
    let (old, new) = (old.unwrap_or_default(), new.unwrap_or_default());
    if old == new {
        return false;
    }
    if is_binary(&old) || is_binary(&new) {
        out.extend_from_slice(
            format!("Binary files {} and {} differ\n", labels.0, labels.1).as_bytes(),
        );
        return false;
    }
    let diff = similar::TextDiff::configure()
        .timeout(PATIENCE)
        .diff_lines(old.as_slice(), new.as_slice());
    // Writing to a Vec cannot fail.
    let _ = diff
        .unified_diff()
        .context_radius(3)
        .header(&labels.0, &labels.1)
        .to_writer(out);
    true
}

/// As `git` decides it: a NUL near the start.
fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8000)].contains(&0)
}

/// Reads one side's files by the paths a diff gives them.
pub(crate) struct Reader<'a> {
    root: &'a Path,
    /// Every file, by its path under `root`.
    files: Vec<String>,
    /// Those that are archives this can open.
    archives: HashMap<String, Opened>,
}

struct Opened {
    members: ArchiveMembers,
    /// Every member's name in the archive, by the path a diff gives it.
    names: BTreeMap<String, String>,
}

/// Readers of the two sides of a comparison. A diff calls a directory whose
/// name holds the version by one name on both sides, so neither side can be
/// read by its paths without knowing the other.
pub(crate) fn readers<'a>(old: &'a Path, new: &'a Path) -> Result<(Reader<'a>, Reader<'a>)> {
    let (mut old, mut new) = (Reader::open(old)?, Reader::open(new)?);
    for (file, a) in &mut old.archives {
        let Some(b) = new.archives.get_mut(file) else {
            continue;
        };
        let names = |side: &Opened| side.names.values().cloned().collect::<Vec<_>>();
        let (a_names, b_names) = (names(a), names(b));
        let aliases = cleave::diff::archive_root_aliases(
            &a_names.iter().map(String::as_str).collect::<Vec<_>>(),
            &b_names.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        for (side, names) in [(a, a_names), (b, b_names)] {
            side.names = names
                .into_iter()
                .map(|name| {
                    let path = cleave::diff::alias_member(&name, &aliases);
                    (path.unwrap_or_else(|| name.clone()), name)
                })
                .collect();
        }
    }
    Ok((old, new))
}

impl<'a> Reader<'a> {
    fn open(root: &'a Path) -> Result<Self> {
        let mut side = Self {
            root,
            files: Vec::new(),
            archives: HashMap::new(),
        };
        for on_disk in crate::grade::files(root)? {
            let file = match on_disk.strip_prefix(root) {
                Ok(inside) if inside != Path::new("") => inside.to_string_lossy().into_owned(),
                _ => ROOT.to_owned(),
            };
            if let Some(members) = ArchiveMembers::open(&on_disk)? {
                let names = (members.names().into_iter())
                    .filter(|name| !name.ends_with('/') && !name.contains('!'))
                    .map(|name| (name.clone(), name))
                    .collect();
                side.archives
                    .insert(file.clone(), Opened { members, names });
            }
            side.files.push(file);
        }
        Ok(side)
    }

    pub(crate) fn read(&self, path: &str) -> Result<Content> {
        let (file, member) = split(path);
        let Some(member) = member else {
            let on_disk = if file == ROOT {
                self.root.to_path_buf()
            } else {
                self.root.join(file)
            };
            if cleave::detect_file_type(&on_disk).is_ok_and(|kind| kind.is_archive()) {
                return Ok(Content::Archive);
            }
            return Ok(Content::Bytes(std::fs::read(&on_disk)?));
        };
        let Some(opened) = self.archives.get(file) else {
            return Ok(Content::Unreadable);
        };
        let Some(name) = opened.names.get(member) else {
            return Ok(Content::Unreadable);
        };
        Ok(opened
            .members
            .member(name)?
            .map_or(Content::Unreadable, Content::Bytes))
    }

    /// Every file and member of this side, by the path a diff gives it.
    fn paths(&self) -> BTreeSet<String> {
        let mut paths = BTreeSet::new();
        for file in &self.files {
            match self.archives.get(file) {
                Some(opened) => {
                    paths.extend(opened.names.keys().map(|m| format!("{file}{MEMBER}{m}")));
                }
                None => {
                    paths.insert(file.clone());
                }
            }
        }
        paths
    }
}

/// A diff's path as the file on disk and the member of it.
fn split(path: &str) -> (&str, Option<&str>) {
    match path.split_once(MEMBER) {
        Some((file, member)) => (file, Some(member)),
        None => (path, None),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn patch(old: Option<&[u8]>, new: Option<&[u8]>) -> String {
        let mut out = Vec::new();
        section(
            "a.js",
            old.map(<[u8]>::to_vec),
            new.map(<[u8]>::to_vec),
            &mut out,
        );
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_changed_file_is_a_unified_diff() {
        assert_eq!(
            patch(Some(b"one\ntwo\n"), Some(b"one\nthree\n")),
            "--- a/a.js\n+++ b/a.js\n@@ -1,2 +1,2 @@\n one\n-two\n+three\n"
        );
    }

    #[test]
    fn an_absent_side_is_dev_null() {
        assert!(patch(None, Some(b"x\n")).starts_with("--- /dev/null\n+++ b/a.js\n"));
        assert!(patch(Some(b"x\n"), None).starts_with("--- a/a.js\n+++ /dev/null\n"));
    }

    #[test]
    fn a_binary_is_named_and_not_shown() {
        assert_eq!(
            patch(Some(b"\0\x01"), Some(b"\0\x02")),
            "Binary files a/a.js and b/a.js differ\n"
        );
        assert_eq!(patch(Some(b"\0"), Some(b"\0")), "");
    }
}
