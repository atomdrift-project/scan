//! What a changed patch file changes.
//!
//! A distribution keeps its own changes to a program as patches, so a release
//! of it changes a patch, and the diff of that is a diff of a diff. Here the
//! two patches are read, and the difference is told for each file they
//! change, as if the files themselves had been compared.
//!
//! Only the lines the patches show are known. A line that one of them leaves
//! out is one it does not change.

use std::collections::{BTreeMap, BTreeSet};

use similar::{Algorithm, DiffOp};

/// Unchanged lines shown around a change.
const CONTEXT: usize = 3;

/// A line of a patch.
struct Line<'a> {
    text: &'a [u8],
    /// Whether the patched file has it: an added or a context line.
    kept: bool,
    /// Whether the patch adds or removes it.
    changed: bool,
    /// Its number in the patched file, or where it would have been.
    number: usize,
}

type Files<'a> = BTreeMap<String, Vec<Line<'a>>>;

/// The change from the patch `old` to the patch `new`, for each file either
/// one changes: its name and the hunks. An absent patch is empty. `None` when
/// a side is not a patch this reads in full.
pub(crate) fn files(old: &[u8], new: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let (old, new) = (parse(old)?, parse(new)?);
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    Some(
        names
            .into_iter()
            .filter_map(|name| {
                let hunks = hunks(
                    old.get(name).map_or(&[], Vec::as_slice),
                    new.get(name).map_or(&[], Vec::as_slice),
                );
                (!hunks.is_empty()).then(|| (name.clone(), hunks))
            })
            .collect(),
    )
}

/// The files `patch` changes, or `None` when some of it cannot be read, which
/// must then be shown as it is.
fn parse(patch: &[u8]) -> Option<Files<'_>> {
    let mut files = Files::new();
    let mut trees = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
    let mut old_name: Option<String> = None;
    let mut target: Option<String> = None;
    // Lines the current hunk still owes the old and the new file.
    let (mut old_left, mut new_left, mut number) = (0_usize, 0_usize, 0_usize);
    for line in patch.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"\\") {
            continue;
        }
        if old_left == 0 && new_left == 0 {
            if let Some(name) = line.strip_prefix(b"--- ") {
                old_name = Some(header_name(name));
            } else if let (Some(old), Some(name)) = (old_name.take(), line.strip_prefix(b"+++ ")) {
                target = Some(file_name(&old, &header_name(name), &mut trees));
            } else if line.starts_with(b"@@ -") {
                (old_left, new_left, number) = hunk_header(line)?;
                files.entry(target.clone()?).or_default();
            } else if line.starts_with(b"*** ") || line.starts_with(b"GIT binary patch") {
                // patch(1) and git read these too.
                return None;
            }
            continue;
        }
        let (text, kept, changed) = match line.first()? {
            b'+' => (line.get(1..)?, true, true),
            b'-' => (line.get(1..)?, false, true),
            b' ' => (line.get(1..)?, true, false),
            // Context whose leading space was lost, to patch(1).
            b'\t' | b'\n' | b'\r' => (line, true, false),
            _ => return None,
        };
        if !(kept && changed) {
            old_left = old_left.checked_sub(1)?;
        }
        if kept {
            new_left = new_left.checked_sub(1)?;
        }
        files.get_mut(target.as_ref()?)?.push(Line {
            text: text.strip_suffix(b"\n").unwrap_or(text),
            kept,
            changed,
            number,
        });
        number += usize::from(kept);
    }
    (old_left == 0 && new_left == 0 && (patch.is_empty() || !files.is_empty())).then_some(files)
}

/// The lengths of a hunk's two sides, and the line of the new one it starts at.
fn hunk_header(line: &[u8]) -> Option<(usize, usize, usize)> {
    let line = String::from_utf8_lossy(line);
    let (ranges, _) = line.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let range = |field: &str| -> Option<(usize, usize)> {
        let (start, len) = field.split_once(',').unwrap_or((field, "1"));
        Some((start.parse().ok()?, len.parse().ok()?))
    };
    let ((_, old_len), (start, new_len)) = (range(old)?, range(new)?);
    Some((old_len, new_len, start))
}

/// The name in a `---` or `+++` line, which a tab ends.
fn header_name(field: &[u8]) -> String {
    let name = field.split(|&b| b == b'\t').next().unwrap_or(field);
    let name = String::from_utf8_lossy(name.trim_ascii_end());
    name.trim_matches('"').to_owned()
}

/// The file a header is about, without the directory that stands for the
/// tree: `a/` and `b/`, or `pkg-1.0.orig/` and `pkg-1.0/`. A file made or
/// deleted is named once, so its tree is one of the `trees` met before.
fn file_name(old: &str, new: &str, trees: &mut BTreeSet<String>) -> String {
    let split = |name: &str| {
        let (tree, rest) = name.split_once('/')?;
        Some((tree.to_owned(), rest.to_owned()))
    };
    let name = if new == "/dev/null" { old } else { new };
    if let (Some((from, _)), Some((to, _))) = (split(old), split(new))
        && ![old, new].contains(&"/dev/null")
    {
        if from == to {
            return name.to_owned();
        }
        trees.extend([from, to]);
    }
    match split(name) {
        Some((tree, rest)) if trees.contains(&tree) => rest,
        _ => name.to_owned(),
    }
}

/// The unified hunks that turn the file as `old` leaves it into the file as
/// `new` does. Empty when both leave it the same.
fn hunks(old: &[Line<'_>], new: &[Line<'_>]) -> Vec<u8> {
    let texts = |lines: &[Line<'_>]| lines.iter().map(|l| l.text.to_vec()).collect::<Vec<_>>();
    let ops = similar::capture_diff_slices_deadline(
        Algorithm::Myers,
        &texts(old),
        &texts(new),
        Some(std::time::Instant::now() + crate::patch::PATIENCE),
    );
    // Each line of the result: whether it was added, removed or kept.
    let mut rows: Vec<(u8, &Line<'_>)> = Vec::new();
    for op in ops {
        let (was, is) = (op.old_range(), op.new_range());
        let (was, is) = (
            old.get(was).unwrap_or_default(),
            new.get(is).unwrap_or_default(),
        );
        if let DiffOp::Equal { .. } = op {
            rows.extend(
                was.iter()
                    .zip(is)
                    .filter_map(|(was, is)| match (was.kept, is.kept) {
                        (true, true) => Some((b' ', is)),
                        (true, false) => Some((b'-', is)),
                        (false, true) => Some((b'+', is)),
                        (false, false) => None,
                    }),
            );
            continue;
        }
        // What only one patch mentions, the other leaves alone.
        rows.extend(
            was.iter()
                .filter(|line| line.changed)
                .map(|line| (if line.kept { b'-' } else { b'+' }, line)),
        );
        rows.extend(is.iter().map(|line| {
            let sign = match (line.changed, line.kept) {
                (false, _) => b' ',
                (true, true) => b'+',
                (true, false) => b'-',
            };
            (sign, line)
        }));
    }
    let changes: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, (sign, _))| *sign != b' ')
        .map(|(at, _)| at)
        .collect();
    let mut out = Vec::new();
    let mut shown = 0;
    for at in changes {
        let from = at.saturating_sub(CONTEXT).max(shown);
        let to = (at + CONTEXT + 1).min(rows.len());
        if (from > shown || out.is_empty())
            && let Some((_, first)) = rows.get(from)
        {
            out.extend_from_slice(format!("@@ line {} @@\n", first.number).as_bytes());
        }
        for (sign, line) in rows.get(from..to).unwrap_or_default() {
            out.push(*sign);
            out.extend_from_slice(line.text);
            out.push(b'\n');
        }
        shown = to.max(shown);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HEAD: &str = "Description: x\n--- pkg-1.orig/src/a.c\n+++ pkg-1/src/a.c\n";

    fn change(old: &str, new: &str) -> Vec<(String, String)> {
        let files = files(old.as_bytes(), new.as_bytes()).unwrap();
        files
            .into_iter()
            .map(|(name, text)| (name, String::from_utf8(text).unwrap()))
            .collect()
    }

    #[test]
    fn a_changed_patch_is_told_as_a_change_of_its_files() {
        let old = format!("{HEAD}@@ -1,3 +1,3 @@\n one\n-two\n+TWO\n three\n");
        // It also adds a line, stops another file's change, and starts one.
        let new = format!(
            "{HEAD}@@ -1,3 +1,4 @@\n one\n-two\n+TWO\n+evil();\n three\n\
             --- /dev/null\n+++ pkg-1/new.sh\n@@ -0,0 +1 @@\n+run\n"
        );
        assert_eq!(
            change(&old, &new),
            [
                ("new.sh".into(), "@@ line 1 @@\n+run\n".into()),
                (
                    "src/a.c".into(),
                    "@@ line 1 @@\n one\n TWO\n+evil();\n three\n".into()
                ),
            ]
        );
        // The other way round, what was added goes.
        let back = change(&new, &old);
        assert_eq!(back[1].1, "@@ line 1 @@\n one\n TWO\n-evil();\n three\n");
        assert_eq!(change(&new, &new), []);
        assert_eq!(
            change("", &old)[0].1,
            "@@ line 1 @@\n one\n-two\n+TWO\n three\n"
        );
    }

    /// A check the new patch takes out of the program is the kind of change
    /// that must not go missing, as is one the old patch had taken out.
    #[test]
    fn removed_and_restored_lines_are_told() {
        let kept = format!("{HEAD}@@ -1,3 +1,4 @@\n one\n+x\n check();\n three\n");
        let gone = format!("{HEAD}@@ -1,3 +1,3 @@\n one\n+x\n-check();\n three\n");
        assert_eq!(
            change(&kept, &gone)[0].1,
            "@@ line 1 @@\n one\n x\n-check();\n three\n"
        );
        assert_eq!(
            change(&gone, &kept)[0].1,
            "@@ line 1 @@\n one\n x\n+check();\n three\n"
        );
        let deleted = "--- a/k.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-check();\n";
        assert_eq!(
            change("", deleted),
            [("k.c".into(), "@@ line 0 @@\n-check();\n".into())]
        );
    }

    #[test]
    fn far_changes_are_apart_and_moved_hunks_are_no_change() {
        let body: String = (0..30).map(|i| format!("+{i}\n")).collect();
        let patch = |at: usize, body: &str| {
            format!(
                "--- /dev/null\n+++ b/n\n@@ -0,0 +{at},{} @@\n{body}",
                body.lines().count()
            )
        };
        let new = body.replace("+2\n", "+two\n").replace("+20\n", "+twenty\n");
        let told = &change(&patch(1, &body), &patch(1, &new))[0].1;
        assert_eq!(told.matches("@@ line").count(), 2, "{told}");
        assert!(
            told.contains("@@ line 18 @@\n 17\n 18\n 19\n-20\n+twenty\n"),
            "{told}"
        );
        assert_eq!(change(&patch(1, &body), &patch(9, &body)), []);
    }

    #[test]
    fn what_cannot_be_read_in_full_is_left_to_be_shown_as_it_is() {
        let good = format!("{HEAD}@@ -1 +1,2 @@\n one\n+x\n");
        for bad in [
            "just text\n".to_owned(),
            format!("{HEAD}@@ -1 +1,3 @@\n one\n+x\n"),
            format!("{HEAD}@@ -1 +1,2 @@\n one\nx\n"),
            format!("{good}diff --git a/x b/x\nGIT binary patch\nliteral 3\n"),
            format!("{good}*** a/x.c\n--- b/x.c\n"),
            "@@ -1 +1,2 @@\n one\n+x\n".to_owned(),
        ] {
            assert_eq!(files(good.as_bytes(), bad.as_bytes()), None, "{bad}");
        }
    }
}
