//! Review signals for small maintenance releases. None proves intent.

use std::collections::HashSet;
use std::path::Path;

use cleave::types::{FileDiffEntry, FileStatus, SymbolKind, TraitChange};
use cleave::{AnalysisReport, Criticality};
use serde_json::Value;

use super::{Heuristic, Reason, Verdict, family};
use crate::{
    diff_path,
    patch::{self, Content, DECODED},
    shown_path,
};

fn review(reason: Reason, path: &str, detail: String) -> Heuristic {
    Heuristic {
        verdict: Verdict::Suspicious,
        reason,
        path: shown_path(path),
        detail: Some(detail),
        trigger_path: None,
        profile: None,
        supporting_profile: None,
    }
}

pub(super) fn assess(
    compared: &AnalysisReport,
    families: &HashSet<&str>,
    sources: Option<(&Path, &Path)>,
) -> Option<Heuristic> {
    let diff = compared.diff.as_ref()?;
    let delta = compared.values_tree.as_deref()?.get("delta")?;
    let summary = &diff.summary;
    // Isomer's compact-change bound. Larger rewrites need specific evidence.
    if summary
        .files_changed
        .saturating_add(summary.files_added)
        .saturating_add(summary.files_removed)
        > 16
    {
        return None;
    }
    for entry in delta
        .get("entrypoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(path), Some(manifest), Some(source)) = (
            entry["path"].as_str(),
            entry["manifest"].as_str(),
            entry["source"].as_str(),
        ) else {
            continue;
        };
        let Some(file) = diff.files.iter().find(|f| f.path == path && source_file(f)) else {
            continue;
        };
        if let Some(hit) = delivery(file, source) {
            return Some(hit);
        }
        if matches!(
            source,
            "package.json:main"
                | "package.json:module"
                | "package.json:exports"
                | "package.json:default"
        ) && let Some(declaration) = diff.files.iter().find(|f| f.path == manifest)
            && let Some(hit) = expansion(file, declaration)
        {
            return Some(hit);
        }
    }
    disproportion(delta, families.len()).or_else(|| concentrated(compared, families, sources?))
}

fn source_file(file: &FileDiffEntry) -> bool {
    matches!(file.status, FileStatus::Added | FileStatus::Changed)
        && !file.path.contains(DECODED)
        && file
            .file_type
            .as_deref()
            .and_then(cleave::FileType::from_label)
            .is_some_and(|kind| kind.is_source_code())
}

// Count families, not individual rules, repeated members or severity. A
// replacement that retires much of the old behavior isn't an additive change.
fn disproportion(delta: &Value, added: usize) -> Option<Heuristic> {
    let before = delta.get("behavior_families_before")?.as_u64()?;
    let after = delta.get("behavior_families_after")?.as_u64()?;
    let gained = u64::try_from(added).ok()?;
    let lost = before.checked_add(gained)?.checked_sub(after)?;
    if before == 0
        || gained < 8
        || gained > after
        || gained < after.div_ceil(2)
        || lost > gained / 2
    {
        return None;
    }
    Some(review(
        Reason::BehaviorExpansion,
        "",
        format!("{added} of {after} behavior families are new · {lost} removed"),
    ))
}

fn evidence(file: &FileDiffEntry) -> impl Iterator<Item = &TraitChange> {
    file.scopes
        .traits
        .iter()
        .flat_map(|scope| &scope.added)
        .filter(|t| {
            t.crit >= Criticality::Notable && t.conf >= 0.75 && t.spans.iter().any(|s| s[1] != 0)
        })
}

// A literal URL in an updater is not a transfer. Look for the operation,
// a write, a process launch and a platform branch in the actual entrypoint.
fn delivery(file: &FileDiffEntry, source: &str) -> Option<Heuristic> {
    let mut download = None;
    let mut launch = None;
    let mut write = false;
    let mut branch = false;
    for gain in evidence(file) {
        let id = gain
            .id
            .split_once("::")
            .map_or(gain.id.as_str(), |(id, _)| id);
        let under = |dir: &str| {
            id.strip_prefix(dir)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        };
        let download_operation = id
            .strip_prefix("micro-behaviors/communications/http/download/")
            .and_then(|path| path.split('/').next())
            .is_some_and(|kind| {
                matches!(
                    kind,
                    "handler"
                        | "stream"
                        | "write"
                        | "cli"
                        | "curl"
                        | "wget"
                        | "webclient"
                        | "variable-output"
                )
            });
        match family(id) {
            _ if download_operation
                || under("micro-behaviors/communications/http/client/response-body") =>
            {
                download = Some(gain)
            }
            "micro-behaviors/process/create/exec"
            | "micro-behaviors/process/create/subprocess"
            | "micro-behaviors/process/create/shell"
            | "micro-behaviors/process/create/variable" => launch = Some(gain),
            _ if under("micro-behaviors/os/sysinfo/platform/branch") => branch = true,
            _ if under("micro-behaviors/fs/write") => write = true,
            _ => {}
        }
    }
    if !write || !branch {
        return None;
    }
    let (download, launch) = (download?, launch?);
    let mut hit = review(
        Reason::RuntimeDelivery,
        &file.path,
        format!("{source} · platform check"),
    );
    hit.profile = Some(download.id.clone());
    hit.supporting_profile = Some(launch.id.clone());
    Some(hit)
}

// Floating pre-1.0 runtime dependency, newly imported by the declaring
// package's public entrypoint, with a matching newly exported API name.
fn expansion(file: &FileDiffEntry, manifest: &FileDiffEntry) -> Option<Heuristic> {
    let symbols = file.scopes.symbols.as_ref()?;
    let kv = manifest.scopes.kv.as_ref()?;
    if symbols.truncated || kv.truncated {
        return None;
    }
    kv.added.iter().find_map(|item| {
        let dependency = item.path.strip_prefix("dependencies.")?;
        let spec = item.value.as_str()?;
        let version = spec.strip_prefix(['^', '~'])?.strip_prefix("0.")?;
        if version.matches('.').count() > 1
            || !version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            || !symbols
                .added
                .iter()
                .any(|s| s.kind == SymbolKind::Import && s.symbol == dependency)
        {
            return None;
        }
        let name = dependency.rsplit('/').next()?;
        let export = symbols.added.iter().find(|s| {
            s.kind == SymbolKind::Export
                && s.symbol.len() >= 4
                && (name.eq_ignore_ascii_case(&s.symbol)
                    || name
                        .split_once(['-', '_'])
                        .is_some_and(|(prefix, _)| prefix.eq_ignore_ascii_case(&s.symbol)))
        })?;
        Some(review(
            Reason::DependencyApi,
            &file.path,
            format!("{dependency}@{spec} · exports {}", export.symbol),
        ))
    })
}

// A single, small group of edited lines in an existing source file. Strip
// identical whole lines from both ends in linear time, without building a diff.
fn edit(old: &[u8], new: &[u8]) -> Option<std::ops::Range<usize>> {
    let lines = |b: &u8| *b == b'\n';
    if old.contains(&0) || new.contains(&0) || old.split_inclusive(lines).take(40).count() < 40 {
        return None;
    }
    let mut a = old;
    let mut b = new;
    for (x, y) in old.split_inclusive(lines).zip(new.split_inclusive(lines)) {
        if x != y {
            break;
        }
        a = &a[x.len()..];
        b = &b[y.len()..];
    }
    let start = new.len() - b.len();
    for (x, y) in a
        .split_inclusive(lines)
        .rev()
        .zip(b.split_inclusive(lines).rev())
    {
        if x != y {
            break;
        }
        a = &a[..a.len() - x.len()];
        b = &b[..b.len() - y.len()];
    }
    if b.is_empty()
        || [a, b]
            .iter()
            .any(|s| s.len() > 1024 || s.split_inclusive(lines).count() > 3)
    {
        return None;
    }
    Some(start..start + b.len())
}

fn execution(group: &str) -> bool {
    group.starts_with("micro-behaviors/process/create/")
        || matches!(
            group,
            "micro-behaviors/process/interpreter/eval"
                | "micro-behaviors/metaprogramming/reflection/invoke"
                | "objectives/execution/script-eval/transformed"
        )
}

fn concentrated(
    compared: &AnalysisReport,
    families: &HashSet<&str>,
    (old, new): (&Path, &Path),
) -> Option<Heuristic> {
    const LIMIT: usize = 1024 * 1024;
    if families.len() < 3 || !families.iter().any(|g| execution(g)) {
        return None;
    }
    let novel = |t: &&TraitChange| families.contains(family(&t.id));
    let paths: Vec<_> = compared
        .diff
        .as_ref()?
        .files
        .iter()
        .filter(|file| {
            file.status == FileStatus::Changed
                && source_file(file)
                && evidence(file)
                    .filter(novel)
                    .any(|t| execution(family(&t.id)))
                && evidence(file).filter(novel).take(3).count() == 3
        })
        .map(|f| diff_path(&f.path))
        .collect();
    if paths.is_empty() {
        return None;
    }
    let mut hit = None;
    let result = patch::visit(
        old,
        new,
        compared,
        (Some(&paths), Some(LIMIT)),
        |file, _, before, after| {
            let (Some(file), Some(Content::Bytes(a)), Some(Content::Bytes(b))) =
                (file, before, after)
            else {
                return Ok(());
            };
            if hit.is_some() || a.len() > LIMIT || b.len() > LIMIT {
                return Ok(());
            }
            let Some(range) = edit(&a, &b) else {
                return Ok(());
            };
            let mut groups = HashSet::new();
            let mut launch = None;
            for gain in evidence(file).filter(novel) {
                if !gain.spans.iter().any(|&[start, len]| {
                    len > 0
                        && start >= range.start as u64
                        && start.saturating_add(len) <= range.end as u64
                }) {
                    continue;
                }
                let group = family(&gain.id);
                groups.insert(group);
                if execution(group) {
                    launch = Some(gain);
                }
            }
            if groups.len() >= 3
                && let Some(gain) = launch
            {
                let line = memchr::memchr_iter(b'\n', &b[..range.start]).count() + 1;
                let mut vote = review(
                    Reason::ConcentratedExecution,
                    &file.path,
                    format!("{} new behavior families near line {line}", groups.len()),
                );
                vote.profile = Some(gain.id.clone());
                hit = Some(vote);
            }
            Ok(())
        },
    );
    if let Err(error) = result {
        tracing::debug!(%error,"could not verify concentrated execution");
    }
    hit
}
