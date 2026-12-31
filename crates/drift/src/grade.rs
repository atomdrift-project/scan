//! What a scan makes of each side, by asking the scanner itself. A comparison
//! and a scan of the same release therefore cannot disagree about it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use cleave::Criticality;
use cleave::types::FileStatus;
use filefacts::FileType;
use rayon::prelude::*;

use crate::patch::{Content, DECODED, reader_for_new, readers_for};
use crate::{About, Found, MEMBER, ROOT, Scanner, Score, Traits, Verdict, pack, shown_path};

/// One file's grade, and its suspicious and hostile findings by id.
#[derive(Debug, Clone)]
pub(crate) struct Grade {
    pub(crate) score: Score,
    pub(crate) banners: BTreeMap<(String, String), String>,
    pub(crate) severe: BTreeMap<String, Found>,
}

/// Every file of one side by its path there, which is empty when the side is
/// itself a file.
pub(crate) type Side = BTreeMap<String, Grade>;

/// Every file under `root`, or `root` itself. The object store is left out, as
/// the comparison leaves it out.
///
/// # Errors
/// When a directory cannot be read.
pub fn files(root: &Path) -> Result<Vec<PathBuf>> {
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    walkdir::WalkDir::new(root)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| !(entry.file_type().is_dir() && entry.file_name() == ".git"))
        .filter(|entry| {
            entry
                .as_ref()
                .map_or(true, |entry| entry.file_type().is_file())
        })
        .map(|entry| Ok(entry?.into_path()))
        .collect()
}

/// Grade every file under `root`. The comparison analyzed each a moment ago,
/// so the analysis is read back and only the grading is new.
pub(crate) fn side(
    root: &Path,
    traits: Traits,
    options: &cleave::AnalysisOptions,
    scanner: &dyn Scanner,
) -> Result<Side> {
    files(root)?
        .par_iter()
        .map(|file| {
            let name = file.strip_prefix(root).unwrap_or(file).to_string_lossy();
            let grade = grade(file, &name, traits, options, scanner)
                .with_context(|| format!("grading {}", file.display()))?;
            Ok((name.into_owned(), grade))
        })
        .collect()
}

/// What the release added and changed, scored together as a package of its
/// own: a few lines in a large package hardly move the score of the whole.
/// `None` when that would be the newer side over again, or when none of it can
/// be read.
pub(crate) fn changes(
    (old, new): (&Path, &Path),
    compared: &cleave::AnalysisReport,
    traits: Traits,
    options: &cleave::AnalysisOptions,
    scanner: &dyn Scanner,
) -> Result<Option<Grade>> {
    with_changes(old, new, compared, Version::New, |path| {
        grade(path, "", traits, options, scanner).context("grading the changes")
    })
}

/// Which version of the changed files to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    /// As they were: only those that were there before.
    Old,
    New,
}

pub(crate) fn with_changes<T>(
    old: &Path,
    new: &Path,
    compared: &cleave::AnalysisReport,
    version: Version,
    read: impl FnOnce(&Path) -> Result<T>,
) -> Result<Option<T>> {
    let Some(diff) = &compared.diff else {
        return Ok(None);
    };
    let mut material = diff
        .files
        .iter()
        .filter(|file| {
            (file.status == FileStatus::Changed
                || (file.status == FileStatus::Added && version == Version::New))
                && file.path != ROOT
                && !file.path.contains(DECODED)
        })
        .peekable();
    if material.peek().is_none() {
        return Ok(None);
    }
    let dir = tempfile::Builder::new().prefix("drift-").tempdir()?;
    let reader = if old.exists() {
        let (before, after) = readers_for(old, new, diff)?;
        match version {
            Version::Old => before,
            Version::New => after,
        }
    } else if new.exists() && version == Version::New {
        reader_for_new(new, diff)?
    } else {
        return Ok(None);
    };
    let mut members: Vec<pack::Member> = Vec::new();
    for file in material {
        let Content::Bytes(bytes) = reader.read(&file.path)? else {
            tracing::debug!(path = %file.path, "change not scored: inside a nested archive");
            continue;
        };
        members.push((shown_path(&file.path), bytes.into_owned()));
    }
    let Some((first, _)) = members.first() else {
        return Ok(None);
    };
    // Rebuilt in the format of the release. A plain archive says nothing of
    // what it holds, and the model's cut for a zip is far stricter, so those
    // go in a tar, as do a directory and a format that cannot be written.
    let side = match version {
        Version::Old => old,
        Version::New => new,
    };
    let kind = diff
        .files
        .iter()
        .find(|file| file.path == ROOT)
        .and_then(|file| file.file_type.as_deref())
        .and_then(FileType::from_label)
        .filter(|&kind| side.is_file() && pack::writes(kind) && !pack::is_plain(kind))
        .unwrap_or(FileType::Tar);
    // A single member of a plain archive is graded as its own type (`.js`,
    // `.so`): the archive says nothing more of it, and would misroute it
    // through generic archive calibration.
    if members.len() == 1 && kind == FileType::Tar {
        let name = Path::new(first).file_name();
        let path = dir.path().join(name.unwrap_or("changed".as_ref()));
        std::fs::write(&path, &members[0].1)?;
        return read(&path).map(Some);
    }
    if let Some(manifest) = pack::manifest(kind, first)
        && members.iter().all(|(path, _)| *path != manifest)
        && let Content::Bytes(bytes) = reader.read(&format!("{ROOT}{MEMBER}{manifest}"))?
    {
        members.push((manifest, bytes.into_owned()));
    }
    let name = side.file_name().filter(|_| kind != FileType::Tar);
    let path = dir.path().join(name.unwrap_or("changes.tar".as_ref()));
    std::fs::write(&path, pack::package(kind, members)?)?;
    read(&path).map(Some)
}

fn grade(
    file: &Path,
    name: &str,
    traits: Traits,
    options: &cleave::AnalysisOptions,
    scanner: &dyn Scanner,
) -> Result<Grade> {
    let report = cleave::analyze_file(file, options)?;
    let severe = if traits.is_kept() {
        severe_findings(&report, name)
    } else {
        BTreeMap::new()
    };
    let banners = if name.is_empty() {
        version_banners(&report)
    } else {
        BTreeMap::new()
    };
    let score = scanner.grade(file, report, traits)?;
    tracing::debug!(
        path = %file.display(),
        verdict = score.verdict.as_str(),
        probability = score.probability,
        "side graded"
    );
    Ok(Grade {
        score,
        severe,
        banners,
    })
}

/// The worst file's score, which is what a scan of the side exits on.
pub(crate) fn worst(side: &Side) -> Score {
    side.values()
        .map(|file| file.score)
        .max_by(|a, b| (a.verdict.cmp(&b.verdict)).then(a.probability.total_cmp(&b.probability)))
        .unwrap_or(Score {
            verdict: Verdict::Benign,
            probability: 0.0,
        })
}

/// The suspicious and hostile findings of the file called `name`, each told
/// under the member it is about.
fn severe_findings(report: &cleave::AnalysisReport, name: &str) -> BTreeMap<String, Found> {
    let mut found = BTreeMap::new();
    let members = report.files.iter().map(|member| {
        let inside = member
            .path
            .split_once(MEMBER)
            .map_or("", |(_, inside)| inside);
        let path = match (name.is_empty(), inside.is_empty()) {
            (false, false) => format!("{name}{MEMBER}{inside}"),
            (false, true) => name.to_owned(),
            (true, _) => inside.to_owned(),
        };
        (path, &member.findings)
    });
    for (path, findings) in members.chain([(name.to_owned(), &report.findings)]) {
        for f in findings
            .iter()
            .filter(|f| f.crit >= Criticality::Suspicious)
        {
            found.entry(f.id.to_string()).or_insert_with(|| Found {
                id: f.id.to_string(),
                desc: f.desc.to_string(),
                crit: f.crit,
                conf: f.conf,
                path: path.clone(),
                about: About::File,
            });
        }
    }
    found
}

/// Reuse Cleave's strings before grading consumes them. A set difference
/// alone loses the old version if a second slice still contains it.
fn version_banners(report: &cleave::AnalysisReport) -> BTreeMap<(String, String), String> {
    let mut banners = BTreeMap::new();
    if !matches!(report.target.file_type.as_str(), "macho" | "elf" | "pe") {
        return banners;
    }
    let slices = report
        .values_tree
        .as_deref()
        .and_then(|v| v.pointer("/macho/slices"))
        .and_then(serde_json::Value::as_array);
    for literal in &report.strings {
        let text = literal.value.as_str();
        if text.len() > 96 {
            continue;
        }
        let Some((product, version)) = text.split_once(" version ") else {
            continue;
        };
        let token = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
        };
        if !token(product) || !token(version) || !version.bytes().any(|b| b.is_ascii_digit()) {
            continue;
        }
        let arch = if let Some(slices) = slices {
            let Some(arch) = slices.iter().find_map(|slice| {
                let start = slice.get("file_offset")?.as_u64()?;
                let offset = literal.offset?.checked_sub(start)?;
                if offset >= slice.get("file_size")?.as_u64()? {
                    return None;
                }
                slice.get("cpu_type")?.as_str()
            }) else {
                continue;
            };
            arch
        } else {
            ""
        };
        // More than one version of a component in a slice is ambiguous.
        let entry = banners
            .entry((product.to_owned(), arch.to_owned()))
            .or_insert_with(|| version.to_owned());
        if *entry != version {
            entry.clear();
        }
        if banners.len() >= 16 {
            return BTreeMap::new();
        }
    }
    banners
}

pub(crate) fn changed_versions(before: &Side, after: &Side) -> Vec<crate::EmbeddedVersion> {
    let (Some(old), Some(new)) = (before.get(""), after.get("")) else {
        return Vec::new();
    };
    new.banners
        .iter()
        .filter_map(|(key, version)| {
            let previous = old.banners.get(key)?;
            (!previous.is_empty() && !version.is_empty() && previous != version).then(|| {
                crate::EmbeddedVersion {
                    component: key.0.clone(),
                    arch: key.1.clone(),
                    old: previous.clone(),
                    new: version.clone(),
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn embedded_versions_are_paired_by_architecture_and_ambiguous_claims_are_ignored() -> Result<()>
    {
        let mut report = cleave::AnalysisReport::new(cleave::TargetInfo {
            file_type: "macho".into(),
            ..Default::default()
        });
        report.values_tree = Some(Box::new(json!({"macho":{"slices":[
            {"file_offset":100,"file_size":100,"cpu_type":"x86_64"},
            {"file_offset":200,"file_size":100,"cpu_type":"arm64"}
        ]}})));
        report.strings = serde_json::from_value(json!([
            {"offset":"0x70","value":"Codec version N-123-abcdef"},
            {"offset":"0xd0","value":"Codec version N-123-abcdef"},
            {"offset":"0x10","value":"Codec version 0.1"},
            {"offset":"0x80","value":"codec version %s"}
        ]))?;
        let old = version_banners(&report);
        assert_eq!(old.len(), 2);
        report.strings[0].value = "Codec version N-456-fade".into();
        let new = version_banners(&report);
        assert_eq!(new[&("Codec".into(), "x86_64".into())], "N-456-fade");
        assert_eq!(new[&("Codec".into(), "arm64".into())], "N-123-abcdef");
        let mut conflict = report.strings[0].clone();
        conflict.value = "Codec version 7.1".into();
        report.strings.push(conflict);
        assert!(version_banners(&report)[&("Codec".into(), "x86_64".into())].is_empty());
        Ok(())
    }
}
