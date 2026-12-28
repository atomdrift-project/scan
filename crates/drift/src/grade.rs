//! What a scan makes of each side, by asking the scanner itself. A comparison
//! and a scan of the same release therefore cannot disagree about it.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result};
use cleave::Criticality;
use cleave::types::FileStatus;
use rayon::prelude::*;

use crate::patch::{Content, DECODED, readers};
use crate::{About, Found, MEMBER, ROOT, Scanner, Score, Traits, Verdict, shown_path};

/// One file's grade, and its suspicious and hostile findings by id.
#[derive(Debug, Clone)]
pub(crate) struct Grade {
    pub(crate) score: Score,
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
    let Some(diff) = &compared.diff else {
        return Ok(None);
    };
    let dir = tempfile::Builder::new().prefix("drift-").tempdir()?;
    let path = dir.path().join("changes.tar");
    let mut archive = tar::Builder::new(std::fs::File::create(&path)?);
    let (_, reader) = readers(old, new)?;
    let mut members = 0_usize;
    for file in &diff.files {
        // An artifact that is one file is its own change.
        if !matches!(file.status, FileStatus::Added | FileStatus::Changed)
            || file.path == ROOT
            || file.path.contains(DECODED)
        {
            continue;
        }
        let Content::Bytes(bytes) = reader.read(&file.path)? else {
            tracing::debug!(path = %file.path, "change not scored: inside a nested archive");
            continue;
        };
        // The names are the artifact's. None is to lead out of the archive.
        let name = shown_path(&file.path).replace(MEMBER, "/");
        let name: PathBuf = Path::new(&name)
            .components()
            .filter(|part| matches!(part, Component::Normal(_)))
            .collect();
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        archive.append_data(&mut header, &name, bytes.as_ref())?;
        members += 1;
    }
    archive.finish()?;
    drop(archive);
    if members == 0 {
        return Ok(None);
    }
    let graded = grade(&path, "", traits, options, scanner).context("grading the changes")?;
    tracing::debug!(
        members,
        probability = graded.score.probability,
        "changes graded on their own"
    );
    Ok(Some(graded))
}

fn grade(
    file: &Path,
    name: &str,
    traits: Traits,
    options: &cleave::AnalysisOptions,
    scanner: &dyn Scanner,
) -> Result<Grade> {
    let mut report = cleave::analyze_file(file, options)?;
    traits.apply(&mut report.findings, |f| &mut f.crit);
    for member in &mut report.files {
        traits.apply(&mut member.findings, |f| &mut f.crit);
    }
    let severe = severe_findings(&report, name);
    let score = scanner.grade(file, report)?;
    tracing::debug!(
        path = %file.display(),
        verdict = score.verdict.as_str(),
        probability = score.probability,
        "side graded"
    );
    Ok(Grade { score, severe })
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
