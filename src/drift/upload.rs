//! File-level renewals for an interactive release comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context as _, Result};
use cleave::AnalysisReport;
use cleave::types::FileStatus;

use super::{Change, Fetched, Judge, Report, Side, Traits, ask, jurors};
use crate::engine::ScanResult;
use crate::interpret::{InterpretConfig, LlmCaller};
use crate::upload::Uploader;

/// Capture the ordinary artifact results as the comparison grades its sides.
/// A release-wide verdict is never assigned to one of those artifacts.
pub(super) struct Plan<'a> {
    before: &'a Fetched,
    after: &'a Fetched,
    pairs: Vec<(PathBuf, PathBuf)>,
    targets: BTreeSet<PathBuf>,
    results: Mutex<BTreeMap<PathBuf, ScanResult>>,
    pub(super) interpret: Option<&'a InterpretConfig>,
}

impl<'a> Plan<'a> {
    pub(super) fn new(
        before: &'a Fetched,
        after: &'a Fetched,
        compared: &AnalysisReport,
        interpret: Option<&'a InterpretConfig>,
    ) -> Self {
        let pairs = if before.path.is_file() && after.path.is_file() {
            vec![(before.path.clone(), after.path.clone())]
        } else if before.path.is_dir() && after.path.is_dir() {
            compared
                .diff
                .iter()
                .flat_map(|diff| &diff.files)
                .filter(|file| file.status == FileStatus::Changed)
                .filter_map(|file| {
                    let path = Path::new(&file.path);
                    if file.path.contains("!!")
                        || !path
                            .components()
                            .all(|part| matches!(part, Component::Normal(_)))
                    {
                        return None;
                    }
                    let old = before.path.join(path);
                    let new = after.path.join(path);
                    (old.is_file() && new.is_file()).then_some((old, new))
                })
                .collect()
        } else {
            Vec::new()
        };
        let targets = pairs
            .iter()
            .flat_map(|(old, new)| [old.clone(), new.clone()])
            .collect();
        Self {
            before,
            after,
            pairs,
            targets,
            results: Mutex::new(BTreeMap::new()),
            interpret,
        }
    }

    pub(super) fn includes(&self, path: &Path) -> bool {
        self.targets.contains(path)
    }

    pub(super) fn capture(&self, path: &Path, result: ScanResult) {
        self.results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(path.to_owned(), result);
    }

    pub(super) fn submit(
        &self,
        uploader: &Uploader,
        judge: &Judge<'_>,
        change: &Change<'_>,
        report: &Report<'_>,
    ) {
        let mut results = std::mem::take(
            &mut *self
                .results
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (old, new) in &self.pairs {
            if old == new {
                continue;
            }
            let Some(mut before) = results.remove(old) else {
                continue;
            };
            let Some(mut after) = results.remove(new) else {
                continue;
            };
            if before.sha256 == after.sha256 {
                continue;
            }
            if let Err(error) =
                self.attach((old, new), (&before, &mut after), judge, (change, report))
            {
                tracing::error!(path = %new.display(), %error, "upload: could not record drift");
            }
            if let Some(cfg) = self.interpret {
                for result in [&mut before, &mut after] {
                    crate::engine::apply_pending_interpretation_as(
                        result,
                        cfg,
                        judge.model,
                        LlmCaller::Foreground,
                    );
                }
            }
            for (side, path, result) in [(self.before, old, &before), (self.after, new, &after)] {
                let fetched = side.artifacts.get(path);
                let filename =
                    fetched.map_or_else(|| basename(path), |artifact| &artifact.filename);
                let fetch = fetched.map(|artifact| &artifact.record);
                if let Err(error) =
                    crate::engine::upload_staged_result(uploader, path, filename, fetch, result)
                {
                    tracing::error!(path = %path.display(), %error, "upload: could not renew drift artifact");
                }
            }
        }
    }

    fn attach(
        &self,
        (old, new): (&Path, &Path),
        (before, after): (&ScanResult, &mut ScanResult),
        judge: &Judge<'_>,
        (change, report): (&Change<'_>, &Report<'_>),
    ) -> Result<()> {
        let doc = after
            .upload
            .as_mut()
            .context("artifact has no upload report")?;
        let base = &before.sha256;
        let size = after.size_bytes;
        let model = judge.model;
        if old == self.before.path && new == self.after.path {
            let patch = jurors::patch_digest(change, report.llm.is_some())?;
            jurors::record_rules(change, base, &patch, size, model, doc, true)?;
            jurors::record_ml(change, base, &patch, model, judge.options, doc);
            if let Some(answer) = &report.llm {
                jurors::record_answer(change, answer, base, &patch, model, doc)?;
            }
            return Ok(());
        }

        // Per-artifact opinions must describe the same two byte digests that
        // Hopper and Prism use to identify the comparison.
        let pair = Change::measure(side(old, self.before), side(new, self.after), judge.options)?;
        let interpret = self
            .interpret
            .filter(|_| jurors::admits_drift_llm(pair.compared()));
        let patch = jurors::patch_digest(&pair, interpret.is_some())?;
        jurors::record_rules(&pair, base, &patch, size, model, doc, true)?;
        jurors::record_ml(&pair, base, &patch, model, judge.options, doc);
        if let Some(cfg) = interpret {
            let findings = pair.findings(judge, Traits::Kept)?;
            if let Some(answer) = pair.consult(&findings, |system, question| {
                ask(cfg, system, question, LlmCaller::Foreground)
            })? {
                jurors::record_answer(&pair, &answer, base, &patch, model, doc)?;
            }
        }
        Ok(())
    }
}

fn side<'a>(path: &'a Path, fetched: &'a Fetched) -> Side<'a> {
    let name = fetched.artifacts.get(path).map_or_else(
        || basename(path),
        |artifact| artifact.record.locator.as_str(),
    );
    Side { name, path }
}

fn basename(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file")
}
