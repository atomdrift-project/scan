//! `atomscan drift OLD NEW`: judge what changed between two releases.
//!
//! The judging is the [`drift`](::drift) crate's. This finds and fetches the
//! two sides, lends the crate this scanner's model, rules and `--follow`, puts its question to the `--llm`, and prints the answer.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ::drift::{Report, Verdict};
use anyhow::{Context as _, Result};
use fletch::RefLocator;
use fletch::fetch::FetchRecord;
use serde::Serialize;

pub use ::drift::{Change, Side, Traits};

use crate::engine::{ClassifyRequest, OutputNeeds, ScanConfig, analysis_options, classify_report};
use crate::interpret::{InterpretConfig, LlmCaller, chat_with_caller};
use crate::model::Model;
use crate::output::Ink;
use crate::{Classification, OutputFormat, ScanSummary};

mod card;
mod jurors;
mod references;
mod scan;
mod standing;
#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
mod upload;

pub use jurors::{record, record_measured, record_stored_rules};
pub(crate) use scan::{FallbackSignals, Inline, InlineDrift, run_inline};
pub use scan::{ScanDrift, should_escalate_stored, stored_diff};
pub use standing::{
    EX_NOINPUT, EX_SOFTWARE, EX_UNAVAILABLE, EX_USAGE, Fault, Standing, failure_status,
};

/// The longest reply asked of a model.
const REPLY_TOKENS: u32 = 4096;
/// The same for a model that thinks first, which is charged to it, and how
/// long to wait for one. Reading a release through took up to 18,000 tokens
/// and 141 seconds, where a scan's question takes a few hundred.
const THINKING_TOKENS: u32 = 32 * 1024;
const THINKING_TIMEOUT: Duration = Duration::from_secs(300);

/// What `drift` can be asked to do to test its judges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Testing {
    /// What to make of the findings.
    pub traits: Traits,
    /// Print what the LLM would be sent, in place of a verdict.
    pub prompt: bool,
}

/// `json-full`: cleave's report of the change, and what was made of it.
#[derive(Serialize)]
struct Full<'a> {
    #[serde(flatten)]
    compared: &'a cleave::AnalysisReport,
    drift: &'a Report<'a>,
}

/// Compare `old` with `new` and print what the release brought, writing the
/// changed text to `patch` when one is named. Each side is a path, a URL or a
/// package URL; without `old`, it is the release before `new`. The summary is
/// of what the release added, as the scan of one artifact.
///
/// # Errors
/// When a side cannot be found, fetched or analyzed, or the patch written.
pub fn run(
    old: Option<&str>,
    new: &str,
    patch: Option<&Path>,
    testing: &Testing,
    offline: bool,
    config: &ScanConfig,
) -> Result<ScanSummary> {
    anyhow::ensure!(
        matches!(
            config.format(),
            OutputFormat::Terminal | OutputFormat::Json | OutputFormat::JsonFull
        ),
        Fault::new(EX_USAGE, "drift prints terminal, json or json-full")
    );
    let started = std::time::Instant::now();
    let progress = matches!(config.format(), OutputFormat::Terminal);
    let old = match old {
        Some(old) => old.to_owned(),
        None => previous(new, offline)?,
    };
    let old = old.as_str();
    let before = Fetched::resolve(old, offline, progress).with_context(|| format!("old: {old}"))?;
    let after = Fetched::resolve(new, offline, progress).with_context(|| format!("new: {new}"))?;
    let uploader = config
        .upload_hopper()
        .filter(|_| !offline && !testing.prompt && testing.traits == Traits::Kept)
        .map(|url| crate::upload::Uploader::new(url, crate::upload::default_worker_name()));

    // Both sides fan out across the pool, so what they share is built first.
    crate::engine::prefetch_cleave_resources_for_few_files();
    let options = options(config);
    let change = Change::measure(
        Side {
            name: old,
            path: &before.path,
        },
        Side {
            name: new,
            path: &after.path,
        },
        &options,
    )?;
    if progress && !testing.prompt {
        crate::output::print_banner(crate::engine::detection_counts(config));
    }
    if let Some(file) = patch {
        std::fs::write(file, change.patch()?)
            .with_context(|| format!("writing {}", file.display()))?;
    }
    let mut out = std::io::stdout();

    let model = crate::models_repo::load(config.model_dir(), config.thresholds(), config.level())?;
    let uploads = uploader
        .as_ref()
        .map(|_| upload::Plan::new(&before, &after, change.compared(), config.interpret()));
    let judge = Judge {
        model: &model,
        options: &options,
        fetch: config.fetch_policy(),
        response_fpr: config.response_fpr(&model),
        zip_passwords: config.zip_passwords(),
        uploads: uploads.as_ref(),
    };
    let findings = change.findings(&judge, testing.traits)?;
    if testing.prompt {
        out.write_all(change.transcript(&findings)?.as_bytes())?;
        // A test that judged nothing.
        return Ok(ScanSummary::default());
    }
    let mut report = change.judge(&judge, findings)?;
    change.recheck_new(&mut report.findings)?;
    let interpret = config.interpret();
    if let Some(cfg) = interpret.filter(|_| jurors::admits_drift_llm(change.compared())) {
        report.consult(&change, |system, question| {
            ask(cfg, system, question, LlmCaller::Foreground)
        })?;
    }
    if let (Some(uploads), Some(uploader)) = (&uploads, &uploader) {
        uploads.submit(uploader, &judge, &change, &report);
    }
    match config.format() {
        OutputFormat::Json => writeln!(out, "{}", serde_json::to_string(&report)?)?,
        OutputFormat::JsonFull => {
            let full = Full {
                compared: change.compared(),
                drift: &report,
            };
            writeln!(out, "{}", serde_json::to_string(&full)?)?;
        }
        _ => out.write_all(
            card::render(&report, Some(&change), interpret.is_some(), Ink::stdout()).as_bytes(),
        )?,
    }
    let one_if = |of| u32::from(report.verdict == of);
    Ok(ScanSummary {
        total_files: 1,
        hostile: one_if(Verdict::Hostile),
        suspicious: one_if(Verdict::Suspicious),
        benign: one_if(Verdict::Benign),
        standing: Standing::of_report(&report),
        duration_ms: crate::duration_ms(started.elapsed()),
        ..ScanSummary::default()
    })
}

fn options(config: &ScanConfig) -> cleave::AnalysisOptions {
    let mut options = analysis_options(config);
    options.cancellation = Some(crate::interrupt::arm("Interrupted"));
    // The card quotes what each rule matched, which a compact member drops.
    options.compact_members = false;
    options
}

/// Put `question` to the configured model.
fn ask(cfg: &InterpretConfig, system: &str, question: &str, caller: LlmCaller) -> Result<String> {
    // The user message includes the patch, changelog and publisher metadata.
    anyhow::ensure!(
        !crate::interpret::addresses_the_analyzer(question),
        "drift LLM abstained: analyzer-directed text in comparison"
    );
    if !cfg.thinks() {
        return chat_with_caller(cfg, system, question, REPLY_TOKENS, caller);
    }
    let mut cfg = cfg.clone();
    if !cfg.timeout.is_zero() {
        cfg.timeout = cfg.timeout.max(THINKING_TIMEOUT);
    }
    chat_with_caller(&cfg, system, question, THINKING_TOKENS, caller)
}

const fn classification(verdict: Verdict) -> Classification {
    match verdict {
        Verdict::Benign => Classification::Benign,
        Verdict::Suspicious => Classification::Suspicious,
        Verdict::Hostile => Classification::Hostile,
    }
}

const fn verdict(class: Classification) -> Verdict {
    match class {
        Classification::Benign => Verdict::Benign,
        Classification::Suspicious => Verdict::Suspicious,
        Classification::Hostile => Verdict::Hostile,
    }
}

/// This scanner, as the comparison asks things of it.
struct Judge<'a> {
    model: &'a Model,
    options: &'a cleave::AnalysisOptions,
    fetch: crate::fetch::FetchPolicy,
    response_fpr: Option<u16>,
    zip_passwords: &'a [String],
    uploads: Option<&'a upload::Plan<'a>>,
}

impl ::drift::Scanner for Judge<'_> {
    /// The model, the trait floor and OpenHash at the sensitivity asked for,
    /// by the call every scan makes. What a side refers to is not part of its
    /// grade: only new references are followed, and each is a finding of its
    /// own.
    fn grade(
        &self,
        file: &Path,
        report: cleave::AnalysisReport,
        traits: Traits,
    ) -> Result<::drift::Score> {
        let label = file.display().to_string();
        let uploads = self.uploads.filter(|plan| plan.includes(file));
        let interpret = uploads.and_then(|plan| plan.interpret);
        let graded = classify_report(
            report,
            ClassifyRequest {
                response_fpr: self.response_fpr,
                drift_traits: traits,
                zip_passwords: self.zip_passwords,
                interpret,
                // Capture the normal scan's prompt while its evidence is still
                // available. Grade drift before applying either side's LLM.
                cpu_lease: interpret.map(|_| Box::new(|| {}) as crate::engine::CpuLease),
                needs: OutputNeeds {
                    upload: uploads.is_some(),
                    ..OutputNeeds::default()
                },
                ..ClassifyRequest::new(&label, file, self.model)
            },
        )?
        .into_scan_result(label.clone(), self.model, false);
        let score = ::drift::Score {
            verdict: verdict(graded.response_class()),
            probability: graded.probability,
            ruling: graded.review().and_then(standing::ruling),
        };
        if let Some(uploads) = uploads {
            uploads.capture(file, graded);
        }
        Ok(score)
    }

    fn follow(&self, old: &Path, new: &Path, traits: Traits) -> Result<::drift::References> {
        references::added(old, new, self, traits)
    }
}

/// The release before the package `new` names.
fn previous(new: &str, offline: bool) -> Result<String> {
    anyhow::ensure!(
        !Path::new(new).exists(),
        Fault::new(
            EX_USAGE,
            "name the older release too: a file does not say what came before it"
        )
    );
    let purl = match locator(new)? {
        RefLocator::Purl(purl) => purl,
        RefLocator::Url(url) => fletch::purl::url_to_purl(&url).context(Fault::new(
            EX_USAGE,
            "name the older release too: a URL does not say what came before it",
        ))?,
        _ => anyhow::bail!(Fault::new(
            EX_USAGE,
            "name the older release too: cannot tell what came before it",
        )),
    };
    anyhow::ensure!(
        !offline,
        Fault::new(
            EX_UNAVAILABLE,
            format!("finding the release before {new} needs the network, which --offline forbids")
        )
    );
    let previous = crate::fetch::previous_version(&purl)
        .with_context(|| format!("no way to tell which release came before {purl}; name it too"))?
        .with_context(|| {
            Fault::new(
                EX_NOINPUT,
                format!("{purl} has no earlier release to compare with"),
            )
        })?;
    tracing::info!(new = purl, previous, "comparing with the release before");
    Ok(previous)
}

/// One side of the comparison, on disk.
struct Fetched {
    path: PathBuf,
    artifacts: BTreeMap<PathBuf, FetchedArtifact>,
    /// Holds a fetched side for as long as it is read.
    _fetched: Option<tempfile::TempDir>,
}

struct FetchedArtifact {
    filename: String,
    record: FetchRecord,
}

impl Fetched {
    /// What `target` names: a path that exists, else a URL, else a package.
    fn resolve(target: &str, offline: bool, progress: bool) -> Result<Self> {
        let path = Path::new(target);
        if path.exists() {
            return Ok(Self {
                path: path.to_path_buf(),
                artifacts: BTreeMap::new(),
                _fetched: None,
            });
        }
        let locator = locator(target)?;
        anyhow::ensure!(
            !offline,
            Fault::new(
                EX_UNAVAILABLE,
                "fetching it needs the network, which --offline forbids"
            )
        );
        let dir = tempfile::Builder::new()
            .prefix("atomscan-drift-")
            .tempdir()?;
        if let RefLocator::Purl(purl) = &locator
            && debian_release(purl)
        {
            let artifacts = fetch_debian(purl, dir.path(), progress)?;
            return Ok(Self {
                path: dir.path().to_path_buf(),
                artifacts,
                _fetched: Some(dir),
            });
        }
        let (bytes, name, record) = crate::fetch::fetch_named(locator, progress)?;
        // Kept under its own name, which says its type and often its version.
        // The name came from the far side, so only its last component is used.
        let name = Path::new(&name).file_name().unwrap_or("artifact".as_ref());
        let path = dir.path().join(name);
        std::fs::write(&path, bytes)?;
        let artifacts = BTreeMap::from([(
            path.clone(),
            FetchedArtifact {
                filename: name.to_string_lossy().into_owned(),
                record,
            },
        )]);
        Ok(Self {
            path,
            artifacts,
            _fetched: Some(dir),
        })
    }
}

/// Whether `purl` names a whole Debian release, and not one file of it.
fn debian_release(purl: &str) -> bool {
    fletch::purl::Purl::parse(purl).is_ok_and(|purl| {
        purl.typ() == "deb"
            && ["arch", "file_name", "download_url"]
                .iter()
                .all(|selector| purl.qualifier(selector).is_none())
    })
}

/// Fetch a Debian release into `dir`: its source, which shows what was meant
/// to change, and the package built from it, which is what people install.
/// Neither stands in for the other: a build can hold what its source does not.
fn fetch_debian(
    purl: &str,
    dir: &Path,
    progress: bool,
) -> Result<BTreeMap<PathBuf, FetchedArtifact>> {
    let matrix = crate::fetch::release_artifacts(purl)?;
    let mut kinds = BTreeSet::new();
    let mut artifacts = BTreeMap::new();
    for file in &matrix.candidates {
        let source = file.qualifiers.get("arch").is_some_and(|a| a == "source");
        // The .dsc only lists the other files, and signatures sign them.
        let listing = [".dsc", ".asc"]
            .iter()
            .any(|end| file.file_name.ends_with(end));
        if listing || !(source || file.preferred) {
            continue;
        }
        let Some(artifact) = &file.artifact_purl else {
            continue;
        };
        let (bytes, _, record) =
            crate::fetch::fetch_named(RefLocator::Purl(artifact.clone()), progress)?;
        let kind = if source { "source" } else { "package" };
        std::fs::create_dir_all(dir.join(kind))?;
        let name = unversioned(&file.file_name);
        // fletch vets the name; only its last component is used all the same.
        let name = Path::new(&name).file_name().unwrap_or("artifact".as_ref());
        let path = dir.join(kind).join(name);
        std::fs::write(&path, bytes)?;
        artifacts.insert(
            path,
            FetchedArtifact {
                filename: file.file_name.clone(),
                record,
            },
        );
        kinds.insert(kind);
    }
    anyhow::ensure!(
        !kinds.is_empty(),
        "Debian's archive has no files for {purl}"
    );
    if kinds.len() == 1 {
        tracing::warn!(purl, found = ?kinds, "only one of source and built package could be compared");
    }
    Ok(artifacts)
}

/// A Debian file's name without its version, so that the two releases' files
/// pair up: `anacron_2.3-46.debian.tar.xz` is `anacron.debian.tar.xz`.
fn unversioned(name: &str) -> String {
    let Some((package, rest)) = name.split_once('_') else {
        return name.to_owned();
    };
    [".orig", ".debian.tar.", ".diff.gz", ".tar.", "_"]
        .iter()
        .filter_map(|part| rest.find(part))
        .min()
        .and_then(|at| rest.get(at..))
        .map_or_else(|| name.to_owned(), |rest| format!("{package}{rest}"))
}

/// The remote thing `target` names.
fn locator(target: &str) -> Result<RefLocator> {
    if target.contains("://") {
        return Ok(RefLocator::Url(target.to_owned()));
    }
    // What starts at the root or at a directory can only be a path.
    let path = !matches!(
        Path::new(target).components().next(),
        Some(std::path::Component::Normal(_))
    );
    anyhow::ensure!(!path, Fault::new(EX_NOINPUT, "no such file"));
    let purl = if target.starts_with("pkg:") {
        target.to_owned()
    } else {
        format!("pkg:{target}")
    };
    fletch::purl::normalize(&purl)
        .map(RefLocator::Purl)
        .context(Fault::new(
            EX_NOINPUT,
            "no such file, and not a URL or a package (such as npm/left-pad@1.3.0)",
        ))
}
