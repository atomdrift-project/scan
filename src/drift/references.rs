//! What the release newly refers to: dependencies, downloads and packages its
//! commands install. event-stream 3.3.6 was itself clean, and its one new
//! dependency was not.
//!
//! They are found, fetched and graded as a scan's `--follow` does it, less
//! everything the older release referred to already. A changed version
//! requirement counts as new.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context as _, Result};
use cleave::Criticality;
use fletch::fetch::{Coverage, FetchRecord, Outcome};
use rayon::prelude::*;

use ::drift::{About, Found, MEMBER, References, Traits, Unjudged, files};

use crate::Classification;
use crate::engine::{FollowedReference, follow_and_grade};
use crate::fetch::{FetchPolicy, Follow, referenced};

use super::Judge;

/// Follow what `new` refers to and `old` does not.
pub(super) fn added(
    old: &Path,
    new: &Path,
    judge: &Judge<'_>,
    traits: Traits,
) -> Result<References> {
    // A scan leaves a dependency older than a week to its registry record, to
    // bound the cost. A release adds few (17 at most in 1,368 ordinary
    // updates), and event-stream's had been public for weeks.
    let policy = FetchPolicy {
        max_dep_age_days: 0,
        ..judge.fetch
    };
    let mut references = References::default();
    if !policy.enabled() {
        return Ok(references);
    }
    let analyzed = |file: &Path| -> Result<cleave::AnalysisReport> {
        let mut report = cleave::analyze_file(file, judge.options)
            .with_context(|| format!("reading the references of {}", file.display()))?;
        report.finalize_moving_filefacts();
        Ok(report)
    };
    let known = files(old)?
        .par_iter()
        .map(|file| Ok(referenced(&analyzed(file)?, file, policy)))
        .collect::<Result<Vec<_>>>()?;
    let mut known: HashSet<String> = known.into_iter().flatten().collect();
    // One file at a time: following one spreads over the pool by itself.
    for file in files(new)? {
        let mut report = analyzed(&file)?;
        let refers = referenced(&report, &file, policy);
        if refers.is_subset(&known) {
            continue;
        }
        let before: Vec<HashSet<String>> = report.files.iter().map(ids).collect();
        let followed = follow_and_grade(
            &mut report,
            &file,
            Follow {
                policy,
                progress: false,
                capture_deps: true,
                zip_passwords: judge.zip_passwords,
                cancellation: judge.options.cancellation.as_ref(),
                known: Some(&known),
            },
            judge.model,
            traits,
        )?;
        known.extend(refers);
        let name = file.strip_prefix(new).unwrap_or(&file).to_string_lossy();
        let declared_in = |locator: &str| declared_in(&report, &followed.records, locator, &name);
        references.judged += followed.graded.len();
        references.found.extend(
            followed
                .graded
                .iter()
                .filter_map(|reference| found(reference, declared_in(&reference.locator))),
        );
        // What became of a reference is told on the file that made it: npm's
        // placeholder for withdrawn malware has nothing in it to grade.
        // A behavior the release shows without following anything is judged by
        // the comparison itself.
        let behaviors: HashSet<String> = before
            .iter()
            .flatten()
            .map(|id| ::drift::behavior(id).to_owned())
            .collect();
        for (file, had) in report.files.iter().zip(&before) {
            let member = file.path.split_once(MEMBER).map(|(_, member)| member);
            references.found.extend(
                file.findings
                    .iter()
                    .filter(|f| f.crit >= Criticality::Notable && !had.contains(f.id.as_str()))
                    .map(|f| Found {
                        id: f.id.to_string(),
                        desc: f.desc.to_string(),
                        crit: f.crit,
                        conf: f.conf,
                        path: member_path(&name, member),
                        about: About::Reference,
                        new: ::drift::tells_behavior(&f.id, f.crit)
                            && !behaviors.contains(::drift::behavior(&f.id)),
                    }),
            );
        }
        references
            .unjudged
            .extend(unjudged(&followed.records, &followed.graded));
    }
    tracing::info!(
        judged = references.judged,
        flagged = references.found.len(),
        unjudged = references.unjudged.len(),
        "new references followed"
    );
    Ok(references)
}

/// A reference's grade as a finding of the release, when it is a bad one.
fn found(reference: &FollowedReference, path: String) -> Option<Found> {
    let crit = match reference.decision.class {
        Classification::Hostile => Criticality::Hostile,
        Classification::Suspicious => Criticality::Suspicious,
        Classification::Benign => return None,
    };
    let what = if reference.locator.starts_with("pkg:") {
        "package"
    } else {
        "download"
    };
    let class = reference.decision.class.as_str();
    let why = reference
        .reason
        .as_ref()
        .map_or_else(String::new, |why| format!(": {why}"));
    Some(Found {
        id: reference.locator.clone(),
        desc: format!("This {what} is new to the release and scans as {class}{why}"),
        crit,
        conf: reference.decision.probability,
        path,
        about: About::Reference,
        new: true,
    })
}

/// The file that refers to `locator`, as a reader knows it.
fn declared_in(
    report: &cleave::AnalysisReport,
    records: &[FetchRecord],
    locator: &str,
    name: &str,
) -> String {
    let member = records
        .iter()
        .find(|record| record.locator == locator)
        .and_then(|record| record.source_sha256.as_deref())
        .and_then(|sha| report.files.iter().find(|file| file.sha256 == sha))
        .and_then(|file| Some(file.path.split_once(MEMBER)?.1));
    member_path(name, member)
}

fn ids(file: &cleave::FileAnalysis) -> HashSet<String> {
    file.findings.iter().map(|f| f.id.to_string()).collect()
}

/// `member` of the file called `name`, which is empty for the artifact itself.
fn member_path(name: &str, member: Option<&str>) -> String {
    match (name, member) {
        (name, None) => name.to_owned(),
        ("", Some(member)) => member.to_owned(),
        (name, Some(member)) => format!("{name}{MEMBER}{member}"),
    }
}

/// The references that should have been graded and were not. One left alone on
/// purpose is not among them: a development dependency, or code the release
/// already carries.
fn unjudged(records: &[FetchRecord], graded: &[FollowedReference]) -> Vec<Unjudged> {
    let mut told = HashSet::new();
    records
        .iter()
        .filter(|record| !graded.iter().any(|g| g.locator == record.locator))
        .filter_map(|record| {
            let missing = record.coverage.iter().find(|fact| {
                matches!(
                    fact,
                    Coverage::Unavailable { .. }
                        // Past the first hop it is a dependency's own.
                        | Coverage::Pending { hop: 0, .. }
                        | Coverage::BudgetExceeded { .. }
                )
            });
            let reason = match (&record.outcome, missing) {
                (_, Some(fact)) => fact.to_string(),
                (Outcome::Failed(error), None) => error.to_string(),
                (Outcome::BudgetExceeded, None) => "fetch budget exceeded".to_owned(),
                (Outcome::Unresolved(_), None) => "not resolvable".to_owned(),
                _ => return None,
            };
            told.insert(record.locator.as_str()).then(|| Unjudged {
                locator: record.locator.clone(),
                reason,
            })
        })
        .collect()
}
