//! The files of a release, on a package's answer.
//!
//! A versioned PURL names a release, and a release can ship several files: a
//! wheel per platform beside a source distribution, a gem per platform. The
//! answer about the PURL describes the worst of them, and adds `files`, one
//! decision per file, so a caller can see which file is the worst and which
//! were never analyzed.
//!
//! `files` is read from the registry's listing of the release, then each file
//! is looked up by the sha256 the registry publishes for it, through the same
//! index, filters and corpus `/v1/lookup` asks. A listing the registry cannot
//! give leaves `files` out: the top-level answer still stands.

use std::sync::Arc;

use super::decision::{FprSelection, V1Decision};
use super::locate::{Answer, Ask, Corpus, Key, Source};
use serde::Serialize;

/// How many releases of one lookup are listed at once.
const LISTING_CONCURRENCY: usize = 8;

/// A decision, and for a package every file of the release it names.
#[derive(Debug, Serialize)]
pub struct WithFiles {
    #[serde(flatten)]
    decision: V1Decision,
    /// Absent for an exact artifact (a digest or a URL), and when the
    /// registry could not list the release.
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<Vec<ReleaseFile>>,
}

impl WithFiles {
    /// `decision` with `files`. A file graded worse than `decision` takes its
    /// place, spelled as `asked`: the top level is the release's worst file,
    /// which the answer promises and a release analyzed before every file
    /// was judged may not yet have on record.
    pub fn new(
        mut decision: V1Decision,
        files: Option<Vec<ReleaseFile>>,
        asked: Option<&str>,
    ) -> Self {
        let worst = files
            .iter()
            .flatten()
            .fold(None, |worst: Option<&ReleaseFile>, file| {
                let bar = worst.map_or(&decision, |w| &w.decision);
                if file.decision.outranks(bar) {
                    Some(file)
                } else {
                    worst
                }
            });
        if let Some(file) = worst {
            tracing::info!(
                purl = asked,
                file = %file.file_name,
                "a file of the release is graded worse than the answer on record; answering with it"
            );
            decision = file.decision.clone().asked_about(asked);
        }
        Self { decision, files }
    }

    /// The selected artifact’s decision.
    #[must_use]
    pub fn decision(&self) -> &V1Decision {
        &self.decision
    }
}

impl From<V1Decision> for WithFiles {
    /// A decision that lists no files: about exact bytes, a URL, or a
    /// release nobody could list.
    fn from(decision: V1Decision) -> Self {
        Self {
            decision,
            files: None,
        }
    }
}

/// One file of a release, and the decision about it.
#[derive(Debug, Serialize)]
pub struct ReleaseFile {
    /// The file's name as its registry publishes it.
    file_name: String,
    /// Whether the registry withdrew this file (a PyPI yank).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    yanked: bool,
    #[serde(flatten)]
    decision: V1Decision,
    /// Whether the registry published a digest to look the file up by. A
    /// file without one is `unanalyzed` however often it was analyzed, and
    /// no analysis changes that.
    #[serde(skip)]
    addressable: bool,
}

impl ReleaseFile {
    /// Whether this file needs no analysis to be answered: it has an answer,
    /// or nothing could look one up.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.decision.is_answerable() || !self.addressable
    }
}

/// The release a PURL answer lists the files of.
#[derive(Debug)]
pub struct Release<C> {
    corpus: Option<Arc<C>>,
    /// The normalized PURL.
    purl: String,
    /// Bypass the bloom filters, as `?fresh=1` does for the top level.
    fresh: bool,
}

impl<C> Clone for Release<C> {
    fn clone(&self) -> Self {
        Self {
            corpus: self.corpus.clone(),
            purl: self.purl.clone(),
            fresh: self.fresh,
        }
    }
}

impl<C: Corpus> Release<C> {
    /// List the release named by the normalized PURL using this corpus.
    #[must_use]
    pub fn new(corpus: Option<Arc<C>>, purl: String, fresh: bool) -> Self {
        Self {
            corpus,
            purl,
            fresh,
        }
    }

    /// Every file of the release, each with its decision at `budget`; `None`
    /// when the PURL names no version or the registry cannot list the
    /// release. A PURL that selects one file lists that file alone. `release`
    /// is the decision about the release, which a release of one file
    /// answers for.
    pub async fn files(
        &self,
        budget: FprSelection,
        release: &V1Decision,
    ) -> Option<Vec<ReleaseFile>> {
        // A versionless PURL is answered by its newest analysis, which need
        // not be of the release the registry now calls newest: its files
        // would be another release's.
        if !fletch::purl::Purl::parse(&self.purl).is_ok_and(|purl| purl.version().is_some()) {
            return None;
        }
        let purl = self.purl.clone();
        let listed = tokio::task::spawn_blocking(move || crate::fetch::release_artifacts(&purl))
            .await
            .map_err(|e| anyhow::anyhow!("listing task failed: {e}"))
            .and_then(|listed| listed);
        let mut candidates = match listed {
            Ok(matrix) => matrix.candidates,
            Err(error) => {
                tracing::warn!(purl = %self.purl, error = %format!("{error:#}"), "release could not be listed; answering without files");
                return None;
            }
        };
        if !names_release(&self.purl) {
            candidates.retain(|candidate| candidate.preferred);
        }
        // The release's own answer can stand in for a single file when it
        // describes the published digest of that file.
        if let [only] = candidates.as_slice()
            && let Some(sha) = only.checksums.get("sha256")
            && release.sha256.as_deref() == Some(sha.as_str())
        {
            let decision = release
                .clone()
                .asked_about(only.artifact_purl.as_deref().or(Some(&self.purl)));
            return Some(vec![ReleaseFile {
                file_name: only.file_name.clone(),
                yanked: only.yanked,
                decision,
                addressable: true,
            }]);
        }
        // Looked up by digest alone. Named by PURL too, the corpus would
        // answer a digest it has never seen with the release's worst file.
        let digests: Vec<Option<Key>> = candidates
            .iter()
            .map(|candidate| {
                let sha = candidate.checksums.get("sha256")?;
                Key::parse(Some(sha), None, None)
                    .inspect_err(|refusal| tracing::warn!(purl = %self.purl, file = %candidate.file_name, ?refusal, "release lists an unusable sha256"))
                    .ok()
            })
            .collect();
        let keys: Vec<Key> = digests.iter().flatten().cloned().collect();
        let mut decided = if keys.is_empty() {
            Vec::new()
        } else {
            match Ask::Many(keys)
                .answer(self.corpus.as_ref(), budget, self.fresh)
                .await
                .0
            {
                Answer::Many(rows) => rows,
                Answer::One(row) => vec![*row],
            }
        }
        .into_iter();
        let files = candidates
            .into_iter()
            .zip(digests)
            .map(|(candidate, key)| {
                let decision = match key {
                    Some(_) => decided.next().unwrap_or_else(|| {
                        V1Decision::unavailable(None, candidate.artifact_purl.as_deref())
                    }),
                    None => V1Decision::unanalyzed(None, candidate.artifact_purl.as_deref()),
                };
                ReleaseFile {
                    decision: decision.asked_about(candidate.artifact_purl.as_deref()),
                    file_name: candidate.file_name,
                    yanked: candidate.yanked,
                    addressable: key.is_some(),
                }
            })
            .collect();
        Some(files)
    }
}

/// Whether `purl` names a whole release rather than one file of it: no
/// qualifier or subpath of it selects bytes within the release. The same
/// test the verdict index applies before it lets a verdict answer for a
/// release.
#[must_use]
pub fn names_release(purl: &str) -> bool {
    fletch::purl::normalize(purl)
        .is_some_and(|full| fletch::purl::identity(purl).is_some_and(|bare| bare == full))
}

/// One artifact decision, or the decisions of a batch in request order.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LookupAnswer {
    /// One decision with the files of its release when known.
    One(Box<WithFiles>),
    /// Each decision with the files of its release when known.
    Many(Vec<WithFiles>),
}

/// Answer a lookup, listing the files of each versioned package it names.
pub async fn lookup<C: Corpus>(
    ask: Ask,
    corpus: Option<&Arc<C>>,
    budget: FprSelection,
    fresh: bool,
) -> (LookupAnswer, Source) {
    let keys = match &ask {
        Ask::One(key) => std::slice::from_ref(key).to_vec(),
        Ask::Many(keys) => keys.clone(),
    };
    let (answer, source) = ask.answer(corpus, budget, fresh).await;
    let answer = match answer {
        Answer::One(row) => {
            let key = &keys[0];
            let Some(purl) = key.purl() else {
                return (LookupAnswer::One(Box::new((*row).into())), source);
            };
            let release = Release::new(corpus.cloned(), purl.to_owned(), fresh);
            let files = release.files(budget, &row).await;
            LookupAnswer::One(Box::new(WithFiles::new(*row, files, key.asked())))
        }
        Answer::Many(rows) => {
            LookupAnswer::Many(with_files(corpus, keys, rows, budget, fresh).await)
        }
    };
    (answer, source)
}

/// Each decision with the files of the release its key names, in order. A
/// key that names a digest or a URL gets none. Releases are listed a bounded
/// number at a time.
async fn with_files<C: Corpus>(
    corpus: Option<&Arc<C>>,
    keys: Vec<Key>,
    decided: Vec<V1Decision>,
    budget: FprSelection,
    fresh: bool,
) -> Vec<WithFiles> {
    let mut out: Vec<Option<WithFiles>> = Vec::with_capacity(decided.len());
    let mut pending = Vec::new();
    for (i, (key, decision)) in keys.iter().zip(decided).enumerate() {
        match key.purl() {
            Some(purl) => {
                let release = Release::new(corpus.cloned(), purl.to_owned(), fresh);
                let asked = key.asked().map(str::to_owned);
                pending.push((i, release, decision, asked));
                out.push(None);
            }
            None => out.push(Some(decision.into())),
        }
    }
    let mut pending = pending.into_iter();
    let mut running = tokio::task::JoinSet::new();
    let start = |running: &mut tokio::task::JoinSet<_>, (i, release, decision, asked)| {
        running.spawn(async move {
            let release: Release<C> = release;
            let decision: V1Decision = decision;
            let asked: Option<String> = asked;
            let files = release.files(budget, &decision).await;
            (i, WithFiles::new(decision, files, asked.as_deref()))
        });
    };
    for job in pending.by_ref().take(LISTING_CONCURRENCY) {
        start(&mut running, job);
    }
    while let Some(joined) = running.join_next().await {
        match joined {
            Ok((i, row)) => out[i] = Some(row),
            Err(e) => tracing::error!(error = %e, "a release listing panicked"),
        }
        if let Some(job) = pending.next() {
            start(&mut running, job);
        }
    }
    // A row whose task panicked took its decision with it: we could not find
    // out, which is `unavailable`.
    out.into_iter()
        .zip(keys)
        .map(|(row, key)| {
            row.unwrap_or_else(|| {
                V1Decision::unavailable(key.sha(), key.purl())
                    .asked_about(key.asked())
                    .into()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Level;

    /// A stored verdict about `sha`, as the index or the corpus answers it.
    fn decided(sha: &str, lvl: Level) -> V1Decision {
        let verdict = crate::lookup::Verdict {
            sha256: sha.to_owned(),
            lvl,
            fpr_policy: None,
            assigned_class: None,
            traits: None,
            traits_at: None,
            eng: "3.0.0".into(),
            at: "2026-12-01T00:00:00Z".into(),
            purl: None,
            why: None,
            label: None,
            hits: Vec::new(),
            drift: None,
        };
        V1Decision::stored_with_policy(&verdict, None, FprSelection::Exact(25))
    }

    fn file(name: &str, decision: V1Decision) -> ReleaseFile {
        ReleaseFile {
            file_name: name.to_owned(),
            yanked: false,
            decision,
            addressable: true,
        }
    }

    fn wire(answer: &WithFiles) -> serde_json::Value {
        serde_json::to_value(answer).expect("serializes")
    }

    /// A versionless PURL names no one release, so it lists no files, and
    /// asks no registry to find out.
    #[tokio::test]
    async fn a_versionless_purl_lists_no_files() {
        let release = Release::<crate::server::corpus::Corpus>::new(
            None,
            "pkg:pypi/requests".to_owned(),
            false,
        );
        let decision = V1Decision::unanalyzed(None, Some("pkg:pypi/requests"));
        assert!(
            release
                .files(FprSelection::Exact(25), &decision)
                .await
                .is_none()
        );
    }

    /// The top level is the worst file: a file worse than the answer on
    /// record replaces it, still spelled the way the caller asked.
    #[test]
    fn a_worse_file_answers_for_the_release() {
        let (wheel, sdist) = ("b".repeat(64), "c".repeat(64));
        let files = vec![
            file("x-1.0-py3-none-any.whl", decided(&wheel, Level::Clean)),
            file("x-1.0.tar.gz", decided(&sdist, Level::At(3))),
        ];
        let answer = WithFiles::new(
            decided(&wheel, Level::Clean),
            Some(files),
            Some("pypi/x@1.0"),
        );
        let body = wire(&answer);
        assert_eq!(body["decision"], "block");
        assert_eq!(body["sha256"], sdist);
        assert_eq!(body["purl"], "pypi/x@1.0");
        assert_eq!(body["files"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn a_milder_file_leaves_the_answer_alone() {
        let (worst, mild) = ("b".repeat(64), "c".repeat(64));
        let files = vec![file("x.tar.gz", decided(&mild, Level::At(900)))];
        let body = wire(&WithFiles::new(
            decided(&worst, Level::At(3)),
            Some(files),
            None,
        ));
        assert_eq!(body["sha256"], worst);
    }

    /// Each file is a v1 decision with its name beside it; nothing internal
    /// reaches the wire, and an unlisted release has no `files` at all.
    #[test]
    fn files_are_v1_decisions_with_a_name() {
        let sha = "b".repeat(64);
        let files = vec![file("x.whl", decided(&sha, Level::Clean))];
        let body = wire(&WithFiles::new(
            decided(&sha, Level::Clean),
            Some(files),
            None,
        ));
        let entry = &body["files"][0];
        assert_eq!(entry["file_name"], "x.whl");
        assert_eq!(entry["sha256"], sha);
        assert_eq!(entry["decision"], "allow");
        assert!(entry.get("addressable").is_none());
        assert!(entry.get("yanked").is_none(), "only a yanked file says so");

        let unlisted = wire(&decided(&sha, Level::Clean).into());
        assert!(unlisted.get("files").is_none());
    }

    /// A file nobody has analyzed sends `/v1/analyze` to analyze, unless no
    /// digest was ever published to look it up by: no analysis fixes that.
    #[test]
    fn an_unanalyzed_file_is_unsettled_only_when_it_can_be_looked_up() {
        let mut unanalyzed = file("x.whl", V1Decision::unanalyzed(None, None));
        assert!(!unanalyzed.settled());
        unanalyzed.addressable = false;
        assert!(unanalyzed.settled());
        assert!(file("x.whl", decided(&"b".repeat(64), Level::Clean)).settled());
    }
}
