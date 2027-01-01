//! A finished scan of a file, kept so that scanning the same bytes again the
//! same way prints the same answer without doing the work.
//!
//! The analysis caches already make a repeat scan cheap to *compute*: cleave
//! replays the file's report, and every dependency's report is kept under its
//! content hash. What they do not keep is the result. A wheel with forty
//! fresh dependencies still spent ten seconds asking registries which
//! releases those are, merging their reports and rendering the card, to print
//! what it printed a minute earlier.
//!
//! An entry is named by the file's SHA-256 and a digest of everything else
//! what was printed depends on: the configuration, how it came to be scanned
//! (see [`Role`]), both terminals, and the environment variables the stack
//! reads. It lives in the analysis cache's namespace, so a rules, engine,
//! bloom or model change starts from nothing. A run that keeps no cache on
//! disk (`SCAN_NO_ANALYSIS_CACHE=1`) keeps its replays in memory until it
//! ends: it reads no earlier scan, and still analyzes a file it holds nine
//! copies of once.
//!
//! The path the file is shown under is no part of that name. A file is its
//! bytes: a copy kept under another name is the same scan, printed under its
//! own name (see [`Replay::shown_as`]). A scan whose output spells the name
//! outside the fields that hold the path, as the text formats do before every
//! member, cannot be: for a copy it is a miss, and the copy's own scan then
//! takes its place.
//!
//! Side effect: the cache is based on the SHA-256 of the content, so a file
//! scanned in two locations gets the first scan's verdict in both. This
//! affects rules that exclude or downgrade by file name, which are not asked
//! again for the second location. Such rules are discouraged, though
//! sometimes necessary.
//!
//! So a file has one entry, and looking for it is one `open`: each file is
//! looked up once, before anything is analyzed. Whether a copy was scanned
//! since is known without asking the disk (see [`Replay::find_new`]).
//!
//! One input is outside that key: which releases the file's references
//! resolve to. A registry can answer differently a minute later, so a scan
//! that followed references is replayed only for [`RESOLUTION_TTL`] after it
//! was resolved. The same limit holds when a remote is asked about a file
//! before it is analyzed here: its answer can change too. After that the references are resolved again, and each
//! dependency that resolves to bytes already seen is served from the same
//! content-keyed cache as before.
//!
//! Only a settled scan is kept (see `ClassifiedReport::settled`): never one
//! cut short by a deadline or built on a fetch that failed by accident.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ScanConfig, ScanResult};
use crate::OutputFormat;
use crate::analysis_cache::AnalysisCache;
use crate::civil::now_secs;
use crate::model::Classification;

/// How long a scan that followed references, or deferred to a remote first,
/// answers from its replay: the time a resolved release set is trusted before
/// the registries are asked again. The same two hours fletch keeps a
/// versionless registry document, so a replay never outlives what a fresh
/// scan would read, nor expires before it could read anything newer.
const RESOLUTION_TTL: Duration = Duration::from_hours(2);

/// Environment variables whose names start with one of these can change an
/// analysis or its output, so all of them are part of the key.
const ENV_PREFIXES: [&str; 5] = ["SCAN_", "CLEAVE_", "ATOMDRIFT_", "FLETCH_", "STNG_"];

/// The replays of a run that keeps no cache on disk, each under its [`key`].
/// A copy of a file is that file's scan in any run, so a tree that holds the
/// same header nine times analyzes it once. Such a run reads nothing an
/// earlier one left, and what it keeps here ends with it.
static THIS_RUN: LazyLock<Mutex<HashMap<String, Replay>>> = LazyLock::new(Mutex::default);

/// The [`key`]s of the replays this run has kept, wherever it keeps them.
static NEW: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// How a file came to be scanned, which decides what its scan prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    /// The one file named: a spinner, then its dependency tree and card.
    Alone,
    /// Named among other files: analyzed whatever the bloom filters say.
    Named,
    /// Found under a directory that was named, where a known-good file is
    /// passed over.
    Found,
}

/// A file hashed to look for its replay.
pub(super) struct Hashed {
    /// SHA-256 of the file.
    pub(super) sha256: String,
    /// Its replay, when one is kept and has not expired.
    pub(super) replay: Option<Replay>,
    /// The file as it was read to hash it, when its analysis can take that
    /// read (see [`Hashed::of`]).
    pub(super) read: Option<cleave::file_io::FileRead>,
}

impl Hashed {
    /// The file at `path`, hashed, its replay not looked for yet. `None` when
    /// the file cannot be read.
    ///
    /// The one file a terminal scan names is analyzed by a call that can
    /// take a read (`analyze_alone`), so it is read whole, as cleave reads
    /// it, and the read is kept unless the file is replayed: hashed here and
    /// read again there, a 25 MB archive spent 20 ms of every first scan on
    /// its second hash. The digest stays with the bytes it is of.
    fn of(path: &Path, role: Role, config: &ScanConfig) -> Option<Self> {
        let kept = role == Role::Alone
            && config.format() == OutputFormat::Terminal
            && path
                .metadata()
                .is_ok_and(|file| file.len() <= KEPT_READ_MAX_BYTES);
        let (sha256, read) = if kept {
            let read = cleave::file_io::FileRead::open(path).ok()?;
            (read.sha256().to_owned(), Some(read))
        } else {
            (crate::digest::sha256_file(path).ok()?, None)
        };
        Some(Self {
            sha256,
            replay: None,
            read,
        })
    }

    /// This file with its replay, if one answers. Its read is dropped then,
    /// since nothing is left to analyze.
    fn look_up(self, path: &Path, role: Role, config: &ScanConfig) -> Self {
        let replay = Replay::find(&self.sha256, &path.display().to_string(), role, config);
        Self {
            read: self.read.filter(|_| replay.is_none()),
            replay,
            ..self
        }
    }
}

/// The longest file whose read is kept for its analysis. A longer one is
/// hashed a piece at a time, as every other file is: held whole, a replayed
/// file of gigabytes would cost its length in memory to print one card.
const KEPT_READ_MAX_BYTES: u64 = 1 << 30;

/// What a finished scan contributed: its line in the tally, and what it
/// printed.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Replay {
    /// When the scan finished, in seconds since the Unix epoch (UTC).
    at: u64,
    /// Whether something outside the file and this machine could have fed
    /// the result, so that it expires: references it followed, or a remote
    /// that was asked about the file first.
    expires: bool,
    /// SHA-256 of the file.
    #[serde(skip)]
    pub(super) sha256: String,
    /// The path the scan was shown under.
    label: String,
    /// The class the scan was tallied as: graded at the run's false-positive
    /// policy, as its card was. Not the archived class, which is graded at
    /// the model's own operating point and differs under `-0`..`-9` or
    /// `--fpr`. A replay stored before this was named so held the archived
    /// class, and does not decode.
    pub(super) response_class: Classification,
    /// Whether a review ruled the file dual-use, which is tallied as that.
    /// A replay stored before this was kept does not decode, and is a miss.
    pub(super) dual_use: bool,
    /// Where it stood against the release before it, likewise.
    pub(super) standing: crate::drift::Standing,
    /// Whether it carried suspicious or hostile static findings that
    /// nothing answered for.
    pub(super) severe: bool,
    pub(super) flagged_candidates: u32,
    /// What its fetch phase left on stderr: the fetch rows that need
    /// attention.
    pub(super) notes: String,
    /// What it wrote to stdout; `None` when the display filter hid it.
    pub(super) output: Option<String>,
}

impl Replay {
    /// The replay of `result`, shown as `label`, which left `notes` on
    /// stderr and wrote `output`.
    pub(super) fn new(
        result: &ScanResult,
        label: &str,
        notes: String,
        output: Option<String>,
        config: &ScanConfig,
    ) -> Self {
        Self {
            at: now_secs(),
            expires: config.fetch_policy().enabled() || crate::remote::asking(),
            sha256: result.sha256.clone(),
            label: label.to_string(),
            response_class: result.response_class(),
            dual_use: result.review() == Some(crate::hopper::ReviewLabel::DualUse),
            standing: result.standing(),
            severe: !result.cleared() && result.has_severe_findings(),
            flagged_candidates: result.dependency_attention.flagged_candidates,
            notes,
            output,
        }
    }

    /// The replay of OpenHash's verdict on the bytes `sha256`, shown as `label`
    /// as `response_class`, which wrote `output`. The service may change its mind, so
    /// it expires as a followed scan does.
    pub(super) fn remote(
        sha256: &str,
        label: &str,
        response_class: Classification,
        dual_use: bool,
        output: Option<String>,
    ) -> Self {
        Self {
            at: now_secs(),
            expires: true,
            sha256: sha256.to_string(),
            label: label.to_string(),
            response_class,
            dual_use,
            standing: crate::drift::Standing::new(response_class, dual_use),
            severe: false,
            flagged_candidates: 0,
            notes: String::new(),
            output,
        }
    }

    /// The file at `path`, hashed, with the replay of an earlier scan of
    /// its bytes as `role` under `config` if one is kept and has not expired.
    /// `None` when the file cannot be read.
    #[cfg(test)]
    fn load(path: &Path, role: Role, config: &ScanConfig) -> Option<Hashed> {
        Some(Hashed::of(path, role, config)?.look_up(path, role, config))
    }

    /// The replay of an earlier scan of the bytes `sha256` as `role` under
    /// `config`, as it is shown for `label`, if one is kept, has not expired,
    /// and can be shown under that name.
    pub(super) fn find(sha256: &str, label: &str, role: Role, config: &ScanConfig) -> Option<Self> {
        Self::find_under(&key(sha256, role, config), sha256, label, config)
    }

    /// [`Self::find`], for a replay this run has kept since it began: what an
    /// earlier one left was looked for then, and is not looked for again.
    pub(super) fn find_new(
        sha256: &str,
        label: &str,
        role: Role,
        config: &ScanConfig,
    ) -> Option<Self> {
        let key = key(sha256, role, config);
        let new = NEW
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&key);
        new.then(|| Self::find_under(&key, sha256, label, config))
            .flatten()
    }

    fn find_under(key: &str, sha256: &str, label: &str, config: &ScanConfig) -> Option<Self> {
        let replay = Self::kept(AnalysisCache::shared(), key)?;
        let fresh = replay.fresh(now_secs());
        tracing::debug!(path = label, shown_as = %replay.label, sha256, at = replay.at, fresh, "scan replay found");
        let replay = replay.shown_as(label, config.format()).filter(|_| fresh)?;
        Some(Self {
            sha256: sha256.to_string(),
            ..replay
        })
    }

    /// This replay as it is shown for the same bytes at `label`: itself for
    /// the path it was shown under, and for another path every mention of
    /// the first replaced. `None` when its output, written as `format`,
    /// cannot be shown under another name (see [`mentions`]), or `label` is
    /// not [`plain`].
    fn shown_as(mut self, label: &str, format: OutputFormat) -> Option<Self> {
        if self.label == label {
            return Some(self);
        }
        let mentions = self.mentions(format).filter(|_| plain(label, format))?;
        if let Some(output) = &mut self.output {
            let (was, is) = (spelled(&self.label, format), spelled(label, format));
            // Last first, so the offsets before it still hold.
            for at in mentions.into_iter().rev() {
                output.replace_range(at..at + was.len(), &is);
            }
        }
        self.label = label.to_string();
        Some(self)
    }

    /// Where this scan's output, written as `format`, names the path it was
    /// shown under. `None` when the output cannot be shown under another
    /// name: the file's name is spelled anywhere else in it or in the notes,
    /// or the path is not [`plain`].
    fn mentions(&self, format: OutputFormat) -> Option<Vec<usize>> {
        let name = Path::new(&self.label)
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| plain(&self.label, format) && !self.notes.contains(name))?;
        mentions(
            self.output.as_deref().unwrap_or_default(),
            &spelled(&self.label, format),
            &spelled(name, format),
            format,
        )
    }

    /// Each of `files` hashed, with its replay as `role`, in their order.
    /// `None` for a file that cannot be read. Hashes several files at a time.
    /// A file longer than `limit` bytes is not read when `limit` is not zero:
    /// cleave leaves such a file unread in a walk, and hashing gigabytes to
    /// find nothing kept for them would cost more than every replay saves.
    ///
    /// The store is opened between the hashing and the lookups, on the calling
    /// thread, which must not be a Rayon worker. Opening it reads the rules on
    /// the Rayon pool, so workers that waited for the opening would leave it
    /// no thread to finish on: a scan of as many files as the pool has threads
    /// hung there.
    pub(super) fn load_each(
        files: &[PathBuf],
        role: Role,
        limit: u64,
        config: &ScanConfig,
    ) -> Vec<Option<Hashed>> {
        use rayon::prelude::*;
        let hashed: Vec<Option<Hashed>> = files
            .par_iter()
            .map(|path| {
                let unread = limit > 0 && path.metadata().is_ok_and(|m| m.len() > limit);
                (!unread).then(|| Hashed::of(path, role, config)).flatten()
            })
            .collect();
        if hashed.iter().any(Option::is_some) {
            AnalysisCache::shared();
        }
        hashed
            .into_par_iter()
            .zip(files)
            .map(|(hashed, path)| Some(hashed?.look_up(path, role, config)))
            .collect()
    }

    /// Whether this replay still answers at `now` (seconds since the epoch):
    /// always when the scan read nothing but the file, otherwise while its
    /// resolution is trusted. A stamp from the future is a clock that moved,
    /// and is not.
    fn fresh(&self, now: u64) -> bool {
        now.checked_sub(self.at)
            .is_some_and(|age| !self.expires || age <= RESOLUTION_TTL.as_secs())
    }

    /// Keep this replay for the next scan of the same bytes as `role`, in
    /// place of any kept before it.
    pub(super) fn store(&self, role: Role, config: &ScanConfig) {
        let key = key(&self.sha256, role, config);
        self.keep(AnalysisCache::shared(), &key);
        NEW.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
    }

    /// Keep this replay under `key`: in `cache`, or by this run when it
    /// keeps none on disk.
    fn keep(&self, cache: Option<&AnalysisCache>, key: &str) {
        match cache {
            Some(cache) => cache.write(key, self),
            None => {
                let mut kept = THIS_RUN.lock().unwrap_or_else(PoisonError::into_inner);
                kept.insert(key.to_string(), self.clone());
            }
        }
    }

    /// The replay kept under `key`, where [`Self::keep`] put it.
    fn kept(cache: Option<&AnalysisCache>, key: &str) -> Option<Self> {
        match cache {
            Some(cache) => cache.read(key),
            None => {
                let kept = THIS_RUN.lock().unwrap_or_else(PoisonError::into_inner);
                kept.get(key).cloned()
            }
        }
    }
}

/// The offset of each mention of the path `label`, whose file name is `name`,
/// in `output` written as `format`, both [`spelled`] as that output spells
/// them. `None` when `name` is spelled anywhere
/// else: output that cannot be shown under another name.
///
/// A renderer names the file by its path, whole. A decision carries it as
/// its `path` and at the head of each finding's `file`, and a JSON string
/// cannot hold either key's quotes unescaped, so those mentions are the
/// renderer's. Every other format names it once at most, in a card's head.
/// A name spelled outside those mentions is not told apart from a member, a
/// string or a finding that happens to spell it — the text formats spell it
/// before every member — and such output stays with its path.
fn mentions(output: &str, label: &str, name: &str, format: OutputFormat) -> Option<Vec<usize>> {
    let mut found: Vec<usize> = if format == OutputFormat::Json {
        ["\"path\":\"", "\"file\":\""]
            .iter()
            .flat_map(|key| {
                output
                    .match_indices(&format!("{key}{label}"))
                    .map(|(at, _)| at + key.len())
                    .collect::<Vec<_>>()
            })
            .collect()
    } else {
        output.match_indices(label).map(|(at, _)| at).collect()
    };
    found.sort_unstable();
    let whole = format == OutputFormat::Json || found.len() <= 1;
    (whole && output.matches(name).count() == found.len()).then_some(found)
}

/// Whether output written as `format` spells `label` as [`spelled`] does. A
/// terminal escapes every [`tty_hostile`](crate::output::tty_hostile)
/// character, so a label holding one is never spelled as it is. A JSON
/// string escapes only `"`, `\` and control characters, so the rest is
/// exact there. The text formats are not known to leave `"` and `\` alone,
/// so there a label holding either stays with its path.
fn plain(label: &str, format: OutputFormat) -> bool {
    !label.is_empty()
        && !label.chars().any(|c| {
            crate::output::tty_hostile(c)
                || (format != OutputFormat::Json && matches!(c, '"' | '\\'))
        })
}

/// `text` as output written as `format` spells it: escaped as inside a JSON
/// string for a decision, as it is anywhere else. Only for [`plain`] text,
/// which holds no control character for JSON to escape.
fn spelled(text: &str, format: OutputFormat) -> Cow<'_, str> {
    if format == OutputFormat::Json && text.contains(['"', '\\']) {
        Cow::Owned(text.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        Cow::Borrowed(text)
    }
}

/// A digest of what this process's terminals and environment say, of all
/// that a scan's output depends on: the width cards are wrapped to, whether
/// each stream is a terminal, whether the fetch phase draws a tree or streams
/// rows, and every variable the stack reads ([`ENV_PREFIXES`]).
///
/// Asked once. Each answer is a system call or a copy of the environment,
/// and a walk makes a key for every file: a hundred thousand files
/// hashed on every core spent seven seconds asking the terminal its width.
/// A terminal resized under a scan keeps the width the scan began with.
static SURROUNDINGS: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut digest = Sha256::new();
    digest.update(format!(
        "{}|{}|{}|{}",
        cleave::output::terminal_width(),
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
        crate::deptree::room().is_some(),
    ));
    digest.update([0]);
    let mut env: Vec<_> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            ENV_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        })
        .collect();
    env.sort_unstable();
    for (name, value) in env {
        digest.update(name.as_encoded_bytes());
        digest.update(b"=");
        digest.update(value.as_encoded_bytes());
        digest.update([0]);
    }
    digest.finalize().into()
});

/// The cache key for a scan of the bytes `sha256` as `role` under `config`:
/// the hash, and a digest of every other input to the output but the path.
fn key(sha256: &str, role: Role, config: &ScanConfig) -> String {
    let mut digest = Sha256::new();
    // A replay includes the final verdict and any rendered file prompt.
    // Retire mixed-scope results along with their deferred inputs.
    digest.update([super::LLM_INPUT_FORMAT]);
    for part in [
        config.fingerprint(),
        format!(
            "{role:?}|{}|{:?}|{}",
            crate::remote::asking(),
            crate::settings::current(),
            crate::output::color_enabled(),
        ),
    ] {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    #[cfg(feature = "local-gui-canary")]
    digest.update(b"local-gui-canary-v1");
    digest.update(*SURROUNDINGS);
    let rest = crate::digest::hex(&digest.finalize()[..8]);
    format!("{sha256}-{rest}.replay")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replay(expires: bool, at: u64) -> Replay {
        Replay {
            at,
            expires,
            sha256: "ab".repeat(32),
            label: String::new(),
            response_class: Classification::Hostile,
            dual_use: false,
            standing: crate::drift::Standing::NewHostile,
            severe: true,
            flagged_candidates: 1,
            notes: "    \u{2716} fail\n".to_string(),
            output: Some("card\n".to_string()),
        }
    }

    /// A scan that followed references answers for two hours and no longer; one
    /// that read only the file answers for as long as its namespace lives. A
    /// stamp ahead of the clock answers for neither.
    #[test]
    fn a_replay_expires_only_when_its_scan_followed_references() {
        let ttl = RESOLUTION_TTL.as_secs();
        assert!(replay(true, 1_000).fresh(1_000 + ttl));
        assert!(!replay(true, 1_000).fresh(1_001 + ttl));
        assert!(replay(false, 1_000).fresh(1_000 + 1_000 * ttl));
        assert!(!replay(true, 1_000).fresh(999));
        assert!(!replay(false, 1_000).fresh(999));
    }

    /// What is kept comes back as it was stored, under the hash it was
    /// stored by; a different format, role or file is a different entry. A
    /// copy under another name is the same entry.
    #[test]
    fn a_replay_is_found_only_for_the_same_bytes_shown_the_same_way() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sample.bin");
        std::fs::write(&path, b"the same bytes").expect("write");
        let sha256 = crate::digest::sha256_file(&path).expect("hash");
        let config = |format| ScanConfig::new(dir.path(), format, None).expect("config");
        let terminal = config(OutputFormat::Terminal);
        let label = path.display().to_string();
        let kept = Replay {
            sha256: sha256.clone(),
            label,
            ..replay(true, now_secs())
        };
        kept.store(Role::Alone, &terminal);

        let found = Replay::load(&path, Role::Alone, &terminal)
            .and_then(|hashed| hashed.replay)
            .expect("kept a moment ago");
        assert_eq!(found.sha256, sha256);
        assert_eq!(found.response_class, Classification::Hostile);
        assert!(found.severe);
        assert_eq!(found.flagged_candidates, 1);
        assert_eq!(found.notes, kept.notes);
        assert_eq!(found.output, kept.output);

        let json = config(OutputFormat::Json);
        let load = |path, role, config| {
            let hashed = Replay::load(path, role, config).expect("hashed");
            assert_eq!(
                hashed.sha256,
                crate::digest::sha256_file(path).expect("hash")
            );
            hashed.replay
        };
        assert!(load(&path, Role::Alone, &json).is_none(), "another format");
        // A known-good file is passed over in a walk and analyzed when named,
        // and only the one file named draws a tree: three different outputs.
        assert!(
            load(&path, Role::Named, &terminal).is_none(),
            "among others"
        );
        assert!(load(&path, Role::Found, &terminal).is_none(), "in a walk");
        // The output does not name the file, so a copy prints the same.
        let copy = dir.path().join("copy.bin");
        std::fs::copy(&path, &copy).expect("copy");
        let copied = load(&copy, Role::Alone, &terminal).expect("the same bytes");
        assert_eq!(copied.output, kept.output);
        assert_eq!(copied.sha256, sha256);
        assert!(load(&copy, Role::Alone, &json).is_none(), "another format");
        std::fs::write(&path, b"other bytes").expect("rewrite");
        assert!(load(&path, Role::Alone, &terminal).is_none(), "other bytes");
    }

    /// A replay shown as `label` that left `notes` and wrote `output`.
    fn shown(label: &str, notes: &str, output: Option<&str>) -> Replay {
        Replay {
            label: label.to_string(),
            notes: notes.to_string(),
            output: output.map(str::to_string),
            ..replay(false, now_secs())
        }
    }

    /// A copy under another name prints what the first file printed, with
    /// each mention of the first file's path replaced by its own: a card's
    /// head; a decision's `path` and the `file` of each of its findings, a
    /// member's included. Everything else is left as it was.
    #[test]
    fn a_copy_is_shown_the_first_scan_under_its_own_name() {
        use OutputFormat::{Json, Terminal};
        let (first, copy) = ("/dl/installer.dmg", "/dl/installer(1).dmg");
        let card = |label: &str| {
            format!(
                "\nHOSTILE[99%] {label} \u{b7} DMG \u{b7} 306.8MB\n abc123\n  drops installer(1).dmg.sig\n"
            )
        };
        let decision = |label: &str| {
            format!(
                "{{\"decision\":\"block\",\"purl\":null,\"path\":\"{label}\",\"findings\":[\
                 {{\"id\":\"a\",\"file\":\"{label}\",\"desc\":\"reads \\\"file\\\":\\\"x\"}},\
                 {{\"id\":\"b\",\"file\":\"{label}!!App.app/main.js\"}}]}}\n"
            )
        };
        for (format, render) in [
            (Terminal, &card as &dyn Fn(&str) -> String),
            (Json, &decision),
        ] {
            let kept = shown(first, "    \u{26a0} gap\n", Some(&render(first)));
            let copied = kept.shown_as(copy, format).expect("the same bytes");
            assert_eq!(copied.output.as_deref(), Some(render(copy).as_str()));
            assert_eq!(copied.notes, "    \u{26a0} gap\n");
            assert_eq!(copied.label, copy);
            assert_eq!(copied.response_class, Classification::Hostile);
        }
        // A copy's own replay answers for the first file in turn.
        let back = shown(copy, "", Some(&decision(copy))).shown_as(first, Json);
        assert_eq!(back.and_then(|back| back.output), Some(decision(first)));
        // A relative path is its file name, and is replaced whole.
        let kept = shown("a.sh", "", Some("SUSPICIOUS a.sh \u{b7} 1KB\n"));
        assert_eq!(
            kept.shown_as("copy of a.sh", Terminal)
                .and_then(|copied| copied.output),
            Some("SUSPICIOUS copy of a.sh \u{b7} 1KB\n".to_string())
        );
    }

    /// A decision spells a path as a JSON string does: a Windows path's
    /// separators and any quote are escaped, both where the first path is
    /// found and where the copy's is written.
    #[test]
    fn a_copy_of_an_escaped_path_is_shown_under_its_own_name() {
        let decision = |label: &str| {
            let line = serde_json::json!({
                "path": label,
                "findings": [{"file": label}, {"file": format!("{label}!!App.app/main.js")}],
            });
            format!("{line}\n")
        };
        for (first, copy) in [
            (
                r"C:\Users\me\Downloads\setup.exe",
                r"C:\Users\me\Desktop\setup (1).exe",
            ),
            ("/dl/say \"hi\".sh", "/dl/say \"hi\" (1).sh"),
        ] {
            let kept = shown(first, "", Some(&decision(first)));
            let copied = kept
                .shown_as(copy, OutputFormat::Json)
                .expect("the same bytes");
            assert_eq!(copied.output, Some(decision(copy)));
            assert_eq!(copied.label, copy);
        }
        for text in [r"C:\dl\a.dmg", "/dl/a\"b\".dmg", "/dl/a.dmg"] {
            let quoted = serde_json::to_string(text).expect("a string");
            let inner = quoted.strip_prefix('"').and_then(|q| q.strip_suffix('"'));
            assert_eq!(Some(spelled(text, OutputFormat::Json).as_ref()), inner);
            assert_eq!(spelled(text, OutputFormat::Terminal), text);
        }
    }

    /// Output that does not name the file is the same for every copy: a
    /// benign file a terminal scan shows nothing of, the full document whose
    /// paths start at the archive's root.
    #[test]
    fn output_that_names_no_file_is_shown_as_it_is() {
        let document = "{\"v\":8}\n{\"path\":\"App.app/Info.plist\"}\n";
        for (format, output) in [
            (OutputFormat::Terminal, None),
            (OutputFormat::Tiny, Some("")),
            (OutputFormat::JsonFull, Some(document)),
        ] {
            let kept = shown("/dl/installer.dmg", "", output);
            let copied = kept
                .shown_as("/elsewhere/renamed.bin", format)
                .expect("the same bytes");
            assert_eq!(copied.output.as_deref(), output);
        }
    }

    /// Output that spells the file's name anywhere but where the path is
    /// held answers for its own path alone: a mention that might be a
    /// member's or a finding's is never rewritten, and never left naming
    /// another file.
    #[test]
    fn output_that_spells_the_name_elsewhere_stays_with_its_path() {
        use OutputFormat::{Json, Terminal, Tiny};
        let (first, copy) = ("/dl/installer.dmg", "/dl/installer(1).dmg");
        let bound = [
            // The text formats spell it before every member.
            (
                Tiny,
                shown(
                    first,
                    "",
                    Some("installer.dmg\tdmg\n  installer.dmg/App.app/main.js\n"),
                ),
            ),
            // The path twice: one of them is not the renderer's.
            (
                Terminal,
                shown(
                    first,
                    "",
                    Some("HOSTILE /dl/installer.dmg\n  runs /dl/installer.dmg\n"),
                ),
            ),
            // The name in a finding beside the head.
            (
                Terminal,
                shown(
                    first,
                    "",
                    Some("HOSTILE /dl/installer.dmg\n  renames installer.dmg\n"),
                ),
            ),
            // The name without the path: not the path's mention.
            (Terminal, shown(first, "", Some("HOSTILE installer.dmg\n"))),
            // The path in a decision's text, not in a field that holds it.
            (
                Json,
                shown(
                    first,
                    "",
                    Some(
                        "{\"path\":\"/dl/installer.dmg\",\"reason\":\"runs /dl/installer.dmg\"}\n",
                    ),
                ),
            ),
            (
                Json,
                shown(
                    first,
                    "",
                    Some(
                        "{\"path\":\"/dl/installer.dmg\",\"desc\":\"\\\"file\\\":\\\"/dl/installer.dmg\"}\n",
                    ),
                ),
            ),
            // The name in what the fetch phase left on stderr.
            (
                Terminal,
                shown(first, "  fetched for installer.dmg\n", None),
            ),
            // A path a terminal writes otherwise, or a text format may.
            (
                Terminal,
                shown(
                    "/dl/a\u{1b}[2K.dmg",
                    "",
                    Some("HOSTILE /dl/a\\u{1b}[2K.dmg\n"),
                ),
            ),
            (
                Terminal,
                shown(
                    r"C:\dl\installer.dmg",
                    "",
                    Some("HOSTILE C:\\dl\\installer.dmg\n"),
                ),
            ),
            (Tiny, shown("/dl/a\"b.dmg", "", None)),
            (Terminal, shown("", "", None)),
        ];
        for (format, kept) in bound {
            assert!(kept.mentions(format).is_none(), "{:?}", kept.output);
            let (label, output) = (kept.label.clone(), kept.output.clone());
            assert!(kept.shown_as(copy, format).is_none());
            let own = shown(&label, "", output.as_deref());
            let own = own.shown_as(&label, format).expect("its own path");
            assert_eq!(own.output, output);
        }
        // A copy whose own name is written otherwise is scanned for itself.
        let kept = shown(first, "", Some("HOSTILE /dl/installer.dmg\n"));
        assert!(kept.mentions(Terminal).is_some());
        assert!(kept.shown_as("/dl/a\u{202e}gmd.exe", Terminal).is_none());
    }

    /// The same bytes have one entry. Output that cannot be shown under
    /// another name is a miss for a copy, never the first file's output, and
    /// the copy's own scan takes its place.
    #[test]
    fn the_last_scan_of_the_same_bytes_is_the_one_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = ScanConfig::new(dir.path(), OutputFormat::Tiny, None).expect("config");
        let sha256 = "f1".repeat(32);
        let tiny = |name: &str| format!("{name}\tshell\n  {name}##base64\n");
        let find = |name: &str| {
            Replay::find(&sha256, name, Role::Found, &config).and_then(|replay| replay.output)
        };
        let keep = |name: &str| {
            Replay {
                sha256: sha256.clone(),
                ..shown(name, "", Some(&tiny(name)))
            }
            .store(Role::Found, &config);
        };
        keep("one.sh");
        assert_eq!(find("one.sh"), Some(tiny("one.sh")));
        assert_eq!(find("two.sh"), None, "spelled before every member");
        keep("two.sh");
        assert_eq!(find("two.sh"), Some(tiny("two.sh")));
        assert_eq!(find("one.sh"), None, "replaced");
    }

    /// Once a scan is under way only what it kept itself is looked for: an
    /// entry an earlier run left is not read, even where there is one.
    #[test]
    fn a_scan_under_way_looks_only_for_what_it_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = ScanConfig::new(dir.path(), OutputFormat::Json, None).expect("config");
        let sha256 = "f2".repeat(32);
        let kept = Replay {
            sha256: sha256.clone(),
            ..shown("a.sh", "", None)
        };
        let new = || Replay::find_new(&sha256, "b.sh", Role::Found, &config).is_some();

        kept.keep(AnalysisCache::shared(), &key(&sha256, Role::Found, &config));
        assert!(Replay::find(&sha256, "b.sh", Role::Found, &config).is_some());
        assert!(!new(), "an earlier run's");
        kept.store(Role::Found, &config);
        assert!(new());
    }

    /// OpenHash's answer for a file is kept like a local scan: the next scan of
    /// the same bytes replays it, under its own name, asking nobody, until it
    /// expires as a followed scan does.
    #[test]
    fn an_openhash_answer_is_replayed_by_the_next_scan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = ScanConfig::new(dir.path(), OutputFormat::Json, None).expect("config");
        let sha256 = "e".repeat(64);
        let shown = |label: &str| format!("{{\"path\":\"{label}\",\"source\":\"openhash\"}}\n");
        let first = dir.path().join("big.dmg").display().to_string();
        let copy = dir.path().join("big (1).dmg").display().to_string();
        Replay::remote(
            &sha256,
            &first,
            Classification::Hostile,
            false,
            Some(shown(&first)),
        )
        .store(Role::Found, &config);
        for label in [&first, &copy] {
            let replay = Replay::find(&sha256, label, Role::Found, &config).expect("kept");
            assert_eq!(replay.response_class, Classification::Hostile);
            assert_eq!(replay.output, Some(shown(label)), "{label}");
            assert!(replay.notes.is_empty());
        }
        let kept = Replay::remote(&sha256, &first, Classification::Benign, false, None);
        assert!(kept.expires, "the service may change its mind");
        assert!(kept.fresh(kept.at + RESOLUTION_TTL.as_secs()));
        assert!(!kept.fresh(kept.at + RESOLUTION_TTL.as_secs() + 1));
    }

    /// The one file a terminal scan names keeps the read it was hashed
    /// from, for its analysis to take. A file among others, a walked file
    /// and another format are analyzed by calls that take no read, and a
    /// replayed file is not analyzed at all: they keep none.
    #[test]
    fn only_the_one_terminal_file_left_to_analyze_keeps_its_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lone.bin");
        std::fs::write(&path, b"bytes read once, for the hash and the analysis").expect("write");
        let sha256 = crate::digest::sha256_file(&path).expect("hash");
        let config = |format| ScanConfig::new(dir.path(), format, None).expect("config");
        let terminal = config(OutputFormat::Terminal);
        let kept = |role, config: &ScanConfig| {
            let hashed = Replay::load(&path, role, config).expect("hashed");
            assert_eq!(hashed.sha256, sha256);
            hashed.read.map(|read| read.sha256().to_owned())
        };
        assert_eq!(kept(Role::Alone, &terminal), Some(sha256.clone()));
        assert_eq!(kept(Role::Named, &terminal), None, "among others");
        assert_eq!(kept(Role::Found, &terminal), None, "in a walk");
        assert_eq!(kept(Role::Alone, &config(OutputFormat::Json)), None);

        Replay {
            sha256: sha256.clone(),
            label: path.display().to_string(),
            ..replay(false, now_secs())
        }
        .store(Role::Alone, &terminal);
        let replayed = Replay::load(&path, Role::Alone, &terminal).expect("hashed");
        assert!(replayed.replay.is_some());
        assert!(replayed.read.is_none(), "a replayed file is not analyzed");
    }

    /// A batch finds each file's replay in the files' own order, and reads no
    /// file over the size limit a walk is held to.
    #[test]
    fn a_batch_finds_each_replay_in_order_and_skips_oversized_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = ScanConfig::new(dir.path(), OutputFormat::Terminal, None).expect("config");
        let files: Vec<PathBuf> = ["kept.bin", "never-scanned.bin", "kept-too.bin"]
            .iter()
            .map(|name| dir.path().join(name))
            .collect();
        for (path, bytes) in files
            .iter()
            .zip([&b"first bytes"[..], b"second", b"third bytes"])
        {
            std::fs::write(path, bytes).expect("write");
        }
        for path in [&files[0], &files[2]] {
            let kept = Replay {
                sha256: crate::digest::sha256_file(path).expect("hash"),
                label: path.display().to_string(),
                notes: path.display().to_string(),
                ..replay(false, now_secs())
            };
            kept.store(Role::Found, &config);
        }

        let notes = |limit| -> Vec<Option<String>> {
            Replay::load_each(&files, Role::Found, limit, &config)
                .into_iter()
                .map(|found| found?.replay.map(|replay| replay.notes))
                .collect()
        };
        let shown = |path: &PathBuf| Some(path.display().to_string());
        assert_eq!(notes(0), [shown(&files[0]), None, shown(&files[2])]);
        assert_eq!(notes(1 << 20), notes(0), "a limit none of them reaches");
        // "first bytes" and "third bytes" are 11 bytes long.
        assert_eq!(notes(10), [None, None, None]);
        assert_eq!(notes(11), notes(0), "a file at the limit is read");
        let named = Replay::load_each(&files, Role::Named, 0, &config);
        assert!(
            named.iter().flatten().all(|hashed| hashed.replay.is_none()),
            "kept as found in a walk"
        );
        // Hashed all the same, so files of the same bytes can be told.
        assert_eq!(named.iter().flatten().count(), 3);
    }

    /// A run that keeps no cache on disk still has what it scanned, so a
    /// copy of a file is not analyzed again; nothing else is kept under
    /// that key.
    #[test]
    fn a_run_without_a_cache_keeps_its_own_replays() {
        let scanned = Replay {
            sha256: "ab".repeat(32),
            ..shown("a/first.h", "", Some("{\"path\":\"a/first.h\"}\n"))
        };
        let key = "a-run-without-a-cache.replay";
        assert!(Replay::kept(None, key).is_none(), "nothing scanned yet");
        scanned.keep(None, key);
        let kept = Replay::kept(None, key).expect("scanned a moment ago");
        assert_eq!(kept.label, scanned.label);
        assert_eq!(kept.output, scanned.output);
        assert_eq!(kept.response_class, scanned.response_class);
        assert!(Replay::kept(None, "another.replay").is_none());
    }

    /// The key names the file by its hash and nothing else in the clear: the
    /// rest, archive passwords included, is behind a digest.
    #[test]
    fn a_key_shows_the_hash_and_hides_the_configuration() {
        let plain = || ScanConfig::new("models", OutputFormat::Terminal, None).expect("config");
        let config = plain().with_zip_passwords(vec!["hunter2-not-in-the-key".to_string()]);
        let sha256 = "cd".repeat(32);
        let name = key(&sha256, Role::Alone, &config);
        let (hash, rest) = name.split_once('-').expect("hash, then digest");
        assert_eq!(hash, sha256);
        let digest = rest.strip_suffix(".replay").expect("suffix");
        assert_eq!(digest.len(), 16);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(name, key(&sha256, Role::Alone, &plain()));
        assert_ne!(name, key(&sha256, Role::Found, &config));
    }

    /// A replay stored before a field existed is a miss, not a replay with
    /// that field guessed. One that kept the archived `class` is a miss too:
    /// it tallied the model's grade, not the run's.
    #[test]
    fn a_replay_missing_a_field_does_not_decode() {
        let old = serde_json::json!({
            "at": 1, "expires": false, "label": "a", "class": 0, "severe": false,
            "flagged_candidates": 0, "notes": "", "output": null,
        });
        assert!(serde_json::from_value::<Replay>(old.clone()).is_err());
        let mut archived = old;
        archived["dual_use"] = false.into();
        assert!(serde_json::from_value::<Replay>(archived.clone()).is_err());
        let mut current = archived;
        current["response_class"] = current["class"].take();
        assert!(serde_json::from_value::<Replay>(current.clone()).is_err());
        current["standing"] = serde_json::json!("Clean");
        assert!(serde_json::from_value::<Replay>(current).is_ok());
    }

    /// A replay is tallied as its card was graded: at the run's sensitivity
    /// level, not the model's. A file hostile at the model's default and
    /// suspicious at `-0` replays as suspicious under `-0`, so a repeat scan
    /// exits 2 as the first did, not 1.
    #[test]
    fn a_replay_keeps_the_class_graded_at_the_runs_level() {
        let mut result = crate::engine::envelope::tests::base_result();
        result.classification = Classification::Hostile;
        result.response_grade = Some((Classification::Suspicious, 39));
        let config = ScanConfig::new("models", OutputFormat::Json, None).expect("config");
        let replay = Replay::new(&result, "test.sh", String::new(), None, &config);
        assert_eq!(replay.response_class, Classification::Suspicious);
    }
}
