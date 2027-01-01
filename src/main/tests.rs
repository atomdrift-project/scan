use super::{
    Cli, Commands, MaxRssPolicy, RulesAction, Run, checked_hopper, fetch_policy, resolve_bind,
    resolve_hopper_value, with_default_subcommand,
};
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use scan::OutputFormat;
use scan::cli::LlmEnv;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::PathBuf;

/// The command a parsed line runs, once it is not `render`.
fn run_of(command: Option<Commands>) -> Option<Run> {
    match command? {
        Commands::Run(run) => Some(run),
        Commands::Render { .. } | Commands::UpdateRules => None,
    }
}

/// `rules` (and its `feeds` alias) runs rule management; the old
/// `update-rules` still parses, but is left out of the help.
#[test]
fn rules_update_spellings() {
    for name in ["rules", "feeds"] {
        let cli =
            Cli::try_parse_from(with_default_subcommand(["atomscan", name, "update"])).unwrap();
        assert!(matches!(
            run_of(cli.command),
            Some(Run::Rules {
                action: RulesAction::Update
            })
        ));
    }
    for (args, want) in [
        (["atomscan", "rules", "list"], "list"),
        (["atomscan", "feeds", "list"], "list"),
        (["atomscan", "rules", "version"], "version"),
        (["atomscan", "feeds", "version"], "version"),
    ] {
        let cli = Cli::try_parse_from(with_default_subcommand(args)).unwrap();
        let got = match run_of(cli.command) {
            Some(Run::Rules {
                action: RulesAction::List,
            }) => "list",
            Some(Run::Rules {
                action: RulesAction::Version,
            }) => "version",
            _ => "other",
        };
        assert_eq!(got, want);
    }
    let cli = Cli::try_parse_from(with_default_subcommand(["atomscan", "update-rules"])).unwrap();
    assert!(matches!(cli.command, Some(Commands::UpdateRules)));
    let command = Cli::command();
    let legacy = command.find_subcommand("update-rules").unwrap();
    assert!(legacy.is_hide_set());
}

#[test]
fn a_closed_pipe_anywhere_in_the_chain_exits_quietly() {
    let pipe = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        .context("writing a result");
    assert!(super::caused_by(&pipe, std::io::ErrorKind::BrokenPipe));
    let other = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert!(!super::caused_by(&other, std::io::ErrorKind::BrokenPipe));
}

/// A scan cut short by its reader going away never exits as a clean one.
#[test]
fn a_closed_pipe_exits_as_sigpipe_would() {
    let pipe = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        .context("stdout closed before every file was analyzed");
    assert_eq!(
        super::exit_code(Err(pipe), false),
        std::process::ExitCode::from(super::CLOSED_PIPE)
    );
    assert_eq!(
        super::exit_code(Ok(std::process::ExitCode::SUCCESS), false),
        std::process::ExitCode::SUCCESS
    );
}

#[test]
fn follow_defaults_to_everything() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand(["scan", "/tmp/a"]))
        .context("parse should work")?;
    assert!(
        cli.global.follow.is_none(),
        "absence of --follow is resolved at startup"
    );

    let policy = scan::fetch::default_service_follow_policy();
    assert!(policy.urls && policy.packages && policy.deps && policy.ci);
    // A bare `--follow` must select exactly what an absent one resolves to.
    let bare = Cli::try_parse_from(with_default_subcommand(["scan", "--follow", "/tmp/a"]))
        .context("bare --follow should parse")?
        .global
        .follow
        .context("bare --follow has a default_missing_value")?;
    assert_eq!(
        (bare.urls, bare.packages, bare.deps, bare.ci),
        (policy.urls, policy.packages, policy.deps, policy.ci),
    );
    assert_eq!(
        policy.max_file_fetches,
        scan::fetch::DEFAULT_MAX_FILE_FETCHES
    );
    assert_eq!(policy.max_file_fetches, 32);
    assert_eq!(policy.max_url_fetches, scan::fetch::DEFAULT_MAX_URL_FETCHES);
    assert_eq!(policy.max_url_fetches, 4);
    Ok(())
}

/// `--llm` takes an optional value, so clap leaves a following flag alone;
/// the shorthand scan must too, or it misreads that flag's value as a path and
/// rewrites a line that names a subcommand.
#[test]
fn an_optional_value_flag_does_not_swallow_the_next_flag() {
    let args = ["scan", "--llm", "-f", "json", "purl", "pkg:npm/x"];
    let rewritten = with_default_subcommand(args);
    assert_eq!(rewritten, args.map(std::ffi::OsString::from));
    let with_value = with_default_subcommand(["scan", "--llm", "local", "/tmp/a"]);
    assert_eq!(with_value[1], "fs", "{with_value:?}");
}

#[test]
fn retired_follow_spellings_are_refused() {
    let parse = |args: &[&str]| Cli::try_parse_from(with_default_subcommand(args.iter().copied()));
    for args in [
        ["scan", "--fetch=all", "/tmp/a"],
        ["scan", "--fetch-depth=2", "/tmp/a"],
        ["scan", "--follow=deps,packages,urls,ci", "/tmp/a"],
    ] {
        assert!(parse(&args).is_err(), "{args:?} should be refused");
    }
    assert!(
        parse(&[
            "scan",
            "--follow=dependencies,references,ci-actions",
            "/tmp/a"
        ])
        .is_ok()
    );
    assert!(parse(&["scan", "--follow-depth=2", "/tmp/a"]).is_ok());
}

#[test]
fn dependency_scope_follows_scanner_role() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand(["scan", "/tmp/a"]))
        .context("default should parse")?;
    let interactive = fetch_policy(&cli.global, &run_of(cli.command).context("a command")?);
    assert!(
        interactive.host_platform_only,
        "interactive scans optimize for the current host"
    );
    assert_eq!(
        interactive.depth, 1,
        "an interactive scan follows one level of references"
    );
    assert!(
        scan::fetch::FetchPolicy::default().host_platform_only,
        "library and CLI defaults must agree"
    );

    let daemon = Cli::try_parse_from(["scan", "serve"]).context("serve should parse")?;
    let served = fetch_policy(
        &daemon.global,
        &run_of(daemon.command).context("a command")?,
    );
    assert!(
        !served.host_platform_only,
        "serve scans on behalf of other hosts"
    );
    assert_eq!(
        served.depth, interactive.depth,
        "a server follows as far as a scan does"
    );

    assert_eq!(
        served.selection_bits(),
        interactive.selection_bits(),
        "a server follows the same kinds of reference a scan does"
    );

    let deep = Cli::try_parse_from(["scan", "--follow-depth=2", "serve"])
        .context("an explicit depth should parse")?;
    let deep = fetch_policy(&deep.global, &run_of(deep.command).context("a command")?);
    assert_eq!(deep.depth, 2, "an explicit depth wins");
    Ok(())
}

#[test]
fn follow_depth_counts_levels_and_zero_follows_nothing() -> Result<()> {
    let policy = |args: &[&str]| -> Result<scan::fetch::FetchPolicy> {
        let cli = Cli::try_parse_from(with_default_subcommand(args.iter().copied()))
            .context("should parse")?;
        Ok(fetch_policy(
            &cli.global,
            &run_of(cli.command).context("a command")?,
        ))
    };
    for depth in [1, 2, 5] {
        let flag = format!("--follow-depth={depth}");
        let followed = policy(&["scan", "--follow=all", &flag, "/tmp/a"])?;
        assert_eq!(followed.depth, depth);
        assert_eq!(followed.page_depth, depth, "an explicit depth wins");
        assert!(followed.enabled(), "{flag}");
    }
    let unset = policy(&["scan", "/tmp/a"])?;
    assert_eq!(
        (unset.depth, unset.page_depth),
        (1, scan::fetch::DEFAULT_PAGE_FETCH_DEPTH)
    );
    let none = policy(&["scan", "--follow=all", "--follow-depth=0", "/tmp/a"])?;
    assert!(!none.enabled(), "depth 0 follows nothing");
    Ok(())
}

#[test]
fn drift_flag_defaults_and_local_fallback() -> Result<()> {
    let parse = |args: &[&str]| -> Result<Cli> {
        Cli::try_parse_from(with_default_subcommand(args.iter().copied()))
            .context("command line should parse")
    };

    assert_eq!(
        parse(&["scan", "purl", "npm/foo@1.0.0"])?.global.drift,
        scan::DriftMode::Off
    );
    assert_eq!(
        parse(&["scan", "--drift", "purl", "npm/foo@1.0.0"])?
            .global
            .drift,
        scan::DriftMode::Balanced
    );
    assert_eq!(
        parse(&["scan", "--drift", "/tmp/a"])?.global.drift,
        scan::DriftMode::Balanced
    );
    assert_eq!(
        parse(&["scan", "--drift=fast", "purl", "npm/foo@1.0.0"])?
            .global
            .drift,
        scan::DriftMode::Fast
    );
    assert_eq!(
        parse(&["scan", "--drift=slow", "serve"])?.global.drift,
        scan::DriftMode::Slow
    );
    assert_eq!(
        parse(&["scan", "--drift=off", "purl", "npm/foo@1.0.0"])?
            .global
            .drift,
        scan::DriftMode::Off
    );

    assert_eq!(
        scan::DriftMode::Fast.effective(false, false),
        scan::DriftMode::Fast
    );
    assert_eq!(
        scan::DriftMode::Fast.effective(true, false),
        scan::DriftMode::Balanced
    );
    assert_eq!(
        scan::DriftMode::Balanced.effective(true, false),
        scan::DriftMode::Balanced
    );
    assert_eq!(
        scan::DriftMode::Slow.effective(true, false),
        scan::DriftMode::Slow
    );
    assert_eq!(
        scan::DriftMode::Slow.effective(false, true),
        scan::DriftMode::Off
    );
    Ok(())
}

#[test]
fn bare_paths_default_to_scan_shorthand() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand(["scan", "/tmp/a", "/tmp/b"]))
        .context("parse should work")?;
    match run_of(cli.command).context("fs subcommand expected")? {
        Run::Path { paths, .. } => assert_eq!(
            paths,
            vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
        ),
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

/// The shorthand is the form operators and agents actually type, and every
/// flag `fs` accepts has to survive it.
#[test]
fn shorthand_accepts_every_fs_flag() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand([
        "scan",
        "--hopper",
        "http://hopper:8081",
        "--registry-map",
        "/tmp/map.json",
        "--format",
        "json",
        "/tmp/a",
    ]))
    .context("parse should work")?;
    assert_eq!(cli.global.format, OutputFormat::Json);
    match run_of(cli.command).context("fs subcommand expected")? {
        Run::Path {
            paths,
            hopper,
            registry_map,
            enable_sidecar,
        } => {
            assert_eq!(paths, vec![PathBuf::from("/tmp/a")]);
            assert_eq!(hopper.hopper.as_deref(), Some("http://hopper:8081"));
            assert_eq!(registry_map, Some(PathBuf::from("/tmp/map.json")));
            assert!(!enable_sidecar, "sidecar handling is opt-in");
        }
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

/// `--enable-sidecar` is a flag of the path scan, and the bare-path
/// shorthand carries it like any other.
#[test]
fn enable_sidecar_is_a_path_scan_flag() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand([
        "scan",
        "--enable-sidecar",
        "/tmp/a",
    ]))
    .context("parse should work")?;
    match run_of(cli.command).context("fs subcommand expected")? {
        Run::Path {
            paths,
            enable_sidecar,
            ..
        } => {
            assert_eq!(paths, vec![PathBuf::from("/tmp/a")]);
            assert!(enable_sidecar);
        }
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

#[test]
fn default_subcommand_declines_lines_that_name_their_own() {
    for line in [
        vec!["scan", "fs", "/tmp/a"],
        vec!["scan", "purl", "pkg:npm/left-pad@1.3.0"],
        vec!["scan", "serve"],
        vec!["scan", "help"],
        vec!["scan", "--help"],
        vec!["scan", "--version"],
        vec!["scan"],
        vec!["scan", "--verbose"],
    ] {
        assert_eq!(
            with_default_subcommand(line.clone()),
            line.iter().map(OsString::from).collect::<Vec<_>>(),
            "{line:?} should reach the top-level parser as typed",
        );
    }
}

#[test]
fn default_subcommand_inserts_before_operands() {
    assert_eq!(
        with_default_subcommand(["scan", "-f", "json", "/tmp/a"]),
        ["scan", "fs", "-f", "json", "/tmp/a"]
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>(),
    );
    // `--` marks the operand, so a path spelled like a flag still scans.
    assert_eq!(
        with_default_subcommand(["scan", "--", "-weird-name"]),
        ["scan", "fs", "--", "-weird-name"]
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>(),
    );
}

#[test]
fn hopper_environment_fills_missing_scan_destination() {
    assert_eq!(
        resolve_hopper_value(None, Some("http://hopper:8081/".to_string())).as_deref(),
        Some("http://hopper:8081/")
    );
    assert_eq!(
        resolve_hopper_value(
            Some("http://flag:8081".to_string()),
            Some("http://env".to_string())
        )
        .as_deref(),
        Some("http://flag:8081")
    );
    assert!(resolve_hopper_value(None, Some("  ".to_string())).is_none());
}

/// `ps` has no `--hopper` but files to `SCAN_HOPPER`; `version` uses neither.
#[test]
fn hopper_address_is_checked_for_the_commands_that_use_it() {
    let bad = || Some("true".to_string());
    assert!(checked_hopper(&Run::Ps, bad()).is_err());
    assert!(checked_hopper(&Run::Ps, Some("http://hopper:8081".to_string())).is_ok());
    assert!(checked_hopper(&Run::Ps, None).is_ok());
    assert!(checked_hopper(&Run::Version, bad()).is_ok());
}

#[test]
fn fs_subcommand_accepts_multiple_paths() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand(["scan", "fs", "/tmp/a", "/tmp/b"]))
        .context("parse should work")?;
    match run_of(cli.command).context("fs subcommand expected")? {
        Run::Path { paths, .. } => {
            assert_eq!(
                paths,
                vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
            );
        }
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

#[test]
fn fs_hopper_flag_parses_and_upload_is_gone() -> Result<()> {
    assert!(
        Cli::try_parse_from(["scan", "fs", "--upload", "http://hopper:8081", "/tmp/a"]).is_err()
    );
    {
        let cli = Cli::try_parse_from(with_default_subcommand([
            "scan",
            "fs",
            "--hopper",
            "http://hopper:8081",
            "/tmp/a",
        ]))
        .context("parse should work")?;
        match run_of(cli.command).context("fs subcommand expected")? {
            Run::Path { paths, hopper, .. } => {
                assert_eq!(paths, vec![PathBuf::from("/tmp/a")]);
                assert_eq!(hopper.hopper.as_deref(), Some("http://hopper:8081"));
            }
            other => anyhow::bail!("unexpected command: {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn url_and_purl_accept_hopper_flag() -> Result<()> {
    let cli = Cli::try_parse_from([
        "scan",
        "url",
        "https://h/f.tgz",
        "--hopper",
        "http://x:8081",
    ])
    .context("parse should work")?;
    match run_of(cli.command).context("url subcommand expected")? {
        Run::Url { url, hopper } => {
            assert_eq!(url, "https://h/f.tgz");
            assert_eq!(hopper.hopper.as_deref(), Some("http://x:8081"));
        }
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    let cli = Cli::try_parse_from(["scan", "purl", "npm/left-pad", "--hopper", "http://x:8081"])
        .context("parse should work")?;
    match run_of(cli.command).context("purl subcommand expected")? {
        Run::Purl { hopper, .. } => {
            assert_eq!(hopper.hopper.as_deref(), Some("http://x:8081"));
        }
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

#[test]
fn fs_without_hopper_defaults_to_none() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand(["scan", "fs", "/tmp/a"]))
        .context("parse should work")?;
    match run_of(cli.command).context("fs subcommand expected")? {
        Run::Path { hopper, .. } => assert!(hopper.hopper.is_none()),
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

#[test]
fn path_subcommand_and_its_aliases_resolve() -> Result<()> {
    for name in ["path", "fs", "scan"] {
        let cli = Cli::try_parse_from(with_default_subcommand(["scan", name, "/tmp/a"]))
            .with_context(|| format!("parse of `{name}` should work"))?;
        match run_of(cli.command).with_context(|| format!("path expected via `{name}`"))? {
            Run::Path { paths, .. } => assert_eq!(paths, [PathBuf::from("/tmp/a")]),
            other => anyhow::bail!("unexpected command for `{name}`: {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn purl_subcommand_and_its_aliases_resolve() -> Result<()> {
    for gone in ["package", "pkgs"] {
        assert!(Cli::try_parse_from(["scan", gone, "pkg:npm/left-pad@1.3.0"]).is_err());
    }
    for name in ["purl", "pkg"] {
        let cli = Cli::try_parse_from(["scan", name, "pkg:npm/left-pad@1.3.0"])
            .with_context(|| format!("parse of `{name}` should work"))?;
        match run_of(cli.command).with_context(|| format!("purl expected via `{name}`"))? {
            Run::Purl { purl, .. } => assert_eq!(purl, "pkg:npm/left-pad@1.3.0"),
            other => anyhow::bail!("unexpected command for `{name}`: {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn serve_accepts_negative_max_rss_disable() -> Result<()> {
    let cli = Cli::try_parse_from([
        "scan",
        "serve",
        "--bind",
        "127.0.0.1:49999",
        "--max-rss-gb",
        "-1",
    ])
    .context("serve -1 should parse")?;
    match run_of(cli.command).context("serve subcommand expected")? {
        Run::Serve(args) => {
            assert_eq!(args.bind, Some("127.0.0.1:49999".parse::<SocketAddr>()?));
            assert_eq!(args.max_rss_gb, MaxRssPolicy::Disabled);
        }
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

#[test]
fn resolve_bind_precedence_and_validation() -> Result<()> {
    let explicit: SocketAddr = "127.0.0.1:9000".parse()?;
    // 1. Explicit --bind wins over PORT and SCAN_BIND.
    assert_eq!(
        resolve_bind(Some(explicit), Some("8080"), Some("0.0.0.0:49999"))?,
        explicit
    );
    // 2. PORT wins over SCAN_BIND and listens on 0.0.0.0:$PORT.
    assert_eq!(
        resolve_bind(None, Some("8080"), Some("0.0.0.0:49999"))?,
        "0.0.0.0:8080".parse::<SocketAddr>()?
    );
    // 3. SCAN_BIND applies when neither --bind nor PORT is set.
    assert_eq!(
        resolve_bind(None, None, Some("0.0.0.0:49999"))?,
        "0.0.0.0:49999".parse::<SocketAddr>()?
    );
    // 4. Default stays loopback on 49999.
    assert_eq!(
        resolve_bind(None, None, None)?,
        "127.0.0.1:49999".parse::<SocketAddr>()?
    );
    // Invalid values fail clearly.
    assert!(resolve_bind(None, Some("0"), None).is_err());
    assert!(resolve_bind(None, Some("not-a-port"), None).is_err());
    assert!(resolve_bind(None, None, Some("not-an-addr")).is_err());
    Ok(())
}

#[test]
fn max_rss_policy_classifies_cli_inputs() {
    assert_eq!(MaxRssPolicy::from_cli(-1), MaxRssPolicy::Disabled);
    assert_eq!(MaxRssPolicy::from_cli(i64::MIN), MaxRssPolicy::Disabled);
    assert_eq!(MaxRssPolicy::from_cli(0), MaxRssPolicy::Auto);
    assert_eq!(
        MaxRssPolicy::from_cli(7),
        MaxRssPolicy::Explicit(NonZeroU64::new(7).expect("non-zero"))
    );
}

#[test]
fn exact_fpr_and_presets_are_distinct() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand([
        "scan", "--fpr", "32767", "/tmp/a",
    ]))?;
    assert_eq!(cli.global.fpr, Some(32767));
    let cli = Cli::try_parse_from(with_default_subcommand(["scan", "-4", "/tmp/a"]))?;
    assert_eq!(cli.global.preset, Some(4));
    assert_eq!(scan::model::preset_fpr(4, 3000, scan::model::MAX_FPR), 1500);
    assert_eq!(scan::model::preset_fpr(0, 6000, scan::model::MAX_FPR), 188);
    assert_eq!(
        scan::model::preset_fpr(9, 6000, scan::model::MAX_FPR),
        32767
    );
    for args in [
        vec!["scan", "--fpr", "32768", "/tmp/a"],
        vec!["scan", "--level", "4", "/tmp/a"],
        vec!["scan", "-l", "4", "/tmp/a"],
        vec!["scan", "-4", "--fpr", "0", "/tmp/a"],
        vec!["scan", "-4", "-5", "/tmp/a"],
    ] {
        assert!(Cli::try_parse_from(with_default_subcommand(args)).is_err());
    }
    Ok(())
}

#[test]
fn gzip_long_aliases_are_not_accepted() {
    assert!(Cli::try_parse_from(with_default_subcommand(["scan", "--fast", "/tmp/a"])).is_err());
    assert!(Cli::try_parse_from(with_default_subcommand(["scan", "--best", "/tmp/a"])).is_err());
}

#[test]
fn archive_password_flag_is_repeatable_and_global() -> Result<()> {
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "path",
        "/tmp/a",
        "--zip-password",
        "one",
        "--zip-password=two",
    ]))?;

    assert_eq!(cli.global.zip_passwords, ["one", "two"]);
    Ok(())
}

#[test]
fn concurrency_flags_reject_zero() {
    assert!(Cli::try_parse_from(["atomscan", "serve", "--workers", "0"]).is_err());
}

/// The LLM environment as a test wants it: token files under `home`'s
/// `.tok`, or none, and no `SCAN_LLM*` variables — whatever the process
/// running the tests has set.
fn llm_env(home: Option<&std::path::Path>) -> LlmEnv {
    LlmEnv {
        token_dir: home.map(|h| h.join(".tok")),
        ..LlmEnv::default()
    }
}

#[test]
fn openrouter_alias_requires_key_and_defaults_model() -> Result<()> {
    let empty_home = tempfile::tempdir()?;
    let env = llm_env(Some(empty_home.path()));
    let missing_key = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "openrouter",
        "--llm-model",
        "qwen/qwen3.8-27b",
        "/tmp/a",
    ]))?;
    let err = missing_key
        .global
        .interpret_config_with(&env)
        .expect_err("openrouter without a key must fail");
    assert!(
        err.to_string().contains("~/.tok/openrouter"),
        "unexpected error: {err}"
    );

    let keyed = LlmEnv {
        key: Some("sk-test".into()),
        ..env
    };
    let missing_model = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "openrouter",
        "/tmp/a",
    ]))?;
    let cfg = missing_model
        .global
        .interpret_config_with(&keyed)?
        .context("openrouter without a pinned model should default to auto")?;
    assert_eq!(cfg.model, scan::interpret::OPENROUTER_DEFAULT_MODEL);

    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "openrouter",
        "--llm-model",
        "qwen/qwen3.8-27b",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&keyed)?
        .context("openrouter with model+key should enable interpret")?;
    assert_eq!(cfg.base_url, scan::interpret::OPENROUTER_BASE_URL);
    assert_eq!(cfg.model, "qwen/qwen3.8-27b");
    assert_eq!(cfg.api_key.as_deref(), Some("sk-test"));
    Ok(())
}

#[test]
fn llm_flags_are_global_on_serve() -> Result<()> {
    let env = LlmEnv {
        key: Some("sk-test".into()),
        ..llm_env(None)
    };
    let serve = Cli::try_parse_from([
        "atomscan",
        "--llm",
        "openrouter",
        "--llm-model",
        "qwen/qwen3.8-27b",
        "serve",
    ])?;
    assert_eq!(serve.global.llm.as_deref(), Some("openrouter"));
    let cfg = serve
        .global
        .interpret_config_with(&env)?
        .context("serve inherits --llm")?;
    assert_eq!(cfg.base_url, scan::interpret::OPENROUTER_BASE_URL);
    Ok(())
}

/// `~/.tok/llm` authenticates *our* endpoint. Handing it to OpenRouter
/// would send a live credential to a third party, and arrive there as an
/// ordinary 401 that says nothing about what leaked.
#[test]
fn the_vllm_token_is_never_sent_to_openrouter() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tok = dir.path().join(".tok");
    std::fs::create_dir(&tok)?;
    std::fs::write(tok.join("llm"), "sk-vllm\n")?;
    let env = llm_env(Some(dir.path()));
    // Alone, OpenRouter without its own key is the same hard error it
    // has always been — not a silent borrow of the vLLM token.
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "openrouter",
        "--llm-model",
        "qwen/qwen3.8-27b",
        "/tmp/a",
    ]))?;
    let err = cli
        .global
        .interpret_config_with(&env)
        .expect_err("~/.tok/llm must not satisfy OpenRouter");
    assert!(err.to_string().contains("~/.tok/openrouter"), "{err}");
    Ok(())
}

#[test]
fn llm_failover_chain_resolves_each_endpoint_separately() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tok = dir.path().join(".tok");
    std::fs::create_dir(&tok)?;
    std::fs::write(tok.join("llm"), "sk-vllm\n")?;
    std::fs::write(tok.join("openrouter"), "sk-openrouter\n")?;
    let env = llm_env(Some(dir.path()));
    // A self-hosted endpoint in front of OpenRouter. Both models pinned so the test
    // resolves without touching the network.
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "https://llm.example/v1,openrouter",
        "--llm-model",
        "Qwen/Qwen3.8-27B,qwen/qwen3.8-27b",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("chain should resolve")?;
    assert_eq!(cfg.base_url, "https://llm.example/v1");
    assert_eq!(cfg.model, "Qwen/Qwen3.8-27B");
    // Each endpoint takes its own token file: the vLLM key must not be
    // sent to OpenRouter, nor the reverse.
    assert_eq!(cfg.api_key.as_deref(), Some("sk-vllm"));
    assert_eq!(cfg.fallbacks.len(), 1);
    assert_eq!(
        cfg.fallbacks[0].base_url,
        scan::interpret::OPENROUTER_BASE_URL
    );
    assert_eq!(cfg.fallbacks[0].model, "qwen/qwen3.8-27b");
    assert_eq!(cfg.fallbacks[0].api_key.as_deref(), Some("sk-openrouter"));
    Ok(())
}

/// A fallback that cannot be used is dropped, not fatal: the primary is
/// what the scan actually needs.
#[test]
fn an_unusable_fallback_is_dropped_but_the_primary_stands() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tok = dir.path().join(".tok");
    std::fs::create_dir(&tok)?;
    std::fs::write(tok.join("llm"), "sk-vllm\n")?;
    let env = llm_env(Some(dir.path()));
    // No ~/.tok/openrouter, so the OpenRouter slot cannot be called
    // (its model would default to `openrouter/auto`, but the missing
    // key still drops it); the same config with OpenRouter *alone* is
    // a hard error (see openrouter_alias_requires_key_and_defaults_model).
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "https://llm.example/v1,openrouter",
        "--llm-model",
        "Qwen/Qwen3.8-27B",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("primary should stand")?;
    assert_eq!(cfg.base_url, "https://llm.example/v1");
    assert!(
        cfg.fallbacks.is_empty(),
        "an OpenRouter slot with no key must not be kept: {:?}",
        cfg.fallbacks
    );
    Ok(())
}

/// ...but losing every endpoint is fatal, and says why for each.
#[test]
fn a_chain_with_no_usable_endpoint_is_an_error() -> Result<()> {
    let empty_home = tempfile::tempdir()?;
    let env = llm_env(Some(empty_home.path()));
    // Port 1 refuses immediately, so discovery fails without a wait;
    // the OpenRouter slot has neither key nor model.
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "http://127.0.0.1:1/v1,openrouter",
        "/tmp/a",
    ]))?;
    let err = cli
        .global
        .interpret_config_with(&env)
        .expect_err("no endpoint is usable here");
    let text = err.to_string();
    assert!(text.contains("no usable LLM endpoint"), "{text}");
    assert!(text.contains("127.0.0.1:1"), "{text}");
    assert!(text.contains("OpenRouter"), "{text}");
    Ok(())
}

#[test]
fn llm_key_falls_back_to_tok_llm_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tok = dir.path().join(".tok");
    std::fs::create_dir(&tok)?;
    std::fs::write(tok.join("llm"), "sk-vllm-file\n")?;
    let env = llm_env(Some(dir.path()));
    // A pinned model keeps this off the network: an unpinned one would
    // probe the endpoint for its catalog.
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "http://interpret:8000/v1",
        "--llm-model",
        "Qwen/Qwen3.8-27B",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("~/.tok/llm should supply the key")?;
    assert_eq!(cfg.api_key.as_deref(), Some("sk-vllm-file"));

    // `SCAN_LLM_KEY` still wins over the file.
    let keyed = LlmEnv {
        key: Some("sk-env".into()),
        ..env
    };
    let cfg = cli
        .global
        .interpret_config_with(&keyed)?
        .context("explicit key")?;
    assert_eq!(cfg.api_key.as_deref(), Some("sk-env"));
    Ok(())
}

#[test]
fn openrouter_prefers_its_own_tok_file_over_tok_llm() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tok = dir.path().join(".tok");
    std::fs::create_dir(&tok)?;
    std::fs::write(tok.join("llm"), "sk-vllm-file\n")?;
    std::fs::write(tok.join("openrouter"), "sk-openrouter-file\n")?;
    let env = llm_env(Some(dir.path()));
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "openrouter",
        "--llm-model",
        "qwen/qwen3.8-27b",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("openrouter key")?;
    assert_eq!(cfg.api_key.as_deref(), Some("sk-openrouter-file"));
    Ok(())
}

#[test]
fn no_tok_llm_file_leaves_the_endpoint_unauthenticated() -> Result<()> {
    let empty_home = tempfile::tempdir()?;
    let env = llm_env(Some(empty_home.path()));
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "http://interpret:8000/v1",
        "--llm-model",
        "Qwen/Qwen3.8-27B",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("local target")?;
    assert_eq!(cfg.api_key, None);
    Ok(())
}

#[test]
fn openrouter_key_falls_back_to_tok_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tok = dir.path().join(".tok");
    std::fs::create_dir(&tok)?;
    std::fs::write(tok.join("openrouter"), "sk-from-file\n")?;
    let env = llm_env(Some(dir.path()));
    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--llm",
        "openrouter",
        "--llm-model",
        "qwen/qwen3.8-27b",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("tok file should supply key")?;
    assert_eq!(cfg.api_key.as_deref(), Some("sk-from-file"));
    Ok(())
}

/// An LLM endpoint that is down must not exit as a hostile verdict would.
#[test]
fn an_unusable_llm_endpoint_exits_as_unavailable() -> Result<()> {
    // Bound and dropped, so nothing listens on it.
    let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let dead = format!("--llm=http://{addr}/v1");
    let chain = format!("--llm=http://{addr}/v1,claude");
    for args in [[dead.as_str()], [chain.as_str()], ["--llm=claude"]] {
        let err = resolve_llm(&args, &llm_env(None)).expect_err("no endpoint can be used");
        assert_eq!(
            super::exit_code(Err(err.context("starting the scan")), false),
            std::process::ExitCode::from(super::EX_UNAVAILABLE),
            "{args:?}"
        );
    }
    // A flag that names no endpoint is a mistake in the command, not an outage.
    let typo = resolve_llm(&["--llm=cluade"], &llm_env(None)).expect_err("unknown name");
    assert_eq!(
        super::exit_code(Err(typo), false),
        std::process::ExitCode::FAILURE
    );
    Ok(())
}

/// Resolve `args` to `(base_url, model, key)` for each endpoint of the chain.
fn resolve_llm(args: &[&str], env: &LlmEnv) -> Result<Vec<(String, String, Option<String>)>> {
    let argv = ["atomscan"].iter().chain(args).chain(&["/tmp/a"]).copied();
    let cfg = Cli::try_parse_from(with_default_subcommand(argv))?
        .global
        .interpret_config_with(env)?
        .context("the LLM pass is on")?;
    Ok(std::iter::once((cfg.base_url, cfg.model, cfg.api_key))
        .chain(
            cfg.fallbacks
                .into_iter()
                .map(|e| (e.base_url, e.model, e.api_key)),
        )
        .collect())
}

fn models(resolved: Vec<(String, String, Option<String>)>) -> Vec<String> {
    resolved.into_iter().map(|(_, model, _)| model).collect()
}

/// A home whose `.tok` holds a key for every hosted service.
fn vendor_home() -> Result<tempfile::TempDir> {
    let home = tempfile::tempdir()?;
    let tok = home.path().join(".tok");
    std::fs::create_dir(&tok)?;
    for name in ["claude", "gemini", "openai", "openrouter"] {
        std::fs::write(tok.join(name), format!("{name}-key\n"))?;
    }
    Ok(home)
}

#[test]
fn vendor_names_need_only_a_key() -> Result<()> {
    let home = vendor_home()?;
    // Claude's default is its newest Haiku, which only Anthropic can name, so
    // a version is given here to stay off the network.
    let resolved = resolve_llm(
        &["--llm=claude:haiku-5.5,gemini,openai,openrouter"],
        &llm_env(Some(home.path())),
    )?;
    let expected = [
        (
            "https://api.anthropic.com/v1",
            "claude-haiku-5-5",
            "claude-key",
        ),
        (
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "gemini-flash-lite-latest",
            "gemini-key",
        ),
        ("https://api.openai.com/v1", "gpt-6-luna", "openai-key"),
        (
            "https://openrouter.ai/api/v1",
            "openrouter/auto",
            "openrouter-key",
        ),
    ]
    .map(|(url, model, key)| (url.to_owned(), model.to_owned(), Some(key.to_owned())));
    assert_eq!(resolved, expected);
    Ok(())
}

#[test]
fn a_missing_vendor_key_says_where_to_put_one() {
    let err = resolve_llm(&["--llm=claude"], &llm_env(None))
        .expect_err("no key")
        .to_string();
    assert!(err.contains("Claude requires a key"), "{err}");
    assert!(err.contains("SCAN_LLM_KEY or ~/.tok/claude"), "{err}");
}

/// `SCAN_LLM_KEY` is for the first endpoint's provider; every other link of
/// the chain uses its own key or none.
#[test]
fn an_explicit_key_stays_with_the_first_provider() -> Result<()> {
    let home = vendor_home()?;
    let env = LlmEnv {
        key: Some("explicit".into()),
        ..llm_env(Some(home.path()))
    };
    let resolved = resolve_llm(&["--llm=claude:opus-5.6,openai"], &env)?;
    assert_eq!(resolved[0].2.as_deref(), Some("explicit"));
    assert_eq!(resolved[1].2.as_deref(), Some("openai-key"));
    // A lookalike host is not the vendor, and does not get its key.
    let resolved = resolve_llm(
        &[
            "--llm=https://api.anthropic.com.example/v1",
            "--llm-model=m",
        ],
        &llm_env(Some(home.path())),
    )?;
    assert_eq!(resolved[0].2, None);
    Ok(())
}

#[test]
fn inline_models_and_efforts_resolve() -> Result<()> {
    let home = vendor_home()?;
    let env = llm_env(Some(home.path()));
    for (target, model) in [
        ("claude:opus-5.5", "claude-opus-5-5"),
        ("claude:claude-opus-5-5@high", "claude-opus-5-5@high"),
        ("openai@low", "gpt-6-luna@low"),
        ("openrouter:qwen/qwen3:free", "qwen/qwen3:free"),
    ] {
        assert_eq!(
            models(resolve_llm(&["--llm", target], &env)?),
            [model],
            "{target}"
        );
    }
    // A base URL takes both through --llm-model.
    assert_eq!(
        models(resolve_llm(
            &["--llm=http://host/v1", "--llm-model=qwen@high"],
            &env
        )?),
        ["qwen@high"]
    );
    Ok(())
}

#[test]
fn the_more_specific_model_wins() -> Result<()> {
    let home = vendor_home()?;
    let env = LlmEnv {
        target: Some("claude:opus-5.6".into()),
        model: Some("Qwen/Qwen3.8-27B".into()),
        ..llm_env(Some(home.path()))
    };
    // Written into SCAN_LLM, it beats SCAN_LLM_MODEL; the flag beats both.
    assert_eq!(models(resolve_llm(&[], &env)?), ["claude-opus-5-6"]);
    assert_eq!(
        models(resolve_llm(&["--llm-model=sonnet-5.6"], &env)?),
        ["claude-sonnet-5-6"]
    );
    // A host's SCAN_LLM_MODEL is for its own server, not for a vendor picked
    // on the command line.
    assert_eq!(
        models(resolve_llm(&["--llm=openai"], &env)?),
        ["gpt-6-luna"]
    );
    assert_eq!(
        models(resolve_llm(&["--llm=http://host/v1"], &env)?),
        ["Qwen/Qwen3.8-27B"]
    );
    Ok(())
}

#[test]
fn ambiguous_or_misspelled_llm_flags_are_refused() -> Result<()> {
    let home = vendor_home()?;
    let env = llm_env(Some(home.path()));
    for (args, expected) in [
        (&["--llm=cluade"][..], "unknown LLM \"cluade\""),
        (&["--llm=localhost:8000/v1"], "base URL such as"),
        (&["--llm=claude:"], "names no model"),
        (&["--llm=claude:opus@5.5"], "as in opus-5.5"),
        (&["--llm=openai@hihg"], "unknown effort \"hihg\""),
        (&["--llm=claude:opus", "--llm-model=sonnet"], "not both"),
        (
            &["--llm=claude,openai", "--llm-model=opus"],
            "name one for each",
        ),
    ] {
        let err = resolve_llm(args, &env).expect_err("must be refused");
        assert!(format!("{err:#}").contains(expected), "{args:?}: {err:#}");
    }
    Ok(())
}

/// `--local` turns off Atomdrift OpenHash while still honoring both
/// `--llm` and `SCAN_LLM`; `--offline` disables the LLM unconditionally.
#[test]
fn local_honors_llm_flag_and_env() -> Result<()> {
    let empty_home = tempfile::tempdir()?;
    let env = llm_env(Some(empty_home.path()));

    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--local",
        "--llm",
        "http://10.9.8.149:8000/v1",
        "--llm-model",
        "Qwen/Qwen3.8-27B",
        "/tmp/a",
    ]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env)?
        .context("explicit --llm should still resolve under --local")?;
    assert_eq!(cfg.base_url, "http://10.9.8.149:8000/v1");
    assert_eq!(cfg.model, "Qwen/Qwen3.8-27B");

    let env_remote = LlmEnv {
        target: Some("http://10.9.8.149:8000/v1".into()),
        model: Some("Qwen/Qwen3.8-27B".into()),
        ..llm_env(Some(empty_home.path()))
    };
    let cli = Cli::try_parse_from(with_default_subcommand(["atomscan", "--local", "/tmp/a"]))?;
    let cfg = cli
        .global
        .interpret_config_with(&env_remote)?
        .context("SCAN_LLM should still resolve under --local")?;
    assert_eq!(cfg.base_url, "http://10.9.8.149:8000/v1");
    assert_eq!(cfg.model, "Qwen/Qwen3.8-27B");

    let cli = Cli::try_parse_from(with_default_subcommand([
        "atomscan",
        "--offline",
        "--llm",
        "http://10.9.8.149:8000/v1",
        "--llm-model",
        "Qwen/Qwen3.8-27B",
        "/tmp/a",
    ]))?;
    assert!(
        cli.global.interpret_config_with(&env)?.is_none(),
        "--offline must disable --llm"
    );

    let cli = Cli::try_parse_from(with_default_subcommand(["atomscan", "--offline", "/tmp/a"]))?;
    assert!(
        cli.global.interpret_config_with(&env_remote)?.is_none(),
        "--offline must disable SCAN_LLM"
    );
    Ok(())
}

/// A flag's value is not a path: the shorthand inserts `fs` only when an
/// operand clap would actually see is present, and leaves a named subcommand
/// alone even when a value-taking flag comes first.
#[test]
fn the_shorthand_skips_flag_values() -> Result<()> {
    let rewrites = |args: &[&str]| {
        let rewritten = with_default_subcommand(args.iter().copied());
        rewritten.get(1).is_some_and(|arg| arg == "fs") && rewritten.len() == args.len() + 1
    };
    assert!(!rewrites(&["scan", "--format", "json"]), "no path to scan");
    assert!(
        !rewrites(&["scan", "--fpr", "25"]),
        "a short flag's value is no path"
    );
    assert!(!rewrites(&["scan", "--format", "json", "serve"]));
    assert!(rewrites(&["scan", "--format=json", "/tmp/a"]));
    assert!(rewrites(&["scan", "-l25", "/tmp/a"]));
    assert!(
        rewrites(&["scan", "--", "serve"]),
        "after `--` it is a path"
    );
    assert!(!rewrites(&["scan", "--"]));

    let cli = Cli::try_parse_from(with_default_subcommand([
        "scan", "--format", "json", "/tmp/a",
    ]))
    .context("a path after a flag value should parse")?;
    assert_eq!(cli.global.format, OutputFormat::Json);
    match run_of(cli.command).context("a subcommand")? {
        Run::Path { paths, .. } => assert_eq!(paths, vec![PathBuf::from("/tmp/a")]),
        other => anyhow::bail!("unexpected command: {other:?}"),
    }
    Ok(())
}

/// Something new stands however the run went. Short of that, a run that missed
/// something has no answer, and never one that lets a release pass.
#[test]
fn a_comparison_that_missed_something_cannot_pass_a_release() {
    use scan::drift::Standing::{
        Clean, KnownDualUse, KnownHostile, NewDualUse, NewHostile, NewSuspicious,
    };
    let status = |standing, degraded, errors, undrifted| {
        super::drift_status(
            &scan::ScanSummary {
                standing,
                errors,
                undrifted,
                ..scan::ScanSummary::default()
            },
            degraded,
        )
    };
    for standing in [NewHostile, NewSuspicious, NewDualUse] {
        for degraded in [false, true] {
            assert_eq!(status(standing, degraded, 1, Some(69)), standing.code());
        }
    }
    for standing in [Clean, KnownDualUse, KnownHostile] {
        assert_eq!(status(standing, false, 0, None), standing.code());
        assert_eq!(status(standing, true, 1, Some(69)), 70);
        assert_eq!(status(standing, false, 1, Some(69)), 66);
        assert_eq!(status(standing, false, 0, Some(69)), 69);
    }
}

/// The new statuses belong to `drift` and `--drift`; a plain scan keeps its own.
#[test]
fn only_a_comparison_exits_as_one() -> Result<()> {
    let compares = |args: &[&str]| anyhow::Ok(Cli::try_parse_from(args)?.compares());
    assert!(compares(&["scan", "drift", "npm/a@1.0.0"])?);
    assert!(compares(&["scan", "--drift", "purl", "npm/a@1.0.0"])?);
    assert!(compares(&["scan", "--drift=slow", "path", "a"])?);
    assert!(!compares(&["scan", "--drift=off", "purl", "npm/a@1.0.0"])?);
    assert!(!compares(&["scan", "purl", "npm/a@1.0.0"])?);
    assert!(!compares(&["scan", "--drift", "version"])?);

    let hostile = scan::ScanSummary {
        hostile: 1,
        errors: 1,
        ..scan::ScanSummary::default()
    };
    assert_eq!(super::scan_status(&hostile, true), 1);
    let suspicious = scan::ScanSummary {
        dual_use: 1,
        ..scan::ScanSummary::default()
    };
    assert_eq!(super::scan_status(&suspicious, true), 4);
    assert_eq!(super::scan_status(&suspicious, false), 2);
    Ok(())
}
