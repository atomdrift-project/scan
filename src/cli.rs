//! The command-line flags every Atomdrift Scan front-end shares.
//!
//! [`GlobalArgs`] holds the `global = true` options of the `atomscan` binary —
//! the LLM, follow, display and model-refresh knobs that apply
//! to every subcommand. It lives in the library, not in `src/main.rs`, so a
//! second binary that re-exposes `serve` can `#[command(flatten)]` the
//! same declarations instead of restating them. Restating them is how two
//! front-ends silently acquire different defaults; there is exactly one copy of
//! each flag, here.
//!
//! Adding a flag here adds it to every binary that flattens this struct, and
//! renaming one is a user-visible change to all of them.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use crate::OutputFormat;
use crate::interpret::Provider;

/// Warn threshold for a single slow cleave rule (ms); was the `--slow-rule-ms`
/// flag, now a fixed advisory default. Shared, so every binary running this
/// analysis stack warns at the same point rather than each picking a number.
pub const DEFAULT_SLOW_RULE_MS: u64 = 4000;

/// What a run does about its rules and models before it starts: the
/// `-u`/`--update` and `--no-update` flags, settled into one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    /// `--no-update`: run on whatever is on disk. Wins over `--update`.
    Skip,
    /// The default: refresh when the local copy is out of date.
    IfStale,
    /// `-u`/`--update`: re-fetch even when the local copy looks current.
    Force,
}

/// What `--llm` resolution reads from outside the command line: the
/// `SCAN_LLM*` variables and the `~/.tok` token files.
///
/// Gathered in one place so resolution itself never touches the process
/// environment — tests hand it their own.
#[derive(Debug, Default, Clone)]
pub struct LlmEnv {
    /// `SCAN_LLM`: the endpoint list, when `--llm` is absent.
    pub target: Option<String>,
    /// `SCAN_LLM_MODEL`.
    pub model: Option<String>,
    /// `SCAN_LLM_KEY`.
    pub key: Option<String>,
    /// Response deadline from `SCAN_LLM_TIMEOUT_SECS`, where zero disables it.
    pub timeout_secs: Option<u64>,
    /// `SCAN_LLM_CONCURRENCY`: in-flight cap; `None` scales with the host.
    pub concurrency: Option<NonZeroUsize>,
    /// `SCAN_LLM_BACKGROUND_CONCURRENCY`: in-flight calls background work may
    /// hold; `None` takes a quarter of the cap.
    pub background_concurrency: Option<NonZeroUsize>,
    /// `SCAN_LLM_SYSTEM_PROMPT_FILE`: a grading prompt to use in place of the
    /// built-in one, for a prompt-tuning A/B.
    pub system_prompt_file: Option<PathBuf>,
    /// `~/.tok`, holding one token file per provider
    /// (see [`Provider::token_file`]).
    pub token_dir: Option<PathBuf>,
}

impl LlmEnv {
    /// Read the process environment.
    ///
    /// # Errors
    ///
    /// Returns an error when a numeric LLM variable is invalid.
    pub fn from_process() -> Result<Self> {
        use crate::env;
        // 0 keeps its old meaning: the default.
        let count = |var: env::Var| -> Result<Option<NonZeroUsize>> {
            env::text(var)
                .map(|raw| {
                    raw.trim()
                        .parse()
                        .with_context(|| format!("{}={raw:?}", var.name))
                })
                .transpose()
                .map(|n| n.and_then(NonZeroUsize::new))
        };
        Ok(Self {
            target: env::text(env::SCAN_LLM),
            model: env::text(env::SCAN_LLM_MODEL),
            key: env::text(env::SCAN_LLM_KEY),
            timeout_secs: env::text(env::SCAN_LLM_TIMEOUT_SECS)
                .map(|raw| raw.trim().parse().context("invalid SCAN_LLM_TIMEOUT_SECS"))
                .transpose()?,
            concurrency: count(env::SCAN_LLM_CONCURRENCY)?,
            background_concurrency: count(env::SCAN_LLM_BACKGROUND_CONCURRENCY)?,
            system_prompt_file: env::path(env::SCAN_LLM_SYSTEM_PROMPT_FILE),
            token_dir: crate::interpret::tok_dir(),
        })
    }
}

/// The model bundle a run analyzes with: `dir` when the operator named one,
/// otherwise the installed bundle (fetched on first use).
///
/// # Errors
///
/// Returns an error when no bundle is named and none can be installed.
pub fn resolve_model_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    match dir {
        Some(dir) => Ok(dir),
        None => crate::models_repo::ensure_model_dir().context("failed to resolve model directory"),
    }
}

/// The operating point a run classifies at. (The envelope's `ml.lvl` is not
/// this: it is the lowest level at which the sample fires, whatever this is.)
///
/// In priority order: the explicit `-l/--level`, the bundle's own
/// `default_severity_level` (so a bundle calibrated at L50 deploys at L50 with
/// no rebuild), then [`crate::model::DEFAULT_SEVERITY_LEVEL`]. Manual
/// probability cutoffs (a library caller's [`crate::model::Thresholds`])
/// bypass the level grid entirely, so there is no level to report then and
/// the answer is `None`.
#[must_use]
pub fn operating_level(
    level: Option<u16>,
    manual_thresholds: bool,
    model_dir: &Path,
) -> Option<u16> {
    if manual_thresholds {
        return None;
    }
    Some(
        level
            .or_else(|| crate::model::model_default_level(model_dir))
            .unwrap_or(crate::model::DEFAULT_SEVERITY_LEVEL),
    )
}

/// Resolve a supplied policy against the same bundle that supplies the default.
#[must_use]
pub fn selected_fpr(fpr: Option<u16>, preset: Option<u8>, model_dir: &Path) -> Option<u16> {
    fpr.or_else(|| {
        preset.map(|n| {
            crate::model::model_preset_fpr(model_dir, n).unwrap_or_else(|| {
                crate::model::preset_fpr(
                    n,
                    crate::model::DEFAULT_SEVERITY_LEVEL,
                    crate::model::MAX_FPR,
                )
            })
        })
    })
}

/// One link of an `--llm` chain, with its key and model, or why it cannot be
/// used.
///
/// `explicit_key` is `SCAN_LLM_KEY`, with the provider it belongs to. Failing
/// that, a provider's key comes from its own file under `~/.tok`, and nowhere
/// else: one host's credential never travels to another.
/// Absent a key, a hosted service is unusable, and any other endpoint is asked
/// unauthenticated, which is right for one that wants no key.
///
/// Settling the model may take a network call (see
/// [`resolve_model`](crate::interpret::resolve_model)): a guessed name would
/// surface as an opaque server error mid-scan instead of here.
fn resolve_endpoint(
    base_url: String,
    model: Option<&str>,
    explicit_key: Option<(&str, Provider)>,
    env: &LlmEnv,
) -> std::result::Result<crate::interpret::LlmEndpoint, String> {
    let provider = Provider::of(&base_url);
    let api_key = explicit_key
        .filter(|&(_, owner)| owner == provider)
        .map(|(key, _)| key.to_owned())
        .or_else(|| {
            let file = env.token_dir.as_ref()?.join(provider.token_file());
            crate::interpret::read_token_file(&file)
        });
    if api_key.is_some()
        && reqwest::Url::parse(&base_url).is_ok_and(|url| crate::hopper::is_cleartext(&url))
    {
        tracing::warn!(
            llm = %base_url,
            "the LLM key is sent to this address in cleartext; use https unless the network itself is encrypted"
        );
    }
    if provider != Provider::Compatible && api_key.is_none() {
        return Err(format!(
            "{base_url}: {} requires a key: {}",
            provider.label(),
            provider.key_sources()
        ));
    }
    // The error says which of the several ways this can fail it was — an
    // unreachable host, a 404 from a base URL missing its /v1, a rejected key
    // and an endpoint serving nothing all need different fixes, and only
    // naming a model is common to all of them.
    let model =
        crate::interpret::resolve_model(&base_url, api_key.as_deref(), model).map_err(|e| {
            format!(
                "no LLM model available from {base_url}: {e}. Fix the endpoint, \
                 or name a model with --llm-model (env: SCAN_LLM_MODEL)"
            )
        })?;
    Ok(crate::interpret::LlmEndpoint {
        base_url,
        model,
        api_key,
    })
}

/// No endpoint the run was given for its LLM pass can be used: it is down,
/// refuses the key, or serves no model. A type of its own so that the process
/// can exit with a status no verdict uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmUnavailable(String);

impl std::fmt::Display for LlmUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LlmUnavailable {}

/// Resolve an `--llm` chain to the endpoints, models and keys to call.
///
/// `llm` and `llm_model` are the command line's values and win over `env`'s.
/// This is the one resolver: `atomscan` and postdoc reach it through
/// [`GlobalArgs`], isomer directly. `None` when no target is named.
///
/// Each endpoint in a failover chain resolves on its own, which may mean
/// asking it what model it serves. One
/// endpoint must work; the rest are a cushion. So a problem is fatal when
/// it is the only endpoint — a misconfigured `--llm` must not be silent —
/// and a warning when others remain.
///
/// # Errors
///
/// Returns an error when `--llm` does not parse or names no endpoint, when
/// its models are named twice or cannot be matched to its endpoints, when
/// the only endpoint requested is unusable (a hosted service with no key,
/// or one whose model can be neither pinned nor discovered), or when every
/// endpoint in a failover chain was dropped for those reasons.
pub fn resolve_llm(
    llm: Option<&str>,
    llm_model: Option<&str>,
    env: &LlmEnv,
) -> Result<Option<crate::interpret::InterpretConfig>> {
    // The flag wins over the environment, and an empty value means unset.
    fn flag_or<'a>(flag: Option<&'a str>, env: Option<&'a str>) -> Option<&'a str> {
        flag.or(env).filter(|s| !s.is_empty())
    }
    // `--llm [TARGET]` / SCAN_LLM (the bare flag defaults TARGET to `local`)
    // turns the pass on; a comma-separated target is a failover chain,
    // tried in order.
    let Some(target) = flag_or(llm, env.target.as_deref()) else {
        return Ok(None);
    };
    let targets = crate::interpret::llm_targets(target).context("--llm (env: SCAN_LLM)")?;
    if targets.is_empty() {
        anyhow::bail!("--llm (env: SCAN_LLM) names no endpoint");
    }
    let models = models_for(llm, llm_model, &targets, env.model.as_deref())?;
    // `SCAN_LLM_KEY` is the operator naming one credential, for the kind
    // of endpoint named first: it never goes to another provider, whichever
    // the chain falls back to.
    let explicit_key = env
        .key
        .as_deref()
        .filter(|s| !s.is_empty())
        .zip(targets.first().map(|t| Provider::of(&t.base_url)));
    let single = targets.len() == 1;
    let mut resolved = Vec::with_capacity(targets.len());
    let mut skipped: Vec<String> = Vec::new();
    for (target, model) in targets.into_iter().zip(models) {
        match resolve_endpoint(target.base_url, model.as_deref(), explicit_key, env) {
            Ok(endpoint) => resolved.push(endpoint),
            Err(why) if single => return Err(LlmUnavailable(why).into()),
            Err(why) => {
                tracing::warn!(reason = %why, "LLM endpoint unusable, dropped from the failover chain");
                skipped.push(why);
            }
        }
    }
    let mut resolved = resolved.into_iter();
    let primary = resolved.next().ok_or_else(|| {
        LlmUnavailable(format!(
            "no usable LLM endpoint:\n  {}",
            skipped.join("\n  ")
        ))
    })?;
    Ok(Some(crate::interpret::InterpretConfig {
        base_url: primary.base_url,
        model: primary.model,
        api_key: primary.api_key,
        // The admission gate is not a flag: ML admits anything it placed
        // on the level grid, and the probability floor sits at its
        // measured default.
        min_level: None,
        min_prob: crate::interpret::DEFAULT_LLM_MIN_PROB,
        timeout: std::time::Duration::from_secs(
            env.timeout_secs
                .unwrap_or(crate::interpret::DEFAULT_TIMEOUT_SECS),
        ),
        // `SCAN_LLM_CONCURRENCY` overrides the in-flight cap; the default
        // scales with the box (see `interpret::default_max_concurrency`).
        max_concurrency: env
            .concurrency
            .unwrap_or_else(crate::interpret::default_max_concurrency),
        background_concurrency: env.background_concurrency,
        system_prompt: match &env.system_prompt_file {
            Some(path) => crate::interpret::read_system_prompt(path)?,
            None => crate::interpret::SYSTEM_PROMPT.into(),
        },
        fallbacks: resolved.collect(),
    }))
}

/// The `MODEL[@EFFORT]` named for each of `targets`, if one was.
///
/// The command line wins over the environment, and a model written into the
/// target wins over `SCAN_LLM_MODEL`. That variable goes with `SCAN_LLM`, so
/// it says nothing about a vendor picked on the command line: a host set up
/// for its own server can still be told `--llm=claude`.
fn models_for(
    llm: Option<&str>,
    llm_model: Option<&str>,
    targets: &[crate::interpret::LlmTarget],
    env_model: Option<&str>,
) -> Result<Vec<Option<String>>> {
    let flag = llm_model.filter(|m| !m.trim().is_empty());
    if flag.is_some() && llm.is_some() && targets.iter().any(|t| t.model.is_some()) {
        anyhow::bail!("name the model in --llm or in --llm-model, not both");
    }
    let raw = match (flag, llm_model) {
        (None, None) => env_model,
        _ => flag,
    };
    let listed = crate::interpret::llm_models(raw, targets.len());
    let one_for_all = raw.is_some_and(|m| !m.contains(','));
    let mut models = Vec::with_capacity(targets.len());
    for (target, listed) in targets.iter().zip(listed) {
        let provider = Provider::of(&target.base_url);
        let inline = target.model.clone();
        let model = if flag.is_some() {
            listed.or(inline)
        } else if provider.is_vendor() && llm.is_some() {
            inline
        } else {
            inline.or(listed)
        };
        if let Some(model) = &model {
            crate::interpret::check_model(provider, model)?;
            // A vendor serves only its own models, so one name cannot suit
            // it and somebody else too.
            if one_for_all
                && provider.is_vendor()
                && raw == Some(model.as_str())
                && targets
                    .iter()
                    .any(|t| Provider::of(&t.base_url) != provider)
            {
                anyhow::bail!(
                    "{model:?} cannot be the model for every endpoint in the --llm list; \
                     name one for each, as in --llm=claude:opus,openai"
                );
            }
        }
        models.push(model);
    }
    Ok(models)
}

/// Classification values accepted by `--show`.
//
// clap's `ValueEnum` derive turns a variant doc comment into that value's help
// text, which would switch `--show`'s `[possible values: ...]` line into a
// multi-line list.
#[expect(
    missing_docs,
    reason = "variant docs would change `--show` help output"
)]
#[derive(Debug, Clone, clap::ValueEnum)]
pub enum Show {
    Hostile,
    #[value(name = "sus", alias = "suspicious")]
    Sus,
    Benign,
    All,
}

/// Every `global = true` flag of the `atomscan` command line.
///
/// Flatten it into a `clap::Parser` with `#[command(flatten)]` to give a binary
/// the identical set of global options:
///
/// ```no_run
/// #[derive(clap::Parser)]
/// struct Cli {
///     #[command(flatten)]
///     global: scan::cli::GlobalArgs,
/// }
/// ```
//
// `about`/`long_about` are reset because `clap`'s `Args` derive would otherwise
// promote this struct's doc comment onto whichever command flattens it,
// replacing that command's own description in `--help`.
#[derive(Debug, clap::Args)]
#[command(about = None, long_about = None)]
pub struct GlobalArgs {
    /// Enable debug logging for Atomdrift Scan and cleave
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Update models and traits before running (failures are non-fatal)
    #[arg(short = 'u', long, global = true)]
    pub update: bool,

    /// Disable the automatic rules/models refresh (on by default when the local
    /// ruleset is over 24h stale). Use when the local traits/models are
    /// intentionally ahead of (or diverged from) the remote, e.g. local edits
    /// that would block the pull.
    #[arg(long, global = true)]
    pub no_update: bool,

    /// Make no network connection at all: no rule, model or release check, no
    /// Atomdrift OpenHash, no following of references, no hopper and no LLM,
    /// whatever other flags and environment variables say. The rules and
    /// models must already be installed. `url`, `purl`, `rules update`,
    /// `serve` and `login` need the network, and refuse to run. Implies
    /// `--local`.
    #[arg(long, global = true, conflicts_with = "update")]
    pub offline: bool,

    /// Never ask Atomdrift OpenHash, from a scan or from `serve`. What you
    /// configure yourself still runs: a hopper (`--hopper` / `SCAN_HOPPER`)
    /// and LLM endpoints (`--llm` / `SCAN_LLM`). So do rule and model updates
    /// and following references.
    /// Also settable via `SCAN_LOCAL`.
    #[arg(
        long,
        global = true,
        env = "SCAN_LOCAL",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub local: bool,

    /// Rule feed: auto (the best your plan opens), zero-day, supporter, or
    /// oss. A named paid feed asks you to sign in on a terminal when this
    /// computer is not signed in; one your plan does not include stops the
    /// scan instead of falling back. Also settable via `SCAN_FEED`.
    #[arg(
        long,
        global = true,
        value_enum,
        env = "SCAN_FEED",
        default_value_t,
        value_name = "FEED"
    )]
    pub feed: cleave::feed::Choice,

    /// Force light-background color theme
    #[arg(long, global = true, conflicts_with = "dark")]
    pub light: bool,

    /// Force dark-background color theme
    #[arg(long, global = true, conflicts_with = "light")]
    pub dark: bool,

    /// Output format
    #[arg(short, long, global = true, default_value = "terminal")]
    pub format: OutputFormat,

    /// Scan mode: `fast` (bloom matching only), `balanced` (bloom short-circuits,
    /// then full scan), or `slow` (no bloom; always full scan). `serve` always
    /// analyzes a submitted file in full.
    #[arg(long, global = true, default_value = "balanced")]
    pub mode: crate::Mode,

    /// Exact false-positive budget per 100 million benign files (0–32767).
    /// Use -0 through -9 for model-relative presets (-5 is default; each step halves/doubles).
    /// `--fpr 0` selects the model's strictest cut, targeting 0.5 per 100 million.
    #[arg(
        long,
        value_name = "N",
        global = true,
        conflicts_with = "preset",
        value_parser = clap::value_parser!(u16).range(0..=32767)
    )]
    pub fpr: Option<u16>,

    #[arg(long, hide = true, global = true, value_parser = clap::value_parser!(u8).range(0..=9))]
    pub preset: Option<u8>,

    /// Verdicts or severe static findings to display in the terminal view:
    /// hostile, suspicious, sus, benign, all (comma-separated). A file with a
    /// benign model verdict stays visible when a hostile rule fired, or two
    /// different suspicious rules.
    /// The machine formats (json, tiny, interpret) emit every scanned file
    /// regardless.
    #[arg(long, global = true, value_delimiter = ',', default_values = ["hostile", "sus"])]
    pub show: Vec<Show>,

    /// Show raw probability and SHAP feature values in terminal output
    #[arg(long, global = true, hide = true)]
    pub extra: bool,

    /// With `--format json-full`: give every archive member a line, analyzed
    /// or not, rather than only the members an upload keeps. For tools that
    /// measure coverage; what is sent to hopper does not change.
    #[arg(long, global = true, hide = true)]
    pub all_members: bool,

    /// Ask an LLM for a second opinion on analyzed samples, blended with the
    /// ML verdict (stored in the `llm` JSON section and shown inline).
    ///
    /// TARGET is `claude`, `gemini`, `openai`, `openrouter`, `local`, or an
    /// OpenAI-compatible base URL. With no value it is `local`,
    /// `http://localhost:8000/v1`. A name may carry a model and an effort (low,
    /// medium, high, xhigh, max): `claude:opus`, `openai@high`,
    /// `claude:opus-5.5@high`. Hosted services are billed to your own key, from
    /// `SCAN_LLM_KEY` or `~/.tok/NAME`; other endpoints use `SCAN_LLM_KEY` or
    /// `~/.tok/llm` when either exists. Comma-separate several to fail over in
    /// order, not to poll them all: `https://llm.example.com/v1,claude`.
    /// (env: SCAN_LLM)
    #[arg(
        long,
        global = true,
        value_name = "TARGET",
        num_args = 0..=1,
        default_missing_value = "local",
    )]
    pub llm: Option<String>,

    /// LLM model name, e.g. Qwen/Qwen4-35B-A3B, with an optional `@EFFORT`: the
    /// way to name one for a base URL, where `--llm` cannot. Defaults to a small
    /// model for a hosted service, or the largest one any other endpoint
    /// reports serving. With a comma-separated `--llm` chain, comma-separate
    /// one name per endpoint in the same order (a blank slot takes the
    /// default, a single name applies to all) (env: SCAN_LLM_MODEL)
    #[arg(long, global = true, value_name = "NAME")]
    pub llm_model: Option<String>,

    /// Additional passwords to try for encrypted ZIP/7z archives. Repeat the
    /// option to provide more than one; cleave's common defaults remain active.
    #[arg(long = "zip-password", value_name = "PASSWORD", global = true)]
    pub zip_passwords: Vec<String>,

    /// Experimental: follow references discovered inside the requested
    /// artifact, analyze their payloads, and fold them into the verdict:
    ///   `dependencies` — manifest and lockfile dependencies;
    ///   `references`   — packages and URLs named by install/download commands;
    ///   `ci-actions`   — third-party actions referenced by CI configuration.
    /// `all` selects every category; `none` analyzes only the requested artifact.
    /// Default: `all`. Also settable via `SCAN_FOLLOW`.
    #[arg(
        long = "follow",
        global = true,
        value_name = "TARGETS",
        num_args = 0..=1,
        require_equals = true,
        // Keep in lockstep with `default_service_follow_policy`, which
        // resolves an absent `--follow` to the same targets.
        default_missing_value = "all",
        env = crate::env::SCAN_FOLLOW.name
    )]
    pub follow: Option<crate::fetch::FetchPolicy>,

    /// Experimental: how many levels of references to follow when `--follow` is
    /// on, the same for dependencies, imports, URLs and install commands: `0`
    /// follows nothing, `1` fetches only what the scanned files reference, `2`
    /// also follows what those payloads reference (a dependency's
    /// dependencies, a downloaded script's next stage), and so on. Default: 1,
    /// or 4 for a web page or script scanned by its URL.
    #[arg(long = "follow-depth", global = true, value_name = "N")]
    pub follow_depth: Option<u8>,

    /// Experimental: run release-drift analysis against the previous release
    /// whenever scanning a PURL (and any PURLs followed under `--follow`):
    ///   `off`      — disabled (default);
    ///   `fast`     — compare against a stored baseline from OpenHash (`?full=1`)
    ///                or Hopper (behaves like `balanced` under `--local`);
    ///   `balanced` — try a stored baseline first, escalating to a local fetch
    ///                if new 4-level trait directories appear (or on miss when
    ///                S0–S9 or any judge flags suspicious);
    ///   `slow`     — always fetch and diff the previous release locally.
    /// Bare `--drift` selects `balanced`. Also settable via `SCAN_DRIFT`.
    /// The scan then exits as `atomscan drift` does; see its help.
    #[arg(
        long = "drift",
        global = true,
        value_enum,
        value_name = "MODE",
        num_args = 0..=1,
        require_equals = true,
        default_value_t = crate::DriftMode::Off,
        default_missing_value = "balanced",
        env = crate::env::SCAN_DRIFT.name
    )]
    pub drift: crate::DriftMode,
}

impl GlobalArgs {
    /// Build the LLM interpretation config from `--llm` and `--llm-model`,
    /// falling back to env vars. `None` when interpretation is not requested.
    ///
    /// # Errors
    ///
    /// Returns an error when `SCAN_LLM_CONCURRENCY` does not parse, or for any
    /// reason [`GlobalArgs::interpret_config_with`] gives.
    pub fn interpret_config(&self) -> Result<Option<crate::interpret::InterpretConfig>> {
        self.interpret_config_with(&LlmEnv::from_process()?)
    }

    /// [`GlobalArgs::interpret_config`] against an explicit environment.
    ///
    /// # Errors
    ///
    /// Returns an error for any reason [`resolve_llm`] gives.
    pub fn interpret_config_with(
        &self,
        env: &LlmEnv,
    ) -> Result<Option<crate::interpret::InterpretConfig>> {
        if self.offline {
            return Ok(None);
        }
        resolve_llm(self.llm.as_deref(), self.llm_model.as_deref(), env)
    }

    /// The `-u`/`--update` and `--no-update` flags as one value.
    #[must_use]
    pub fn refresh(&self) -> Refresh {
        if self.no_update || self.offline {
            Refresh::Skip
        } else if self.update {
            Refresh::Force
        } else {
            Refresh::IfStale
        }
    }

    /// Apply the follow knobs to `policy`: the depth from `--follow-depth`, the
    /// dependency age ceiling, and the scanner's role. A scanner that answers
    /// for other hosts takes every platform's native-binary dependencies and,
    /// unless `--follow-depth` says otherwise, one more level of references
    /// ([`DEFAULT_SERVICE_FETCH_DEPTH`](crate::fetch::DEFAULT_SERVICE_FETCH_DEPTH));
    /// an interactive scan stays host-only. An explicit selection is honored
    /// verbatim, and the per-file ceilings are `policy`'s own.
    #[must_use]
    pub fn fetch_policy(
        &self,
        mut policy: crate::fetch::FetchPolicy,
        max_dep_age_days: u32,
        scans_for_other_hosts: bool,
    ) -> crate::fetch::FetchPolicy {
        policy.depth = self.follow_depth.unwrap_or(if scans_for_other_hosts {
            crate::fetch::DEFAULT_SERVICE_FETCH_DEPTH
        } else {
            crate::fetch::DEFAULT_FETCH_DEPTH
        });
        policy.page_depth = self
            .follow_depth
            .unwrap_or(crate::fetch::DEFAULT_PAGE_FETCH_DEPTH);
        policy.max_dep_age_days = max_dep_age_days;
        policy.host_platform_only = !scans_for_other_hosts;
        policy
    }

    /// The display filter selected by `--show`.
    #[must_use]
    pub fn display_filter(&self) -> crate::DisplayFilter {
        let all = self.show.iter().any(|s| matches!(s, Show::All));
        crate::DisplayFilter {
            hostile: all || self.show.iter().any(|s| matches!(s, Show::Hostile)),
            suspicious: all || self.show.iter().any(|s| matches!(s, Show::Sus)),
            benign: all || self.show.iter().any(|s| matches!(s, Show::Benign)),
        }
    }
}
