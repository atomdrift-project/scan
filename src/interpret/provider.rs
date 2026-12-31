//! Who serves the LLM, and the `--llm` grammar that names them.
//!
//! A target is a base URL or `NAME[:MODEL][@EFFORT]`. Everything that differs
//! from one vendor to the next — address, credential, default model — is a
//! method on [`Provider`]; how each is spoken to is `client`'s business.

use anyhow::{Result, bail};

use super::{
    DEFAULT_BASE_URL, OPENROUTER_BASE_URL, OPENROUTER_DEFAULT_MODEL, TRUSTEDROUTER_BASE_URL,
    TRUSTEDROUTER_DEFAULT_MODEL,
};

/// Who answers at an LLM endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// Anthropic's Messages API.
    Claude,
    /// Google's Gemini API, through its OpenAI-compatible endpoint.
    Gemini,
    /// OpenAI's chat completions API.
    OpenAi,
    /// OpenRouter, a billed router over many vendors' models.
    OpenRouter,
    /// TrustedRouter, another billed router over many vendors' models.
    TrustedRouter,
    /// Any other OpenAI-compatible server: vLLM, Ollama, a gateway.
    Compatible,
}

impl Provider {
    /// The provider a `--llm` name means.
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "claude" | "anthropic" => Self::Claude,
            "gemini" | "google" => Self::Gemini,
            "openai" => Self::OpenAi,
            "openrouter" => Self::OpenRouter,
            "trustedrouter" => Self::TrustedRouter,
            "local" => Self::Compatible,
            _ => return None,
        })
    }

    /// The provider behind a base URL.
    ///
    /// By scheme and host, exactly: the answer decides which key a request
    /// carries, so a URL merely containing a vendor's name must not be handed
    /// that vendor's key.
    #[must_use]
    pub fn of(base_url: &str) -> Self {
        let Ok(url) = reqwest::Url::parse(base_url) else {
            return Self::Compatible;
        };
        match (url.scheme(), url.host_str()) {
            ("https", Some("api.anthropic.com")) => Self::Claude,
            ("https", Some("generativelanguage.googleapis.com")) => Self::Gemini,
            ("https", Some("api.openai.com")) => Self::OpenAi,
            ("https", Some("openrouter.ai")) => Self::OpenRouter,
            ("https", Some("api.trustedrouter.com")) => Self::TrustedRouter,
            _ => Self::Compatible,
        }
    }

    /// The vendor's name as it spells it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Gemini => "Gemini",
            Self::OpenAi => "OpenAI",
            Self::OpenRouter => "OpenRouter",
            Self::TrustedRouter => "TrustedRouter",
            Self::Compatible => "local",
        }
    }

    /// Where the provider's API lives.
    fn base_url(self) -> &'static str {
        match self {
            Self::Claude => "https://api.anthropic.com/v1",
            Self::Gemini => "https://generativelanguage.googleapis.com/v1beta/openai",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::OpenRouter => OPENROUTER_BASE_URL,
            Self::TrustedRouter => TRUSTEDROUTER_BASE_URL,
            Self::Compatible => DEFAULT_BASE_URL,
        }
    }

    /// The model used when none is named: each vendor's small one, since a
    /// scan may ask about many files. `None` where the server is asked what
    /// it serves instead.
    ///
    /// A name that follows the vendor's newest release is used where there is
    /// one, so a new model needs no new scan: Claude's `haiku` line (see
    /// `client::claude_model`) and Google's `-latest` alias. OpenAI offers
    /// neither, so its model is pinned and wants a look at each release.
    #[must_use]
    pub fn default_model(self) -> Option<&'static str> {
        match self {
            Self::Claude => Some("haiku"),
            Self::Gemini => Some("gemini-flash-lite-latest"),
            Self::OpenAi => Some("gpt-6-luna"),
            Self::OpenRouter => Some(OPENROUTER_DEFAULT_MODEL),
            Self::TrustedRouter => Some(TRUSTEDROUTER_DEFAULT_MODEL),
            Self::Compatible => None,
        }
    }

    /// The provider's token file under `~/.tok`.
    #[must_use]
    pub fn token_file(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::OpenAi => "openai",
            Self::OpenRouter => "openrouter",
            Self::TrustedRouter => "trustedrouter",
            Self::Compatible => "llm",
        }
    }

    /// Every place this provider's key is looked for, for an error message.
    #[must_use]
    pub fn key_sources(self) -> String {
        format!("SCAN_LLM_KEY or ~/.tok/{}", self.token_file())
    }

    /// Whether this vendor serves only its own models, so that a model name
    /// meant for another endpoint cannot be right here.
    #[must_use]
    pub fn is_vendor(self) -> bool {
        matches!(self, Self::Claude | Self::Gemini | Self::OpenAi)
    }
}

/// How hard a model should think before answering: the `@EFFORT` suffix of a
/// model name. Without one, a vendor's model runs at its own default, and any
/// other endpoint is asked not to think at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Effort {
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl Effort {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "xhigh" => Self::XHigh,
            "max" => Self::Max,
            _ => return None,
        })
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }
}

/// Split `MODEL[@EFFORT]`. An `@` that introduces no known effort is part of
/// the name, as in `@cf/meta/llama-3.1-8b-instruct`.
pub(crate) fn split_effort(model: &str) -> (&str, Option<Effort>) {
    model
        .rsplit_once('@')
        .and_then(|(name, effort)| Some((name, Some(Effort::parse(effort)?))))
        .unwrap_or((model, None))
}

/// Refuse a misspelled effort where it can be told from a model name: no
/// hosted service has an `@` in its model names, but a private server may.
///
/// # Errors
/// Names the bad suffix and the ones accepted.
pub(crate) fn check_model(provider: Provider, model: &str) -> Result<()> {
    if provider != Provider::Compatible
        && let Some((name, bad)) = split_effort(model).0.split_once('@')
    {
        let hint = if bad.starts_with(|c: char| c.is_ascii_digit()) {
            format!("; a version is part of the model name, as in {name}-{bad}")
        } else {
            String::new()
        };
        bail!("unknown effort {bad:?} in {model:?}: use low, medium, high, xhigh or max{hint}");
    }
    Ok(())
}

/// One entry of a `--llm` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmTarget {
    /// Base URL, without a trailing slash.
    pub base_url: String,
    /// The inline `MODEL[@EFFORT]`. The model part is empty in `claude@high`,
    /// which asks for the default model at that effort.
    pub model: Option<String>,
}

/// Split `--llm` / `SCAN_LLM` into the endpoints to try, in preference order.
///
/// One target is the ordinary case. Several, comma-separated, are a failover
/// chain: `https://llm.example.com/v1,claude` grades on the self-hosted server
/// and reaches for the billed API only when it cannot. Put the endpoint you
/// want to pay for last.
///
/// # Errors
/// When an entry is neither a URL nor a known name: a typo must not become an
/// endpoint that fails once per file.
pub fn llm_targets(raw: &str) -> Result<Vec<LlmTarget>> {
    raw.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(parse_target)
        .collect()
}

fn parse_target(raw: &str) -> Result<LlmTarget> {
    if raw.contains("://") {
        // One spelling per endpoint, so no request or message ever names
        // `http://host//models`.
        return Ok(LlmTarget {
            base_url: raw.trim_end_matches('/').to_owned(),
            model: None,
        });
    }
    // Only the first `:` separates; a model name may hold more of them, as in
    // `openrouter:qwen/qwen3:free`.
    let (name, rest) = raw.split_at(raw.find([':', '@']).unwrap_or(raw.len()));
    let Some(provider) = Provider::from_name(name) else {
        bail!(
            "unknown LLM {raw:?}: use claude, gemini, openai, openrouter, trustedrouter, \
             local, or a base URL such as http://localhost:8000/v1"
        );
    };
    let model = rest.strip_prefix(':').unwrap_or(rest);
    if model.is_empty() && !rest.is_empty() {
        bail!("{raw:?} names no model after the colon");
    }
    Ok(LlmTarget {
        base_url: provider.base_url().to_owned(),
        model: (!model.is_empty()).then(|| model.to_owned()),
    })
}
