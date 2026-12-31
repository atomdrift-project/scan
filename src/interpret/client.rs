//! The chat-completions wire: requests, retries, model discovery, and the
//! on-disk verdict cache.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::{Deserialize, Serialize};

use super::breaker::{Admit, BREAKER_COOLDOWN, BREAKER_TRIP_AFTER, BREAKERS, Breakers, IN_FLIGHT};
use super::provider::{Effort, split_effort};
use super::{
    AUTO_MIN_TOKENS, Attempt, HIGH_EFFORT_MIN_TIMEOUT_SECS, HOSTED_MIN_TIMEOUT_SECS,
    InterpretConfig, LLM_CONNECT_TIMEOUT, LlmCaller, LlmGrade, MAX_TOKENS,
    OPENROUTER_DEFAULT_MODEL, Provider, THINKING_MIN_TOKENS, TRUSTEDROUTER_DEFAULT_MODEL,
};
use crate::output::strip_ansi;

/// Timeout for `GET {base}/models`. Short: a live endpoint answers its model
/// listing almost instantly, and a hung socket should not stall startup.
const MODEL_LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// The Claude API version whose request and reply shapes this module speaks.
const ANTHROPIC_VERSION: &str = "2026-10-21";

/// A request body, in the shape its endpoint takes.
#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Body<'a> {
    Chat(ChatRequest<'a>),
    Messages(MessagesRequest<'a>),
}

/// Anthropic's `POST {base}/messages`. Its OpenAI-compatible endpoint would
/// save this type but ignores the effort asked for. Sampling fields are
/// absent because the API no longer takes them.
#[derive(Serialize)]
pub(super) struct MessagesRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    system: &'a str,
    messages: [ChatMessage<'a>; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    output_config: Option<OutputConfig>,
}

#[derive(Serialize)]
struct OutputConfig {
    effort: &'static str,
}

/// `POST {base}/chat/completions`, the OpenAI shape everyone else takes.
#[derive(Serialize)]
pub(super) struct ChatRequest<'a> {
    model: &'a str,
    messages: [ChatMessage<'a>; 2],
    /// Omitted for the vendors' own APIs, whose thinking models reject or
    /// advise against anything but the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    /// OpenAI's replacement for `max_tokens`, which its newer models reject.
    #[serde(skip_serializing_if = "Option::is_none")]
    max_completion_tokens: Option<u32>,
    stream: bool,
    /// The effort asked for, where the endpoint takes it in OpenAI's spelling.
    /// TrustedRouter also takes `none` here, for no thinking at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<&'static str>,
    /// Chat-template switch (vLLM and compatible servers) that turns off a
    /// reasoning model's thinking phase: without it the model spends the
    /// token budget thinking and returns a null `content`. Omitted for
    /// OpenRouter, which rejects or ignores unknown server fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    chat_template_kwargs: Option<ChatTemplateKwargs>,
    /// OpenRouter reasoning toggle. vLLM does not take this field; OpenRouter
    /// thinking models otherwise burn [`MAX_TOKENS`] on chain-of-thought and
    /// return empty `content`.
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning: Option<ReasoningParam>,
    /// vLLM queue priority (see [`LlmCaller::priority`]). Omitted at 0, and
    /// never sent to OpenRouter, which does not know the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<u8>,
}

impl ChatRequest<'_> {
    /// Drop the one thing in this request that some endpoints refuse outright,
    /// and say what it was. `None` when there is nothing of the kind.
    ///
    /// A vLLM not started with `--scheduling-policy priority` refuses any
    /// queue priority, and some models behind a router cannot be told not to
    /// think. Neither is a reason to give up on a sample, or to fall over to a
    /// paid endpoint for it.
    pub(super) fn relent(&mut self) -> Option<&'static str> {
        if self.priority.take().is_some() {
            return Some("queue priority");
        }
        if self.reasoning_effort == Some(NO_THINKING) {
            self.reasoning_effort = None;
            self.max_tokens = self.max_tokens.map(|max| max.max(THINKING_MIN_TOKENS));
            return Some("no thinking");
        }
        let reasoning = self.reasoning.as_mut()?;
        reasoning.enabled.take()?;
        reasoning.effort = Some(Effort::Low.as_str());
        self.max_tokens = self.max_tokens.map(|max| max.max(THINKING_MIN_TOKENS));
        Some("no thinking")
    }
}

/// The `reasoning_effort` that asks a model behind TrustedRouter not to think.
const NO_THINKING: &str = "none";

/// Either disables reasoning outright (for a pinned model known to accept
/// that) or, when the underlying model isn't known in advance, caps it to
/// `low` effort instead: some providers reject `enabled: false` ("reasoning
/// is mandatory for this endpoint"), but all observed ones accept `effort`
/// and it still leaves the completion's token budget mostly for the answer.
#[derive(Serialize, Clone, Copy)]
struct ReasoningParam {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effort: Option<&'static str>,
}

#[derive(Serialize)]
struct ChatTemplateKwargs {
    enable_thinking: bool,
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

/// The `GET {base}/models` listing (OpenAI shape: `{"data": [{"id": …}]}`).
#[derive(Deserialize)]
struct ModelList {
    #[serde(default)]
    data: Vec<ModelEntry>,
}

#[derive(Deserialize)]
pub(super) struct ModelEntry {
    id: String,
    /// The model line, such as `opus`. Only Anthropic says.
    #[serde(default)]
    line: Option<String>,
}

/// Anthropic's reply. Thinking arrives as blocks of another type, which are
/// never read: a grade is the model's answer, not its deliberation.
#[derive(Deserialize)]
struct MessagesResponse {
    #[serde(default)]
    content: Vec<ContentBlock>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    usage: Option<MessagesUsage>,
}

#[derive(Deserialize)]
struct ContentBlock {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: String,
}

#[derive(Deserialize)]
struct MessagesUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

#[derive(Deserialize)]
struct ChatResponse {
    #[serde(default)]
    choices: Vec<Choice>,
    /// Token accounting as the endpoint reports it (OpenAI-compatible
    /// servers, vLLM included, fill this in); absent on the odd proxy.
    #[serde(default)]
    usage: Option<Usage>,
}

#[derive(Deserialize, Default)]
pub(super) struct Usage {
    #[serde(default)]
    pub(super) prompt_tokens: u64,
    #[serde(default)]
    pub(super) completion_tokens: u64,
}

#[derive(Deserialize)]
struct Choice {
    message: RespMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct RespMessage {
    /// `null` when the model returned only chain-of-thought; tolerate it.
    /// `reasoning_content` is never read: a grade is the model's answer, not
    /// a line of its deliberation over attacker-written text.
    #[serde(default)]
    content: Option<String>,
}

#[derive(Deserialize)]
struct GradeReason {
    grade: String,
    #[serde(default)]
    reason: String,
}

/// A failed LLM call, classified by whether it implies the endpoint is unhealthy.
#[derive(Debug)]
pub(super) enum CallError {
    /// Unreachable, or any other 5xx — the endpoint is down; counts
    /// against its breaker.
    Transport(anyhow::Error),
    /// 408, 429, 503, 529, or a request that timed out after connecting — the
    /// endpoint is up but shedding load; counts against its breaker, which
    /// then probes it again sooner.
    Overloaded(anyhow::Error),
    /// The endpoint answered but the reply was unusable (4xx, undecodable, no
    /// grade) — not a health problem; resets the endpoint's breaker.
    BadReply(anyhow::Error),
}

impl CallError {
    pub(super) fn into_inner(self) -> anyhow::Error {
        match self {
            Self::Transport(e) | Self::Overloaded(e) | Self::BadReply(e) => e,
        }
    }
}

/// A failed attempt and the outcome label its call line is logged under.
type Failure = (CallError, String);

/// POST the prebuilt user message with scan's grading prompt and parse
/// `{grade, reason}`. Also returns the model that answered, which is not
/// necessarily the primary's: see [`chat_raw`].
pub(super) fn request(
    cfg: &InterpretConfig,
    user: &str,
    priority: u8,
) -> std::result::Result<(LlmGrade, String, String), CallError> {
    let (content, model) = chat_raw(cfg, &cfg.system_prompt, user, MAX_TOKENS, priority)?;
    let (grade, reason) = parse_grade_reason(&content)
        .ok_or_else(|| CallError::BadReply(anyhow!("no parseable grade in reply: {content:?}")))?;
    Ok((grade, reason, model))
}

/// Grade an interpret render (`--format interpret`) as a live second opinion
/// asks — same prompt, same endpoint chain — but with no ML admission gate or
/// blend, queued as background work, for checking a saved report against the
/// grade a live scan gave it. Returns `{grade, model, reason}`.
///
/// # Errors
/// Every endpoint refused, or none replied with a parseable grade.
pub fn grade_render(cfg: &InterpretConfig, context: &str) -> Result<serde_json::Value> {
    // A render is normally recategorized already, and recategorizing is
    // idempotent; doing it here keeps this the live path for any render.
    let (user, _) = crate::engine::interpret_user_message(context);
    let priority = LlmCaller::Background.priority(user.len());
    let (grade, reason, model) = request(cfg, &user, priority).map_err(CallError::into_inner)?;
    Ok(serde_json::json!({"grade": grade.as_str(), "model": model, "reason": reason}))
}

/// Send a `system` + `user` prompt to the configured endpoint and return the
/// model's reply text. This is the shared transport for scan's grader and for
/// library callers that reuse scan's client, failover, breakers and model
/// config with a *different* prompt.
///
/// # Errors
/// Propagates transport failures (unreachable, timeout, 5xx) and bad replies
/// (4xx, HTML page, undecodable body) as a flat [`anyhow::Error`].
pub fn chat(
    cfg: &InterpretConfig,
    system: &str,
    user: &str,
    max_tokens: u32,
) -> anyhow::Result<String> {
    chat_raw(cfg, system, user, max_tokens, 0)
        .map(|(content, _)| content)
        .map_err(CallError::into_inner)
}

pub(crate) fn chat_with_caller(
    cfg: &InterpretConfig,
    system: &str,
    user: &str,
    max_tokens: u32,
    caller: LlmCaller,
) -> Result<String> {
    let _permit = IN_FLIGHT
        .acquire(
            cfg.max_concurrency,
            cfg.background_concurrency,
            caller,
            cfg.queue_timeout(),
        )
        .context("LLM saturated: no request slot came free")?;
    chat_raw(cfg, system, user, max_tokens, caller.priority(user.len()))
        .map(|(content, _)| content)
        .map_err(CallError::into_inner)
}

/// POST a system+user prompt down the endpoint chain and return the reply text
/// together with the model that produced it.
///
/// Each endpoint in the `--llm` list is tried in order and the first answer
/// wins. A failure is *any* refusal from that host — unreachable, timeout, 5xx,
/// or a 4xx such as the 401 a host we hold no token for returns — because from
/// here they are the same event: this endpoint will not grade this sample, and
/// the next one might. The last endpoint's error is the one reported, since by
/// then nothing is left to try.
///
/// The returned model name is the one that answered, not the one configured
/// first, so the `llm` JSON section names the model that actually graded.
fn chat_raw(
    cfg: &InterpretConfig,
    system: &str,
    user: &str,
    max_tokens: u32,
    priority: u8,
) -> std::result::Result<(String, String), CallError> {
    let client = http_client().map_err(CallError::Transport)?;
    chat_raw_with(
        BREAKERS.get_or_init(|| Breakers::new(BREAKER_COOLDOWN)),
        cfg,
        client,
        system,
        user,
        max_tokens,
        priority,
    )
}

/// The process's one HTTP client for LLM endpoints, built on first use.
/// It carries only what is the same for every request — the connect timeout,
/// the redirect policy and the user agent; each request sets its own total
/// timeout.
fn http_client() -> Result<&'static Client> {
    static CLIENT: OnceLock<std::result::Result<Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            Client::builder()
                .timeout(None)
                .connect_timeout(LLM_CONNECT_TIMEOUT)
                .redirect(crate::hopper::same_host_redirects())
                .user_agent(concat!("scan/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| anyhow!("building LLM HTTP client: {e}"))
}

pub(super) fn chat_raw_with(
    breakers: &Breakers,
    cfg: &InterpretConfig,
    client: &Client,
    system: &str,
    user: &str,
    max_tokens: u32,
    priority: u8,
) -> std::result::Result<(String, String), CallError> {
    let attempts = cfg.attempts();
    let mut err = None;
    for (i, at) in attempts.iter().enumerate() {
        let admit = breakers.admit(at.base_url);
        if admit == Admit::Skip {
            // Debug, not warn: this fires on every call for the whole cooldown,
            // and the opening already said what happened.
            tracing::debug!(endpoint = %at.base_url, "LLM endpoint skipped: breaker open");
            err = Some(CallError::Transport(anyhow!(
                "{} skipped: breaker open after repeated transport failures",
                at.base_url
            )));
            continue;
        }
        let timeout = attempt_timeout(cfg, *at);
        let e = match chat_once(client, *at, timeout, system, user, max_tokens, priority) {
            Ok(content) => {
                if breakers.answered(at.base_url) {
                    tracing::info!(endpoint = %at.base_url, "LLM endpoint breaker closed");
                }
                return Ok((content, at.model.to_string()));
            }
            Err(e) => e,
        };
        // `transport` and `overloaded` trip the endpoint's breaker, `bad-reply`
        // resets it: the one thing a reader of the fall-over warning cannot
        // infer from the message.
        let (kind, cause) = match &e {
            CallError::Transport(cause) | CallError::Overloaded(cause) => {
                let (kind, opened, cooldown) = match &e {
                    CallError::Overloaded(_) => (
                        "overloaded",
                        breakers.overloaded(at.base_url),
                        breakers.overload_cooldown,
                    ),
                    _ => ("transport", breakers.failed(at.base_url), breakers.cooldown),
                };
                if opened {
                    tracing::warn!(
                        endpoint = %at.base_url,
                        failures = BREAKER_TRIP_AFTER,
                        kind,
                        cooldown_secs = cooldown.as_secs(),
                        "LLM endpoint breaker opened after consecutive failures; \
                         skipping it until a probe succeeds"
                    );
                } else if admit == Admit::Probe {
                    tracing::info!(
                        endpoint = %at.base_url,
                        kind,
                        "LLM endpoint probe failed; breaker stays open"
                    );
                }
                (kind, cause)
            }
            CallError::BadReply(cause) => {
                if breakers.answered(at.base_url) {
                    tracing::info!(endpoint = %at.base_url, "LLM endpoint breaker closed");
                }
                ("bad-reply", cause)
            }
        };
        if let Some(next) = attempts.get(i + 1) {
            // Worth a warning, not an error: the pass has not failed yet.
            // Silence here would make a deployment quietly billing its
            // fallback look identical to one served by its primary.
            tracing::warn!(
                endpoint = %at.base_url,
                next = %next.base_url,
                kind,
                // `{:#}` walks the source chain: plain `{}` prints only the
                // outermost context ("posting to <url>") and drops the cause
                // that says *why*, which is the whole reason this line exists.
                error = %format_args!("{cause:#}"),
                "LLM endpoint failed, falling over"
            );
        }
        err = Some(e);
    }
    // `attempts` is never empty, so the loop always sets this.
    Err(err.unwrap_or_else(|| CallError::Transport(anyhow!("no LLM endpoint configured"))))
}

/// How long one attempt may take: the configured timeout, raised to
/// [`HOSTED_MIN_TIMEOUT_SECS`] for a hosted route that cannot answer on a short
/// origin budget, and to [`HIGH_EFFORT_MIN_TIMEOUT_SECS`] for a model told to
/// think hard.
pub(super) fn attempt_timeout(cfg: &InterpretConfig, at: Attempt<'_>) -> Duration {
    if cfg.timeout.is_zero() {
        return Duration::ZERO;
    }
    let floor = if split_effort(at.model).1 >= Some(Effort::High) {
        HIGH_EFFORT_MIN_TIMEOUT_SECS
    } else if Provider::of(at.base_url) != Provider::Compatible {
        HOSTED_MIN_TIMEOUT_SECS
    } else {
        0
    };
    cfg.timeout.max(Duration::from_secs(floor))
}

/// POST a system+user prompt to one endpoint and return the model's reply text,
/// classifying failures for the caller's breaker accounting.
fn chat_once(
    client: &Client,
    at: Attempt<'_>,
    timeout: Duration,
    system: &str,
    user: &str,
    max_tokens: u32,
    priority: u8,
) -> std::result::Result<String, CallError> {
    let provider = Provider::of(at.base_url);
    let mut body = request_body(provider, at.model, system, user, max_tokens, priority);
    let path = match body {
        Body::Chat(_) => "chat/completions",
        Body::Messages(_) => "messages",
    };
    let url = format!("{}/{path}", at.base_url.trim_end_matches('/'));
    let prompt_bytes = system.len() + user.len();
    tracing::debug!(
        model = %at.model,
        url = %url,
        prompt_bytes,
        system = %system,
        user = %user,
        "LLM request"
    );
    let started = Instant::now();
    let reply =
        post(client, at, &url, timeout, &mut body).and_then(|resp| decode(provider, resp, &url));
    // One line per call at info, whatever the outcome: what was sent (size),
    // what came back (tokens), and how long it took. A slow percentile that
    // is "the LLM" is only actionable when the log says which calls were slow
    // and why — a 50k-token prompt and a queued request look the same from
    // outside.
    let (usage, outcome) = match &reply {
        Ok((_, usage)) => (usage.as_ref(), "ok"),
        Err((_, outcome)) => (None, outcome.as_str()),
    };
    tracing::info!(
        model = %at.model,
        endpoint = %at.base_url,
        prompt_bytes,
        prompt_tokens = usage.map(|u| u.prompt_tokens),
        completion_tokens = usage.map(|u| u.completion_tokens),
        latency_ms = crate::duration_ms(started.elapsed()),
        outcome,
        "LLM call"
    );
    match reply {
        Ok((content, _)) => {
            tracing::debug!(model = %at.model, content = %content, "LLM response");
            Ok(content)
        }
        Err((e, _)) => Err(e),
    }
}

/// The request body for one endpoint: the prompt, the effort asked for or else
/// whichever switches that endpoint takes to answer rather than think aloud,
/// and the queue priority where it understands one.
pub(super) fn request_body<'a>(
    provider: Provider,
    model: &'a str,
    system: &'a str,
    user: &'a str,
    max_tokens: u32,
    priority: u8,
) -> Body<'a> {
    let (model, effort) = split_effort(model);
    let effort = effort.map(Effort::as_str);
    let auto_routed = matches!(
        model,
        OPENROUTER_DEFAULT_MODEL | TRUSTEDROUTER_DEFAULT_MODEL
    );
    // Never shrink a caller's larger request. A vendor's model thinks unless
    // told otherwise, and any model does once given an effort. `auto`'s "low"
    // below is only a hint some providers ignore, so it too gets room left to
    // answer in.
    let max_tokens = if provider.is_vendor() || effort.is_some() {
        max_tokens.max(THINKING_MIN_TOKENS)
    } else if auto_routed {
        max_tokens.max(AUTO_MIN_TOKENS)
    } else {
        max_tokens
    };
    let user = ChatMessage {
        role: "user",
        content: user,
    };
    if provider == Provider::Claude {
        return Body::Messages(MessagesRequest {
            model,
            max_tokens,
            system,
            messages: [user],
            output_config: effort.map(|effort| OutputConfig { effort }),
        });
    }
    // A pinned model is one known to accept disabling reasoning outright, so
    // it gets `enabled: false`. `openrouter/auto` (the default when none is
    // pinned) routes each request to a model nobody can predict, and some
    // providers reject `enabled: false` outright ("Reasoning is mandatory for
    // this endpoint and cannot be disabled") rather than ignoring it — but
    // capping it to `effort: "low"` instead is accepted everywhere observed,
    // and (unlike sending no `reasoning` field at all) keeps the model from
    // spending the whole completion budget thinking and returning truncated
    // or empty `content`.
    let reasoning = (provider == Provider::OpenRouter).then(|| {
        let effort = effort.or(auto_routed.then_some("low"));
        ReasoningParam {
            enabled: effort.is_none().then_some(false),
            effort,
        }
    });
    // TrustedRouter takes the same two requests in OpenAI's spelling.
    let effort = if provider == Provider::TrustedRouter {
        effort.or(Some(if auto_routed { "low" } else { NO_THINKING }))
    } else {
        effort
    };
    let compatible = provider == Provider::Compatible;
    let openai = provider == Provider::OpenAi;
    Body::Chat(ChatRequest {
        model,
        messages: [
            ChatMessage {
                role: "system",
                content: system,
            },
            user,
        ],
        temperature: (!provider.is_vendor()).then_some(0.0),
        max_tokens: (!openai).then_some(max_tokens),
        max_completion_tokens: openai.then_some(max_tokens),
        stream: false,
        reasoning_effort: effort.filter(|_| reasoning.is_none()),
        chat_template_kwargs: compatible.then_some(ChatTemplateKwargs {
            enable_thinking: effort.is_some(),
        }),
        reasoning,
        // The hosted services do not know the field, and 0 is vLLM's default,
        // so it is sent only when it says something to a server that reads it.
        priority: (compatible && priority > 0).then_some(priority),
    })
}

/// Add what identifies us to an endpoint: the key, and for Claude the API
/// version it requires.
fn authorize(
    req: reqwest::blocking::RequestBuilder,
    base_url: &str,
    api_key: Option<&str>,
) -> reqwest::blocking::RequestBuilder {
    let req = if Provider::of(base_url) == Provider::Claude {
        req.header("anthropic-version", ANTHROPIC_VERSION)
    } else {
        req
    };
    match api_key.filter(|k| !k.is_empty()) {
        Some(key) => req.bearer_auth(key),
        None => req,
    }
}

/// POST `body` and return the endpoint's success response. A server that
/// refuses the queue priority gets the request once more without it; any
/// other non-2xx status is classified as the endpoint's fault or ours.
fn post(
    client: &Client,
    at: Attempt<'_>,
    url: &str,
    timeout: Duration,
    body: &mut Body<'_>,
) -> std::result::Result<Response, Failure> {
    let send = |body: &Body<'_>| {
        // Per request, not per client: the client is shared across the chain
        // and its own timeout is the origin's, which a hosted fallback outlives.
        let req = client.post(url).json(body);
        let req = if timeout.is_zero() {
            req
        } else {
            req.timeout(timeout)
        };
        crate::http_debug::send(authorize(req, at.base_url, at.api_key))
            .with_context(|| format!("posting to {url}"))
            .map_err(transport)
    };
    let mut resp = send(body)?;
    if resp.status() == StatusCode::BAD_REQUEST
        && let Body::Chat(chat) = body
        && let Some(refused) = chat.relent()
    {
        // Which field a 400 objects to is the server's prose, so any 400
        // earns the retry; a second one is the usual bad request.
        let raw = read_capped(resp, ERROR_BODY_BYTES).unwrap_or_default();
        tracing::warn!(
            endpoint = %at.base_url,
            body = %body_snippet(raw.trim()),
            refused,
            "LLM endpoint refused a request; resending without what it may not take"
        );
        resp = send(body)?;
    }
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    // On a 4xx the body is the whole diagnosis — an over-budget prompt, an
    // unknown model and a rejected key all arrive as a bare 400/404/401, and
    // the endpoint explained which in the body.
    let raw = read_capped(resp, ERROR_BODY_BYTES).unwrap_or_default();
    let e = anyhow!(
        "LLM endpoint returned {status}: {:?}",
        body_snippet(raw.trim())
    );
    // 408, 429, 503 and Anthropic's 529 are the endpoint shedding load, and
    // other 5xx it failing, so both count against its health; any other 4xx is our request
    // being wrong.
    let e = if matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::SERVICE_UNAVAILABLE
    ) || status.as_u16() == 529
    {
        CallError::Overloaded(e)
    } else if status.is_server_error() {
        CallError::Transport(e)
    } else {
        CallError::BadReply(e)
    };
    Err((e, format!("http-{}", status.as_u16())))
}

/// A failed send. A request that timed out after connecting found a live
/// endpoint too busy to answer: overloaded, labelled `timeout`. Anything else,
/// a connect timeout included, found nobody there: `transport-error`.
fn transport(e: anyhow::Error) -> Failure {
    let busy = e.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|e| e.is_timeout() && !e.is_connect())
    });
    if busy {
        (CallError::Overloaded(e), "timeout".to_owned())
    } else {
        (CallError::Transport(e), "transport-error".to_owned())
    }
}

/// Read a success response and return the reply text with the endpoint's
/// token accounting. A reply with no text in it — a refusal, or a budget spent
/// thinking — is a failure, so the next endpoint is asked.
fn decode(
    provider: Provider,
    resp: Response,
    url: &str,
) -> std::result::Result<(String, Option<Usage>), Failure> {
    let bad_reply = |e: anyhow::Error| (CallError::BadReply(e), "bad-reply".to_owned());
    let html_content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/html"));
    // Buffer the body as text before parsing so an undecodable reply can
    // show what the endpoint actually sent (empty body, an SSE stream, a
    // proxy's HTML error page, a "model loading" notice) instead of a bare
    // serde position. A read failure is a dropped connection.
    let raw = read_capped(resp, REPLY_BYTES)
        .with_context(|| format!("reading response body from {url}"))
        .map_err(transport)?;
    // A 200 carrying an HTML page means the base URL points at a web UI (a
    // dashboard, a reverse-proxy landing page), not an OpenAI-compatible
    // API. Say so plainly rather than as a serde error over markup.
    if html_content_type || raw.trim_start().starts_with('<') {
        return Err(bad_reply(anyhow!(
            "endpoint at {url} returned an HTML page, not JSON — the base URL \
             likely points at a web UI, not an OpenAI-compatible API; body \
             starts: {:?}",
            body_snippet(&raw),
        )));
    }
    let (content, stopped, usage) = parse_reply(provider, &raw).map_err(|e| {
        bad_reply(anyhow!(
            "decoding LLM response ({} bytes): {e}; body starts: {:?}",
            raw.len(),
            body_snippet(&raw),
        ))
    })?;
    if content.trim().is_empty() {
        return Err(bad_reply(anyhow!(
            "endpoint at {url} returned an empty reply (stopped: {})",
            stopped.as_deref().unwrap_or("no reason given")
        )));
    }
    Ok((content, usage))
}

/// The text of a reply body, why the model stopped, and what it cost.
pub(super) fn parse_reply(
    provider: Provider,
    raw: &str,
) -> serde_json::Result<(String, Option<String>, Option<Usage>)> {
    if provider == Provider::Claude {
        let reply: MessagesResponse = serde_json::from_str(raw)?;
        let text = reply
            .content
            .into_iter()
            .filter(|block| block.kind == "text")
            .map(|block| block.text)
            .collect();
        let usage = reply.usage.map(|u| Usage {
            prompt_tokens: u.input_tokens,
            completion_tokens: u.output_tokens,
        });
        return Ok((text, reply.stop_reason, usage));
    }
    let reply: ChatResponse = serde_json::from_str(raw)?;
    let (text, stopped) = reply
        .choices
        .into_iter()
        .next()
        .map(|c| (c.message.content.unwrap_or_default(), c.finish_reason))
        .unwrap_or_default();
    Ok((text, stopped, reply.usage))
}

/// The model to ask `base_url` for, given the `MODEL[@EFFORT]` the operator
/// named, if any.
///
/// With no name, a hosted service gets its [`Provider::default_model`] and any
/// other server is asked what it serves. A Claude model may go by a short name
/// (see [`claude_model`]), as its default does. An effort is carried through
/// as given.
///
/// # Errors
/// When the endpoint had to be asked and could not say.
pub(crate) fn resolve_model(
    base_url: &str,
    api_key: Option<&str>,
    named: Option<&str>,
) -> Result<String> {
    let provider = Provider::of(base_url);
    let (name, effort) = split_effort(named.unwrap_or_default());
    let name = match name {
        "" => provider.default_model(),
        name => Some(name),
    };
    let model = match name {
        None => discover_model(base_url, api_key)?,
        Some(name) if provider == Provider::Claude => {
            claude_model(name, || list_models(base_url, api_key))?
        }
        Some(name) => name.to_owned(),
    };
    Ok(match effort {
        Some(effort) => format!("{model}@{}", effort.as_str()),
        None => model,
    })
}

/// A Claude model's API name from a shorter one: `opus-5.5` is
/// `claude-opus-5-5`, and a line with no version, `opus`, is its newest model.
/// Resolving that here rather than from a built-in table keeps it current, and
/// means the verdict and its cache key name the model that actually answered.
pub(super) fn claude_model(
    name: &str,
    list: impl FnOnce() -> Result<Vec<ModelEntry>>,
) -> Result<String> {
    let id = name.replace('.', "-");
    let short = id.strip_prefix("claude-").unwrap_or(&id);
    if short.contains(|c: char| c.is_ascii_digit()) {
        return Ok(format!("claude-{short}"));
    }
    // Newest first, by the API's own promise.
    let model = list()?
        .into_iter()
        .find(|m| m.line.as_deref() == Some(short))
        .map(|m| m.id)
        .ok_or_else(|| anyhow!("no Claude model is called {name:?}"))?;
    tracing::info!(model = %model, name, "selected LLM model");
    Ok(model)
}

/// Discover the model to grade with by listing `{base}/models` (the standard
/// OpenAI endpoint): pick the served model whose id implies the most parameters
/// (`…-32B` over `…-8B`; MoE `8x7B` counted as 56B), keeping the first-listed on
/// a tie and falling back to the first entry when no id encodes a size. The
/// choice is logged at INFO. Skipped entirely when the user pins `--llm-model`.
///
/// # Errors
///
/// When the endpoint cannot be reached, answers with a non-2xx status, does not
/// speak the OpenAI model-list shape, or serves nothing. There is no hardcoded
/// fallback, so the error says which of those it was — the three have different
/// fixes (start the server, add a key or the missing `/v1`, pin `--llm-model`)
/// and a caller cannot distinguish them from a bare `None`.
pub fn discover_model(base_url: &str, api_key: Option<&str>) -> Result<String> {
    // Only replace on a strictly larger inferred size, so equal-size models keep
    // the endpoint's listing order (first wins).
    let mut best: Option<(f64, String)> = None;
    for entry in list_models(base_url, api_key)? {
        let size = param_billions(&entry.id).unwrap_or(-1.0);
        if best.as_ref().is_none_or(|(b, _)| size > *b) {
            best = Some((size, entry.id));
        }
    }
    let chosen = best
        .map(|(_, id)| id)
        .ok_or_else(|| anyhow!("{base_url} listed no models"))?;
    tracing::info!(model = %chosen, endpoint = %base_url, "selected LLM model");
    Ok(chosen)
}

/// `GET {base}/models`, in the endpoint's order.
fn list_models(base_url: &str, api_key: Option<&str>) -> Result<Vec<ModelEntry>> {
    let client = http_client()?;
    // Anthropic pages its listing, 20 to a page unless asked for more.
    let query = match Provider::of(base_url) {
        Provider::Claude => "?limit=1000",
        _ => "",
    };
    let url = format!("{}/models{query}", base_url.trim_end_matches('/'));
    let key = api_key.filter(|k| !k.is_empty());
    let req = client.get(&url).timeout(MODEL_LIST_TIMEOUT);
    let resp = crate::http_debug::send(authorize(req, base_url, key))
        .map_err(|e| anyhow!("GET {url} failed ({e}); is the endpoint running?"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(anyhow!(
            "GET {url} returned {status}{}",
            status_hint(status, base_url, key.is_some())
        ));
    }
    let list: ModelList = read_capped(resp, MODEL_LIST_BYTES)
        .map_err(anyhow::Error::from)
        .and_then(|raw| serde_json::from_str(&raw).map_err(anyhow::Error::from))
        .map_err(|e| anyhow!("GET {url} did not answer with an OpenAI model list ({e})"))?;
    Ok(list.data)
}

/// The actionable half of a failed `{base}/models`: what an operator would have
/// to change to get a 200. Only the two statuses that have one fix each — a
/// missing `/v1` on the base URL, and a missing or rejected key — earn a hint;
/// anything else stands on the status code alone rather than guessing.
pub(super) fn status_hint(status: reqwest::StatusCode, base_url: &str, keyed: bool) -> String {
    let base = base_url.trim_end_matches('/');
    match status {
        reqwest::StatusCode::NOT_FOUND if !base.ends_with("/v1") => {
            format!(" — an OpenAI-compatible base URL usually ends in /v1; try --llm {base}/v1")
        }
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => {
            let sources = Provider::of(base_url).key_sources();
            if keyed {
                format!(" — the endpoint rejected the key ({sources})")
            } else {
                format!(" — the endpoint wants a key: {sources}")
            }
        }
        _ => String::new(),
    }
}

/// Infer a model's parameter count in billions from its id, for choosing the
/// largest of several served models. Reads size tokens like `27B`, `8b`, or MoE
/// `8x7B` (→ 56); a bare `1.5B` counts as 1.5. Version numbers not followed by a
/// `b` suffix (the `3.1` in `Llama-3.1-70B`) are ignored. `None` when the id
/// encodes no size (`gpt-4`, `phi-3-mini`).
pub(super) fn param_billions(id: &str) -> Option<f64> {
    let bytes = id.as_bytes();
    let mut best: Option<f64> = None;
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let (mut value, mut j) = parse_decimal(bytes, i);
        // MoE `NxM` — the expert count times the per-expert size.
        if matches!(bytes.get(j), Some(b'x' | b'X'))
            && bytes.get(j + 1).is_some_and(u8::is_ascii_digit)
        {
            let (second, k) = parse_decimal(bytes, j + 1);
            value *= second;
            j = k;
        }
        // Read it as a size only with a `b`/`B` suffix on a word boundary.
        if matches!(bytes.get(j), Some(b'b' | b'B'))
            && bytes.get(j + 1).is_none_or(|c| !c.is_ascii_alphanumeric())
        {
            best = Some(best.map_or(value, |b| b.max(value)));
            i = j + 1;
        } else {
            i = j;
        }
    }
    best
}

/// Parse the decimal starting at `start` (digits, with an optional single `.`
/// fraction). Returns the value and the index just past it. The caller
/// guarantees `bytes[start]` is a digit, so `end > start`.
fn parse_decimal(bytes: &[u8], start: usize) -> (f64, usize) {
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
    }
    let value = std::str::from_utf8(&bytes[start..end])
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    (value, end)
}

// ── verdict cache ───────────────────────────────────────────────────────────
// Cache the LLM verdict keyed by the prompt's content hash, so a verdict is
// reused iff the model would see byte-identical input (model + system prompt +
// analysis). Editing the prompt, the model, or the analysis invalidates it; a
// plain rebuild does not. Only successful verdicts are cached — failures retry.

#[derive(Serialize, Deserialize)]
struct CachedVerdict {
    grade: String,
    reason: String,
}

/// SHA-256 of the exact prompt (model + system + user), as a hex string. The
/// system prompt is part of the key, so editing `SYSTEM_PROMPT` keys fresh
/// verdicts rather than replaying ones graded under a different framing.
pub(super) fn prompt_hash(system: &str, model: &str, user: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(model.as_bytes());
    h.update(b"\0");
    h.update(system.as_bytes());
    h.update(b"\0");
    h.update(user.as_bytes());
    crate::digest::hex(&h.finalize())
}

/// Root of the interpret verdict cache (`…/atomdrift/scan/interpret`), or `None`
/// when no OS cache dir is available. Used by [`crate::cache_cleanup`] to reclaim
/// the store; entries live at `interpret/<hash>.json` directly below this root.
pub(crate) fn cache_base() -> Option<PathBuf> {
    Some(crate::cache_dir()?.join("interpret"))
}

/// Where the verdict for this prompt is cached, and the verdict when one is.
/// The path is `None` when caching is off or no cache directory exists.
///
/// Honors cleave's `CLEAVE_SKIP_CACHE=1` through cleave's own resolver, so a
/// benchmark or prompt-tuning run re-queries the LLM (and writes nothing)
/// exactly when the same switch makes cleave re-analyze.
pub(super) fn cached_verdict(
    cfg: &InterpretConfig,
    user: &str,
) -> (Option<PathBuf>, Option<(LlmGrade, String)>) {
    if cleave::cache::skip_cache() {
        return (None, None);
    }
    let hash = prompt_hash(&cfg.system_prompt, &cfg.cache_model_id(), user);
    let Some(path) = cache_base().map(|base| base.join(format!("{hash}.json"))) else {
        return (None, None);
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Some(path), None),
        Err(e) => {
            tracing::debug!(path = %path.display(), error = %e, "LLM verdict cache unreadable; re-querying");
            return (Some(path), None);
        }
    };
    // The reason goes through the same clean-up a live reply does: the cache
    // is a file on disk, not a promise that what is in it was ever sanitized.
    let hit = serde_json::from_slice::<CachedVerdict>(&bytes)
        .ok()
        .and_then(|v| Some((LlmGrade::parse(&v.grade)?, clean_reason(&v.reason))));
    if hit.is_none() {
        tracing::debug!(path = %path.display(), "LLM verdict cache entry is malformed; re-querying");
    }
    (Some(path), hit)
}

/// Store a verdict in the cache, atomically ([`crate::write_atomic`]).
pub(super) fn cache_put(path: &Path, grade: LlmGrade, reason: &str) -> Result<()> {
    let verdict = CachedVerdict {
        grade: grade.as_str().to_string(),
        reason: reason.to_string(),
    };
    let json = serde_json::to_vec(&verdict).context("serializing the verdict")?;
    crate::write_atomic(path, &json, true).context("storing the verdict")
}

/// The most of a chat reply read. The reply is one line of JSON; anything near
/// this is not an answer, and reading it whole would let an endpoint (or
/// whatever sits on the path to it) make the process allocate at will.
const REPLY_BYTES: u64 = 256 * 1024;

/// The most of an error body read: only its first [`BODY_SNIPPET`] bytes are
/// ever shown.
const ERROR_BODY_BYTES: u64 = 16 * 1024;

/// The most of a `{base}/models` listing read. A hosted catalog lists several
/// hundred models with their metadata.
const MODEL_LIST_BYTES: u64 = 8 * 1024 * 1024;

/// `resp`'s body as text, refusing one longer than `limit` bytes. Invalid
/// UTF-8 is replaced, as `Response::text` does.
fn read_capped(resp: Response, limit: u64) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    resp.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(std::io::Error::other(format!(
            "response body is over {limit} bytes"
        )));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Longest body prefix included verbatim when a reply fails to decode — enough
/// to recognize an HTML page or a stray streaming chunk without flooding the log.
const BODY_SNIPPET: usize = 512;

/// A char-boundary-safe leading slice of an undecodable body, for diagnostics.
fn body_snippet(s: &str) -> &str {
    // A char boundary ≤ len, so the slice never misses.
    s.get(..s.floor_char_boundary(BODY_SNIPPET)).unwrap_or(s)
}

/// Longest `reason` kept from a reply. The prompt asks for five words; anything
/// beyond this is the model having been talked into monologuing.
pub(super) const MAX_REASON_CHARS: usize = 120;

/// Extract `{"grade":...,"reason":...}` from a reply that may be wrapped in
/// prose or code fences. Returns `None` if no valid trinary grade is found.
///
/// The reason is model-generated text derived from an attacker-controlled render
/// and lands in an operator's terminal, so it is stripped of ANSI escapes and
/// clamped before it goes anywhere — the render is sanitized on the way in, and
/// this closes the same hole on the way out.
pub(super) fn parse_grade_reason(content: &str) -> Option<(LlmGrade, String)> {
    let start = content.find('{')?;
    let end = content.rfind('}')?;
    let slice = content.get(start..=end)?;
    let gr: GradeReason = serde_json::from_str(slice).ok()?;
    let grade = LlmGrade::parse(&gr.grade)?;
    Some((grade, clean_reason(&gr.reason)))
}

/// A model's reason made safe to print: ANSI escapes and other controls
/// removed, clamped to [`MAX_REASON_CHARS`].
fn clean_reason(reason: &str) -> String {
    let mut reason = strip_ansi(reason.trim());
    reason.retain(|c| c == '\t' || !c.is_control());
    if let Some((cut, _)) = reason.char_indices().nth(MAX_REASON_CHARS) {
        reason.truncate(cut);
    }
    reason.truncate(reason.trim_end().len());
    reason
}
