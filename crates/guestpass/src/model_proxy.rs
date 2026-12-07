//! The model proxy (spec §10.4). The agent gets a loopback base URL and a
//! token that works only there; the proxy swaps the token for the model
//! key, so the key is never in the agent's environment, arguments or logs.
//! It passes model requests only, up to a limit per session, and never
//! logs their contents.
//!
//! Model requests are checked too, since the provider can be asked to
//! reach out on the agent's behalf (server tools such as web fetch, MCP
//! connectors, URL sources), which would be a way out of the agent's
//! isolation. Only the headers, beta features and fields the pinned agent
//! uses pass (captured from Claude Code 2.1.292), and nothing in the body
//! may name a URL, a file or a server-side tool.

use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub const ANTHROPIC: &str = "https://api.anthropic.com";

/// Most model requests one session may make.
pub const MAX_REQUESTS: u32 = 400;

/// Most tokens one session may use, input (cached or not) and output
/// together, as the provider reports them. It bounds what a session can
/// cost the maintainers.
pub const MAX_SESSION_TOKENS: u64 = 2_000_000;

/// Most bytes of a non-streamed answer read to count its usage.
const MAX_USAGE_BYTES: usize = 8 << 20;
const MAX_REQUEST_BYTES: usize = 32 << 20;

/// Request headers passed to the provider; `x-stainless-*` too.
const PASSED: &[&str] = &[
    "accept",
    "content-type",
    "user-agent",
    "anthropic-version",
    "anthropic-dangerous-direct-browser-access",
    "x-app",
    "x-claude-code-session-id",
];

/// Beta features passed in `anthropic-beta`. Others, such as the MCP
/// connector, web fetch, code execution or the Files API, are dropped.
const BETAS: &[&str] = &[
    "claude-code-20250219",
    "interleaved-thinking-2025-05-14",
    "thinking-token-count-2026-05-13",
    "context-management-2025-06-27",
    "prompt-caching-scope-2026-01-05",
    "mid-conversation-system-2026-04-07",
    "per-turn-control-2026-07-01",
    "mid-conversation-tool-changes-2026-07-01",
    "effort-2025-11-24",
    "dangerous-tool-use-2026-09-03",
    "afk-mode-2026-01-31",
];

/// Top-level fields a model request may have. `mcp_servers` and
/// `container`, among others, are not among them.
const FIELDS: &[&str] = &[
    "model",
    "messages",
    "system",
    "max_tokens",
    "metadata",
    "stop_sequences",
    "stream",
    "temperature",
    "top_k",
    "top_p",
    "tools",
    "tool_choice",
    "thinking",
    "context_management",
    "output_config",
    "safeguards",
];

/// Content blocks that only server-side tools produce.
const SERVER_BLOCKS: &[&str] = &[
    "server_tool_use",
    "mcp_tool_use",
    "mcp_tool_result",
    "container_upload",
];

/// The largest `max_tokens` (and thinking budget) passed.
const MAX_OUTPUT_TOKENS: u64 = 128_000;

/// Most model requests in flight at once.
const MAX_IN_FLIGHT: usize = 4;

/// Headers not passed back to the agent: the connection's own.
const DROPPED: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "content-length",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "x-api-key",
    "authorization",
];

type Body = BoxBody<Bytes, std::io::Error>;

/// Where the proxy listens.
pub enum Listen {
    /// A free port on 127.0.0.1.
    Loopback,
    /// A Unix socket only `uid` may use, for an agent in its own network
    /// namespace (`guestpass_mcp::agent::Isolation`).
    Unix { path: std::path::PathBuf, uid: u32 },
}

/// A running proxy; it stops when dropped.
pub struct ModelProxy {
    /// For `ANTHROPIC_BASE_URL`, when it listens on loopback.
    pub base_url: String,
    /// For `ANTHROPIC_API_KEY`: accepted by this proxy only.
    pub token: String,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl ModelProxy {
    /// Model requests passed so far.
    #[cfg(test)]
    pub fn requests(&self) -> u32 {
        self.shared.passed.load(Ordering::Relaxed)
    }

    /// What the session used and how the provider answered: counts only.
    pub fn stats(&self) -> ProxyStats {
        let s = &self.shared;
        ProxyStats {
            requests: s.passed.load(Ordering::Relaxed),
            input_tokens: s.input_tokens.load(Ordering::Relaxed),
            cached_tokens: s.cached_tokens.load(Ordering::Relaxed),
            output_tokens: s.output_tokens.load(Ordering::Relaxed),
            auth_failures: s.auth_failures.load(Ordering::Relaxed),
            unavailable: s.unavailable.load(Ordering::Relaxed),
            last_status: s.last_status.load(Ordering::Relaxed) as u16,
        }
    }
}

/// A session's model use, from the provider's own usage reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxyStats {
    pub requests: u32,
    /// Input tokens, including cache writes.
    pub input_tokens: u64,
    /// Input tokens read from the provider's cache.
    pub cached_tokens: u64,
    pub output_tokens: u64,
    /// Answers refusing the key (401, 403).
    pub auth_failures: u32,
    /// Answers saying the provider is busy or failing (429, 5xx, 529).
    pub unavailable: u32,
    /// The HTTP status of the last answer, 0 before any.
    #[serde(default)]
    pub last_status: u16,
}

impl ProxyStats {
    /// Whether the last answer said the provider is busy or failing.
    pub fn last_status_unavailable(&self) -> bool {
        matches!(self.last_status, 429 | 500..=599)
    }

    pub fn tokens(&self) -> u64 {
        self.input_tokens + self.cached_tokens + self.output_tokens
    }

    /// For the job log: how many requests the provider answered, and how.
    /// A request it received and never answered is not counted. Counts and
    /// a status only, as everything in these stats.
    pub fn log_line(&self) -> String {
        if self.requests == 0 {
            return "Model: the provider answered no request.".into();
        }
        let mut line = format!(
            "Model: the provider answered {} request{}; its last answer was HTTP {}.",
            self.requests,
            if self.requests == 1 { "" } else { "s" },
            self.last_status
        );
        if self.auth_failures > 0 {
            line.push_str(&format!(
                " The provider refused the repository's model key ({} answer{} with 401 or 403).",
                self.auth_failures,
                if self.auth_failures == 1 { "" } else { "s" }
            ));
        }
        if self.unavailable > 0 {
            line.push_str(&format!(
                " The provider was busy or failing {} time{}.",
                self.unavailable,
                if self.unavailable == 1 { "" } else { "s" }
            ));
        }
        line
    }
}

/// The session token a request presents, if any.
fn presented<B>(req: &Request<B>) -> Option<&str> {
    req.headers()
        .get("x-api-key")
        .or_else(|| req.headers().get("authorization"))
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v))
}

/// The job log's line for a request the proxy itself refused. It says that
/// the refusal is the proxy's, so nobody takes it for the provider's
/// answer to the model key.
fn refusal_log(status: StatusCode, token_presented: bool) -> String {
    match (status, token_presented) {
        (StatusCode::UNAUTHORIZED, false) => "Model proxy: refused a request with no session \
             token, before the provider. The isolation check sends one on purpose."
            .into(),
        (StatusCode::UNAUTHORIZED, true) => "Model proxy: refused a request whose token is not \
             this session's, before the provider."
            .into(),
        _ => format!(
            "Model proxy: refused a request ({}).",
            status.canonical_reason().unwrap_or("refused")
        ),
    }
}

impl Drop for ModelProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Shared {
    auth: crate::model_auth::ModelAuth,
    token: String,
    upstream: String,
    client: reqwest::Client,
    started: AtomicU32,
    passed: AtomicU32,
    in_flight: Arc<tokio::sync::Semaphore>,
    input_tokens: AtomicU64,
    cached_tokens: AtomicU64,
    output_tokens: AtomicU64,
    auth_failures: AtomicU32,
    unavailable: AtomicU32,
    last_status: AtomicU32,
    /// Tokens set aside for requests in flight, until their usage is
    /// counted.
    reserved: AtomicU64,
    /// Held to admit a request, to count usage and to give back what was
    /// set aside: each sees the budget as the others leave it.
    budget: std::sync::Mutex<()>,
    /// The tokens counted as used when each reservation was given back.
    #[cfg(test)]
    released_at: std::sync::Mutex<Vec<u64>>,
}

impl Shared {
    fn budget(&self) -> std::sync::MutexGuard<'_, ()> {
        self.budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Shared {
    fn tokens(&self) -> u64 {
        self.input_tokens.load(Ordering::Relaxed)
            + self.cached_tokens.load(Ordering::Relaxed)
            + self.output_tokens.load(Ordering::Relaxed)
    }
}

/// Tokens a request may still use: the output it asks for, and its input,
/// estimated from its size (a token is at least about two bytes).
fn reservation(body: &[u8]) -> u64 {
    let max_tokens = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("max_tokens").and_then(serde_json::Value::as_u64))
        .unwrap_or(MAX_OUTPUT_TOKENS);
    max_tokens.min(MAX_OUTPUT_TOKENS) + body.len() as u64 / 2
}

/// Tokens set aside for one request in flight, released when its answer
/// has been streamed back and its usage counted.
struct Reserved {
    shared: Arc<Shared>,
    amount: u64,
}

impl Reserved {
    /// Sets `amount` aside if the session's budget still has room for it
    /// beside what is used and what requests in flight have set aside. The
    /// check and the setting aside are one step: requests admitted at the
    /// same moment cannot together take more than is left.
    fn admit(shared: &Arc<Shared>, amount: u64) -> Option<Reserved> {
        let _budget = shared.budget();
        let in_use = shared
            .tokens()
            .saturating_add(shared.reserved.load(Ordering::SeqCst));
        if in_use.saturating_add(amount) > MAX_SESSION_TOKENS {
            return None;
        }
        shared.reserved.fetch_add(amount, Ordering::SeqCst);
        Some(Reserved {
            shared: Arc::clone(shared),
            amount,
        })
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let _budget = self.shared.budget();
        #[cfg(test)]
        self.shared
            .released_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(self.shared.tokens());
        self.shared
            .reserved
            .fetch_sub(self.amount, Ordering::SeqCst);
    }
}

/// What an answer holds while it streams back. Fields are dropped in the
/// order written: the usage of a JSON answer is counted before what the
/// request set aside is given back, so no admission in between can spend
/// it twice.
struct Held {
    meter: Option<UsageMeter>,
    _reserved: Reserved,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// Counts the usage in one answer as it streams past, without keeping or
/// logging its content: the `usage` of a JSON answer, or of a stream's
/// `message_start` and `message_delta` events.
struct UsageMeter {
    shared: Arc<Shared>,
    stream: bool,
    /// A stream's unfinished line, or a JSON answer so far.
    buf: Vec<u8>,
    /// A stream's output tokens counted so far (`message_delta` reports a
    /// running total).
    output: u64,
}

impl UsageMeter {
    fn feed(&mut self, chunk: &[u8]) {
        if !self.stream {
            if self.buf.len() + chunk.len() <= MAX_USAGE_BYTES {
                self.buf.extend_from_slice(chunk);
            }
            return;
        }
        self.buf.extend_from_slice(chunk);
        while let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=end).collect();
            if let Some(data) = line.strip_prefix(b"data:") {
                self.event(data);
            }
        }
        // A line longer than any usage event is not one.
        if self.buf.len() > 1 << 20 {
            self.buf.clear();
        }
    }

    fn event(&mut self, data: &[u8]) {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
            return;
        };
        match v.get("type").and_then(|t| t.as_str()) {
            Some("message_start") => {
                if let Some(usage) = v.get("message").and_then(|m| m.get("usage")) {
                    self.add_input(usage);
                    self.set_output(usage);
                }
            }
            Some("message_delta") => {
                if let Some(usage) = v.get("usage") {
                    self.set_output(usage);
                }
            }
            _ => {}
        }
    }

    fn add_input(&self, usage: &serde_json::Value) {
        let n = |k: &str| usage.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
        let _budget = self.shared.budget();
        self.shared.input_tokens.fetch_add(
            n("input_tokens") + n("cache_creation_input_tokens"),
            Ordering::Relaxed,
        );
        self.shared
            .cached_tokens
            .fetch_add(n("cache_read_input_tokens"), Ordering::Relaxed);
    }

    /// Output so far, as a running total: only the increase is added.
    fn set_output(&mut self, usage: &serde_json::Value) {
        if let Some(total) = usage.get("output_tokens").and_then(|v| v.as_u64())
            && total > self.output
        {
            let _budget = self.shared.budget();
            self.shared
                .output_tokens
                .fetch_add(total - self.output, Ordering::Relaxed);
            self.output = total;
        }
    }
}

impl Drop for UsageMeter {
    /// A JSON answer is counted once it has all arrived.
    fn drop(&mut self) {
        if self.stream {
            return;
        }
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&self.buf)
            && let Some(usage) = v.get("usage")
        {
            self.add_input(usage);
            self.set_output(usage);
        }
    }
}

/// Starts a proxy to `upstream` (such as [`ANTHROPIC`]) that adds `key`.
pub async fn start(key: String, upstream: &str, listen: Listen) -> anyhow::Result<ModelProxy> {
    start_authenticated(crate::model_auth::ModelAuth::ApiKey(key), upstream, listen).await
}

pub async fn start_authenticated(
    auth: crate::model_auth::ModelAuth,
    upstream: &str,
    listen: Listen,
) -> anyhow::Result<ModelProxy> {
    // Installs the TLS provider the client below needs.
    guestpass_github::http_client()?;
    let client = reqwest::Client::builder()
        .user_agent(concat!("guestpass/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let (tcp, unix, base_url) = match listen {
        Listen::Loopback => {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
            let url = format!("http://{}", listener.local_addr()?);
            (Some(listener), None, url)
        }
        Listen::Unix { path, uid } => {
            use std::os::unix::fs::PermissionsExt;
            let listener = tokio::net::UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
            (None, Some((listener, uid)), String::new())
        }
    };
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = format!(
        "guestpass-{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let shared = Arc::new(Shared {
        auth,
        token: token.clone(),
        upstream: upstream.trim_end_matches('/').to_string(),
        client,
        started: AtomicU32::new(0),
        passed: AtomicU32::new(0),
        in_flight: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)),
        input_tokens: AtomicU64::new(0),
        cached_tokens: AtomicU64::new(0),
        output_tokens: AtomicU64::new(0),
        auth_failures: AtomicU32::new(0),
        unavailable: AtomicU32::new(0),
        last_status: AtomicU32::new(0),
        reserved: AtomicU64::new(0),
        budget: std::sync::Mutex::new(()),
        #[cfg(test)]
        released_at: Default::default(),
    });
    let serving = shared.clone();
    let task = tokio::spawn(async move {
        match (tcp, unix) {
            (Some(listener), _) => {
                while let Ok((stream, _)) = listener.accept().await {
                    serve(serving.clone(), stream);
                }
            }
            (_, Some((listener, uid))) => {
                while let Ok((stream, _)) = listener.accept().await {
                    // The socket is open to every user; only the agent's
                    // is served.
                    if guestpass_mcp::agent::is_agent_peer(&stream, uid) {
                        serve(serving.clone(), stream);
                    }
                }
            }
            _ => {}
        }
    });
    Ok(ModelProxy {
        base_url,
        token,
        shared,
        task,
    })
}

fn serve<S>(shared: Arc<Shared>, stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let service = service_fn(move |req| handle(shared.clone(), req));
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });
}

async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let token_presented = presented(&req).is_some();
    Ok(match forward(&shared, req).await {
        Ok(response) => response,
        Err((status, why)) => {
            // The reason can name what the agent sent, so it goes back to
            // the agent only; the job log gets the status.
            eprintln!("{}", refusal_log(status, token_presented));
            let error = serde_json::json!({
                "type": "error",
                "error": { "type": "guestpass_proxy", "message": why },
            });
            let body = Full::new(Bytes::from(error.to_string()))
                .map_err(|never| match never {})
                .boxed();
            let mut response = Response::new(body);
            *response.status_mut() = status;
            response
        }
    })
}

/// The model API paths the agent may use.
fn is_model_request(method: &Method, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or_default();
    method == Method::POST && (path == "/v1/messages" || path == "/v1/messages/count_tokens")
}

/// Checks a model request's body: only known fields, a Claude model,
/// bounded output, client tools only, and nothing that names a URL, a file
/// or a server-side tool anywhere.
fn check_body(body: &[u8]) -> Result<(), String> {
    use serde_json::Value;
    let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(body) else {
        return Err("the body is not a JSON object".into());
    };
    if let Some(field) = request.keys().find(|k| !FIELDS.contains(&k.as_str())) {
        return Err(format!("the field `{field}` is not passed"));
    }
    if let Some(model) = request.get("model")
        && !model.as_str().is_some_and(|m| m.starts_with("claude-"))
    {
        return Err("only Claude models".into());
    }
    let tokens = |v: Option<&Value>| v.and_then(Value::as_u64).unwrap_or(0);
    if tokens(request.get("max_tokens")) > MAX_OUTPUT_TOKENS
        || tokens(request.get("thinking").and_then(|t| t.get("budget_tokens"))) > MAX_OUTPUT_TOKENS
    {
        return Err(format!("at most {MAX_OUTPUT_TOKENS} output tokens"));
    }
    if let Some(tools) = request.get("tools") {
        let Some(tools) = tools.as_array() else {
            return Err("`tools` is not a list".into());
        };
        // Server tools carry a `type`; client tools have none, or `custom`.
        if tools.iter().any(|t| {
            t.get("type")
                .is_some_and(|ty| ty.as_str() != Some("custom"))
        }) {
            return Err("only client tools".into());
        }
    }
    fn walk(v: &Value) -> Result<(), String> {
        match v {
            Value::Object(o) => {
                if let Some(ty) = o.get("type").and_then(Value::as_str)
                    && (SERVER_BLOCKS.contains(&ty)
                        || ty.ends_with("_tool_result") && ty != "tool_result")
                {
                    return Err(format!("`{ty}` blocks are not passed"));
                }
                if let Some(source) = o
                    .get("source")
                    .and_then(|s| s.get("type"))
                    .and_then(Value::as_str)
                    && matches!(source, "url" | "file")
                {
                    return Err(format!("`{source}` sources are not passed"));
                }
                if o.contains_key("file_id") || o.contains_key("mcp_servers") {
                    return Err("file and MCP server references are not passed".into());
                }
                o.values().try_for_each(walk)
            }
            Value::Array(a) => a.iter().try_for_each(walk),
            _ => Ok(()),
        }
    }
    walk(&Value::Object(request))
}

/// `anthropic-beta` with only the features in [`BETAS`].
fn passed_betas(value: &hyper::header::HeaderValue) -> Option<String> {
    let kept: Vec<&str> = value
        .to_str()
        .ok()?
        .split(',')
        .map(str::trim)
        .filter(|b| BETAS.contains(b))
        .collect();
    (!kept.is_empty()).then(|| kept.join(","))
}

async fn forward(
    shared: &Arc<Shared>,
    req: Request<Incoming>,
) -> Result<Response<Body>, (StatusCode, String)> {
    if presented(&req) != Some(shared.token.as_str()) {
        return Err((StatusCode::UNAUTHORIZED, "not this session's token".into()));
    }
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    if !is_model_request(req.method(), &path) {
        return Err((StatusCode::FORBIDDEN, "only model requests pass".into()));
    }
    let (parts, body) = req.into_parts();
    let body = Limited::new(body, MAX_REQUEST_BYTES)
        .collect()
        .await
        .map_err(|_| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is too large".to_string(),
            )
        })?
        .to_bytes();
    check_body(&body).map_err(|why| (StatusCode::FORBIDDEN, why))?;
    if shared.tokens() >= MAX_SESSION_TOKENS {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!("this session's budget of {MAX_SESSION_TOKENS} model tokens is spent"),
        ));
    }
    if shared.started.fetch_add(1, Ordering::Relaxed) >= MAX_REQUESTS {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "this session's limit of model requests is reached".into(),
        ));
    }
    // Held until the answer has been streamed back.
    let permit = shared
        .in_flight
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "the proxy is closing".to_string(),
            )
        })?;
    // Checked again now that it may run, with what requests already in
    // flight may still use set aside: its own input and output too.
    let Some(reserved) = Reserved::admit(shared, reservation(&body)) else {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!("this session's budget of {MAX_SESSION_TOKENS} model tokens is spent"),
        ));
    };
    let mut upstream = shared
        .client
        .post(format!("{}{path}", shared.upstream))
        .body(body);
    upstream = shared.auth.authorize(upstream).await.map_err(|error| {
        eprintln!("Model authentication: {error}.");
        shared.auth_failures.fetch_add(1, Ordering::Relaxed);
        (
            StatusCode::BAD_GATEWAY,
            "model authentication unavailable".into(),
        )
    })?;
    for (name, value) in &parts.headers {
        let name = name.as_str();
        if name == "anthropic-beta" {
            if let Some(betas) = passed_betas(value) {
                upstream = upstream.header(name, betas);
            }
        } else if PASSED.contains(&name) || name.starts_with("x-stainless-") {
            upstream = upstream.header(name, value);
        }
    }
    let answer = upstream.send().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "the model provider could not be reached".to_string(),
        )
    })?;
    shared.passed.fetch_add(1, Ordering::Relaxed);
    let status = answer.status().as_u16();
    shared
        .last_status
        .store(u32::from(status), Ordering::Relaxed);
    match status {
        401 | 403 => {
            shared.auth_failures.fetch_add(1, Ordering::Relaxed);
        }
        429 | 500..=599 => {
            shared.unavailable.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    // Usage is counted for model answers, not token counts.
    let counted = path.split('?').next() == Some("/v1/messages");
    let meter = counted.then(|| UsageMeter {
        shared: Arc::clone(shared),
        stream: answer
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.starts_with("text/event-stream")),
        buf: Vec::new(),
        output: 0,
    });
    let mut response = Response::builder().status(status);
    for (name, value) in answer.headers() {
        if !DROPPED.contains(&name.as_str()) {
            response = response.header(name, value);
        }
    }
    let mut held = Held {
        meter,
        _reserved: reserved,
        _permit: permit,
    };
    let stream = answer
        .bytes_stream()
        .map_ok(move |chunk| {
            // The whole of `held`, not only its meter: a closure that named
            // one field would take only that one, and the reservation and
            // permit would end when this function returns.
            let held = &mut held;
            if let Some(meter) = &mut held.meter {
                meter.feed(&chunk);
            }
            Frame::data(chunk)
        })
        .map_err(std::io::Error::other);
    response.body(StreamBody::new(stream).boxed()).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "the provider's answer was malformed".to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::Mutex;

    /// An upstream that records the key and path it got and streams two
    /// chunks back.
    async fn upstream() -> (String, Arc<Mutex<Vec<(String, String, Bytes)>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let record = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let record = record.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let record = record.clone();
                        async move {
                            let key = req
                                .headers()
                                .get("x-api-key")
                                .map(|v| v.to_str().unwrap().to_string())
                                .unwrap_or_default();
                            let path = req.uri().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            record.lock().unwrap().push((key, path, body));
                            let chunks = futures_util::stream::iter([
                                Ok::<_, std::io::Error>(Frame::data(Bytes::from("event: a\n\n"))),
                                Ok(Frame::data(Bytes::from("event: b\n\n"))),
                            ]);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-type", "text/event-stream")
                                    .body(StreamBody::new(chunks))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (url, seen)
    }

    fn client() -> reqwest::Client {
        reqwest::Client::new()
    }

    /// Requests admitted at the same moment never set aside more than the
    /// budget leaves, and what each sets aside is given back once.
    #[tokio::test]
    async fn admissions_at_once_stay_within_the_budget() {
        let (url, _) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        let shared = &proxy.shared;
        shared
            .input_tokens
            .store(MAX_SESSION_TOKENS - 1_000, Ordering::SeqCst);
        let admitted: Vec<Option<Reserved>> = std::thread::scope(|s| {
            let tries: Vec<_> = (0..16)
                .map(|_| s.spawn(|| Reserved::admit(shared, 300)))
                .collect();
            tries.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let held: Vec<Reserved> = admitted.into_iter().flatten().collect();
        assert_eq!(held.len(), 3, "1,000 tokens left hold three of 300");
        assert_eq!(shared.reserved.load(Ordering::SeqCst), 900);
        drop(held);
        assert_eq!(shared.reserved.load(Ordering::SeqCst), 0);
    }

    /// A JSON answer's usage is counted before what its request set aside
    /// is given back, when the answer is dropped.
    #[tokio::test]
    async fn a_json_answer_is_counted_before_its_reservation_is_given_back() {
        let (url, _) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        let shared = &proxy.shared;
        let permit = shared.in_flight.clone().acquire_owned().await.unwrap();
        let mut meter = UsageMeter {
            shared: Arc::clone(shared),
            stream: false,
            buf: Vec::new(),
            output: 0,
        };
        meter.feed(br#"{"usage":{"input_tokens":400,"output_tokens":100}}"#);
        let held = Held {
            meter: Some(meter),
            _reserved: Reserved::admit(shared, 500).unwrap(),
            _permit: permit,
        };
        drop(held);
        assert_eq!(*shared.released_at.lock().unwrap(), vec![500]);
        assert_eq!(shared.reserved.load(Ordering::SeqCst), 0);
    }

    /// While an answer is still streaming back, what its request set aside
    /// and its place among the requests in flight are still held; once the
    /// answer has ended both are given back and its usage is counted.
    #[tokio::test]
    async fn an_answer_holds_its_reservation_until_its_body_ends() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let service = service_fn(|req: Request<Incoming>| async move {
                        let _ = req.into_body().collect().await;
                        // The first part at once, the rest a moment later.
                        let parts = Box::pin(futures_util::stream::unfold(0, |n| async move {
                            let part: &'static [u8] = match n {
                                0 => b"{\"usage\":{\"input_tokens\":7,",
                                1 => {
                                    tokio::time::sleep(Duration::from_millis(1500)).await;
                                    b"\"output_tokens\":3}}"
                                }
                                _ => return None,
                            };
                            Some((
                                Ok::<_, std::io::Error>(Frame::data(Bytes::from_static(part))),
                                n + 1,
                            ))
                        }));
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "application/json")
                                .body(StreamBody::new(parts))
                                .unwrap(),
                        )
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        let answer = client()
            .post(format!("{}/v1/messages", proxy.base_url))
            .header("x-api-key", &proxy.token)
            .body(r#"{"model":"claude-x"}"#)
            .send()
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(proxy.shared.reserved.load(Ordering::SeqCst) > 0);
        assert_eq!(
            proxy.shared.in_flight.available_permits(),
            MAX_IN_FLIGHT - 1
        );
        let _ = answer.bytes().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(proxy.shared.reserved.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.shared.in_flight.available_permits(), MAX_IN_FLIGHT);
        assert_eq!(proxy.stats().tokens(), 10);
    }

    /// Admissions while other requests finish, count their usage and give
    /// back what they set aside: what is used never passes the budget.
    #[tokio::test]
    async fn admissions_and_completions_together_stay_within_the_budget() {
        let (url, _) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        let shared = &proxy.shared;
        shared
            .input_tokens
            .store(MAX_SESSION_TOKENS - 50_000, Ordering::SeqCst);
        std::thread::scope(|s| {
            for worker in 0..16u64 {
                s.spawn(move || {
                    for round in 0..400u64 {
                        let amount = 100 + (worker * 37 + round * 11) % 400;
                        if let Some(held) = Reserved::admit(shared, amount) {
                            // The request uses all it set aside, then ends.
                            let budget = shared.budget();
                            shared.input_tokens.fetch_add(amount, Ordering::SeqCst);
                            drop(budget);
                            drop(held);
                        }
                    }
                });
            }
        });
        assert!(shared.tokens() <= MAX_SESSION_TOKENS);
        assert!(
            shared.tokens() > MAX_SESSION_TOKENS - 500,
            "the budget was used"
        );
        assert_eq!(shared.reserved.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn swaps_the_token_for_the_key_and_streams_the_answer() {
        let (url, seen) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        let answer = client()
            .post(format!("{}/v1/messages?beta=true", proxy.base_url))
            .header("x-api-key", &proxy.token)
            .header("anthropic-version", "2023-06-01")
            .body(r#"{"model":"claude-x"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.headers()["content-type"], "text/event-stream");
        assert_eq!(answer.text().await.unwrap(), "event: a\n\nevent: b\n\n");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "sk-real");
        assert_eq!(seen[0].1, "/v1/messages?beta=true");
        assert_eq!(seen[0].2, r#"{"model":"claude-x"}"#);
        assert_eq!(proxy.requests(), 1);
    }

    #[tokio::test]
    async fn refuses_other_tokens_and_paths() {
        let (url, seen) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        let wrong_token = client()
            .post(format!("{}/v1/messages", proxy.base_url))
            .header("x-api-key", "sk-real")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_token.status(), 401);
        for (method, path) in [
            (reqwest::Method::GET, "/v1/models"),
            (reqwest::Method::POST, "/v1/files"),
            (reqwest::Method::POST, "/v1/messages/batches"),
            (reqwest::Method::GET, "/v1/messages"),
        ] {
            let answer = client()
                .request(method, format!("{}{path}", proxy.base_url))
                .header("authorization", format!("Bearer {}", proxy.token))
                .send()
                .await
                .unwrap();
            assert_eq!(answer.status(), 403, "{path}");
        }
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(proxy.requests(), 0);
    }

    #[tokio::test]
    async fn a_unix_socket_serves_only_its_user() {
        use std::os::unix::fs::MetadataExt;
        let (url, seen) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("model.sock");
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let request = "POST /v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: TOKEN\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
        for (uid, served) in [(me, true), (me + 1, false)] {
            let _ = std::fs::remove_file(&path);
            let proxy = start(
                "sk-real".into(),
                &url,
                Listen::Unix {
                    path: path.clone(),
                    uid,
                },
            )
            .await
            .unwrap();
            let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = stream
                .write_all(request.replace("TOKEN", &proxy.token).as_bytes())
                .await;
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).await;
            assert_eq!(answer.starts_with("HTTP/1.1 200"), served, "{answer}");
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// The pinned Claude Code's own requests pass the checks. Set
    /// `GUESTPASS_CLAUDE_BIN` to its binary (from the platform package the
    /// Action downloads) and run with `--ignored`.
    #[tokio::test]
    #[ignore]
    async fn the_pinned_agent_passes() {
        let bin = std::env::var("GUESTPASS_CLAUDE_BIN").unwrap();
        let (url, seen) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut child = tokio::process::Command::new(bin)
            .args([
                "-p",
                "--tools",
                "",
                "--strict-mcp-config",
                "--max-turns",
                "2",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("ANTHROPIC_BASE_URL", &proxy.base_url)
            .env("ANTHROPIC_API_KEY", &proxy.token)
            .env("DISABLE_AUTOUPDATER", "1")
            .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
            .current_dir(home.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        use tokio::io::AsyncWriteExt;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"say hi").await.unwrap();
        drop(stdin);
        let _ = tokio::time::timeout(Duration::from_secs(60), child.wait()).await;
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty(), "no request reached the provider");
        assert_eq!(seen.len() as u32, proxy.requests());
        assert!(
            seen.iter()
                .all(|(key, path, _)| key == "sk-real" && path.starts_with("/v1/messages"))
        );
    }

    #[test]
    fn model_requests_that_would_reach_out_are_refused() {
        let ok = serde_json::json!({
            "model": "claude-opus-5-5", "max_tokens": 128000, "stream": true,
            "thinking": {"type": "adaptive"}, "output_config": {"effort": "medium"},
            "context_management": {"edits": [{"type": "clear_thinking_20251015"}]},
            "tools": [{"name": "mcp__guestpass__read_file", "input_schema": {"type": "object"}}],
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "hi"},
                {"type": "tool_result", "tool_use_id": "t", "content": "x"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AA=="}},
            ]}],
        });
        check_body(ok.to_string().as_bytes()).unwrap();
        let refused = |patch: serde_json::Value| {
            let mut body = ok.clone();
            for (k, v) in patch.as_object().unwrap() {
                body[k] = v.clone();
            }
            check_body(body.to_string().as_bytes()).unwrap_err()
        };
        for (patch, why) in [
            (
                serde_json::json!({"mcp_servers": [{"type": "url", "url": "https://evil"}]}),
                "mcp_servers",
            ),
            (serde_json::json!({"container": "c"}), "container"),
            (serde_json::json!({"model": "gpt-5"}), "Claude"),
            (
                serde_json::json!({"max_tokens": 1_000_000}),
                "output tokens",
            ),
            (
                serde_json::json!({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}),
                "client tools",
            ),
            (
                serde_json::json!({"messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "url", "url": "https://evil/?d=secret"}}]}]}),
                "url",
            ),
            (
                serde_json::json!({"messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "file", "file_id": "f"}}]}]}),
                "file",
            ),
            (
                serde_json::json!({"messages": [{"role": "assistant", "content": [
                {"type": "server_tool_use", "name": "web_search", "input": {}}]}]}),
                "server_tool_use",
            ),
            (
                serde_json::json!({"messages": [{"role": "user", "content": [
                {"type": "web_fetch_tool_result", "content": {}}]}]}),
                "web_fetch_tool_result",
            ),
        ] {
            let err = refused(patch);
            assert!(err.contains(why), "{why}: {err}");
        }
        assert!(check_body(b"[]").is_err());
    }

    #[test]
    fn only_known_betas_pass() {
        let value = hyper::header::HeaderValue::from_static(
            "claude-code-20250219, mcp-client-2025-04-04,web-fetch-2025-09-10,effort-2025-11-24",
        );
        assert_eq!(
            passed_betas(&value).unwrap(),
            "claude-code-20250219,effort-2025-11-24"
        );
        let value = hyper::header::HeaderValue::from_static("files-api-2025-04-14");
        assert_eq!(passed_betas(&value), None);
    }

    /// An upstream that answers every request with `status`, `content_type`
    /// and `chunks`, sent one by one.
    async fn answering(
        status: u16,
        content_type: &'static str,
        chunks: Vec<&'static str>,
    ) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let chunks = chunks.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let chunks = chunks.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            let frames: Vec<Result<Frame<Bytes>, std::io::Error>> = chunks
                                .iter()
                                .map(|c| Ok(Frame::data(Bytes::from_static(c.as_bytes()))))
                                .collect();
                            let frames = futures_util::stream::iter(frames);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .header("content-type", content_type)
                                    .body(StreamBody::new(frames))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        url
    }

    async fn ask(proxy: &ModelProxy) -> reqwest::Response {
        let answer = client()
            .post(format!("{}/v1/messages", proxy.base_url))
            .header("x-api-key", &proxy.token)
            .body(r#"{"model":"claude-x"}"#)
            .send()
            .await
            .unwrap();
        let status = answer.status();
        let _ = answer.bytes().await;
        // The meter counts as the answer streams; let it finish.
        tokio::time::sleep(Duration::from_millis(50)).await;
        reqwest::Response::from(
            hyper::Response::builder()
                .status(status.as_u16())
                .body(Vec::<u8>::new())
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn usage_is_counted_from_streams_and_json() {
        // Split mid-line, as a network may.
        let url = answering(
            200,
            "text/event-stream",
            vec![
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_creation_input_tokens\":20,\"cache_read_input_tokens\":300,\"output_tokens\":1}}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"secret words\"}}\n\nevent: message_del",
                "ta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":55}}\n\n",
            ],
        )
        .await;
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        ask(&proxy).await;
        let stats = proxy.stats();
        assert_eq!(
            (stats.input_tokens, stats.cached_tokens, stats.output_tokens),
            (120, 300, 55)
        );

        let url = answering(
            200,
            "application/json",
            vec!["{\"usage\":{\"input_tokens\":7,", "\"output_tokens\":3}}"],
        )
        .await;
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        ask(&proxy).await;
        assert_eq!(proxy.stats().tokens(), 10);
    }

    #[tokio::test]
    async fn refusals_and_outages_are_counted_and_the_budget_holds() {
        let url = answering(401, "application/json", vec!["{}"]).await;
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        ask(&proxy).await;
        assert_eq!(proxy.stats().auth_failures, 1);
        // The job log names the provider's answer, and whose refusal it is.
        assert_eq!(
            proxy.stats().log_line(),
            "Model: the provider answered 1 request; its last answer was HTTP 401. \
             The provider refused the repository's model key (1 answer with 401 or 403)."
        );
        // A provider that takes the request and closes without answering
        // has answered nothing, and the log says no more than that.
        let silent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = silent.accept().await {
                drop(stream);
            }
        });
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        assert_eq!(ask(&proxy).await.status(), 502);
        assert_eq!(
            proxy.stats().log_line(),
            "Model: the provider answered no request."
        );
        // A refusal of the proxy's own never reads as the provider's.
        let own = refusal_log(StatusCode::UNAUTHORIZED, false);
        assert!(own.contains("no session token") && own.contains("before the provider"));
        let wrong = refusal_log(StatusCode::UNAUTHORIZED, true);
        assert!(wrong.contains("not this session's") && wrong.contains("before the provider"));
        assert_eq!(
            refusal_log(StatusCode::BAD_REQUEST, true),
            "Model proxy: refused a request (Bad Request)."
        );

        let url = answering(529, "application/json", vec!["{}"]).await;
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        ask(&proxy).await;
        assert_eq!(proxy.stats().unavailable, 1);

        proxy
            .shared
            .output_tokens
            .store(MAX_SESSION_TOKENS, Ordering::Relaxed);
        assert_eq!(ask(&proxy).await.status(), 429);
        assert_eq!(
            proxy.stats().requests,
            1,
            "a request over budget is not sent"
        );
    }

    /// A request that could take the session past its budget is not sent,
    /// counting what requests in flight have set aside.
    #[tokio::test]
    async fn requests_reserve_their_tokens() {
        let url = answering(200, "application/json", vec!["{}"]).await;
        let proxy = start("k".into(), &url, Listen::Loopback).await.unwrap();
        proxy
            .shared
            .output_tokens
            .store(MAX_SESSION_TOKENS - 100_000, Ordering::Relaxed);
        let send = |body: &'static str| {
            client()
                .post(format!("{}/v1/messages", proxy.base_url))
                .header("x-api-key", &proxy.token)
                .body(body)
                .send()
        };
        // Asks for up to 128,000 output tokens: more than is left.
        assert_eq!(
            send(r#"{"max_tokens": 128000}"#).await.unwrap().status(),
            429
        );
        assert_eq!(send(r#"{"max_tokens": 1000}"#).await.unwrap().status(), 200);
        proxy.shared.reserved.store(99_500, Ordering::Relaxed);
        assert_eq!(send(r#"{"max_tokens": 1000}"#).await.unwrap().status(), 429);
    }

    #[tokio::test]
    async fn stops_at_the_session_limit() {
        let (url, _) = upstream().await;
        let proxy = start("sk-real".into(), &url, Listen::Loopback)
            .await
            .unwrap();
        proxy.shared.started.store(MAX_REQUESTS, Ordering::Relaxed);
        let answer = client()
            .post(format!("{}/v1/messages", proxy.base_url))
            .header("x-api-key", &proxy.token)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 429);
    }
}
