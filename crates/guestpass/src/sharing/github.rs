//! Built-in GitHub MCP connector with host-side token custody and repository/PR pinning.
//!
//! Credentials remain strictly in host memory and never cross to the guest or any child
//! process. At startup the repository's numeric ID is pinned so renames or transfers
//! cannot redirect access. All endpoints are strictly constructed REST paths with
//! read-only tools enabled by default and comment-only writes behind an explicit flag.

use anyhow::{Result, bail, ensure};
use guestpass_manifest::Target;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const DEFAULT_API_BASE: &str = "https://api.github.com";
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_LOG_BYTES: usize = 128 * 1024;
const MAX_COMMENT_BYTES: usize = 8 * 1024;
const MAX_TOKEN_FILE_BYTES: usize = 4096;
// As much of a refusal as is read to see whether it names a rate limit.
const MAX_REFUSAL_BYTES: usize = 8 * 1024;
const REPO_PIN_CACHE: Duration = Duration::from_secs(30);
const USER_AGENT: &str = concat!("guestpass/", env!("CARGO_PKG_VERSION"));
// GitHub gives an account 5,000 requests an hour, and the owner's own
// tools draw on the same allowance. Once fewer than this many are left,
// the connector makes no request until the allowance resets, so a
// guest's session cannot leave the owner without any.
const RATE_LIMIT_FLOOR: u64 = 500;
// The connector's own budget: at most this many requests in any minute.
// One `gh_get_pr` is up to six requests. A session uses at most 1,800
// requests an hour.
const REQUESTS_PER_MINUTE: usize = 30;
/// The most workflow runs `gh_list_runs` gives.
const MAX_RUNS: u64 = 20;
/// The pull requests asked for when looking for another with the same
/// head. A full page is taken as one there may be.
const SAME_HEAD_PAGE: usize = 30;
const MINUTE: Duration = Duration::from_secs(60);
// A pause lasts at least this long, also when GitHub names no time, or
// one already past by this clock.
const MIN_PAUSE: Duration = Duration::from_secs(60);
// The longest wait taken from the time GitHub says the allowance resets:
// its window is an hour, and this machine's clock may be off. A time
// GitHub says to wait (`Retry-After`) is kept as it is said.
const MAX_RESET_WAIT: Duration = Duration::from_secs(60 * 60);
// A time to wait too long to be added to the clock: longer than any
// session.
const FAR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// A failure a guest's agent is expected to meet and can act on. It is
/// given to the agent as a tool result marked as an error, in the fixed
/// words below: nothing of GitHub's answer, of an address or of the token
/// is in them. Every other failure stays an error, which a guest is told
/// only as a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    NotFound,
    FileTooLarge,
    AnswerTooLarge,
    NotText,
    RateLimited,
    OwnerReserve,
    TooFast,
    PinnedRef,
}

impl Expected {
    fn message(self) -> &'static str {
        match self {
            Self::NotFound => {
                "Not found: GitHub has nothing at that path, number or ref in this repository."
            }
            Self::FileTooLarge => "The file exceeds the 256 KiB read limit.",
            Self::AnswerTooLarge => {
                "GitHub's answer is larger than this connector reads (512 KiB)."
            }
            Self::NotText => "The file is not UTF-8 text; binary files are not supported.",
            Self::RateLimited => {
                "GitHub's rate limit is reached. No request is made until it resets; try again later."
            }
            Self::OwnerReserve => {
                "GitHub requests are paused: what is left of this hour's allowance is kept for the repository owner. Try again later."
            }
            Self::TooFast => {
                "Too many GitHub requests in a short time. Wait a minute, then try again."
            }
            Self::PinnedRef => {
                "This session is held to one pull request: files are read at its head, and `ref` cannot name another commit."
            }
        }
    }
}

impl std::fmt::Display for Expected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Expected {}

/// The head of a pull request: its commit, branch and the repository
/// they are in, a fork's for a pull request from one. A workflow run
/// belongs to the pull request when all three are the run's. GitHub
/// leaves a run's list of pull requests empty for one from a fork, so
/// that list is not used.
#[derive(Debug)]
struct PrHead {
    sha: String,
    branch: String,
    repo_id: u64,
}

impl PrHead {
    fn ran(&self, run: &Value) -> bool {
        run["head_sha"].as_str() == Some(self.sha.as_str())
            && run["head_branch"].as_str() == Some(self.branch.as_str())
            && run["head_repository"]["id"].as_u64() == Some(self.repo_id)
    }

    /// Whether another pull request's `head` is this one's branch, at
    /// any commit: that one may have been at this commit before.
    fn same_branch(&self, head: &Value) -> bool {
        head["ref"].as_str() == Some(self.branch.as_str())
            && head["repo"]["id"].as_u64() == Some(self.repo_id)
    }
}

/// The requests the connector may still make: its own budget for a
/// minute, and a pause while GitHub's limit is reached or near.
#[derive(Debug)]
struct Budget {
    /// When each request of the last minute was made, oldest first.
    sent: std::collections::VecDeque<Instant>,
    /// No request is made before this time, and why.
    paused: Option<(Instant, Expected)>,
}

impl Budget {
    fn new() -> Self {
        Self {
            sent: std::collections::VecDeque::new(),
            paused: None,
        }
    }

    /// Takes one request from the budget, or says why none may be made.
    fn admit(&mut self, now: Instant) -> Result<(), Expected> {
        if let Some((until, reason)) = self.paused {
            if now < until {
                return Err(reason);
            }
            self.paused = None;
        }
        while self
            .sent
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= MINUTE)
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= REQUESTS_PER_MINUTE {
            return Err(Expected::TooFast);
        }
        self.sent.push_back(now);
        Ok(())
    }

    /// Reads what a response says of the owner's allowance. A limit that
    /// is reached, or an allowance under the floor, pauses requests.
    /// `clock` is this machine's time, in seconds since 1970.
    fn note(
        &mut self,
        now: Instant,
        clock: u64,
        status: reqwest::StatusCode,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<Expected> {
        let number = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
        };
        let remaining = number("x-ratelimit-remaining");
        // GitHub answers 429, or 403 with nothing remaining or with a
        // time to wait, when a limit is reached.
        let limited = status == reqwest::StatusCode::TOO_MANY_REQUESTS
            || (status == reqwest::StatusCode::FORBIDDEN
                && (remaining == Some(0) || headers.contains_key("retry-after")));
        let under_floor = remaining.is_some_and(|left| left < RATE_LIMIT_FLOOR);
        let reason = if limited {
            Expected::RateLimited
        } else if under_floor {
            Expected::OwnerReserve
        } else {
            return None;
        };
        // The time GitHub says to wait. With the allowance under the
        // floor, also the time until it resets: the later of the two.
        let said = number("retry-after").map(Duration::from_secs);
        let until_reset = number("x-ratelimit-reset")
            .filter(|_| under_floor)
            .map(|at| Duration::from_secs(at.saturating_sub(clock)).min(MAX_RESET_WAIT));
        let wait = said
            .into_iter()
            .chain(until_reset)
            .max()
            .unwrap_or(MIN_PAUSE)
            .max(MIN_PAUSE);
        self.pause(now, wait, reason);
        limited.then_some(reason)
    }

    /// No request for this long from now. Answers may come out of order:
    /// a pause already set for longer is not made shorter.
    fn pause(&mut self, now: Instant, wait: Duration, reason: Expected) {
        let until = now.checked_add(wait).unwrap_or(now + FAR);
        if self.paused.is_none_or(|(set, _)| set < until) {
            self.paused = Some((until, reason));
        }
    }
}

/// Whether a refusal is GitHub saying a rate limit is reached. It can say
/// so in its message alone, with allowance left and no time to wait.
fn names_rate_limit(body: &[u8]) -> bool {
    let said = match serde_json::from_slice::<Value>(body) {
        Ok(answer) => answer["message"].as_str().unwrap_or_default().to_string(),
        Err(_) => String::from_utf8_lossy(body).into_owned(),
    };
    said.to_ascii_lowercase().contains("rate limit")
}

/// A response body, read up to a cap.
struct Body {
    bytes: Vec<u8>,
    /// The body was longer than the cap: `bytes` is not all of it.
    truncated: bool,
}

/// A list that is one part of an answer, or the fixed reason it could not
/// be had. A part that failed is said to have failed: an empty list would
/// tell the guest's agent there is nothing there.
fn part(result: Result<Value>) -> (Vec<Value>, Option<&'static str>) {
    match result {
        Ok(Value::Array(list)) => (list, None),
        Ok(_) => (Vec::new(), Some("GitHub's answer was not a list.")),
        Err(error) => (
            Vec::new(),
            Some(match error.downcast_ref::<Expected>() {
                Some(expected) => expected.message(),
                None => "The request to GitHub failed.",
            }),
        ),
    }
}

/// A 404 is the guest's agent naming something that is not there, and is
/// said as that. Any other failure stays an error.
fn ensure_success(status: reqwest::StatusCode) -> Result<()> {
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(Expected::NotFound.into());
    }
    ensure!(
        status.is_success(),
        "GitHub API returned HTTP {}",
        status.as_u16()
    );
    Ok(())
}

#[derive(Clone, Debug)]
pub(super) struct Options {
    pub repo: String,
    pub pr: Option<u64>,
    pub allow_comments: bool,
    pub token_file: Option<PathBuf>,
    pub api_base: Option<String>,
}

/// Whether a tool of the connector changes something on GitHub. Such a
/// tool waits for the owner's approval at each call.
pub(super) fn writes(tool: &str) -> bool {
    tool == "gh_comment_pr"
}

pub(super) struct Connector {
    owner: String,
    repo: String,
    repo_id: u64,
    pr: Option<u64>,
    allow_comments: bool,
    api_base: reqwest::Url,
    token: String,
    http: reqwest::Client,
    pin_verified_at: Mutex<Instant>,
    budget: Mutex<Budget>,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubConnector")
            .field("owner", &self.owner)
            .field("repo", &self.repo)
            .field("repo_id", &self.repo_id)
            .field("pr", &self.pr)
            .field("allow_comments", &self.allow_comments)
            .field("api_base", &self.api_base.as_str())
            .finish()
    }
}

pub(super) fn parse_repo_spec(spec: &str) -> Result<(String, String)> {
    let trimmed = spec.trim().trim_end_matches(".git");
    let mut parts = trimmed.split('/');
    let owner = parts.next().unwrap_or("");
    let repo = parts.next().unwrap_or("");
    ensure!(
        parts.next().is_none() && is_segment(owner) && is_segment(repo),
        "expected GitHub repository as OWNER/REPO"
    );
    Ok((owner.to_string(), repo.to_string()))
}

fn parse_github_remote_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    // `scheme://[user-info@]host/path`, or git's short `[user@]host:path`.
    let (authority, rest) = match trimmed.split_once("://") {
        Some((scheme, after)) => {
            if !matches!(scheme, "https" | "http" | "ssh" | "git") {
                return None;
            }
            after.split_once('/')?
        }
        None => trimmed.split_once(':')?,
    };
    // A remote may carry a user name, or a name and a token. Neither says
    // which repository it is: only the host after the last `@` is matched.
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host != "github.com" {
        return None;
    }
    let cleaned = rest.trim_matches('/');
    parse_repo_spec(cleaned).ok()
}

fn git_config_path(project_root: &Path) -> Option<PathBuf> {
    let dot_git = project_root.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git.join("config"));
    }
    if meta.is_file() && meta.len() <= 4096 {
        let content = std::fs::read_to_string(&dot_git).ok()?;
        let gitdir_raw = content
            .lines()
            .find_map(|line| line.trim().strip_prefix("gitdir:"))?
            .trim();
        let gitdir = if Path::new(gitdir_raw).is_absolute() {
            PathBuf::from(gitdir_raw)
        } else {
            project_root.join(gitdir_raw)
        };
        let commondir_file = gitdir.join("commondir");
        if let Ok(common_raw) = std::fs::read_to_string(&commondir_file) {
            let common_raw = common_raw.trim();
            if !common_raw.is_empty() {
                let common = if Path::new(common_raw).is_absolute() {
                    PathBuf::from(common_raw)
                } else {
                    gitdir.join(common_raw)
                };
                let cfg = common.join("config");
                if cfg.is_file() {
                    return Some(cfg);
                }
            }
        }
        return Some(gitdir.join("config"));
    }
    None
}

pub(super) fn detect_repo_from_git(project_root: &Path) -> Result<(String, String)> {
    let cfg_path = git_config_path(project_root).ok_or_else(|| {
        anyhow::anyhow!(
            "could not find .git/config in {}; pass --github OWNER/REPO explicitly",
            project_root.display()
        )
    })?;
    let meta = std::fs::metadata(&cfg_path)?;
    ensure!(
        meta.is_file() && meta.len() <= 256 * 1024,
        "git config is unreadable"
    );
    let content = std::fs::read_to_string(&cfg_path)?;
    let mut in_origin = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let header = trimmed[1..trimmed.len() - 1].trim();
            in_origin = header.eq_ignore_ascii_case("remote \"origin\"");
            continue;
        }
        if in_origin
            && let Some((key, value)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            if let Some(repo) = parse_github_remote_url(value) {
                return Ok(repo);
            }
            // The address is not printed: it may hold a credential.
            bail!(
                "origin remote is not a github.com repository; pass --github OWNER/REPO explicitly"
            );
        }
    }
    bail!("no [remote \"origin\"] url found in git config; pass --github OWNER/REPO explicitly")
}

pub(super) fn resolve_repo_spec(spec: &str, project_root: &Path) -> Result<(String, String)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "." {
        detect_repo_from_git(project_root)
    } else {
        parse_repo_spec(trimmed)
    }
}

fn is_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_git_ref(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value.len() <= 200
            && !value.contains("..")
            && !value.starts_with('/')
            && !value.ends_with('/')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/')),
        "invalid git ref"
    );
    Ok(value)
}

fn validate_repo_path(path: &str) -> Result<String> {
    let trimmed = path.trim_matches('/');
    ensure!(trimmed.len() <= 512, "path too long");
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        ensure!(
            !segment.is_empty() && segment != "." && segment != "..",
            "invalid repository path"
        );
        // A name, never syntax: nothing in it is read as an escape, a
        // query or another separator. `%2e%2e` is two dots to a URL.
        ensure!(
            !segment
                .chars()
                .any(|c| c.is_control() || matches!(c, '%' | '\\' | '?' | '#')),
            "invalid repository path"
        );
        ensure!(
            !segment.eq_ignore_ascii_case(".git")
                && !segment.eq_ignore_ascii_case(".guestpass")
                && !guestpass_sandbox::is_secret_name(segment),
            "path is blocked by secret-file policy"
        );
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

fn is_visible_repo_path(path: &str) -> bool {
    validate_repo_path(path).is_ok()
}

fn read_token_file(path: &Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_TOKEN_FILE_BYTES as u64 && meta.mode() & 0o077 == 0,
        "GitHub token file must be a private regular file (chmod 600)"
    );
    let mut raw = String::new();
    std::fs::File::open(path)?
        .take((MAX_TOKEN_FILE_BYTES + 1) as u64)
        .read_to_string(&mut raw)?;
    let token = raw.trim().to_string();
    ensure!(!token.is_empty(), "GitHub token file is empty");
    Ok(token)
}

fn resolve_token(token_file: Option<&Path>, project_root: &Path) -> Result<String> {
    if let Some(path) = token_file {
        return read_token_file(path);
    }
    if let Ok(token) = std::env::var("GITHUB_TOKEN") {
        let trimmed = token.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    if let Some(token) = crate::share::gh_token(Some(project_root)) {
        return Ok(token);
    }
    bail!(
        "no GitHub token found; sign in with `gh auth login`, set GITHUB_TOKEN, or pass --github-token-file"
    )
}

fn parse_u64_arg(args: &Value, key: &str, default: Option<u64>, max: u64) -> Result<u64> {
    let val = match args.get(key) {
        Some(v) => v
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("{key} must be a positive integer"))?,
        None => default.ok_or_else(|| anyhow::anyhow!("{key} is required"))?,
    };
    ensure!(val >= 1 && val <= max, "{key} must be between 1 and {max}");
    Ok(val)
}

impl Connector {
    pub(super) async fn open(options: &Options, project_root: &Path) -> Result<Self> {
        let (owner, repo) = resolve_repo_spec(&options.repo, project_root)?;
        if let Some(pr) = options.pr {
            ensure!(pr >= 1, "--pr must be a positive pull request number");
        }
        let api_base_str = options.api_base.as_deref().unwrap_or(DEFAULT_API_BASE);
        let api_base = super::upstream::validate_url(api_base_str)?;
        let token = resolve_token(options.token_file.as_deref(), project_root)?;
        let http = super::http_client_builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .build()?;

        let mut connector = Self {
            owner,
            repo,
            repo_id: 0,
            pr: options.pr,
            allow_comments: options.allow_comments,
            api_base,
            token,
            http,
            pin_verified_at: Mutex::new(Instant::now()),
            budget: Mutex::new(Budget::new()),
        };
        let meta = connector.repo_meta().await?;
        let repo_id = meta["id"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("GitHub repository response is missing numeric id"))?;
        connector.repo_id = repo_id;
        *connector
            .pin_verified_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        if let Some(pr) = connector.pr {
            // Confirm the pinned PR exists in this repository before exposing tools.
            let _ = connector
                .get_json(&connector.repo_path(&format!("pulls/{pr}")), &[])
                .await?;
        }
        Ok(connector)
    }

    pub(super) fn token(&self) -> &str {
        &self.token
    }

    pub(super) fn scope_summary(&self) -> String {
        match self.pr {
            Some(pr) => format!("{}/{}#{} (id {})", self.owner, self.repo, pr, self.repo_id),
            None => format!("{}/{} (id {})", self.owner, self.repo, self.repo_id),
        }
    }

    /// The API path of `suffix` in the approved repository. Once its
    /// numeric ID is known, every request names the repository by that ID:
    /// a name that is renamed or given to another repository cannot move a
    /// request elsewhere. The name is used only to find the ID at the start.
    fn repo_path(&self, suffix: &str) -> String {
        let suffix = suffix.trim_start_matches('/');
        let repo = match self.repo_id {
            0 => format!("repos/{}/{}", self.owner, self.repo),
            id => format!("repositories/{id}"),
        };
        if suffix.is_empty() {
            repo
        } else {
            format!("{repo}/{suffix}")
        }
    }

    /// The address of one API path. Each part of the path is added as a
    /// name and encoded as one: a part that is `.` or `..`, in any
    /// spelling, cannot move the request to another repository, because
    /// nothing in a part is read as path syntax.
    fn url_for(&self, path: &str, query: &[(&str, String)]) -> Result<reqwest::Url> {
        let mut url = self.api_base.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("invalid API address"))?;
            segments.pop_if_empty();
            for segment in path.split('/').filter(|segment| !segment.is_empty()) {
                ensure!(segment != "." && segment != "..", "invalid API path");
                segments.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Body> {
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            let room = max_bytes.saturating_sub(bytes.len());
            if chunk.len() > room {
                bytes.extend_from_slice(&chunk[..room]);
                return Ok(Body {
                    bytes,
                    truncated: true,
                });
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Body {
            bytes,
            truncated: false,
        })
    }

    /// The JSON of an answer. One that failed, or that was cut at the
    /// cap, is an error and never read as a shorter answer.
    async fn json_body(resp: reqwest::Response) -> Result<Value> {
        let status = resp.status();
        let body = Self::read_bounded_body(resp, MAX_RESPONSE_BYTES).await?;
        ensure_success(status)?;
        if body.truncated {
            return Err(Expected::AnswerTooLarge.into());
        }
        Ok(serde_json::from_slice(&body.bytes)?)
    }

    async fn send_authed(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        accept: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response> {
        let url = self.url_for(path, query)?;
        // Before anything is sent: a request over the budget, or during a
        // pause, does not reach GitHub.
        self.budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(Instant::now())?;
        let mut req = self
            .http
            .request(method, url)
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(&self.token);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await?;
        let limited = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note(
                Instant::now(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
                resp.status(),
                resp.headers(),
            );
        if let Some(reason) = limited {
            return Err(reason.into());
        }
        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            // No header said it was the rate limit. GitHub's message may:
            // it is read for that and for nothing else, and none of it
            // is passed on.
            let body = Self::read_bounded_body(resp, MAX_REFUSAL_BYTES).await?;
            if names_rate_limit(&body.bytes) {
                self.budget
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pause(Instant::now(), MIN_PAUSE, Expected::RateLimited);
                return Err(Expected::RateLimited.into());
            }
            bail!("GitHub API returned HTTP 403");
        }
        Ok(resp)
    }

    async fn get_json(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        let resp = self
            .send_authed(
                reqwest::Method::GET,
                path,
                query,
                "application/vnd.github+json",
                None,
            )
            .await?;
        Self::json_body(resp).await
    }

    async fn post_json(&self, path: &str, payload: Value) -> Result<Value> {
        let resp = self
            .send_authed(
                reqwest::Method::POST,
                path,
                &[],
                "application/vnd.github+json",
                Some(payload),
            )
            .await?;
        Self::json_body(resp).await
    }

    /// The repository as GitHub has it. One that is not there is not
    /// something the guest's agent named wrongly: it stays an error, and
    /// is not told to the agent as "not found".
    async fn repo_meta(&self) -> Result<Value> {
        self.get_json(&self.repo_path(""), &[])
            .await
            .map_err(|error| match error.downcast_ref::<Expected>() {
                Some(Expected::NotFound) => {
                    anyhow::anyhow!("GitHub repository not found, or the token cannot read it")
                }
                _ => error,
            })
    }

    async fn verify_repo_pin(&self, force: bool) -> Result<()> {
        if !force {
            let last = *self
                .pin_verified_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.elapsed() < REPO_PIN_CACHE {
                return Ok(());
            }
        }
        let meta = self.repo_meta().await?;
        ensure!(
            meta["id"].as_u64() == Some(self.repo_id),
            "GitHub repository identity changed; restart sharing to re-verify"
        );
        *self
            .pin_verified_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        Ok(())
    }

    pub(super) fn targets(&self) -> Vec<Target> {
        let mut out = Vec::new();
        let repo_label = format!("{}/{}", self.owner, self.repo);
        let mut fixed_repo = BTreeMap::new();
        fixed_repo.insert("repository".to_string(), json!(repo_label));

        let mut push_tool = |name: &str,
                             description: String,
                             mut schema: Value,
                             extra_fixed: Option<(&str, Value)>| {
            let mut fixed = fixed_repo.clone();
            if let Some(props) = schema["properties"].as_object_mut() {
                props.insert(
                    "repository".to_string(),
                    json!({"type": "string", "description": "Pinned GitHub repository (OWNER/REPO)"}),
                );
                if let Some((k, v)) = &extra_fixed {
                    props
                        .entry((*k).to_string())
                        .or_insert_with(|| json!({"type": "integer", "minimum": 1}));
                    fixed.insert((*k).to_string(), v.clone());
                }
            }
            out.push(Target::Mcp {
                server: "github".to_string(),
                tool: name.to_string(),
                fixed,
                definition: json!({
                    "name": name,
                    "description": description,
                    "inputSchema": schema,
                }),
            });
        };

        // PR inspection (pinned to --pr when specified).
        let pr_schema = json!({
            "type": "object",
            "properties": {
                "number": {"type": "integer", "minimum": 1, "description": "Pull request number"},
                "include_diff": {"type": "boolean", "description": "Include changed file patches (truncated to size limit)"}
            },
            "required": ["number"],
            "additionalProperties": false
        });
        push_tool(
            "gh_get_pr",
            match self.pr {
                Some(pr) => format!(
                    "Inspect PR #{pr} in {repo_label}: metadata, changed files, review comments, and check statuses."
                ),
                None => format!(
                    "Inspect a pull request in {repo_label}: metadata, changed files, review comments, and check statuses."
                ),
            },
            pr_schema,
            self.pr.map(|pr| ("number", json!(pr))),
        );

        if self.pr.is_none() {
            push_tool(
                "gh_list_prs",
                format!("List pull requests in {repo_label} (read-only)."),
                json!({
                    "type": "object",
                    "properties": {
                        "state": {"type": "string", "enum": ["open", "closed", "all"]},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 30}
                    },
                    "additionalProperties": false
                }),
                None,
            );
            push_tool(
                "gh_list_issues",
                format!("List issues in {repo_label} (read-only)."),
                json!({
                    "type": "object",
                    "properties": {
                        "state": {"type": "string", "enum": ["open", "closed", "all"]},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 30}
                    },
                    "additionalProperties": false
                }),
                None,
            );
            push_tool(
                "gh_get_issue",
                format!("Inspect an issue and its comments in {repo_label} (read-only)."),
                json!({
                    "type": "object",
                    "properties": {
                        "number": {"type": "integer", "minimum": 1}
                    },
                    "required": ["number"],
                    "additionalProperties": false
                }),
                None,
            );
        }

        push_tool(
            "gh_get_file",
            format!("Read a UTF-8 file from {repo_label} (secret filenames blocked, max 256 KiB)."),
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Repository-relative file path"},
                    "ref": {"type": "string", "description": "Optional branch, tag, or commit SHA"}
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            None,
        );

        push_tool(
            "gh_list_tree",
            format!("List files and directories inside {repo_label} (secret filenames omitted)."),
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Repository-relative directory path (empty for root)"},
                    "ref": {"type": "string", "description": "Optional branch, tag, or commit SHA"}
                },
                "additionalProperties": false
            }),
            None,
        );

        push_tool(
            "gh_list_runs",
            match self.pr {
                Some(pr) => {
                    format!("List GitHub Actions workflow runs for PR #{pr} in {repo_label}.")
                }
                None => format!("List recent GitHub Actions workflow runs in {repo_label}."),
            },
            json!({
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 20}
                },
                "additionalProperties": false
            }),
            self.pr.map(|pr| ("pr", json!(pr))),
        );

        push_tool(
            "gh_get_job_logs",
            format!("Fetch bounded logs for a GitHub Actions job in {repo_label} (max 128 KiB)."),
            json!({
                "type": "object",
                "properties": {
                    "job_id": {"type": "integer", "minimum": 1}
                },
                "required": ["job_id"],
                "additionalProperties": false
            }),
            None,
        );

        if self.pr.is_none() {
            push_tool(
                "gh_compare",
                format!("Compare two refs in {repo_label} (commits and changed file summary)."),
                json!({
                    "type": "object",
                    "properties": {
                        "base": {"type": "string"},
                        "head": {"type": "string"}
                    },
                    "required": ["base", "head"],
                    "additionalProperties": false
                }),
                None,
            );
        }

        if self.allow_comments {
            let comment_schema = json!({
                "type": "object",
                "properties": {
                    "number": {"type": "integer", "minimum": 1},
                    "body": {"type": "string", "minLength": 1, "maxLength": 8192}
                },
                "required": ["number", "body"],
                "additionalProperties": false
            });
            push_tool(
                "gh_comment_pr",
                match self.pr {
                    Some(pr) => format!(
                        "Post a comment on PR #{pr} in {repo_label}. Cannot merge, approve, or close."
                    ),
                    None => format!(
                        "Post a comment on a pull request or issue in {repo_label}. Cannot merge, approve, or close."
                    ),
                },
                comment_schema,
                self.pr.map(|pr| ("number", json!(pr))),
            );
        }

        out
    }

    /// A failure the guest's agent is expected to meet is a tool result
    /// marked as an error, in fixed words, so the agent knows what
    /// happened and does not ask again in vain. Any other is an error.
    pub(super) async fn call(&self, tool: &str, args: &Value) -> Result<Value> {
        match self.call_tool(tool, args).await {
            Ok(result) => Ok(result),
            Err(error) => match error.downcast_ref::<Expected>() {
                Some(expected) => Ok(json!({
                    "content": [{"type": "text", "text": expected.message()}],
                    "isError": true
                })),
                None => Err(error),
            },
        }
    }

    async fn call_tool(&self, tool: &str, args: &Value) -> Result<Value> {
        let is_write = writes(tool);
        self.verify_repo_pin(is_write).await?;
        let structured = match tool {
            "gh_get_pr" => self.call_get_pr(args).await?,
            "gh_list_prs" => {
                ensure!(self.pr.is_none(), "session is pinned to a single PR");
                self.call_list_prs(args).await?
            }
            "gh_list_issues" => {
                ensure!(self.pr.is_none(), "session is pinned to a single PR");
                self.call_list_issues(args).await?
            }
            "gh_get_issue" => {
                ensure!(self.pr.is_none(), "session is pinned to a single PR");
                self.call_get_issue(args).await?
            }
            "gh_get_file" => self.call_get_file(args).await?,
            "gh_list_tree" => self.call_list_tree(args).await?,
            "gh_list_runs" => self.call_list_runs(args).await?,
            "gh_get_job_logs" => self.call_get_job_logs(args).await?,
            "gh_compare" => {
                ensure!(self.pr.is_none(), "session is pinned to a single PR");
                self.call_compare(args).await?
            }
            "gh_comment_pr" => {
                ensure!(self.allow_comments, "comment posting is not enabled");
                self.call_comment_pr(args).await?
            }
            _ => bail!("unknown GitHub tool: {tool}"),
        };
        let text = serde_json::to_string_pretty(&structured)?;
        Ok(json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
            "isError": false
        }))
    }

    async fn call_get_pr(&self, args: &Value) -> Result<Value> {
        let number = match self.pr {
            Some(pinned) => pinned,
            None => parse_u64_arg(args, "number", None, u64::MAX)?,
        };
        let include_diff = args
            .get("include_diff")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let pr = self
            .get_json(&self.repo_path(&format!("pulls/{number}")), &[])
            .await?;
        let files_raw = self
            .get_json(
                &self.repo_path(&format!("pulls/{number}/files")),
                &[("per_page", "50".to_string())],
            )
            .await?;
        let (comments_raw, comments_unavailable) = part(
            self.get_json(
                &self.repo_path(&format!("issues/{number}/comments")),
                &[("per_page", "30".to_string())],
            )
            .await,
        );
        // Comments made on lines of the diff are another list at GitHub
        // than the conversation's.
        let (review_raw, review_comments_unavailable) = part(
            self.get_json(
                &self.repo_path(&format!("pulls/{number}/comments")),
                &[("per_page", "50".to_string())],
            )
            .await,
        );
        let head_sha = pr["head"]["sha"].as_str().unwrap_or("");
        let (checks_raw, checks_unavailable) =
            if !head_sha.is_empty() && validate_git_ref(head_sha).is_ok() {
                part(
                    self.get_json(
                        &self.repo_path(&format!("commits/{head_sha}/check-runs")),
                        &[("per_page", "30".to_string())],
                    )
                    .await
                    .map(|mut v| v["check_runs"].take()),
                )
            } else {
                (
                    Vec::new(),
                    Some("The pull request has no head commit to look up."),
                )
            };
        let checks: Vec<Value> = checks_raw
            .iter()
            .map(|c| {
                json!({
                    "id": c["id"],
                    "name": c["name"],
                    "status": c["status"],
                    "conclusion": c["conclusion"],
                })
            })
            .collect();

        let mut remaining_patch = 64 * 1024usize;
        let files: Vec<Value> = files_raw
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| {
                let filename = f["filename"].as_str()?;
                if !is_visible_repo_path(filename) {
                    return Some(json!({
                        "filename": filename,
                        "status": f["status"],
                        "redacted": "blocked by secret-file policy"
                    }));
                }
                let patch = if include_diff && remaining_patch > 0 {
                    f["patch"].as_str().map(|p| {
                        if p.len() <= remaining_patch {
                            remaining_patch -= p.len();
                            p.to_string()
                        } else {
                            let mut cut = remaining_patch;
                            while cut > 0 && !p.is_char_boundary(cut) {
                                cut -= 1;
                            }
                            remaining_patch = 0;
                            format!("{}\n... (truncated)", &p[..cut])
                        }
                    })
                } else {
                    None
                };
                Some(json!({
                    "filename": filename,
                    "status": f["status"],
                    "additions": f["additions"],
                    "deletions": f["deletions"],
                    "patch": patch,
                }))
            })
            .collect();

        let comments: Vec<Value> = comments_raw
            .iter()
            .map(|c| {
                json!({
                    "id": c["id"],
                    "author": c["user"]["login"],
                    "created_at": c["created_at"],
                    "body": c["body"],
                })
            })
            .collect();

        let review_comments: Vec<Value> = review_raw
            .iter()
            .filter(|c| c["path"].as_str().is_some_and(is_visible_repo_path))
            .map(|c| {
                json!({
                    "id": c["id"],
                    "author": c["user"]["login"],
                    "created_at": c["created_at"],
                    "path": c["path"],
                    "line": c["line"],
                    "side": c["side"],
                    "in_reply_to": c["in_reply_to_id"],
                    "body": c["body"],
                })
            })
            .collect();

        let mut out = json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "number": pr["number"],
            "title": pr["title"],
            "state": pr["state"],
            "draft": pr["draft"],
            "author": pr["user"]["login"],
            "base": pr["base"]["ref"],
            "head": pr["head"]["ref"],
            "head_sha": head_sha,
            "body": pr["body"],
            "checks": checks,
            "files": files,
            "comments": comments,
            "review_comments": review_comments,
        });
        // Present only for a part that could not be had: its list above
        // is then empty because it is unknown, not because it is empty.
        for (field, reason) in [
            ("checks_unavailable", checks_unavailable),
            ("comments_unavailable", comments_unavailable),
            ("review_comments_unavailable", review_comments_unavailable),
        ] {
            if let Some(reason) = reason {
                out[field] = json!(reason);
            }
        }
        Ok(out)
    }

    async fn call_list_prs(&self, args: &Value) -> Result<Value> {
        let state = args.get("state").and_then(|v| v.as_str()).unwrap_or("open");
        ensure!(
            matches!(state, "open" | "closed" | "all"),
            "invalid state filter"
        );
        let limit = parse_u64_arg(args, "limit", Some(15), 30)?;
        let raw = self
            .get_json(
                &self.repo_path("pulls"),
                &[
                    ("state", state.to_string()),
                    ("per_page", limit.to_string()),
                ],
            )
            .await?;
        let prs: Vec<Value> = raw
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                json!({
                    "number": p["number"],
                    "title": p["title"],
                    "state": p["state"],
                    "draft": p["draft"],
                    "author": p["user"]["login"],
                    "head": p["head"]["ref"],
                    "updated_at": p["updated_at"],
                })
            })
            .collect();
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "pull_requests": prs,
        }))
    }

    async fn call_list_issues(&self, args: &Value) -> Result<Value> {
        let state = args.get("state").and_then(|v| v.as_str()).unwrap_or("open");
        ensure!(
            matches!(state, "open" | "closed" | "all"),
            "invalid state filter"
        );
        let limit = parse_u64_arg(args, "limit", Some(15), 30)?;
        let raw = self
            .get_json(
                &self.repo_path("issues"),
                &[
                    ("state", state.to_string()),
                    ("per_page", limit.to_string()),
                ],
            )
            .await?;
        let issues: Vec<Value> = raw
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i.get("pull_request").is_none())
            .map(|i| {
                json!({
                    "number": i["number"],
                    "title": i["title"],
                    "state": i["state"],
                    "author": i["user"]["login"],
                    "labels": i["labels"].as_array().into_iter().flatten().filter_map(|l| l["name"].as_str()).collect::<Vec<_>>(),
                    "updated_at": i["updated_at"],
                })
            })
            .collect();
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "issues": issues,
        }))
    }

    async fn call_get_issue(&self, args: &Value) -> Result<Value> {
        let number = parse_u64_arg(args, "number", None, u64::MAX)?;
        let issue = self
            .get_json(&self.repo_path(&format!("issues/{number}")), &[])
            .await?;
        let (comments_raw, comments_unavailable) = part(
            self.get_json(
                &self.repo_path(&format!("issues/{number}/comments")),
                &[("per_page", "30".to_string())],
            )
            .await,
        );
        let comments: Vec<Value> = comments_raw
            .iter()
            .map(|c| {
                json!({
                    "id": c["id"],
                    "author": c["user"]["login"],
                    "created_at": c["created_at"],
                    "body": c["body"],
                })
            })
            .collect();
        let mut out = json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "number": issue["number"],
            "title": issue["title"],
            "state": issue["state"],
            "author": issue["user"]["login"],
            "body": issue["body"],
            "comments": comments,
        });
        if let Some(reason) = comments_unavailable {
            out["comments_unavailable"] = json!(reason);
        }
        Ok(out)
    }

    /// The commit a file or a listing is read at. With a pull request
    /// pinned, that is the pull request's head as GitHub has it now, and
    /// no other: a ref the guest names is refused unless it is that
    /// commit. Without one, the ref the guest names, or the default
    /// branch.
    async fn read_ref(&self, args: &Value) -> Result<Option<String>> {
        let named = args
            .get("ref")
            .and_then(|v| v.as_str())
            .filter(|r| !r.is_empty())
            .map(validate_git_ref)
            .transpose()?;
        let Some(number) = self.pr else {
            return Ok(named.map(String::from));
        };
        let pr = self
            .get_json(&self.repo_path(&format!("pulls/{number}")), &[])
            .await?;
        let head = pr["head"]["sha"]
            .as_str()
            .filter(|sha| validate_git_ref(sha).is_ok())
            .ok_or_else(|| anyhow::anyhow!("the pull request has no head to read at"))?;
        if named.is_some_and(|named| named != head) {
            return Err(Expected::PinnedRef.into());
        }
        Ok(Some(head.to_string()))
    }

    async fn call_get_file(&self, args: &Value) -> Result<Value> {
        let raw_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("path is required"))?;
        let path = validate_repo_path(raw_path)?;
        ensure!(!path.is_empty(), "path must name a file");
        let mut query = Vec::new();
        if let Some(r) = self.read_ref(args).await? {
            query.push(("ref", r));
        }
        let resp = self
            .send_authed(
                reqwest::Method::GET,
                &self.repo_path(&format!("contents/{path}")),
                &query,
                "application/vnd.github.raw+json",
                None,
            )
            .await?;
        ensure_success(resp.status())?;
        let body = Self::read_bounded_body(resp, MAX_FILE_BYTES).await?;
        if body.truncated {
            return Err(Expected::FileTooLarge.into());
        }
        let content = String::from_utf8(body.bytes).map_err(|_| Expected::NotText)?;
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "path": path,
            "content": content,
        }))
    }

    async fn call_list_tree(&self, args: &Value) -> Result<Value> {
        let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let path = validate_repo_path(raw_path)?;
        let mut query = Vec::new();
        if let Some(r) = self.read_ref(args).await? {
            query.push(("ref", r));
        }
        let endpoint = if path.is_empty() {
            self.repo_path("contents")
        } else {
            self.repo_path(&format!("contents/{path}"))
        };
        let raw = self.get_json(&endpoint, &query).await?;
        let entries: Vec<Value> = raw
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("path is not a directory"))?
            .iter()
            .filter_map(|e| {
                let p = e["path"].as_str()?;
                if !is_visible_repo_path(p) {
                    return None;
                }
                Some(json!({
                    "name": e["name"],
                    "path": p,
                    "type": e["type"],
                    "size": e["size"],
                }))
            })
            .collect();
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "path": path,
            "entries": entries,
        }))
    }

    /// The head of the pinned pull request, which a workflow run must
    /// match to be one of its runs. One that cannot be had is an error:
    /// the run tools are then refused, never widened to the repository.
    async fn pinned_head(&self, pr: u64) -> Result<PrHead> {
        let pr_obj = self
            .get_json(&self.repo_path(&format!("pulls/{pr}")), &[])
            .await?;
        let head = &pr_obj["head"];
        let sha = head["sha"]
            .as_str()
            .filter(|s| !s.is_empty() && validate_git_ref(s).is_ok());
        let branch = head["ref"].as_str().filter(|s| !s.is_empty());
        let repo_id = head["repo"]["id"].as_u64().filter(|id| *id != 0);
        let owner = head["repo"]["owner"]["login"]
            .as_str()
            .filter(|s| !s.is_empty());
        let (Some(sha), Some(branch), Some(repo_id), Some(owner)) = (sha, branch, repo_id, owner)
        else {
            anyhow::bail!(
                "PR #{pr} has no head commit, branch and repository to match workflow runs against"
            );
        };
        let head = PrHead {
            sha: sha.to_string(),
            branch: branch.to_string(),
            repo_id,
        };
        // A run names its head, not the pull request that started it, so
        // another pull request from the same branch, now or before, may
        // have runs that look the same. Then which are this one's cannot
        // be told.
        let same_head = self
            .get_json(
                &self.repo_path("pulls"),
                &[
                    ("head", format!("{owner}:{branch}")),
                    ("state", "all".to_string()),
                    ("per_page", SAME_HEAD_PAGE.to_string()),
                ],
            )
            .await?;
        let same_head = same_head
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("GitHub's list of pull requests is not a list"))?;
        let shared = same_head.len() >= SAME_HEAD_PAGE
            || same_head.iter().any(|other| {
                other["number"].as_u64() != Some(pr) && head.same_branch(&other["head"])
            });
        ensure!(
            !shared,
            "another pull request is from the same branch as PR #{pr}, so its workflow runs cannot be told apart"
        );
        Ok(head)
    }

    async fn call_list_runs(&self, args: &Value) -> Result<Value> {
        let limit = parse_u64_arg(args, "limit", Some(10), MAX_RUNS)?;
        let head = match self.pr {
            Some(pr) => Some(self.pinned_head(pr).await?),
            None => None,
        };
        let mut query = Vec::new();
        if let Some(head) = &head {
            // The page is the most runs this lists, so a run of the same
            // commit and branch name in another repository does not take
            // the place of one of this pull request's.
            query.push(("per_page", MAX_RUNS.to_string()));
            query.push(("head_sha", head.sha.clone()));
            query.push(("branch", head.branch.clone()));
        } else {
            query.push(("per_page", limit.to_string()));
        }
        let raw = self
            .get_json(&self.repo_path("actions/runs"), &query)
            .await?;
        let runs: Vec<Value> = raw["workflow_runs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| head.as_ref().is_none_or(|head| head.ran(r)))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|r| {
                json!({
                    "id": r["id"],
                    "name": r["name"],
                    "status": r["status"],
                    "conclusion": r["conclusion"],
                    "head_branch": r["head_branch"],
                    "head_sha": r["head_sha"],
                    "created_at": r["created_at"],
                })
            })
            .collect();
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "runs": runs,
        }))
    }

    async fn call_get_job_logs(&self, args: &Value) -> Result<Value> {
        let job_id = parse_u64_arg(args, "job_id", None, u64::MAX)?;
        if let Some(pr) = self.pr {
            let head = self.pinned_head(pr).await?;
            let job = self
                .get_json(&self.repo_path(&format!("actions/jobs/{job_id}")), &[])
                .await?;
            let run_id = job["run_id"].as_u64().filter(|id| *id != 0);
            let belongs = match run_id {
                Some(run_id) if job["head_sha"].as_str() == Some(head.sha.as_str()) => {
                    let run = self
                        .get_json(&self.repo_path(&format!("actions/runs/{run_id}")), &[])
                        .await?;
                    head.ran(&run)
                }
                _ => false,
            };
            ensure!(belongs, "job {job_id} does not belong to PR #{pr}");
        }
        let resp = self
            .send_authed(
                reqwest::Method::GET,
                &self.repo_path(&format!("actions/jobs/{job_id}/logs")),
                &[],
                "application/vnd.github+json",
                None,
            )
            .await?;
        let status = resp.status();
        let body = if status.is_redirection() {
            // GitHub returns a 302 to a pre-signed log blob URL. Follow once without
            // sending the Authorization header to the storage host.
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("missing log redirect location"))?;
            let target = super::upstream::validate_url(location)?;
            let blob_resp = self.http.get(target).send().await?;
            ensure!(
                blob_resp.status().is_success(),
                "job log download returned HTTP {}",
                blob_resp.status().as_u16()
            );
            Self::read_bounded_body(blob_resp, MAX_LOG_BYTES).await?
        } else {
            ensure_success(status)?;
            Self::read_bounded_body(resp, MAX_LOG_BYTES).await?
        };
        let log_text = String::from_utf8_lossy(&body.bytes).into_owned();
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "job_id": job_id,
            "truncated": body.truncated,
            "logs": log_text,
        }))
    }

    async fn call_compare(&self, args: &Value) -> Result<Value> {
        let base = validate_git_ref(
            args.get("base")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("base is required"))?,
        )?;
        let head = validate_git_ref(
            args.get("head")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("head is required"))?,
        )?;
        let raw = self
            .get_json(&self.repo_path(&format!("compare/{base}...{head}")), &[])
            .await?;
        let files: Vec<Value> = raw["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| {
                let filename = f["filename"].as_str()?;
                if !is_visible_repo_path(filename) {
                    return Some(json!({
                        "filename": filename,
                        "status": f["status"],
                        "redacted": "blocked by secret-file policy"
                    }));
                }
                Some(json!({
                    "filename": filename,
                    "status": f["status"],
                    "additions": f["additions"],
                    "deletions": f["deletions"],
                }))
            })
            .collect();
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "status": raw["status"],
            "ahead_by": raw["ahead_by"],
            "behind_by": raw["behind_by"],
            "total_commits": raw["total_commits"],
            "files": files,
        }))
    }

    async fn call_comment_pr(&self, args: &Value) -> Result<Value> {
        let number = match self.pr {
            Some(pinned) => pinned,
            None => parse_u64_arg(args, "number", None, u64::MAX)?,
        };
        let body = args
            .get("body")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("body is required"))?;
        ensure!(
            !body.trim().is_empty() && body.len() <= MAX_COMMENT_BYTES,
            "comment body must be 1..8192 bytes"
        );
        let posted = self
            .post_json(
                &self.repo_path(&format!("issues/{number}/comments")),
                json!({"body": body}),
            )
            .await?;
        Ok(json!({
            "repository": format!("{}/{}", self.owner, self.repo),
            "number": number,
            "comment_id": posted["id"],
            "html_url": posted["html_url"],
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    use std::convert::Infallible;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn repo_spec_and_path_validation_blocks_secrets_and_traversal() {
        assert_eq!(
            parse_repo_spec("tenuo-ai/guestpass").unwrap(),
            ("tenuo-ai".into(), "guestpass".into())
        );
        assert_eq!(
            parse_repo_spec("tenuo-ai/guestpass.git").unwrap(),
            ("tenuo-ai".into(), "guestpass".into())
        );
        assert!(parse_repo_spec("tenuo-ai/guestpass/extra").is_err());
        assert!(parse_repo_spec("../etc").is_err());
        assert!(validate_repo_path("src/main.rs").is_ok());
        assert!(validate_repo_path(".env").is_err());
        assert!(validate_repo_path("config/.env.production").is_err());
        assert!(validate_repo_path(".git/config").is_err());
        assert!(validate_repo_path("../secret.txt").is_err());
    }

    #[test]
    fn git_remote_detection_parses_https_ssh_and_worktree_configs() {
        assert_eq!(
            parse_github_remote_url("https://github.com/tenuo-ai/guestpass.git"),
            Some(("tenuo-ai".into(), "guestpass".into()))
        );
        assert_eq!(
            parse_github_remote_url("git@github.com:tenuo-ai/guestpass.git"),
            Some(("tenuo-ai".into(), "guestpass".into()))
        );
        assert_eq!(
            parse_github_remote_url("ssh://git@github.com/tenuo-ai/guestpass"),
            Some(("tenuo-ai".into(), "guestpass".into()))
        );
        assert_eq!(
            parse_github_remote_url("https://gitlab.example/tenuo-ai/guestpass.git"),
            None
        );
        // A remote with a user name, or a name and a token, in it is the
        // same repository.
        for with_user_info in [
            "https://x-access-token:ghp_remote_secret@github.com/tenuo-ai/guestpass.git",
            "https://dana@github.com/tenuo-ai/guestpass",
            "ssh://git@github.com/tenuo-ai/guestpass.git",
        ] {
            assert_eq!(
                parse_github_remote_url(with_user_info),
                Some(("tenuo-ai".into(), "guestpass".into())),
                "{with_user_info}"
            );
        }
        // Only the host is matched, never a name written before it or
        // after it.
        for elsewhere in [
            "https://github.com@gitlab.example/tenuo-ai/guestpass.git",
            "https://github.com:ghp_remote_secret@gitlab.example/tenuo-ai/guestpass.git",
            "https://gitlab.example/x@github.com/tenuo-ai/guestpass.git",
            "ftp://github.com/tenuo-ai/guestpass.git",
            "git@gitlab.example:tenuo-ai/guestpass.git",
        ] {
            assert_eq!(parse_github_remote_url(elsewhere), None, "{elsewhere}");
        }

        // The address of a remote is never in an error: it may hold a
        // credential.
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(elsewhere.path().join(".git")).unwrap();
        std::fs::write(
            elsewhere.path().join(".git/config"),
            "[remote \"origin\"]\n\turl = https://deploy:glpat_remote_secret@gitlab.example/acme/app.git\n",
        )
        .unwrap();
        let error = detect_repo_from_git(elsewhere.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a github.com repository"), "{error}");
        for part in [
            "glpat_remote_secret",
            "deploy",
            "gitlab.example",
            "acme/app",
        ] {
            assert!(!error.contains(part), "{error}");
        }
        std::fs::write(
            elsewhere.path().join(".git/config"),
            "[remote \"origin\"]\n\turl = https://x-access-token:ghp_remote_secret@github.com/acme/app.git\n",
        )
        .unwrap();
        assert_eq!(
            detect_repo_from_git(elsewhere.path()).unwrap(),
            ("acme".into(), "app".into())
        );

        let dir = tempfile::tempdir().unwrap();
        let dot_git = dir.path().join(".git");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::write(
            dot_git.join("config"),
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n",
        )
        .unwrap();
        assert_eq!(
            resolve_repo_spec(".", dir.path()).unwrap(),
            ("acme".into(), "app".into())
        );

        // Worktree-style `.git` file pointing via gitdir + commondir.
        let wt = tempfile::tempdir().unwrap();
        let wt_gitdir = dir.path().join(".git/worktrees/feature");
        std::fs::create_dir_all(&wt_gitdir).unwrap();
        std::fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            wt.path().join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        assert_eq!(
            detect_repo_from_git(wt.path()).unwrap(),
            ("acme".into(), "app".into())
        );
    }

    #[tokio::test]
    async fn github_connector_pins_repo_id_and_pr_and_redacts_secret_files() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let repo_id = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(4242));
        let repo_id_srv = repo_id.clone();
        // Every request the connector makes, as the server got it.
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let asked_srv = asked.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let repo_id = repo_id_srv.clone();
                let asked = asked_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let repo_id = repo_id.clone();
                        let asked = asked.clone();
                        async move {
                            // The approved repository, 4242, is reached by its ID
                            // whatever its name leads to now. By name, only the
                            // lookup of the ID is answered: a read by name
                            // would show here as a 404 and in `asked`.
                            let raw = req.uri().path().to_string();
                            let path = match raw.strip_prefix("/repositories/4242") {
                                Some(rest) if rest.starts_with('/') => {
                                    format!("/repos/acme/app{rest}")
                                }
                                _ if raw.starts_with("/repos/acme/app/") => "/by-name".into(),
                                _ => raw.clone(),
                            };
                            asked.lock().unwrap().push(match req.uri().query() {
                                Some(query) => format!("{raw}?{query}"),
                                None => raw.clone(),
                            });
                            let auth_ok = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                == Some("Bearer ghp_test_secret_token");
                            let (status, body) = if !auth_ok && path != "/blob/job-log" {
                                (401, json!({"message": "unauthorized"}).to_string())
                            } else if path == "/repositories/4242" {
                                (200, json!({"id": 4242}).to_string())
                            } else if path == "/repos/acme/app" {
                                (
                                    200,
                                    json!({"id": repo_id.load(std::sync::atomic::Ordering::SeqCst)})
                                        .to_string(),
                                )
                            } else if path == "/repos/acme/app/pulls/7" {
                                (
                                    200,
                                    json!({
                                        "number": 7,
                                        "title": "Fix auth race",
                                        "state": "open",
                                        "draft": false,
                                        "user": {"login": "dana"},
                                        "base": {"ref": "main"},
                                        "head": {"ref": "fix-auth", "sha": "abc1234", "repo": {"id": 4242, "owner": {"login": "acme"}}},
                                        "body": "Fixes token refresh"
                                    })
                                    .to_string(),
                                )
                            } else if path == "/repos/acme/app/pulls" {
                                (
                                    200,
                                    json!([{
                                        "number": 7,
                                        "head": {"ref": "fix-auth", "sha": "abc1234", "repo": {"id": 4242}}
                                    }])
                                    .to_string(),
                                )
                            } else if path == "/repos/acme/app/pulls/7/files" {
                                (
                                    200,
                                    json!([
                                        {"filename": "src/auth.rs", "status": "modified", "additions": 2, "deletions": 1, "patch": "+ok"},
                                        {"filename": ".env", "status": "added", "additions": 1, "deletions": 0, "patch": "+SECRET=1"}
                                    ])
                                    .to_string(),
                                )
                            } else if path == "/repos/acme/app/issues/7/comments" {
                                (200, json!([]).to_string())
                            } else if path == "/repos/acme/app/pulls/7/comments" {
                                (
                                    200,
                                    json!([
                                        {"id": 1, "user": {"login": "rev"}, "path": "src/auth.rs", "line": 3, "side": "RIGHT", "body": "check this"},
                                        {"id": 2, "user": {"login": "rev"}, "path": ".env", "line": 1, "side": "RIGHT", "body": "a secret file"}
                                    ])
                                    .to_string(),
                                )
                            } else if path.starts_with("/repos/other/") {
                                (200, "ANOTHER REPOSITORY".to_string())
                            } else if path == "/repos/acme/app/commits/abc1234/check-runs" {
                                (
                                    200,
                                    json!({"check_runs": [{"id": 99, "name": "ci/test", "status": "completed", "conclusion": "failure"}]})
                                        .to_string(),
                                )
                            } else if path == "/repos/acme/app/contents/src/auth.rs" {
                                (200, "pub fn ok() {}\n".to_string())
                            } else if let Some(job) = path
                                .strip_prefix("/repos/acme/app/actions/jobs/")
                                .and_then(|job| job.parse::<u64>().ok())
                            {
                                // 99 is in a run of PR #7; 100 is of another
                                // commit.
                                let (sha, run) = match job {
                                    99 => ("abc1234", 500),
                                    _ => ("other999", 501),
                                };
                                (
                                    200,
                                    json!({"id": job, "head_sha": sha, "run_id": run}).to_string(),
                                )
                            } else if let Some(run) = path
                                .strip_prefix("/repos/acme/app/actions/runs/")
                                .and_then(|run| run.parse::<u64>().ok())
                            {
                                (
                                    200,
                                    json!({
                                        "id": run,
                                        "head_sha": "abc1234",
                                        "head_branch": "fix-auth",
                                        "head_repository": {"id": 4242}
                                    })
                                    .to_string(),
                                )
                            } else if path == "/repos/acme/app/actions/jobs/99/logs" {
                                (200, "test auth ... FAILED\n".to_string())
                            } else if path == "/repos/acme/app/actions/jobs/100/logs" {
                                (200, "unrelated workflow secret log\n".to_string())
                            } else {
                                (404, json!({"message": "not found"}).to_string())
                            };
                            let mut resp = Response::new(Full::new(Bytes::from(body)));
                            *resp.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("gh.token");
        std::fs::write(&token_path, "ghp_test_secret_token\n").unwrap();
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let connector = Connector::open(
            &Options {
                repo: "acme/app".into(),
                pr: Some(7),
                allow_comments: false,
                token_file: Some(token_path),
                api_base: Some(origin),
            },
            dir.path(),
        )
        .await
        .unwrap();
        // Found by name once, then named by its ID in every request.
        assert_eq!(connector.repo_path("pulls/7"), "repositories/4242/pulls/7");
        assert_eq!(connector.repo_path(""), "repositories/4242");

        let targets = connector.targets();
        let names: Vec<&str> = targets
            .iter()
            .filter_map(|t| match t {
                Target::Mcp { tool, .. } => Some(tool.as_str()),
                _ => None,
            })
            .collect();
        assert!(names.contains(&"gh_get_pr"));
        assert!(names.contains(&"gh_get_job_logs"));
        assert!(!names.contains(&"gh_list_prs"));
        assert!(!names.contains(&"gh_comment_pr"));

        // PR inspection redacts .env patch and includes src/auth.rs + check runs.
        let pr_res = connector.call("gh_get_pr", &json!({})).await.unwrap();
        let structured = &pr_res["structuredContent"];
        assert_eq!(structured["number"], 7);
        assert_eq!(structured["files"][0]["filename"], "src/auth.rs");
        assert_eq!(
            structured["files"][1]["redacted"],
            "blocked by secret-file policy"
        );
        assert!(structured["files"][1].get("patch").is_none());
        assert_eq!(structured["checks"][0]["name"], "ci/test");
        // Every part was had: none is marked as missing.
        assert_eq!(pr_res["isError"], false);
        for field in [
            "checks_unavailable",
            "comments_unavailable",
            "review_comments_unavailable",
        ] {
            assert!(structured.get(field).is_none(), "{field}");
        }

        // Secret file read is refused; regular file read succeeds.
        assert!(
            connector
                .call("gh_get_file", &json!({"path": ".env"}))
                .await
                .is_err()
        );
        let file_res = connector
            .call("gh_get_file", &json!({"path": "src/auth.rs"}))
            .await
            .unwrap();
        assert_eq!(file_res["structuredContent"]["content"], "pub fn ok() {}\n");

        // Comments on lines of the diff come with the pull request, each
        // with where it is; one on a secret-named file is left out.
        let review = structured["review_comments"].as_array().unwrap();
        assert_eq!(review.len(), 1);
        assert_eq!(review[0]["path"], "src/auth.rs");
        assert_eq!(review[0]["line"], 3);

        // Held to a pull request, a file is read at that pull request's
        // head, whatever the guest says, and another ref is refused, in
        // words that say why.
        assert!(
            asked
                .lock()
                .unwrap()
                .contains(&"/repositories/4242/contents/src/auth.rs?ref=abc1234".to_string())
        );
        let other_ref = connector
            .call(
                "gh_get_file",
                &json!({"path": "src/auth.rs", "ref": "main"}),
            )
            .await
            .unwrap();
        assert_eq!(other_ref["isError"], true);
        assert_eq!(
            other_ref["content"][0]["text"],
            Expected::PinnedRef.message()
        );
        assert!(other_ref.get("structuredContent").is_none());
        assert!(
            !asked
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.contains("ref=main"))
        );
        assert!(
            connector
                .call(
                    "gh_get_file",
                    &json!({"path": "src/auth.rs", "ref": "abc1234"})
                )
                .await
                .is_ok()
        );
        assert_eq!(
            connector
                .call("gh_list_tree", &json!({"ref": "main"}))
                .await
                .unwrap()["isError"],
            true
        );

        // A path is names, never syntax: dots spelled as escapes do not
        // climb out of the repository, and no request leaves for another.
        for climbing in [
            "%2e%2e/%2e%2e/%2e%2e/other/private/contents/README.md",
            "%2E%2E/%2E%2E/%2E%2E/other/private/contents/README.md",
            "src/..%2f..%2f..%2fother/private/contents/README.md",
            "src\\..\\..\\other",
            "src/auth.rs?ref=main",
            "src/auth.rs#x",
        ] {
            assert!(
                connector
                    .call("gh_get_file", &json!({"path": climbing}))
                    .await
                    .is_err(),
                "{climbing}"
            );
            assert!(
                connector
                    .call("gh_list_tree", &json!({"path": climbing}))
                    .await
                    .is_err(),
                "{climbing}"
            );
        }
        // And if such a path reached the address builder all the same, it
        // would stay a name under this repository.
        let built = connector
            .url_for(
                "repos/acme/app/contents/%2e%2e/%2e%2e/%2e%2e/other/private",
                &[],
            )
            .unwrap();
        assert!(
            built
                .path()
                .starts_with("/repos/acme/app/contents/%252e%252e/"),
            "{built}"
        );
        assert!(
            connector
                .url_for("repos/acme/app/../../other", &[])
                .is_err()
        );
        assert!(
            !asked
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.starts_with("/repos/other"))
        );

        // Job logs belonging to PR #7's head SHA succeed; logs from another commit are refused.
        let logs = connector
            .call("gh_get_job_logs", &json!({"job_id": 99}))
            .await
            .unwrap();
        assert!(
            logs["structuredContent"]["logs"]
                .as_str()
                .unwrap()
                .contains("FAILED")
        );
        assert!(
            connector
                .call("gh_get_job_logs", &json!({"job_id": 100}))
                .await
                .is_err()
        );

        // The name now leads to another repository. Reads still reach the
        // approved one, by its ID, with the check fresh and when it is due
        // again, and nothing is asked of GitHub by name. (A new minute's
        // requests: those above have used most of this one's.)
        connector.budget.lock().unwrap().sent.clear();
        let before = asked.lock().unwrap().len();
        repo_id.store(9999, std::sync::atomic::Ordering::SeqCst);
        let warm = connector.call("gh_get_pr", &json!({})).await.unwrap();
        assert_ne!(warm["isError"], true, "{warm}");
        *connector.pin_verified_at.lock().unwrap() =
            Instant::now() - REPO_PIN_CACHE - Duration::from_secs(1);
        let due = connector.call("gh_get_pr", &json!({})).await.unwrap();
        assert_ne!(due["isError"], true, "{due}");
        assert_eq!(warm["structuredContent"], due["structuredContent"]);
        let after: Vec<String> = asked.lock().unwrap()[before..].to_vec();
        assert!(!after.is_empty());
        assert!(
            after.iter().all(|p| p.starts_with("/repositories/4242")),
            "{after:?}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn runs_of_a_pinned_pull_request_are_its_own_and_a_missing_head_refuses() {
        let (origin, asked) = fake_github(|path| {
            let head_at = |branch: &str, sha: &str| {
                json!({
                    "ref": branch,
                    "sha": sha,
                    "repo": {"id": 8888, "owner": {"login": "forker"}}
                })
            };
            let head = |branch: &str| head_at(branch, "abc1234");
            let run = |id: u64, sha: &str, branch: &str, repo: u64| {
                json!({
                    "id": id,
                    "name": "ci",
                    "head_sha": sha,
                    "head_branch": branch,
                    "head_repository": {"id": repo}
                })
            };
            match path.strip_prefix("/repos/acme/app/")? {
                // From a fork: its head is in repository 8888.
                "pulls/7" => ok(json!({"number": 7, "head": head("fix")}).to_string()),
                // 9 and 10 have the same head. 11 is from a branch that
                // 12, now closed at another commit, was from before.
                "pulls/9" => ok(json!({"number": 9, "head": head("twin")}).to_string()),
                "pulls/11" => ok(json!({"number": 11, "head": head("reused")}).to_string()),
                "pulls" => ok(json!([
                    {"number": 7, "head": head("fix")},
                    {"number": 9, "head": head("twin")},
                    {"number": 10, "head": head("twin")},
                    {"number": 11, "head": head("reused")},
                    {"number": 12, "state": "closed", "head": head_at("reused", "0ld5678")},
                ])
                .to_string()),
                // The fork was deleted: GitHub gives no head repository.
                "pulls/8" => ok(json!({
                    "number": 8,
                    "head": {"ref": "fix", "sha": "abc1234", "repo": null}
                })
                .to_string()),
                "actions/runs" => ok(json!({"workflow_runs": [
                    run(2, "abc1234", "fix", 4242),
                    run(1, "abc1234", "fix", 8888),
                    run(3, "abc1234", "main", 8888),
                    run(4, "fff9999", "fix", 8888),
                ]})
                .to_string()),
                "actions/jobs/10" => {
                    ok(json!({"id": 10, "head_sha": "abc1234", "run_id": 1}).to_string())
                }
                "actions/jobs/11" => {
                    ok(json!({"id": 11, "head_sha": "abc1234", "run_id": 2}).to_string())
                }
                "actions/jobs/12" => {
                    ok(json!({"id": 12, "head_sha": "abc1234", "run_id": 3}).to_string())
                }
                "actions/jobs/13" => ok(json!({"id": 13, "head_sha": "abc1234"}).to_string()),
                "actions/runs/1" => ok(run(1, "abc1234", "fix", 8888).to_string()),
                "actions/runs/2" => ok(run(2, "abc1234", "fix", 4242).to_string()),
                "actions/runs/3" => ok(run(3, "abc1234", "main", 8888).to_string()),
                "actions/jobs/10/logs" => ok("fork run log"),
                "actions/jobs/11/logs" | "actions/jobs/12/logs" | "actions/jobs/13/logs" => {
                    ok("not this pull request's")
                }
                _ => None,
            }
        })
        .await;

        // A pull request from a fork: its runs are the fork's, on its
        // branch, at its head. The base repository's run of the same
        // commit and branch name is not one of them.
        let fork = open_fake(&origin, Some(7)).await;
        let listed = fork.call("gh_list_runs", &json!({})).await.unwrap();
        let ids: Vec<u64> = listed["structuredContent"]["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, vec![1], "{listed}");
        // A run that is not its own does not take the place of one that
        // is, within the limit.
        let one = fork
            .call("gh_list_runs", &json!({"limit": 1}))
            .await
            .unwrap();
        assert_eq!(one["structuredContent"]["runs"][0]["id"], 1, "{one}");
        let logs = fork
            .call("gh_get_job_logs", &json!({"job_id": 10}))
            .await
            .unwrap();
        assert_eq!(logs["structuredContent"]["logs"], "fork run log");
        // The same commit run in the base repository, or on another
        // branch, and a job that names no run, are refused.
        for job in [11, 12, 13] {
            assert!(
                fork.call("gh_get_job_logs", &json!({"job_id": job}))
                    .await
                    .is_err(),
                "{job}"
            );
        }

        // With no head repository to match, or another pull request from
        // the same branch, at the same commit or not, nothing is listed or
        // read: the runs of the whole repository, or another's, are never
        // the answer.
        let before = asked.lock().unwrap().len();
        for pr in [8, 9, 11] {
            let unmatched = open_fake(&origin, Some(pr)).await;
            assert!(
                unmatched.call("gh_list_runs", &json!({})).await.is_err(),
                "{pr}"
            );
            assert!(
                unmatched
                    .call("gh_get_job_logs", &json!({"job_id": 10}))
                    .await
                    .is_err(),
                "{pr}"
            );
        }
        let after: Vec<String> = asked.lock().unwrap()[before..].to_vec();
        assert!(after.iter().all(|p| !p.contains("/actions/")), "{after:?}");
        assert!(
            !asked
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.ends_with("/logs") && !p.ends_with("jobs/10/logs"))
        );
    }

    /// A path by repository ID, as the stand-in for GitHub reads it: the
    /// repository `acme/app` while `id` is its ID, and nothing otherwise.
    fn by_name(path: &str, id: u64) -> String {
        let prefix = format!("/repositories/{id}");
        match path.strip_prefix(&prefix) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                format!("/repos/acme/app{rest}")
            }
            _ => path.to_string(),
        }
    }

    /// What the stand-in for GitHub answers: a status, headers and a body.
    type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

    fn ok(body: impl Into<Vec<u8>>) -> Option<Answer> {
        Some((200, vec![], body.into()))
    }

    const TEST_TOKEN: &str = "ghp_test_secret_token";
    // In the body of every answer that is a failure: none of it may reach
    // the guest.
    const RAW_BODY: &str = "RAW-API-ERROR-BODY";

    /// A local stand-in for GitHub. `answer` says what a path gets. A
    /// path it does not know gets the repository, for `/repos/acme/app`,
    /// and a 404 otherwise. Every path asked for is kept.
    async fn fake_github(
        answer: impl Fn(&str) -> Option<Answer> + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let asked_srv = asked.clone();
        let answer = std::sync::Arc::new(answer);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (asked, answer) = (asked_srv.clone(), answer.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (asked, answer) = (asked.clone(), answer.clone());
                        async move {
                            let path = by_name(req.uri().path(), 4242);
                            asked.lock().unwrap().push(path.clone());
                            let (status, headers, body) = answer(&path).unwrap_or_else(|| {
                                if path == "/repos/acme/app" {
                                    (200, vec![], json!({"id": 4242}).to_string().into_bytes())
                                } else {
                                    (
                                        404,
                                        vec![],
                                        json!({"message": RAW_BODY}).to_string().into_bytes(),
                                    )
                                }
                            });
                            let mut resp = Response::new(Full::new(Bytes::from(body)));
                            *resp.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                            for (name, value) in headers {
                                resp.headers_mut().insert(name, value.parse().unwrap());
                            }
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (origin, asked)
    }

    async fn open_fake(origin: &str, pr: Option<u64>) -> Connector {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("gh.token");
        std::fs::write(&token_path, TEST_TOKEN).unwrap();
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Connector::open(
            &Options {
                repo: "acme/app".into(),
                pr,
                allow_comments: false,
                token_file: Some(token_path),
                api_base: Some(origin.to_string()),
            },
            dir.path(),
        )
        .await
        .unwrap()
    }

    /// A tool result that is one of the expected failures, in its fixed
    /// words and with nothing else in it.
    fn assert_says(result: &Value, expected: Expected) {
        assert_eq!(
            result,
            &json!({
                "content": [{"type": "text", "text": expected.message()}],
                "isError": true
            })
        );
        let text = result.to_string();
        assert!(!text.contains(TEST_TOKEN) && !text.contains(RAW_BODY) && !text.contains("http"));
    }

    #[test]
    fn the_request_budget_is_for_any_minute_and_a_pause_ends_at_its_time() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let mut budget = Budget::new();
        for _ in 0..REQUESTS_PER_MINUTE {
            assert_eq!(budget.admit(start), Ok(()));
        }
        // No more in the minute that follows, asked every second.
        for n in 0..60 {
            assert_eq!(
                budget.admit(start + second * n),
                Err(Expected::TooFast),
                "{n}"
            );
        }
        // Then again as many, and no more: whenever they are asked, any
        // minute holds at most the budget.
        let mut sent = vec![start; REQUESTS_PER_MINUTE];
        for n in 60..300 {
            let at = start + second * n;
            // Two tries each second, more than the budget allows.
            for _ in 0..2 {
                if budget.admit(at).is_ok() {
                    sent.push(at);
                }
            }
            let in_the_last_minute = sent.iter().filter(|was| at - **was < MINUTE).count();
            assert!(in_the_last_minute <= REQUESTS_PER_MINUTE, "{n}");
        }
        assert_eq!(sent.len(), REQUESTS_PER_MINUTE * 5);
        // A request every two seconds is never refused.
        let mut steady = Budget::new();
        for n in 0..300 {
            assert_eq!(steady.admit(start + second * 2 * n), Ok(()), "{n}");
        }

        // A pause refuses until its time and not after.
        let later = start + Duration::from_secs(3600);
        let until = later + Duration::from_secs(600);
        budget.paused = Some((until, Expected::RateLimited));
        assert_eq!(budget.admit(until - second), Err(Expected::RateLimited));
        assert_eq!(budget.admit(until), Ok(()));
        assert!(budget.paused.is_none());

        // What a response says: nothing, above the floor.
        let headers = |pairs: &[(&'static str, String)]| {
            let mut map = reqwest::header::HeaderMap::new();
            for (name, value) in pairs {
                map.insert(*name, value.parse().unwrap());
            }
            map
        };
        let clock = 1_800_000_000u64;
        let ok = reqwest::StatusCode::OK;
        let limit = reqwest::StatusCode::TOO_MANY_REQUESTS;
        let above = headers(&[("x-ratelimit-remaining", RATE_LIMIT_FLOOR.to_string())]);
        assert_eq!(budget.note(later, clock, ok, &above), None);
        assert!(budget.paused.is_none());
        // Under the floor, the answer stands and the next request waits,
        // at least a minute when GitHub names no time or one in the past.
        let under = |reset: u64| {
            headers(&[
                ("x-ratelimit-remaining", (RATE_LIMIT_FLOOR - 1).to_string()),
                ("x-ratelimit-reset", reset.to_string()),
            ])
        };
        assert_eq!(budget.note(later, clock, ok, &under(1)), None);
        assert_eq!(
            budget.paused,
            Some((later + MIN_PAUSE, Expected::OwnerReserve))
        );
        // Until the allowance resets, and no longer than GitHub's window
        // when this machine's clock is off.
        budget.paused = None;
        budget.note(later, clock, ok, &under(clock + 1800));
        assert_eq!(
            budget.paused,
            Some((later + Duration::from_secs(1800), Expected::OwnerReserve))
        );
        budget.paused = None;
        budget.note(later, clock, ok, &under(clock + 86_400));
        assert_eq!(
            budget.paused,
            Some((later + MAX_RESET_WAIT, Expected::OwnerReserve))
        );
        // Nothing left: a short time to wait does not end the pause
        // before the allowance resets.
        budget.paused = None;
        let spent = headers(&[
            ("x-ratelimit-remaining", "0".to_string()),
            ("x-ratelimit-reset", (clock + 1800).to_string()),
            ("retry-after", "60".to_string()),
        ]);
        assert_eq!(
            budget.note(later, clock, reqwest::StatusCode::FORBIDDEN, &spent),
            Some(Expected::RateLimited)
        );
        assert_eq!(
            budget.paused,
            Some((later + Duration::from_secs(1800), Expected::RateLimited))
        );
        // With allowance left, the time GitHub says to wait is the pause,
        // and the reset time is not.
        budget.paused = None;
        let slow_down = headers(&[
            ("x-ratelimit-remaining", "4000".to_string()),
            ("x-ratelimit-reset", (clock + 1800).to_string()),
            ("retry-after", "600".to_string()),
        ]);
        assert_eq!(
            budget.note(later, clock, limit, &slow_down),
            Some(Expected::RateLimited)
        );
        let ten_minutes = later + Duration::from_secs(600);
        assert_eq!(budget.paused, Some((ten_minutes, Expected::RateLimited)));
        // An answer that names a shorter time does not shorten it.
        let shorter = headers(&[("retry-after", "120".to_string())]);
        assert_eq!(
            budget.note(later, clock, limit, &shorter),
            Some(Expected::RateLimited)
        );
        assert_eq!(budget.paused, Some((ten_minutes, Expected::RateLimited)));
        // A long time to wait is kept as GitHub said it, and one too long
        // for the clock is still a pause.
        let long = headers(&[("retry-after", "999999".to_string())]);
        budget.note(later, clock, limit, &long);
        assert_eq!(
            budget.paused,
            Some((later + Duration::from_secs(999_999), Expected::RateLimited))
        );
        let endless = headers(&[("retry-after", u64::MAX.to_string())]);
        budget.note(later, clock, limit, &endless);
        assert_eq!(budget.paused, Some((later + FAR, Expected::RateLimited)));
        // A 403 that is not about the rate limit is not taken for one.
        budget.paused = None;
        let plain = headers(&[("x-ratelimit-remaining", "4000".to_string())]);
        assert_eq!(
            budget.note(later, clock, reqwest::StatusCode::FORBIDDEN, &plain),
            None
        );
        assert!(budget.paused.is_none());
    }

    #[tokio::test]
    async fn requests_stop_while_the_rate_limit_is_reached_or_the_owner_reserve_is_near() {
        let reset = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 1800;
        let (origin, asked) = fake_github(move |path| {
            let left = |n: u64| {
                vec![
                    ("x-ratelimit-remaining", n.to_string()),
                    ("x-ratelimit-reset", reset.to_string()),
                ]
            };
            match path.strip_prefix("/repos/acme/app/contents/")? {
                "ok.txt" => Some((200, left(4000), b"fine".to_vec())),
                "low.txt" => Some((200, left(RATE_LIMIT_FLOOR - 1), b"low".to_vec())),
                "spent.txt" => Some((403, left(0), RAW_BODY.into())),
                "slow.txt" => Some((
                    429,
                    vec![("retry-after", "120".to_string())],
                    RAW_BODY.into(),
                )),
                "forbidden.txt" => Some((403, left(4000), RAW_BODY.into())),
                // A limit GitHub names in its message alone.
                "secondary.txt" => Some((
                    403,
                    left(4000),
                    json!({
                        "message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.",
                        "documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api",
                    })
                    .to_string()
                    .into_bytes(),
                )),
                _ => None,
            }
        })
        .await;
        let connector = open_fake(&origin, None).await;
        let read = |name: &'static str| {
            let connector = &connector;
            async move { connector.call("gh_get_file", &json!({"path": name})).await }
        };
        let requests = || asked.lock().unwrap().len();
        // How long the pause is from now, in seconds, and why. Then the
        // pause is lifted, as its time passing would lift it.
        let lift_pause = || {
            let mut budget = connector.budget.lock().unwrap();
            let (until, reason) = budget.paused.take().unwrap();
            (
                until.saturating_duration_since(Instant::now()).as_secs(),
                reason,
            )
        };

        let fine = read("ok.txt").await.unwrap();
        assert_eq!(fine["structuredContent"]["content"], "fine");
        assert!(connector.budget.lock().unwrap().paused.is_none());

        // The answer that shows the allowance under the floor is given.
        // After it no request is made until GitHub's reset time.
        let low = read("low.txt").await.unwrap();
        assert_eq!(low["structuredContent"]["content"], "low");
        let before = requests();
        for _ in 0..3 {
            assert_says(&read("ok.txt").await.unwrap(), Expected::OwnerReserve);
        }
        assert_eq!(requests(), before);
        let (wait, reason) = lift_pause();
        assert_eq!(reason, Expected::OwnerReserve);
        assert!((1700..=1800).contains(&wait), "{wait}");

        // 403 with nothing remaining: the limit is reached, said as that,
        // and GitHub is not asked again before the reset.
        assert_says(&read("spent.txt").await.unwrap(), Expected::RateLimited);
        let before = requests();
        assert_says(&read("ok.txt").await.unwrap(), Expected::RateLimited);
        assert_eq!(requests(), before);
        let (wait, reason) = lift_pause();
        assert_eq!(reason, Expected::RateLimited);
        assert!((1700..=1800).contains(&wait), "{wait}");

        // 429 with a time to wait: the same, for that time.
        assert_says(&read("slow.txt").await.unwrap(), Expected::RateLimited);
        let before = requests();
        assert_says(&read("ok.txt").await.unwrap(), Expected::RateLimited);
        assert_eq!(requests(), before);
        let (wait, _) = lift_pause();
        assert!((100..=120).contains(&wait), "{wait}");

        // 403 with allowance left and no time to wait, which only its
        // message says is a rate limit: the same, for the shortest pause.
        assert_says(&read("secondary.txt").await.unwrap(), Expected::RateLimited);
        let before = requests();
        assert_says(&read("ok.txt").await.unwrap(), Expected::RateLimited);
        assert_eq!(requests(), before);
        let (wait, reason) = lift_pause();
        assert_eq!(reason, Expected::RateLimited);
        assert!((50..=60).contains(&wait), "{wait}");

        // Another 403 is not the rate limit: an error, and no pause.
        let refused = read("forbidden.txt").await.unwrap_err().to_string();
        assert!(
            refused.contains("403") && !refused.contains(RAW_BODY),
            "{refused}"
        );
        assert!(connector.budget.lock().unwrap().paused.is_none());
        assert!(read("ok.txt").await.unwrap()["isError"] == false);

        // With the minute's budget used up, a request is refused here and
        // does not reach GitHub.
        {
            let mut budget = connector.budget.lock().unwrap();
            budget.sent = vec![Instant::now(); REQUESTS_PER_MINUTE].into();
        }
        let before = requests();
        assert_says(&read("ok.txt").await.unwrap(), Expected::TooFast);
        assert_eq!(requests(), before);
    }

    #[tokio::test]
    async fn a_cut_answer_or_a_part_that_failed_is_said_and_not_shown_as_empty() {
        let (origin, _asked) = fake_github(|path| {
            let big =
                || json!([{"id": 1, "path": "src/a.rs", "body": "x".repeat(MAX_RESPONSE_BYTES)}]);
            match path.strip_prefix("/repos/acme/app/")? {
                "pulls/7" => {
                    ok(json!({"number": 7, "head": {"ref": "fix", "sha": "abc1234"}}).to_string())
                }
                "pulls/7/files" => ok("[]"),
                "issues/7/comments" => Some((500, vec![], RAW_BODY.into())),
                "pulls/7/comments" => ok(big().to_string()),
                // No answer for the check runs: a 404.
                "pulls/8" => ok(json!({"number": 8, "head": {"ref": "fix"}}).to_string()),
                "pulls/8/files" | "issues/8/comments" | "pulls/8/comments" => ok("[]"),
                "issues/9" => ok(json!({"number": 9, "title": "Bug"}).to_string()),
                "issues/9/comments" => Some((502, vec![], RAW_BODY.into())),
                "contents/big" => ok(big().to_string()),
                "contents/exact.txt" => ok(vec![b'a'; MAX_FILE_BYTES]),
                "contents/over.txt" => ok(vec![b'a'; MAX_FILE_BYTES + 1]),
                "actions/jobs/5/logs" => ok(vec![b'l'; MAX_LOG_BYTES]),
                "actions/jobs/6/logs" => ok(vec![b'l'; MAX_LOG_BYTES + 1]),
                _ => None,
            }
        })
        .await;
        let connector = open_fake(&origin, None).await;

        // The pull request is there. Each part that could not be had is
        // named with its reason, and none of GitHub's answer is passed on.
        let pr = connector
            .call("gh_get_pr", &json!({"number": 7}))
            .await
            .unwrap();
        assert_eq!(pr["isError"], false);
        let got = &pr["structuredContent"];
        assert_eq!(got["number"], 7);
        assert_eq!(got["comments"], json!([]));
        assert_eq!(got["comments_unavailable"], "The request to GitHub failed.");
        assert_eq!(got["review_comments"], json!([]));
        assert_eq!(
            got["review_comments_unavailable"],
            Expected::AnswerTooLarge.message()
        );
        assert_eq!(got["checks"], json!([]));
        assert_eq!(got["checks_unavailable"], Expected::NotFound.message());
        assert!(!pr.to_string().contains(RAW_BODY));

        // A pull request with no head commit has no checks to look up,
        // and says so. Its comments were had and are empty.
        let headless = connector
            .call("gh_get_pr", &json!({"number": 8}))
            .await
            .unwrap();
        let got = &headless["structuredContent"];
        assert!(got["checks_unavailable"].is_string());
        assert!(got.get("comments_unavailable").is_none());
        assert!(got.get("review_comments_unavailable").is_none());

        let issue = connector
            .call("gh_get_issue", &json!({"number": 9}))
            .await
            .unwrap();
        let got = &issue["structuredContent"];
        assert_eq!(got["title"], "Bug");
        assert_eq!(got["comments_unavailable"], "The request to GitHub failed.");

        // An answer that is all there is, cut at the cap: said as too
        // large, not failed on as broken JSON.
        assert_says(
            &connector
                .call("gh_list_tree", &json!({"path": "big"}))
                .await
                .unwrap(),
            Expected::AnswerTooLarge,
        );

        // A body of exactly the cap is whole. One byte more is cut.
        let exact = connector
            .call("gh_get_file", &json!({"path": "exact.txt"}))
            .await
            .unwrap();
        assert_eq!(
            exact["structuredContent"]["content"]
                .as_str()
                .unwrap()
                .len(),
            MAX_FILE_BYTES
        );
        assert_says(
            &connector
                .call("gh_get_file", &json!({"path": "over.txt"}))
                .await
                .unwrap(),
            Expected::FileTooLarge,
        );
        for (job, truncated) in [(5, false), (6, true)] {
            let logs = connector
                .call("gh_get_job_logs", &json!({"job_id": job}))
                .await
                .unwrap();
            let got = &logs["structuredContent"];
            assert_eq!(got["truncated"], truncated, "{job}");
            assert_eq!(got["logs"].as_str().unwrap().len(), MAX_LOG_BYTES);
        }
    }

    #[tokio::test]
    async fn an_expected_failure_is_a_tool_error_in_fixed_words_and_others_stay_errors() {
        let gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gone_srv = gone.clone();
        let (origin, _asked) = fake_github(move |path| {
            if gone_srv.load(std::sync::atomic::Ordering::SeqCst) {
                return Some((404, vec![], RAW_BODY.into()));
            }
            match path.strip_prefix("/repos/acme/app/")? {
                "contents/binary.bin" => ok(vec![0xff, 0xfe, 0x00]),
                "contents/broken.txt" => Some((500, vec![], RAW_BODY.into())),
                _ => None,
            }
        })
        .await;
        let connector = open_fake(&origin, None).await;

        // Not there: a file, a pull request, an issue.
        for (tool, args) in [
            ("gh_get_file", json!({"path": "missing.txt"})),
            ("gh_list_tree", json!({"path": "missing"})),
            ("gh_get_pr", json!({"number": 99})),
            ("gh_get_issue", json!({"number": 99})),
        ] {
            assert_says(
                &connector.call(tool, &args).await.unwrap(),
                Expected::NotFound,
            );
        }
        assert_says(
            &connector
                .call("gh_get_file", &json!({"path": "binary.bin"}))
                .await
                .unwrap(),
            Expected::NotText,
        );

        // What is not expected stays an error: GitHub failing, a path
        // the secret-file policy blocks, a tool that does not exist.
        for (tool, args) in [
            ("gh_get_file", json!({"path": "broken.txt"})),
            ("gh_get_file", json!({"path": ".env"})),
            ("gh_comment_pr", json!({"number": 1, "body": "hello"})),
            ("gh_nothing", json!({})),
        ] {
            assert!(connector.call(tool, &args).await.is_err(), "{tool}");
        }

        // The repository itself no longer there is not the agent's wrong
        // address: an error, not "not found".
        gone.store(true, std::sync::atomic::Ordering::SeqCst);
        *connector.pin_verified_at.lock().unwrap() =
            Instant::now() - REPO_PIN_CACHE - Duration::from_secs(1);
        assert!(
            connector
                .call("gh_get_file", &json!({"path": "missing.txt"}))
                .await
                .is_err()
        );
    }
}
