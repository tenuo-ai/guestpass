//! GitHub Actions signing keys, fetched on demand and cached.

use crate::workflow;
use guestpass_claims::{ClaimError, Expected, JwkSet, VerifiedBot, WorkflowCheck, verify_token};
use guestpass_session::{BotVerifier, BoxFuture};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const GITHUB_JWKS_URL: &str = "https://token.actions.githubusercontent.com/.well-known/jwks";

/// Cached keys are reused for this long before a refetch.
pub const MAX_AGE: Duration = Duration::from_secs(3600);

/// A token naming an unknown key triggers a refetch at most this often, so
/// a stream of bogus tokens cannot turn the sharer into a request flood.
pub const REFETCH_COOLDOWN: Duration = Duration::from_secs(60);

/// GitHub's published key set is a few kilobytes.
const MAX_JWKS_BYTES: usize = 64 * 1024;

pub struct JwksCache {
    client: reqwest::Client,
    url: String,
    max_age: Duration,
    cooldown: Duration,
    state: tokio::sync::Mutex<Option<Cached>>,
}

struct Cached {
    jwks: Arc<JwkSet>,
    fetched: Instant,
}

impl JwksCache {
    pub fn github(client: reqwest::Client) -> JwksCache {
        JwksCache::new(client, GITHUB_JWKS_URL)
    }

    pub fn new(client: reqwest::Client, url: impl Into<String>) -> JwksCache {
        JwksCache {
            client,
            url: url.into(),
            max_age: MAX_AGE,
            cooldown: REFETCH_COOLDOWN,
            state: tokio::sync::Mutex::new(None),
        }
    }

    pub fn with_timing(mut self, max_age: Duration, cooldown: Duration) -> JwksCache {
        self.max_age = max_age;
        self.cooldown = cooldown;
        self
    }

    /// The current keys, fetched if none are cached or they are older than
    /// the maximum age. If a refresh fails, cached keys are still used.
    pub async fn keys(&self) -> Result<Arc<JwkSet>, ClaimError> {
        let mut state = self.state.lock().await;
        if let Some(cached) = state.as_ref()
            && cached.fetched.elapsed() < self.max_age
        {
            return Ok(cached.jwks.clone());
        }
        match self.fetch().await {
            Ok(jwks) => Ok(store(&mut state, jwks)),
            Err(e) => state.as_ref().map(|c| c.jwks.clone()).ok_or(e),
        }
    }

    /// Verifies a bot token. A token signed with a key not in the cache
    /// causes one refetch, which picks up a key rotation.
    pub async fn verify(
        &self,
        token: &str,
        expected: &Expected,
        now: i64,
    ) -> Result<VerifiedBot, ClaimError> {
        let keys = self.keys().await?;
        match verify_token(token, &keys, expected, now) {
            Err(ClaimError::UnknownKey) => match self.refetch_for_unknown_key().await? {
                Some(keys) => verify_token(token, &keys, expected, now),
                None => Err(ClaimError::UnknownKey),
            },
            other => other,
        }
    }

    async fn refetch_for_unknown_key(&self) -> Result<Option<Arc<JwkSet>>, ClaimError> {
        let mut state = self.state.lock().await;
        if state
            .as_ref()
            .is_some_and(|c| c.fetched.elapsed() < self.cooldown)
        {
            return Ok(None);
        }
        let jwks = self.fetch().await?;
        Ok(Some(store(&mut state, jwks)))
    }

    async fn fetch(&self) -> Result<JwkSet, ClaimError> {
        let unavailable = |e: reqwest::Error| ClaimError::KeysUnavailable(e.to_string());
        let body = self
            .client
            .get(&self.url)
            .send()
            .await
            .map_err(unavailable)?
            .error_for_status()
            .map_err(unavailable)?
            .bytes()
            .await
            .map_err(unavailable)?;
        if body.len() > MAX_JWKS_BYTES {
            return Err(ClaimError::KeysUnavailable("key set is too large".into()));
        }
        serde_json::from_slice(&body).map_err(|e| ClaimError::KeysUnavailable(e.to_string()))
    }
}

fn store(state: &mut Option<Cached>, jwks: JwkSet) -> Arc<JwkSet> {
    let jwks = Arc::new(jwks);
    *state = Some(Cached {
        jwks: jwks.clone(),
        fetched: Instant::now(),
    });
    jwks
}

/// Verifies bot claims against GitHub's live keys and the claims the sharer
/// approved, then, with a [`WorkflowGate`], what the workflow runs.
pub struct GithubVerifier {
    pub cache: Arc<JwksCache>,
    pub expected: Expected,
    pub workflows: Option<WorkflowGate>,
}

/// The workflow check the sharer saw at share time (§7.1.3). A claim is
/// refused if the workflow it ran from has anything the sharer was not
/// shown.
pub struct WorkflowGate {
    pub client: reqwest::Client,
    pub token: Option<String>,
    /// Per workflow file.
    pub shown: BTreeMap<String, WorkflowCheck>,
}

impl WorkflowGate {
    async fn check(&self, repo: &str, bot: &VerifiedBot) -> Result<WorkflowCheck, ClaimError> {
        let commit = bot.workflow_sha.as_deref().ok_or_else(|| {
            ClaimError::WorkflowUnavailable("GitHub did not name the workflow's commit".into())
        })?;
        let mut check = workflow::check(
            &self.client,
            repo,
            &bot.workflow,
            commit,
            self.token.as_deref(),
        )
        .await
        .map_err(|e| ClaimError::WorkflowUnavailable(e.to_string()))?;
        if bot.runner_environment.as_deref() != Some("github-hosted")
            && !check.findings.iter().any(|f| f == workflow::SELF_HOSTED)
        {
            check.findings.push(workflow::SELF_HOSTED.into());
        }
        let shown = self.shown.get(&bot.workflow);
        let mut new: Vec<String> = check
            .findings
            .iter()
            .filter(|f| !shown.is_some_and(|s| s.findings.contains(f)))
            .cloned()
            .collect();
        // The release the sharer agreed to is part of what they were shown:
        // a job that now runs another guestpass is a different bot.
        if let Some(changed) = shown.and_then(|s| release_changed(&check.action, &s.action)) {
            new.push(changed);
        }
        match new.is_empty() {
            true => Ok(check),
            false => Err(ClaimError::WorkflowChanged(new)),
        }
    }
}

/// How the releases a workflow runs differ from the ones shown, if they do.
fn release_changed(now: &[String], then: &[String]) -> Option<String> {
    let set = |items: &[String]| {
        items
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let join_or = |items: &[String]| match items.is_empty() {
        true => "no guestpass release".to_string(),
        false => format!("guestpass {}", items.join(" and ")),
    };
    (set(now) != set(then))
        .then(|| format!("its job now runs {}, not {}", join_or(now), join_or(then)))
}

impl BotVerifier for GithubVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
        now: i64,
    ) -> BoxFuture<'a, Result<VerifiedBot, ClaimError>> {
        Box::pin(async move {
            let expected = Expected {
                audience: audience.to_string(),
                ..self.expected.clone()
            };
            let mut bot = self.cache.verify(token, &expected, now).await?;
            if let Some(gate) = &self.workflows {
                bot.workflow_check = Some(gate.check(&expected.repository, &bot).await?);
            }
            Ok(bot)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_release_is_a_different_bot() {
        let v = |s: &str| vec![s.to_string()];
        assert_eq!(
            release_changed(&v("v0.1.3 (3d9e8c2)"), &v("v0.1.3 (3d9e8c2)")),
            None
        );
        assert_eq!(
            release_changed(&v("v0.1.2 (442f90b)"), &v("v0.1.3 (3d9e8c2)")).as_deref(),
            Some("its job now runs guestpass v0.1.2 (442f90b), not guestpass v0.1.3 (3d9e8c2)")
        );
        assert_eq!(
            release_changed(&[], &v("v0.1.3 (3d9e8c2)")).as_deref(),
            Some("its job now runs no guestpass release, not guestpass v0.1.3 (3d9e8c2)")
        );
    }
}
