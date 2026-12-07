//! Identity tokens from inside a GitHub Actions job (spec §7.1).

use data_encoding::BASE64URL_NOPAD;
use guestpass_session::{BoxFuture, SessionError, TokenSource};
use serde::Deserialize;
use std::fmt;

/// Requests OIDC tokens with the job's `ACTIONS_ID_TOKEN_REQUEST_*`
/// credentials, which only the shim may hold (§10.4).
pub struct ActionsTokens {
    client: reqwest::Client,
    request_url: String,
    request_token: String,
}

// The request token must never end up in logs.
impl fmt::Debug for ActionsTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionsTokens")
            .field("request_token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl ActionsTokens {
    pub fn from_env(client: reqwest::Client) -> Result<ActionsTokens, SessionError> {
        let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
        match (
            var("ACTIONS_ID_TOKEN_REQUEST_URL"),
            var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        ) {
            (Some(request_url), Some(request_token)) => Ok(ActionsTokens {
                client,
                request_url,
                request_token,
            }),
            _ => Err(SessionError::Token(
                "this job cannot request identity tokens; add `permissions: id-token: write` to it"
                    .into(),
            )),
        }
    }
}

impl TokenSource for ActionsTokens {
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
        #[derive(Deserialize)]
        struct Response {
            value: String,
        }
        // Errors drop the URL: it is the runner's internal endpoint.
        let failed = |e: reqwest::Error| SessionError::Token(e.without_url().to_string());
        Box::pin(async move {
            let mut url = reqwest::Url::parse(&self.request_url)
                .map_err(|_| SessionError::Token("bad ACTIONS_ID_TOKEN_REQUEST_URL".into()))?;
            url.query_pairs_mut().append_pair("audience", audience);
            let response: Response = self
                .client
                .get(url)
                .bearer_auth(&self.request_token)
                .send()
                .await
                .map_err(failed)?
                .error_for_status()
                .map_err(failed)?
                .json()
                .await
                .map_err(failed)?;
            Ok(response.value)
        })
    }
}

/// A token's claims without its signature, for status output. The result
/// is not verified and is not a credential.
pub fn unverified_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}
