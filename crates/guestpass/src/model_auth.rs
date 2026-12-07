//! Provider credentials stay in the proxy, outside the isolated agent.
use anyhow::{Result, bail};
use guestpass_session::TokenSource;
use serde::Deserialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

pub enum ModelAuth {
    ApiKey(String),
    Federation(Box<Federation>),
}

pub struct Federation {
    config: FederationConfig,
    source: Arc<dyn TokenSource>,
    client: reqwest::Client,
    endpoint: String,
    cached: Mutex<Option<CachedToken>>,
}

#[derive(Clone)]
pub struct FederationConfig {
    pub rule: String,
    pub organization: String,
    pub service_account: Option<String>,
    pub workspace: Option<String>,
}

struct CachedToken {
    token: String,
    refresh_at: Instant,
}

impl FederationConfig {
    pub fn from_env() -> Result<Self> {
        let optional = |name| std::env::var(name).ok().filter(|s| !s.is_empty());
        let required = |name| {
            optional(name).ok_or_else(|| anyhow::anyhow!("{name} is required for federation"))
        };
        Ok(Self {
            rule: required("ANTHROPIC_FEDERATION_RULE_ID")?,
            organization: required("ANTHROPIC_ORGANIZATION_ID")?,
            service_account: optional("ANTHROPIC_SERVICE_ACCOUNT_ID"),
            workspace: optional("ANTHROPIC_WORKSPACE_ID"),
        })
    }
}

impl ModelAuth {
    pub fn github_federation() -> Result<Self> {
        guestpass_github::http_client()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let source = Arc::new(guestpass_github::actions::ActionsTokens::from_env(
            client.clone(),
        )?);
        Ok(Self::Federation(Box::new(Federation {
            config: FederationConfig::from_env()?,
            source,
            client,
            endpoint: "https://api.anthropic.com/v1/oauth/token".into(),
            cached: Mutex::new(None),
        })))
    }

    pub async fn authorize(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder> {
        match self {
            Self::ApiKey(key) => Ok(request.header("x-api-key", key)),
            Self::Federation(federation) => Ok(request.bearer_auth(federation.token().await?)),
        }
    }
}

impl Federation {
    async fn token(&self) -> Result<String> {
        // Serialize refreshes: concurrent model calls share one exchange.
        let mut cached = self.cached.lock().await;
        if let Some(token) = cached.as_ref()
            && Instant::now() < token.refresh_at
        {
            return Ok(token.token.clone());
        }
        // Always request a fresh GitHub JWT; sessions can outlive both tokens.
        let assertion = self
            .source
            .token("https://api.anthropic.com")
            .await
            .map_err(|_| {
                anyhow::anyhow!("could not obtain GitHub identity for Anthropic federation")
            })?;
        let mut body = serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "federation_rule_id": self.config.rule,
            "organization_id": self.config.organization,
        });
        if let Some(id) = &self.config.service_account {
            body["service_account_id"] = id.clone().into();
        }
        if let Some(id) = &self.config.workspace {
            body["workspace_id"] = id.clone().into();
        }
        let started = Instant::now();
        let response = self
            .client
            .post(&self.endpoint)
            .json(&body)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Anthropic federation exchange could not be reached"))?;
        if !response.status().is_success() {
            // Neither response bodies nor assertions belong in logs or artifacts.
            bail!(
                "Anthropic federation exchange failed (HTTP {})",
                response.status().as_u16()
            );
        }
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
            token_type: String,
            expires_in: u64,
        }
        let token: Token = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid Anthropic federation response"))?;
        if token.access_token.is_empty()
            || !token.token_type.eq_ignore_ascii_case("bearer")
            || !(1..=86400).contains(&token.expires_in)
            || reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token.access_token))
                .is_err()
        {
            bail!("invalid Anthropic federation token");
        }
        let lifetime = Duration::from_secs(token.expires_in.saturating_sub(30).max(1));
        if started.elapsed() >= lifetime {
            bail!("Anthropic federation token expired during exchange");
        }
        *cached = Some(CachedToken {
            token: token.access_token.clone(),
            refresh_at: started + lifetime,
        });
        Ok(token.access_token)
    }
}

/// Exercises the same proxy and token-counting endpoint used by Claude Code.
/// No reporter data, generated text, or credentials are printed.
pub async fn check(model: &str) -> Result<()> {
    let proxy = crate::model_proxy::start_authenticated(
        ModelAuth::github_federation()?,
        crate::model_proxy::ANTHROPIC,
        crate::model_proxy::Listen::Loopback,
    )
    .await?;
    let response = guestpass_github::http_client()?
        .post(format!("{}/v1/messages/count_tokens", proxy.base_url))
        .timeout(Duration::from_secs(90))
        .header("x-api-key", &proxy.token)
        .header("anthropic-version", "2023-06-01")
        .json(
            &serde_json::json!({"model": model, "messages": [{"role":"user", "content":"Hello"}]}),
        )
        .send()
        .await?;
    if !response.status().is_success() {
        bail!(
            "federated model check failed (HTTP {}, upstream HTTP {})",
            response.status().as_u16(),
            proxy.stats().last_status
        );
    }
    let body: serde_json::Value = response.json().await?;
    if body
        .get("input_tokens")
        .and_then(serde_json::Value::as_u64)
        .is_none()
    {
        bail!("federated model check returned an invalid token-count response");
    }
    println!("Anthropic federation and model proxy authenticated successfully (HTTP 200).");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Identity(AtomicUsize);
    impl TokenSource for Identity {
        fn token<'a>(
            &'a self,
            audience: &'a str,
        ) -> guestpass_session::BoxFuture<'a, Result<String, guestpass_session::SessionError>>
        {
            Box::pin(async move {
                assert_eq!(audience, "https://api.anthropic.com");
                Ok(format!(
                    "identity-{}",
                    self.0.fetch_add(1, Ordering::SeqCst)
                ))
            })
        }
    }

    async fn federation(
        status: u16,
        response: serde_json::Value,
    ) -> (
        Federation,
        Arc<Identity>,
        Arc<Mutex<Vec<serde_json::Value>>>,
    ) {
        guestpass_github::http_client().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/v1/oauth/token", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let records = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let records = records.clone();
                let response = response.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let records = records.clone();
                        let response = response.clone();
                        async move {
                            assert_eq!(req.uri().path(), "/v1/oauth/token");
                            let bytes = req.into_body().collect().await.unwrap().to_bytes();
                            records
                                .lock()
                                .await
                                .push(serde_json::from_slice(&bytes).unwrap());
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from(response.to_string())))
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
        let source = Arc::new(Identity(AtomicUsize::new(0)));
        (
            Federation {
                config: FederationConfig {
                    rule: "fdrl_test".into(),
                    organization: "org-test".into(),
                    service_account: Some("svac_test".into()),
                    workspace: Some("wrkspc_test".into()),
                },
                source: source.clone(),
                client: reqwest::Client::new(),
                endpoint,
                cached: Mutex::new(None),
            },
            source,
            seen,
        )
    }

    fn answer() -> serde_json::Value {
        serde_json::json!({"access_token":"provider-secret", "token_type":"Bearer", "expires_in":600})
    }

    #[tokio::test]
    async fn exchange_caches_concurrent_calls_and_refreshes_with_fresh_identity() {
        let (f, source, seen) = federation(200, answer()).await;
        let (a, b) = tokio::join!(f.token(), f.token());
        assert_eq!(a.unwrap(), "provider-secret");
        assert_eq!(b.unwrap(), "provider-secret");
        assert_eq!(source.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            seen.lock().await[0],
            serde_json::json!({
                "grant_type":"urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion":"identity-0",
                "federation_rule_id":"fdrl_test", "organization_id":"org-test",
                "service_account_id":"svac_test", "workspace_id":"wrkspc_test"
            })
        );
        f.cached.lock().await.as_mut().unwrap().refresh_at = Instant::now();
        f.token().await.unwrap();
        assert_eq!(source.0.load(Ordering::SeqCst), 2);
        assert_eq!(seen.lock().await[1]["assertion"], "identity-1");
    }

    #[tokio::test]
    async fn proxy_forwards_federated_bearer_without_agent_credentials() {
        let (f, _, _) = federation(200, answer()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|req: Request<Incoming>| async move {
                assert_eq!(req.headers()["authorization"], "Bearer provider-secret");
                assert!(!req.headers().contains_key("x-api-key"));
                assert_eq!(req.uri().path(), "/v1/messages/count_tokens");
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                    r#"{"input_tokens":1}"#,
                ))))
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let proxy = crate::model_proxy::start_authenticated(
            ModelAuth::Federation(Box::new(f)),
            &upstream,
            crate::model_proxy::Listen::Loopback,
        )
        .await
        .unwrap();
        let response = reqwest::Client::new().post(format!("{}/v1/messages/count_tokens", proxy.base_url))
            .header("x-api-key", &proxy.token)
            .header("authorization", "Bearer agent-controlled")
            .header("connection", "close")
            .json(&serde_json::json!({"model":"claude-test", "messages":[{"role":"user","content":"Hello"}]}))
            .send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["input_tokens"],
            1
        );
        assert_eq!(proxy.stats().requests, 1);
        server.abort();
    }

    #[tokio::test]
    async fn failed_exchange_does_not_leak_body_or_fall_back() {
        let (f, _, _) = federation(401, serde_json::json!({"error":"secret-assertion"})).await;
        let error = f.token().await.unwrap_err().to_string();
        assert!(error.contains("401"));
        assert!(!error.contains("secret-assertion"));
        assert!(f.cached.lock().await.is_none());
    }

    #[tokio::test]
    async fn validates_exchange_response_and_omits_optional_ids() {
        for response in [
            serde_json::json!({"access_token":"", "token_type":"Bearer", "expires_in":600}),
            serde_json::json!({"access_token":"secret", "token_type":"Basic", "expires_in":600}),
            serde_json::json!({"access_token":"secret", "token_type":"Bearer", "expires_in":0}),
            serde_json::json!({"access_token":"secret\nheader", "token_type":"Bearer", "expires_in":600}),
        ] {
            let (mut f, _, seen) = federation(200, response).await;
            f.config.workspace = None;
            f.config.service_account = None;
            assert!(f.token().await.is_err());
            assert!(seen.lock().await[0].get("workspace_id").is_none());
            assert!(seen.lock().await[0].get("service_account_id").is_none());
        }
    }

    #[tokio::test]
    async fn federation_uses_bearer_and_api_key_still_uses_key_header() {
        let (f, _, _) = federation(200, answer()).await;
        let req = ModelAuth::Federation(Box::new(f))
            .authorize(reqwest::Client::new().post("http://localhost/v1/messages"))
            .await
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.headers()["authorization"], "Bearer provider-secret");
        assert!(!req.headers().contains_key("x-api-key"));
        let req = ModelAuth::ApiKey("api-secret".into())
            .authorize(reqwest::Client::new().post("http://localhost/v1/messages"))
            .await
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.headers()["x-api-key"], "api-secret");
        assert!(!req.headers().contains_key("authorization"));
    }
}
