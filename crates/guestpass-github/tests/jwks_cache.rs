//! The JWKS cache against a local HTTP server standing in for GitHub.
#![allow(clippy::unwrap_used)]

use guestpass_claims::{ClaimError, Expected, GITHUB_ACTIONS_ISSUER};
use guestpass_github::{JwksCache, http_client};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST_KEY: &[u8] =
    include_bytes!("../../guestpass-claims/tests/fixtures/test-github-oidc.pem");
const TEST_JWKS: &str = include_str!("../../guestpass-claims/tests/fixtures/test-jwks.json");
const AUDIENCE: &str = "guestpass:v1:test";

/// Serves whatever `body` holds (or a 500 when it is `None`) and counts requests.
struct KeyServer {
    url: String,
    body: Arc<Mutex<Option<String>>>,
    hits: Arc<AtomicUsize>,
}

impl KeyServer {
    async fn start(body: Option<String>) -> KeyServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/.well-known/jwks", listener.local_addr().unwrap());
        let body = Arc::new(Mutex::new(body));
        let hits = Arc::new(AtomicUsize::new(0));
        let (b, h) = (body.clone(), hits.clone());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut read = 0;
                while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                    read += sock.read(&mut buf[read..]).await.unwrap();
                }
                h.fetch_add(1, Ordering::SeqCst);
                let response = match b.lock().unwrap().clone() {
                    Some(body) => format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    None => "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
                };
                sock.write_all(response.as_bytes()).await.unwrap();
            }
        });
        KeyServer { url, body, hits }
    }

    fn serve(&self, body: Option<String>) {
        *self.body.lock().unwrap() = body;
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn jwks_with_kid(kid: &str) -> String {
    TEST_JWKS.replace("test-key-1", kid)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn token(kid: &str) -> String {
    let now = now();
    let claims = json!({
        "iss": GITHUB_ACTIONS_ISSUER,
        "aud": AUDIENCE,
        "exp": now + 300,
        "iat": now - 5,
        "repository": "vitejs/vite",
        "repository_id": "123",
        "repository_owner_id": "456",
        "ref": "refs/heads/main",
        "job_workflow_ref": "vitejs/vite/.github/workflows/guestpass-triage.yml@refs/heads/main",
        "event_name": "issue_comment",
        "actor_id": "789",
        "run_id": "1"
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(TEST_KEY).unwrap(),
    )
    .unwrap()
}

fn expected() -> Expected {
    Expected {
        repository: "vitejs/vite".into(),
        repository_id: "123".into(),
        repository_owner_id: "456".into(),
        default_branch: "main".into(),
        workflows: vec!["guestpass-triage.yml".into()],
        sharer_actor_id: Some("789".into()),
        audience: AUDIENCE.into(),
    }
}

fn cache(server: &KeyServer, max_age: u64, cooldown: u64) -> JwksCache {
    JwksCache::new(http_client().unwrap(), server.url.clone())
        .with_timing(Duration::from_secs(max_age), Duration::from_secs(cooldown))
}

#[tokio::test]
async fn fetches_once_and_reuses_the_keys() {
    let server = KeyServer::start(Some(TEST_JWKS.into())).await;
    let cache = cache(&server, 3600, 60);
    for _ in 0..3 {
        cache
            .verify(&token("test-key-1"), &expected(), now())
            .await
            .unwrap();
    }
    assert_eq!(server.hits(), 1);
}

#[tokio::test]
async fn an_unknown_key_refetches_once_and_picks_up_a_rotation() {
    let server = KeyServer::start(Some(TEST_JWKS.into())).await;
    let cache = cache(&server, 3600, 0);
    cache
        .verify(&token("test-key-1"), &expected(), now())
        .await
        .unwrap();

    server.serve(Some(jwks_with_kid("rotated")));
    cache
        .verify(&token("rotated"), &expected(), now())
        .await
        .unwrap();
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn unknown_keys_cannot_force_refetches_within_the_cooldown() {
    let server = KeyServer::start(Some(TEST_JWKS.into())).await;
    let cache = cache(&server, 3600, 3600);
    cache
        .verify(&token("test-key-1"), &expected(), now())
        .await
        .unwrap();
    for _ in 0..5 {
        let err = cache
            .verify(&token("bogus"), &expected(), now())
            .await
            .unwrap_err();
        assert_eq!(err, ClaimError::UnknownKey);
    }
    assert_eq!(server.hits(), 1);
}

#[tokio::test]
async fn keeps_cached_keys_when_a_refresh_fails() {
    let server = KeyServer::start(Some(TEST_JWKS.into())).await;
    let cache = cache(&server, 0, 0);
    cache
        .verify(&token("test-key-1"), &expected(), now())
        .await
        .unwrap();
    server.serve(None);
    cache
        .verify(&token("test-key-1"), &expected(), now())
        .await
        .unwrap();
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn reports_unavailable_keys_when_nothing_is_cached() {
    let server = KeyServer::start(None).await;
    let cache = cache(&server, 3600, 60);
    let err = cache
        .verify(&token("test-key-1"), &expected(), now())
        .await
        .unwrap_err();
    assert!(matches!(err, ClaimError::KeysUnavailable(_)), "{err}");
}

#[tokio::test]
async fn rejects_a_body_that_is_not_a_key_set() {
    let server = KeyServer::start(Some("<html>login</html>".into())).await;
    let cache = cache(&server, 3600, 60);
    let err = cache.keys().await.err().unwrap();
    assert!(matches!(err, ClaimError::KeysUnavailable(_)), "{err}");
}

/// Hits the real endpoint. Run with `cargo test -- --ignored`.
#[tokio::test]
#[ignore = "network"]
async fn fetches_githubs_live_key_set() {
    let cache = JwksCache::github(http_client().unwrap());
    let keys = cache.keys().await.unwrap();
    assert!(!keys.keys.is_empty());
    assert!(keys.keys.iter().all(|k| k.common.key_id.is_some()));
}
