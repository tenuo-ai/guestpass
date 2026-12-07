#![allow(clippy::unwrap_used)]

use guestpass_claims::{ClaimError, Expected, GITHUB_ACTIONS_ISSUER, audience, verify_token};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

const NOW: i64 = 1_790_000_000;
const TEST_KEY: &[u8] = include_bytes!("fixtures/test-github-oidc.pem");
const TEST_JWKS: &str = include_str!("fixtures/test-jwks.json");

fn jwks() -> JwkSet {
    serde_json::from_str(TEST_JWKS).unwrap()
}

fn expected() -> Expected {
    Expected {
        repository: "vitejs/vite".into(),
        repository_id: "123".into(),
        repository_owner_id: "456".into(),
        default_branch: "main".into(),
        workflows: vec!["guestpass-triage.yml".into()],
        sharer_actor_id: Some("789".into()),
        audience: audience(&[1; 32], &[2; 32], &[3; 16]),
    }
}

fn claims() -> Value {
    json!({
        "iss": GITHUB_ACTIONS_ISSUER,
        "aud": audience(&[1; 32], &[2; 32], &[3; 16]),
        "exp": NOW + 300,
        "iat": NOW - 10,
        "nbf": NOW - 10,
        "repository": "vitejs/vite",
        "repository_id": "123",
        "repository_owner_id": "456",
        "ref": "refs/heads/main",
        "job_workflow_ref": "vitejs/vite/.github/workflows/guestpass-triage.yml@refs/heads/main",
        "event_name": "issue_comment",
        "actor_id": "789",
        "run_id": "1492810442"
    })
}

fn sign(claims: &Value, kid: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_rsa_pem(TEST_KEY).unwrap(),
    )
    .unwrap()
}

#[test]
fn accepts_a_correctly_signed_token() {
    let token = sign(&claims(), "test-key-1");
    let bot = verify_token(&token, &jwks(), &expected(), NOW).unwrap();
    assert_eq!(bot.run_id, "1492810442");
}

#[test]
fn refuses_an_unpublished_key_id() {
    let token = sign(&claims(), "someone-elses-key");
    assert_eq!(
        verify_token(&token, &jwks(), &expected(), NOW).unwrap_err(),
        ClaimError::UnknownKey
    );
}

#[test]
fn refuses_a_tampered_payload() {
    let token = sign(&claims(), "test-key-1");
    let mut forged_claims = claims();
    forged_claims["actor_id"] = json!("666");
    let forged_payload = sign(&forged_claims, "test-key-1");
    // Keep the original signature, swap in the forged payload.
    let parts: Vec<&str> = token.split('.').collect();
    let forged: Vec<&str> = forged_payload.split('.').collect();
    let spliced = format!("{}.{}.{}", parts[0], forged[1], parts[2]);
    assert!(matches!(
        verify_token(&spliced, &jwks(), &expected(), NOW).unwrap_err(),
        ClaimError::Signature(_)
    ));
}

#[test]
fn refuses_algorithm_confusion() {
    // An attacker who knows the public key tries HS256 with it as the secret.
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test-key-1".into());
    let token = jsonwebtoken::encode(
        &header,
        &claims(),
        &EncodingKey::from_secret(TEST_JWKS.as_bytes()),
    )
    .unwrap();
    assert!(matches!(
        verify_token(&token, &jwks(), &expected(), NOW).unwrap_err(),
        ClaimError::Signature(_)
    ));
}

#[test]
fn claim_checks_still_apply_after_the_signature() {
    let mut c = claims();
    c["exp"] = json!(NOW - 1_000);
    let token = sign(&c, "test-key-1");
    assert_eq!(
        verify_token(&token, &jwks(), &expected(), NOW).unwrap_err(),
        ClaimError::Expired
    );
}

#[test]
fn a_recorded_token_is_checked_long_after_it_expired() {
    let token = sign(&claims(), "test-key-1");
    let c = guestpass_claims::verify_recorded(&token, &jwks()).unwrap();
    assert_eq!(c.run_id, "1492810442");
    assert_eq!(c.aud, audience(&[1; 32], &[2; 32], &[3; 16]));
    // A key GitHub no longer publishes, a forged signature, another issuer.
    assert_eq!(
        guestpass_claims::verify_recorded(&sign(&claims(), "retired-key"), &jwks()).unwrap_err(),
        ClaimError::UnknownKey
    );
    let mut forged = token.clone();
    forged.pop();
    forged.push(if token.ends_with('A') { 'B' } else { 'A' });
    assert!(matches!(
        guestpass_claims::verify_recorded(&forged, &jwks()).unwrap_err(),
        ClaimError::Signature(_)
    ));
    let mut other = claims();
    other["iss"] = json!("https://evil.example");
    assert_eq!(
        guestpass_claims::verify_recorded(&sign(&other, "test-key-1"), &jwks()).unwrap_err(),
        ClaimError::Issuer
    );
}
