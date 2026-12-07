//! Bot claims for Flow A (spec §7.1, §7.1.2).
//!
//! The repository's workflow proves who it is with a GitHub Actions OIDC
//! token. [`verify_token`] checks the token's RS256 signature against a
//! GitHub JWKS and then its claims against what the sharer approved.
//! Fetching and caching the JWKS lives in `guestpass-github`.

use data_encoding::BASE32_NOPAD;
pub use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

pub const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// How far `iat` may be in the past (§7.1).
pub const MAX_TOKEN_AGE_SECS: i64 = 300;

/// Clock skew allowed on `exp` and `nbf`.
pub const CLOCK_LEEWAY_SECS: i64 = 30;

/// The audience the bot must request: `guestpass:v1:<E_sharer>:<E_bot>:<N>`.
/// Binding both endpoint keys and the nonce stops a token issued for one
/// connection from being replayed on another.
pub fn audience(sharer_endpoint: &[u8; 32], bot_endpoint: &[u8; 32], nonce: &[u8; 16]) -> String {
    let enc = |b: &[u8]| BASE32_NOPAD.encode(b).to_ascii_lowercase();
    format!(
        "guestpass:v1:{}:{}:{}",
        enc(sharer_endpoint),
        enc(bot_endpoint),
        enc(nonce)
    )
}

/// The subset of GitHub's OIDC claims guestpass relies on. GitHub encodes
/// numeric IDs as strings.
#[derive(Debug, Clone, Deserialize)]
pub struct GithubClaims {
    pub iss: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    pub repository: String,
    pub repository_id: String,
    pub repository_owner_id: String,
    #[serde(rename = "ref")]
    pub git_ref: String,
    pub job_workflow_ref: String,
    /// The commit of the workflow file the job ran.
    #[serde(default)]
    pub job_workflow_sha: Option<String>,
    pub event_name: String,
    pub actor_id: String,
    pub run_id: String,
    /// `github-hosted` or `self-hosted`.
    #[serde(default)]
    pub runner_environment: Option<String>,
}

/// What the sharer approved at share time.
#[derive(Debug, Clone)]
pub struct Expected {
    /// `owner/repo` as given to `--for`.
    pub repository: String,
    pub repository_id: String,
    pub repository_owner_id: String,
    pub default_branch: String,
    /// Workflow file names from the policy's `workflows:`.
    pub workflows: Vec<String>,
    /// The sharer's GitHub user ID; `None` only with `--any-actor`.
    pub sharer_actor_id: Option<String>,
    pub audience: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBot {
    pub repository: String,
    /// GitHub's ID for the repository, which survives renames.
    pub repository_id: String,
    pub workflow: String,
    pub run_id: String,
    pub actor_id: String,
    /// The commit of the workflow file, when GitHub names it.
    pub workflow_sha: Option<String>,
    /// `github-hosted` or `self-hosted`, as GitHub signed it.
    pub runner_environment: Option<String>,
    /// What the workflow file at `workflow_sha` runs, when it was checked.
    pub workflow_check: Option<WorkflowCheck>,
}

/// What a bot's workflow runs in the jobs that can claim a pass (spec
/// §7.1.3): only the guestpass Action, or other code too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowCheck {
    /// SHA-256 of the workflow file as read, in hex.
    pub file_sha256: String,
    /// The guestpass releases those jobs use, such as `v0.0.7 (1a2b3c4)`.
    pub action: Vec<String>,
    /// Everything else that can see or change the session. Empty means the
    /// jobs run only a released guestpass Action, on GitHub's machines.
    pub findings: Vec<String>,
}

impl WorkflowCheck {
    pub fn only_guestpass(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Why a claim was refused. Each names the claim, so the sharer sees what
/// failed (§12.3); none is ever downgraded to a prompt (§7.1.1).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClaimError {
    #[error("token was not issued by GitHub Actions")]
    Issuer,
    #[error("token audience does not match this connection")]
    Audience,
    #[error("token has expired or is not yet valid")]
    Expired,
    #[error("token is too old")]
    TooOld,
    #[error("token is for repository {found}, not the one the pass was shared with")]
    Repository { found: String },
    #[error("token is for ref {found}, not the default branch")]
    Ref { found: String },
    #[error("workflow {found} is not declared in the repository's guestpass policy")]
    Workflow { found: String },
    #[error("workflow was triggered by `{found}`, not an issue event")]
    Event { found: String },
    #[error("this run was not started by the user the pass was shared with")]
    Actor,
    #[error("token is not a valid GitHub Actions token: {0}")]
    Signature(String),
    #[error("token is signed with a key GitHub does not publish")]
    UnknownKey,
    #[error("could not fetch GitHub's signing keys: {0}")]
    KeysUnavailable(String),
    #[error("could not check the bot's workflow: {0}")]
    WorkflowUnavailable(String),
    #[error(
        "the bot's workflow changed since you shared, and now {}",
        .0.join("; ")
    )]
    WorkflowChanged(Vec<String>),
}

/// Verifies the token's signature with `jwks`, then checks its claims.
///
/// Only RS256 is accepted, which is what GitHub Actions issues. Time and
/// audience checks are done by [`check`], not by the JWT library, so every
/// failure maps to a named [`ClaimError`].
pub fn verify_token(
    token: &str,
    jwks: &JwkSet,
    expected: &Expected,
    now: i64,
) -> Result<VerifiedBot, ClaimError> {
    let header =
        jsonwebtoken::decode_header(token).map_err(|e| ClaimError::Signature(e.to_string()))?;
    if header.alg != Algorithm::RS256 {
        return Err(ClaimError::Signature(format!(
            "unexpected algorithm {:?}",
            header.alg
        )));
    }
    let kid = header.kid.ok_or(ClaimError::UnknownKey)?;
    let jwk = jwks.find(&kid).ok_or(ClaimError::UnknownKey)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|e| ClaimError::Signature(e.to_string()))?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let data = jsonwebtoken::decode::<GithubClaims>(token, &key, &validation)
        .map_err(|e| ClaimError::Signature(e.to_string()))?;
    check(&data.claims, expected, now)
}

/// Re-verifies a token recorded at claim time (spec §13): its RS256
/// signature against `jwks` and its issuer, but not its time window, which
/// has long passed when anyone checks a posted diagnosis. The caller
/// compares the claims with the record. [`ClaimError::UnknownKey`] means
/// GitHub no longer publishes the key that signed it.
pub fn verify_recorded(token: &str, jwks: &JwkSet) -> Result<GithubClaims, ClaimError> {
    let header =
        jsonwebtoken::decode_header(token).map_err(|e| ClaimError::Signature(e.to_string()))?;
    if header.alg != Algorithm::RS256 {
        return Err(ClaimError::Signature(format!(
            "unexpected algorithm {:?}",
            header.alg
        )));
    }
    let kid = header.kid.ok_or(ClaimError::UnknownKey)?;
    let jwk = jwks.find(&kid).ok_or(ClaimError::UnknownKey)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|e| ClaimError::Signature(e.to_string()))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = jsonwebtoken::decode::<GithubClaims>(token, &key, &validation)
        .map_err(|e| ClaimError::Signature(e.to_string()))?
        .claims;
    if claims.iss != GITHUB_ACTIONS_ISSUER {
        return Err(ClaimError::Issuer);
    }
    // A token GitHub issues is valid for minutes, after it was issued.
    if claims.exp < claims.iat || claims.nbf.is_some_and(|nbf| nbf > claims.exp) {
        return Err(ClaimError::Expired);
    }
    Ok(claims)
}

/// Checks the claims of an already signature-verified token.
pub fn check(
    claims: &GithubClaims,
    expected: &Expected,
    now: i64,
) -> Result<VerifiedBot, ClaimError> {
    if claims.iss != GITHUB_ACTIONS_ISSUER {
        return Err(ClaimError::Issuer);
    }
    if claims.aud != expected.audience {
        return Err(ClaimError::Audience);
    }
    if claims.exp + CLOCK_LEEWAY_SECS < now
        || claims.nbf.is_some_and(|nbf| nbf > now + CLOCK_LEEWAY_SECS)
    {
        return Err(ClaimError::Expired);
    }
    if now - claims.iat > MAX_TOKEN_AGE_SECS {
        return Err(ClaimError::TooOld);
    }
    // IDs are authoritative; the name is only compared once they match.
    if claims.repository_id != expected.repository_id
        || claims.repository_owner_id != expected.repository_owner_id
        || !claims.repository.eq_ignore_ascii_case(&expected.repository)
    {
        return Err(ClaimError::Repository {
            found: claims.repository.clone(),
        });
    }
    let branch_ref = format!("refs/heads/{}", expected.default_branch);
    if claims.git_ref != branch_ref {
        return Err(ClaimError::Ref {
            found: claims.git_ref.clone(),
        });
    }
    let workflow = expected
        .workflows
        .iter()
        .find(|file| {
            // GitHub repository names ignore case; git paths and refs do not.
            // Preserve the authenticated filename so the gate checks the file
            // that actually ran, even when both spellings exist in the tree.
            claims
                .job_workflow_ref
                .split_once("/.github/workflows/")
                .is_some_and(|(repo, path)| {
                    repo.eq_ignore_ascii_case(&expected.repository)
                        && path == format!("{file}@{branch_ref}")
                })
        })
        .ok_or_else(|| ClaimError::Workflow {
            found: claims.job_workflow_ref.clone(),
        })?;
    if claims.event_name != "issues" && claims.event_name != "issue_comment" {
        return Err(ClaimError::Event {
            found: claims.event_name.clone(),
        });
    }
    if let Some(actor) = &expected.sharer_actor_id
        && &claims.actor_id != actor
    {
        return Err(ClaimError::Actor);
    }
    Ok(VerifiedBot {
        repository: claims.repository.clone(),
        repository_id: claims.repository_id.clone(),
        workflow: workflow.clone(),
        run_id: claims.run_id.clone(),
        actor_id: claims.actor_id.clone(),
        workflow_sha: claims.job_workflow_sha.clone(),
        runner_environment: claims.runner_environment.clone(),
        workflow_check: None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const NOW: i64 = 1_790_000_000;

    type Mutation = Box<dyn Fn(&mut GithubClaims)>;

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

    fn claims() -> GithubClaims {
        serde_json::from_value(serde_json::json!({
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
            "run_id": "1492810442",
            "sub": "repo:vitejs/vite:ref:refs/heads/main"
        }))
        .unwrap()
    }

    #[test]
    fn accepts_the_declared_workflow_started_by_the_sharer() {
        let bot = check(&claims(), &expected(), NOW).unwrap();
        assert_eq!(bot.workflow, "guestpass-triage.yml");
        assert_eq!(bot.run_id, "1492810442");
    }

    #[test]
    fn workflow_paths_and_refs_are_case_sensitive_but_repository_names_are_not() {
        let mut c = claims();
        let mut e = expected();
        c.job_workflow_ref =
            "ViteJS/Vite/.github/workflows/guestpass-triage.yml@refs/heads/main".into();
        assert!(check(&c, &e, NOW).is_ok());
        for path in [
            "GUESTPASS-triage.yml@refs/heads/main",
            "guestpass-triage.yml@refs/heads/Main",
        ] {
            c.job_workflow_ref = format!("vitejs/vite/.github/workflows/{path}");
            assert!(matches!(
                check(&c, &e, NOW),
                Err(ClaimError::Workflow { .. })
            ));
        }
        e.workflows = vec!["TRIAGE.yml".into()];
        c.job_workflow_ref = "vitejs/vite/.github/workflows/TRIAGE.yml@refs/heads/main".into();
        assert_eq!(check(&c, &e, NOW).unwrap().workflow, "TRIAGE.yml");
    }

    #[test]
    fn audience_binds_both_keys_and_nonce() {
        let a = audience(&[1; 32], &[2; 32], &[3; 16]);
        assert!(a.starts_with("guestpass:v1:"));
        assert_ne!(a, audience(&[1; 32], &[2; 32], &[4; 16]));
        assert_ne!(a, audience(&[9; 32], &[2; 32], &[3; 16]));
        assert_ne!(a, audience(&[1; 32], &[9; 32], &[3; 16]));
    }

    #[test]
    fn refuses_each_mismatch() {
        let cases: Vec<(Mutation, ClaimError)> = vec![
            (
                Box::new(|c| c.iss = "https://evil".into()),
                ClaimError::Issuer,
            ),
            (
                Box::new(|c| c.aud = "guestpass:v1:other".into()),
                ClaimError::Audience,
            ),
            (Box::new(|c| c.exp = NOW - 100), ClaimError::Expired),
            (Box::new(|c| c.nbf = Some(NOW + 100)), ClaimError::Expired),
            (Box::new(|c| c.iat = NOW - 1_000), ClaimError::TooOld),
            (
                Box::new(|c| c.repository_id = "999".into()),
                ClaimError::Repository {
                    found: "vitejs/vite".into(),
                },
            ),
            (
                Box::new(|c| c.git_ref = "refs/heads/feature".into()),
                ClaimError::Ref {
                    found: "refs/heads/feature".into(),
                },
            ),
            (
                Box::new(|c| {
                    c.job_workflow_ref =
                        "vitejs/vite/.github/workflows/other.yml@refs/heads/main".into()
                }),
                ClaimError::Workflow {
                    found: "vitejs/vite/.github/workflows/other.yml@refs/heads/main".into(),
                },
            ),
            (
                Box::new(|c| c.event_name = "workflow_dispatch".into()),
                ClaimError::Event {
                    found: "workflow_dispatch".into(),
                },
            ),
            (Box::new(|c| c.actor_id = "666".into()), ClaimError::Actor),
        ];
        for (mutate, want) in cases {
            let mut c = claims();
            mutate(&mut c);
            assert_eq!(check(&c, &expected(), NOW).unwrap_err(), want);
        }
    }

    #[test]
    fn any_actor_skips_only_the_actor_check() {
        let mut c = claims();
        c.actor_id = "666".into();
        let mut e = expected();
        e.sharer_actor_id = None;
        assert!(check(&c, &e, NOW).is_ok());
    }
}
