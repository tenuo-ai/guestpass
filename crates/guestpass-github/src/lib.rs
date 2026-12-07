//! GitHub network code: GitHub's Actions signing keys (fetched and cached),
//! Actions OIDC tokens for the shim, and the repository lookups the sharer
//! needs to pin a bot claim to IDs rather than names (spec §7.1).

pub mod actions;
pub mod api;
pub mod jwks;
pub mod workflow;

pub use actions::ActionsTokens;
pub use api::RepoInfo;
pub use jwks::{GithubVerifier, JwksCache, WorkflowGate};
pub use reqwest::Client;

use std::time::Duration;

/// An HTTP client on the same TLS stack iroh uses (rustls with ring and the
/// platform's root store).
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    // reqwest is built without a bundled crypto provider. Installing fails
    // harmlessly if one is already installed.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .user_agent(concat!("guestpass/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(10))
        .build()
}
