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

#[cfg(any(
    test,
    all(unix, not(target_os = "android"), not(target_vendor = "apple"))
))]
fn bundled_webpki_certs() -> &'static [reqwest::Certificate] {
    static CERTS: std::sync::OnceLock<Vec<reqwest::Certificate>> = std::sync::OnceLock::new();
    CERTS.get_or_init(|| {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|der| reqwest::Certificate::from_der(der.as_ref()).ok())
            .collect()
    })
}

#[cfg(all(unix, not(target_os = "android"), not(target_vendor = "apple")))]
fn has_system_ca_certs() -> bool {
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return false;
    }
    let mut store = rustls::RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(loaded.certs);
    added > 0
}

#[cfg(any(
    test,
    all(unix, not(target_os = "android"), not(target_vendor = "apple"))
))]
fn apply_fallback_roots(
    builder: reqwest::ClientBuilder,
    has_system_certs: bool,
) -> reqwest::ClientBuilder {
    if has_system_certs {
        builder
    } else {
        builder.tls_certs_merge(bundled_webpki_certs().iter().cloned())
    }
}

/// An HTTP client builder on the same TLS stack iroh uses (rustls with ring and
/// the platform's root store), falling back to bundled WebPKI root certificates
/// on Unix systems where no system CA certificates are installed (for example,
/// minimal containers such as `node:*-slim` without `ca-certificates`).
pub fn http_client_builder() -> reqwest::ClientBuilder {
    // reqwest is built without a bundled crypto provider. Installing fails
    // harmlessly if one is already installed.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let builder = reqwest::Client::builder();
    #[cfg(all(unix, not(target_os = "android"), not(target_vendor = "apple")))]
    let builder = apply_fallback_roots(builder, has_system_ca_certs());
    builder
}

/// An HTTP client on the same TLS stack iroh uses (rustls with ring and the
/// platform's root store, with bundled WebPKI fallback when no system CA store
/// is installed).
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    http_client_builder()
        .user_agent(concat!("guestpass/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(10))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_webpki_roots_build_valid_client() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certs = bundled_webpki_certs();
        assert!(
            !certs.is_empty(),
            "expected bundled WebPKI root certificates to be non-empty"
        );
        assert_eq!(
            certs.len(),
            webpki_root_certs::TLS_SERVER_ROOT_CERTS.len(),
            "all bundled WebPKI DER certificates should parse cleanly"
        );
        apply_fallback_roots(reqwest::Client::builder(), false)
            .build()
            .expect("client with merged WebPKI fallback roots should build");
        apply_fallback_roots(
            reqwest::Client::builder().add_root_certificate(certs[0].clone()),
            true,
        )
        .build()
        .expect("client with explicit root and platform roots enabled should build");
        http_client_builder()
            .build()
            .expect("http_client_builder should build regardless of host CA store");
    }
}
