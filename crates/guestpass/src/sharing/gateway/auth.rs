//! The bundled oidc-provider service owns OAuth. This adapter only implements login/consent and resource validation.
use anyhow::{Result, ensure};
use guestpass_session::{messages::B64, room::now};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
pub(super) fn digest(value: &str) -> String {
    B64::encode(&Sha256::digest(value)).0
}
pub(super) fn params(encoded: &str) -> Result<BTreeMap<String, String>> {
    ensure!(encoded.len() <= 16384, "parameters too long");
    let url = reqwest::Url::parse(&format!("http://localhost/?{encoded}"))?;
    let mut fields = BTreeMap::new();
    for (k, v) in url.query_pairs() {
        ensure!(
            fields.insert(k.into_owned(), v.into_owned()).is_none(),
            "duplicate parameter"
        );
    }
    Ok(fields)
}
#[derive(Clone)]
pub(super) struct AuthProvider {
    pub issuer: String,
    admin: String,
    http: reqwest::Client,
    secret: String,
}
impl AuthProvider {
    pub fn new(issuer: &str, admin: &str, secret: &str) -> Result<Self> {
        // Admin may use private-network HTTP. It is operator-configured, never guest supplied.
        ensure!(
            secret.len() >= 43,
            "auth admin secret must be at least 43 characters"
        );
        let issuer = super::public_url(issuer)?;
        let url = reqwest::Url::parse(admin)?;
        ensure!(
            ["https", "http"].contains(&url.scheme())
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "invalid AuthProvider admin origin"
        );
        Ok(Self {
            issuer,
            secret: secret.into(),
            admin: admin.trim_end_matches('/').into(),
            http: crate::sharing::http_client_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
        })
    }
    async fn json(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        use futures_util::StreamExt;
        let response = request.send().await?;
        ensure!(
            response.status().is_success(),
            "AuthProvider request failed"
        );
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            ensure!(
                bytes.len() + chunk.len() <= 65536,
                "AuthProvider response too large"
            );
            bytes.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    pub async fn request(&self, kind: &str, challenge: &str) -> Result<Value> {
        ensure!(
            ["login", "consent"].contains(&kind)
                && !challenge.is_empty()
                && challenge.len() <= 4096,
            "invalid challenge"
        );
        self.json(
            self.http
                .get(format!("{}/interactions/{}", self.admin, kind))
                .bearer_auth(&self.secret)
                .query(&[(format!("{kind}_challenge"), challenge)]),
        )
        .await
    }
    pub async fn accept(&self, kind: &str, challenge: &str, payload: Value) -> Result<String> {
        self.finish(kind, challenge, "accept", payload).await
    }
    pub async fn reject(&self, kind: &str, challenge: &str) -> Result<String> {
        self.finish(kind, challenge, "reject", serde_json::json!({}))
            .await
    }
    async fn finish(
        &self,
        kind: &str,
        challenge: &str,
        action: &str,
        payload: Value,
    ) -> Result<String> {
        let response = self
            .json(
                self.http
                    .put(format!("{}/interactions/{}/{}", self.admin, kind, action))
                    .bearer_auth(&self.secret)
                    .query(&[(format!("{kind}_challenge"), challenge)])
                    .json(&payload),
            )
            .await?;
        let redirect = response["redirect_to"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing AuthProvider redirect"))?;
        ensure!(
            reqwest::Url::parse(redirect)?.origin() == reqwest::Url::parse(&self.issuer)?.origin(),
            "unexpected AuthProvider redirect"
        );
        Ok(redirect.into())
    }
    pub async fn token(&self, token: &str, resource: &str) -> Result<String> {
        ensure!(!token.is_empty() && token.len() <= 8192, "missing token");
        let claims = self
            .json(
                self.http
                    .post(format!("{}/token/introspection", self.admin))
                    .basic_auth("guestpass-gateway", Some(&self.secret))
                    .form(&[("token", token)]),
            )
            .await?;
        validate_claims(&claims, &self.issuer, resource)?;
        Ok(claims["sub"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing subject"))?
            .into())
    }
}
fn validate_claims(c: &Value, issuer: &str, resource: &str) -> Result<()> {
    ensure!(
        c["active"] == true && c["exp"].as_u64().is_some_and(|exp| exp > now()),
        "inactive token"
    );
    ensure!(
        c["iss"]
            .as_str()
            .is_some_and(|iss| iss == issuer || iss == format!("{issuer}/")),
        "wrong issuer"
    );
    ensure!(
        c["sub"].as_str().is_some_and(|s| s.len() == 43
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))),
        "invalid connection subject"
    );
    ensure!(
        c["client_id"].as_str().is_some_and(|id| !id.is_empty()),
        "missing client"
    );
    ensure!(
        c["scope"]
            .as_str()
            .is_some_and(|s| s.split_whitespace().any(|s| s == "guestpass")),
        "missing scope"
    );
    ensure!(
        (c["aud"] == resource)
            || c["aud"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0] == resource),
        "wrong resource audience"
    );
    Ok(())
}
pub(super) fn requested_resource(request: &Value) -> Result<String> {
    let url = reqwest::Url::parse(
        request["request_url"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing authorization request"))?,
    )?;
    let fields = params(url.query().unwrap_or(""))?;
    ensure!(
        fields.get("response_type").is_some_and(|v| v == "code")
            && fields
                .get("code_challenge_method")
                .is_some_and(|v| v == "S256"),
        "authorization code with S256 PKCE required"
    );
    ensure!(
        fields.get("code_challenge").is_some_and(|v| v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))),
        "invalid S256 challenge"
    );
    let resources: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| key == "resource")
        .map(|(_, value)| value.into_owned())
        .collect();
    ensure!(resources.len() == 1, "exactly one resource is required");
    Ok(resources[0].clone())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn tokens_fail_closed_on_every_binding() {
        let resource = "https://share.example/mcp";
        let issuer = "https://auth.example";
        let valid = json!({"active":true,"iss":issuer,"exp":now()+60,"sub":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_id":"client","scope":"guestpass","aud":[resource]});
        assert!(validate_claims(&valid, issuer, resource).is_ok());
        for (field, bad) in [
            ("active", json!(false)),
            ("iss", json!("https://evil.example")),
            ("exp", json!(now())),
            ("sub", json!("")),
            ("client_id", json!("")),
            ("scope", json!("other")),
            ("aud", json!([resource, "https://other.example"])),
        ] {
            let mut claims = valid.clone();
            claims[field] = bad;
            assert!(
                validate_claims(&claims, issuer, resource).is_err(),
                "{field}"
            );
        }
    }
    #[test]
    fn exactly_one_resource_and_private_admin_configuration() {
        assert!(
            requested_resource(
                &json!({"request_url":"https://auth.example/auth?resource=a&resource=b"})
            )
            .is_err()
        );
        assert!(requested_resource(&json!({"request_url":"https://auth.example/auth"})).is_err());
        assert!(
            AuthProvider::new("https://auth.example", "http://auth:4445", &"s".repeat(43)).is_ok()
        );
        assert!(
            AuthProvider::new("http://public.example", "http://auth:4445", &"s".repeat(43))
                .is_err()
        );
        assert!(
            AuthProvider::new(
                "https://auth.example",
                "http://user:secret@auth:4445",
                &"s".repeat(43)
            )
            .is_err()
        );
    }
}
