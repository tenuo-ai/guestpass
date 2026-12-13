# Guestpass authorization service

A small application around `oidc-provider` 9.15.1, running on Node 24 LTS. We maintain provider configuration, the SQLite adapter, private interaction API, admission integration and deployment. The library implements OAuth/OIDC; no custom token formats or OAuth grant handlers are introduced.

The production path is [Docker Compose](../../deploy/gateway/README.md). For local development, from this directory:

```sh
npm ci --ignore-scripts
SECRET_DIRECTORY=.local/secrets node init.mjs
AUTH_ISSUER=http://127.0.0.1:4444 \
GATEWAY_ORIGIN=http://127.0.0.1:8080 \
AUTH_SECRET_FILE=.local/secrets/admin-secret \
AUTH_DATABASE=.local/auth.sqlite \
LISTEN_HOST=127.0.0.1 node server.mjs
```

From the repository root, in another terminal:

```sh
cargo run -p guestpass -- gateway \
  --public-url http://127.0.0.1:8080 \
  --auth-issuer http://127.0.0.1:4444 \
  --auth-admin-url http://127.0.0.1:4445 \
  --auth-secret-file services/auth/.local/secrets/admin-secret
```

Then follow the [sharing quickstart](../../docs/multi-user-sharing.md). Local HTTP origins are for the same machine only; remote guests require HTTPS.

`npm test` runs the actual provider over HTTP, including cookie handling, resource binding, consent, code/refresh replay, persistence and revocation. The repository CI also runs the live Rust integration through Guestpass consent and the official MCP SDK. Keep the dependency pinned and run both suites before upgrades; the interaction bridge uses the library's exported Interaction/Grant models.

The SQLite adapter implements provider model persistence, secondary lookup keys, atomic consumption and grant-token revocation. It does not erase Interaction/Session models when revoking grant tokens. One process owns the database; the token mutation queue prevents concurrent reuse of a credential across asynchronous request processing. Do not run multiple service replicas against this store.

Every authorization asks the browser to select an owner-approved connection and then explicitly consent. The private API is authenticated; its challenge ID alone cannot authorize a connection. The gateway validates its own browser session, owner admission and connection before accepting an interaction. An accepted interaction takes effect only at `/interaction/:uid/complete` on this service, which requires both the one-time token returned to the approving browser and the provider's interaction cookie held by the browser that started the authorization. A login or consent link opened in any other browser therefore approves nothing.

DCR supports authorization-code clients with PKCE (public `none` and shared-secret `client_secret_basic` / `client_secret_post`) and refresh. CIMD, federated identity, enterprise SSO, JWT client auth and arbitrary additional grants are deliberately not configured. The gateway's `/mcp` resource is the sole allowed audience. No client-supplied remote JWKS URL is accepted. Rate/capacity limits use conservative defaults, documented in the deployment guide.

Never log the admin secret, bearer/refresh tokens, cookies or challenge URLs. Signing/cookie keys live in the private SQLite database. Back it up consistently with the separate admin-secret volume. The provider's standard account-switch/logout behavior may invalidate older OAuth sessions in the same browser; grants are never combined. Owner-side Tenuo revocation remains independent and authoritative.
