# Testing Kubernetes support sessions

For contributors. The guide for users is [Guestpass for a Kubernetes application](kubernetes-support.md).

## Smoke test and deployment status

```sh
cargo build -p guestpass --offline
# Install the pinned dependencies first if necessary:
(cd services/auth && npm ci --ignore-scripts)
python3 scripts/support-pilot-smoke.py --node /path/to/node24 \
  --artifacts /private/path/new-smoke-results
```

The smoke runs the real support CLI, host transport, gateway, `oidc-provider`
OAuth/PKCE and official MCP SDK. A synthetic Kubernetes HTTP API includes neighboring
workloads, deceptive labels/name prefixes and stale events. It checks profile
approval, one-guest/no-delegation enforcement, explicit admission, diagnosis inputs,
application isolation, revocation with the same MCP client/token, and report
verification. It cleans up its processes and credentials. Retained successful
artifacts contain observations, evidence, report and public root key, not tokens.

This is a local full-stack smoke, not a public HTTPS or third-party desktop-client
certification. Before relying on it for a real application, run the application-scoped
validation again against that application's own staging cluster. Self-hostable public deployment configuration
is in `deploy/gateway/README.md`. The gateway operator sees data and holds managed
guest signing keys.

Validation on 2026-11-29: the full local OAuth/sharing smoke passed. Five diagnostic
reads returned the approved Deployment, its pod, its event and bounded logs; seven
scope-violation calls returned tool errors. The existing client and access token
were refused after owner revocation, and the closed evidence verified against the
original host key. Workspace regression: 349 passed, 0 failed, 5 ignored (opt-in
external/runtime tests); the smoke separately ran the opt-in official MCP client.
Clippy passed with warnings denied. No public endpoint or new cloud resource was
created for this test.


A second scenario exercises a failed image rollout alongside a healthy old replica:

```sh
python3 scripts/support-pilot-smoke.py --node /path/to/node24 \
  --scenario image-pull --artifacts /private/path/new-rollout-results
```

It checks that the remote MCP client sees the waiting reason, image name and
controller relationship; neighboring workloads remain hidden. Before owner
admission tool calls fail. After admission, guessed patch/restart/delete tools
still fail and no mutation request reaches the Kubernetes fixture. This tests
the current read-only boundary; it does not implement or certify write approval.
