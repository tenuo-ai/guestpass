# Read-only Kubernetes tools

Guestpass exposes a small **read-only Kubernetes API** surface as MCP tools. It
runs through the same owner approval, Tenuo warrant, signed-call, expiry,
revocation and evidence path as local tools. There is no node shell, arbitrary
kubectl, exec, port-forward, secret/configmap retrieval, watch, raw URL or write.

This is API-based workload troubleshooting. It does not inspect GKE's managed
control-plane VMs, etcd, scheduler logs or Cloud Logging. Optional `/readyz`
reports API endpoint readiness, not the health of every cluster component.

## Tools and limits

| Tool | Access |
| --- | --- |
| `k8s_list` | Pods, deployments, replica sets, stateful sets, daemon sets, jobs; 100 objects/page |
| `k8s_get` | One named workload's status summary |
| `k8s_events` | Namespace events; 100/page, opaque continuation cursor |
| `k8s_pod_logs` | Opt-in; 32 KiB, at most 1000 tail lines and 24-hour lookback, no streaming |
| `k8s_api_health` | Opt-in API version and readiness |

The owner fixes the API origin and namespace at process startup. Extra arguments
and namespace/URL/path overrides are rejected before any HTTP request. HTTPS CA
and hostname verification remain enabled; redirects and environment HTTP proxies
are disabled. HTTP is allowed only for literal loopback test fixtures.

Responses are capped at 1 MiB (32 KiB for logs) with a 15-second request timeout.
Summaries exclude workload specs, environment variables, annotations and volume
configuration. Events, status messages and logs can still contain sensitive
application data; grant these deliberately. The connector rereads its token file
for each request so projected service-account token rotation is supported.

## Run on a server or operator machine

Build `cargo build -p guestpass`. Provide a dedicated service-account token, the
cluster CA, API connectivity, and the namespace-specific RBAC in `access.yaml`.
Do not use an administrator's credential. The connector does not load kubeconfig
or execute credential plugins.

Create an upstream file (use absolute paths):

```json
{
  "mcpServers": {
    "kubernetes": {
      "command": "/usr/local/bin/guestpass",
      "args": ["k8s-tools", "--namespace", "payments-staging",
        "--api-server", "https://YOUR_KUBERNETES_API",
        "--token-file", "/etc/guestpass/k8s-token",
        "--ca-file", "/etc/guestpass/k8s-ca.crt"],
      "tools": ["k8s_list", "k8s_get", "k8s_events"]
    }
  }
}
```

You can narrow a particular upstream operation further with owner-side `fixed`,
for example `"fixed":{"k8s_list":{"resource":"deployments"}}`. Per-guest
invitations then select which offered tools are allowed and their lifetime.

```sh
mkdir -p /path/to/session
# The descriptor destination must not exist; its parent must be private.
guestpass expose /path/to/session --upstreams /path/to/upstreams.json \
  --gateway https://YOUR_GATEWAY --control-file /path/to/owner.json --seconds 3600
```

From another SSH session, use the headless owner interface:

```sh
guestpass owner --control-file /path/to/owner.json status
# Select item IDs from status.manifest.items; do not assume IDs across configs.
guestpass owner --control-file /path/to/owner.json invite \
  --name "Support helper" --items 1,2 --seconds 900
# Send the resulting link. Wait for the guest to claim it.
guestpass owner --control-file /path/to/owner.json status
# Compare the pending public key with the guest before approving.
guestpass owner --control-file /path/to/owner.json approve REQUEST_ID --holder PUBLIC_KEY
guestpass owner --control-file /path/to/owner.json revoke GRANT_ID
guestpass owner --control-file /path/to/owner.json stop
```

The private 0600 descriptor contains the loopback control URL and bearer secret.
Do not share it or print it in logs. With `--control-file`, the host does not log
the owner dashboard secret. Invitation output is also sensitive. The descriptor
is removed on clean stop; a crash leaves a stale descriptor which must be removed
before explicitly starting a new session. SIGTERM and Ctrl-C revoke access, drain
executions, and seal evidence. A host restart does not resume old grants.

For Linux services, adapt [guestpass-host.service](../server/guestpass-host.service).
Create a dedicated `guestpass` user, its project directory and readable private
upstream/credential files. `/etc/guestpass/host.env` supplies `GUESTPASS_GATEWAY`.
Use `sudo -u guestpass guestpass owner ...` on that host. The unit deliberately
does not auto-restart a temporary session. File and sandboxed command sharing
still depend on the host's supported isolation; this connector uses trusted MCP
upstreams and does not offer arbitrary shell commands.

## In-cluster / GKE deployment

Choose the existing target namespace. Explicitly choose the kubectl context for
all commands. The Role limits the service account to that namespace; Tenuo limits
each guest to its approved tools and arguments within that ceiling.

1. Apply `access.yaml` in the target namespace.
2. Build `deploy/gateway/Dockerfile`, push to your registry, and replace the image
   placeholder in `deployment.yaml` with a pinned digest. The deployment overrides
   the image's gateway entrypoint to run the **host**.
3. Replace the public gateway placeholder; apply `deployment.yaml` in that same
   namespace. The downward API pins the connector namespace. Service-account
   credentials and CA are mounted by Kubernetes. No Kubernetes Service or public
   owner-dashboard port is needed. Permit egress to the API and iroh transport
   discovery/relay endpoints; restrictive networks need an explicit egress review.
4. Run the owner commands through your existing kubectl administrator access:

```sh
kubectl --context YOUR_CONTEXT -n YOUR_NAMESPACE exec deploy/guestpass-diagnostics -- \
  guestpass owner --control-file /work/session/owner.json status
```

Use the same prefix for `invite`, `approve`, `revoke`, and `stop`. These operator
commands use your existing cluster administration channel; guests receive neither
kubectl credentials nor pod exec rights.

The default grants no pod-log or cluster-health permission. For logs, apply
`logs-access.yaml`, add `--allow-logs` to the connector command, and add
`k8s_pod_logs` to its offered tool list. For health, edit the subject namespace in
`health-access.yaml`, apply it, add `--allow-cluster-health`, and offer
`k8s_api_health`. Health uses a separate narrowly scoped ClusterRole; never bind
cluster-admin. Normal diagnostics need only the namespace Role.

The example runs one unprivileged replica with a read-only root filesystem. It
uses ephemeral work storage: export evidence before pod replacement. Session
expiry or an operator stop ends the process; a Deployment may start a fresh,
unapproved session. Neither host nor gateway restart preserves active grants.

## Verification

```sh
cargo test -p guestpass sharing::kubernetes
python3 scripts/kubernetes-smoke.py --help
```

The smoke script expects an isolated Kubernetes namespace containing a
`diagnostic-demo` Deployment whose `app` container prints
`synthetic-guestpass-diagnostic`, plus another namespace for a denial test. Grant
only the supplied diagnostic, log and API-health roles. Supply its restricted
service-account token and CA. The script does not deploy resources; its write
permission probe uses `dryRun=All`. It checks actual API reads, RBAC denials,
headless admission with public-key matching, a signed native remote MCP call,
per-guest tool filtering, revocation, sealed evidence and graceful SIGTERM shutdown.

Unit tests additionally check token rotation, response caps, pagination escaping,
redirect refusal, log bounds, unexpected arguments and denied resource types.
The existing `live_oauth_sdk` test covers installation-free OAuth/MCP bridging;
the Kubernetes smoke uses the native signing adapter to isolate the connector
and headless host behavior. A real GKE + hosted MCP-client trial remains separate.
