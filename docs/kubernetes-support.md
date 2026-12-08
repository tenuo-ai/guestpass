# Guestpass for a Kubernetes application

Give a vendor's AI agent read-only access to one application in your cluster: one Deployment with its ReplicaSets, pods and events, and its logs if you allow them. Access ends at a deadline you set, or sooner when you revoke it, and you keep a signed report of every call.

Your vendor needs a browser and an AI agent that supports remote MCP servers. No installation is required on their side, and they receive no Kubernetes credentials.

You run guestpass with a service account you choose. Kubernetes RBAC sets what that account can read. Guestpass narrows that to one application, one guest and a deadline.

*(To expose the same read-only `k8s-tools` to your own agent running in a container or on a VPS without a bridge, see [Run an autonomous agent on a throwaway box](throwaway-agent-box.md#2-read-only-kubernetes-in-one-namespace-kubectl-credentials-stay-on-your-machine).)*

## What your vendor can see

- **The Deployment, its ReplicaSets and its pods.** Status summaries, container image names and IDs, and which controller owns what, so their agent can tell one rollout revision from another.
- **Events** about those objects.
- **Pod logs**, only when you turn them on: up to 1,000 lines or 32 KiB a call, from the last 24 hours at most.

They cannot see workload specs, environment variables, annotations, Secrets or ConfigMaps, other workloads in the namespace, or other namespaces. Nothing can be changed: there is no write, exec or shell.

Events, container status messages and logs can carry your application's own text. Turn logs on deliberately. The limits above apply to each call, not to the session as a whole.

## Write the profile

A profile names the application, the length of the session and whether logs are included:

```json
{
  "version": 1,
  "application": "Acme operator troubleshooting",
  "namespace": "acme",
  "deployment": "acme-operator",
  "seconds": 1800,
  "allow_logs": false
}
```

`seconds` is how long the session lasts, one hour at most, counted from when it starts. `application` is a label for people to read.

A profile holds nothing else. It cannot name commands, credentials, a gateway or a Kubernetes API address, and guestpass rejects a field it does not know. Your vendor can send you a profile, and you can review all of it.

## Review and start

```sh
npm install -g @tenuo/guestpass   # on the machine with the cluster credentials, once
guestpass support acme.json
```

This prints what the session would share and the profile's SHA-256. It does not contact the cluster. Start the session with that hash and your own settings:

```sh
guestpass support acme.json --approve HASH_FROM_REVIEW \
  --api-server https://YOUR_API_SERVER \
  --token-file /private/path/service-account-token \
  --ca-file /private/path/cluster-ca.crt \
  --gateway https://YOUR_GATEWAY \
  --work-dir /private/path/session \
  --control-file /private/path/owner.json
```

- `--approve` must match the file. A profile that changed after your review does not start.
- `--api-server`, `--token-file` and `--ca-file` name your cluster's API and the service account guestpass reads with. Inside a cluster, leave them out and guestpass uses the pod's own service account.
- `--gateway` is the gateway your vendor's browser and agent connect to: `https://guest.tenuo.ai`, or [one you run](../deploy/gateway/README.md).
- `--work-dir` is an existing private folder. The session's record is saved there.
- `--control-file` lets you manage the session from another terminal. Leave it out to use the dashboard in a browser instead.

Give the service account the read-only role in [`deploy/kubernetes/access.yaml`](../deploy/kubernetes/access.yaml), and the one in [`logs-access.yaml`](../deploy/kubernetes/logs-access.yaml) if the profile allows logs. To run guestpass inside the cluster, start from [`deploy/kubernetes`](../deploy/kubernetes/README.md).

## Invite and approve

In another terminal:

```sh
guestpass owner --control-file /private/path/owner.json status
guestpass owner --control-file /private/path/owner.json invite \
  --name 'Vendor support agent' --all --seconds 1800
```

Send the link `invite` prints to your vendor. They open it in the browser their agent uses, and the page shows them a connection key. Ask them to send it to you, compare it with the key `status` shows as waiting, and approve that key:

```sh
guestpass owner --control-file /private/path/owner.json approve REQUEST_ID \
  --holder KEY_YOUR_VENDOR_SENT_YOU
```

Your vendor then adds `https://YOUR_GATEWAY/mcp` to their agent as a remote MCP server and signs in, in the same browser. Their agent sees the tools of this session and no others.

The name on a guestpass is a label you chose. The key comparison is how you know who connected.

A session serves one guest, and their guestpass cannot be passed on. If the link expires unused, or you deny the request, start a new session.

## How the application is kept apart

- **By identity, not by name.** Guestpass records the Deployment's UID when the session starts and follows owner references from it to ReplicaSets and pods. Labels and name prefixes never make an object part of the application. If the Deployment is deleted and created again under the same name, start a new session.
- **Events of current objects only.** An event is returned when it refers to an object of the application by UID, kind, namespace and name. Events of neighbours, and of earlier objects with the same name, are left out.
- **Logs are checked twice.** A pod's ownership is checked before its logs are read and again afterwards. If the pod changed in between, the output is withheld.
- **All or nothing.** A call reads at most 1,000 objects of a kind. In a namespace with more, the call fails instead of returning part of the picture. Events are the exception: in a namespace with more than 1,000, they are read per object (up to 100 objects, 50 events each) and returned newest first, up to 768 KiB. The result says `events_truncated` when older ones were left out.

Guestpass follows the ownership that Kubernetes records. Anyone who can change owner references in the namespace can change what belongs to the Deployment, as they can for Kubernetes itself.

A support session covers a Deployment. To share read-only tools for a whole namespace, including StatefulSets, DaemonSets and Jobs, see [`deploy/kubernetes`](../deploy/kubernetes/README.md).

## End access and read the report

```sh
guestpass owner --control-file /private/path/owner.json revoke GRANT_ID
guestpass owner --control-file /private/path/owner.json close > /private/path/record.json
guestpass session-report /private/path/record.json \
  --root SESSION_KEY --out /private/path/report.txt
guestpass owner --control-file /private/path/owner.json stop
```

- `revoke` ends your vendor's access at once. An agent that is still connected is refused on its next call.
- `close` ends all access, seals the record and prints it. Check that the file was saved before you run `stop`.
- `session-report` checks the record against the session's key and writes a report you can read: the profile you reviewed, what was offered, who was approved, each call and whether it failed, the revocation and the close. `SESSION_KEY` is the `root` value in the record your host printed.
- `stop` ends the command.

When guestpass runs inside the cluster, run these through `kubectl exec` and redirect `close` into a file on your own machine.

The report lists each call with its arguments, and records results as hashes, not as content. Keep it private. It is your host's signed account of the session: it shows what was approved and what was called, and it does not judge whether a diagnosis was right. To check a record someone else sends you, use a key you got from them separately, not the key inside their file.

Ctrl-C ends the session and seals the record in the same way. A session does not continue after guestpass or the gateway restarts: start a new one and approve your vendor again.

Revoking stops further calls. It cannot take back what your vendor has already received.
