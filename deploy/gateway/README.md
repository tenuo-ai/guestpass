# Run the bridge yourself

The bridge (earlier called the gateway; `--gateway` and `guestpass gateway` still work) is what a guest's browser and agent connect to. It shows the guestpass page, signs the guest in, and carries tool calls to the machine that shares. Tenuo runs one at `https://guest.tenuo.ai`. Run your own to keep that traffic, and the keys that sign your guests' calls, on a server you control.

The stack is three containers, all open source: the guestpass gateway, a sign-in service built on the MIT-licensed [`oidc-provider`](https://github.com/panva/node-oidc-provider), and Caddy for HTTPS. It needs no account with Tenuo or with any identity provider.

## Deploy

You need a server with Docker Engine and Compose, outbound internet access, and two DNS names that point to it: one for the gateway and one for sign-in. Open inbound TCP 80 and 443 only.

In `deploy/gateway` of the repository:

```sh
cp .env.example .env
# Set GATEWAY_DOMAIN and AUTH_DOMAIN to your two names.
docker compose config --quiet
docker compose up --build -d
```

The first start builds the images, which compiles guestpass. On a small server, build the images elsewhere and set `GUESTPASS_IMAGE` and `GUESTPASS_AUTH_IMAGE` in `.env`. A build for another architecture cross-compiles, so it is as fast as a native one: from the repository's root, `docker buildx build --platform linux/amd64 -f deploy/gateway/Dockerfile -t IMAGE --push .`

Caddy obtains the HTTPS certificates. A one-time step generates the secret the two services share, without printing it. Both services run as unprivileged users with read-only filesystems and resource limits, and no database or internal port is published.

Check that it is up:

- `https://GATEWAY_DOMAIN/health`
- `https://GATEWAY_DOMAIN/.well-known/oauth-protected-resource/mcp`
- `https://AUTH_DOMAIN/.well-known/oauth-authorization-server`
- `https://GATEWAY_DOMAIN/.well-known/guestpass-gateway.json`, the gateway's signed description of itself

## Use it

Whoever shares names your bridge:

```sh
guestpass expose . --read build.log --via https://GATEWAY_DOMAIN
```

Everything else is as in [Send and receive a guestpass](../../docs/multi-user-sharing.md). The guest opens the link on your gateway, and their agent connects to `https://GATEWAY_DOMAIN/mcp`. Guests need no installation and no account.

The machine that shares and the gateway reach each other through iroh's public relays, which see addresses and encrypted traffic, not content. Running the gateway yourself does not change that path.

## What the gateway checks

- **Sign-in.** An agent registers itself (OAuth dynamic client registration) and signs in with the authorization-code flow and PKCE. The guest chooses one approved guestpass in the browser that opened the link, and allows that agent on a separate page that lists the tools and the deadline.
- **Every request.** The gateway asks the sign-in service about the token on every MCP request: active, issued here, for this gateway's `/mcp`, for this agent, and for one guestpass. A token for one guestpass is never good for another.
- **Short tokens.** An access token lasts five minutes. A refresh token lasts at most 24 hours and changes on every use; a replayed one is refused.
- **The sharing machine has the last word.** It checks each call against the guest's grant: the tools, the fixed arguments, the deadline, and whether it was revoked. A token never widens what the owner approved, and a guest's token is never passed to an MCP server behind the host.

What the operator of a gateway can and cannot do is set out in [Keys, sign-in and what is checked where](../../docs/gateway-architecture.md).

## Public demo

A gateway can offer a live example at `/demo`: a guestpass any visitor can open without an install, to see the guest's side on a sample project.

```sh
docker compose --profile demo up -d --build
```

This starts a second container beside the gateway, from [`deploy/demo/Dockerfile`](../demo/Dockerfile): guestpass with the Node runtime. It shares the sample project in [`deploy/demo/project`](../demo/project), a build that fails: three files to read and one command to run, `node --version`. The gateway's front page then shows its example pass as a live one, with a QR code that leads to `/demo`.

What is different from a guestpass between two people, and said on the page:

- **Nobody approves the visitor.** The host admits every visit, for ten minutes, and a visit cannot be passed on. The session record starts with a `demo_policy` entry, so no admission in it reads as a person's approval.
- **The same limits as any guest.** A visitor reads the listed files and runs the exact listed command, with no arguments of their own, offline, in the sandbox, for at most 60 seconds. The host refuses to start on a machine that cannot confine commands.
- **One container setting.** Guestpass builds its command sandbox from a network namespace, Landlock and its own system-call filter. Docker's default system-call filter refuses the calls that takes, so the `demo` service sets `seccomp=unconfined` for itself. It keeps every other restriction: no capabilities, no new privileges, a read-only filesystem, an unprivileged user. A server that also restricts unprivileged user namespaces, as Ubuntu 24.04 does through AppArmor, needs that relaxed for this container too: give it an AppArmor profile that allows user namespaces and mounts inside them, and name it in the service's `security_opt`. If the sandbox cannot be built, the host says so and exits; remove `--run-json` from the service to run a demo with files only.
- **No MCP servers.** `guestpass expose --public-demo` refuses `--upstreams`: a server acts with its owner's credentials, on arguments a visitor would choose.
- **Bounded.** 64 visits at a time, one per browser, 60 calls a visit, four commands running at once. A full demo answers that it is busy. It takes no place from other hosts.

The demo's session ends after a day, or sooner when its record is full, and the container starts a new one. While it runs, the host writes its address to a shared file every half minute and removes it when it stops. The gateway offers the demo only while that file is fresh. Session records are kept in memory and go with the container.

The gateway logs one line when a visit opens and one when an agent connects to it, with the name the agent gave itself. It logs no address, cookie or key. To see how much the demo is used, and by which agents:

```sh
docker compose logs gateway | grep demo:
```

To run the demo host on another machine, start it yourself and give the gateway the file it writes:

```sh
guestpass expose PROJECT --read FILE --run-json '["node","--version"]' \
  --via https://GATEWAY_DOMAIN --public-demo /shared/host.json
guestpass bridge ... --demo-file /shared/host.json
```

## Operate it

**One of each.** Run one gateway and one sign-in service. The gateway keeps its connections, and the keys that sign guests' calls, in memory.

**Restarts.** When the gateway restarts, guests need a new guestpass and a new approval. When the sign-in service restarts, agents stay registered and signed in.

**Backups.** The volumes `auth_data` and `auth_secret` hold the sign-in service's database, its signing keys and the shared secret. Back them up together and protect them as credentials. Stop the sign-in service for a consistent copy of the database, or use SQLite's online backup. `docker compose down --volumes` erases them.

**Capacity.**

| Limit | Value |
| --- | --- |
| Connections on the gateway | 1,024, and 64 for one host |
| A guest waiting for approval | Kept one hour |
| Requests for a guestpass | 256 waiting, four for one browser and eight for one address, kept 24 hours |
| Requests to the sign-in service | 600 a minute for one caller |
| Agent registrations | 20 a minute for one caller, 100 a minute in all, 10,000 kept |
| An unused registration | Removed after an hour |
| A used registration | Removed 30 days after its last sign-in |

A connection whose host has denied, revoked or ended it is dropped. Before dropping one on time alone, the gateway asks its host, so a guest approved while they were away keeps their access.

**What the gateway says about itself.** `/.well-known/guestpass-gateway.json` gives the gateway's address, version, build and start time, signed with its identity key. A host's dashboard shows it. The key is new each time the gateway starts unless you give it one: `--identity-key-file FILE`, a private file with an Ed25519 key. To have the build read as a commit, pass `--build-arg GUESTPASS_GIT_COMMIT=$(git rev-parse --short=12 HEAD)` when you build the image.

**Another proxy.** The gateway closes a connection nothing has used for 135 seconds. A proxy in front of it must give up its unused connections to the gateway sooner than that, as the bundled Caddy does after two minutes. Otherwise a request the proxy sends just as the gateway closes a connection is lost.

**Callers behind the proxy.** The sign-in service with `TRUST_PROXY=true`, and the gateway with `--trust-proxy`, take the caller to be the last `X-Forwarded-For` entry, which the bundled Caddy sets. The Compose file sets both. Set them only behind a proxy you run: without one, leave them off, and behind one, leave them on, or every caller counts as the proxy.

**Who can use it.** A gateway serves any host that starts a session with its address and a guest who holds that host's link. It keeps no list of allowed hosts. A host can only reach its own guests through it.

**Logs.** Watch capacity and failures. Keep tokens, cookies, sign-in links and tool arguments out of anything you log.

**Updates.** Deploy images by digest, after running them once outside production. The sign-in library is pinned in `services/auth/package-lock.json`.
