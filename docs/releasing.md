# Release verification

Run the `release` workflow on `main`. With `GUESTPASS_NPM_PUBLISH=true`, it
checks `server.json` against the workspace version before publishing, publishes
the npm packages, and then installs the exact public version on four fresh
GitHub-hosted runners:

| Platform | Runner |
| --- | --- |
| Linux x64 | `ubuntu-22.04` |
| Linux arm64 | `ubuntu-22.04-arm` |
| macOS x64 | `macos-15-intel` |
| macOS arm64 | `macos-15` |

Each install uses a new temporary home, npm configuration, cache and project.
It installs only `@tenuo/guestpass@<version>` from public npm, lets npm select
its optional binary dependency, checks both package versions and the selected
platform, then runs the installed wrapper's `guestpass --version`. The wrapper
also verifies the binary checksum. These checks supplement the existing local
tarball tests before publication.

After all four platforms pass, the release calls `mcp-publish` with the same
version. That workflow publishes `server.json` with GitHub OIDC and queries the
official registry's exact server `/versions/latest` endpoint. The entry must
be active, marked latest, and reference the expected version in both its server
metadata and its public `@tenuo/guestpass` npm package. A matching existing entry
is accepted when rerunning a release. If publication fails (for example, a
duplicate after a transient precheck failure), bounded registry verification
still runs; only the verified expected active/latest entry permits success. Manual MCP publishing remains available
and performs the same checks against the workspace version.

The Git tag and GitHub Release are created only after these checks pass.
Dry runs do not publish or run public release checks; releases with npm
publishing disabled skip both public npm checks and MCP publishing.

## Propagation failures

Checks retry at most eight times, waiting 15 seconds between attempts. Each
npm attempt has a fresh cache and install, a 90-second install timeout and a
15-second CLI timeout. Registry requests time out after 30 seconds. The workflow
also bounds npm jobs to 20 minutes and the MCP job to 10 minutes. Failures include
the platform or registry, expected release, attempt count and observed mismatch.

A failed check cannot undo packages already published to npm or the MCP
Registry. Inspect the failed job before rerunning it; a persistent mismatch
requires correcting the release or publishing a new version. A stale
`server.json` is rejected before npm publication, including during dry runs.

To check an already-published version locally (substitute your native platform):

```sh
node scripts/published-smoke.mjs --check npm --version 0.1.14 --platform darwin-arm64
node scripts/published-smoke.mjs --check registry --version 0.1.14
```

Use `--attempts 1` for a single diagnostic attempt. These commands only install
into disposable temporary directories or read the registry; they do not publish.
Run the regression tests with `node --test scripts/published-smoke.test.mjs`.
