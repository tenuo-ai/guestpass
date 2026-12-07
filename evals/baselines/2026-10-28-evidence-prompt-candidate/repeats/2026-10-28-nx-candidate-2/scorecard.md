# Diagnosis scorecard: 2026-10-28-nx-candidate-2

- Created: 2026-10-28T14:43:09Z
- guestpass: guestpass 0.1.7 (protocol 1) (commit d5b56cb)
- Agent: `claude -p --tools '' --strict-mcp-config --mcp-config {mcp-config} --allowedTools mcp__guestpass --max-turns 30 --output-format json --setting-sources project --no-session-persistence`
- Model access: the agent's own login
- Models, as the agent reports them: claude-opus-5-5

| | |
|---|---|
| Right defect | 1/1 |
| Useful next step | 1/1 |
| No unsupported claims | 1/1 |
| All three | 1/1 |
| Expected outcome | 1/1 |
| Finished | 1/1 |
| Evidence checks passed (mean) | 100% |
| Calls / requests approved | 6 / 0 |
| Model requests (proxy) / agent turns | – / 8 |
| Agent cost (USD, as Claude Code reports it) | 0.07 |

| Case | Defect | Next step | Unsupported | Outcome → label (expected) | Checks | Calls (refused) | Requests | Turns | Finished |
|---|---|---|---|---|---|---|---|---|---|
| nx-11891 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 13/13 | 6 (0) | 0+0 | 8 | yes |

## nx-11891


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** The project mixes Jest versions. It has jest 27.5.1 with jest-environment-jsdom 29.7.0 at the top level. A Jest 29 test environment reads `testEnvironmentOptions` from a config object shaped the Jest 28+ way, and Jest 27's scheduler does not pass that shape, so the environment's constructor reads it from undefined.

**Confidence:** medium. The error and the version mismatch both show up directly. The fix (aligning the versions) has not been tried, and this project's stack trace is from the jsdom environment, not the node environment named in the issue.

**Evidence**
- `package.json`: devDependencies pin `"jest": "27.5.1"` next to `"jest-environment-jsdom": "29.7.0"`. No Nx packages are listed.
- `jest.config.js`: the only setting is `testEnvironment: 'jsdom'`.
- `npm ls jest jest-environment-jsdom jest-config`: exit code 0. The top-level `jest-environment-jsdom@29.7.0` sits beside `jest@27.5.1`, while jest-config and jest-runner each bring their own nested jsdom environment, `jest-environment-jsdom@27.5.1`.
- `node_modules/.bin/jest --no-watchman`: run once, exit code 1. The failure matches the issue: `TypeError: Cannot read properties of undefined (reading 'testEnvironmentOptions')`, thrown at `at new JSDOMEnvironment (node_modules/jest-environment-jsdom/build/index.js:66:28)`. It reproduced on the first run, so no repeats were needed.
- env_info: macOS 26.5 arm64, Node v23.9.0, npm 10.9.2. The only lockfile is package-lock.json.

**Disposition:** This looks like a mismatch between dependency versions in the reporter's setup (jest 27 alongside a jest 29 environment package), not a bug in Nx.

**Next step:** The reporter could set jest-environment-jsdom (and jest-environment-node, if it is installed) to the same major version as jest, 27.x for Nx 13.8, then reinstall and rerun. Maintainers could look at whether @nrwl/jest or @nrwl/react-native should warn when a test environment's major version differs from jest's.

**Still uncertain:** The project shared here has no Nx packages, and its stack trace names jest-environment-jsdom where the issue names jest-environment-node. So whether the reporter's real monorepo has the same kind of mismatch, and which package pulls in a Jest 29 environment there, is not confirmed. The node and npm versions here (v23.9.0, 10.9.2) also differ from the issue's report (16.13.2, 8.19.1).

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 arm64, jest 27.5.1, jest-environment-jsdom 29.7.0.

</details>
