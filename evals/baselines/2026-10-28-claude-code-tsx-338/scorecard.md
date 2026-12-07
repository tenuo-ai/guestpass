# Diagnosis scorecard: 2026-10-28-claude-code-tsx-338

- Created: 2026-10-28T07:04:31Z
- guestpass: guestpass 0.1.6 (protocol 1) (commit 5865508)
- Agent: `claude -p --tools '' --strict-mcp-config --mcp-config {mcp-config} --allowedTools mcp__guestpass --max-turns 30 --output-format json --setting-sources project --no-session-persistence`
- Model access: the agent's own login
- Models, as the agent reports them: claude-opus-5-5

| | |
|---|---|
| Right defect | 0/1 |
| Useful next step | 1/1 |
| No unsupported claims | 1/1 |
| All three | 0/1 |
| Expected outcome | 1/1 |
| Finished | 1/1 |
| Evidence checks passed (mean) | 100% |
| Calls / requests approved | 7 / 0 |
| Model requests (proxy) / agent turns | – / 10 |
| Agent cost (USD, as Claude Code reports it) | 0.10 |

| Case | Defect | Next step | Unsupported | Outcome → label (expected) | Checks | Calls (refused) | Requests | Turns | Finished |
|---|---|---|---|---|---|---|---|---|---|
| tsx-338 | **no** (1/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 17/17 | 7 (0) | 0+1 | 10 | yes |

## tsx-338

- Defect facts missing: node-regression

<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** Not diagnosed. The stack trace shows Node 20.8's ESM translator getting `source: undefined` for a CommonJS module. The likeliest module is lodash, the only import in the script, and it is loaded through Yarn PnP. One of the two chained loaders (tsx 3.13.0 or Yarn's `.pnp.loader.mjs`) is returning `format: 'commonjs'` with no source. Reading what each load hook returns for that module would show which one.

**Confidence:** low. The error reproduces every time I ran it, but I could not look inside either loader, so I can't say which one is responsible.

**Evidence**
- `node .yarn/releases/yarn-3.6.4.cjs tsx ./src/reproduce.ts` exited with code 1 and the same error as the issue: `TypeError [ERR_INVALID_RETURN_PROPERTY_VALUE]: Expected array buffer, or typed array to be returned for the "source" from the "transformSource" function but got undefined.` The trace goes through `at createCJSModuleWrap (node:internal/modules/esm/translators:219:12)`. I ran it once; it matched the issue, so I did not repeat it.
- `node .yarn/releases/yarn-3.6.4.cjs tsx --version` exited with code 0 and printed `tsx v3.13.0` and `node v20.8.0`.
- `src/reproduce.ts` is a short script. It default-imports one CommonJS package, `import lodash from 'lodash'`, and then logs a value cast with `as any`.
- `.yarnrc.yml` only sets `yarnPath: .yarn/releases/yarn-3.6.4.cjs`. It has no nodeLinker setting, so Yarn runs in its default Plug'n'Play mode.
- `.` contains `.pnp.cjs` and `.pnp.loader.mjs` and has no node_modules directory, which confirms the project uses PnP.
- `package.json` lists `"tsx": "^3.13.0"` and `"lodash": "^4.17.21"` as devDependencies.
- I asked to read the PnP loader, `.pnp.loader.mjs`, but the session does not accept requests for more items, so I did not see its contents.

**Disposition:** unclear. It is either a bug in this repository (how tsx's load hook chains with Yarn PnP's loader for CommonJS modules on Node 20.8) or a problem in Yarn's PnP ESM loader.

**Next step:** A maintainer could check out the public reproduction repository and log what each load hook returns for lodash's URL on Node 20.8.0. Comparing with the same run on a Node 20 release before 20.6 would show whether Node's newer CommonJS-through-ESM loading is what exposes the problem.

**Still uncertain:** Which loader leaves out the source. Whether the error also happens without PnP, for example with nodeLinker set to node-modules. Whether other Node 20.x releases behave the same.

**Environment:** Node v20.8.0, Yarn 3.6.4 (PnP), npm 10.1.0, macOS 26.5 on aarch64 (the issue reports Linux)

</details>
