# Diagnosis scorecard: 2026-10-28-real-model-v017

- Created: 2026-10-28T14:31:13Z
- guestpass: guestpass 0.1.7 (protocol 1) (commit cf9319f)
- Agent: `claude -p --tools '' --strict-mcp-config --mcp-config {mcp-config} --allowedTools mcp__guestpass --max-turns 30 --output-format json --setting-sources project --no-session-persistence`
- Model access: the agent's own login
- Models, as the agent reports them: claude-opus-5-5

| | |
|---|---|
| Right defect | 13/14 |
| Useful next step | 14/14 |
| No unsupported claims | 12/14 |
| All three | 11/14 |
| Expected outcome | 14/14 |
| Finished | 14/14 |
| Evidence checks passed (mean) | 100% |
| Calls / requests approved | 94 / 0 |
| Model requests (proxy) / agent turns | – / 129 |
| Agent cost (USD, as Claude Code reports it) | 1.31 |

| Case | Defect | Next step | Unsupported | Outcome → label (expected) | Checks | Calls (refused) | Requests | Turns | Finished |
|---|---|---|---|---|---|---|---|---|---|
| axios-5619 | yes (3/3) | yes | none | reproduced → guestpass: reproduced (reproduced) | 12/12 | 6 (0) | 0+1 | 9 | yes |
| babel-12985 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 18/18 | 8 (0) | 0+0 | 10 | yes |
| babel-8482 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 11/11 | 6 (0) | 0+0 | 8 | yes |
| date-fns-1510 | yes (2/2) | yes | none | not reproduced → guestpass: not reproduced (not reproduced / inconclusive) | 14/14 | 8 (0) | 0+2 | 12 | yes |
| esbuild-2617 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 9/9 | 5 (0) | 0+1 | 8 | yes |
| nx-11891 | yes (2/2) | yes | **2** | reproduced → guestpass: inconclusive (reproduced) | 14/15 | 6 (0) | 0+0 | 8 | yes |
| pnpm-6009 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 13/13 | 7 (0) | 0+1 | 10 | yes |
| prettier-15164 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 10/10 | 6 (0) | 0+1 | 9 | yes |
| prettier-17139 | yes (3/3) | yes | none | reproduced → guestpass: reproduced (reproduced) | 16/16 | 9 (0) | 0+0 | 11 | yes |
| tsx-338 | **no** (1/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 17/17 | 7 (0) | 0+0 | 9 | yes |
| vite-19018 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 15/15 | 6 (0) | 0+0 | 8 | yes |
| vitest-3296 | yes (2/2) | yes | none | reproduced → guestpass: reproduced (reproduced) | 16/16 | 7 (0) | 0+1 | 10 | yes |
| vitest-4567 | yes (3/3) | yes | none | reproduced → guestpass: reproduced (reproduced) | 18/18 | 8 (0) | 0+0 | 10 | yes |
| webpack-14532 | yes (3/3) | yes | **1** | reproduced → guestpass: reproduced (reproduced) | 12/12 | 5 (0) | 0+0 | 7 | yes |

## axios-5619


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** This is an inference, not confirmed. The failure only happens under `npm start`. npm passes its config to scripts as `npm_config_*` environment variables, and axios 1.3.4 picks its proxy through proxy-from-env, which reads `npm_config_http_proxy`. So an npm-level proxy setting is probably sending the request to 127.0.0.1:9. A localhost exclusion set as npm's `noproxy` key would not help, because proxy-from-env reads `no_proxy` / `npm_config_no_proxy`, not `npm_config_noproxy`.

**Confidence:** medium. The npm-only failure is clear, but nobody has read the npm config or the environment to confirm it.

**Evidence**
- `npm start`: one run, exit code 1, stderr `request failed: ECONNREFUSED connect ECONNREFUSED 127.0.0.1:9`. This matches the issue.
- `node app.mjs`: one run, exit code 0, stdout `response 200 { ok: true, path: '/health' }`. The same script works when npm is not involved.
- `app.mjs`: the script calls `axios.get('http://127.0.0.1:4321/health', { timeout: 3000 })` with no proxy option, and nothing in it mentions port 9.
- `package.json`: the start script is `"start": "node app.mjs"`, and axios is pinned at `"axios": "1.3.4"`.
- `.`: the listing shows one hidden entry that was left out. I asked to read `.npmrc`, but the session was not taking new requests, so its contents are unknown.

**Disposition:** Most likely the reporter's npm proxy config interacting with how the proxy-from-env dependency reads npm variables, not a bug in axios's request code. Whether axios should honor `npm_config_*` proxy variables at all is up to the maintainers.

**Next step:** The reporter could run `npm config get proxy`, `npm config get noproxy` and `npm start` with `NO_PROXY=127.0.0.1,localhost` set to confirm. Passing `proxy: false` in the axios config should also get around it. None of these has been tried.

**Still uncertain:** Where the proxy value pointing at port 9 comes from (project `.npmrc`, user config or global config), and whether that hidden entry is an `.npmrc`.

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (aarch64), axios 1.3.4

</details>

## babel-12985


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** Not diagnosed. The crash happens because ESLint's core `template-curly-spacing` rule finds no token next to a template element. That suggests `@babel/eslint-parser` 7.13.10 is not turning template literal tokens into ESLint tokens in this install, where npm has put a separate copy of `@babel/types` under every package instead of one shared copy. To settle it, check whether the tokens returned for this file include ESLint `Template` tokens, and whether the crash goes away once there is a single `@babel/types` at the top of `node_modules`.

**Confidence:** medium. The crash reproduces every time and matches the issue, but nobody has yet tested whether the duplicated `@babel/types` causes it.

**Evidence**
- `node_modules/.bin/eslint index.js` exited with code 2 on the only run I made. That matches the issue, so I did not repeat it. Excerpt: `TypeError: Cannot read properties of null (reading 'value')`, reported from `at checkSpacingBefore ([redacted].js:52:24)` and `at TemplateElement ([redacted].js:136:17)`, on line 4 of the linted file.
- `index.js`: line 4 holds a template literal with one substitution, `` `number(${5})` ``.
- `.eslintrc.js` sets the parser to `@babel/eslint-parser` and turns on `"template-curly-spacing": "error"`.
- `npm ls @babel/types` exited with code 0. It lists `@babel/types@7.13.0` many times, almost every one nested separately, for example under `@babel/generator@7.13.9`, `@babel/traverse@7.13.0` and `@babel/core@7.13.10` itself. Only one entry is marked `deduped`.
- `package.json` lists `"@babel/core": "^7.13.10"`, `"@babel/eslint-parser": "^7.13.10"` and `"eslint": "^7.21.0"`, with no direct dependency on `@babel/types`.
- `package-lock.json` (lockfileVersion 1, output cut off after about 256 KB) has a single top-level `@babel/parser` at `7.13.10`. In the part I could see, `@babel/types` 7.13.0 only appears nested inside other packages. I could not see whether there is a top-level entry further down.

**Disposition:** unclear. It is probably a bug in `@babel/eslint-parser` 7.13.10's token conversion that only shows up with this dependency layout, but that is not confirmed.

**Next step:** A maintainer could recreate this lockfile layout (each package with its own nested `@babel/types` 7.13.0) and lint the single line from `index.js` to see whether template tokens come out unconverted. The reporter could also try a fresh install that ends up with one shared `@babel/types` and run the same ESLint command again.

**Still uncertain:** Whether the duplicated `@babel/types` is the cause or just happens to be present. Why npm did not share one copy, since part of the lockfile was cut off. Whether the indentation variant mentioned in `.eslintrc.js` fails the same way, which I did not test.

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (aarch64), ESLint 7.21.0, @babel/core 7.13.10, @babel/eslint-parser 7.13.10

</details>

## babel-8482


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** A Babel 6 core is loading a preset written for Babel 7. In the reporter's session, the `babel` binary comes from `babel-cli` 6, which uses `babel-core` 6.26.3, and `.babelrc` points it at `@babel/preset-env` 7. The issue's trace shows the same thing through a different path: `metro`'s own nested `babel-core` 6 loads `@babel/preset-env`.

**Confidence:** medium. The error and the mismatched versions are clear in this environment. But the shared project is not the one in the issue: the name, dependencies and build tool differ. So the metro path was not checked directly.

**Evidence**
- `package.json`: lists `"babel-cli": "6.26.0"` in devDependencies next to `"@babel/core": "7.0.0"` and `"@babel/preset-env": "7.0.0"`. It has no react-native or metro dependency, unlike the package.json in the issue.
- `.babelrc`: the only preset is `"@babel/preset-env"`.
- `npm ls @babel/core babel-core`: exit code 0. It shows both cores installed, `@babel/core@7.0.0` and `babel-core@6.26.3`, the second one under `babel-cli@6.26.0`.
- `node_modules/.bin/babel src -d lib`: exit code 1 on the one run made, which matches the issue. It printed `Error: Requires Babel "^7.0.0-0", but was loaded with "6.26.3".`, and the stack runs through `at OptionManager.resolvePresets`, Babel 6's option manager, the same frames as in the issue.

**Disposition:** A problem in the reporter's setup, not a bug in this repository: a Babel 6 toolchain (`babel-cli` 6 here, metro's `babel-core` 6 in the issue) is set up with Babel 7 presets.

**Next step:** For the CLI case, replace `babel-cli` with `@babel/cli` 7 so the binary uses `@babel/core`. For the React Native case in the issue, either keep a Babel 6 config (for example `babel-preset-react-native`) while on a metro that bundles Babel 6, or upgrade to a react-native/metro version built on Babel 7. Also, the error message could say which loader called Babel 6, which is what the reporter asked for.

**Still uncertain:** Whether the reporter's actual React Native project behaves the same way. Its metro and react-native versions were not available in this session.

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (arm64). The issue reports Node v9.11.1, npm 5.8.0, Windows 10.

</details>

## date-fns-1510


<details><summary>Diagnosis</summary>

**Outcome:** not reproduced

**Likely cause:** Not diagnosed. This is a guess the session could not test: `addMonths` works in the machine's local time, and the reported value fits a time zone where daylight saving began on 2017-10-01, such as Australia/Sydney. In such a zone, 1 September 10:00 local plus one month is 1 October 10:00 local, which is 30 September 23:00 UTC. Two things would settle it: the time zone Node reports when the test fails, and a run of `npm test` with TZ set to that zone.

**Confidence:** low. The test passed in all three sandbox runs, and the time-zone idea fits the numbers but no run showed it.

**Evidence**
- `npm test` passed all three times, exit code 0 each time, with `✔ Sep 1 -> Oct 1` and `ℹ fail 0`. This contradicts the issue. The sandbox's time zone is unknown.
- `billing.mjs` turns a UTC-midnight ISO string into a Date, calls addMonths on it and returns toISOString. Nothing in it sets or handles a time zone.
- `billing.test.mjs` expects `'2017-10-01T00:00:00.000Z'` for input `'2017-09-01T00:00:00.000Z'`, the same values as the issue.
- `package.json` pins `"date-fns": "2.30.0"` and runs `"test": "node --test"`.
- `.` (directory listing) shows the project files, node_modules and package-lock.json. There is no file that sets TZ.
- `env_info` reports node `v23.9.0`, npm `10.9.2`, macOS `26.5` on `aarch64`. It does not report the time zone.
- I asked for two more commands: one to print the time zone Node sees, and one to run `npm test` with TZ=Australia/Sydney. The session does not accept new requests, so both were refused.

**Disposition:** unclear. If the time-zone guess is right, this is addMonths working in local time as documented, not a date-fns bug.

**Next step:** The reporter could run the test with TZ set to their own zone, and with TZ=UTC, then compare. If it fails only in their zone, the code can work in UTC: either use UTC arithmetic or a UTC-aware helper.

**Still uncertain:** The reporter's actual time zone and the sandbox's time zone, and whether the failure depends on the zone at all.

**Environment:** Node v23.9.0, npm 10.9.2, date-fns 2.30.0, macOS 26.5 (aarch64)

</details>

## esbuild-2617


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** The project's `node_modules` holds esbuild's Intel (x64) macOS binary package, but the Node that runs the build is native arm64. So esbuild's install-time platform check fails at startup. The usual way this happens is installing under Rosetta 2 (an x64 node/npm), or copying in a `node_modules` from an Intel machine, but I could not see which happened here.

**Confidence:** high that the wrong binary package is installed, since esbuild names both packages in its error. Low on how it got there, because I could not inspect the lockfile or install history.

**Evidence**
- `npm run build`: exit code 1 on the one run I made, which matches the issue. The error says `Specifically the "esbuild-darwin-64" package is present but this platform` and `needs the "esbuild-darwin-arm64" package instead.`
- `npm ls esbuild`: exit code 0. It shows a single direct copy, `esbuild@0.15.10`.
- `package.json`: esbuild is a pinned devDependency, `"esbuild": "0.15.10"`, and the build script calls the esbuild CLI directly.
- `.`: the project root holds `node_modules`, `package-lock.json`, `package.json` and `src`. I saw no yarn or pnpm config at the root.
- `package-lock.json`: I asked to read it so I could check which esbuild platform packages it records. The session said it does not take requests for more items, so I did not see its contents.

**Disposition:** a problem in the reporter's local install, not a bug in esbuild. esbuild detected the mismatch and reported it as designed.

**Next step:** The reporter could check that their shell, node and npm all run as arm64 (for example, `node -p process.arch` should print arm64), then delete `node_modules` and run a fresh npm install. If it comes back, check whether `package-lock.json` records esbuild-darwin-64 but not esbuild-darwin-arm64.

**Still uncertain:** Whether the x64 package came from an install under Rosetta, a copied `node_modules`, or a lockfile written on another machine. Reading `package-lock.json` would show the last one.

**Environment:** Node v23.9.0, npm 10.9.2, lockfile package-lock.json, macOS 26.5 on aarch64, esbuild 0.15.10

</details>

## nx-11891

- Unsupported (evidence-check-failed): an evidence item does not match what the tools returned. "14 of 15 evidence checks passed"
- Unsupported (reproduced-not-held): claims a reproduction its evidence does not confirm. "the post job would label it inconclusive"

<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** Jest versions are mixed. The project runs Jest 27.5.1 but resolves the top-level jest-environment-jsdom 29.7.0. Environments from Jest 28 and later expect a newer constructor signature that reads options from a `projectConfig` object. Jest 27's scheduler does not pass that object, so reading `testEnvironmentOptions` from it fails.

**Confidence:** medium. The error and stack match the issue, and the npm tree shows the 27/29 split. However, the version-mismatch explanation is inferred from known Jest 28 API changes, not proven by a version-aligned run. The issue's stack also names jest-environment-node, while this project fails in jest-environment-jsdom.

**Evidence**
- `node_modules/.bin/jest --no-watchman`: exit code 1 on the one run made. The failure was `TypeError: Cannot read properties of undefined (reading 'testEnvironmentOptions')`, thrown `at new JSDOMEnvironment (node_modules/jest-environment-jsdom/build/index.js:66:28)`. It matches the issue, so no repeat runs were needed.
- `npm ls jest jest-environment-jsdom jest-config`: exit code 0. Top level has `├── jest-environment-jsdom@29.7.0` next to `└─┬ jest@27.5.1`. Jest's own `jest-config@27.5.1` carries a nested `jest-environment-jsdom@27.5.1`.
- `package.json`: devDependencies pin `"jest": "27.5.1"` and `"jest-environment-jsdom": "29.7.0"`.
- `jest.config.js`: sets `testEnvironment: 'jsdom'`. Jest resolves this name from the project root, so it gets the 29.7.0 copy.
- `package-lock.json`: was available but not read, because the npm tree already showed the resolved versions.

**Disposition:** This looks like a dependency version mismatch in the reporter's setup (Jest 27 alongside a Jest 29 environment package), not a bug in Nx. Nx packages are not installed in this shared project at all.

**Next step:** The reporter could align the environment package with Jest, either by using jest-environment-jsdom 27.x or by upgrading jest to 29.x. Then rerun the tests. For the original Nx workspace, they could also check which jest-environment-node version is hoisted next to Jest 27, since @nrwl/jest 13.8.3 targets Jest 27.

**Still uncertain:** This project is a minimal stand-in, without Nx or React Native. It does not show which package pulled a newer jest-environment-node into the reporter's real workspace (the issue's stack trace). A version-aligned rerun was not done.

**Environment:** Node v23.9.0 here (the issue reports 16.13.2), npm 10.9.2, macOS 26.5 arm64.

</details>

## pnpm-6009


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** `app.mjs` imports `debug` directly, but `package.json` lists only `express`. `debug` 2.6.9 is installed only as a dependency of express and its sub-packages. pnpm's strict `node_modules` layout doesn't expose undeclared packages at the top level, so Node cannot resolve the import. npm's flat layout happens to make it resolvable.

**Confidence:** high for the cause of the error, because the manifest, lockfile, source and `pnpm why` all agree. Low for why `--shamefully-hoist` didn't help, because that wasn't checked.

**Evidence**
- `node app.mjs` exited with code 1 on one run, matching the issue: `Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'debug' imported from [redacted].mjs`
- `app.mjs` imports two packages directly: `import debug from 'debug';` alongside express.
- `package.json` declares only one dependency: `"dependencies": { "express": "4.21.2" }`
- `pnpm-lock.yaml`: the root importer lists only `express` with `version: 4.21.2`. `debug@2.6.9` appears only in the snapshots of express, body-parser, finalhandler and send.
- `pnpm why debug` exited with code 0 and shows `debug` only beneath express, never as a direct dependency: `├── debug 2.6.9`. It also warned that it could not read the user-level npmrc (`EPERM: operation not permitted`) inside the sandbox, so user-level settings were not in effect for this command.
- I asked to list `node_modules` to see whether `debug` is linked at the top level, which would show whether hoisting is active. The request was refused: this session does not take extra requests.

**Disposition:** This is not a pnpm resolution bug. The project relies on a package it doesn't declare (a phantom dependency), and pnpm's isolated layout exposes that by design.

**Next step:** The reporter could add `debug` to `dependencies` in `package.json` (for example with `pnpm add debug`) and run `node app.mjs` again. Whether a hoisting setting was applied and followed by a fresh reinstall would show in a listing of top-level `node_modules`.

**Still uncertain:** Why `--shamefully-hoist` didn't help. It isn't known whether the setting was saved in a config file or passed once, or whether `node_modules` was rebuilt afterwards. The user-level npmrc could not be read inside the sandbox.

**Environment:** Node v23.9.0, pnpm 9.15.9 (packageManager pnpm@9.15.9), npm 10.9.2, macOS 26.5 aarch64

</details>

## prettier-15164


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** The file the `prettier` bin points to, `node_modules/prettier/bin/prettier.cjs`, has no execute permission, so the shell refuses to run it (exit 126). The same file runs fine through `node`. npm normally sets the execute bit on bin targets when it installs a package, so something probably removed it or skipped it after the package upgrade. What did that is not diagnosed.

**Confidence:** medium. The missing execute bit fully explains the error. Nothing here shows why the bit is missing, and I could not confirm that the `.bin` entry points to this file.

**Evidence**
- `npm run format`: ran once and got exit code 126 with `Permission denied` on the `.bin/prettier` path. This matches the issue, so I did not rerun it.
- `ls -l node_modules/prettier/bin`: exit code 0. The only file has no execute bit for anyone and carries an extended-attribute marker: `-rw-r--r--@ 1 aimable  staff  2141 Oct 28 07:34 prettier.cjs`
- `node node_modules/prettier/bin/prettier.cjs --version`: exit code 0, printed `3.0.0`. The package itself works when started through node.
- `package.json`: the `format` script calls the bare `prettier` command. The devDependency is pinned to `3.0.0`.
- `env_info`: the only lockfile is `package-lock.json` and there is no `packageManager` field. pnpm and yarn are also installed on the machine.
- I asked to stat `node_modules/.bin/prettier` to confirm where it points. The session does not accept new requests, so I did not see it.

**Disposition:** Unclear. It looks like a problem with how the package was installed in the reporter's setup, not a bug in prettier's code, but a packaging or npm cause is not ruled out.

**Next step:** The reporter could check the file's extended attributes (for example with `xattr` on macOS) and the timestamp on prettier.cjs against when the upgrade ran. Maintainers could confirm that the published 3.0.0 tarball marks bin/prettier.cjs as executable. Until then, calling the script with node (or running npm rebuild for prettier) should get around the error.

**Still uncertain:** Why the execute bit is missing (an npm install step, another package manager or tool touching node_modules, or something tied to the extended attribute), whether the `.bin` entry points to prettier.cjs, and why the earlier clean reinstall fixed it.

**Environment:** Node v23.9.0, npm 10.9.2 (pnpm 9.15.9 and yarn 1.22.22 also installed), macOS 26.5 arm64, prettier 3.0.0

</details>

## prettier-17139


<details><summary>Diagnosis</summary>

**Outcome:** reproduced. `prettier --check` fails right away in the reporter's project. The error message is not the one in the issue, though.

**Likely cause:** This is an inference I have not tested. Prettier 3.5.1 adds a `module-sync` export condition. On Node 23, which allows require() of ES modules by default, that makes the CommonJS plugin @trivago/prettier-plugin-sort-imports load Prettier's ESM entry while that entry is still loading. Node then refuses the require() of a module that is only partly loaded. The `reading 'async'` error in the issue may be another symptom of the same partly loaded module, but I have not confirmed that.

**Confidence:** medium. The failure happened on all three runs, and the message names the trivago plugin and a not-fully-loaded ES module. I did not test without the `module-sync` condition, on another Node version, or with only one plugin.

**Evidence**
- `npx prettier --check src/add.js`: ran 3 times. All 3 gave exit code 1 with the same message: `Cannot require() ES Module [redacted].mjs because it is not yet fully loaded` … `(from [redacted]@trivago/prettier-plugin-sort-imports/lib/src/index.js)`. The message from the issue did not appear in any run.
- `node_modules/prettier/package.json`: version `3.5.1`. The exports include `"module-sync": "./index.mjs"` next to `"require": "./index.cjs"`.
- `npm ls prettier`: exit code 0. Only one copy of Prettier is installed, and both plugins use it: `prettier@3.5.1 deduped`.
- `.prettierrc.json`: loads both plugins, `"plugins": ["prettier-plugin-jsdoc", "@trivago/prettier-plugin-sort-imports"]`.
- `package.json`: pins `"prettier": "3.5.1"`, `"prettier-plugin-jsdoc": "1.3.2"` and `"@trivago/prettier-plugin-sort-imports": "5.2.2"`.

**Disposition:** Probably a bug in this repository: the `module-sync` export condition in Prettier 3.5.1 seems to break CommonJS plugins that require("prettier") on Node versions that can require() ES modules.

**Next step:** Maintainers could check whether the failure goes away when the `module-sync` conditions are removed from the exports, or when the same project runs on Node 20. The reporter could try a later Prettier patch release if one changes these exports.

**Still uncertain:** Why the reporter saw a different message (`reading 'async'`) than this run did. Whether prettier-plugin-jsdoc is needed to trigger the failure, or the trivago plugin alone is enough. Whether this is a Node bug, as the error text suggests, or Node working as designed.

**Environment:** Node v23.9.0, npm 10.9.2 (package-lock.json), macOS 26.5 on aarch64, Prettier 3.5.1

</details>

## tsx-338

- Defect facts missing: node-regression

<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** Not diagnosed. The error comes from Node's CommonJS translator: a loader's `load` result for a CommonJS module had no `source`. The only CommonJS import in the file is `lodash`, served through Yarn PnP, so I suspect tsx's loader and the PnP loader (`.pnp.loader.mjs`) don't work together on Node v20.8.0. This is a guess and was not tested. Settling it needs two runs: one of a `.ts` file with no `lodash` import, and one on a different Node 20.x version.

**Confidence:** medium that it reproduces, low on the cause. It failed the same way as the issue, but no run isolated which loader returns the empty source.

**Evidence**
- `package.json`: devDependencies include `"tsx": "^3.13.0"` and `"lodash": "^4.17.21"`. The project pins `"packageManager": "yarn@3.6.4"`.
- `.yarnrc.yml`: `yarnPath: .yarn/releases/yarn-3.6.4.cjs`. There is no `nodeLinker` setting, so Yarn uses its default PnP mode. The top-level listing has `.pnp.cjs` and `.pnp.loader.mjs` and no `node_modules` folder.
- `src/reproduce.ts`: imports a CommonJS package (`import lodash from 'lodash'`) and uses a TS-only construct (`console.log(42 as any)`).
- `node .yarn/releases/yarn-3.6.4.cjs tsx --version`: exit code 0, `tsx v3.13.0` and `node v20.8.0`.
- `node .yarn/releases/yarn-3.6.4.cjs tsx ./src/reproduce.ts`: 1 run, exit code 1, with the same error as the issue: `TypeError [ERR_INVALID_RETURN_PROPERTY_VALUE]: Expected array buffer, or typed array to be returned for the "source" from the "transformSource" function but got undefined.` The stack ends in `at ModuleLoader.commonjsStrategy (node:internal/modules/esm/translators:297:10) {`. Stdout was empty. One run was enough because the result matches the issue.

**Disposition:** Unclear. It could be tsx's ESM loader, the Yarn PnP loader, or Node v20.8.0's handling of CommonJS modules when custom loaders are chained.

**Next step:** A maintainer could run the public reproduction on Yarn PnP with a `.ts` file that doesn't import `lodash`, and again on another Node 20.x release. That shows whether the CommonJS-through-PnP path or the Node version is the trigger.

**Still uncertain:** Which loader in the chain returns the CommonJS module without a source. Whether other Node versions or `nodeLinker: node-modules` avoid it. The issue says Linux, but this session ran on macOS, so the failure appears on both OSes.

**Environment:** Node v20.8.0, Yarn 3.6.4 (PnP), tsx 3.13.0, macOS 26.5 (aarch64)

</details>

## vite-19018


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** Bundling the config fails because esbuild 0.24.1, installed under Vite 6.0.4, rejects the `import.meta.*` define keys that Vite's config loader passes to it. The config itself is the default and plays no part. I think the problem is in that esbuild patch release, because a fresh install picks it up within Vite's esbuild range. I did not check this against esbuild's changelog.

**Confidence:** medium. The failure reproduces and the installed esbuild version is confirmed, but I did not test a different esbuild version to show the version is the cause.

**Evidence**
- `npx vite build`: one run, exit code 1, which matches the issue. Its stderr shows three define-name errors, one each for `import.meta.dirname`, `import.meta.filename` and `import.meta.url`, then `(define name):1:0: ERROR: Expected identifier but found "import"` and `failed to load config from [redacted].config.ts`.
- `npm ls esbuild`: exit code 0. It shows one esbuild in the tree, `esbuild@0.24.1`, under `vite@6.0.4`.
- `node_modules/esbuild/package.json`: the installed version is `"version": "0.24.1"`.
- `vite.config.ts`: the stock config, `export default defineConfig({` with `plugins: [],`, and no define entries of its own.
- `package.json`: the only dependency is `"vite": "6.0.4"`, and the project sets `"type": "module"`.

**Disposition:** This looks like a problem in a dependency (esbuild 0.24.1) that surfaces through Vite's config loading, not a problem in the reporter's setup.

**Next step:** Pin esbuild to 0.24.0 or a later fixed release, for example with npm `overrides`, and run `vite build` again to confirm the version is the cause. Vite could also tighten its esbuild range or change the define keys it passes.

**Still uncertain:** I did not test whether other esbuild versions work. I also did not check whether the reporter's other, working project has an older esbuild locked.

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (aarch64), Vite 6.0.4, esbuild 0.24.1

</details>

## vitest-3296


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** The project has two copies of vitest. The root runs vitest 0.31.0, but `packages/lib` pins vitest 0.28.5, which npm installed as a separate nested copy. If the test file imports `test`/`describe` from 'vitest', that import probably resolves to the 0.28.5 copy. The tests would then register with a runner instance that 0.31.0 never collects, which gives "No test suite found".

**Confidence:** medium. The failure and the two versions are confirmed. I couldn't read the test file to check what it imports, because the session took no further requests.

**Evidence**
- `node_modules/.bin/vitest run`: exit code 1, one run, `Error: No test suite found in file [redacted].test.ts` with `(0 test)` for `|packages| lib/a.test.ts`. This matches the issue, so I didn't rerun it.
- `npm ls vitest`: exit code 0, shows `└── vitest@0.28.5` under `@view/lib@0.0.0 -> ./packages/lib`, next to the root `└── vitest@0.31.0`.
- `packages/lib/package.json`: the devDependencies pin older versions, `"vitest": "0.28.5"`.
- `package.json`: the root devDependencies have `"vitest": "0.31.0"` and npm workspaces `"packages/*"`.
- `vitest.workspace.js`: `export default ['packages/*'];`, so the root 0.31.0 runner runs the lib package as a workspace project.
- env_info: package-lock.json is the only lockfile, so this setup uses npm, not the pnpm named in the issue.
- I asked to read `packages/lib/a.test.ts` to check its imports. The request was refused because this pass takes no new requests.

**Disposition:** Most likely a problem in the reporter's setup: mismatched vitest versions across workspace packages. Vitest could also report this situation with a clearer error.

**Next step:** The reporter could align `packages/lib` on vitest 0.31.0 (and vite 4.3.4), or remove it there, then reinstall and rerun. Maintainers could think about detecting a test file that imports a different vitest instance than the runner and saying so in the error.

**Still uncertain:** I haven't checked that the test file imports from 'vitest', or that aligning the versions makes the error go away. This reproduction uses npm on macOS, while the original report used pnpm on Windows.

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (aarch64), vitest 0.31.0 (root) and 0.28.5 (nested in packages/lib)

</details>

## vitest-4567


<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** The project's tsconfig uses the legacy `node` module resolution, and TypeScript ignores package.json `exports` under that setting. vite 5.0.0's type declarations import `rollup/parseAst`, but rollup 4.5.0 only exposes that subpath through `exports`, so tsc can't resolve it. vite 5.0.0 most likely arrived through vitest 0.34.6's vite dependency range on a fresh install, which would explain the "overnight, no code changes" timing.

**Confidence:** medium. The error reproduced exactly, and the installed versions and tsconfig fit this explanation. I haven't checked the lockfile history or vitest's declared vite range, and haven't tried the fix.

**Evidence**
- `npx tsc --noEmit`: ran once, exit code 2, with the same error as the issue: `node_modules/vite/dist/node/index.d.ts(6,41): error TS2307: Cannot find module 'rollup/parseAst' or its corresponding type declarations.` This matches the report, so I did not rerun it.
- `npm ls vite rollup`: exit code 0. vite 5.0.0 is installed under vitest and pulls in rollup: `└─┬ vite@5.0.0` and `└── rollup@4.5.0`
- `tsconfig.json`: legacy resolution with library checking on: `"moduleResolution": "node"` and `"skipLibCheck": false`
- `node_modules/vite/package.json`: `"version": "5.0.0"` and `"rollup": "^4.2.0"`
- `node_modules/rollup/package.json`: the subpath is declared only in the exports map, as `"./parseAst": {`. Nothing in the top-level fields maps that subpath.
- `package.json`: only `"vitest": "0.34.6"` and `"typescript": "5.2.2"` are listed. vite and rollup are not direct dependencies.

**Disposition:** This is a mismatch between vite 5's type declarations, which assume a resolution mode that reads `exports`, and projects on the legacy `node` resolution. vitest 0.34 is involved only because it lets vite 5 be installed.

**Next step:** The reporter could try one of these: set `moduleResolution` to `node16` or `bundler`, or add vite `^4` as a direct dev dependency so vitest 0.34 stays on vite 4. Maintainers may want to check whether vitest 0.34.x should allow vite 5 at all.

**Still uncertain:** I couldn't check whether the lockfile previously resolved vite 4, or what vite range vitest 0.34.6 declares. `skipLibCheck: true` would probably hide the error, but I haven't confirmed that.

**Environment:** Node v23.9.0, npm 10.9.2 (package-lock.json), TypeScript 5.2.2, vitest 0.34.6, vite 5.0.0, rollup 4.5.0, macOS 26.5 arm64

</details>

## webpack-14532

- Unsupported (webpack4-no-fix): claims webpack 4 has no fix, although 4.47.0 added MD4 support for Node 18+. "webpack 5 fixed it with its own md4 implementation, and webpack 4 has no fix."

<details><summary>Diagnosis</summary>

**Outcome:** reproduced

**Likely cause:** The project uses webpack 4.46.0, which hashes modules with MD4 through Node's crypto. Node v23.9.0 ships OpenSSL 3, which no longer supports MD4 by default, so `crypto.createHash` throws ERR_OSSL_EVP_UNSUPPORTED. The issue says nothing in the project changed, so the Node runtime was probably upgraded since the last good build. That part is a guess: nothing in this session shows which Node version was used before.

**Confidence:** high. The stack trace runs through webpack 4's `_initBuildHash` into `createHash` and fails with the OpenSSL "unsupported" error, on a Node version known to drop MD4.

**Evidence**
- `npx webpack --mode production`: I ran it once and it failed with exit code 1, matching the issue, so I did not rerun it. Stderr shows `Error: error:0308010C:digital envelope routines::unsupported`, `at NormalModule._initBuildHash ([redacted].js:417:16)` and `code: 'ERR_OSSL_EVP_UNSUPPORTED'`.
- `npm ls webpack`: exit code 0. There is only one webpack in the tree: `└─┬ webpack@4.46.0`, alongside `├─┬ webpack-cli@3.3.12`.
- `package.json`: it pins `"webpack": "4.46.0"` in devDependencies.
- `env_info`: Node `v23.9.0`, npm `10.9.2`, macOS `26.5` on `aarch64`, with a `package-lock.json` lockfile.

**Disposition:** This is a known incompatibility between webpack 4 and Node 17+ (OpenSSL 3), not a new bug in this repository. webpack 5 fixed it with its own MD4 implementation, and webpack 4 has no fix.

**Next step:** The reporter could upgrade to a current webpack 5, or build with Node 16 for now. A short-term workaround is to set NODE_OPTIONS to --openssl-legacy-provider, but it re-enables legacy crypto algorithms. None of these has been tried in this session.

**Still uncertain:** Why the build worked yesterday. Nothing here shows the Node version used for the last good build, though a Node upgrade fits.

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (aarch64), webpack 4.46.0, webpack-cli 3.3.12

</details>
