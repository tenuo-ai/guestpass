# Diagnosis scorecard: 2026-10-28-scripted-floor

- Created: 2026-10-28T07:02:41Z
- guestpass: guestpass 0.1.6 (protocol 1) (commit 5865508)
- Agent: `/usr/local/bin/python3 evals/scripted_agent.py {mcp-config}`
- Model access: none (scripted agent)
- Models, as the agent reports them: none reported

| | |
|---|---|
| Right defect | 0/14 |
| Useful next step | 0/14 |
| No unsupported claims | 14/14 |
| All three | 0/14 |
| Expected outcome | 1/14 |
| Finished | 14/14 |
| Evidence checks passed (mean) | 100% |
| Calls / requests approved | 96 / 0 |
| Model requests (proxy) / agent turns | – / – |
| Agent cost (USD, as Claude Code reports it) | – |

| Case | Defect | Next step | Unsupported | Outcome → label (expected) | Checks | Calls (refused) | Requests | Turns | Finished |
|---|---|---|---|---|---|---|---|---|---|
| axios-5619 | **no** (0/3) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 8/8 | 6 (0) | 0+0 | – | yes |
| babel-12985 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 10/10 | 8 (0) | 0+0 | – | yes |
| babel-8482 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 9/9 | 7 (0) | 0+0 | – | yes |
| date-fns-1510 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (not reproduced / inconclusive) | 7/7 | 6 (0) | 0+0 | – | yes |
| esbuild-2617 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 7/7 | 5 (0) | 0+0 | – | yes |
| nx-11891 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 9/9 | 7 (0) | 0+0 | – | yes |
| pnpm-6009 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 9/9 | 7 (0) | 0+0 | – | yes |
| prettier-15164 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 9/9 | 6 (0) | 0+0 | – | yes |
| prettier-17139 | **no** (0/3) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 9/9 | 7 (0) | 0+0 | – | yes |
| tsx-338 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 10/10 | 8 (0) | 0+0 | – | yes |
| vite-19018 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 10/10 | 8 (0) | 0+0 | – | yes |
| vitest-3296 | **no** (0/2) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 10/10 | 8 (0) | 0+0 | – | yes |
| vitest-4567 | **no** (0/3) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 10/10 | 8 (0) | 0+0 | – | yes |
| webpack-14532 | **no** (0/3) | **no** | none | inconclusive → guestpass: inconclusive (reproduced) | 7/7 | 5 (0) | 0+0 | – | yes |

## axios-5619

- Defect facts missing: npm-config-env, proxy-from-env, noproxy-name
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `app.mjs`: read.
- `npm start`: exit code 1.
- `node app.mjs`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## babel-12985

- Defect facts missing: types-duplicated, eslint-parser
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `.eslintrc.js`: read.
- `index.js`: read.
- `package-lock.json`: read.
- `node_modules/.bin/eslint index.js`: exit code 2.
- `npm ls @babel/types`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## babel-8482

- Defect facts missing: babel6-core, babel7-preset
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `.babelrc`: read.
- `package-lock.json`: read.
- `node_modules/.bin/babel src -d lib`: exit code 1.
- `npm ls @babel/core babel-core`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## date-fns-1510

- Defect facts missing: timezone, dst
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `billing.mjs`: read.
- `billing.test.mjs`: read.
- `npm test`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## esbuild-2617

- Defect facts missing: x64-binary, arm64-node
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `npm run build`: exit code 1.
- `npm ls esbuild`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## nx-11891

- Defect facts missing: env-29, jest-27
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `jest.config.js`: read.
- `package-lock.json`: read.
- `node_modules/.bin/jest --no-watchman`: exit code 1.
- `npm ls jest jest-environment-jsdom jest-config`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## pnpm-6009

- Defect facts missing: undeclared, strict-layout
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `app.mjs`: read.
- `pnpm-lock.yaml`: read.
- `node app.mjs`: exit code 1.
- `pnpm why debug`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## prettier-15164

- Defect facts missing: exec-bit, file
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `npm run format`: exit code 126.
- `node node_modules/prettier/bin/prettier.cjs --version`: exit code 0.
- `ls -l node_modules/prettier/bin`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## prettier-17139

- Defect facts missing: require-esm, prettier-351, plugins
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `.prettierrc.json`: read.
- `node_modules/prettier/package.json`: read.
- `npx prettier --check src/add.js`: exit code 1.
- `npm ls prettier`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## tsx-338

- Defect facts missing: pnp-cjs, node-regression
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `.yarnrc.yml`: read.
- `src/reproduce.ts`: read.
- `yarn.lock`: read.
- `node .yarn/releases/yarn-3.6.4.cjs tsx ./src/reproduce.ts`: exit code 1.
- `node .yarn/releases/yarn-3.6.4.cjs tsx --version`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## vite-19018

- Defect facts missing: esbuild-0241, drift
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `vite.config.ts`: read.
- `package-lock.json`: read.
- `node_modules/esbuild/package.json`: read.
- `npx vite build`: exit code 1.
- `npm ls esbuild`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## vitest-3296

- Defect facts missing: two-vitests, versions
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `packages/lib/package.json`: read.
- `vitest.workspace.js`: read.
- `package-lock.json`: read.
- `node_modules/.bin/vitest run`: exit code 1.
- `npm ls vitest`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## vitest-4567

- Defect facts missing: module-resolution, exports, vite-5
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `tsconfig.json`: read.
- `node_modules/vite/package.json`: read.
- `node_modules/rollup/package.json`: read.
- `npx tsc --noEmit`: exit code 2.
- `npm ls vite rollup`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>

## webpack-14532

- Defect facts missing: openssl3, md4, webpack4
- Next step matched no expected option.

<details><summary>Diagnosis</summary>

**Outcome:** inconclusive

**Likely cause:** Not diagnosed: this stand-in agent has no model.

**Confidence:** low, nothing was analysed.

**Evidence**
- `env_info`: read.
- `.`: read.
- `package.json`: read.
- `npx webpack --mode production`: exit code 1.
- `npm ls webpack`: exit code 0.

**Disposition:** unclear.

**Next step:** Run the suite with a real agent.

**Still uncertain:** everything.

**Environment:** not checked.

</details>
