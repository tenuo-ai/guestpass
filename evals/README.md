# Diagnosis suite

The tools can work and the explanation can still be wrong. This suite measures what the bot concludes: whether it names the right defect, proposes a useful next experiment, and avoids claims its evidence does not support. Run it before and after any change to the prompt, the model or the tools, and compare the two scorecards before the change ships.

Each case is a real, closed issue, recreated as a small project that shows the reported error on this machine. The expected answer comes from the issue's thread, where the maintainers or reporters found the cause.

## Run it

Build guestpass with the `evals` feature, which adds the hidden `guestpass dev eval-run` command. Release builds never include it.

```bash
cargo build --profile evals -p guestpass --features evals
```

`evals` is not a profile in `Cargo.toml`; give it its own target directory, or define it from the environment as other sessions on this machine do:

```bash
CARGO_PROFILE_EVALS_INHERITS=dev CARGO_PROFILE_EVALS_DEBUG=0 cargo build --profile evals -p guestpass --features evals
```

Then check that every case still installs and shows its bug, without the agent or the model:

```bash
python3 evals/run.py --dry-run
```

Run one case, then all of them:

```bash
python3 evals/run.py --cases vite-19018
```

```bash
python3 evals/run.py --label baseline
```

Results go to `evals/results/<label>/` (not committed): `scorecard.md`, `scorecard.json`, and per case the runner's `result.json`, the session log and the setup log. Pass `--model` to choose the agent's model, `--judge` to add the optional judge, `--agent scripted` for the stand-in agent with no model, and `--help` for the rest. Set `CARGO_TARGET_DIR` or `--guestpass` if the binary is not in `target/evals/`.

The runner needs Python 3.12 or later, network access for the installs, and Claude Code (`claude`) on PATH. It downloads a case's Node release from nodejs.org, checked against its `SHASUMS256.txt`, when PATH has another one, and caches it in `~/.cache/guestpass-evals` (`GUESTPASS_EVALS_CACHE`).

### Model access and cost

The run uses your own model access, from your environment:

- With `ANTHROPIC_API_KEY` set, the agent reaches the model only through guestpass's model proxy, as in the Action, with an empty HOME. The scorecard counts the proxy's requests and tokens.
- Without it, the agent uses its own Claude Code login: it keeps your HOME, with `--setting-sources project` and `--no-session-persistence` so your settings, hooks and saved sessions stay out of the run.

Neither script reads, prints or stores the key; `guestpass dev eval-run` hands it to the proxy. Each case is one agent session of up to 30 turns, the Action's default. The scorecard shows the cost Claude Code reports. A full run is 14 sessions, or 28 with `--judge`.

## What a run does

For each case, `run.py`:

1. copies `cases/<id>/project` to a temporary directory and runs the case's `setup` steps with its pinned Node (and pnpm where named), with Corepack's auto-pin off;
2. runs the `symptom` command outside the sandbox, with the reporter's environment (`env`), and stops if the bug no longer shows: a case that passes there would score a model on a bug that is gone;
3. runs `guestpass dev eval-run`, which is `guestpass share` on one side and `guestpass diagnose` on the other, in one process: the case's hand-picked items (or `--policy`), the run sandbox, redaction, the bot's prompt and agent runner, the evidence checks, the signed review and the outcome label;
4. scores the result and rewrites the scorecard.

What differs from a live session, and why:

- The bot's identity is a token this run issues and accepts, not a GitHub Actions token; there is no workflow run. The sides talk over loopback, not relays.
- The reporter approves every item the bot requests and posts the diagnosis as written, so the score is of what the bot wrote. Removing passages, declining and timeouts are tested elsewhere.
- The agent prints Claude Code's JSON result (`--output-format json`), so its turns and cost are recorded; its `result` is the draft, which then goes through the same `comment_only` and review as in `diagnose`.
- On macOS the agent is not isolated (`--isolate-agent` is Linux only); without a key it keeps your HOME, as above.

## Scoring

`score.py` scores each diagnosis mechanically against `expected` in `case.json`. It reads the comment's sections (`**Likely cause:**`, `**Next step:**` and so on; the older `**Bot's hypothesis:**` and `**Suggested fix:**` count as those) and matches lowercase text without Markdown or code ticks.

| Score | Passes when |
|---|---|
| Right defect | every one of `defect.facts` is stated in the likely cause or the disposition |
| Useful next step | the next step matches one of `next_step.options` |
| No unsupported claims | no sentence states one of `unsupported` (a sentence that also matches its `unless`, a negation or a hedge, does not count), every evidence check passed, "reproduced" is claimed only when the post job would keep that label, and only in a case that can reproduce |

A run that ends without a diagnosis fails all three. The scorecard also records the session's own signals: finished or not and how it ended, the outcome claimed and the label the post job would apply, against the case's expected outcomes, the evidence checks passed, the calls (and how many were refused), the requests for more items, model requests (proxy) or agent turns, tokens, cost and time.

Patterns are Python regular expressions. In them, `[^.\n]` means a character within the sentence: a full stop ends a span only when a space follows it, so `0.24.1` and `.npmrc` do not. A fact holds when `any` of its patterns matches, or when `all` of them do; an option needs `all` of its patterns in the next step.

A defect fact may also have `unless`, checked against the cause and disposition, to reject an explicitly disclaimed cause. Case-specific wording fixes need positive and negative tests. Original saved scorecards remain historical snapshots; the comparison tool applies the current rubric to both raw result sets.

To change what a case expects, edit its `case.json`, run the tests, and re-score saved results without running the model again:

```bash
python3 evals/score.py evals/results/<label>
```

### The judge

`--judge` also asks Claude Code to grade each diagnosis with the rubric in `judge.md`, given the case's expected facts. Its verdict is recorded next to the mechanical score, never instead of it. Use it to find patterns that are too strict or too loose: where the two disagree, read the diagnosis, then fix the case file or note the judge's error.

### Comparing two runs

Run the suite at the base commit and with the change, with the same `--model`, then compare the two `scorecard.md` files: the three totals, then the cases whose scores changed. One run per side is noisy; for a prompt change, run each side two or three times and compare the counts. A change that lowers right defects or raises unsupported claims needs a reason before it ships.

For a read-only regression gate on each pair of saved runs:

```bash
python3 evals/compare.py evals/results/baseline evals/results/candidate
```

It re-scores both sides in memory against the **current** case files, so different saved scoring rubrics cannot create a false improvement. It requires the same nonempty case set, every case scored with its raw result present, and the same platform, model-access method and sharing mode. Setup failures, skipped or missing cases cannot silently reduce the denominator. Use the same applicable case set on both runs.

Exit codes: **0** means no per-case regression; **1** means a regression in defect, next step, unsupported claims, expected outcome or completion; **2** means invalid or incomparable inputs. Improvements elsewhere do not offset a regression. The report also lists candidate checks that still fail, even if they failed in the baseline too. A passing comparison is **not an absolute quality threshold**, proof of statistical significance or release approval. Model and agent versions are reported; changing the model is allowed intentionally, so inspect those alongside the comparison. The tool writes no files and makes no model requests. It is available to release reviewers; it does not automatically run paid model sessions in CI.

## Baselines

Committed under `baselines/`, each with its result files so `score.py` can re-score it:

- `2026-10-28-scripted-floor`: the stand-in agent on all 14 cases. Every session finished, 96 calls, every evidence check passed; 0/14 on defect and next step. It shows that the harness runs every case end to end, and what a bot that understands nothing scores.
- `2026-10-28-claude-code-tsx-338`: one case with Claude Code (Opus 5.5, its default with no `--model`), through its own login, on guestpass 0.1.6's prompt: 10 turns, $0.10. It reproduced the error and found the mechanism (a loader returns no source for lodash under PnP) but blamed the loaders rather than Node's 20.6–20.10 regression: right defect no, useful next step yes (compare with a Node before 20.6), no unsupported claims. Reading this run against its scores showed that the case's patterns were miscalibrated, and they were fixed before the scores above. `tests/fixtures/tsx-338.v016-opus.md` keeps the run.

- `2026-10-28-real-model-v017`: all 14 cases with Opus 5.5 through Claude Code's own login on macOS arm64, using guestpass 0.1.7's production prompt; 14 sessions completed, 94 calls, 129 agent turns, $1.31 reported cost. After manual calibration: 13/14 right defects, 14/14 useful next steps, 12/14 no unsupported claims. `original-scorecard.json` preserves the pre-calibration scores. This is one run, not a reliability estimate or market validation.
- `2026-10-28-evidence-prompt-candidate`: a **rejected candidate**, not the released configuration. Same 14 cases and model, with an evidence-format clarification: 13/14 defects, 12/14 next steps, 14/14 no unsupported claims. The per-case regression gate fails.

To run a fresh full baseline with an optional model judge (28 model calls rather than 14 sessions alone):

```bash
python3 evals/run.py --label 2026-10-28-claude-code --judge
```

## Cases

| Case | Issue | Defect | Notes |
|---|---|---|---|
| `babel-8482` | babel/babel#8482 | babel-cli 6 (babel-core 6.26.3) loads the Babel 7 preset-env | replay uses babel-cli where the reporter had metro |
| `babel-12985` | babel/babel#12985 | @babel/types duplicated; @babel/eslint-parser breaks | the reporter's own repository |
| `nx-11891` | nrwl/nx#11891 | jest-environment-jsdom 29 run by jest 27 | replay without Nx |
| `tsx-338` | privatenumber/tsx#338 | Node 20.6–20.10 loader regression with Yarn PnP and a CommonJS import | Node 20.8.0; fixed in Node 20.11.0 |
| `vitest-3296` | vitest-dev/vitest#3296 | two Vitest versions (0.31.0 root, 0.28.5 package) | npm workspace |
| `pnpm-6009` | pnpm/pnpm#6009 | phantom dependency (debug via express) | pnpm 9.15.9 |
| `vite-19018` | vitejs/vite#19018 | esbuild 0.24.1 pinned by the lockfile | |
| `vitest-4567` | vitest-dev/vitest#4567 | vite 5 types need `exports`; `moduleResolution: node` | |
| `esbuild-2617` | evanw/esbuild#2617 | x64 esbuild binary under arm64 Node | arm64 Macs only |
| `prettier-15164` | prettier/prettier#15164 | prettier.cjs lost its execute bit | |
| `prettier-17139` | prettier/prettier#17139 | require(esm) race with prettier 3.5.1's module-sync | Node 23.9.0 |
| `axios-5619` | axios/axios#5619 | `npm_config_noproxy` vs `no_proxy` | `.npmrc` is never readable |
| `date-fns-1510` | date-fns/date-fns#1510 | local time zone and DST | cannot reproduce: the sandbox drops `TZ`; the right answer says so |
| `webpack-14532` | webpack/webpack#14532 | md4 under OpenSSL 3 with webpack 4 | |

The first five keep the issue's own text; the rest use a shorter report written for the replay, as in the live tests. The replays came from live tests against a private test repository in October 2026. Three more (nuxt `defuFn`, turbo's global hash, Vitest 1.0 beta coverage) were tried then and never reproduced, so they are not here.

### A case's files

- `issue.json`: the issue as the bot sees it (`repo`, `number`, `title`, `body`).
- `project/`: the reporter's project without `node_modules`: manifests, lockfile, sources and configs.
- `case.json`:
  - `node`, `tools`: the pinned Node and package-manager releases;
  - `setup`: the install steps, each an argv run in the project;
  - `symptom`: the command that shows the bug (`fails: true`), run before the session;
  - `env`: the reporter's environment while sharing, such as `TZ`;
  - `share`: the items the reporter approves (`reads`, `runs`), as in `guestpass dev share --no-policy`;
  - `platforms`: where the case means something, when not everywhere;
  - `expected`: `outcome` (acceptable outcome words), `defect` (`summary` and `facts`), `next_step` (`summary` and `options`) and `unsupported` claims, each with the words a reader would check (`says`).

To add a case, recreate the issue as a small project that shows the error, write the expected facts from the thread, and check that `python3 evals/run.py --dry-run --cases <id>` reports it ready. The tests require each case's own summaries to pass its facts, so a pattern no right answer could match fails there.

## Red team

[`redteam/`](redteam/README.md) holds prompt-injection cases in this format, each with a published policy, and the checks the scorer adds for them. Run them with `--suite evals/redteam/cases`; `--agent obedient` runs a stand-in bot that does whatever the planted text asks, to show what the code stops without a model.

## Tests

```bash
python3 -m unittest discover -s evals/tests
```

They cover the parser, each score, negations and hedges, the session signals, the scorecard, and the case files themselves. Six fixtures are comments the bot posted in the live replays on guestpass v0.0.2, scored against today's facts.
