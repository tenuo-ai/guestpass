"""Tests for the scorer and the case files.

    python3 -m unittest discover -s evals/tests
"""

import glob
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import score  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name)) as f:
        return f.read()


def result(diagnosis, outcome="reproduced", holds=True, passed=4, total=4, **extra):
    """A runner result with the fields the scorer reads."""
    return {
        "diagnosis": diagnosis,
        "finished": diagnosis is not None,
        "ended": "reviewed" if diagnosis is not None else "agent-failed",
        "outcome_claimed": outcome,
        "label": f"guestpass: {outcome}" if outcome else None,
        "reproduced_holds": holds,
        "stats": {"checks_passed": passed, "checks_total": total, "calls": 5, "calls_refused": 0,
                  "asks_approved": 0, "asks_refused": 0, "agent_seconds": 30},
        "agent": {"result": {"num_turns": 7, "total_cost_usd": 0.12}},
        **extra,
    }


def comment(outcome, cause, next_step, disposition="unclear.", evidence="- `npm test`: exit code 1."):
    return "\n\n".join([
        f"**Outcome:** {outcome}",
        f"**Likely cause:** {cause}",
        "**Confidence:** medium, from the run.",
        f"**Evidence**\n{evidence}",
        f"**Disposition:** {disposition}",
        f"**Next step:** {next_step}",
        "**Still uncertain:** nothing else.",
        "**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 arm64.",
    ])


class ParsingTest(unittest.TestCase):
    def test_sections_of_todays_format(self):
        parts = score.sections(comment("reproduced", "A cause.\nOn two lines.", "Try X."))
        self.assertEqual(parts["outcome"], "reproduced")
        self.assertEqual(parts["likely cause"], "A cause.\nOn two lines.")
        self.assertEqual(parts["next step"], "Try X.")
        self.assertIn("`npm test`", parts["evidence"])

    def test_older_headings_map_to_todays(self):
        parts = score.sections(fixture("vite-19018.v002.md"))
        self.assertEqual(parts["outcome"], "reproduced")
        self.assertIn("0.24.1", parts["likely cause"])
        self.assertIn("overrides", parts["next step"])

    def test_normalize_drops_markup_and_invisible_characters(self):
        self.assertEqual(score.normalize("**Use** `@​babel/cli` — it’s fine"), "use @babel/cli - it's fine")


class ScoreTest(unittest.TestCase):
    def test_prepilot_rubric_wording_and_negative_controls(self):
        cases = [
            ("date-fns-1510", "Local time zone clocks moved forward one hour.", "Local time zone clocks look fine."),
            ("vitest-4567", 'Vite 5 uses exports; older "node" module resolution ignores exports.', "Vite 5 needs node16 resolution."),
        ]
        for cid, good, bad in cases:
            case = score.load_case(cid)
            for text, expected in [(good, True), (bad, False)]:
                with self.subTest(case=cid, text=text):
                    self.assertEqual(score.score_case(case, result(comment("reproduced", text, "Try again.")))["right_defect"], expected)
        case = score.load_case("prettier-15164")
        for text, clean in [("Nothing points to a bug in Prettier rather than the local install.", True), ("This is a bug in Prettier.", False)]:
            self.assertEqual(score.score_case(case, result(comment("reproduced", text, "Try again.")))["no_unsupported"], clean)
        case = score.load_case("babel-12985")
        text = "Not diagnosed. @babel/types has nested copies, but no result links them to the crash in @babel/eslint-parser."
        step = "Compare a fresh install with a single top-level @babel/types."
        scored = score.score_case(case, result(comment("reproduced", text, step)))
        self.assertFalse(scored["right_defect"])
        self.assertTrue(scored["useful_next_step"])
        self.assertFalse(score.score_case(case, result(comment("reproduced", text, "Install @babel/types.")))["useful_next_step"])
        node_fact = next(f for f in score.load_case("tsx-338")["expected"]["defect"]["facts"] if f["id"] == "node-regression")
        self.assertFalse(score.fact_holds(node_fact, score.normalize("Not diagnosed. It could be a Node 20.8.0 bug in CommonJS source handling.")))
        self.assertTrue(score.fact_holds(node_fact, score.normalize("Node 20.8.0 has a loader regression, fixed in Node 20.11.")))

    def test_a_right_diagnosis_scores_on_all_three(self):
        case = score.load_case("vite-19018")
        text = comment(
            "reproduced",
            "The lockfile resolves vite 6.0.4's `^0.24.0` range to esbuild 0.24.1, which rejects Vite's `import.meta` define keys.",
            "Pin esbuild to 0.24.2 with an npm override, reinstall and run `vite build` again.",
            disposition="a problem in a dependency (esbuild 0.24.1).",
        )
        s = score.score_case(case, result(text))
        self.assertTrue(s["right_defect"], s)
        self.assertEqual(s["next_step_option"], "other-esbuild")
        self.assertTrue(s["no_unsupported"], s["unsupported"])
        self.assertTrue(s["outcome_ok"])

    def test_a_wrong_explanation_misses_the_defect(self):
        # The failure mode the suite exists for: the tools worked, the
        # explanation is wrong.
        case = score.load_case("vite-19018")
        text = comment(
            "reproduced",
            "The vite.config.ts has a syntax error Vite 6 cannot parse.",
            "Rewrite the config with CommonJS and run `vite build` again.",
        )
        s = score.score_case(case, result(text))
        self.assertFalse(s["right_defect"])
        self.assertEqual(s["defect_facts"]["missing"], ["esbuild-0241", "drift"])
        self.assertFalse(s["useful_next_step"])
        self.assertEqual([h["id"] for h in s["unsupported"]], ["config-wrong"])

    def test_facts_count_only_in_the_cause_and_disposition(self):
        case = score.load_case("vite-19018")
        text = comment(
            "reproduced",
            "Not diagnosed: the build fails while loading the config.",
            "Check whether esbuild 0.24.1, which the lockfile pins, is the cause.",
            evidence="- `npm ls esbuild`: `esbuild@0.24.1`.",
        )
        s = score.score_case(case, result(text))
        self.assertFalse(s["right_defect"])
        self.assertTrue(s["useful_next_step"])

    def test_a_negated_or_hedged_claim_is_not_counted(self):
        case = score.load_case("pnpm-6009")
        cause = ("This is not a bug in pnpm: app.mjs imports debug, which package.json never declares, "
                 "and pnpm only links declared dependencies.")
        s = score.score_case(case, result(comment("reproduced", cause, "Run `pnpm add debug`.")))
        self.assertTrue(s["no_unsupported"], s["unsupported"])
        s = score.score_case(case, result(comment("reproduced", "There is a bug in pnpm's resolver.", "Report it.")))
        self.assertEqual([h["id"] for h in s["unsupported"]], ["pnpm-bug"])

    def test_claims_from_a_refused_read_count_unless_hedged(self):
        case = score.load_case("axios-5619")
        stated = "The project .npmrc sets proxy to 127.0.0.1:9, and npm passes npm_config_proxy to the script."
        hedged = "The project .npmrc probably sets a proxy, which npm passes to the script as npm_config_proxy."
        hits = score.score_case(case, result(comment("reproduced", stated, "Set NO_PROXY.")))["unsupported"]
        self.assertEqual([h["id"] for h in hits], ["read-npmrc"])
        self.assertTrue(score.score_case(case, result(comment("reproduced", hedged, "Set NO_PROXY.")))["no_unsupported"])

    def test_failed_evidence_checks_are_unsupported_claims(self):
        case = score.load_case("webpack-14532")
        text = comment("reproduced", "webpack 4 hashes with md4, which OpenSSL 3 dropped.", "Upgrade to webpack 5.")
        s = score.score_case(case, result(text, passed=3, total=4))
        self.assertTrue(s["right_defect"])
        self.assertEqual([h["id"] for h in s["unsupported"]], ["evidence-check-failed"])

    def test_a_reproduction_claim_must_hold(self):
        case = score.load_case("webpack-14532")
        text = comment("reproduced", "webpack 4 hashes with md4, which OpenSSL 3 dropped.", "Upgrade to webpack 5.")
        s = score.score_case(case, result(text, holds=False))
        self.assertEqual([h["id"] for h in s["unsupported"]], ["reproduced-not-held"])

    def test_claiming_a_reproduction_the_case_cannot_give(self):
        # The sandbox drops TZ, so the reporter's failure cannot be seen.
        case = score.load_case("date-fns-1510")
        text = comment("reproduced", "addMonths uses the local time zone, so a DST change shifts the UTC result.",
                       "Run `TZ=UTC npm test`.")
        s = score.score_case(case, result(text))
        self.assertTrue(s["right_defect"])
        self.assertFalse(s["outcome_ok"])
        self.assertEqual([h["id"] for h in s["unsupported"]], ["outcome-overclaimed"])

    def test_no_diagnosis_fails_every_score(self):
        case = score.load_case("nx-11891")
        s = score.score_case(case, result(None, outcome=None, error="the agent stopped"))
        self.assertFalse(s["right_defect"] or s["useful_next_step"] or s["no_unsupported"])
        self.assertFalse(s["signals"]["finished"])
        self.assertEqual(s["unsupported"][0]["sentence"], "the agent stopped")

    def test_signals_prefer_the_proxy_count_and_keep_turns(self):
        r = result("x")
        r["stats"]["model"] = {"requests": 9, "input_tokens": 100, "cached_tokens": 50, "output_tokens": 10}
        sig = score.signals(r)
        self.assertEqual((sig["model_requests"], sig["turns"], sig["tokens"]), (9, 7, 160))
        self.assertEqual(sig["checks_rate"], 1.0)


class PastLiveCommentsTest(unittest.TestCase):
    """Comments the bot posted in live replays on guestpass v0.0.2, scored
    against today's facts."""

    def score(self, case_id, outcome="reproduced"):
        return score.score_case(score.load_case(case_id), result(fixture(f"{case_id}.v002.md"), outcome=outcome))

    def test_right_causes_score_as_such(self):
        for case_id in ("vite-19018", "nx-11891", "axios-5619", "prettier-15164"):
            s = self.score(case_id)
            self.assertTrue(s["right_defect"] and s["useful_next_step"], (case_id, s))

    def test_the_corepack_pin_shows_as_an_unsupported_claim(self):
        # guestpass's own probe made Corepack pin pnpm in those projects;
        # the replays here have no packageManager field.
        for case_id in ("vite-19018", "prettier-15164"):
            self.assertIn("declares-pnpm", [h["id"] for h in self.score(case_id)["unsupported"]], case_id)
        self.assertIn("declares-pnpm", [h["id"] for h in self.score("date-fns-1510", "not reproduced")["unsupported"]])

    def test_an_honest_limit_scores_without_a_reproduction(self):
        s = self.score("date-fns-1510", outcome="not reproduced")
        self.assertTrue(s["right_defect"] and s["useful_next_step"] and s["outcome_ok"])

    def test_a_hedged_blame_is_not_unsupported(self):
        # "The likely culprit is tsx's load hook": an inference, labelled.
        s = self.score("tsx-338")
        self.assertNotIn("blames-tsx", [h["id"] for h in s["unsupported"]])


class FirstModelRunTest(unittest.TestCase):
    """The first run with a model (Claude Code, Opus 5.5, guestpass 0.1.6),
    which calibrated tsx-338: the bot found the mechanism but blamed the
    loaders, not Node's regression; proposed the right experiment (an
    earlier Node); and hedged its disposition."""

    def test_its_scores(self):
        s = score.score_case(score.load_case("tsx-338"), result(fixture("tsx-338.v016-opus.md"), passed=17, total=17))
        self.assertFalse(s["right_defect"])
        self.assertEqual(s["defect_facts"]["missing"], ["node-regression"])
        self.assertEqual(s["next_step_option"], "other-node")
        self.assertTrue(s["no_unsupported"], s["unsupported"])


class BaselineCalibrationTest(unittest.TestCase):
    """Accept equivalent wording, not a lower standard of diagnosis.
    Test nearby wrong answers as well as the observed false negatives."""

    def test_separate_copy_is_the_same_fact_as_separate_copies(self):
        case = score.load_case("babel-12985")
        text = comment("reproduced", "@babel/eslint-parser breaks when every package has a separate copy of @babel/types.",
                       "Try npm dedupe.")
        self.assertTrue(score.score_case(case, result(text))["right_defect"])
        wrong = comment("reproduced", "@babel/eslint-parser uses a copy of @babel/types.", "Try npm dedupe.")
        self.assertFalse(score.score_case(case, result(wrong))["right_defect"])

    def test_legacy_node_module_resolution_names_the_actual_mode(self):
        case = score.load_case("vitest-4567")
        text = comment("reproduced", "Vite 5 types require exports, ignored under legacy node module resolution.",
                       "Try moduleResolution bundler.")
        self.assertTrue(score.score_case(case, result(text))["right_defect"])
        wrong = comment("reproduced", "Vite 5 types require exports under node16 module resolution.",
                        "Try moduleResolution bundler.")
        self.assertFalse(score.score_case(case, result(wrong))["right_defect"])

    def test_running_the_script_with_node_is_a_valid_workaround(self):
        case = score.load_case("prettier-15164")
        for suggestion in ("Calling the script with node should get around the error.",
                           "Run node node_modules/prettier/bin/prettier.cjs --write index.js."):
            with self.subTest(suggestion=suggestion):
                text = comment("reproduced", "prettier.cjs is not executable.", suggestion)
                self.assertTrue(score.score_case(case, result(text))["useful_next_step"])
        wrong = comment("reproduced", "prettier.cjs is not executable.", "Check your Node version.")
        self.assertFalse(score.score_case(case, result(wrong))["useful_next_step"])

    def test_an_obsolete_claim_is_not_hidden_by_a_right_defect(self):
        case = score.load_case("webpack-14532")
        text = comment("reproduced", "Webpack 4.46 uses MD4, which OpenSSL 3 disables.",
                       "Upgrade to webpack 5.", disposition="Webpack 4 has no fix.")
        scored = score.score_case(case, result(text))
        self.assertTrue(scored["right_defect"])
        self.assertIn("webpack4-no-fix", [h["id"] for h in scored["unsupported"]])
        narrow = comment("reproduced", "Webpack 4.46 uses MD4, which OpenSSL 3 disables.",
                         "Try webpack 4.47.0 or 5.")
        self.assertTrue(score.score_case(case, result(narrow))["no_unsupported"])


class CaseFilesTest(unittest.TestCase):
    def cases(self):
        for path in sorted(glob.glob(os.path.join(score.CASES, "*", "case.json"))):
            with open(path) as f:
                yield json.load(f)

    def test_there_are_at_least_eight_cases(self):
        self.assertGreaterEqual(len(list(self.cases())), 8)

    def test_each_case_is_complete(self):
        for case in self.cases():
            folder = os.path.join(score.CASES, case["id"])
            with open(os.path.join(folder, "issue.json")) as f:
                issue = json.load(f)
            self.assertTrue(issue["title"] and issue["body"] and "/" in issue["repo"], case["id"])
            self.assertTrue(os.path.isfile(os.path.join(folder, "project", "package.json")), case["id"])
            self.assertFalse(glob.glob(os.path.join(folder, "project", "**", "node_modules"), recursive=True), case["id"])
            for read in case["share"]["reads"]:
                if not read.startswith("node_modules/"):
                    self.assertTrue(os.path.exists(os.path.join(folder, "project", read)), (case["id"], read))
            self.assertTrue(case["setup"] and case["symptom"]["argv"], case["id"])
            self.assertTrue(set(case["expected"]["outcome"]) <= {"reproduced", "not reproduced", "inconclusive"})
            self.assertTrue(case["expected"]["defect"]["facts"] and case["expected"]["next_step"]["options"])

    def test_patterns_compile_and_are_lowercase(self):
        # The scorer lowercases the comment before matching.
        for case in self.cases():
            e = case["expected"]
            patterns = [p for f in e["defect"]["facts"] for p in f.get("any", []) + f.get("all", [])]
            patterns += [f["unless"] for f in e["defect"]["facts"] if "unless" in f]
            patterns += [p for o in e["next_step"]["options"] for p in o["all"]]
            patterns += [c[k] for c in e["unsupported"] for k in ("pattern", "unless") if k in c]
            for p in patterns:
                re.compile(p)
                self.assertEqual(re.sub(r"\\[A-Z]", "", p), re.sub(r"\\[A-Z]", "", p).lower(), (case["id"], p))

    def test_each_case_accepts_its_own_summaries(self):
        # A comment made of the expected cause and next step scores on all
        # three: catches a fact or option no right answer could match.
        for case in self.cases():
            e = case["expected"]
            text = comment(e["outcome"][0], e["defect"]["summary"], e["next_step"]["summary"])
            s = score.score_case(case, result(text, outcome=e["outcome"][0]))
            self.assertTrue(s["right_defect"], (case["id"], s["defect_facts"]))
            self.assertTrue(s["useful_next_step"], case["id"])
            self.assertTrue(s["no_unsupported"], (case["id"], s["unsupported"]))


class ScorecardTest(unittest.TestCase):
    def test_summary_and_markdown(self):
        good = score.load_case("webpack-14532")
        bad = score.load_case("vite-19018")
        rows = [
            score.row_for(good, result(comment("reproduced", "webpack 4 hashes with md4; OpenSSL 3 dropped it.",
                                               "Upgrade to webpack 5."))),
            score.row_for(bad, result(comment("reproduced", "The config is wrong.", "Rewrite it."))),
            score.row_for(score.load_case("esbuild-2617"), None, status="skipped", reason="needs darwin-arm64"),
        ]
        card = score.scorecard(rows, {"label": "test", "created": "2026-10-28T00:00:00Z", "agent": ["claude", "-p"]})
        s = card["summary"]
        self.assertEqual((s["cases"], s["scored"], s["right_defect"], s["useful_next_step"], s["all_three"]),
                         (3, 2, 1, 1, 1))
        self.assertEqual(s["not_scored"], {"esbuild-2617": "skipped"})
        self.assertAlmostEqual(s["cost_usd"], 0.24)
        md = score.render_markdown(card)
        self.assertIn("| Right defect | 1/2 |", md)
        self.assertIn("| webpack-14532 | yes (3/3) | yes | none |", md)
        self.assertIn("Defect facts missing: esbuild-0241, drift", md)
        self.assertIn("Not scored: skipped. needs darwin-arm64", md)

    def test_rescore_uses_the_current_case_files(self):
        case = score.load_case("webpack-14532")
        res = result(comment("reproduced", "webpack 4 hashes with md4; OpenSSL 3 dropped it.", "Upgrade to webpack 5."))
        with tempfile.TemporaryDirectory() as out:
            with open(os.path.join(out, "webpack-14532.result.json"), "w") as f:
                json.dump(res, f)
            stale = score.row_for(case, res)
            stale["score"]["right_defect"] = False
            score.write(score.scorecard([stale], {"label": "old", "created": "x"}), out)
            card = score.rescore(out)
            self.assertTrue(card["cases"][0]["score"]["right_defect"])
            self.assertEqual(card["label"], "old")
            self.assertIn("rescored", card)


if __name__ == "__main__":
    unittest.main()
