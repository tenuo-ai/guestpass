"""Regression comparisons must not hide lost cases or trust stale scores."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import compare


BASELINES = Path(__file__).resolve().parents[1] / "baselines"
REAL = BASELINES / "2026-10-28-claude-code-tsx-338"


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.card = compare.load_run(REAL)

    def test_same_run_is_not_a_quality_certificate(self):
        regressions, improvements, remaining = compare.compare(self.card, self.card)
        self.assertEqual(regressions, [])
        self.assertEqual(improvements, [])
        self.assertIn("tsx-338: right_defect", remaining)

    def test_reports_a_regression_and_an_improvement_separately(self):
        candidate = deepcopy(self.card)
        candidate["cases"][0]["score"]["right_defect"] = True
        candidate["cases"][0]["score"]["no_unsupported"] = False
        regressions, improvements, _ = compare.compare(self.card, candidate)
        self.assertEqual(regressions, ["tsx-338: no_unsupported"])
        self.assertEqual(improvements, ["tsx-338: right_defect"])

    def test_finished_is_also_gated(self):
        candidate = deepcopy(self.card)
        candidate["cases"][0]["score"]["signals"]["finished"] = False
        self.assertIn("tsx-338: finished", compare.compare(self.card, candidate)[0])

    def test_cases_cannot_be_silently_dropped(self):
        candidate = deepcopy(self.card)
        candidate["cases"] = []
        with self.assertRaisesRegex(ValueError, "case sets differ"):
            compare.compare(self.card, candidate)

    def test_conditions_cannot_be_silently_changed(self):
        for key in compare.CONDITIONS:
            candidate = deepcopy(self.card)
            candidate[key] = "different"
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                compare.compare(self.card, candidate)

    def test_re_scores_without_writing_and_rejects_incomplete_runs(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            card = deepcopy(self.card)
            card["cases"][0]["score"]["right_defect"] = True
            card["summary"]["right_defect"] = 999
            path = directory / "scorecard.json"
            path.write_text(json.dumps(card))
            result = directory / "tsx-338.result.json"
            result.write_bytes((REAL / result.name).read_bytes())
            original = path.read_bytes()
            self.assertFalse(compare.load_run(directory)["cases"][0]["score"]["right_defect"])
            self.assertEqual(path.read_bytes(), original)
            for status in ("setup-failed", "skipped"):
                card["cases"][0]["status"] = status
                path.write_text(json.dumps(card))
                with self.assertRaisesRegex(ValueError, "was not scored"):
                    compare.load_run(directory)
            card["cases"][0]["status"] = "scored"
            card["cases"].append(deepcopy(card["cases"][0]))
            path.write_text(json.dumps(card))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                compare.load_run(directory)

    def test_cli_success_and_invalid_input_exit_codes(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(compare.main([str(REAL), str(REAL)]), 0)
            self.assertEqual(compare.main([str(REAL), str(REAL / "missing")]), 2)
        self.assertIn("not a quality threshold", out.getvalue())
        self.assertIn("Cannot compare", err.getvalue())

    def test_cli_regression_exit_code(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "scorecard.json").write_bytes((REAL / "scorecard.json").read_bytes())
            raw = json.loads((REAL / "tsx-338.result.json").read_text())
            raw["diagnosis"] = None
            raw["finished"] = False
            (directory / "tsx-338.result.json").write_text(json.dumps(raw))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(compare.main([str(REAL), str(directory)]), 1)
            self.assertIn("FAIL: per-case regression", out.getvalue())

    def test_all_scripted_cases_remain_comparable(self):
        card = compare.load_run(BASELINES / "2026-10-28-scripted-floor")
        self.assertEqual(len(card["cases"]), 14)
        self.assertEqual(compare.compare(card, card)[0], [])

    def test_real_cli_exit_codes_and_read_only_artifacts(self):
        script = Path(compare.__file__).resolve()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            card_path = directory / "scorecard.json"
            result_path = directory / "tsx-338.result.json"
            card_path.write_bytes((REAL / card_path.name).read_bytes())
            result_path.write_bytes((REAL / result_path.name).read_bytes())

            def invoke():
                before = {p.name: p.read_bytes() for p in directory.iterdir()}
                completed = subprocess.run(
                    [sys.executable, str(script), str(REAL), str(directory)],
                    capture_output=True, text=True, timeout=10, cwd=temporary,
                )
                self.assertEqual(before, {p.name: p.read_bytes() for p in directory.iterdir()})
                self.assertNotIn("Traceback", completed.stderr)
                return completed

            completed = invoke()
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("not a quality threshold", completed.stdout)
            raw = json.loads(result_path.read_text())
            raw["diagnosis"] = None
            raw["finished"] = False
            result_path.write_text(json.dumps(raw))
            completed = invoke()
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertIn("tsx-338: no_unsupported", completed.stdout)
            for contents in ("{", json.dumps({**self.card, "cases": []})):
                card_path.write_text(contents)
                completed = invoke()
                self.assertEqual(completed.returncode, 2)
                self.assertIn("Cannot compare", completed.stderr)

    def test_missing_raw_result_is_not_a_comparison_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "scorecard.json").write_bytes((REAL / "scorecard.json").read_bytes())
            with redirect_stderr(io.StringIO()):
                self.assertEqual(compare.main([str(REAL), str(directory)]), 2)


if __name__ == "__main__":
    unittest.main()
