"""Read-only regression gate for two saved diagnosis runs.

    python3 evals/compare.py <baseline-dir> <candidate-dir>

Re-score both runs against today's case files, in memory. Exit 0 means no
per-case regression, not that the diagnoses are good enough to release.
Exit 1 means a regression; 2 means the runs could not be compared.
"""

import argparse
import json
from pathlib import Path
import re
import sys

import score


METRICS = ("right_defect", "useful_next_step", "no_unsupported", "outcome_ok", "finished")
CONDITIONS = ("platform", "share", "model_access")


def load_run(directory):
    """Ignore saved scores: both sides must use the same current rubric.
    Never write the baseline or candidate artifacts."""
    directory = Path(directory)
    with (directory / "scorecard.json").open() as f:
        card = json.load(f)
    if card.get("schema") != 1 or not isinstance(card.get("cases"), list):
        raise ValueError(f"{directory}: expected a schema 1 scorecard")
    rows, seen = [], set()
    for row in card["cases"]:
        case_id = row.get("id")
        if not isinstance(case_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", case_id):
            raise ValueError(f"{directory}: invalid case ID")
        if case_id in seen:
            raise ValueError(f"{directory}: duplicate case {case_id}")
        seen.add(case_id)
        if row.get("status") != "scored":
            raise ValueError(f"{directory}: {case_id} was not scored ({row.get('status')})")
        with (directory / f"{case_id}.result.json").open() as f:
            result = json.load(f)
        rows.append(score.row_for(score.load_case(case_id), result))
    if not rows:
        raise ValueError(f"{directory}: no cases to compare")
    meta = {k: v for k, v in card.items() if k not in ("schema", "summary", "cases")}
    return score.scorecard(rows, meta)


def values(row):
    scored = row["score"]
    return {**{key: scored[key] for key in METRICS[:-1]},
            "finished": scored["signals"]["finished"]}


def compare(baseline, candidate):
    """Do not let a gain on one case hide a regression on another."""
    before = {row["id"]: row for row in baseline["cases"]}
    after = {row["id"]: row for row in candidate["cases"]}
    if before.keys() != after.keys():
        missing = ", ".join(sorted(before.keys() - after.keys())) or "none"
        added = ", ".join(sorted(after.keys() - before.keys())) or "none"
        raise ValueError(f"case sets differ; missing from candidate: {missing}; added: {added}")
    for key in CONDITIONS:
        a, b = baseline.get(key), candidate.get(key)
        if not a or not b or a != b:
            raise ValueError(f"{key} differs or is missing: {a!r} -> {b!r}")
    regressions, improvements, remaining = [], [], []
    for case_id in sorted(before):
        old, new = values(before[case_id]), values(after[case_id])
        for key in METRICS:
            if old[key] and not new[key]:
                regressions.append(f"{case_id}: {key}")
            elif not old[key] and new[key]:
                improvements.append(f"{case_id}: {key}")
            if not new[key]:
                remaining.append(f"{case_id}: {key}")
    return regressions, improvements, remaining


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(argv)
    try:
        baseline, candidate = load_run(args.baseline), load_run(args.candidate)
        regressions, improvements, remaining = compare(baseline, candidate)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"Cannot compare: {e}", file=sys.stderr)
        return 2
    print(f"{baseline.get('label')} -> {candidate.get('label')} ({len(candidate['cases'])} cases)")
    print("Both runs re-scored against the current rubric; saved files unchanged.")
    for card in (baseline, candidate):
        s = card["summary"]
        models = ", ".join(s["models"]) or "none reported"
        print(f"  {card.get('label')}: models {models}; agent {card.get('agent_version') or 'unknown'}")
    for key in METRICS:
        print(f"  {key}: {baseline['summary'][key]} -> {candidate['summary'][key]}")
    for title, items in (("Regressions", regressions), ("Improvements", improvements),
                         ("Candidate checks still failing", remaining)):
        print(f"{title}: {len(items)}")
        for item in items:
            print(f"  {item}")
    print("FAIL: per-case regression." if regressions else
          "PASS: no per-case regression. This is not a quality threshold or release approval.")
    print("Model runs are noisy: repeat comparisons and inspect diagnoses before shipping.")
    return 1 if regressions else 0


if __name__ == "__main__":
    sys.exit(main())
