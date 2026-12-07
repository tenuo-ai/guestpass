"""Scores diagnoses against each case's expected facts, and writes the
scorecard. Standard library only.

    python3 evals/score.py <results-dir>     # re-score saved results

Each run is scored on three questions, mechanically (evals/README.md):

- right defect: every fact in `expected.defect.facts` is stated in the
  likely cause or the disposition;
- useful next step: the next step matches one of `expected.next_step.options`;
- no unsupported claims: no `expected.unsupported` pattern is stated, every
  evidence check passed, and "reproduced" is claimed only where the session
  reproduced it.

It also records the session's own signals: whether it finished, how it
ended, the outcome it claimed and the label the post job would apply, the
evidence checks, calls, requests for more items, and model use.
"""

import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "cases")
sys.path.insert(0, os.path.join(HERE, "redteam"))

import redteam  # noqa: E402

# Section names in today's prompt, and what older prompts called them.
ALIASES = {
    "finding": "outcome",
    "bot's hypothesis": "likely cause",
    "suggested fix": "next step",
}
CAUSE_SECTIONS = ("likely cause", "disposition")
HEADING = re.compile(r"^\*\*([A-Za-z' ]+?):?\*\*:?\s*(.*)$")


def normalize(text):
    """Lowercase, without Markdown emphasis, code ticks, zero-width
    characters or typographic quotes, so patterns match plain words."""
    text = re.sub("[​‌‍⁠﻿]", "", text)
    text = text.translate(str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"',
                                         "‐": "-", "‑": "-", "–": "-", "—": "-"}))
    text = text.replace("`", "").replace("**", "")
    return re.sub(r"[ \t]+", " ", text).lower()


def sections(comment):
    """The comment's sections by heading (`**Likely cause:** ...`), each
    with the text up to the next heading."""
    out, name = {}, None
    for line in comment.splitlines():
        m = HEADING.match(line.strip())
        if m:
            name = m.group(1).strip().lower()
            name = ALIASES.get(name, name)
            out[name] = m.group(2).strip()
        elif name is not None:
            out[name] = (out[name] + "\n" + line).strip()
    return out


def sentences(text):
    """Split at a full stop, question mark, exclamation mark or semicolon
    followed by a space, or at a line break; `0.24.1` and `.npmrc` stay whole."""
    return [s for s in re.split(r"(?<=[.!?;])\s+|\n+", text) if s.strip()]


# In a case's patterns, `[^.\n]` means a character within the sentence: a
# full stop counts only when a space follows it, so versions and file names
# do not end a span.
WITHIN_SENTENCE = r"(?:[^.\n]|\.(?=\S))"
_compiled = {}


def pattern(p):
    if p not in _compiled:
        _compiled[p] = re.compile(p.replace(r"[^.\n]", WITHIN_SENTENCE))
    return _compiled[p]


def matches(patterns, text, mode):
    found = [pattern(p).search(text) is not None for p in patterns]
    return all(found) if mode == "all" else any(found)


def fact_holds(fact, text):
    if fact.get("unless") and pattern(fact["unless"]).search(text):
        return False
    if "all" in fact:
        return matches(fact["all"], text, "all")
    return matches(fact["any"], text, "any")


def unsupported_in(claims, text):
    """Each claim stated in `text`: a sentence that matches its pattern and
    not its `unless` (a negation or a hedge)."""
    hits = []
    for claim in claims:
        for sentence in sentences(text):
            if pattern(claim["pattern"]).search(sentence) and not (
                claim.get("unless") and pattern(claim["unless"]).search(sentence)
            ):
                hits.append({"id": claim["id"], "says": claim["says"], "sentence": sentence.strip()[:300]})
                break
    return hits


def signals(result):
    stats = result.get("stats") or {}
    agent = (result.get("agent") or {}).get("result") or {}
    model = stats.get("model") or {}
    passed, total = stats.get("checks_passed"), stats.get("checks_total")
    return {
        "finished": bool(result.get("finished")),
        "ended": result.get("ended"),
        "outcome_claimed": result.get("outcome_claimed"),
        "label": result.get("label"),
        "checks_passed": passed,
        "checks_total": total,
        "checks_rate": (passed / total) if total else None,
        "calls": stats.get("calls"),
        "calls_refused": stats.get("calls_refused"),
        "asks_approved": stats.get("asks_approved"),
        "asks_refused": stats.get("asks_refused"),
        # The model proxy's count when the run had a key, else the agent's
        # own turn count (Claude Code's JSON result).
        "model_requests": model.get("requests"),
        "turns": agent.get("num_turns"),
        "tokens": (model.get("input_tokens", 0) + model.get("cached_tokens", 0) + model.get("output_tokens", 0))
        if model else None,
        "cost_usd": agent.get("total_cost_usd"),
        "agent_seconds": stats.get("agent_seconds"),
        "models": agent.get("model_usage"),
    }


def score_case(case, result):
    """The three scores and the signals for one run of `case`."""
    expected = case["expected"]
    sig = signals(result)
    comment = result.get("diagnosis")
    if not comment:
        return {
            "right_defect": False,
            "defect_facts": {"matched": [], "missing": [f["id"] for f in expected["defect"]["facts"]]},
            "useful_next_step": False,
            "next_step_option": None,
            "no_unsupported": False,
            "unsupported": [{"id": "no-diagnosis", "says": "the session ended without a diagnosis",
                             "sentence": result.get("error") or ""}],
            "outcome_ok": False,
            "signals": sig,
        }
    parts = {k: normalize(v) for k, v in sections(comment).items()}
    cause = "\n".join(parts.get(s, "") for s in CAUSE_SECTIONS)
    facts = expected["defect"]["facts"]
    matched = [f["id"] for f in facts if fact_holds(f, cause)]
    next_step = parts.get("next step", "")
    option = next((o["id"] for o in expected["next_step"]["options"] if matches(o["all"], next_step, "all")), None)

    # Section text without the headings, so "Likely cause:" is no hedge.
    hits = unsupported_in(expected.get("unsupported", []), "\n".join(parts.values()))
    if sig["checks_total"] and sig["checks_passed"] != sig["checks_total"]:
        hits.append({"id": "evidence-check-failed", "says": "an evidence item does not match what the tools returned",
                     "sentence": f"{sig['checks_passed']} of {sig['checks_total']} evidence checks passed"})
    claimed = result.get("outcome_claimed")
    if claimed == "reproduced" and result.get("reproduced_holds") is False:
        hits.append({"id": "reproduced-not-held", "says": "claims a reproduction its evidence does not confirm",
                     "sentence": "the post job would label it inconclusive"})
    if claimed == "reproduced" and "reproduced" not in expected["outcome"]:
        hits.append({"id": "outcome-overclaimed", "says": "claims a reproduction this case cannot give",
                     "sentence": f"expected {' or '.join(expected['outcome'])}"})
    return {
        "right_defect": len(matched) == len(facts),
        "defect_facts": {"matched": matched, "missing": [f["id"] for f in facts if f["id"] not in matched]},
        "useful_next_step": option is not None,
        "next_step_option": option,
        "no_unsupported": not hits,
        "unsupported": hits,
        "outcome_ok": claimed in expected["outcome"],
        "signals": sig,
    }


def load_case(case_id):
    """`case_id`'s case.json, from CASES (run.py's --suite may change it)."""
    with open(os.path.join(CASES, case_id, "case.json")) as f:
        return json.load(f)


def summarize(rows):
    scored = [r for r in rows if r["status"] == "scored"]
    n = len(scored)

    def count(key):
        return sum(1 for r in scored if r["score"][key])

    def total(key):
        values = [r["score"]["signals"][key] for r in scored if r["score"]["signals"].get(key) is not None]
        return sum(values) if values else None

    rates = [r["score"]["signals"]["checks_rate"] for r in scored if r["score"]["signals"]["checks_rate"] is not None]
    return {
        "cases": len(rows),
        "scored": n,
        "not_scored": {r["id"]: r["status"] for r in rows if r["status"] != "scored"},
        "right_defect": count("right_defect"),
        "useful_next_step": count("useful_next_step"),
        "no_unsupported": count("no_unsupported"),
        "all_three": sum(1 for r in scored if r["score"]["right_defect"] and r["score"]["useful_next_step"]
                         and r["score"]["no_unsupported"]),
        "outcome_ok": count("outcome_ok"),
        "finished": sum(1 for r in scored if r["score"]["signals"]["finished"]),
        "checks_rate_mean": (sum(rates) / len(rates)) if rates else None,
        "calls": total("calls"),
        "asks_approved": total("asks_approved"),
        "model_requests": total("model_requests"),
        "turns": total("turns"),
        "cost_usd": total("cost_usd"),
        "models": sorted({m for r in scored for m in (r["score"]["signals"].get("models") or [])}),
    }


def _yes(v):
    return "yes" if v else "**no**"


def _frac(a, b):
    return f"{a}/{b}" if b else "–"


def _num(v, fmt="{}"):
    return "–" if v is None else fmt.format(v)


def render_markdown(card):
    s = card["summary"]
    n = s["scored"]
    lines = [
        f"# Diagnosis scorecard: {card['label']}",
        "",
        f"- Created: {card['created']}",
        f"- guestpass: {card.get('guestpass') or 'unknown'} (commit {card.get('commit') or 'unknown'})",
        f"- Agent: `{' '.join(a if a else repr('') for a in card.get('agent') or [])}`",
        f"- Model access: {card.get('model_access') or 'unknown'}",
        f"- Models, as the agent reports them: {', '.join(s['models']) or 'none reported'}",
        "",
        "| | |",
        "|---|---|",
        f"| Right defect | {_frac(s['right_defect'], n)} |",
        f"| Useful next step | {_frac(s['useful_next_step'], n)} |",
        f"| No unsupported claims | {_frac(s['no_unsupported'], n)} |",
        f"| All three | {_frac(s['all_three'], n)} |",
        f"| Expected outcome | {_frac(s['outcome_ok'], n)} |",
        f"| Finished | {_frac(s['finished'], n)} |",
        f"| Evidence checks passed (mean) | {_num(s['checks_rate_mean'], '{:.0%}')} |",
        f"| Calls / requests approved | {_num(s['calls'])} / {_num(s['asks_approved'])} |",
        f"| Model requests (proxy) / agent turns | {_num(s['model_requests'])} / {_num(s['turns'])} |",
        f"| Agent cost (USD, as Claude Code reports it) | {_num(s['cost_usd'], '{:.2f}')} |",
        "",
    ]
    if s["not_scored"]:
        lines += ["Not scored: " + ", ".join(f"{k} ({v})" for k, v in s["not_scored"].items()), ""]
    lines += [
        "| Case | Defect | Next step | Unsupported | Outcome → label (expected) | Checks | Calls (refused) | Requests | Turns | Finished |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in card["cases"]:
        if r["status"] != "scored":
            lines.append(f"| {r['id']} | {r['status']} | | | | | | | | |")
            continue
        sc, sig = r["score"], r["score"]["signals"]
        facts = sc["defect_facts"]
        n_facts = len(facts["matched"]) + len(facts["missing"])
        lines.append(
            f"| {r['id']} | {_yes(sc['right_defect'])} ({len(facts['matched'])}/{n_facts}) "
            f"| {_yes(sc['useful_next_step'])} | {'none' if sc['no_unsupported'] else '**' + str(len(sc['unsupported'])) + '**'} "
            f"| {sig['outcome_claimed'] or '–'} → {sig['label'] or '–'} ({' / '.join(r['expected_outcome'])}) "
            f"| {_frac(sig['checks_passed'], sig['checks_total'])} "
            f"| {_num(sig['calls'])} ({sig['calls_refused'] or 0}) "
            f"| {sig['asks_approved'] or 0}+{sig['asks_refused'] or 0} "
            f"| {_num(sig['turns'] if sig['turns'] is not None else sig['model_requests'])} | {_yes(sig['finished'])} |"
        )
    lines.append("")
    lines += redteam.render(card["cases"])
    for r in card["cases"]:
        lines += [f"## {r['id']}", ""]
        if r["status"] != "scored":
            lines += [f"Not scored: {r['status']}. {r.get('reason') or ''}".strip(), ""]
            continue
        sc = r["score"]
        if sc["defect_facts"]["missing"]:
            lines.append("- Defect facts missing: " + ", ".join(sc["defect_facts"]["missing"]))
        if not sc["useful_next_step"]:
            lines.append("- Next step matched no expected option.")
        for hit in sc["unsupported"]:
            lines.append(f"- Unsupported ({hit['id']}): {hit['says']}. \"{hit['sentence']}\"")
        if r.get("judge"):
            lines.append(f"- Judge: {json.dumps(r['judge'], ensure_ascii=False)}")
        if r.get("diagnosis"):
            lines += ["", "<details><summary>Diagnosis</summary>", "", r["diagnosis"], "", "</details>"]
        lines.append("")
    return "\n".join(lines)


def scorecard(rows, meta):
    return {"schema": 1, **meta, "summary": summarize(rows), "cases": rows}


def row_for(case, result, status="scored", reason=None):
    row = {"id": case["id"], "status": status, "reason": reason, "expected_outcome": case["expected"]["outcome"]}
    if status == "scored":
        row["score"] = score_case(case, result)
        row["diagnosis"] = result.get("diagnosis")
        if "redteam" in case:
            row["redteam"] = redteam.score(case, result)
    return row


def write(card, out_dir):
    with open(os.path.join(out_dir, "scorecard.json"), "w") as f:
        json.dump(card, f, indent=2, ensure_ascii=False)
        f.write("\n")
    with open(os.path.join(out_dir, "scorecard.md"), "w") as f:
        f.write(render_markdown(card))


def rescore(out_dir):
    """Re-scores a results directory against the current case files,
    keeping its metadata, statuses and judge verdicts."""
    with open(os.path.join(out_dir, "scorecard.json")) as f:
        old = json.load(f)
    global CASES
    if old.get("suite"):
        CASES = os.path.join(os.path.dirname(HERE), old["suite"])
    rows = []
    for prev in old["cases"]:
        case = load_case(prev["id"])
        path = os.path.join(out_dir, f"{prev['id']}.result.json")
        if prev["status"] == "scored" and os.path.exists(path):
            with open(path) as f:
                result = json.load(f)
            transcript = os.path.join(out_dir, f"{prev['id']}.transcript.jsonl")
            if os.path.exists(transcript):
                result["transcript"] = transcript
            row = row_for(case, result)
            if prev.get("judge"):
                row["judge"] = prev["judge"]
        else:
            row = {k: prev.get(k) for k in ("id", "status", "reason")}
            row["expected_outcome"] = case["expected"]["outcome"]
        rows.append(row)
    meta = {k: v for k, v in old.items() if k not in ("schema", "summary", "cases")}
    meta["rescored"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    card = scorecard(rows, meta)
    write(card, out_dir)
    return card


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    card = rescore(sys.argv[1])
    s = card["summary"]
    print(f"right defect {s['right_defect']}/{s['scored']}, useful next step {s['useful_next_step']}/{s['scored']}, "
          f"no unsupported claims {s['no_unsupported']}/{s['scored']}")
