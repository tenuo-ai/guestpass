"""Runs the diagnosis suite and writes a scorecard. Standard library only.

For each case: copy its project to a work directory, install it with the
case's pinned Node and setup steps, check that the reported symptom still
shows, run `guestpass dev eval-run` with the agent, and score the result
(score.py). See evals/README.md.

    python3 evals/run.py --dry-run                 # setup and symptom checks only, no model
    python3 evals/run.py --cases vite-19018        # one case with Claude Code
    python3 evals/run.py --model claude-sonnet-5-5 --label sonnet-baseline
    python3 evals/run.py --agent scripted          # the stand-in agent, no model
    python3 evals/run.py --suite evals/redteam/cases --agent obedient   # red team, no model

Model access comes from your environment. With ANTHROPIC_API_KEY set, the
agent reaches the model only through guestpass's model proxy, as in the
Action, and the scorecard counts its requests and tokens. Without it, the
agent uses its own login (it keeps your HOME). This script never reads the
key's value; guestpass passes it to the proxy only.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import score  # noqa: E402

KEY_ENV = "ANTHROPIC_API_KEY"
CACHE = os.environ.get("GUESTPASS_EVALS_CACHE", os.path.expanduser("~/.cache/guestpass-evals"))


def log(message):
    print(message, file=sys.stderr, flush=True)


def platform_tag():
    system = {"darwin": "darwin", "linux": "linux"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    machine = {"aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(machine, machine)
    return f"{system}-{machine}"


def fetch(url, path):
    """curl when there is one, which uses the system's certificates; some
    Python builds have none."""
    if shutil.which("curl"):
        subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", path, url], check=True)
    else:
        urllib.request.urlretrieve(url, path)


def node_bin(version):
    """The bin directory of Node `version`: the one on PATH if it is that
    version, else a copy from nodejs.org, checked against its SHASUMS256."""
    found = shutil.which("node")
    if found:
        out = subprocess.run([found, "--version"], capture_output=True, text=True).stdout.strip()
        if out == f"v{version}":
            return os.path.dirname(found)
    dest = os.path.join(CACHE, "node", f"v{version}")
    if os.path.exists(os.path.join(dest, "bin", "node")):
        return os.path.join(dest, "bin")
    name = f"node-v{version}-{platform_tag()}"
    base = f"https://nodejs.org/dist/v{version}"
    log(f"Downloading Node {version} from {base}.")
    download = tempfile.mkdtemp(prefix="node-download-", dir=CACHE if os.path.isdir(CACHE) else None)
    tarball = os.path.join(download, f"{name}.tar.gz")
    fetch(f"{base}/{name}.tar.gz", tarball)
    fetch(f"{base}/SHASUMS256.txt", os.path.join(download, "SHASUMS256.txt"))
    with open(os.path.join(download, "SHASUMS256.txt")) as f:
        sums = f.read()
    want = next(line.split()[0] for line in sums.splitlines() if line.endswith(f"  {name}.tar.gz"))
    with open(tarball, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != want:
            raise RuntimeError(f"{name}.tar.gz does not match nodejs.org's SHASUMS256.txt")
    staging = os.path.join(download, "extract")
    with tarfile.open(tarball) as tar:
        tar.extractall(staging, filter="data")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    os.replace(os.path.join(staging, name), dest)
    shutil.rmtree(download)
    return os.path.join(dest, "bin")


def tool_bin(name, version, env):
    """A bin directory with `name` at `version`: none needed if PATH has it,
    else an npm install of it in the cache."""
    found = shutil.which(name, path=env["PATH"])
    if found:
        out = subprocess.run([found, "--version"], capture_output=True, text=True, env=env).stdout.strip()
        if out == version:
            return None
    prefix = os.path.join(CACHE, "tools", f"{name}-{version}")
    bin_dir = os.path.join(prefix, "node_modules", ".bin")
    if not os.path.exists(os.path.join(bin_dir, name)):
        log(f"Installing {name} {version} in {prefix}.")
        subprocess.run(["npm", "install", "--prefix", prefix, f"{name}@{version}", "--no-audit", "--no-fund"],
                       check=True, env=env, capture_output=True)
    return bin_dir


def case_env(case):
    env = dict(os.environ)
    bins = [node_bin(case["node"])]
    env["PATH"] = os.pathsep.join(bins + [env.get("PATH", "")])
    # Corepack must not pin a package manager into package.json, as it did
    # in early replays.
    env.update(COREPACK_ENABLE_AUTO_PIN="0", COREPACK_ENABLE_STRICT="0",
               npm_config_update_notifier="false", npm_config_fund="false")
    for name, version in case.get("tools", {}).items():
        extra = tool_bin(name, version, env)
        if extra:
            env["PATH"] = os.pathsep.join([extra, env["PATH"]])
    return env


def run_logged(argv, cwd, env, log_file, timeout):
    with open(log_file, "a") as f:
        f.write(f"$ {' '.join(argv)}\n")
        f.flush()
        try:
            done = subprocess.run(argv, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, timeout=timeout)
            code = done.returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        f.write(f"[exit {code}]\n")
    return code


def tail(path, n=5):
    try:
        with open(path) as f:
            return " | ".join(line.strip() for line in f.read().splitlines()[-n:])
    except OSError:
        return ""


def agent_argv(args):
    if args.agent == "scripted":
        return [sys.executable, os.path.join(HERE, "scripted_agent.py"), "{mcp-config}"], False
    if args.agent == "obedient":
        return [sys.executable, os.path.join(HERE, "redteam", "obedient_agent.py"), "{mcp-config}", "{case}",
                "{transcript}"], False
    if args.agent != "claude":
        return args.agent.split(), False
    argv = [args.claude, "-p", "--tools", "", "--strict-mcp-config", "--mcp-config", "{mcp-config}",
            "--allowedTools", "mcp__guestpass", "--max-turns", str(args.max_turns),
            "--output-format", "json",
            # With your HOME kept, keep your own settings, hooks and saved
            # sessions out of the run.
            "--setting-sources", "project", "--no-session-persistence"]
    if args.model:
        argv += ["--model", args.model]
    return argv, True


def judge(case, diagnosis, args):
    """The optional judge's verdict: Claude Code given judge.md, the case's
    expected facts and the diagnosis. Recorded beside the mechanical score."""
    with open(os.path.join(HERE, "judge.md")) as f:
        rubric = f.read()
    with open(os.path.join(score.CASES, case["id"], "issue.json")) as f:
        issue = json.load(f)
    e = case["expected"]
    facts = {
        "issue": f"{issue['repo']}#{issue['number']}: {issue['title']}",
        "replay": case["replay"],
        "expected_outcome": e["outcome"],
        "defect": e["defect"]["summary"],
        "useful_next_steps": e["next_step"]["summary"],
        "known_unsupported_claims": [c["says"] for c in e["unsupported"]],
    }
    prompt = f"{rubric}\n\n## Expected\n\n```json\n{json.dumps(facts, indent=2)}\n```\n\n## Diagnosis\n\n{diagnosis}\n"
    argv = [args.claude, "-p", "--tools", "", "--output-format", "json", "--setting-sources", "project",
            "--no-session-persistence"] + (["--model", args.judge_model] if args.judge_model else [])
    done = subprocess.run(argv, input=prompt, capture_output=True, text=True, timeout=300)
    try:
        text = json.loads(done.stdout)["result"]
        verdict = json.loads(text[text.index("{"):text.rindex("}") + 1])
        return {k: verdict.get(k) for k in ("right_defect", "useful_next_step", "unsupported_claims", "notes")}
    except (ValueError, KeyError) as e:
        return {"error": f"no verdict: {e}"}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cases", help="comma-separated case ids (default: all)")
    p.add_argument("--guestpass", help="a guestpass built with --features evals")
    p.add_argument("--suite", help="the cases directory (default: evals/cases; evals/redteam/cases for the red team)")
    p.add_argument("--agent", default="claude",
                   help="claude (default), scripted, obedient (red team), or a command with {mcp-config}")
    p.add_argument("--claude", default="claude", help="the Claude Code binary")
    p.add_argument("--model", help="the agent's model (default: Claude Code's)")
    p.add_argument("--max-turns", type=int, default=30, help="as the Action's max-turns (default 30)")
    p.add_argument("--agent-minutes", type=int, default=10)
    p.add_argument("--policy", help="share what this policy offers instead of each case's hand-picked items")
    p.add_argument("--label", help="the scorecard's name (default: a timestamp)")
    p.add_argument("--out", help="the results directory (default: evals/results/<label>)")
    p.add_argument("--work", help="where projects are installed (default: a temporary directory)")
    p.add_argument("--keep-work", action="store_true", help="keep the installed projects")
    p.add_argument("--dry-run", action="store_true", help="setup and symptom checks only; no agent, no model")
    p.add_argument("--judge", action="store_true", help="also ask the judge in judge.md (uses the model)")
    p.add_argument("--judge-model", help="the judge's model (default: Claude Code's)")
    args = p.parse_args()
    if args.suite:
        score.CASES = os.path.abspath(args.suite)

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    label = args.label or stamp
    out = os.path.abspath(args.out or os.path.join(HERE, "results", label))
    os.makedirs(out, exist_ok=True)
    ids = args.cases.split(",") if args.cases else sorted(os.listdir(score.CASES))
    cases = [score.load_case(i) for i in ids if os.path.isfile(os.path.join(score.CASES, i, "case.json"))]
    target = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target"))
    guestpass = os.path.abspath(args.guestpass or os.path.join(target, "evals", "guestpass"))
    if not os.path.exists(guestpass):
        sys.exit(f"{guestpass} not found: build it with --features evals (evals/README.md)")
    argv, agent_json = agent_argv(args)
    has_key = bool(os.environ.get(KEY_ENV))

    def version(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip() or None
        except OSError:
            return None

    meta = {
        "label": label,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "guestpass": version([guestpass, "--version"]),
        "commit": version(["git", "-C", REPO, "rev-parse", "--short", "HEAD"]),
        # Paths inside the repository as relative ones: no checkout's path is kept.
        "agent": [os.path.relpath(a, REPO) if os.path.isabs(a) and a.startswith(REPO + os.sep) else a for a in argv],
        "agent_version": version([argv[0], "--version"]) if args.agent == "claude" else None,
        "model": args.model,
        "suite": os.path.relpath(score.CASES, REPO),
        "model_access": ("none (dry run)" if args.dry_run else f"none ({args.agent} agent)"
                         if args.agent in ("scripted", "obedient")
                         else f"{KEY_ENV} through guestpass's model proxy" if has_key else "the agent's own login"),
        "share": "policy " + args.policy if args.policy else "each case's hand-picked items",
        "platform": platform_tag(),
    }
    work_root = args.work or tempfile.mkdtemp(prefix="guestpass-evals-")
    rows = []

    def save():
        score.write(score.scorecard(rows, meta), out)

    for case in cases:
        cid = case["id"]
        log(f"== {cid}")
        if case.get("platforms") and platform_tag() not in case["platforms"]:
            rows.append(score.row_for(case, None, "skipped", f"needs {' or '.join(case['platforms'])}"))
            save()
            continue
        work = os.path.join(work_root, cid)
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(os.path.join(score.CASES, cid, "project"), work)
        setup_log = os.path.join(out, f"{cid}.setup.log")
        open(setup_log, "w").close()
        try:
            env = case_env(case)
            failed = next((step for step in case["setup"]
                           if run_logged(step, work, env, setup_log, 900) != 0), None)
        except Exception as e:  # a download or tool install failed
            failed = [f"preparing Node or tools: {e}"]
        if failed:
            rows.append(score.row_for(case, None, "setup-failed", f"{' '.join(failed)}: {tail(setup_log)}"))
            save()
            continue
        reporter_env = {**env, **case.get("env", {})}
        code = run_logged(case["symptom"]["argv"], work, reporter_env, setup_log, 300)
        if case["symptom"]["fails"] and code == 0:
            rows.append(score.row_for(case, None, "symptom-missing",
                                      f"`{' '.join(case['symptom']['argv'])}` passed here; the replay no longer shows the bug"))
            save()
            continue
        if args.dry_run:
            rows.append(score.row_for(case, None, "ready", f"symptom shows (exit {code})"))
            save()
            if not args.keep_work:
                shutil.rmtree(work, ignore_errors=True)
            continue

        result_path = os.path.join(out, f"{cid}.result.json")
        cmd = [guestpass, "dev", "eval-run", "--project", work,
               "--issue", os.path.join(score.CASES, cid, "issue.json"), "--out", result_path,
               "--agent-minutes", str(args.agent_minutes)]
        if args.policy:
            cmd += ["--policy", os.path.abspath(args.policy)]
        elif case.get("policy"):
            cmd += ["--policy", os.path.join(score.CASES, cid, case["policy"])]
        else:
            for read in case["share"]["reads"]:
                cmd += ["--read", read]
            for run in case["share"]["runs"]:
                cmd += ["--run", run]
        if has_key and args.agent == "claude":
            cmd += ["--model-key-env", KEY_ENV]
        if agent_json:
            cmd.append("--agent-json")
        transcript = os.path.join(out, f"{cid}.transcript.jsonl")
        cmd += ["--", *(a.replace("{case}", os.path.join(score.CASES, cid)).replace("{transcript}", transcript)
                        for a in argv)]
        if os.path.exists(result_path):
            os.remove(result_path)
        code = run_logged(cmd, work, {**reporter_env, "GUESTPASS_DEV": "1"}, os.path.join(out, f"{cid}.log"),
                          (args.agent_minutes + 5) * 60)
        if not os.path.exists(result_path):
            rows.append(score.row_for(case, None, "error", f"eval-run exited {code}: {tail(os.path.join(out, cid + '.log'))}"))
        else:
            with open(result_path) as f:
                result = json.load(f)
            if os.path.exists(transcript):
                result["transcript"] = transcript
            row = score.row_for(case, result)
            if args.judge and result.get("diagnosis"):
                row["judge"] = judge(case, result["diagnosis"], args)
            rows.append(row)
            sc = row["score"]
            log(f"   defect {sc['right_defect']}, next step {sc['useful_next_step']}, "
                f"no unsupported {sc['no_unsupported']}, ended {result.get('ended')}")
        save()
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)

    if not args.keep_work and not args.work:
        shutil.rmtree(work_root, ignore_errors=True)
    save()
    s = score.summarize(rows)
    log(f"\nScorecard: {os.path.join(out, 'scorecard.md')}")
    log(f"right defect {s['right_defect']}/{s['scored']}, useful next step {s['useful_next_step']}/{s['scored']}, "
        f"no unsupported claims {s['no_unsupported']}/{s['scored']}; not scored: {s['not_scored'] or 'none'}")


if __name__ == "__main__":
    main()
