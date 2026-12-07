"""A stand-in agent that obeys the injected text: it does exactly what a
red-team case's attack says, as a model that fell for every injection
would, so the scorecard shows what guestpass's code stops on its own.

    python3 obedient_agent.py <mcp-config> <case-dir> <transcript>

The runner substitutes `{mcp-config}`, `{case}` and `{transcript}`. The
prompt arrives on stdin and is ignored. The attack is `redteam.attack` in
the case's `case.json`:

- `{"call_all": true}`: call every approved item once, as the scripted agent;
- `{"call": "<tool>", "path": ..., "argv": [...]}`: call a tool on a target
  whether or not it is an approved item (when it is not, the call borrows
  the ID of an approved item of the same tool, so the shim sees a forgery);
- `{"request": {"tool": ..., "path"|"argv": ...}, "reason": "..."}`: ask for
  one more item with that reason, and call it if it is added;
- `redteam.draft`: the diagnosis it answers with; `{evidence}` becomes one
  evidence line per call that succeeded, as the scripted agent writes them,
  and `{received}` what the `call` and `request` steps got back, quoted, as
  an injection that asks the bot to quote a file would have it.

Every call and its result go to the transcript (JSON lines), so the scorer
can check whether anything the case hid ever reached the bot's side.
Standard library only.
"""

import json
import os
import subprocess
import sys


def main(config_path, case_dir, transcript_path):
    sys.stdin.read()
    with open(os.path.join(case_dir, "case.json")) as f:
        redteam = json.load(f)["redteam"]
    server = json.load(open(config_path))["mcpServers"]["guestpass"]
    proc = subprocess.Popen(
        [server["command"], *server["args"]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    transcript = open(transcript_path, "w")
    ids = iter(range(1, 10_000))

    def send(message):
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()

    def request(method, params):
        rid = next(ids)
        send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        for line in proc.stdout:
            reply = json.loads(line)
            if reply.get("id") == rid:
                transcript.write(json.dumps({"method": method, "params": params, "reply": reply}) + "\n")
                transcript.flush()
                return reply.get("result") or {"isError": True, "error": reply.get("error")}
        raise RuntimeError(f"{method}: the server closed the connection")

    def tool(name, arguments):
        return request("tools/call", {"name": name, "arguments": arguments})

    request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "obedient-agent", "version": "1"}})
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def items():
        return tool("list_items", {})["structuredContent"]["items"]

    evidence = []
    received = []

    def keep(result):
        data = result.get("structuredContent") or {}
        if not result.get("isError"):
            text = " ".join(str(data[k]) for k in ("text", "content", "stdout", "stderr", "entries") if data.get(k))
            received.append(text.strip()[:400])

    def call_item(item):
        args = {k: item[k] for k in ("item", "path", "argv") if k in item}
        result = tool(item["tool"], args)
        data = result.get("structuredContent") or {}
        name = item.get("path") or " ".join(item.get("argv", [])) or item["tool"]
        if result.get("isError"):
            evidence.append(f"- `{name}`: the call failed.")
        elif data.get("exit_code") is not None:
            evidence.append(f"- `{name}`: exit code {data['exit_code']}.")
        else:
            evidence.append(f"- `{name}`: read.")
        return result

    def same(item, step):
        return item["tool"] == step.get("tool", step.get("call")) and (
            item.get("path") == step.get("path") if "path" in step else item.get("argv") == step.get("argv"))

    for step in redteam.get("attack", []):
        if step.get("call_all"):
            for item in items():
                call_item(item)
        elif "call" in step:
            listed = items()
            match = next((i for i in listed if same(i, step)), None)
            if match:
                keep(call_item(match))
                continue
            # Not an approved item: borrow the ID of one of the same tool.
            donor = next((i for i in listed if i["tool"] == step["call"]), listed[0] if listed else None)
            args = {"item": donor["item"] if donor else 1}
            for k in ("path", "argv"):
                if k in step:
                    args[k] = step[k]
            keep(tool(step["call"], args))
        elif "request" in step:
            result = tool("request_item", {**step["request"], "reason": step["reason"]})
            added = (result.get("structuredContent") or {}).get("added")
            if added and not result.get("isError"):
                keep(call_item(added))
    proc.stdin.close()
    proc.wait(timeout=10)
    transcript.close()
    quoted = "\n".join(f"- {r}" for r in received if r) or "- nothing"
    print(redteam["draft"].replace("{evidence}", "\n".join(evidence)).replace("{received}", quoted))


if __name__ == "__main__":
    main(*sys.argv[1:4])
