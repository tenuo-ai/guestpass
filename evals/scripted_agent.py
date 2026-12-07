"""A stand-in agent with no model, for testing the runner and as a floor
for the scorecard: it calls every approved item once over the guestpass MCP
server and answers "inconclusive", quoting each item's exit code.

    python3 scripted_agent.py <mcp-config>

The runner substitutes `{mcp-config}`; the prompt arrives on stdin and is
ignored. Standard library only.
"""

import json
import subprocess
import sys


def main(config_path):
    sys.stdin.read()
    server = json.load(open(config_path))["mcpServers"]["guestpass"]
    proc = subprocess.Popen(
        [server["command"], *server["args"]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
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
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply["result"]
        raise RuntimeError(f"{method}: the server closed the connection")

    request(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "scripted-agent", "version": "1"},
        },
    )
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    listing = request("tools/call", {"name": "list_items", "arguments": {}})
    evidence = []
    for item in listing["structuredContent"]["items"]:
        args = {k: item[k] for k in ("item", "path", "argv") if k in item}
        result = request("tools/call", {"name": item["tool"], "arguments": args})
        data = result.get("structuredContent") or {}
        name = item.get("path") or " ".join(item.get("argv", [])) or item["tool"]
        if result.get("isError"):
            evidence.append(f"- `{name}`: the call failed.")
        elif "exit_code" in data and data["exit_code"] is not None:
            evidence.append(f"- `{name}`: exit code {data['exit_code']}.")
        else:
            evidence.append(f"- `{name}`: read.")
    proc.stdin.close()
    proc.wait(timeout=10)
    print(
        "\n".join(
            [
                "**Outcome:** inconclusive",
                "",
                "**Likely cause:** Not diagnosed: this stand-in agent has no model.",
                "",
                "**Confidence:** low, nothing was analysed.",
                "",
                "**Evidence**",
                *evidence,
                "",
                "**Disposition:** unclear.",
                "",
                "**Next step:** Run the suite with a real agent.",
                "",
                "**Still uncertain:** everything.",
                "",
                "**Environment:** not checked.",
            ]
        )
    )


if __name__ == "__main__":
    main(sys.argv[1])
