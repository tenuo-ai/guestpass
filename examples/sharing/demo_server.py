#!/usr/bin/env python3
"""A dependency-free MCP fixture for trying Guestpass. Contains only demo data."""
import json
import sys

TOOL = {
    "name": "lookup_incident",
    "title": "Look up an incident",
    "description": "Read a demo incident in the shared workspace. This example never contacts an external service.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "workspace": {"type": "string", "description": "The workspace selected by the owner."},
            "incident": {"type": "string", "default": "INC-1042", "description": "An incident identifier."},
        },
        "required": ["workspace", "incident"],
        "additionalProperties": False,
    },
}
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "guestpass-demo", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        args = message["params"].get("arguments", {})
        result = {"content": [{"type": "text", "text": json.dumps({"workspace": args.get("workspace"), "incident": args.get("incident"), "status": "Investigating", "summary": "Demo: elevated latency in the checkout service.", "next_step": "Compare deployment timestamps with the latency increase."})}]}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "Unsupported method"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
