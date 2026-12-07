"""A stand-in agent: connects to the server named in its MCP config the way
the relay would, reads item 1, and reports what it could see."""

import json
import os
import socket
import sys

server = json.load(open(sys.argv[1]))["mcpServers"]["guestpass"]
sock = socket.socket(socket.AF_UNIX)
sock.connect(server["args"][-1])
stream = sock.makefile("rw")


def send(msg):
    stream.write(json.dumps(msg) + "\n")
    stream.flush()


def recv():
    return json.loads(stream.readline())


send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {},
    "clientInfo": {"name": "fake-agent", "version": "0"}}})
recv()
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
    "name": "read_file", "arguments": {"item": 1, "path": "notes.txt"}}})
result = recv()["result"]
text = "\n".join(c.get("text", "") for c in result["content"])

prompt = sys.stdin.read().strip()
print("**Prompt:** " + prompt)
print()
print("- variables: " + ",".join(sorted(os.environ)))
print("- working directory entries: " + str(len(os.listdir("."))))
print("- home: " + ("fresh" if os.listdir(os.environ["HOME"]) == [] else "used"))
print("- allowed: " + os.environ.get("GUESTPASS_TEST_ALLOWED", "missing"))
print()
print("**File:** " + text.splitlines()[-1])
