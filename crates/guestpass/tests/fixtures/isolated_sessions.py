"""Real isolated agent exercising its MCP and model services and a peer's paths."""
import json
import os
import socket
import sys
import time
from pathlib import Path

control = Path(os.environ["CONTROL"])
config = json.load(open(sys.argv[1]))["mcpServers"]["guestpass"]
own_mcp = config["args"][-1]
own_model = os.environ["MODEL_SOCKET"]

def read_note():
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(own_mcp)
        with s.makefile("rw") as f:
            def call(msg):
                f.write(json.dumps(msg) + "\n")
                f.flush()
                return json.loads(f.readline())
            call({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
                "protocolVersion":"2025-06-18", "capabilities":{}, "clientInfo":{"name":"isolation-test","version":"1"}}})
            f.write(json.dumps({"jsonrpc":"2.0", "method":"notifications/initialized"}) + "\n")
            f.flush()
            result = call({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{
                "name":"read_file", "arguments":{"item":1,"path":"notes.txt"}}})
            assert os.environ["EXPECTED"] in json.dumps(result), result

def model():
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(own_model)
        s.sendall(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        assert b"401" in s.recv(4096), "own proxy did not answer"

def wait(name):
    deadline = time.monotonic() + 60
    while not (control/name).exists():
        if time.monotonic() > deadline:
            raise RuntimeError("timed out waiting for " + name)
        time.sleep(.02)

def publish(name, value):
    temp = control/(name + ".tmp")
    temp.write_text(json.dumps(value))
    temp.rename(control/name)

read_note()
model()
private = Path("/tmp/guestpass-session-private-marker")
assert not private.exists(), "another session's /tmp is visible"
private.write_text(os.environ["EXPECTED"])
publish("ready.json", {"mcp":own_mcp, "model":own_model})
wait("other.json")
other = json.loads((control/"other.json").read_text())
for endpoint in other.values():
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        try:
            s.connect(endpoint)
        except (FileNotFoundError, PermissionError, ConnectionRefusedError):
            continue
        raise AssertionError("cross-session socket is reachable: " + endpoint)
publish("checked.json", {})
wait("finish")
read_note()
model()
print(os.environ["EXPECTED"] + " remained isolated and usable")
