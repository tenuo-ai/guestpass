"""Connect outside mount isolation to exercise production peer-UID checks."""
import json
import socket
import sys

endpoints = json.loads(sys.argv[1])
allowed = sys.argv[2] == "allow"
for kind, path in endpoints.items():
    request = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "credential-control", "version": "1"}}}) + "\n").encode() if kind == "mcp" else b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        # A connection error is never accepted as credential-check evidence.
        client.connect(path)
        try:
            client.sendall(request)
            response = client.recv(4096)
        except (ConnectionResetError, BrokenPipeError):
            response = b""
        if allowed:
            assert response, (kind, "allowed UID was rejected")
            if kind == "mcp":
                assert json.loads(response.split(b"\n")[0])["id"] == 1
            else:
                assert b"401" in response, response
        else:
            assert not response, (kind, "wrong UID received protocol response", response)
