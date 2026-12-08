import os
import socket
import sys

port, denied_port, unix_path, blocked_path, secret_file = sys.argv[1:]
secret = os.environ["PGPASSWORD"]
assert not secret.endswith("\n")
assert "UNGRANTED_PASSWORD" not in os.environ
with socket.create_connection(("127.0.0.1", int(port)), timeout=2) as conn:
    conn.sendall(secret.encode())
    assert conn.recv(128) == b"authenticated"
with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(2)
    conn.connect(unix_path)
    assert conn.recv(128) == b"unix-connected"
for family, destination in [(socket.AF_INET, ("127.0.0.1", int(denied_port))), (socket.AF_UNIX, blocked_path)]:
    with socket.socket(family) as conn:
        conn.settimeout(2)
        try:
            conn.connect(destination)
        except OSError:
            pass
        else:
            raise AssertionError("ungranted destination reachable")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
    try:
        conn.sendto(b"ungranted UDP", ("127.0.0.1", int(port)))
    except OSError:
        pass
    else:
        raise AssertionError("UDP reachable on granted TCP port")
for path in [secret_file, os.path.join(os.environ["HOME"], ".pgpass"), os.path.join(os.environ["HOME"], ".kube/config")]:
    try:
        open(path).read()
    except OSError:
        pass
    else:
        raise AssertionError("secret source readable")
with open("notes.txt", "w") as out:
    out.write(secret + "\n")
print("authenticated unix-connected denied")
print(secret)
print(secret, file=sys.stderr)
