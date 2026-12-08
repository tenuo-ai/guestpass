"""Real database fixture. All credentials used here are public test constants."""
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time

binary = sys.argv[1]
fixture = Path(os.environ["GUESTPASS_TEST_PG_FIXTURE"])
port = os.environ["GUESTPASS_TEST_PG_PORT"]
container = os.environ["GUESTPASS_TEST_PG_CONTAINER"]
public_fixture_value = "PublicPostgresFixtureValue9382"
processes = []
# Row one changes the next statement's timeout; row two must still be bounded.
timeout_change_sql = "SELECT CASE WHEN n=1 THEN set_config('statement_timeout','0',false) ELSE pg_sleep(20)::text END AS value FROM generate_series(1,2) AS n"
timeout_change_active = "SELECT count(*) FROM pg_stat_activity WHERE application_name='guestpass-postgres' AND state='active' AND wait_event='PgSleep' AND query LIKE '%set_config%'"


def lines(pipe):
    result = queue.Queue()
    def reader():
        for line in pipe:
            result.put(line)
    threading.Thread(target=reader, daemon=True).start()
    return result


def start(args, env=None, cwd=None):
    child = subprocess.Popen([binary, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env, cwd=cwd)
    processes.append(child)
    child.errors = lines(child.stderr)
    child.answers = lines(child.stdout)
    return child


class MCP:
    def __init__(self, child):
        self.child = child
        self.next = 0
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "postgres-integration", "version": "0"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.child.stdin.write(json.dumps(message) + "\n")
        self.child.stdin.flush()

    def request(self, method, params):
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params})
        return self.next

    def receive(self, request_id, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = self.child.answers.get(timeout=min(1, max(.01, deadline-time.monotonic())))
            except queue.Empty:
                if self.child.poll() is not None:
                    raise AssertionError("MCP child exited: " + drain(self.child.errors))
                continue
            assert public_fixture_value not in line, "credential reached MCP response"
            answer = json.loads(line)
            if answer.get("id") == request_id:
                return answer
        raise AssertionError("MCP request timed out")

    def ask(self, method, params):
        return self.receive(self.request(method, params))

    def call(self, name, args):
        answer = self.ask("tools/call", {"name": name, "arguments": args})
        if "error" in answer:
            return answer["error"], True
        result = answer["result"]
        text = result.get("content", [{}])[0].get("text", "")
        try:
            value = json.loads(text)
        except ValueError:
            value = text
        return value, result.get("isError", False)


def drain(q):
    out = []
    while True:
        try:
            out.append(q.get_nowait())
        except queue.Empty:
            return "".join(out)


def config(**changes):
    flags = {"host": "localhost", "port": port, "database": "guestpass_test", "user": "gp_reader",
             "password-file": str(fixture / "password"), "ca-file": str(fixture / "server.crt"),
             "query-timeout-seconds": "3", "max-rows": "3", "max-result-bytes": "1024", "seconds": "120"}
    flags.update(changes)
    flags = {key: value for key, value in flags.items() if value is not None}
    args = ["postgres-tools"]
    for key, value in flags.items():
        args.extend(["--" + key, str(value)])
    return args


def connector(**changes):
    env = dict(os.environ, PGPASSWORD="ParentValueMustNotBeUsed", PGHOST="invalid.example", GUESTPASS_LOG="info")
    return MCP(start(config(**changes), env=env))


def admin(sql):
    return subprocess.check_output(["docker", "exec", container, "psql", "-U", "postgres", "-d", "guestpass_test", "-tAc", sql], text=True).strip()


def wait_for(predicate, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.1)
    raise AssertionError("condition not reached")


def connection_count():
    logs = subprocess.check_output(["docker", "logs", container], stderr=subprocess.STDOUT, text=True)
    return logs.count("connection received:")


def direct_tests():
    client = connector()
    names = {t["name"] for t in client.ask("tools/list", {})["result"]["tools"]}
    assert names == {"postgres_schema", "postgres_query"}
    before = connection_count()
    result, error = client.call("postgres_query", {"sql": "SELECT * FROM sample ORDER BY id"})
    assert not error and result["rows"] == [{"id": 1, "label": "first"}, {"id": 2, "label": "second"}], result
    # Allow the cancellation-attempt deadline to pass. Successful calls must
    # open only their query connection, with no detached cancellation socket.
    time.sleep(2.2)
    assert connection_count() == before + 1, "successful query opened a cancellation connection"
    result, error = client.call("postgres_query", {"sql": "SELECT 1 AS guestpass_row, 2 AS other"})
    assert not error and result["rows"] == [{"guestpass_row": 1, "other": 2}], result
    result, error = client.call("postgres_query", {"sql": "SELECT ROW(1,2) AS guestpass_row, 3 AS other"})
    assert not error and result["rows"][0]["other"] == 3 and "guestpass_row" in result["rows"][0], result
    precision = connector(**{"max-result-bytes": 4096}).ask("tools/call", {"name": "postgres_query", "arguments": {"sql": "SELECT 9007199254740993.0::numeric AS precise, 1e1000::numeric AS huge"}})
    assert not precision["result"].get("isError"), precision
    exact = json.loads(precision["result"]["content"][0]["text"], parse_float=str)
    assert exact["rows"][0]["precise"] == "9007199254740993.0", exact
    assert exact["rows"][0]["huge"] == str(10 ** 1000), exact
    own_tls = "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
    result, error = client.call("postgres_query", {"sql": own_tls})
    assert not error and result["rows"] == [{"ssl": True}], result
    # A database on this machine without a private CA connects without TLS.
    local = connector(**{"ca-file": None})
    result, error = local.call("postgres_query", {"sql": own_tls})
    assert not error and result["rows"] == [{"ssl": False}], result
    for sql in ["SELECT 1 AS one; -- note", "SELECT 1 AS one; /* note */"]:
        result, error = client.call("postgres_query", {"sql": sql})
        assert error and "without a semicolon" in json.dumps(result), result
    result, error = client.call("postgres_query", {"sql": "SELECT 'a -- b' AS text;"})
    assert not error and result["rows"] == [{"text": "a -- b"}], result
    result, error = client.call("postgres_schema", {})
    assert not error and any(row["table_name"] == "sample" for row in result["rows"]), result
    result, error = client.call("postgres_query", {"sql": "SELECT value FROM fixture_values"})
    assert not error and result["rows"][0]["value"] == "[redacted]", result
    result, error = client.call("postgres_query", {"sql": "SELECT fixture_notice() AS n"})
    assert not error and result["rows"][0]["n"] == 1, result
    _, error = client.call("postgres_query", {"sql": "SELECT fixture_error()"})
    assert error
    sqlstate = connector(user="gp_sqlstate", **{"password-file": fixture / "sqlstate-password"})
    response = sqlstate.ask("tools/call", {"name": "postgres_query", "arguments": {"sql": "SELECT fixture_error()"}})
    assert response["result"].get("isError") and "P0001" not in json.dumps(response), response
    assert "[redacted]" in json.dumps(response), response
    assert public_fixture_value not in drain(client.child.errors), "credential leaked in server notice logging"
    for sql in ["INSERT INTO sample VALUES (3, 'write') RETURNING *", "DELETE FROM sample RETURNING *",
                "WITH removed AS (DELETE FROM sample RETURNING *) SELECT * FROM removed", "COMMIT",
                "SET transaction_read_only = off", "SELECT 1; INSERT INTO sample VALUES (3, 'write')",
                "SELECT * FROM private_data", "SELECT $1", "COPY sample TO STDOUT"]:
        _, error = client.call("postgres_query", {"sql": sql})
        assert error, "forbidden SQL accepted: " + sql
    _, error = client.call("postgres_query", {"sql": "SELECT 1", "database": "postgres"})
    assert error
    writer = connector(user="gp_writer")
    _, error = writer.call("postgres_query", {"sql": "INSERT INTO sample VALUES (3, 'write') RETURNING *"})
    assert error and admin("SELECT count(*) FROM sample") == "2"
    for changes in [{"password-file": fixture / "wrong-password"}, {"host": "127.0.0.1"},
                    {"ca-file": fixture / "other.crt"}, {"user": "gp_admin"}]:
        _, error = connector(**changes).call("postgres_query", {"sql": "SELECT 1"})
        assert error, "authentication/TLS/role restriction missing"
    result, error = client.call("postgres_query", {"sql": "SELECT generate_series(1,100) AS n"})
    assert not error and len(result["rows"]) == 3 and result["truncated"], result
    result, error = client.call("postgres_query", {"sql": "SELECT repeat('q',1000000) AS oversized"})
    assert not error and result["truncated"] and len(json.dumps(result)) <= 1024, result
    started = time.monotonic()
    _, error = connector(**{"query-timeout-seconds": 1}).call("postgres_query", {"sql": "SELECT pg_sleep(20)"})
    assert error and time.monotonic() - started < 5
    # SIGKILL bypasses Rust Drop cancellation. The server's timer must still end
    # row two after row one changed statement_timeout, without a living client.
    killed = connector(**{"query-timeout-seconds": 3})
    killed.request("tools/call", {"name": "postgres_query", "arguments": {"sql": timeout_change_sql}})
    wait_for(lambda: admin(timeout_change_active) != "0")
    killed.child.kill()
    killed.child.wait(timeout=5)
    wait_for(lambda: admin(timeout_change_active) == "0", timeout=5)
    cancelling = connector(**{"query-timeout-seconds": 10})
    request_id = cancelling.request("tools/call", {"name": "postgres_query", "arguments": {"sql": "SELECT pg_sleep(20)"}})
    active_sql = "SELECT count(*) FROM pg_stat_activity WHERE application_name='guestpass-postgres' AND state='active' AND query LIKE '%pg_sleep(20)%'"
    wait_for(lambda: admin(active_sql) != "0")
    cancelling.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request_id, "reason": "test"}})
    wait_for(lambda: admin(active_sql) == "0", timeout=5)
    expired = connector(seconds=1)
    time.sleep(1.1)
    _, error = expired.call("postgres_query", {"sql": "SELECT 1"})
    assert error
    expiring = connector(seconds=2, **{"query-timeout-seconds": 10})
    started = time.monotonic()
    _, error = expiring.call("postgres_query", {"sql": "SELECT pg_sleep(20)"})
    assert error and time.monotonic() - started < 5
    wait_for(lambda: admin(active_sql) == "0", timeout=5)
    print("PASS: real Postgres auth, verified TLS, restricted role, reads, blocked writes, redaction, limits, cancellation, expiry")


def live_session():
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory) / "home"
        project = home / "project"
        project.mkdir(parents=True)
        env = dict(os.environ, HOME=str(home))
        identity = home / "guest.key"
        public = subprocess.check_output([binary, "identity", "--out", str(identity)], env=env, text=True).strip().splitlines()[-1]
        upstream = home / "upstream.json"
        upstream.write_text(json.dumps({"mcpServers": {"database": {"command": binary, "args": config()}}}))
        owner, record = home / "owner.json", home / "record.json"
        host = start(["expose", str(project), "--no-auto", "--upstreams", str(upstream), "--admit", public,
                      "--control-file", str(owner), "--evidence", str(record), "--seconds", "120"], env=env)
        end = time.monotonic() + 60
        ticket = None
        while time.monotonic() < end:
            try:
                line = host.answers.get(timeout=1)
            except queue.Empty:
                assert host.poll() is None, drain(host.errors)
                continue
            if line.startswith("guestpass connect "):
                ticket = line.split()[2]
                break
        assert ticket, "no session ticket"
        guest = MCP(start(["connect", ticket, "--identity", str(identity)], env=env))
        status = None
        def admitted():
            nonlocal status
            status, error = guest.call("guestpass_status", {})
            return not error and bool(status.get("items"))
        wait_for(admitted, 30)
        item = next(i["id"] for i in status["items"] if i["target"].get("tool") == "postgres_query")
        result, error = guest.call("guestpass_call", {"item": item, "arguments": {"sql": "SELECT value FROM fixture_values"}})
        assert not error and "[redacted]" in json.dumps(result), result
        assert public_fixture_value not in json.dumps(status)
        exact, error = guest.call("guestpass_call", {"item": item, "arguments": {"sql": "SELECT 9007199254740993.0::numeric AS precise"}})
        assert not error and exact["rows"][0]["precise"] == "9007199254740993.0", exact
        state = json.loads(subprocess.check_output([binary, "owner", "--control-file", str(owner), "status"], env=env, text=True))
        grant_id = state["grants"][0]["grant"]["id"]
        pending = guest.request("tools/call", {"name": "guestpass_call", "arguments": {"item": item, "arguments": {"sql": timeout_change_sql}}})
        active_sql = timeout_change_active
        wait_for(lambda: admin(active_sql) != "0")
        subprocess.run([binary, "owner", "--control-file", str(owner), "revoke", grant_id], env=env, check=True, capture_output=True)
        ended = guest.receive(pending)
        assert "error" in ended or ended.get("result", {}).get("isError"), "revoked in-flight call returned a result"
        wait_for(lambda: admin(active_sql) == "0", timeout=5)
        _, error = guest.call("guestpass_call", {"item": item, "arguments": {"sql": "SELECT 1"}})
        assert error, "revoked guest still queried database"
        # Revoking the only named guest ends this host automatically.
        host.wait(timeout=20)
        assert host.returncode == 0, drain(host.errors)
        assert public_fixture_value not in record.read_text()
        subprocess.run([binary, "verify-session", str(record), "--root", json.loads(record.read_text())["root"]], check=True, capture_output=True)
        print("PASS: expose/connect query, redacted response and signed record, revoked access refused")


try:
    direct_tests()
    live_session()
    # TLS is mandatory even when the server offers plaintext PostgreSQL.
    admin("ALTER SYSTEM SET ssl = off")
    admin("SELECT pg_reload_conf()")
    wait_for(lambda: admin("SHOW ssl") == "off")
    _, error = connector().call("postgres_query", {"sql": "SELECT 1"})
    assert error, "plaintext downgrade accepted"
    print("PASS: server without TLS refused when a CA is given")
    result, error = connector(**{"ca-file": None}).call("postgres_query", {"sql": "SELECT 1 AS one"})
    assert not error and result["rows"] == [{"one": 1}], result
    print("PASS: local server without TLS reached when no CA is given")
finally:
    for child in reversed(processes):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=10)
