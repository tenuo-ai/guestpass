# Share read-only Postgres tools

`guestpass postgres-tools` provides schema inspection and bounded SQL queries for one owner-configured database. The connector authenticates on the host. The guest receives neither a password environment variable nor a connection string containing it.

Use a dedicated database role. Grant `CONNECT` on the selected database, `USAGE` on the required schemas, and `SELECT` on only the tables or views needed for the investigation. Do not grant administrative roles, `BYPASSRLS`, server-file access, role switching into privileged roles, or execution of privileged/security-definer functions. The connector refuses roles with superuser, database/role creation, replication, or `BYPASSRLS` flags. Database grants, inherited roles, row-level policies, and callable functions still determine what the role can access. Read-only transactions do not make arbitrary database functions free of side effects.

The default `postgres` user is a superuser, so the connector refuses it. To make a reader role, connect as an administrator (for a Docker database: `docker exec -it CONTAINER psql -U postgres -d app`) and run:

```sql
CREATE ROLE guestpass_reader LOGIN;
\password guestpass_reader
GRANT CONNECT ON DATABASE app TO guestpass_reader;
GRANT USAGE ON SCHEMA public TO guestpass_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO guestpass_reader;
```

`\password` asks for the password without echoing it, and keeps it out of your shell history. Grant `SELECT` on named tables instead of `ALL TABLES` to share less.

Put the same password in a file outside the shared project, readable only by you: `install -m 600 /dev/null ~/.db-password`, then paste the password into it on one line. It must be UTF-8, contain 1–16384 bytes after removing one trailing LF or CRLF, and have no hard links. Its final path must not be a symlink. The connector reads a snapshot at startup; restart it after rotating the password.

To have guestpass write the configuration and a preset for you, run `guestpass preset new db --from postgres-readonly` and answer its questions, then start it with `guestpass expose --preset db`. Every query waits for your approval. Or configure the connector as an upstream MCP server yourself:

```json
{
  "mcpServers": {
    "database": {
      "command": "/absolute/path/to/guestpass",
      "args": [
        "postgres-tools",
        "--host", "db.internal.example",
        "--port", "5432",
        "--database", "app",
        "--user", "guestpass_reader",
        "--password-file", "/private/path/db-password",
        "--ca-file", "/private/path/database-ca.pem",
        "--query-timeout-seconds", "10",
        "--max-rows", "100",
        "--max-result-bytes", "65536",
        "--seconds", "1800"
      ]
    }
  }
}
```

Then start a session and approve the tools for the guest:

```sh
guestpass expose . --no-auto --upstreams /private/path/postgres-tools.json --seconds 1800
```

The usual Guestpass admission, expiration, revocation, per-call approval, and signed session record apply. To require approval for every query, add `"ask": ["postgres_query"]` to the upstream configuration. Keep credentials out of SQL arguments: tool arguments appear in session records. The connector has its own lifetime in addition to the sharing session's deadline.

## Tools

- `postgres_schema` takes no arguments and returns visible table-column metadata from `information_schema.columns`.
- `postgres_query` takes only `{"sql":"SELECT ..."}`. It accepts one row-returning query that can be used as a SELECT subquery, including `VALUES` and read-only `WITH`. Multiple statements, query parameters, transaction controls, and COPY are unsupported. The query runs as a subquery, so a semicolon followed by a comment, such as `SELECT 1; -- note`, is refused with a message saying so. The guest cannot change the database, user, connection options, TLS roots, or limits.

Each call opens a fresh connection and starts a read-only transaction. PostgreSQL parses the original query as one prepared statement before it is embedded in a bounded SELECT. The connector streams rows from one bounded portal execution and always rolls back. Immediately before that execution, it resets the server statement timeout to the remaining host deadline. It never resumes a portal after guest SQL changes session settings, so `set_config` cannot disable the timer for a later row execution. The database enforces statement and lock timeouts; a host deadline also covers connection setup and execution. At most two calls run concurrently.

Results are `{"rows":[...],"truncated":false}`. The connector stops at the configured row or JSON payload limit. An individual row is limited to 16,384 JSON characters (or the smaller configured result limit); an oversized row is omitted and sets `truncated` to true. Decimal/exponent values and integers outside the exact IEEE-754 range (±9,007,199,254,740,991) are returned as exact strings, including in nested JSON columns. Smaller integers remain JSON numbers. This preserves precision in MCP responses and signed records. JSON nesting beyond 64 levels is refused. Columns with duplicate names should be given distinct SQL aliases. Credential values in nested results and column names are redacted before MCP serialization. Database error text is withheld; callers get a fixed message and, when available, SQLSTATE.

For a database on another machine, TLS is required and verifies the configured hostname. A private `--ca-file` replaces the public root store; omitting it uses public certificate roots. For a database on this machine, such as one in Docker published on `localhost:5432`, every resolved address is loopback: the connector connects without TLS, because such servers usually have none and no public certificate can name them. Give `--ca-file` to require TLS for a local server too. DNS is resolved once per connector process, and connections use only that address set while retaining the hostname for certificate verification. Restart after DNS changes. Parent `PGHOST`, `PGPASSWORD`, and other libpq environment settings do not configure this connector.

Cancelling a request closes its connection and sends a PostgreSQL cancellation request. A statement timeout remains in force independently of the client. Revoking a Guestpass grant refuses subsequent calls; closing the sharing session also closes its upstream process. Access to returned data is still access: hiding the password does not hide the rows the owner allowed the guest to query.

## Integration tests

Run `scripts/test-postgres.sh` with Docker and OpenSSL available. It creates an isolated PostgreSQL container with public test credentials and a temporary TLS certificate, runs the integration suite, and removes the container and files afterward.

Coverage includes real authentication, hostname and CA verification, plaintext downgrade refusal when a CA is given, a local server without TLS, restricted roles, schema inspection, queries, blocked writes and extra statements, credential redaction, row/output limits, cancellation, timeout-setting changes followed by abrupt connector termination, exact large numeric values, expiration, and an `expose`/`connect` session whose revoked access is refused and whose signed record verifies.
