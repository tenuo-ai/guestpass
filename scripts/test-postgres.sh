#!/usr/bin/env bash
# An isolated PostgreSQL fixture with public dummy credentials and verified TLS.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d)"
container="guestpass-postgres-test-$$"
cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; rm -rf "$fixture"; }
trap cleanup EXIT
chmod 755 "$fixture"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth -addext subjectAltName=DNS:localhost -keyout "$fixture/server.key" -out "$fixture/server.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=untrusted \
  -keyout "$fixture/other.key" -out "$fixture/other.crt" >/dev/null 2>&1
printf '%s\n' 'PublicPostgresFixtureValue9382' > "$fixture/password"
printf '%s\n' 'P0001' > "$fixture/sqlstate-password"
printf '%s\n' 'WrongPublicFixtureValue' > "$fixture/wrong-password"
chmod 600 "$fixture/password" "$fixture/wrong-password" "$fixture/sqlstate-password"
cat > "$fixture/init.sql" <<'SQL'
ALTER SYSTEM SET ssl = on;
ALTER SYSTEM SET log_connections = on;
ALTER SYSTEM SET ssl_cert_file = '/var/lib/postgresql/server.crt';
ALTER SYSTEM SET ssl_key_file = '/var/lib/postgresql/server.key';
CREATE ROLE gp_reader LOGIN PASSWORD 'PublicPostgresFixtureValue9382';
CREATE ROLE gp_sqlstate LOGIN PASSWORD 'P0001';
CREATE ROLE gp_writer LOGIN PASSWORD 'PublicPostgresFixtureValue9382';
CREATE ROLE gp_admin LOGIN SUPERUSER PASSWORD 'PublicPostgresFixtureValue9382';
CREATE TABLE sample (id integer PRIMARY KEY, label text);
INSERT INTO sample VALUES (1, 'first'), (2, 'second');
CREATE TABLE fixture_values (value text);
INSERT INTO fixture_values VALUES ('PublicPostgresFixtureValue9382');
CREATE FUNCTION fixture_notice() RETURNS integer LANGUAGE plpgsql AS $$
BEGIN
  RAISE NOTICE 'PublicPostgresFixtureValue9382';
  RETURN 1;
END
$$;
CREATE FUNCTION fixture_error() RETURNS integer LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'PublicPostgresFixtureValue9382';
END
$$;
CREATE TABLE private_data (value text);
INSERT INTO private_data VALUES ('not granted');
GRANT CONNECT ON DATABASE guestpass_test TO gp_reader, gp_writer, gp_sqlstate;
GRANT USAGE ON SCHEMA public TO gp_reader, gp_writer, gp_sqlstate;
GRANT SELECT ON sample, fixture_values TO gp_reader, gp_writer, gp_sqlstate;
GRANT INSERT ON sample TO gp_writer;
SQL
# Pin the fixture image used locally and in CI.
image="${GUESTPASS_POSTGRES_IMAGE:-postgres@sha256:2586e2a95d1c9b31cb2967feb562948f7d364854453d703039b6efa45fe48417}"
docker run --rm -d --name "$container" -p 127.0.0.1::5432 \
  -e POSTGRES_PASSWORD=PublicAdminFixtureValue -e POSTGRES_DB=guestpass_test \
  -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -v "$fixture:/fixture:ro" -v "$fixture/init.sql:/docker-entrypoint-initdb.d/001.sql:ro" \
  "$image" sh -c 'cp /fixture/server.crt /var/lib/postgresql/server.crt; cp /fixture/server.key /var/lib/postgresql/server.key; chown postgres:postgres /var/lib/postgresql/server.*; chmod 600 /var/lib/postgresql/server.key; exec docker-entrypoint.sh postgres' >/dev/null
ready=false
for _ in $(seq 1 60); do
  if docker exec "$container" psql -U postgres -d guestpass_test -tAc "SELECT current_setting('ssl') = 'on' AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname='gp_reader')" 2>/dev/null | grep -qx t; then ready=true; break; fi
  sleep 1
done
if [ "$ready" != true ]; then docker logs "$container"; exit 1; fi
export GUESTPASS_TEST_PG_PORT="$(docker port "$container" 5432/tcp | head -1 | awk -F: '{print $NF}')"
export GUESTPASS_TEST_PG_FIXTURE="$fixture"
export GUESTPASS_TEST_PG_CONTAINER="$container"
cd "$root"
cargo test -p guestpass --test postgres -- --ignored --nocapture
