import { DatabaseSync } from "node:sqlite";
import { errors } from "oidc-provider";

// One authorization-service process owns this database. No network database is
// needed for the single-instance deployment. Persist all provider models, not keys alone.
// A registration nobody completed an authorization with is kept this long;
// one that was used, this long after its last authorization.
const UNUSED_CLIENT_SECONDS = 3600;
const IDLE_CLIENT_SECONDS = 30 * 86400;

export function storage(path, clock = () => Math.floor(Date.now() / 1000)) {
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS records (
      model TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
      expires INTEGER, grant_id TEXT, uid TEXT, user_code TEXT,
      PRIMARY KEY(model,id));
    CREATE INDEX IF NOT EXISTS records_grant ON records(grant_id);
    CREATE INDEX IF NOT EXISTS records_uid ON records(model,uid);
    CREATE INDEX IF NOT EXISTS records_user_code ON records(model,user_code);
    CREATE TABLE IF NOT EXISTS settings (id TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, created INTEGER NOT NULL, used INTEGER);`);
  const now = clock;
  // Registrations from before this table existed may be in use, so they
  // start as used now and get the long lifetime.
  db.prepare(
    "INSERT OR IGNORE INTO clients SELECT id, ?, ? FROM records WHERE model='Client'",
  ).run(now(), now());
  function find(model, column, value) {
    const row = db
      .prepare(
        `SELECT payload FROM records WHERE model=? AND ${column}=? AND (expires IS NULL OR expires>?)`,
      )
      .get(model, value, now());
    return row ? JSON.parse(row.payload) : undefined;
  }
  class Adapter {
    constructor(model) {
      this.model = model;
    }
    async upsert(id, payload, ttl) {
      const expires = typeof ttl === "number" ? now() + ttl : null;
      db.prepare(
        `INSERT INTO records VALUES (?,?,?,?,?,?,?) ON CONFLICT(model,id) DO UPDATE SET
        payload=excluded.payload, expires=excluded.expires, grant_id=excluded.grant_id,
        uid=excluded.uid, user_code=excluded.user_code`,
      ).run(
        this.model,
        id,
        JSON.stringify(payload),
        expires,
        payload.grantId ?? null,
        payload.uid ?? null,
        payload.userCode ?? null,
      );
      if (this.model === "Client")
        db.prepare("INSERT OR IGNORE INTO clients VALUES (?,?,NULL)").run(
          id,
          now(),
        );
    }
    async find(id) {
      return find(this.model, "id", id);
    }
    async findByUid(uid) {
      return find(this.model, "uid", uid);
    }
    async findByUserCode(code) {
      return find(this.model, "user_code", code);
    }
    async consume(id) {
      const result = db
        .prepare(
          `UPDATE records SET payload=json_set(payload,'$.consumed',?) WHERE model=? AND id=? AND json_extract(payload,'$.consumed') IS NULL AND (expires IS NULL OR expires>?)`,
        )
        .run(now(), this.model, id, now());
      if (result.changes !== 1)
        throw new errors.InvalidGrant("credential already consumed");
    }
    async destroy(id) {
      db.prepare("DELETE FROM records WHERE model=? AND id=?").run(
        this.model,
        id,
      );
      if (this.model === "Client")
        db.prepare("DELETE FROM clients WHERE id=?").run(id);
    }
    async revokeByGrantId(id) {
      db.prepare(
        "DELETE FROM records WHERE grant_id=? AND model IN ('AccessToken','AuthorizationCode','RefreshToken','DeviceCode','BackchannelAuthenticationRequest','PreAuthorizedCode')",
      ).run(id);
    }
  }
  return {
    Adapter,
    setting(id, create) {
      let row = db.prepare("SELECT value FROM settings WHERE id=?").get(id);
      if (!row) {
        db.prepare("INSERT INTO settings VALUES (?,?)").run(
          id,
          JSON.stringify(create()),
        );
        row = db.prepare("SELECT value FROM settings WHERE id=?").get(id);
      }
      return JSON.parse(row.value);
    },
    prune() {
      db.prepare(
        "DELETE FROM records WHERE expires IS NOT NULL AND expires<=?",
      ).run(now());
      // Registration is open to anyone, so registrations do not live for
      // ever: otherwise the client cap, once reached, would stay reached.
      const stale =
        "(used IS NULL AND created<=?) OR COALESCE(used,created)<=?";
      const limits = [
        now() - UNUSED_CLIENT_SECONDS,
        now() - IDLE_CLIENT_SECONDS,
      ];
      db.prepare(
        `DELETE FROM records WHERE model='Client' AND id IN (SELECT id FROM clients WHERE ${stale})`,
      ).run(...limits);
      db.prepare(`DELETE FROM clients WHERE ${stale}`).run(...limits);
    },
    clientUsed(id) {
      db.prepare("UPDATE clients SET used=? WHERE id=?").run(now(), id);
    },
    clientCount() {
      return db
        .prepare("SELECT count(*) AS n FROM records WHERE model='Client'")
        .get().n;
    },
    close() {
      db.close();
    },
  };
}
