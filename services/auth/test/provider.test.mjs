import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:net";
import { randomBytes, createHash } from "node:crypto";
import { rateLimiter, startAuth } from "../server.mjs";
import { storage } from "../storage.mjs";
import { CookieJar } from "tough-cookie";

async function port() {
  const server = createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const p = server.address().port;
  await new Promise((r) => server.close(r));
  return p;
}
const id = () => randomBytes(32).toString("base64url");

export async function fixture(overrides = {}) {
  const dir = await mkdtemp(join(tmpdir(), "guestpass-auth-"));
  const publicPort = await port(),
    adminPort = await port();
  const issuer = `http://127.0.0.1:${publicPort}`,
    admin = `http://127.0.0.1:${adminPort}`,
    gateway = "http://127.0.0.1:8080";
  const secret = id();
  const options = {
    issuer,
    gateway,
    secret,
    database: join(dir, "auth.sqlite"),
    publicPort,
    adminPort,
    ...overrides,
  };
  let app = await startAuth(options);
  const cookies = new CookieJar();
  async function request(
    url,
    { data, form = false, privateCall = false, cookie = true, ...options } = {},
  ) {
    const headers = { connection: "close", ...options.headers };
    if (cookie) headers.cookie = await cookies.getCookieString(url);
    if (privateCall) headers.authorization = `Bearer ${secret}`;
    if (data !== undefined)
      headers["content-type"] = form
        ? "application/x-www-form-urlencoded"
        : "application/json";
    const response = await fetch(url, {
      redirect: "manual",
      ...options,
      headers,
      body:
        data === undefined
          ? undefined
          : form
            ? new URLSearchParams(data)
            : JSON.stringify(data),
    });
    if (cookie)
      for (const line of response.headers.getSetCookie())
        await cookies.setCookie(line, url);
    const text = await response.text();
    let value;
    try {
      value = JSON.parse(text);
    } catch {
      value = text;
    }
    return { status: response.status, headers: response.headers, value };
  }
  async function register(overrides = {}) {
    const result = await request(`${issuer}/reg`, {
      method: "POST",
      data: {
        client_name: "Guestpass test",
        redirect_uris: ["http://127.0.0.1:62791/callback"],
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        ...overrides,
      },
    });
    assert.equal(result.status, 201, JSON.stringify(result.value));
    return result.value;
  }
  async function authorize(client, subject = id(), overrides = {}) {
    const verifier = id();
    const challenge = createHash("sha256").update(verifier).digest("base64url"),
      state = id();
    const params = {
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0],
      response_type: "code",
      scope: "guestpass offline_access",
      resource: `${gateway}/mcp`,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state,
      ...overrides,
    };
    let location = `${issuer}/auth?${new URLSearchParams(params)}`;
    let interactions = 0;
    for (let i = 0; i < 10; i++) {
      let response = await request(location);
      // Emulate the provider's browser auto-submit when switching accounts.
      if (
        response.status === 200 &&
        typeof response.value === "string" &&
        response.value.includes("<form")
      ) {
        const action = response.value.match(/action="([^"]+)"/)[1];
        const xsrf = response.value.match(/name="xsrf" value="([^"]+)"/)[1];
        assert.equal(new URL(action).origin, issuer);
        response = await request(action, {
          method: "POST",
          form: true,
          data: { xsrf, logout: "yes" },
        });
      }
      assert.ok(
        [302, 303].includes(response.status),
        `authorization ${response.status} ${JSON.stringify(response.value)}`,
      );
      location = new URL(response.headers.get("location"), issuer).href;
      if (location.startsWith(client.redirect_uris[0] + "?")) {
        const query = Object.fromEntries(new URL(location).searchParams);
        assert.equal(query.state, state);
        return { query, verifier, subject, interactions };
      }
      if (location.startsWith(gateway + "/")) {
        const url = new URL(location),
          kind = url.pathname.slice(1);
        const challenge = url.searchParams.get(`${kind}_challenge`);
        const endpoint = `${admin}/interactions/${kind}?${kind}_challenge=${challenge}`;
        const info = await request(endpoint, { privateCall: true });
        assert.equal(info.status, 200, JSON.stringify(info.value));
        // The address this authorization uses, for the approval page.
        assert.equal(info.value.redirect_uri, client.redirect_uris[0]);
        if (kind === "consent") assert.equal(info.value.subject, subject);
        const payload =
          kind === "login"
            ? { subject, remember: false }
            : {
                grant_scope: info.value.requested_scope.filter((s) =>
                  ["guestpass", "offline_access"].includes(s),
                ),
                grant_access_token_audience: [`${gateway}/mcp`],
                remember: false,
              };
        const result = await request(
          endpoint.replace(`/${kind}?`, `/${kind}/accept?`),
          { privateCall: true, method: "PUT", data: payload },
        );
        assert.equal(result.status, 200, JSON.stringify(result.value));
        const replay = await request(
          endpoint.replace(`/${kind}?`, `/${kind}/accept?`),
          { privateCall: true, method: "PUT", data: payload },
        );
        assert.equal(replay.status, 400);
        location = result.value.redirect_to;
        interactions++;
      }
    }
    throw Error("authorization loop");
  }
  async function exchange(client, authorization, overrides = {}) {
    return request(`${issuer}/token`, {
      method: "POST",
      form: true,
      data: {
        client_id: client.client_id,
        grant_type: "authorization_code",
        code: authorization.query.code,
        redirect_uri: client.redirect_uris[0],
        code_verifier: authorization.verifier,
        resource: `${gateway}/mcp`,
        ...overrides,
      },
    });
  }
  const introspect = (token) =>
    request(`${admin}/token/introspection`, {
      method: "POST",
      form: true,
      headers: {
        authorization: `Basic ${Buffer.from(`guestpass-gateway:${secret}`).toString("base64")}`,
      },
      data: { token },
    });
  return {
    dir,
    issuer,
    admin,
    gateway,
    secret,
    request,
    register,
    authorize,
    exchange,
    introspect,
    get app() {
      return app;
    },
    async restart() {
      await app.close();
      app = await startAuth(options);
    },
    async close() {
      await app.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

test("real OAuth: discovery, DCR, resource, PKCE, two subjects, replay, restart, refresh and revocation", async () => {
  const f = await fixture();
  try {
    const discovery = await f.request(
      `${f.issuer}/.well-known/oauth-authorization-server`,
    );
    assert.equal(discovery.status, 200);
    assert.equal(discovery.value.issuer, f.issuer);
    assert.ok(
      discovery.value.code_challenge_methods_supported.includes("S256"),
    );
    assert.ok(discovery.value.scopes_supported.includes("guestpass"));
    assert.deepEqual(
      [...discovery.value.token_endpoint_auth_methods_supported].sort(),
      ["client_secret_basic", "client_secret_post", "none"],
    );
    assert.equal(
      (await f.request(`${f.admin}/interactions/login?login_challenge=x`))
        .status,
      401,
    );
    assert.equal(
      (await f.request(`${f.issuer}/interactions/login?login_challenge=x`))
        .status,
      404,
    );
    const client = await f.register();
    const wrong = await f.authorize(client, id(), {
      resource: "https://wrong.example/mcp",
    });
    assert.equal(wrong.query.error, "invalid_target");
    const auth = await f.authorize(client);
    assert.ok(auth.query.code);
    assert.equal(auth.interactions, 2);
    assert.equal(
      (await f.exchange(client, auth, { code_verifier: id() })).status,
      400,
    );
    const next = await f.authorize(client);
    const issued = await f.exchange(client, next);
    assert.equal(issued.status, 200, JSON.stringify(issued.value));
    assert.ok(issued.value.refresh_token);
    const claims = (await f.introspect(issued.value.access_token)).value;
    assert.equal(claims.active, true);
    assert.equal(claims.sub, next.subject);
    assert.equal(claims.aud, `${f.gateway}/mcp`);
    assert.equal((await f.exchange(client, next)).status, 400);
    const concurrent = await f.authorize(client);
    const results = await Promise.all([
      f.exchange(client, concurrent),
      f.exchange(client, concurrent),
    ]);
    assert.equal(results.filter((r) => r.status === 200).length, 1);
    const second = await f.authorize(client);
    assert.equal(
      second.interactions,
      2,
      "must request a fresh connection even with session cookies",
    );
    const tokens = (await f.exchange(client, second)).value;
    assert.equal(
      (await f.introspect(tokens.access_token)).value.sub,
      second.subject,
    );
    await f.restart();
    assert.equal(
      (await f.introspect(tokens.access_token)).value.active,
      true,
      "state must survive auth restart",
    );
    const refresh = {
      client_id: client.client_id,
      grant_type: "refresh_token",
      refresh_token: tokens.refresh_token,
      resource: `${f.gateway}/mcp`,
    };
    const rotated = await f.request(`${f.issuer}/token`, {
      method: "POST",
      form: true,
      data: refresh,
    });
    assert.equal(rotated.status, 200, JSON.stringify(rotated.value));
    assert.notEqual(rotated.value.refresh_token, tokens.refresh_token);
    assert.equal(
      (
        await f.request(`${f.issuer}/token`, {
          method: "POST",
          form: true,
          data: refresh,
        })
      ).status,
      400,
    );
    const fresh = (await f.exchange(client, await f.authorize(client))).value;
    const revoked = await f.request(`${f.issuer}/token/revocation`, {
      method: "POST",
      form: true,
      data: {
        client_id: client.client_id,
        token: fresh.access_token,
        token_type_hint: "access_token",
      },
    });
    assert.equal(revoked.status, 200, JSON.stringify(revoked.value));
    assert.equal((await f.introspect(fresh.access_token)).value.active, false);
  } finally {
    await f.close();
  }
});

test("persistent adapter consumes once and revokes a grant across token models", async () => {
  const dir = await mkdtemp(join(tmpdir(), "guestpass-store-"));
  const file = join(dir, "auth.sqlite");
  let store = storage(file);
  let adapter = new store.Adapter("AuthorizationCode");
  await adapter.upsert("code", { grantId: "g", uid: "u" }, 60);
  await adapter.consume("code");
  await assert.rejects(adapter.consume("code"));
  store.close();
  store = storage(file);
  adapter = new store.Adapter("AuthorizationCode");
  assert.ok((await adapter.find("code")).consumed);
  await new store.Adapter("AccessToken").upsert("token", { grantId: "g" }, 60);
  await adapter.revokeByGrantId("g");
  assert.equal(await adapter.find("code"), undefined);
  assert.equal(await new store.Adapter("AccessToken").find("token"), undefined);
  store.close();
  await rm(dir, { recursive: true, force: true });
});

test("registration rejects privileged clients; introspection and wrong resource fail closed", async () => {
  const f = await fixture();
  try {
    for (const override of [
      { token_endpoint_auth_method: "client_secret_jwt" },
      { token_endpoint_auth_method: "private_key_jwt" },
      { grant_types: ["client_credentials"] },
      { jwks_uri: "http://127.0.0.1/private" },
      // Nothing a registration names is fetched by the service.
      { sector_identifier_uri: "https://127.0.0.1/sector.json" },
      // A name shown to the person who approves: short, plain text.
      { client_name: "x".repeat(81) },
      { client_name: "Claude\u202e edoC" },
      { client_name: "Claude\nCode" },
      // The result goes over HTTPS, loopback HTTP, or a native app scheme.
      { redirect_uris: ["http://example.com/callback"] },
      { redirect_uris: ["javascript:alert(1)"] },
      { redirect_uris: ["data:text/html,ok"] },
      { redirect_uris: ["file:///etc/passwd"] },
    ]) {
      const result = await f.request(`${f.issuer}/reg`, {
        method: "POST",
        data: {
          redirect_uris: ["http://127.0.0.1:62791/callback"],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code"],
          response_types: ["code"],
          ...override,
        },
      });
      assert.ok(result.status >= 400);
    }
    const client = await f.register();
    const auth = await f.authorize(client);
    assert.equal(
      (
        await f.exchange(client, auth, {
          resource: "https://wrong.example/mcp",
        })
      ).status,
      400,
    );
    const fresh = await f.authorize(client);
    const issued = await f.exchange(client, fresh);
    assert.equal(issued.status, 200);
    const unauthorized = await f.request(`${f.admin}/token/introspection`, {
      method: "POST",
      form: true,
      data: { token: issued.value.access_token },
    });
    assert.ok([400, 401].includes(unauthorized.status));
    assert.notEqual(unauthorized.value.active, true);
    assert.equal(
      (await f.introspect(issued.value.refresh_token)).value.active,
      false,
      "refresh credentials cannot authorize MCP calls",
    );
    // Hosted web MCP clients (e.g. Claude.ai) register as confidential clients
    // using client_secret_post, client_secret_basic, or the RFC 7591 default.
    for (const method of ["client_secret_post", "client_secret_basic", undefined]) {
      const payload = {
        client_name: "Claude",
        redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        ...(method ? { token_endpoint_auth_method: method } : {}),
      };
      const reg = await f.request(`${f.issuer}/reg`, {
        method: "POST",
        data: payload,
      });
      assert.equal(reg.status, 201, `${method}: ${JSON.stringify(reg.value)}`);
      assert.equal(
        reg.value.token_endpoint_auth_method,
        method ?? "client_secret_basic",
      );
      assert.ok(reg.value.client_secret, "confidential client must receive a secret");
      const webAuth = await f.authorize(reg.value);
      // Token exchange without client_secret must fail.
      assert.equal((await f.exchange(reg.value, webAuth)).status, 401);
      // Fresh authorization exchanged with the registered auth method succeeds.
      const webAuth2 = await f.authorize(reg.value);
      const tokenReq =
        reg.value.token_endpoint_auth_method === "client_secret_post"
          ? f.request(`${f.issuer}/token`, {
              method: "POST",
              form: true,
              data: {
                client_id: reg.value.client_id,
                client_secret: reg.value.client_secret,
                grant_type: "authorization_code",
                code: webAuth2.query.code,
                redirect_uri: reg.value.redirect_uris[0],
                code_verifier: webAuth2.verifier,
                resource: `${f.gateway}/mcp`,
              },
            })
          : f.request(`${f.issuer}/token`, {
              method: "POST",
              form: true,
              headers: {
                authorization: `Basic ${Buffer.from(`${reg.value.client_id}:${reg.value.client_secret}`).toString("base64")}`,
              },
              data: {
                grant_type: "authorization_code",
                code: webAuth2.query.code,
                redirect_uri: reg.value.redirect_uris[0],
                code_verifier: webAuth2.verifier,
                resource: `${f.gateway}/mcp`,
              },
            });
      const webTok = await tokenReq;
      assert.equal(webTok.status, 200, `${method}: ${JSON.stringify(webTok.value)}`);
      // Dynamically registered confidential clients must still not introspect tokens,
      // even when authenticating with their registered client_secret method.
      const introspectAttempt =
        reg.value.token_endpoint_auth_method === "client_secret_post"
          ? await f.request(`${f.admin}/token/introspection`, {
              method: "POST",
              form: true,
              data: {
                client_id: reg.value.client_id,
                client_secret: reg.value.client_secret,
                token: webTok.value.access_token,
              },
            })
          : await f.request(`${f.admin}/token/introspection`, {
              method: "POST",
              form: true,
              headers: {
                authorization: `Basic ${Buffer.from(`${reg.value.client_id}:${reg.value.client_secret}`).toString("base64")}`,
              },
              data: { token: webTok.value.access_token },
            });
      assert.equal(introspectAttempt.status, 200);
      assert.equal(introspectAttempt.value.active, false);
    }
    // Native desktop MCP clients (Cursor, VS Code) register custom-scheme
    // redirect URIs without sending application_type="native".
    for (const uri of [
      "cursor://anysphere.cursor-mcp/oauth/callback",
      "vscode://vscode.mcp/oauth/callback",
    ]) {
      const reg = await f.request(`${f.issuer}/reg`, {
        method: "POST",
        data: {
          client_name: "Native MCP Editor",
          redirect_uris: [uri],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
        },
      });
      assert.equal(reg.status, 201, `${uri}: ${JSON.stringify(reg.value)}`);
      assert.equal(reg.value.application_type, "native");
      const nativeAuth = await f.authorize(reg.value);
      const nativeTok = await f.exchange(reg.value, nativeAuth);
      assert.equal(nativeTok.status, 200, `${uri} token exchange failed`);
    }
    for (let i = 0; i < 21; i++)
      await f.request(`${f.issuer}/reg`, { method: "POST", data: {} });
    assert.equal(
      (await f.request(`${f.issuer}/reg`, { method: "POST", data: {} })).status,
      429,
    );
  } finally {
    await f.close();
  }
});

// Follows provider redirects in the fixture's browser until the gateway's
// login or consent page.
async function untilGateway(f, location) {
  for (let i = 0; i < 5; i++) {
    const response = await f.request(location);
    assert.ok([302, 303].includes(response.status));
    location = new URL(response.headers.get("location"), f.issuer).href;
    if (location.startsWith(f.gateway + "/")) {
      const url = new URL(location),
        kind = url.pathname.slice(1);
      return { kind, challenge: url.searchParams.get(`${kind}_challenge`) };
    }
  }
  throw Error("no interaction");
}

test("an approval takes effect only in the browser that started the authorization", async () => {
  const f = await fixture();
  try {
    const client = await f.register();
    const start =
      `${f.issuer}/auth?` +
      new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: client.redirect_uris[0],
        response_type: "code",
        scope: "guestpass",
        resource: `${f.gateway}/mcp`,
        code_challenge: createHash("sha256").update(id()).digest("base64url"),
        code_challenge_method: "S256",
        state: id(),
      });
    // The fixture's browser starts and stops at the gateway's login page.
    const first = await untilGateway(f, start);
    assert.equal(first.kind, "login");
    // Someone else, sent that page's link, approves with their connection.
    const accept = `${f.admin}/interactions/login/accept?login_challenge=${first.challenge}`;
    const approved = await f.request(accept, {
      privateCall: true,
      method: "PUT",
      data: { subject: id(), remember: false },
    });
    assert.equal(approved.status, 200, JSON.stringify(approved.value));
    // Their browser holds none of the starter's provider cookies.
    const theirs = await f.request(approved.value.redirect_to, {
      cookie: false,
    });
    assert.equal(theirs.status, 400);
    // The approval is spent: the starter cannot pick it up either.
    assert.equal((await f.request(approved.value.redirect_to)).status, 400);
    // Resuming in the starting browser finds no login: it is asked again.
    const again = await untilGateway(f, `${f.issuer}/auth/${first.challenge}`);
    assert.equal(again.kind, "login");
  } finally {
    await f.close();
  }
});

test("a malformed request target is refused and the service keeps running", async () => {
  const f = await fixture();
  try {
    const { connect } = await import("node:net");
    const { port, hostname } = new URL(f.issuer);
    for (const target of ["//[", "//x:y"]) {
      const reply = await new Promise((resolve, reject) => {
        let text = "";
        const socket = connect(Number(port), hostname, () =>
          socket.write(
            `GET ${target} HTTP/1.1\r\nHost: ${hostname}:${port}\r\nConnection: close\r\n\r\n`,
          ),
        );
        socket.on("data", (chunk) => (text += chunk));
        socket.on("end", () => resolve(text));
        socket.on("error", reject);
      });
      assert.match(reply, /^HTTP\/1\.1 400 /);
    }
    assert.equal((await f.request(`${f.issuer}/health`)).status, 200);
  } finally {
    await f.close();
  }
});

test("token requests that stall or leave do not hold up the others", async () => {
  const f = await fixture({
    timeouts: { request: 3000, headers: 3000, checked: 250 },
  });
  const { connect } = await import("node:net");
  const { port, hostname } = new URL(f.issuer);
  const open = (rest, path = "/token") =>
    new Promise((resolve, reject) => {
      const socket = connect(Number(port), hostname, () => {
        socket.write(
          `POST ${path} HTTP/1.1\r\nHost: ${hostname}:${port}\r\nContent-Type: application/x-www-form-urlencoded\r\n${rest}`,
        );
        resolve(socket);
      });
      // What the service sent on it, and when it is gone.
      socket.answer = "";
      socket.on("data", (chunk) => (socket.answer += chunk));
      socket.gone = new Promise((done) => socket.on("close", done));
      socket.on("error", reject);
    });
  const form = "grant_type=authorization_code&code=none&client_id=none";
  const token = async () => {
    const started = Date.now();
    const response = await f.request(`${f.issuer}/token`, {
      method: "POST",
      form: true,
      data: Object.fromEntries(new URLSearchParams(form)),
    });
    return { status: response.status, took: Date.now() - started };
  };
  const sockets = [];
  try {
    // Requests that came whole and left before their answer.
    for (let i = 0; i < 20; i++) {
      const socket = await open(`Content-Length: ${form.length}\r\n\r\n${form}`);
      socket.destroy();
    }
    // Requests whose body never comes.
    for (let i = 0; i < 8; i++)
      sockets.push(await open("Content-Length: 64\r\n\r\n"));
    await new Promise((r) => setTimeout(r, 200));
    let answer = await token();
    assert.ok([400, 401].includes(answer.status), `status ${answer.status}`);
    assert.ok(answer.took < 3000, `took ${answer.took} ms`);

    // As many as one caller may have in progress: the next is refused,
    // and the service goes on answering.
    for (let i = sockets.length; i < 16; i++)
      sockets.push(await open("Content-Length: 64\r\n\r\n"));
    await new Promise((r) => setTimeout(r, 200));
    assert.equal((await token()).status, 429);
    // One refused with its body still to come does not keep a connection.
    const refused = await open("Content-Length: 64\r\n\r\n");
    const kept = new Promise((r) => setTimeout(r, 2000, "kept"));
    assert.notEqual(await Promise.race([refused.gone, kept]), "kept");
    assert.match(refused.answer, /^HTTP\/1\.1 429 /);
    // Nor does one answered before the limit is looked at.
    const early = await open("Content-Length: 64\r\n\r\n", "/health");
    const held = new Promise((r) => setTimeout(r, 2000, "held"));
    assert.notEqual(await Promise.race([early.gone, held]), "held");
    assert.match(early.answer, /^HTTP\/1\.1 200 /);
    // A request with no body is answered and its connection kept, for the
    // next request on it.
    const reused = await new Promise((resolve, reject) => {
      const socket = connect(Number(port), hostname);
      const ask = () =>
        socket.write(`GET /health HTTP/1.1\r\nHost: ${hostname}:${port}\r\n\r\n`);
      let text = "";
      socket.on("connect", ask);
      socket.on("data", (chunk) => {
        text += chunk;
        const answers = text.split('{"ok":true}').length - 1;
        if (answers === 1 && !socket.asked) socket.asked = ask();
        if (answers === 2) resolve(text) || socket.destroy();
      });
      socket.on("close", () => resolve(text));
      socket.on("error", reject);
    });
    assert.equal(reused.match(/^HTTP\/1\.1 200 /gm)?.length, 2, reused);
    assert.doesNotMatch(reused, /connection: close/i);
    assert.equal((await f.request(`${f.issuer}/health`)).status, 200);
    // Their time up, the service answers each and closes its connection.
    const closed = Promise.all(sockets.map((socket) => socket.gone));
    const late = new Promise((r) => setTimeout(r, 8000, "late"));
    assert.notEqual(await Promise.race([closed, late]), "late");
    for (const socket of sockets.splice(0))
      assert.match(socket.answer, /^HTTP\/1\.1 408 /);
    answer = await token();
    assert.ok([400, 401].includes(answer.status), `status ${answer.status}`);
  } finally {
    for (const socket of sockets) socket.destroy();
    await f.close();
  }
});

test("registrations nobody used expire, so the client cap cannot stay reached", async () => {
  const dir = await mkdtemp(join(tmpdir(), "guestpass-store-"));
  let time = 1_000_000;
  const store = storage(join(dir, "auth.sqlite"), () => time);
  const clients = new store.Adapter("Client");
  await clients.upsert("unused", { client_id: "unused" });
  await clients.upsert("used", { client_id: "used" });
  store.clientUsed("used");
  time += 3601;
  store.prune();
  assert.equal(await clients.find("unused"), undefined);
  assert.ok(await clients.find("used"));
  assert.equal(store.clientCount(), 1);
  time += 30 * 86400;
  store.prune();
  assert.equal(store.clientCount(), 0);
  store.close();
  await rm(dir, { recursive: true, force: true });
});

test("behind the proxy, one caller's registrations do not use up another's", async () => {
  const dir = await mkdtemp(join(tmpdir(), "guestpass-auth-"));
  const publicPort = await port(),
    adminPort = await port();
  const issuer = `http://127.0.0.1:${publicPort}`;
  const app = await startAuth({
    issuer,
    gateway: "http://127.0.0.1:8080",
    secret: id(),
    database: join(dir, "auth.sqlite"),
    publicPort,
    adminPort,
    proxy: true,
  });
  try {
    const register = (from) =>
      fetch(`${issuer}/reg`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          connection: "close",
          // A client can claim anything; only the last entry is the proxy's.
          "x-forwarded-for": `203.0.113.99, ${from}`,
        },
        body: "{}",
      }).then((response) => response.status);
    for (let i = 0; i < 20; i++)
      assert.notEqual(await register("198.51.100.1"), 429);
    assert.equal(await register("198.51.100.1"), 429);
    assert.notEqual(await register("198.51.100.2"), 429);
  } finally {
    await app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("registrations made before an upgrade keep the lifetime of used ones", async () => {
  const dir = await mkdtemp(join(tmpdir(), "guestpass-store-"));
  const file = join(dir, "auth.sqlite");
  let time = 1_000_000;
  let store = storage(file, () => time);
  await new store.Adapter("Client").upsert("legacy", { client_id: "legacy" });
  store.close();
  // As an earlier release left it: the record, and no lifetime row.
  const { DatabaseSync } = await import("node:sqlite");
  const raw = new DatabaseSync(file);
  raw.exec("DELETE FROM clients");
  raw.close();
  store = storage(file, () => time);
  time += 3601;
  store.prune();
  assert.ok(await new store.Adapter("Client").find("legacy"));
  time += 30 * 86400;
  store.prune();
  assert.equal(store.clientCount(), 0);
  store.close();
  await rm(dir, { recursive: true, force: true });
});

test("a full limiter table refuses new keys and keeps live counters", () => {
  let time = 0;
  const within = rateLimiter(4, () => time);
  assert.equal(within("shared", 1), true);
  assert.equal(within("shared", 1), false);
  // More callers than the table holds, in the same minute.
  for (const key of ["a", "b", "c"]) assert.equal(within(key, 5), true);
  assert.equal(within("d", 5), false);
  assert.equal(within("e", 5), false);
  // The shared counter was not reset by the crowd.
  assert.equal(within("shared", 1), false);
  // Next minute: old counters make room.
  time += 60000;
  assert.equal(within("d", 5), true);
  assert.equal(within("shared", 1), true);
});
