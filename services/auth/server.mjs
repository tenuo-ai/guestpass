import { createServer } from "node:http";
import { generateKeyPairSync, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, chmodSync } from "node:fs";
import { dirname } from "node:path";
import { isIP } from "node:net";
import { fileURLToPath } from "node:url";
import { Provider, errors, interactionPolicy } from "oidc-provider";
import { storage } from "./storage.mjs";

function requireValue(condition, message = "invalid request") {
  if (!condition) throw new Error(message);
}
function origin(value) {
  const url = new URL(value);
  requireValue(
    url.origin === value &&
      !url.username &&
      !url.password &&
      (url.protocol === "https:" ||
        (url.protocol === "http:" &&
          ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))),
    "use HTTPS origins or loopback HTTP",
  );
  return value;
}
const FORBIDDEN_SCHEMES = new Set([
  "javascript:",
  "vbscript:",
  "data:",
  "blob:",
  "file:",
  "about:",
  "mailto:",
  "tel:",
  "sms:",
  "ftp:",
  "ws:",
  "wss:",
]);
// Custom app URI scheme for native desktop MCP clients (RFC 8252 Section 7.1),
// such as cursor:// or vscode://, excluding browser-executable schemes.
function isNativeCustomScheme(value) {
  try {
    const url = new URL(value);
    return (
      url.protocol !== "https:" &&
      url.protocol !== "http:" &&
      !FORBIDDEN_SCHEMES.has(url.protocol) &&
      !url.hash &&
      Boolean(url.host || (url.pathname && url.pathname !== "/"))
    );
  } catch {
    return false;
  }
}
// A redirect address over HTTPS, loopback HTTP, or a native app custom scheme.
function allowedRedirectUri(value) {
  try {
    const url = new URL(value);
    if (url.hash) return false;
    return (
      url.protocol === "https:" ||
      (url.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) ||
      isNativeCustomScheme(value)
    );
  } catch {
    return false;
  }
}
function authorized(header, secret) {
  const expected = Buffer.from(`Bearer ${secret}`),
    actual = Buffer.from(header ?? "");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
async function raw(req) {
  let size = 0;
  const parts = [];
  for await (const chunk of req) {
    size += chunk.length;
    requireValue(size <= 65536, "body too large");
    parts.push(chunk);
  }
  return Buffer.concat(parts);
}
async function body(req) {
  return JSON.parse((await raw(req)).toString());
}
// An answer made before the whole request came says the connection
// closes: nothing waits for the rest of the request.
function closing(res) {
  const { req } = res;
  // A request with no body is whole once its headers are in, though Node
  // marks it complete only after the handler's first step.
  const body =
    req.headers["transfer-encoding"] !== undefined ||
    Number(req.headers["content-length"] ?? 0) > 0;
  return body && !req.complete ? { connection: "close" } : {};
}
function json(res, status, value) {
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...closing(res),
  });
  res.end(JSON.stringify(value));
}

// Counts per key and minute. A counter lives until its minute ends: when
// the table is full, only counters of past minutes make room, and a key
// that still finds none is refused. Load never resets a live counter.
export function rateLimiter(capacity = 4096, clock = Date.now) {
  const rates = new Map();
  return function within(key, most) {
    const minute = Math.floor(clock() / 60000);
    let entry = rates.get(key);
    if (!entry || entry.minute !== minute) {
      if (!entry && rates.size >= capacity) {
        for (const [other, { minute: counted }] of rates)
          if (counted !== minute) rates.delete(other);
        if (rates.size >= capacity) return false;
      }
      entry = { minute, n: 0 };
      rates.set(key, entry);
    }
    return ++entry.n <= most;
  };
}

export async function startAuth({
  issuer,
  gateway,
  secret,
  database,
  publicPort = 4444,
  adminPort = 4445,
  host = "127.0.0.1",
  proxy = false,
  // How long a request and its headers may take to arrive, and how often
  // that is looked at (Node's default is every thirty seconds).
  timeouts = { request: 15000, headers: 10000, checked: 5000 },
}) {
  origin(issuer);
  origin(gateway);
  requireValue(
    typeof secret === "string" && secret.length >= 43,
    "admin secret must contain at least 256 random bits",
  );
  process.umask(0o077);
  mkdirSync(dirname(database), { recursive: true, mode: 0o700 });
  const store = storage(database);
  chmodSync(database, 0o600);
  const resource = `${gateway}/mcp`;
  const jwks = store.setting("jwks", () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    return {
      keys: [
        {
          ...privateKey.export({ format: "jwk" }),
          use: "sig",
          alg: "RS256",
          kid: randomBytes(16).toString("hex"),
        },
      ],
    };
  });
  const cookieKeys = store.setting("cookies", () => [
    randomBytes(32).toString("base64url"),
  ]);
  const policy = interactionPolicy.base();
  // A previously logged-in browser must still select/approve a connection on
  // each authorization. Never silently reuse another invitation's authority.
  policy
    .get("login")
    .checks.push(
      new interactionPolicy.Check(
        "guestpass_connection",
        "Choose an approved connection",
        (ctx) => !ctx.oidc.result?.login,
      ),
    );
  const provider = new Provider(issuer, {
    adapter: store.Adapter,
    jwks,
    cookies: { keys: cookieKeys },
    clients: [
      {
        client_id: "guestpass-gateway",
        client_secret: secret,
        grant_types: [],
        response_types: [],
        redirect_uris: [],
        token_endpoint_auth_method: "client_secret_basic",
      },
    ],
    scopes: ["openid", "offline_access", "guestpass"],
    responseTypes: ["code"],
    clientAuthMethods: ["none", "client_secret_basic", "client_secret_post"],
    pkce: { required: () => true },
    features: {
      devInteractions: { enabled: false },
      registration: { enabled: true },
      revocation: {
        enabled: true,
        allowedPolicy: (_ctx, client, token) =>
          client.clientId === token.clientId,
      },
      introspection: {
        enabled: true,
        allowedPolicy: (_ctx, client, token) =>
          client.clientId === "guestpass-gateway" &&
          token.kind === "AccessToken",
      },
      resourceIndicators: {
        enabled: true,
        defaultResource: () => {
          throw new errors.InvalidTarget("resource is required");
        },
        useGrantedResource: () => true,
        getResourceServerInfo: (_ctx, value) => {
          if (value !== resource) throw new errors.InvalidTarget();
          return {
            scope: "guestpass",
            audience: resource,
            accessTokenTTL: 300,
            accessTokenFormat: "opaque",
          };
        },
      },
    },
    interactions: {
      policy,
      // The provider's interaction cookie is scoped to this path on our own
      // origin; `/interaction/:uid/complete` below reads it back.
      url: (_ctx, interaction) => `${issuer}/interaction/${interaction.uid}`,
    },
    renderError: async (ctx) => {
      ctx.type = "html";
      ctx.body =
        "<!doctype html><title>Connection unavailable</title><h1>Connection unavailable</h1><p>Return to your MCP client and try connecting again.</p>";
    },
    findAccount: (_ctx, id) =>
      /^[A-Za-z0-9_-]{43}$/.test(id)
        ? { accountId: id, claims: async () => ({ sub: id }) }
        : undefined,
    issueRefreshToken: (_ctx, client) =>
      client.grantTypeAllowed("refresh_token"),
    rotateRefreshToken: () => true,
    ttl: {
      AccessToken: 300,
      AuthorizationCode: 120,
      Interaction: 600,
      Grant: 86400,
      RefreshToken: 86400,
      Session: 86400,
      RegistrationAccessToken: 86400,
    },
    extraClientMetadata: {
      properties: ["guestpass_policy"],
      validator(ctx, _key, _value, metadata) {
        // The introspection client is static. Dynamic clients must use the
        // authorization-code flow with PKCE and simple client auth (public or
        // shared secret), without remote key fetching.
        if (
          ctx &&
          (!["none", "client_secret_basic", "client_secret_post"].includes(
            metadata.token_endpoint_auth_method,
          ) ||
            metadata.jwks_uri ||
            metadata.sector_identifier_uri ||
            metadata.request_uris?.length ||
            metadata.grant_types?.some(
              (g) => !["authorization_code", "refresh_token"].includes(g),
            ))
        ) {
          throw new errors.InvalidClientMetadata(
            "only authorization-code clients with none, client_secret_basic, or client_secret_post auth are supported",
          );
        }
        // The name is shown to the person who approves: a short line of
        // plain text. The result goes over HTTPS, or to this computer.
        const name = metadata.client_name;
        if (
          ctx &&
          name !== undefined &&
          (typeof name !== "string" ||
            name.length > 80 ||
            /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(name))
        ) {
          throw new errors.InvalidClientMetadata(
            "client_name must be at most 80 characters of plain text",
          );
        }
        if (ctx && !(metadata.redirect_uris ?? []).every(allowedRedirectUri)) {
          throw new errors.InvalidClientMetadata(
            "redirect_uris must use HTTPS, loopback HTTP, or a native app scheme",
          );
        }
      },
    },
  });
  provider.proxy = proxy;
  provider.on("server_error", () =>
    console.error("OAuth provider request failed"),
  );
  const callback = provider.callback();
  // Bound state creation and request volume per caller. Without a proxy the
  // caller is the socket address. Behind our own proxy (TRUST_PROXY) every
  // socket is the proxy, which appends the address it saw: the last entry of
  // X-Forwarded-For is the proxy's word, never the client's. Registrations
  // also share one budget, so many callers together stay under the client cap.
  const within = rateLimiter();
  function caller(req) {
    if (proxy) {
      const last = String(req.headers["x-forwarded-for"] ?? "")
        .split(",")
        .pop()
        .trim();
      if (isIP(last)) return last;
    }
    return req.socket.remoteAddress;
  }
  function limit(req, path) {
    if (path !== "/reg") return within(`${caller(req)}:requests`, 600);
    return (
      within(`${caller(req)}:registration`, 20) && within("registration", 100)
    );
  }
  // Requests one caller has in progress, so that no one address holds every
  // connection. Counted until the response's connection is done with it.
  const inProgress = new Map();
  function begin(req, res) {
    const who = caller(req),
      now = inProgress.get(who) ?? 0;
    if (now >= 16) return false;
    inProgress.set(who, now + 1);
    res.once("close", () => {
      const left = inProgress.get(who) - 1;
      if (left > 0) inProgress.set(who, left);
      else inProgress.delete(who);
    });
    return true;
  }
  // Serialize token mutations within this single-process deployment. This also
  // makes parallel code/refresh replay fail closed across await boundaries.
  let mutation = Promise.resolve();
  let queued = 0;
  async function serialized(work) {
    requireValue(queued < 64, "capacity reached");
    queued++;
    const previous = mutation;
    let release;
    mutation = new Promise((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await work();
    } finally {
      queued--;
      release();
    }
  }
  async function interaction(kind, challenge) {
    requireValue(
      ["login", "consent"].includes(kind) &&
        typeof challenge === "string" &&
        /^[A-Za-z0-9_-]{1,128}$/.test(challenge),
    );
    const current = await provider.Interaction.find(challenge);
    requireValue(
      current && !current.result && current.prompt.name === kind,
      "interaction expired or already accepted",
    );
    const p = current.params;
    requireValue(
      p.resource === resource &&
        p.response_type === "code" &&
        p.code_challenge_method === "S256" &&
        /^[A-Za-z0-9_-]{43}$/.test(p.code_challenge),
    );
    requireValue(p.scope?.split(" ").includes("guestpass"));
    const client = await provider.Client.find(p.client_id);
    requireValue(client);
    return { current, client };
  }
  // An approval made at the gateway waits here. It takes effect only when
  // the browser that approved (it alone receives the token) also holds the
  // provider's interaction cookie, which only the browser that started the
  // authorization has. One browser must be both.
  const decisions = new Map(),
    decided = new Map();
  function forget(token) {
    const decision = decisions.get(token);
    decisions.delete(token);
    if (decision && decided.get(decision.uid) === token)
      decided.delete(decision.uid);
    return decision;
  }
  function decide(uid, decision) {
    const now = Date.now();
    for (const [token, { expires }] of decisions)
      if (expires <= now) forget(token);
    requireValue(!decided.has(uid), "interaction already accepted");
    requireValue(decisions.size < 1024, "capacity reached");
    const token = randomBytes(32).toString("base64url");
    decisions.set(token, { ...decision, uid, expires: now + 120000 });
    decided.set(uid, token);
    return `${issuer}/interaction/${uid}/complete?token=${token}`;
  }
  async function complete(req, res, uid, token) {
    // Spent on first use, whatever the outcome.
    const decision = forget(token);
    requireValue(
      decision && decision.uid === uid && decision.expires > Date.now(),
    );
    const held = await provider.interactionDetails(req, res);
    requireValue(held.uid === uid);
    const { current } = await interaction(decision.kind, uid);
    let result;
    if (decision.kind === "login") {
      result = { login: { accountId: decision.subject, remember: false } };
    } else {
      const grant = new provider.Grant({
        accountId: current.session.accountId,
        clientId: current.params.client_id,
      });
      grant.addResourceScope(resource, "guestpass");
      grant.addOIDCScope("guestpass");
      if (decision.offline) grant.addOIDCScope("offline_access");
      store.clientUsed(current.params.client_id);
      if (current.params.scope.split(" ").includes("openid"))
        grant.addOIDCScope("openid");
      result = {
        ...current.lastSubmission,
        consent: { grantId: await grant.save() },
      };
    }
    await provider.interactionFinished(req, res, result, {
      mergeWithLastSubmission: false,
    });
  }
  function unavailable(res) {
    if (res.headersSent) return res.end();
    res.writeHead(400, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...closing(res),
    });
    res.end(
      "<!doctype html><title>Connection unavailable</title><h1>Connection unavailable</h1><p>Return to your MCP client and try connecting again.</p>",
    );
  }
  const checked = { connectionsCheckingInterval: timeouts.checked };
  const admin = createServer(checked, async (req, res) => {
    try {
      const url = new URL(req.url, "http://admin");
      if (url.pathname === "/token/introspection" && req.method === "POST") {
        // Standard provider endpoint authenticates the dedicated resource client.
        return callback(req, res);
      }
      if (!authorized(req.headers.authorization, secret))
        return json(res, 401, { error: "unauthorized" });
      await serialized(async () => {
        const match = /^\/interactions\/(login|consent)(\/(?:accept|reject))?$/.exec(
          url.pathname,
        );
        requireValue(match);
        const kind = match[1];
        const { current, client } = await interaction(
          kind,
          url.searchParams.get(`${kind}_challenge`),
        );
        if (!match[2] && req.method === "GET") {
          return json(res, 200, {
            request_url: `${issuer}/auth?${new URLSearchParams(current.params)}`,
            requested_scope: current.params.scope.split(" "),
            requested_resources: [resource],
            subject: current.session?.accountId,
            // Where this authorization sends its result: the one address
            // in use, not every address the client registered.
            redirect_uri: current.params.redirect_uri,
            client: {
              client_name: client.clientName,
              redirect_uris: client.redirectUris,
            },
          });
        }
        requireValue(match[2] && req.method === "PUT");
        if (match[2] === "/reject") {
          await body(req);
          current.result = {error:"access_denied"};
          await current.persist();
          return json(res,200,{redirect_to:current.returnTo});
        }
        const input = await body(req);
        let decision;
        if (kind === "login") {
          requireValue(/^[A-Za-z0-9_-]{43}$/.test(input.subject));
          decision = { kind, subject: input.subject };
        } else {
          requireValue(
            input.grant_access_token_audience?.length === 1 &&
              input.grant_access_token_audience[0] === resource,
          );
          requireValue(
            input.grant_scope?.includes("guestpass") &&
              input.grant_scope.every(
                (s) =>
                  ["guestpass", "offline_access"].includes(s) &&
                  current.params.scope.split(" ").includes(s),
              ),
          );
          decision = {
            kind,
            offline: input.grant_scope.includes("offline_access"),
          };
        }
        // Nothing is written to the interaction yet: see `complete`.
        json(res, 200, { redirect_to: decide(current.uid, decision) });
      });
    } catch {
      if (!res.headersSent) json(res, 400, { error: "invalid_request" });
      else res.end();
    }
  });
  const publicServer = createServer(checked, async (req, res) => {
    try {
      const url = new URL(req.url, issuer),
        path = url.pathname;
      if (req.headers.host !== new URL(issuer).host)
        return json(res, 400, { error: "invalid_host" });
      if (path.startsWith("/interactions/") || path.startsWith("/admin/"))
        return json(res, 404, { error: "not_found" });
      if (path === "/health") return json(res, 200, { ok: true });
      if (!begin(req, res))
        return json(res, 429, { error: "temporarily_unavailable" });
      if (
        !limit(req, path) ||
        (path === "/reg" &&
          req.method === "POST" &&
          store.clientCount() >= 10000)
      )
        return json(res, 429, { error: "temporarily_unavailable" });
      if (Number(req.headers["content-length"] ?? 0) > 65536)
        return json(res, 413, { error: "invalid_request" });
      const step = /^\/interaction\/([A-Za-z0-9_-]{1,128})(\/complete)?$/.exec(
        path,
      );
      if (step) {
        try {
          requireValue(req.method === "GET");
          if (step[2]) {
            const token = url.searchParams.get("token");
            requireValue(/^[A-Za-z0-9_-]{43}$/.test(token ?? ""));
            return await serialized(() => complete(req, res, step[1], token));
          }
          // First stop of an interaction: hand the browser that started it
          // to the gateway's login or consent page.
          const held = await provider.interactionDetails(req, res);
          requireValue(held.uid === step[1]);
          const kind = held.prompt.name;
          requireValue(["login", "consent"].includes(kind));
          res.writeHead(303, {
            location: `${gateway}/${kind}?${kind}_challenge=${encodeURIComponent(held.uid)}`,
            "cache-control": "no-store",
            ...closing(res),
          });
          return res.end();
        } catch {
          return unavailable(res);
        }
      }
      if (
        req.method === "POST" &&
        ["/token", "/token/revocation"].includes(path)
      ) {
        try {
          // The body is read before the turn is taken: a turn is for the
          // work, not for the wait. The provider takes a body read for it
          // from `req.body`, as the bytes that came.
          req.body = await raw(req);
          await serialized(
            () =>
              new Promise((resolve) => {
                // Gone while it waited: there is no one to answer, and no
                // close left to wait for.
                if (res.destroyed || req.socket.destroyed) return resolve();
                res.once("close", resolve);
                callback(req, res);
              }),
          );
        } catch {
          if (!res.headersSent)
            json(res, 503, { error: "temporarily_unavailable" });
        }
      } else if (req.method === "POST" && path === "/reg") {
        // Desktop MCP clients (Cursor, VS Code, Windsurf) register custom-scheme
        // callbacks without always setting application_type="native".
        const bytes = await raw(req);
        let bodyBytes = bytes;
        try {
          const parsed = JSON.parse(bytes.toString());
          if (
            parsed &&
            typeof parsed === "object" &&
            !Array.isArray(parsed) &&
            parsed.application_type === undefined &&
            Array.isArray(parsed.redirect_uris) &&
            parsed.redirect_uris.some(isNativeCustomScheme)
          ) {
            bodyBytes = Buffer.from(
              JSON.stringify({ ...parsed, application_type: "native" }),
            );
          }
        } catch {
          // Let oidc-provider report invalid JSON normally.
        }
        req.body = bodyBytes;
        callback(req, res);
      } else callback(req, res);
    } catch {
      if (!res.headersSent) json(res, 400, { error: "invalid_request" });
      else res.end();
    }
  });
  for (const server of [publicServer, admin]) {
    server.requestTimeout = timeouts.request;
    server.headersTimeout = timeouts.headers;
    server.maxConnections = 128;
  }
  const listen = (server, port) =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, resolve);
    });
  try {
    await listen(admin, adminPort);
    await listen(publicServer, publicPort);
  } catch (error) {
    admin.close();
    publicServer.close();
    store.close();
    throw error;
  }
  const cleanup = setInterval(() => store.prune(), 60000);
  cleanup.unref();
  return {
    provider,
    store,
    publicServer,
    admin,
    async close() {
      clearInterval(cleanup);
      await Promise.all(
        [publicServer, admin].map(
          (server) =>
            new Promise((resolve) => {
              server.close(resolve);
              server.closeAllConnections();
            }),
        ),
      );
      store.close();
    },
  };
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const secret = readFileSync(process.env.AUTH_SECRET_FILE, "utf8").trim();
  const app = await startAuth({
    issuer: process.env.AUTH_ISSUER,
    gateway: process.env.GATEWAY_ORIGIN,
    secret,
    database: process.env.AUTH_DATABASE ?? "/data/auth.sqlite",
    publicPort: Number(process.env.PORT ?? 4444),
    adminPort: Number(process.env.ADMIN_PORT ?? 4445),
    host: process.env.LISTEN_HOST ?? "0.0.0.0",
    proxy: process.env.TRUST_PROXY === "true",
  });
  console.log("Guestpass authorization service listening");
  for (const signal of ["SIGINT", "SIGTERM"])
    process.once(signal, () => app.close().then(() => process.exit(0)));
}
