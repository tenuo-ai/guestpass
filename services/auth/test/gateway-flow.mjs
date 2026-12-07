// Test driver: real OAuth endpoints + Guestpass browser admission/consent API.
// stdout is consumed privately by Rust's integration test, never logged.
import assert from "node:assert/strict";
import { CookieJar } from "tough-cookie";
import { createHash, randomBytes } from "node:crypto";
const {
  AUTH_ISSUER: issuer,
  GATEWAY_ORIGIN: gateway,
  TEST_CONNECTION: connection,
  TEST_COOKIE: cookie,
} = process.env;
const jar = new CookieJar();
await jar.setCookie(
  `${cookie}; Path=/${gateway.startsWith("https:") ? "; Secure" : ""}`,
  gateway,
);
async function request(url, options = {}) {
  const headers = {
    cookie: await jar.getCookieString(url),
    ...options.headers,
  };
  const response = await fetch(url, {
    redirect: "manual",
    ...options,
    headers,
  });
  for (const value of response.headers.getSetCookie())
    await jar.setCookie(value, url);
  return response;
}
async function post(path, data) {
  const response = await request(gateway + path, {
    method: "POST",
    headers: { origin: gateway, "content-type": "application/json" },
    body: JSON.stringify(data),
  });
  assert.equal(response.status, 200, `Guestpass ${path} refused consent`);
  return response.json();
}
const discovery = await (
  await request(issuer + "/.well-known/oauth-authorization-server")
).json();
const callback = "http://127.0.0.1:62791/callback";
const registered = await request(discovery.registration_endpoint, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    client_name: "Live SDK test",
    redirect_uris: [callback],
    token_endpoint_auth_method: "none",
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
  }),
});
assert.equal(registered.status, 201);
const client = await registered.json();
const verifier = randomBytes(32).toString("base64url"),
  state = randomBytes(32).toString("base64url");
let location =
  discovery.authorization_endpoint +
  "?" +
  new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: callback,
    response_type: "code",
    scope: "guestpass offline_access",
    resource: gateway + "/mcp",
    code_challenge_method: "S256",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    state,
  });
let code;
for (let i = 0; i < 10; i++) {
  const response = await request(location);
  assert.ok([302, 303].includes(response.status));
  location = new URL(response.headers.get("location"), issuer).href;
  if (location.startsWith(callback + "?")) {
    const url = new URL(location);
    assert.equal(url.searchParams.get("state"), state);
    if (process.env.TEST_DENY === "1") {
      assert.equal(url.searchParams.get("error"), "access_denied");
      process.stdout.write("denied");
      process.exit(0);
    }
    code = url.searchParams.get("code");
    break;
  }
  if (location.startsWith(gateway + "/")) {
    const query = new URL(location).search.slice(1);
    const preview = await post("/guest/authorize", { query, connection });
    assert.ok(preview.client);
    assert.ok(preview.tools.length > 0, "consent must show the granted tools");
    assert.ok(
      preview.expires > Date.now() / 1000,
      "consent must show live expiry",
    );
    // A different browser must not be able to consent to this connection.
    const denied = await fetch(gateway + "/oauth/approve", {
      method: "POST",
      headers: {
        origin: gateway,
        "content-type": "application/json",
        cookie: "guestpass=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
      body: JSON.stringify({ query, connection }),
    });
    assert.equal(denied.status, 400);
    location = (
      await post(
        process.env.TEST_DENY === "1" && preview.kind === "consent"
          ? "/oauth/deny"
          : "/oauth/approve",
        { query, connection },
      )
    ).redirect;
  }
}
assert.ok(code, "missing authorization code");
const response = await request(discovery.token_endpoint, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    client_id: client.client_id,
    grant_type: "authorization_code",
    code,
    code_verifier: verifier,
    redirect_uri: callback,
    resource: gateway + "/mcp",
  }),
});
assert.equal(response.status, 200);
const tokens = await response.json();
assert.ok(tokens.access_token && tokens.refresh_token);
process.stdout.write(tokens.access_token);
