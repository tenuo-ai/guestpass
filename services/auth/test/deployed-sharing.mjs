// Explicitly opt-in: drives an already-provisioned isolated live deployment.
// Configuration and artifacts live in a private directory supplied by the owner.
// It creates/approves one invitation and revokes only that invitation's grant.
import assert from "node:assert/strict";
import { readFile, writeFile, stat } from "node:fs/promises";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import path from "node:path";
const execute = promisify(execFile);
const directory = process.env.GUESTPASS_REMOTE_TEST_DIR;
assert.ok(directory, "GUESTPASS_REMOTE_TEST_DIR is required");
assert.equal(
  (await stat(directory)).mode & 0o077,
  0,
  "test artifact directory must be private",
);
const config = JSON.parse(
  await readFile(path.join(directory, "deployment.json"), "utf8"),
);
assert.ok(
  config.namespace.startsWith("guestpass-validation-"),
  "use a dedicated validation namespace",
);
assert.ok(
  config.context.includes("tenuo-staging"),
  "this harness is restricted to staging",
);
for (const value of [config.gateway, config.issuer]) {
  const url = new URL(value);
  assert.ok(
    url.protocol === "https:" ||
      (url.protocol === "http:" &&
        url.hostname === "127.0.0.1" &&
        config.transport === "kubectl-port-forward"),
  );
}
const repository = fileURLToPath(new URL("../../../", import.meta.url));
const kubectl = config.kubectl || "/usr/local/bin/kubectl";
async function owner(...args) {
  const result = await execute(
    kubectl,
    [
      "--context",
      config.context,
      "-n",
      config.namespace,
      "exec",
      "deploy/guestpass-diagnostics",
      "--",
      "guestpass",
      "owner",
      "--control-file",
      "/work/session/owner.json",
      ...args,
    ],
    { timeout: 30000, maxBuffer: 4 * 1024 * 1024 },
  );
  return JSON.parse(result.stdout);
}
async function privateFile(name, value) {
  await writeFile(path.join(directory, name), value, {
    mode: 0o600,
    flag: "wx",
  });
}
async function waitFile(name, child, seconds = 180) {
  const deadline = Date.now() + seconds * 1000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null)
      throw Error("remote SDK client exited before " + name);
    try {
      await stat(path.join(directory, name));
      return;
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw Error("timed out waiting for " + name);
}
const initial = await owner("status");
assert.equal(
  initial.grants.length,
  0,
  "validation host must start without grants",
);
const selected = initial.manifest.items.filter((item) =>
  ["k8s_list", "k8s_get", "k8s_events"].includes(item.target.tool),
);
assert.equal(selected.length, 3);
const invitation = await owner(
  "invite",
  "--name",
  "Remote troubleshooting agent",
  "--items",
  selected.map((i) => i.id).join(","),
  "--seconds",
  "600",
);
assert.ok(invitation.link.startsWith(config.gateway + "/#guestpass2:"));
await privateFile("invitation.json", JSON.stringify(invitation));
const claim = await fetch(config.gateway + "/guest/claim", {
  method: "POST",
  headers: { origin: config.gateway, "content-type": "application/json" },
  body: JSON.stringify({ ticket: invitation.ticket }),
});
assert.equal(claim.status, 200);
const cookieName = config.gateway.startsWith("https:")
  ? "__Host-guestpass="
  : "guestpass=";
const cookie = claim.headers
  .getSetCookie()
  .find((c) => c.startsWith(cookieName))
  .split(";")[0];
const connection = (await claim.json()).id;
async function state() {
  const response = await fetch(
    config.gateway + "/guest/state?id=" + encodeURIComponent(connection),
    { headers: { cookie } },
  );
  assert.equal(response.status, 200);
  return response.json();
}
assert.equal((await state()).pending, true);
const pending = (await owner("status")).pending;
assert.equal(pending.length, 1);
assert.equal(
  pending[0].holder,
  (await state()).holder,
  "compare key at the guest and owner boundaries",
);
assert.equal(pending[0].custody, config.gateway);
let revoked = false,
  client;
try {
  await owner("approve", pending[0].id, "--holder", pending[0].holder);
  assert.equal((await state()).pending, false);
  console.log(
    "PASS: invitation, browser claim, key comparison and explicit owner approval",
  );
  const authorization = await execute(
    process.execPath,
    [fileURLToPath(new URL("./gateway-flow.mjs", import.meta.url))],
    {
      env: {
        ...process.env,
        AUTH_ISSUER: config.issuer,
        GATEWAY_ORIGIN: config.gateway,
        TEST_CONNECTION: connection,
        TEST_COOKIE: cookie,
      },
      timeout: 60000,
      maxBuffer: 1024 * 1024,
    },
  );
  assert.ok(
    authorization.stdout.trim().length > 20,
    "OAuth token was not issued",
  );
  await privateFile("access-token", authorization.stdout.trim());
  await privateFile(
    "client.json",
    JSON.stringify({
      resource: config.gateway + "/mcp",
      namespace: config.namespace,
      transport: config.transport,
    }),
  );
  console.log(
    "PASS: real OAuth/PKCE and explicit client consent (" +
      (config.transport || "public HTTPS") +
      ")",
  );
  client = spawn(
    "cargo",
    [
      "test",
      "-p",
      "guestpass",
      "--offline",
      "deployed_kubernetes_oauth_client",
      "--",
      "--ignored",
      "--nocapture",
    ],
    { cwd: repository, env: process.env, stdio: ["ignore", "pipe", "pipe"] },
  );
  let output = "";
  client.stdout.on("data", (chunk) => {
    output += chunk.toString();
  });
  client.stderr.on("data", (chunk) => {
    output += chunk.toString();
  });
  const finished = new Promise((resolve, reject) => {
    client.on("error", reject);
    client.on("exit", (code) => resolve(code));
  });
  await waitFile("client-ready", client);
  console.log(
    "READY: remote observations.json is available; waiting for agent-diagnosis.json before revoking",
  );
  await waitFile("agent-diagnosis.json", client, 120);
  const diagnosis = JSON.parse(
    await readFile(path.join(directory, "agent-diagnosis.json"), "utf8"),
  );
  assert.ok(
    diagnosis.finding && diagnosis.evidence?.length,
    "agent diagnosis must cite observed evidence",
  );
  console.log(
    "PASS: remote troubleshooting diagnosis recorded before owner revocation",
  );
  await owner("revoke", pending[0].id);
  revoked = true;
  await privateFile("owner-revoked", "revoked");
  const exitCode = await finished;
  await privateFile("client.log", output);
  assert.equal(
    exitCode,
    0,
    "remote SDK validation failed; inspect private client log",
  );
  await stat(path.join(directory, "revocation-verified"));
  console.log(
    "PASS: same OAuth token and already-connected MCP client cannot list or call after revocation",
  );
  const end = await owner("status");
  assert.equal(
    end.grants.find((g) => g.grant.id === pending[0].id).active,
    false,
  );
  await privateFile("owner-final.json", JSON.stringify(end, null, 2));
  await privateFile("root-key", initial.root);
  await owner("stop");
  assert.match(initial.session, /^[A-Za-z0-9_-]+$/);
  const evidencePath =
    "/work/session/.guestpass/sharing-" + initial.session + ".json";
  let evidence;
  for (let attempt = 0; attempt < 30; attempt++) {
    const result = await execute(
      kubectl,
      [
        "--context",
        config.context,
        "-n",
        config.namespace,
        "exec",
        "deploy/guestpass-diagnostics",
        "--",
        "cat",
        evidencePath,
      ],
      { timeout: 10000, maxBuffer: 8 * 1024 * 1024 },
    ).catch(() => null);
    if (result) {
      const value = JSON.parse(result.stdout);
      if (value.events.at(-1)?.event?.kind === "closed") {
        evidence = result.stdout;
        break;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  assert.ok(
    evidence,
    "sealed evidence was not available after stopping the host",
  );
  await privateFile("evidence.json", evidence);
  const verification = await execute(
    path.join(repository, "target/debug/guestpass"),
    [
      "verify-session",
      path.join(directory, "evidence.json"),
      "--root",
      initial.root,
    ],
    { timeout: 10000 },
  );
  assert.ok(verification.stdout.includes("Closing checkpoint: present"));
  console.log(
    "PASS: host stopped and exported evidence verifies against the original root key",
  );
} finally {
  if (client && client.exitCode === null) client.kill("SIGTERM");
  if (!revoked) await owner("revoke", pending[0].id).catch(() => {});
}
