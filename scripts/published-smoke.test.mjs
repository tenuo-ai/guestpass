import assert from 'node:assert/strict';
import { test } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkManifest, checkRegistry, checkInstalled, checkCLI, retry } from './published-smoke.mjs';

const version = '1.2.3-rc.1';
function record() {
  return {
    server: {
      name: 'io.github.tenuo-ai/guestpass', version,
      remotes: [{ type: 'streamable-http', url: 'https://guest.tenuo.ai/mcp' }],
      packages: [{ registryType: 'npm', registryBaseUrl: 'https://registry.npmjs.org', identifier: '@tenuo/guestpass', version }],
    },
    _meta: { 'io.modelcontextprotocol.registry/official': { status: 'active', isLatest: true } },
  };
}

test('active latest registry entry matches both server and npm release', () => {
  checkRegistry(record(), version);
  checkManifest(record().server, version);
});

for (const [label, mutate, expected] of [
  ['stale server', r => { r.server.version = '1.2.2'; }, /server version: expected "1.2.3-rc.1", actual "1.2.2"/],
  ['stale npm reference', r => { r.server.packages[0].version = '1.2.2'; }, /npm version/],
  ['inactive latest', r => { r._meta['io.modelcontextprotocol.registry/official'].status = 'deprecated'; }, /registry status/],
  ['active historical entry', r => { r._meta['io.modelcontextprotocol.registry/official'].isLatest = false; }, /registry isLatest/],
  ['missing metadata', r => { delete r._meta; }, /actual missing/],
  ['wrong server', r => { r.server.name = 'other'; }, /server name/],
  ['missing npm reference', r => { r.server.packages = []; }, /npm package count/],
  ['ambiguous npm reference', r => { r.server.packages.push({ ...r.server.packages[0] }); }, /npm package count/],
  ['wrong package', r => { r.server.packages[0].identifier = '@other/guestpass'; }, /npm identifier/],
  ['private registry', r => { r.server.packages[0].registryBaseUrl = 'https://example.com'; }, /npm registry/],
  ['missing remote endpoint', r => { r.server.remotes = []; }, /streamable-http remote count/],
  ['wrong remote endpoint', r => { r.server.remotes[0].url = 'https://other.example/mcp'; }, /streamable-http remote url/],
]) {
  test(`rejects ${label}`, () => {
    const value = record(); mutate(value);
    assert.throws(() => checkRegistry(value, version), expected);
  });
}

test('propagation retries eventually succeed and stop immediately', async () => {
  let calls = 0; const waits = []; const logs = [];
  await retry('registry expected 1.2.3', () => { if (++calls < 3) throw new Error('actual 1.2.2'); }, {
    attempts: 4, delayMs: 15, sleep: async ms => waits.push(ms), log: message => logs.push(message),
  });
  assert.equal(calls, 3); assert.deepEqual(waits, [15, 15]);
  assert.match(logs[0], /registry expected 1.2.3: attempt 1\/4: actual 1.2.2/);
});

test('permanent failure is bounded and preserves the final actual result', async () => {
  let calls = 0; let waits = 0;
  await assert.rejects(retry('npm linux-arm64 expected 1.2.3', () => {
    calls++; throw new Error('actual missing binary');
  }, { attempts: 3, sleep: async () => { waits++; }, log: () => {} }), /npm linux-arm64 expected 1.2.3: failed after 3 attempts: actual missing binary/);
  assert.equal(calls, 3); assert.equal(waits, 2);
});

test('installed package checks reject missing, stale and foreign-platform binaries', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guestpass-smoke-test-'));
  const write = (name, value) => {
    const target = path.join(dir, 'node_modules', '@tenuo', name);
    fs.mkdirSync(target, { recursive: true });
    fs.writeFileSync(path.join(target, 'package.json'), JSON.stringify(value));
  };
  try {
    const wrapper = { name: '@tenuo/guestpass', version, optionalDependencies: { '@tenuo/guestpass-linux-arm64': version } };
    write('guestpass', wrapper);
    assert.throws(() => checkInstalled(dir, version, 'linux-arm64'), /guestpass-linux-arm64 installed/);
    write('guestpass-linux-arm64', { name: '@tenuo/guestpass-linux-arm64', version: '1.2.2' });
    assert.throws(() => checkInstalled(dir, version, 'linux-arm64'), /binary package version/);
    write('guestpass-linux-arm64', { name: '@tenuo/guestpass-linux-arm64', version });
    checkInstalled(dir, version, 'linux-arm64');
    write('guestpass', { ...wrapper, version: '1.2.2' });
    assert.throws(() => checkInstalled(dir, version, 'linux-arm64'), /wrapper version/);
    write('guestpass', { ...wrapper, optionalDependencies: {} });
    assert.throws(() => checkInstalled(dir, version, 'linux-arm64'), /matching optional dependency/);
    write('guestpass', wrapper);
    write('guestpass-linux-x64', { name: '@tenuo/guestpass-linux-x64', version });
    assert.throws(() => checkInstalled(dir, version, 'linux-arm64'), /guestpass-linux-x64 installed/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('CLI version must match exactly, including prerelease suffix', () => {
  checkCLI({ status: 0, stdout: `guestpass ${version} (build abc)\n` }, version);
  assert.throws(() => checkCLI({ status: 0, stdout: 'guestpass 1.2.3\n' }, version), /CLI version/);
  assert.throws(() => checkCLI({ status: 0, stdout: `guestpass ${version}0\n` }, version), /CLI version/);
  assert.throws(() => checkCLI({ status: 1, stdout: `guestpass ${version}\n` }, version), /CLI exit status/);
});

// Execute the actual workflow shell with fake registry/publisher commands so
// shell errexit cannot silently bypass verification after a duplicate publish.
test('workflow verifies the registry even after a failed publication', async () => {
  const { spawnSync } = await import('node:child_process');
  const workflow = fs.readFileSync(new URL('../.github/workflows/mcp-publish.yml', import.meta.url), 'utf8');
  const publishStep = workflow.split('      - name: Publish to Official MCP Registry\n')[1]
    .split('      - name: Verify the active latest MCP Registry entry\n')[0];
  const publishScript = publishStep.split('        run: |\n')[1]
    .split('\n').map(line => line.replace(/^ {10}/, '')).join('\n');
  const verifyScript = workflow.split('      - name: Verify the active latest MCP Registry entry\n')[1]
    .match(/^        run: (.+)$/m)[1];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guestpass-publish-test-'));
  try {
    fs.writeFileSync(path.join(dir, 'node'), `#!/bin/sh
printf 'registry %s\\n' "$*" >> "$CALLS"
case "$*" in
  *--attempts*) exit 1 ;;
esac
exit "$VERIFY_STATUS"
`, { mode: 0o755 });
    fs.writeFileSync(path.join(dir, 'mcp-publisher'), `#!/bin/sh
printf 'publisher %s\\n' "$*" >> "$CALLS"
if [ "$1" = publish ]; then exit "$PUBLISH_STATUS"; fi
`, { mode: 0o755 });
    for (const publishStatus of [0, 1]) {
      for (const verifyStatus of [0, 1]) {
        const calls = path.join(dir, 'calls');
        fs.writeFileSync(calls, '');
        const options = { cwd: dir, encoding: 'utf8', env: {
          ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}`,
          VERSION: version, CALLS: calls,
          PUBLISH_STATUS: String(publishStatus), VERIFY_STATUS: String(verifyStatus),
        } };
        const publish = spawnSync('bash', ['-e', '-o', 'pipefail', '-c', publishScript], options);
        assert.equal(publish.status, 0, publish.stderr);
        const verify = spawnSync('bash', ['-e', '-o', 'pipefail', '-c', verifyScript], options);
        assert.equal(verify.status, verifyStatus, verify.stderr);
        const observed = fs.readFileSync(calls, 'utf8').trim().split('\n');
        assert.equal(observed.length, 4);
        assert.match(observed[0], /--attempts 1$/);
        assert.equal(observed[2], 'publisher publish server.json');
        assert.equal(observed[3], `registry scripts/published-smoke.mjs --check registry --version ${version}`);
      }
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
