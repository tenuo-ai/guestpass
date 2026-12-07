#!/usr/bin/env node
// Installs the packed npm packages as `npx @tenuo/guestpass` would and runs them:
// npm picks this machine's platform package from the launcher's optional
// dependencies, the launcher finds it, checks its checksum and runs it,
// and refuses a binary that was changed or that others can write.
//
//   node scripts/npm-smoke.mjs --version 0.1.3 --packages <dir>
//
// <dir> holds what scripts/npm-pack.mjs wrote. Nothing is fetched from a
// registry: the platform packages resolve to these tarballs, so a package
// someone else published under one of the names is never installed.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PLATFORMS = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64'];

function die(message) {
  process.stderr.write(`npm-smoke: ${message}\n`);
  process.exit(1);
}

const opts = {};
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 2) {
  if (argv[i + 1] === undefined) die(`${argv[i]} needs a value`);
  if (argv[i] === '--version') opts.version = argv[i + 1];
  else if (argv[i] === '--packages') opts.packages = path.resolve(argv[i + 1]);
  else die(`unknown argument ${argv[i]}`);
}
if (!opts.version || !opts.packages) die('--version and --packages are required');

const here = `${process.platform}-${process.arch}`;
if (!PLATFORMS.includes(here)) die(`no guestpass build for ${here}`);
// npm names a scoped package's tarball after its scope: tenuo-guestpass-….
const tarball = (name) => path.join(opts.packages, `tenuo-${name}-${opts.version}.tgz`);
const launcher = tarball('guestpass');
if (!fs.existsSync(launcher)) die(`${launcher} is missing`);
if (!fs.existsSync(tarball(`guestpass-${here}`))) die(`no package for ${here} in ${opts.packages}`);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guestpass-npm-smoke-'));
const overrides = {};
for (const p of PLATFORMS) {
  if (fs.existsSync(tarball(`guestpass-${p}`))) overrides[`@tenuo/guestpass-${p}`] = `file:${tarball(`guestpass-${p}`)}`;
}
fs.writeFileSync(
  path.join(dir, 'package.json'),
  `${JSON.stringify(
    { name: 'guestpass-npm-smoke', private: true, dependencies: { '@tenuo/guestpass': `file:${launcher}` }, overrides },
    null,
    2,
  )}\n`,
);

function run(cmd, args, env = {}) {
  return spawnSync(cmd, args, { cwd: dir, encoding: 'utf8', env: { ...process.env, ...env } });
}

// An address nothing listens on: any registry request fails the install.
const npm = run('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts'], {
  npm_config_registry: 'http://127.0.0.1:9/',
  npm_config_cache: path.join(dir, '.npm-cache'),
});
if (npm.status !== 0) die(`npm install failed:\n${npm.stdout}${npm.stderr}`);

const modules = path.join(dir, 'node_modules', '@tenuo');
for (const p of PLATFORMS) {
  const installed = fs.existsSync(path.join(modules, `guestpass-${p}`, 'package.json'));
  if (installed !== (p === here)) die(`@tenuo/guestpass-${p} is ${installed ? '' : 'not '}installed on ${here}`);
}

const guestpass = path.join(dir, 'node_modules', '.bin', 'guestpass');
const ok = run(guestpass, ['--version']);
if (ok.status !== 0 || !ok.stdout.startsWith(`guestpass ${opts.version} `)) {
  die(`guestpass --version: status ${ok.status}\n${ok.stdout}${ok.stderr}`);
}
process.stdout.write(`npm-smoke: ${ok.stdout.trim()}, from @tenuo/guestpass-${here}\n`);

// Exercise the installed npm launcher and the real share identity path.
// Empty credentials and EOF stop at manual identity, before any GitHub API
// call. A PATH regression executes the marker even when no session is shared.
const marker = path.join(dir, 'untrusted-gh-ran');
const fakeGh = path.join(dir, 'node_modules', '.bin', 'gh');
fs.writeFileSync(fakeGh, '#!/bin/sh\nprintf ran > "$GUESTPASS_TEST_MARKER"\nexit 1\n', { mode: 0o755 });
const emptyHome = path.join(dir, 'empty-home');
const selectedProject = path.join(dir, 'selected-project');
fs.mkdirSync(emptyHome);
fs.mkdirSync(selectedProject);
fs.writeFileSync(path.join(selectedProject, 'package.json'), '{}\n');
const share = spawnSync(guestpass, ['share', 'fixture/repo#1', '--project', selectedProject], {
  cwd: dir, input: '', encoding: 'utf8', timeout: 30000,
  env: {
    PATH: `${path.dirname(fakeGh)}${path.delimiter}${process.env.PATH || ''}`,
    HOME: emptyHome, GH_CONFIG_DIR: emptyHome, XDG_CONFIG_HOME: emptyHome,
    GUESTPASS_TEST_MARKER: marker,
  },
});
if (fs.existsSync(marker) || share.status === 0 || !share.stderr?.includes('no username given')) {
  die(`share did not safely stop at manual identity: ${share.status}\n${share.stderr}`);
}
process.stdout.write('npm-smoke: share never executed project gh before declining identity\n');

// The launcher must refuse what it should not run.
const binary = path.join(modules, `guestpass-${here}`, 'bin', 'guestpass');
const original = fs.readFileSync(binary);
function refuses(change, why, expect) {
  change();
  const r = run(guestpass, ['--version']);
  fs.writeFileSync(binary, original);
  fs.chmodSync(binary, 0o755);
  if (r.status === 0 || !r.stderr.includes(expect)) {
    die(`a binary ${why} was not refused: status ${r.status}\n${r.stdout}${r.stderr}`);
  }
  process.stdout.write(`npm-smoke: refused a binary ${why}\n`);
}
refuses(() => fs.appendFileSync(binary, '\n'), 'that was changed', 'does not match the checksum');
refuses(() => fs.chmodSync(binary, 0o775), 'that others can write', 'writable by others');

fs.rmSync(dir, { recursive: true, force: true });
