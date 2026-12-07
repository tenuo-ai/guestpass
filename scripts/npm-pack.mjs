#!/usr/bin/env node
// Packs the npm launcher (@tenuo/guestpass) and the four platform packages
// (@tenuo/guestpass-<platform>) from a release's binaries, ready to publish.
//
//   node scripts/npm-pack.mjs --version 0.1.3 --binaries <dir> --out <dir>
//
// <dir> holds the release assets: guestpass-{linux,macos}-{x64,arm64} and
// SHA256SUMS, as `gh release download v0.1.3 -R tenuo-ai/guestpass` or the
// release workflow's build artifacts leave them. Each binary must match its
// SHA256SUMS line; the launcher's checksums.json is written from them.
//
// To try it with a binary built here (only that platform is packed):
//
//   node scripts/npm-pack.mjs --version 0.1.3 --out <dir> \
//     --local darwin-arm64=target/debug/guestpass
//
// No dependencies; needs node >= 18 and npm.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** npm platform name, release asset suffix, os, cpu. */
const PLATFORMS = [
  { name: 'darwin-arm64', asset: 'macos-arm64', os: 'darwin', cpu: 'arm64' },
  { name: 'darwin-x64', asset: 'macos-x64', os: 'darwin', cpu: 'x64' },
  { name: 'linux-arm64', asset: 'linux-arm64', os: 'linux', cpu: 'arm64' },
  { name: 'linux-x64', asset: 'linux-x64', os: 'linux', cpu: 'x64' },
];

function die(message) {
  process.stderr.write(`npm-pack: ${message}\n`);
  process.exit(1);
}

function args(argv) {
  const out = { local: [] };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (value === undefined) die(`${flag} needs a value`);
    if (flag === '--version') out.version = value;
    else if (flag === '--binaries') out.binaries = value;
    else if (flag === '--out') out.out = value;
    else if (flag === '--local') out.local.push(value);
    else die(`unknown argument ${flag}`);
    i++;
  }
  if (!out.version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(out.version)) {
    die('--version must be a release version such as 0.1.3');
  }
  if (!out.out) die('--out is required');
  if (!out.binaries === !out.local.length) die('give either --binaries or --local, not both');
  return out;
}

const sha256 = (file) => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

/** `--local darwin-arm64=path`: a binaries dir with SHA256SUMS, as a release has. */
function localBinaries(locals) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guestpass-npm-'));
  const sums = [];
  for (const spec of locals) {
    const [name, file] = spec.split('=');
    const platform = PLATFORMS.find((p) => p.name === name);
    if (!platform || !file) die(`--local takes <platform>=<binary>, with a platform of ${PLATFORMS.map((p) => p.name).join(', ')}`);
    const asset = `guestpass-${platform.asset}`;
    fs.copyFileSync(file, path.join(dir, asset));
    sums.push(`${sha256(path.join(dir, asset))}  ${asset}`);
  }
  fs.writeFileSync(path.join(dir, 'SHA256SUMS'), `${sums.join('\n')}\n`);
  return dir;
}

function readSums(dir) {
  const file = path.join(dir, 'SHA256SUMS');
  if (!fs.existsSync(file)) die(`${file} is missing`);
  const sums = new Map();
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const m = line.trim().match(/^([0-9a-f]{64})\s+\*?(\S+)$/);
    if (m) sums.set(m[2], m[1]);
  }
  return sums;
}

function copyCommon(dir) {
  fs.copyFileSync(path.join(root, 'LICENSE'), path.join(dir, 'LICENSE'));
  const notice = fs.readFileSync(path.join(root, 'crates/guestpass-tools/rules/LICENSE-betterleaks'), 'utf8');
  fs.writeFileSync(
    path.join(dir, 'THIRD-PARTY-NOTICES'),
    'guestpass includes the Betterleaks secret-detection rules\n' +
      '(https://github.com/betterleaks/betterleaks), under this license:\n\n' +
      notice,
  );
}

function pack(dir, out) {
  const name = execFileSync('npm', ['pack', '--pack-destination', out, '--silent'], {
    cwd: dir,
    encoding: 'utf8',
  }).trim();
  return path.join(out, name.split('\n').pop());
}

const opts = args(process.argv.slice(2));
const partial = opts.local.length > 0;
const binaries = opts.binaries ? path.resolve(opts.binaries) : localBinaries(opts.local);
const out = path.resolve(opts.out);
fs.mkdirSync(out, { recursive: true });
const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'guestpass-npm-stage-'));
const sums = readSums(binaries);

const checksums = {};
const packed = [];
for (const platform of PLATFORMS) {
  const asset = `guestpass-${platform.asset}`;
  const file = path.join(binaries, asset);
  if (!fs.existsSync(file)) {
    if (partial) continue;
    die(`${asset} is missing from ${binaries}`);
  }
  const listed = sums.get(asset);
  const actual = sha256(file);
  if (listed !== actual) die(`${asset} does not match SHA256SUMS (${listed ?? 'not listed'} vs ${actual})`);
  const pkgName = `@tenuo/guestpass-${platform.name}`;
  const dir = path.join(stage, platform.name);
  fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'npm/platform/package.json'), 'utf8'));
  manifest.name = pkgName;
  manifest.version = opts.version;
  manifest.description = manifest.description.replace('PLATFORM', platform.name);
  manifest.os = [platform.os];
  manifest.cpu = [platform.cpu];
  // The Linux builds link glibc dynamically: npm skips them on musl.
  if (platform.os === 'linux') manifest.libc = ['glibc'];
  fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  fs.writeFileSync(
    path.join(dir, 'README.md'),
    fs.readFileSync(path.join(root, 'npm/platform/README.md'), 'utf8').replaceAll('PLATFORM', platform.name),
  );
  copyCommon(dir);
  fs.copyFileSync(file, path.join(dir, 'bin/guestpass'));
  fs.chmodSync(path.join(dir, 'bin/guestpass'), 0o755);
  checksums[pkgName] = actual;
  packed.push(pack(dir, out));
}

const main = path.join(stage, 'guestpass');
fs.mkdirSync(path.join(main, 'bin'), { recursive: true });
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'npm/guestpass/package.json'), 'utf8'));
manifest.version = opts.version;
for (const dep of Object.keys(manifest.optionalDependencies)) {
  if (partial && !checksums[dep]) delete manifest.optionalDependencies[dep];
  else manifest.optionalDependencies[dep] = opts.version;
}
fs.writeFileSync(path.join(main, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
fs.writeFileSync(
  path.join(main, 'README.md'),
  fs.readFileSync(path.join(root, 'npm/guestpass/README.md'), 'utf8').replaceAll('VERSION', opts.version),
);
copyCommon(main);
fs.copyFileSync(path.join(root, 'npm/guestpass/bin/guestpass.js'), path.join(main, 'bin/guestpass.js'));
fs.chmodSync(path.join(main, 'bin/guestpass.js'), 0o755);
fs.writeFileSync(
  path.join(main, 'checksums.json'),
  `${JSON.stringify(
    {
      version: opts.version,
      release: `https://github.com/tenuo-ai/guestpass/releases/tag/v${opts.version}`,
      binaries: checksums,
    },
    null,
    2,
  )}\n`,
);
packed.unshift(pack(main, out));

fs.rmSync(stage, { recursive: true, force: true });
if (partial) fs.rmSync(binaries, { recursive: true, force: true });
for (const file of packed) process.stdout.write(`${file}\n`);
if (partial) {
  process.stderr.write(
    `npm-pack: packed ${Object.keys(checksums).join(', ')} only (--local); a release packs all four.\n`,
  );
}
