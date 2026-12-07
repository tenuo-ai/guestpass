#!/usr/bin/env node
// The guestpass launcher: finds the binary npm installed for this machine
// (an @tenuo/guestpass-<platform> package), checks its SHA-256 against the
// checksums published with this release, and runs exactly the bytes it
// checked. No dependencies and no install scripts: nothing here runs until
// you run guestpass.
//
// Nothing from the platform package is loaded as JavaScript: it is looked
// for only inside this launcher's own install, its package.json is read as
// data, and the binary is copied to a private directory, checked there and
// run from there, so nothing can change it in between.
'use strict';

const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PLATFORMS = {
  'darwin arm64': '@tenuo/guestpass-darwin-arm64',
  'darwin x64': '@tenuo/guestpass-darwin-x64',
  'linux arm64': '@tenuo/guestpass-linux-arm64',
  'linux x64': '@tenuo/guestpass-linux-x64',
};

// The oldest glibc the Linux builds run on.
const MIN_GLIBC = [2, 34];

function fail(message) {
  process.stderr.write(`guestpass: ${message}\n`);
  process.exit(1);
}

const pkgDir = fs.realpathSync(path.join(__dirname, '..'));
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
const self = readJson(path.join(pkgDir, 'package.json'));
const checksums = readJson(path.join(pkgDir, 'checksums.json'));

if (process.platform === 'win32') {
  fail(
    'guestpass shares from macOS and Linux, whose sandboxes it uses for every command. ' +
      "On Windows, run it in WSL (Windows Subsystem for Linux), in your project's folder.",
  );
}
const name = PLATFORMS[`${process.platform} ${process.arch}`];
if (!name) {
  fail(
    `there is no guestpass build for ${process.platform} on ${process.arch}. ` +
      'guestpass runs on macOS and Linux, on x64 and arm64.',
  );
}
if (process.platform === 'linux') {
  const header = process.report && process.report.getReport().header;
  const glibc = header && header.glibcVersionRuntime;
  if (!glibc) {
    fail(
      "this Linux uses musl (as Alpine does), and guestpass's Linux build needs glibc " +
        `${MIN_GLIBC.join('.')} or later. Run it on a glibc-based system, such as Debian, ` +
        'Ubuntu or Fedora.',
    );
  }
  const [major, minor] = glibc.split('.').map(Number);
  if (major < MIN_GLIBC[0] || (major === MIN_GLIBC[0] && minor < MIN_GLIBC[1])) {
    fail(
      `this system has glibc ${glibc}, and guestpass's Linux build needs ` +
        `${MIN_GLIBC.join('.')} or later (Debian 12, Ubuntu 22.04, RHEL 9 or newer).`,
    );
  }
}

// The outermost node_modules around this launcher: the platform package
// must resolve inside it.
function installRoot(dir) {
  let root = null;
  for (let d = dir; d !== path.dirname(d); d = path.dirname(d)) {
    if (path.basename(d) === 'node_modules') root = d;
  }
  return root;
}

// Not a link, owned by this user (or root, for a system-wide install), and
// not writable by anyone else.
function trusted(stat) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  return (
    !stat.isSymbolicLink() &&
    (uid === null || stat.uid === uid || stat.uid === 0) &&
    (stat.mode & 0o022) === 0
  );
}

// Only where npm puts it for this launcher: nested under it, or next to it
// (hoisted, or a pnpm store's sibling). Never Node's module search, which
// also looks in parent folders and NODE_PATH.
function findPlatform() {
  const root = installRoot(pkgDir);
  const candidates = [
    path.join(pkgDir, 'node_modules', name),
    // The node_modules this launcher sits in: two levels up, past its scope.
    path.join(path.dirname(path.dirname(pkgDir)), name),
  ];
  for (const candidate of candidates) {
    let real;
    try {
      real = fs.realpathSync(candidate);
    } catch {
      continue;
    }
    if (root && !real.startsWith(root + path.sep)) {
      fail(`${name} at ${candidate} leads outside this install (${real}), so it was not run.`);
    }
    return real;
  }
  return null;
}

const platformDir = findPlatform();
if (!platformDir) {
  fail(
    `${name} is not installed next to this launcher, so there is no guestpass binary to ` +
      `run. Run npx @tenuo/guestpass@${self.version} again; if you installed guestpass with ` +
      `--omit=optional or --no-optional, install without it.`,
  );
}
let installed;
try {
  installed = readJson(path.join(platformDir, 'package.json'));
} catch (e) {
  fail(`${name}'s package.json could not be read (${e.message}), so it was not run.`);
}
if (installed.name !== name || installed.version !== self.version) {
  fail(
    `${name} is ${installed.name}@${installed.version}, but this launcher is ` +
      `${self.version}. Run npx @tenuo/guestpass@${self.version} again.`,
  );
}

const binary = path.join(platformDir, 'bin', 'guestpass');
let stat;
try {
  stat = fs.lstatSync(binary);
} catch (e) {
  fail(`${binary} could not be read (${e.message}).`);
}
if (!stat.isFile() || !trusted(stat)) {
  fail(
    `${binary} is a link, owned by another user, or writable by others, so it was not run. ` +
      'Reinstall guestpass.',
  );
}

const expected = checksums.binaries && checksums.binaries[name];
if (!expected) {
  fail(`this release publishes no checksum for ${name}, so its binary was not run.`);
}

// A directory only this user can open: next to this launcher first (some
// systems mount /tmp noexec), else the system's temporary directory.
function privateDir() {
  for (const base of [path.join(pkgDir, '.run'), os.tmpdir()]) {
    try {
      fs.mkdirSync(base, { recursive: true, mode: 0o700 });
      const dir = fs.mkdtempSync(path.join(base, 'guestpass-'));
      fs.chmodSync(dir, 0o700);
      return dir;
    } catch {
      // Not writable here: try the next place.
    }
  }
  fail('could not make a private directory to run the guestpass binary from.');
}
// Copies left by a launcher that was killed outright, after a day.
try {
  const runs = path.join(pkgDir, '.run');
  for (const entry of fs.readdirSync(runs)) {
    const old = path.join(runs, entry);
    if (Date.now() - fs.lstatSync(old).mtimeMs > 24 * 3600 * 1000) {
      fs.rmSync(old, { recursive: true, force: true });
    }
  }
} catch {
  // Nothing to tidy.
}
const dir = privateDir();
const cleanUp = () => fs.rmSync(dir, { recursive: true, force: true });
const copy = path.join(dir, 'guestpass');
const bytes = fs.readFileSync(binary);
fs.writeFileSync(copy, bytes, { mode: 0o700, flag: 'wx' });
// Checked as copied: these are the bytes that run.
const actual = crypto.createHash('sha256').update(fs.readFileSync(copy)).digest('hex');
if (actual !== expected) {
  cleanUp();
  fail(
    `the binary in ${name} does not match the checksum published with guestpass ` +
      `${self.version} (expected ${expected}, found ${actual}), so it was not run. ` +
      `Reinstall it; if this happens again, report it: ` +
      'https://github.com/tenuo-ai/guestpass/security',
  );
}

const child = spawn(copy, process.argv.slice(2), { stdio: 'inherit' });

// Ctrl-C and Ctrl-\ from the terminal reach the binary directly, as it
// shares the terminal's process group; guestpass ignores a second copy.
// Signals sent to the launcher alone are passed on.
for (const signal of ['SIGINT', 'SIGQUIT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => child.kill(signal));
}

child.on('error', (e) => {
  cleanUp();
  fail(`could not run ${copy}: ${e.message}`);
});
child.on('exit', (code, signal) => {
  cleanUp();
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  } else {
    process.exit(code === null ? 1 : code);
  }
});
