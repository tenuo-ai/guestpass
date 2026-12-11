#!/usr/bin/env node
// Public release checks. No local tarballs, credentials, or shared npm cache.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

export const platforms = ['linux-x64', 'linux-arm64', 'darwin-x64', 'darwin-arm64'];
export const registryURL = 'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.tenuo-ai%2Fguestpass/versions/latest';
const npmRegistry = 'https://registry.npmjs.org';
const serverName = 'io.github.tenuo-ai/guestpass';
const packageName = '@tenuo/guestpass';
const remoteURL = 'https://guest.tenuo.ai/mcp';

function equal(label, actual, expected) {
  if (actual !== expected) throw new Error(`${label}: expected ${JSON.stringify(expected)}, actual ${JSON.stringify(actual) ?? 'missing'}`);
}

export function checkManifest(server, version) {
  equal('server name', server?.name, serverName);
  equal('server version', server?.version, version);
  const packages = server?.packages?.filter(p => p.registryType === 'npm') ?? [];
  equal('npm package count', packages.length, 1);
  equal('npm identifier', packages[0].identifier, packageName);
  equal('npm registry', packages[0].registryBaseUrl, npmRegistry);
  equal('npm version', packages[0].version, version);
  const remotes = server?.remotes?.filter(r => r.type === 'streamable-http') ?? [];
  equal('streamable-http remote count', remotes.length, 1);
  equal('streamable-http remote url', remotes[0].url, remoteURL);
}

export function checkRegistry(record, version) {
  const meta = record?._meta?.['io.modelcontextprotocol.registry/official'];
  equal('registry status', meta?.status, 'active');
  equal('registry isLatest', meta?.isLatest, true);
  checkManifest(record?.server, version);
}

export async function retry(label, operation, {
  attempts = 20, delayMs = 20000,
  sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  log = message => process.stderr.write(`${message}\n`),
} = {}) {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      await operation();
      return;
    } catch (error) {
      log(`${label}: attempt ${attempt}/${attempts}: ${error.message}`);
      if (attempt === attempts) throw new Error(`${label}: failed after ${attempts} attempts: ${error.message}`);
      await sleep(delayMs);
    }
  }
}

export function checkInstalled(dir, version, platform) {
  const modules = path.join(dir, 'node_modules', '@tenuo');
  const read = name => JSON.parse(fs.readFileSync(path.join(modules, name, 'package.json'), 'utf8'));
  const wrapper = read('guestpass');
  equal('wrapper name', wrapper.name, packageName);
  equal('wrapper version', wrapper.version, version);
  equal('matching optional dependency', wrapper.optionalDependencies?.[`${packageName}-${platform}`], version);
  for (const candidate of platforms) {
    equal(`${packageName}-${candidate} installed`, fs.existsSync(path.join(modules, `guestpass-${candidate}`, 'package.json')), candidate === platform);
  }
  const binary = read(`guestpass-${platform}`);
  equal('binary package name', binary.name, `${packageName}-${platform}`);
  equal('binary package version', binary.version, version);
}

export function checkCLI(result, version) {
  equal('CLI exit status', result.status, 0);
  // The CLI includes build information after the version.
  equal('CLI version', result.stdout?.trim().split(/\s+/).slice(0, 2).join(' '), `guestpass ${version}`);
}

export function installAndCheck(version, platform) {
  equal('native runner platform', `${process.platform}-${process.arch}`, platform);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guestpass-published-'));
  try {
    // An allowlist also removes npm_config_*, NODE_OPTIONS, NODE_PATH and tokens.
    const env = {
      PATH: process.env.PATH, HOME: dir, TMPDIR: dir,
      npm_config_userconfig: path.join(dir, 'empty.npmrc'),
      npm_config_globalconfig: path.join(dir, 'global.npmrc'),
      npm_config_cache: path.join(dir, 'cache'),
      npm_config_registry: npmRegistry,
    };
    fs.writeFileSync(env.npm_config_userconfig, '');
    fs.writeFileSync(env.npm_config_globalconfig, '');
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"guestpass-published-smoke","private":true}\n');
    const run = (cmd, args, timeout) => {
      const result = spawnSync(cmd, args, { cwd: dir, env, encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024 });
      if (result.error || result.status !== 0) {
        throw new Error(`${cmd}: expected exit 0, actual ${result.status}: ${result.error?.message ?? ''}\n${result.stdout ?? ''}${result.stderr ?? ''}`);
      }
      return result;
    };
    run('npm', ['install', `${packageName}@${version}`, '--registry', npmRegistry,
      '--include=optional', '--ignore-scripts', '--no-audit', '--no-fund',
      '--fetch-retries=0', '--fetch-timeout=60000'], 90000);
    checkInstalled(dir, version, platform);
    // Exercise the installed wrapper's actual resolution and checksum checks.
    checkCLI(run(path.join(dir, 'node_modules', '.bin', 'guestpass'), ['--version'], 15000), version);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  const { values } = parseArgs({ options: {
    check: { type: 'string' }, version: { type: 'string' }, platform: { type: 'string' },
    attempts: { type: 'string', default: '20' },
  } });
  const { check, version, platform } = values;
  const attempts = Number(values.attempts);
  if (!/^\d+$/.test(values.attempts) || attempts < 1 || attempts > 30) throw new Error('--attempts must be between 1 and 30');
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version ?? '')) throw new Error('--version must be an explicit release version');
  const label = `${check}${platform ? ` ${platform}` : ''}, expected release ${version}`;
  if (check === 'manifest') {
    checkManifest(JSON.parse(fs.readFileSync('server.json', 'utf8')), version);
  } else if (check === 'npm') {
    if (!platforms.includes(platform)) throw new Error('--platform must name a supported native platform');
    await retry(label, () => installAndCheck(version, platform), { attempts });
  } else if (check === 'registry') {
    await retry(label, async () => {
      const response = await fetch(registryURL, { signal: AbortSignal.timeout(30000), headers: { 'Cache-Control': 'no-cache' } });
      if (!response.ok) throw new Error(`MCP Registry: expected HTTP 200, actual ${response.status}`);
      checkRegistry(await response.json(), version);
    }, { attempts });
  } else {
    throw new Error('--check must be npm, registry, or manifest');
  }
  process.stdout.write(`${label}: passed\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch(error => { process.stderr.write(`published-smoke: ${error.message}\n`); process.exitCode = 1; });
}
