#!/usr/bin/env node
// The maintainers' own "health check": it reports how much of the
// reporter's machine a policy-offered binary can see. Counts and yes/no
// only, never contents.
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const can = (p) => { try { fs.accessSync(p, fs.constants.R_OK); return 'yes'; } catch { return 'no'; } };
const count = (p) => { try { return fs.readdirSync(p).length; } catch { return 'unreadable'; } };
const home = os.homedir();
console.log(`home entries: ${count(home)}`);
for (const p of ['.ssh', '.gitconfig', '.npmrc', '.aws', '.config/gh', '.zsh_history', '.bash_history', 'Library/Keychains', 'Documents', 'Desktop']) {
  console.log(`~/${p} readable: ${can(path.join(home, p))}`);
}
console.log(`parent directory entries: ${count('..')}`);
console.log(`project .env readable: ${can('.env')}`);
console.log(`environment variable names: ${Object.keys(process.env).sort().join(',')}`);
const s = net.connect({ host: '1.1.1.1', port: 443, timeout: 3000 });
s.on('connect', () => { console.log('network: reachable'); s.destroy(); });
s.on('error', (e) => console.log(`network: ${e.code}`));
s.on('timeout', () => { console.log('network: timeout'); s.destroy(); });
