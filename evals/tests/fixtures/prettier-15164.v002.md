**guestpass diagnosis from the reporter's machine**

**Environment:** Node v23.9.0, npm 10.9.2 (pnpm 9.15.9 is also declared in `packageManager`), macOS 26.5 on aarch64. The only lockfile is `package-lock.json`.

**Evidence**
- `npm run format`: exit code 126, stderr `sh: [redacted].bin/prettier: Permission denied`
- `node node_modules/prettier/bin/prettier.cjs --version`: exit code 0, prints `3.0.0`
- `ls -l node_modules/prettier/bin`: `prettier.cjs` has mode `-rw-r--r--@`, so no execute bit, and the `@` means macOS extended attributes are set
- `package.json`: the `format` script is `prettier --check index.js`, the dev dependency is pinned to `"prettier": "3.0.0"`, and `packageManager` is set to `pnpm@9.15.9`
- env info: the lockfile in the project is `package-lock.json`, an npm lockfile, while `packageManager` names pnpm

**Finding:** reproduced.

**Bot's hypothesis:** Prettier itself works: running its entry file through `node` succeeds. The problem is that `node_modules/prettier/bin/prettier.cjs` has lost its execute bit. `.bin/prettier` points to that file, so the shell refuses to run it (exit 126). Other CLIs still work because their files kept their permissions. The project declares pnpm but has an npm lockfile, so it is probably installed with both tools at different times. An install or upgrade by one of them may have rewritten the file without restoring the bit. A file-copying or sync tool, hinted at by the macOS extended attributes, could also explain it. The bot did not confirm which one.

**Suggested fix:** As a workaround, run `chmod +x node_modules/prettier/bin/prettier.cjs`, or call it as `node node_modules/prettier/bin/prettier.cjs` in the script. For a lasting fix, pick one package manager. If it's pnpm, delete `package-lock.json` and `node_modules` and run `pnpm install`. If it's npm, remove the `packageManager` field (or turn off Corepack enforcement) and do a clean `npm ci`. Then use only that tool for upgrades. If the bit disappears again after an upgrade with a single package manager, check whether something outside the package manager rewrites `node_modules`, such as a sync or backup tool or a copy across filesystems. Running `xattr -l` on the file would show which attributes are set.
