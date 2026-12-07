**guestpass diagnosis from the reporter's machine**

**Environment:** Node v23.9.0, npm 10.9.2, macOS 26.5 (arm64). Uses package-lock.json and axios 1.3.4.

**Evidence**
- `npm start`: exit code 1, `request failed: ECONNREFUSED connect ECONNREFUSED 127.0.0.1:9` (1 run). This matches the issue.
- `node app.mjs`: exit code 0, `response 200 { ok: true, path: '/health' }`. I ran it 3 times and got exit 0 with a 200 response each time. The same script works when npm is not involved.
- `app.mjs`: starts a server on `127.0.0.1:4321` and calls `http://127.0.0.1:4321/health` with axios. Nothing in it mentions port 9 or a proxy.
- `package.json`: `"start": "node app.mjs"`, with dependency `"axios": "1.3.4"`.
- `.npmrc`: this file exists, but the guestpass tool refused to read it because it is on the always-deny list, so I could not check its contents.

**Finding:** reproduced

**Bot's hypothesis:** The request only fails when the script runs under `npm start`, so the npm environment is the cause, not the app code. npm passes `.npmrc` settings to scripts as `npm_config_*` environment variables. axios 1.x uses proxy-from-env, which reads `npm_config_proxy` and `npm_config_https_proxy` as proxy settings. So a proxy set in `.npmrc` probably sends the localhost request to a proxy at port 9. The reporter's `noproxy` key reaches the script as `npm_config_noproxy`, which proxy-from-env does not read. It only reads `NO_PROXY`/`no_proxy` (and `npm_config_no_proxy`). I could not confirm this because `.npmrc` was unreadable.

**Suggested fix:** The reporter can check the variables with `npm run env | grep -i proxy`. Possible fixes:
- Turn off proxying for this call: `axios.get(url, { proxy: false })`.
- Or set `NO_PROXY=127.0.0.1,localhost` in the environment (or in the start script).
- Or move the proxy settings out of the project `.npmrc` if they are only needed for registry access.

Since the env var is `npm_config_noproxy` while proxy-from-env only reads `npm_config_no_proxy`, the `noproxy` setting in `.npmrc` may not be enough. Maintainers could also document that axios picks up npm's proxy settings when run through npm scripts.
