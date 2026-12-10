# Check and fix your servers

Your agent runs in a container, a sandbox or on another machine. Let it read logs and restart services on your servers without giving it your SSH key or a shell.

The agent gets one tool per command and server, such as `web1_logs` or `web1_restart`. Your laptop runs each call with your own `ssh`, so the key never leaves it, including keys in 1Password, Secretive or on a YubiKey. Restarts wait for your OK. Nothing is installed on the servers.

## Make a preset

```sh
guestpass preset new ops --from servers
```

It asks for the SSH hosts (names from `~/.ssh/config`), then which commands to offer. For commands that name a service or container, it lists what is running on each server and you pick by number or name. It shows the tools the agent will get and saves the preset when you confirm.

Start it, saying who may ask. For an agent on a box you paired with `guestpass pair` and `guestpass join`:

```sh
guestpass expose --preset ops --listen
```

The agent asks for your laptop, and your terminal prints how to approve it: with `guestpass owner`, on the dashboard, or in Telegram, depending on how the preset was saved. For an agent on this machine instead:

```sh
guestpass expose --preset ops --admit "$(guestpass identity 2>/dev/null)"
```

It prints a `guestpass connect` line. Run it in another terminal, adding `--identity ~/.guestpass/ci.key --claude` if the line has no `--identity`, to start Claude Code with these tools.

Without a terminal, answer ahead:

```sh
guestpass preset new ops --from servers --yes \
  --set servers=web1,db \
  --set commands=status,logs,restart \
  --set units.web1=api.service \
  --set units.db=postgresql
```

Calls that wait for your OK go to Telegram when `guestpass telegram link` is done, and otherwise to the terminal: `guestpass owner --control-file ~/.guestpass/control/ops.json status`, then `approve-call ID` or `deny-call ID`. Add `--set approve=terminal` to use the terminal even with Telegram linked.

## The commands

| Command | Runs on the server | Waits for your OK |
|---|---|---|
| `status` | `sh -c 'uptime; df -h; free -m'` | no |
| `processes` | `sh -c 'ps aux --sort=-%cpu \| head -n 51'` | no |
| `logs` | `journalctl -u UNIT -n LINES --no-pager` | no |
| `service_status` | `systemctl status UNIT --no-pager` | no |
| `container_logs` | `docker logs --tail LINES CONTAINER` | no |
| `restart` | `sudo -n systemctl restart UNIT` | yes |
| `container_restart` | `docker restart CONTAINER` | yes |
| `reboot` | `sudo -n systemctl reboot` | yes |

`UNIT` and `CONTAINER` must be one of the names you picked. `LINES` is 1 to 2000. What a command prints, errors included, comes back as one output, cut at 64 KiB; what ssh itself prints on your machine stays with you. Each command has 60 seconds, connection included. Where the server has `timeout` (most Linux servers do), the command is stopped there at the limit too. A command whose units or containers you left empty is left out for that server.

`restart` and `reboot` use `sudo -n`, which fails instead of asking for a password. They work only where the server's `sudoers` lets that account run that exact command without one:

```
deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart api.service
```

## Your own commands

A preset can hold any command you write. Add one to a session with `--server-json`:

```sh
guestpass expose --server-json '{
  "name": "queue_depth",
  "host": "web1",
  "host_key": "ssh-ed25519 AAAA...",
  "command": ["redis-cli", "-n", "{db:int:0..3}", "llen", "{queue:enum:jobs,mail}"]
}'
```

- `host_key` is the server's key as `known_hosts` holds it: the key type and the key, such as `ssh-ed25519 AAAA...`. `ssh-keygen -F web1` shows the line it is on.
- Values the agent chooses are bounded: `{name:int:MIN..MAX}`, `{name:enum:a,b}`, `{name:hex:MIN..MAX}` or `{name:ident}`. Listed values may not start with `-`.
- Add `"sudo": true` to run under `sudo -n`, `"ask": true` to approve each call, and `"timeout_s"` (up to 120) for a longer limit.

## How a call runs

- **The server is named by its key.** The preset holds the host key that was in your `known_hosts` when you made it. `ssh` gets a known-hosts file with only that key, so a server that presents another key, or a name that now points elsewhere, is refused. To trust a new key, make the preset again.
- **No shell reads the agent's values.** SSH sends the same short command string for every call. It starts `/bin/sh`, which reads the command's words on its input, one per line, and runs them as they are. Tested with sh, bash, zsh, dash, ksh, csh and tcsh as the account's login shell.
- **Your SSH settings apply, without forwarding.** `ssh` runs with `-T` and these options, which your `~/.ssh/config` cannot turn back on: `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`, `RequestTTY=no`, `ControlMaster=no`, `ControlPath=none`. The rest of it applies, including `User`, `Port`, `IdentityFile` and `ProxyJump`.
- **The agent sees the command's output, not SSH's.** What the account's startup files print is dropped. When `ssh` cannot connect, the agent sees only that the command could not run, and the reason is printed in your terminal.
- **Every call is in the session's signed record**, with the server's name and the command.

## Limits

- **The account decides what a command can do.** Guestpass limits which commands are asked for; the server's permissions decide what they reach. Use an account with only the access these commands need.
- **POSIX servers only.** Windows servers are not supported.
- **Your machine runs the commands**, so it must be on while the agent works.
