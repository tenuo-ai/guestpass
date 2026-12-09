# Named commands on your servers

Give your agent the commands you choose on your servers, run with your own SSH client. The agent gets a tool per command, such as `web1_logs` or `web1_restart`. It never gets a shell, your SSH key or an SSH session, and commands that change a server wait for your approval.

Nothing is installed on the servers. Guestpass runs `ssh` on your machine with your `~/.ssh/config`, your keys and your `known_hosts`.

## Make a preset

```sh
guestpass recipe show servers
guestpass preset new ops --from servers
```

`preset new` asks:

1. **SSH hosts**: aliases from `~/.ssh/config`, hostnames or `user@host`, comma-separated.
2. **Commands** to offer (default: `status,processes,logs,service_status`).
3. For each server, the **systemd units** or **Docker containers** the commands may name.
4. When a command waits for your approval: **where you answer**, `telegram` (once `guestpass telegram link` is done) or `terminal`. With `terminal`, answer with `guestpass owner --control-file ~/.guestpass/control/NAME.json status`, then `approve-call ID` or `deny-call ID`.

It shows the tools the agent will get, then saves the preset after you confirm. Answer ahead without a terminal:

```sh
guestpass preset new ops --from servers --yes \
  --set servers=web1,db \
  --set commands=status,logs,restart \
  --set units.web1=api.service \
  --set units.db=postgresql \
  --set approve=terminal
```

Then start it:

```sh
guestpass expose --preset ops
```

## The commands

| Command | Runs on the server | Waits for your approval |
|---|---|---|
| `status` | `uptime; df -h; free -m` | no |
| `processes` | `ps aux --sort=-%cpu \| head -n 51` | no |
| `logs` | `journalctl -u UNIT -n LINES --no-pager` | no |
| `service_status` | `systemctl status UNIT --no-pager` | no |
| `container_logs` | `docker logs --tail LINES CONTAINER` | no |
| `restart` | `sudo -n systemctl restart UNIT` | yes |
| `container_restart` | `docker restart CONTAINER` | yes |
| `reboot` | `sudo -n systemctl reboot` | yes |

`UNIT` and `CONTAINER` must be one of the names you listed. `LINES` is 1 to 2000 (default 200). Output is cut at 64 KiB per stream and each command has 60 seconds, connection included.

`restart` and `reboot` use `sudo -n`, which fails instead of asking for a password. They work only where the server's `sudoers` lets that account run that exact command without a password, for example:

```
deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart api.service
```

## How a command runs

- `ssh` runs with `-T` and these options, which your `~/.ssh/config` cannot turn back on: `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`, `RequestTTY=no`. The rest of your configuration applies, including `User`, `Port`, `IdentityFile` and `ProxyJump`.
- A host whose key is not already in `known_hosts` is refused. Connect once yourself with `ssh HOST` to record it.
- When `ssh` cannot connect, the agent sees only that the command could not run. The reason is printed in your terminal.
- Unit and container names may hold only letters, digits and `@._:-`, and are quoted as one word, so the server's login shell reads each as a literal argument.

## Files

`preset new ops --from servers` writes, readable only by you:

- `~/.guestpass/servers/ops.json`: the servers, commands and names.
- `~/.guestpass/upstreams/ops.json`: runs `guestpass ssh-tools` with that file, with the commands that change a server under `"ask"`.
- The `ops` preset in `~/.guestpass/presets.json`, with `--telegram` or the control file `~/.guestpass/control/ops.json` for approvals.

You can edit `servers/ops.json` by hand; `ssh-tools` checks it when it starts and refuses a file that others can change.

## Limits

- **The account decides what a command can do.** Guestpass limits which commands are asked for; the server's permissions decide what they reach. Use an account with only the access these commands need.
- **POSIX shells only.** The command line is read by the account's login shell. It is tested with `sh`, `bash` and `zsh`; Windows servers are not supported.
- **Your machine runs the commands**, so it must be on while the agent works.

## Other recipes

```sh
guestpass recipe list
```

`postgres-readonly` sets up [`postgres-tools`](postgres-support.md) with a password file only you can read, and every query waits for your approval. `k8s-readonly` sets up `k8s-tools` for one deployment in one namespace.
