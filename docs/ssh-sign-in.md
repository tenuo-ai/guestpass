# Use your SSH key from a box, for the hosts you list

Your agent works in a container or on another machine, and it needs `git push`, a `git fetch` of a private repository, or `ssh` to a server you name. The usual answers are to forward your whole SSH agent or to copy a key into the box.

With guestpass, `ssh` and `git` in the box sign in through your laptop instead. They can sign in only to the hosts you list, and each sign-in waits for your OK. Your key stays in your SSH agent, whether that is `ssh-agent`, 1Password, Secretive or a YubiKey. Nothing is installed on the servers.

## A box paired with your laptop

If you set up the box with `guestpass pair` and `guestpass join`, add `--ssh-sign-in` when you join:

```sh
guestpass join 605-271 --name my-box --claude --clients-stopped --ssh-sign-in
```

In the box, set `SSH_AUTH_SOCK=~/.guestpass/ssh-agent.sock` in the agent's environment, for example in the container's environment or the shell profile the agent starts from. A box that has already joined can add `--ssh-agent-socket ~/.guestpass/ssh-agent.sock` to its `guestpass standby` command instead.

On your laptop, offer the hosts when you start listening:

```sh
guestpass expose . --listen --ssh-sign-in git.example.com --telegram
```

Once you approve the agent's request, `ssh` and `git` in the box can sign in to those hosts while the guestpass lasts. Before that, and after it ends, the socket lists no key and signs nothing.

## A box with a guestpass line

For a box that is not paired, make a key for it once and copy the public key it prints:

```sh
guestpass identity --out ~/.guestpass/box.key
```

On your laptop, start a session that offers sign-ins to the hosts you name:

```sh
guestpass expose --ssh-sign-in git.example.com --ssh-sign-in staging \
  --admit BOX_PUBLIC_KEY --telegram
```

The session prints a line that starts with `guestpass connect`. Its second word is the guestpass for the box. In the box, run a command with the sign-ins:

```sh
guestpass ssh-agent 'guestpass2:…' --identity ~/.guestpass/box.key -- git push origin my-branch
```

To use it from an agent or a shell, serve a socket and point `SSH_AUTH_SOCK` at it:

```sh
guestpass ssh-agent 'guestpass2:…' --identity ~/.guestpass/box.key --socket /tmp/guestpass-ssh.sock &
export SSH_AUTH_SOCK=/tmp/guestpass-ssh.sock
```

## Options on your laptop

- **Hosts.** Use host names or `Host` names from `~/.ssh/config`. Each host must already be in your `known_hosts`, so connect once with `ssh HOST` first. guestpass pins each host to the keys `known_hosts` holds for it.
- **Key.** guestpass uses the key your SSH agent holds. If the agent holds more than one, name one with `--ssh-key ~/.ssh/id_ed25519.pub` or with its `SHA256:` fingerprint.
- **Approval.** Each sign-in waits for your OK, on Telegram or with `guestpass owner --control-file FILE approve-call ID` when you start with `--control-file FILE`. The approval request shows the host, the user and the server's key fingerprint. Answer within two minutes: the server waits for the signature only as long as its `LoginGraceTime` (120 s by default in OpenSSH), and closes a sign-in that waits longer. Add `--ssh-sign-in-without-asking` to skip it.

`ssh-add -l` in the box lists the one key you shared. The box does not have the key itself.

## What your laptop checks

For every sign-in, before your SSH agent is asked to sign, your laptop checks that:

- the server proved, in that connection, that it holds a host key pinned for a listed host;
- the request is a sign-in to that server, for that same connection, with your key;
- the guestpass is still in use.

Anything else is refused, including other hosts and git commit signatures. A signature is good only for the one connection it was made for. The session record lists each sign-in with the host, the user, your key's fingerprint and the server's key fingerprint.

## Limits

- **A sign-in opens a whole SSH session.** What the account may do on the server is up to the server. On GitHub, GitLab and Bitbucket, an SSH key reaches every repository it can push to, so a token scoped to one repository is narrower when that is all the box needs.
- **Your laptop must be online,** with the session running.
- **The box needs OpenSSH 8.9 or later.** Older `ssh` does not say which server it is connected to, so its sign-ins are refused.
- **Host-bound sign-in where the server offers it.** When you add a host, your laptop asks its server whether it offers host-bound sign-in, which names the server's key in what is signed. GitHub and OpenSSH 8.9 or later do, and there only host-bound sign-ins are signed. GitLab.com and Bitbucket do not, so a plain sign-in is accepted for them, and someone who held such a server's own host key could use it to sign in elsewhere with your key.
- **One agent per box.** Only one `guestpass standby` can serve `~/.guestpass/ssh-agent.sock`. A second agent started with `--ssh-agent-socket` on the same path does not start.
- **Sign-ins are not passed on.** `ssh -A` from the box to a listed host does not let that host sign in anywhere else.
