# Keys, sign-in and what is checked where

In commands and in the guide, the gateway is now called the bridge (`--via`, `guestpass bridge`). This document keeps the earlier name; both work.

A guestpass involves your machine, the connected agent, and optionally a bridge (gateway) between them. This page says what each one holds, what each one checks, and what the operator of a gateway can and cannot do.

## Who holds what

| Who | Holds | Checks |
| --- | --- | --- |
| Your machine, the host | The session's key, which signs every grant and the record. Your files, your commands and the credentials of your MCP servers | Every call against the guest's grant: the tool, the fixed arguments, the deadline, and whether it was revoked |
| The gateway | One signing key for each guest's connection, in memory | That the browser holds the guestpass, and the agent's token on every request |
| The sign-in service | Agent registrations and tokens | Each sign-in, tied to one approved guestpass |
| Your guest's agent | A token for one guestpass | Nothing: it calls the tools it is shown |

In key-based modes (`actions/hold`, `--listen` + `standby --to`, `--admit`, or `guestpass connect`), the agent holds its own signing key, no gateway or sign-in service takes part, and traffic travels end-to-end encrypted over iroh QUIC through the iroh relay. See [Guests who hold their own key](multi-user-sharing.md#guests-who-hold-their-own-key).

## Pairing

`guestpass pair` and `guestpass join` connect the two machines over iroh QUIC through the iroh relay. So that `join` can find the host, `pair` registers the 6-digit code on the bridge, which keeps it with the host's guestpass address, its name and the IP address it registered from until the code expires, after three minutes. `pair --direct` prints a `pair:<address>:<code>` token instead, and the bridge takes no part.

The handshake proves both the code and the box's key, with commitments revealed in turn, and both machines show three words derived from the code, the host's address, the box's key and both sides' nonces. A bridge that swapped an address or a key would make the words differ.

Each side saves only after its own confirmation: the host saves the box's key when you confirm there, and the box saves the host's address and its MCP configuration when you confirm there. Declining on the box does not remove a key the host already saved; `guestpass trust remove` does.

## The grant is a Tenuo warrant

When you approve a guest, your machine signs a grant for the key that will sign their calls. The grant is a [Tenuo warrant](https://tenuo.ai/concepts#what-a-warrant-changes). It names the exact tools, the argument values you fixed, and the deadline.

Every call arrives signed by that key, over all of its arguments. Your machine checks the signature, the warrant and the revocations before anything runs. When a guest passes access on, they sign a narrower warrant for the next key, and your machine verifies the whole chain back to its own key.

Sign-in gets an agent a connection to the gateway. It does not decide what a call may do. That is decided on your machine, on every call.

## What sign-in does

Sign-in is OAuth, as remote MCP servers use it: an agent registers itself, the guest signs in through their browser, and the agent receives a token.

- **One guestpass per token.** During sign-in the guest picks one approved guestpass, and the token is for that connection alone. Two guestpasses never add up.
- **The same browser.** Sign-in checks that the browser holds the guestpass and that the host still approves it. An approval counts only in the browser that started that sign-in.
- **This gateway only.** A token names the gateway's `/mcp` address. A token without it, or for another address, is refused.
- **Checked every time.** On each request the gateway asks the sign-in service whether the token is still good: issuer, address, expiry, agent, scope and connection. If the sign-in service does not answer, the request is refused.
- **Never passed on.** The agent's token stops at the gateway. An MCP server behind the host never receives it.

A new token does not outlast a revocation: the host is asked on every call, whatever the token says.

## What a gateway operator can do

With a gateway, calls and results pass through it and it holds the key that signs your guest's calls. Its operator can:

- see the requests and results that pass through;
- make calls with a guest's key, within that guest's grant and while it lasts;
- hold back or change what it returns to an agent;
- interrupt the service.

Its operator cannot:

- create a grant or widen one, because your machine accepts only grants its own key signed;
- bring back a grant you revoked;
- obtain the credentials of your MCP servers, which never leave your machine.

Each guest has their own key on the gateway, in one process. Someone who took over a gateway would hold every key in it at that moment, each still limited to its own grant.

The traffic between the gateway and your machine is encrypted and travels through iroh's public relays, which see addresses, not content. The gateway itself reads the content.

A request made with `guestpass request` uses the gateway for less. The asker holds their own key and sends the gateway its public half with the request. The gateway hands the owner's answer back, and after that the asker connects to the host as with `guestpass connect`: the gateway signs nothing and no call passes through it. The session's record then has no `gateway_custody` entry for that guest.

A request link works the other way round from an invitation. The gateway makes the key first, for the person who asks, and the link they send carries no secret. The host grants to that key, and the gateway takes a grant only after the host has answered for it with that same key. Someone who reads the link in passing can do nothing with it but grant the asker access to a machine of their own. Someone who can replace the link in the channel can ask in the asker's place, as they could replace an invitation.

The record names the key that signed each call. With a gateway, that is the gateway's key for that guest's connection. The record shows which connection made a call. It does not show which person or device was behind it.

The dashboard names the gateway a session uses and shows what that gateway says about itself: its version, its build and the key it signs that statement with. That is the gateway's own account, shown so you can see which gateway you are relying on. It does not change what its operator can do.

Two ways to rely on a gateway less: [run it yourself](../deploy/gateway/README.md), or have your guest [hold their own key](multi-user-sharing.md#guests-who-hold-their-own-key).

## Tools from an MCP server

When you share tools from an MCP server, the session's signed list of what is offered includes each tool's server, name, definition and fixed arguments.

- **Checked before forwarding.** The host checks the fixed arguments, then that the tool's listed schema accepts the arguments, then that the tool's definition is still the one it listed, then forwards the call. A tool whose definition changed or disappeared is refused for as long as it differs from the one the session listed.
- **Never sent twice.** A call that is cancelled or times out is not sent again, because what it did is unknown. Its connection to the server is closed and the next call opens a new one.
- **Values, not behavior.** A fixed argument fixes the value that is sent. What the tool does with it is up to the server.
- **Your own programs.** A server started as a program runs as you, outside the sandbox for shared commands. Share tools from servers you trust: your machine reads their replies.

Guestpass shares a server's tools. It does not pass on resources, prompts or requests from the server to the agent's model.

## Restarts

The gateway keeps connections and signing keys in memory. When it restarts, guests need a new guestpass and a new approval. The sign-in service keeps registrations and tokens across restarts, and a token alone does not bring back a connection.

A restart is not a revocation. To end a guest's access, revoke their guestpass or end the session on the host.

## References

- [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
- [MCP security best practices](https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices)
- [oidc-provider](https://github.com/panva/node-oidc-provider)
- [Tenuo](https://github.com/tenuo-ai/tenuo)
