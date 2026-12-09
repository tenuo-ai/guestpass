//! `guestpass ssh-agent`: an SSH agent socket on the guest's side that
//! holds no key.
//!
//! `ssh` and `git` use it as `SSH_AUTH_SOCK`. It lists the key the owner
//! shared for sign-ins, and sends each sign-in, with the server's proof of
//! which host it is, to the owner's machine. There the host is checked
//! against the hosts the owner listed, the owner is asked if they chose
//! to be, and their own SSH agent signs. Nothing else is signed: no other
//! host, no git commit, nothing when the session has ended.

use super::{Ticket, client, network, remote};
use anyhow::{Context, Result, ensure};
use clap::Args;
use guestpass_manifest::{Item, Target};
use guestpass_tools::ssh_sign::{
    EXTENSION, FAILURE, IDENTITIES_ANSWER, REQUEST_IDENTITIES, Reader, SIGN_REQUEST, SIGN_RESPONSE,
    SUCCESS, SessionBind, SignInRequest, put_string, read_message, write_message,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tenuo::SigningKey;
use tokio::net::{UnixListener, UnixStream};

#[derive(Args)]
pub struct SshAgent {
    /// The guestpass you were sent: the text that starts with `guestpass2:`.
    /// Its owner must have offered SSH sign-ins in it.
    ticket: String,
    /// Your key for this guestpass, as with `guestpass connect`. Without
    /// it, the key `connect` made for this guestpass is used.
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Where to make the socket. Without it, in a new private folder.
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Run this command with SSH_AUTH_SOCK set to the socket, and stop when
    /// it ends, such as `-- git push`. Without it, the socket is served
    /// until you stop it, and the line to set SSH_AUTH_SOCK is printed.
    #[arg(last = true, value_name = "COMMAND")]
    command: Vec<String>,
}

/// What every connection to the socket shares.
struct Guest {
    endpoint: iroh::Endpoint,
    ticket: Ticket,
    key: Arc<SigningKey>,
    recent: remote::Recent,
}

pub async fn run(args: SshAgent) -> Result<()> {
    let ticket = Ticket::parse(Ticket::extract(&args.ticket)?)?;
    let identity = client::identity_for(&ticket, args.identity)?;
    let key = client::holder_key(&identity)?;
    let endpoint = network::endpoint().await?;
    client::take_up(&endpoint, &ticket, &key).await?;
    let guest = Arc::new(Guest {
        endpoint,
        ticket,
        key: Arc::new(key),
        recent: Default::default(),
    });

    let (socket, folder) = match args.socket {
        Some(path) => {
            ensure!(
                !path.exists(),
                "{} already exists: remove it, or name another path",
                path.display()
            );
            (path, None)
        }
        None => {
            let folder = tempfile::Builder::new()
                .prefix("guestpass-ssh-")
                .tempdir()
                .context("could not make a folder for the socket")?;
            (folder.path().join("agent.sock"), Some(folder))
        }
    };
    let listener = UnixListener::bind(&socket)
        .with_context(|| format!("could not make the socket {}", socket.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    }
    match sign_in_keys(&guest).await {
        Ok(keys) if keys.is_empty() => eprintln!(
            "This guestpass offers no SSH sign-ins yet: ssh will find no key here until its owner offers some."
        ),
        Ok(keys) => eprintln!(
            "SSH sign-ins through this guestpass: {}.",
            keys.iter()
                .map(|(_, about)| about.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ),
        Err(error) => eprintln!("guestpass: {error}"),
    }

    let serving = tokio::spawn({
        let guest = guest.clone();
        async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let guest = guest.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve(stream, &guest).await {
                        eprintln!("guestpass ssh-agent: {error}");
                    }
                });
            }
        }
    });

    let outcome = if let Some((program, rest)) = args.command.split_first() {
        let status = tokio::process::Command::new(program)
            .args(rest)
            .env("SSH_AUTH_SOCK", &socket)
            .status()
            .await
            .with_context(|| format!("could not start `{program}`"))?;
        Some(status)
    } else {
        println!(
            "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;",
            shell_word(&socket)
        );
        eprintln!("Serving until you stop it (Ctrl-C).");
        tokio::signal::ctrl_c().await?;
        None
    };
    serving.abort();
    if folder.is_none() {
        let _ = std::fs::remove_file(&socket);
    }
    drop(folder);
    guest.endpoint.close().await;
    if let Some(status) = outcome {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

/// A path as one shell word.
fn shell_word(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
    {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// The sign-in keys this guestpass offers now, each with the item that
/// offers it and what it is for.
async fn sign_in_items(guest: &Guest) -> Result<(Value, Vec<Item>)> {
    let status = match guest.recent.get() {
        Some(kept) => kept,
        None => {
            remote::status_fresh(&guest.endpoint, &guest.ticket, &guest.key, &guest.recent).await?
        }
    };
    let items = remote::sign_in_items(&status)?;
    Ok((status, items))
}

/// Each key on offer, as its bytes, with a few words on what it is for.
async fn sign_in_keys(guest: &Guest) -> Result<Vec<(Vec<u8>, String)>> {
    let (_, items) = sign_in_items(guest).await?;
    let mut keys: Vec<(Vec<u8>, String)> = vec![];
    for item in &items {
        let Target::SignIn { key, .. } = &item.target else {
            continue;
        };
        let Some(blob) = key_blob(key) else { continue };
        let about = guestpass_manifest::sign_in_summary(&item.target).unwrap_or_default();
        if !keys.iter().any(|(known, _)| *known == blob) {
            keys.push((blob, about));
        }
    }
    Ok(keys)
}

fn key_blob(key: &str) -> Option<Vec<u8>> {
    let body = key.split(' ').nth(1)?;
    data_encoding::BASE64.decode(body.as_bytes()).ok()
}

/// One client of the socket, such as one `ssh` process.
async fn serve(mut stream: UnixStream, guest: &Guest) -> Result<()> {
    // The server `ssh` says it is connected to, and whether this
    // connection passes the agent on to another machine.
    let mut bound: Option<SessionBind> = None;
    let mut forwarded = false;
    while let Some((kind, body)) = read_message(&mut stream).await? {
        match kind {
            REQUEST_IDENTITIES => {
                let keys = match sign_in_keys(guest).await {
                    Ok(keys) => keys,
                    Err(error) => {
                        eprintln!("guestpass ssh-agent: no key offered: {error}");
                        vec![]
                    }
                };
                let mut out = vec![];
                out.extend_from_slice(&u32::try_from(keys.len())?.to_be_bytes());
                for (blob, about) in &keys {
                    put_string(&mut out, blob);
                    put_string(&mut out, format!("guestpass: {about}").as_bytes());
                }
                write_message(&mut stream, IDENTITIES_ANSWER, &out).await?;
            }
            EXTENSION => match SessionBind::parse(&body) {
                Some(bind) if bind.forwarding => {
                    forwarded = true;
                    write_message(&mut stream, SUCCESS, &[]).await?;
                }
                // One server per connection, as OpenSSH's own agent keeps.
                Some(_) if bound.is_some() => write_message(&mut stream, FAILURE, &[]).await?,
                Some(bind) => {
                    bound = Some(bind);
                    write_message(&mut stream, SUCCESS, &[]).await?;
                }
                None => write_message(&mut stream, FAILURE, &[]).await?,
            },
            SIGN_REQUEST => {
                let signed = sign(guest, bound.as_ref(), forwarded, &body).await;
                match signed {
                    Ok(signature) => {
                        let mut out = vec![];
                        put_string(&mut out, &signature);
                        write_message(&mut stream, SIGN_RESPONSE, &out).await?;
                    }
                    Err(error) => {
                        eprintln!("guestpass ssh-agent: sign-in refused: {error}");
                        write_message(&mut stream, FAILURE, &[]).await?;
                    }
                }
            }
            // No key is added, removed or locked here.
            _ => write_message(&mut stream, FAILURE, &[]).await?,
        }
    }
    Ok(())
}

/// Has the owner's machine sign one sign-in request.
async fn sign(
    guest: &Guest,
    bound: Option<&SessionBind>,
    forwarded: bool,
    body: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        !forwarded,
        "this connection passes the agent on to another machine, and sign-ins are not passed on"
    );
    let bound = bound.context(
        "ssh did not say which server it is connected to: it needs OpenSSH 8.9 or later",
    )?;
    let mut r = Reader::new(body);
    let (Some(key), Some(data), Some(flags)) = (r.string(), r.string(), r.u32()) else {
        anyhow::bail!("a malformed sign request");
    };
    let (status, items) = sign_in_items(guest).await?;
    let item = items
        .iter()
        .find(|item| {
            matches!(&item.target, Target::SignIn { key: offered, .. }
                if key_blob(offered).as_deref() == Some(key))
        })
        .context("a key this guestpass does not offer")?;
    let b64 = |bytes: &[u8]| data_encoding::BASE64.encode(bytes);
    let request = SignInRequest {
        host_key: b64(&bound.host_key),
        session_id: b64(&bound.session_id),
        host_signature: b64(&bound.signature),
        data: b64(data),
        flags,
    };
    let output = remote::call_output(
        &guest.endpoint,
        &guest.ticket,
        &guest.key,
        &status,
        item,
        serde_json::to_value(&request)?,
    )
    .await
    // A refusal may be a grant that changed: the next sign-in asks the
    // host afresh.
    .inspect_err(|_| guest.recent.forget())?;
    let signature = output["signature"]
        .as_str()
        .and_then(|s| data_encoding::BASE64.decode(s.as_bytes()).ok())
        .context("the owner's machine sent no signature")?;
    eprintln!(
        "guestpass ssh-agent: signed in to {} as {}",
        output["host"].as_str().unwrap_or("?"),
        output["user"].as_str().unwrap_or("?")
    );
    Ok(signature)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_path_is_one_shell_word() {
        assert_eq!(
            shell_word(Path::new("/tmp/a/agent.sock")),
            "/tmp/a/agent.sock"
        );
        assert_eq!(
            shell_word(Path::new("/tmp/it's here/agent.sock")),
            "'/tmp/it'\\''s here/agent.sock'"
        );
    }
}
