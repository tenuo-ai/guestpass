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

/// The guestpass a sign-in goes through: the one in use when it is asked
/// for, or none.
pub(super) type Current = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Guest>> + Send>>
        + Send
        + Sync,
>;

/// A guestpass in use: the same connection the agent's tools use.
type Guest = remote::McpServer;

/// Serves the socket: each client on its own task.
pub(super) async fn serve_socket(listener: UnixListener, current: Current) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let current = current.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(stream, &current).await {
                eprintln!("guestpass ssh-agent: {error}");
            }
        });
    }
}

/// Explicitly release ownership before closing the descriptor. A concurrent
/// process launch can briefly inherit the descriptor until exec; relying only
/// on close would keep the lock held until that child closes its copy.
pub(super) struct SocketLock(std::fs::File);

impl Drop for SocketLock {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

/// The socket at a path that stays the same from one run to the next,
/// with the lock that makes it this run's: `PATH.lock`, held until the
/// returned guard is dropped, after the socket is removed. Only the holder
/// of the lock removes or makes the socket, so a socket left by a run that
/// ended is replaced, and one still served is never touched.
pub(super) fn listen_at(path: &Path) -> Result<(UnixListener, SocketLock)> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("could not open {}", Path::new(&lock_path).display()))?;
    ensure!(
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_ok(),
        "{} is served by another guestpass already",
        path.display()
    );
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.file_type().is_socket(),
            "{} exists and is not a socket",
            path.display()
        );
        std::fs::remove_file(path)?;
    }
    Ok((bind(path)?, SocketLock(lock)))
}

fn bind(path: &Path) -> Result<UnixListener> {
    let listener = UnixListener::bind(path)
        .with_context(|| format!("could not make the socket {}", path.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn run(args: SshAgent) -> Result<()> {
    // Taken before the socket is made, so that a stop at any moment goes
    // through the clean-up below.
    use tokio::signal::unix::{SignalKind, signal};
    let mut stopped = signal(SignalKind::terminate())?;
    let mut interrupted = signal(SignalKind::interrupt())?;
    let ticket = Ticket::parse(Ticket::extract(&args.ticket)?)?;
    let identity = client::identity_for(&ticket, args.identity)?;
    let key = client::holder_key(&identity)?;
    let endpoint = network::endpoint().await?;
    client::take_up(&endpoint, &ticket, &key).await?;
    let guest = Guest {
        endpoint,
        ticket,
        key: Arc::new(key),
        recent: Default::default(),
    };

    // A path that was named is held with the same lock standby takes, so
    // that neither replaces the other's socket; the lock is kept until the
    // socket is removed.
    let mut named = None;
    let (socket, folder) = match args.socket {
        Some(path) => {
            // Absolute, so that a command that changes folder finds it.
            let path = match path.is_absolute() {
                true => path,
                false => std::env::current_dir()?.join(path),
            };
            named = Some(listen_at(&path)?);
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
    let (listener, lock) = match named {
        Some((listener, lock)) => (listener, Some(lock)),
        None => (bind(&socket)?, None),
    };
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

    let current: Current = {
        let guest = guest.clone();
        Arc::new(move || {
            let guest = guest.clone();
            Box::pin(async move { Some(guest) })
        })
    };
    let serving = tokio::spawn(serve_socket(listener, current));

    let outcome = if let Some((program, rest)) = args.command.split_first() {
        // Started or not, stopped by a signal or not, the socket is
        // cleaned up below.
        let started = tokio::process::Command::new(program)
            .args(rest)
            .env("SSH_AUTH_SOCK", &socket)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("could not start `{program}`"));
        Some(match started {
            Err(error) => Err(error),
            Ok(mut child) => tokio::select! {
                status = child.wait() => status.map_err(anyhow::Error::from).map(|s| s.code().unwrap_or(1)),
                _ = interrupted.recv() => {
                    let _ = child.kill().await;
                    Ok(130)
                }
                _ = stopped.recv() => {
                    let _ = child.kill().await;
                    Ok(143)
                }
            },
        })
    } else {
        println!(
            "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;",
            shell_word(&socket)
        );
        eprintln!("Serving until you stop it (Ctrl-C or kill).");
        tokio::select! {
            _ = interrupted.recv() => {}
            _ = stopped.recv() => {}
        }
        None
    };
    serving.abort();
    if folder.is_none() {
        let _ = std::fs::remove_file(&socket);
    }
    drop(lock);
    drop(folder);
    guest.endpoint.close().await;
    if let Some(code) = outcome {
        std::process::exit(code?);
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
/// offers it and what it is for. `fresh` asks the host even when a
/// status was had a short while ago.
async fn sign_in_items(guest: &Guest, fresh: bool) -> Result<(Value, Vec<Item>)> {
    let status = match guest.recent.get().filter(|_| !fresh) {
        Some(kept) => kept,
        None => {
            remote::status_fresh(&guest.endpoint, &guest.ticket, &guest.key, &guest.recent).await?
        }
    };
    let items = remote::sign_in_items(&status)?;
    Ok((status, items))
}

/// Each key on offer, as its bytes, with a few words on what it is for.
/// Asked fresh each time: a key is not listed after access has ended.
async fn sign_in_keys(guest: &Guest) -> Result<Vec<(Vec<u8>, String)>> {
    let (_, items) = sign_in_items(guest, true).await?;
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
async fn serve(mut stream: UnixStream, current: &Current) -> Result<()> {
    // The server `ssh` says it is connected to, and whether this
    // connection passes the agent on to another machine.
    let mut bound: Option<SessionBind> = None;
    let mut forwarded = false;
    while let Some((kind, body)) = read_message(&mut stream).await? {
        match kind {
            REQUEST_IDENTITIES => {
                let keys = match current().await {
                    Some(guest) => match sign_in_keys(&guest).await {
                        Ok(keys) => keys,
                        Err(error) => {
                            eprintln!("guestpass ssh-agent: no key offered: {error}");
                            vec![]
                        }
                    },
                    None => vec![],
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
                let signed = match current().await {
                    Some(guest) => sign(&guest, bound.as_ref(), forwarded, &body).await,
                    None => Err(anyhow::anyhow!(
                        "no guestpass is in use: the agent asks for one first"
                    )),
                };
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

/// How long an approval may take before the server likely gave up on the
/// sign-in: sshd's LoginGraceTime is 120 s unless set otherwise.
const LOGIN_GRACE_WARNING: std::time::Duration = std::time::Duration::from_secs(110);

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
    let (status, items) = sign_in_items(guest, false).await?;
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
    let asked = std::time::Instant::now();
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
    let waited = asked.elapsed();
    if waited >= LOGIN_GRACE_WARNING {
        eprintln!(
            "guestpass ssh-agent: the approval took {} s. Servers usually close a sign-in that waits more than 120 s (sshd's LoginGraceTime): if the connection closes now, sign in again and approve sooner.",
            waited.as_secs()
        );
    }
    Ok(signature)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_run_holds_a_socket_path_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let (first, lock) = listen_at(&path).unwrap();
        // Served: another run neither takes it nor removes it.
        assert!(listen_at(&path).is_err());
        assert!(path.exists());
        // Left behind by a run that ended: the next run replaces it.
        drop(first);
        drop(lock);
        assert!(path.exists());
        let (_second, _lock) = listen_at(&path).unwrap();
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
    }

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
