//! Remote items: one command on a server, run with the owner's own `ssh`
//! (spec §12).
//!
//! - The server is named by its host key. `ssh` gets a known-hosts file
//!   holding only that key, so a server that presents another key, or a
//!   name that now points elsewhere, is refused.
//! - No value is parsed by a shell on the server. SSH sends one command
//!   string, the same for every call: it starts `/bin/sh`, which reads the
//!   arguments from stdin, one per line, and runs them with `exec`. What
//!   the account's startup files print before that is dropped.
//! - Agent and port forwarding, X11, local commands and shared
//!   connections stay off whatever the owner's `~/.ssh/config` says. The
//!   rest of it applies: user, port, identity and `ProxyJump`.
//! - `sudo` runs the command under `sudo -n`, so the server's `sudoers`
//!   decides and no password is ever handled.

use crate::{RUN_STDERR_CHARS, RUN_STDOUT_CHARS, RunContext, ToolOutput, sendable};
use guestpass_manifest::{RemoteHost, Target, remote_problem, resolve_run_argv};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Most bytes kept of each of stdout and stderr.
pub const MAX_REMOTE_OUTPUT: usize = 64 * 1024;

/// Most arguments one remote command may have.
const MAX_REMOTE_ARGS: usize = 64;

/// The command string the server's login shell runs, the same for every
/// call. It holds no value of the call: `/bin/sh` reads a marker, a count
/// and that many arguments from stdin, prints the marker on a line of its
/// own on both streams (after a line break, in case a startup file printed
/// text without one), and runs the arguments with an empty stdin. One line, single quotes and
/// no backslash, so each login shell passes it on unchanged; tested with
/// sh, bash, zsh, dash, ksh, csh and tcsh (and fish where installed).
pub const BOOTSTRAP: &str = "exec /bin/sh -c 'IFS= read -r m || exit 97; IFS= read -r n || exit 97; set --; i=0; while [ \"$i\" -lt \"$n\" ]; do IFS= read -r a || exit 97; set -- \"$@\" \"$a\"; i=$((i+1)); done; echo; echo \"$m\"; echo >&2; echo \"$m\" >&2; exec \"$@\" </dev/null'";

/// Options given on the command line, which take precedence over the
/// owner's `~/.ssh/config`. The known-hosts options are added per call.
pub const SSH_OPTIONS: &[&str] = &[
    "BatchMode=yes",
    "StrictHostKeyChecking=yes",
    "UpdateHostKeys=no",
    "CheckHostIP=no",
    "VerifyHostKeyDNS=no",
    "ForwardAgent=no",
    "ForwardX11=no",
    "ForwardX11Trusted=no",
    "ClearAllForwardings=yes",
    "PermitLocalCommand=no",
    "RequestTTY=no",
    "ControlMaster=no",
    "ControlPath=none",
    "ControlPersist=no",
];

#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error("this item is not a server command")]
    NotRemote,
    #[error("{0}")]
    Invalid(String),
    #[error("invalid parameter: {0}")]
    BadParam(#[from] guestpass_manifest::ParamError),
    #[error("could not run the command on {0}")]
    NotRun(String),
    #[error("{0} did not run the command: its account's shell is not one guestpass can use")]
    NoBootstrap(String),
}

/// Runs an approved remote item with the agent's arguments.
pub async fn run_remote(
    target: &Target,
    arguments: &serde_json::Value,
    ctx: &RunContext,
) -> Result<ToolOutput, RemoteError> {
    let Target::Remote {
        host,
        argv,
        params,
        sudo,
        timeout_s,
        ..
    } = target
    else {
        return Err(RemoteError::NotRemote);
    };
    if let Some(problem) = remote_problem(target) {
        return Err(RemoteError::Invalid(problem));
    }
    let resolved = resolve_run_argv(argv, params, arguments)?;
    let mut command = Vec::with_capacity(resolved.len() + 3);
    if *sudo {
        command.extend(["sudo", "-n", "--"].map(String::from));
    }
    command.extend(resolved);
    let out = ssh(
        Path::new("ssh"),
        host,
        &command,
        Duration::from_secs(u64::from(*timeout_s)),
    )
    .await?;
    let cut = out.stopped.is_some();
    let stdout = sendable(
        &String::from_utf8_lossy(&out.stdout),
        ctx,
        cut,
        RUN_STDOUT_CHARS,
    );
    let stderr = sendable(
        &String::from_utf8_lossy(&out.stderr),
        ctx,
        cut,
        RUN_STDERR_CHARS,
    );
    Ok(ToolOutput::Run {
        exit_code: out.exit_code,
        stdout: stdout.text,
        stderr: stderr.text,
        redactions: stdout.count + stderr.count,
        isolation: format!(
            "on {} over SSH{}",
            host.alias,
            if *sudo { ", as root" } else { "" }
        ),
        stopped: out.stopped,
    })
}

/// What a command printed on the server.
#[derive(Debug)]
pub struct SshOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stopped: Option<String>,
}

/// The arguments for `ssh`, given a known-hosts file holding only the
/// host's key.
pub fn ssh_args(host: &RemoteHost, known_hosts: &Path) -> Vec<String> {
    ssh_args_with(host, known_hosts, true)
}

/// As [`ssh_args`]. `known_hosts_command` when this ssh knows the
/// `KnownHostsCommand` option (OpenSSH 8.5): it is then turned off, so
/// that only the pinned key is trusted. An ssh that does not know it
/// cannot be given one by its configuration either.
pub fn ssh_args_with(
    host: &RemoteHost,
    known_hosts: &Path,
    known_hosts_command: bool,
) -> Vec<String> {
    let mut args = vec!["-T".to_string()];
    for option in SSH_OPTIONS {
        args.push("-o".into());
        args.push((*option).into());
    }
    if known_hosts_command {
        args.push("-o".into());
        args.push("KnownHostsCommand=none".into());
    }
    for option in [
        format!("UserKnownHostsFile={}", known_hosts.display()),
        "GlobalKnownHostsFile=/dev/null".into(),
        format!("HostKeyAlias={}", host.alias),
    ] {
        args.push("-o".into());
        args.push(option);
    }
    args.push("--".into());
    args.push(host.alias.clone());
    args.push(BOOTSTRAP.into());
    args
}

/// What the bootstrap reads on stdin: the marker, the count, then one
/// argument per line.
pub fn bootstrap_input(marker: &str, command: &[String]) -> Result<Vec<u8>, RemoteError> {
    if command.is_empty() || command.len() > MAX_REMOTE_ARGS {
        return Err(RemoteError::Invalid(format!(
            "a server command has 1 to {MAX_REMOTE_ARGS} arguments"
        )));
    }
    if command
        .iter()
        .any(|a| a.contains(['\n', '\r', '\0']) || a.len() > 4096)
    {
        return Err(RemoteError::Invalid(
            "an argument holds a line break or is too long".into(),
        ));
    }
    let mut input = format!("{marker}\n{}\n", command.len());
    for arg in command {
        input.push_str(arg);
        input.push('\n');
    }
    Ok(input.into_bytes())
}

/// What follows the marker's line, or `None` when the marker is missing.
pub fn after_marker(output: &[u8], marker: &str) -> Option<Vec<u8>> {
    let needle = format!("{marker}\n");
    let at = output
        .windows(needle.len())
        .position(|w| w == needle.as_bytes())?;
    // The marker is a line of its own.
    if at != 0 && output[at - 1] != b'\n' {
        return None;
    }
    Some(output[at + needle.len()..].to_vec())
}

/// Runs `command` on `host` with `program` as the SSH client.
pub async fn ssh(
    program: &Path,
    host: &RemoteHost,
    command: &[String],
    timeout: Duration,
) -> Result<SshOutput, RemoteError> {
    let marker = format!("guestpass-{}", random_hex()?);
    let input = bootstrap_input(&marker, command)?;
    let dir = PrivateDir::new()?;
    let known_hosts = dir.0.join("known_hosts");
    std::fs::write(&known_hosts, format!("{} {}\n", host.alias, host.host_key))
        .map_err(|_| RemoteError::NotRun(host.alias.clone()))?;

    let mut child = tokio::process::Command::new(program)
        .args(ssh_args_with(
            host,
            &known_hosts,
            knows_known_hosts_command(program).await,
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            eprintln!("guestpass: could not start ssh for {}: {e}", host.alias);
            RemoteError::NotRun(host.alias.clone())
        })?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or(RemoteError::NotRun(host.alias.clone()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or(RemoteError::NotRun(host.alias.clone()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or(RemoteError::NotRun(host.alias.clone()))?;
    let write = async move {
        // A server that closes stdin early fails the bootstrap, not this.
        let _ = stdin.write_all(&input).await;
        let _ = stdin.shutdown().await;
    };
    // What each stream printed, kept outside the timed part, so that a
    // command that runs out of time still shows what it printed.
    type Kept = std::sync::Arc<std::sync::Mutex<(Vec<u8>, bool)>>;
    let (out_kept, err_kept): (Kept, Kept) = Default::default();
    let read = |mut pipe: Box<dyn tokio::io::AsyncRead + Unpin + Send>, kept: Kept| async move {
        let mut buf = [0u8; 8192];
        // Room for what startup files print before the marker.
        let limit = MAX_REMOTE_OUTPUT * 2;
        loop {
            match pipe.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Ok(mut kept) = kept.lock() else { break };
                    let room = limit.saturating_sub(kept.0.len());
                    kept.0.extend_from_slice(&buf[..n.min(room)]);
                    kept.1 |= n > room;
                }
            }
        }
    };
    let run = async {
        let ((), (), (), status) = tokio::join!(
            write,
            read(Box::new(stdout), out_kept.clone()),
            read(Box::new(stderr), err_kept.clone()),
            child.wait()
        );
        status
    };
    let (status, timed_out) = match tokio::time::timeout(timeout, run).await {
        Ok(status) => (Some(status), false),
        Err(_) => {
            let _ = child.kill().await;
            (None, true)
        }
    };
    let take = |kept: &Kept| {
        kept.lock()
            .map(|mut kept| std::mem::take(&mut *kept))
            .unwrap_or_default()
    };
    let ((out, out_cut), (err, err_cut)) = (take(&out_kept), take(&err_kept));
    if timed_out {
        let cut = |stream: Option<Vec<u8>>| {
            let mut stream = stream.unwrap_or_default();
            stream.truncate(MAX_REMOTE_OUTPUT);
            stream
        };
        return Ok(SshOutput {
            exit_code: None,
            stdout: cut(after_marker(&out, &marker)),
            stderr: cut(after_marker(&err, &marker)),
            stopped: Some(format!("timeout after {} s", timeout.as_secs())),
        });
    }
    let code = status.and_then(|s| s.ok()).and_then(|s| s.code());
    let (Some(mut stdout), Some(mut stderr)) =
        (after_marker(&out, &marker), after_marker(&err, &marker))
    else {
        // ssh says why on stderr; that is for the owner, not the agent.
        let said = String::from_utf8_lossy(&err);
        let said = said.trim();
        if code == Some(255) || !said.is_empty() {
            eprintln!(
                "guestpass: ssh to {} failed: {}",
                host.alias,
                said.lines().last().unwrap_or("no reason given")
            );
            return Err(RemoteError::NotRun(host.alias.clone()));
        }
        return Err(RemoteError::NoBootstrap(host.alias.clone()));
    };
    let mut stopped = None;
    for (stream, cut) in [(&mut stdout, out_cut), (&mut stderr, err_cut)] {
        if cut || stream.len() > MAX_REMOTE_OUTPUT {
            stream.truncate(MAX_REMOTE_OUTPUT);
            stopped = Some(format!(
                "output over {} KiB was cut",
                MAX_REMOTE_OUTPUT / 1024
            ));
        }
    }
    Ok(SshOutput {
        exit_code: code,
        stdout,
        stderr,
        stopped,
    })
}

/// Whether `program` knows the `KnownHostsCommand` option, asked once.
async fn knows_known_hosts_command(program: &Path) -> bool {
    static KNOWN: std::sync::Mutex<Vec<(PathBuf, bool)>> = std::sync::Mutex::new(Vec::new());
    if let Ok(known) = KNOWN.lock()
        && let Some((_, knows)) = known.iter().find(|(p, _)| p == program)
    {
        return *knows;
    }
    let asked = tokio::process::Command::new(program)
        .args([
            "-G",
            "-F",
            "/dev/null",
            "-o",
            "KnownHostsCommand=none",
            "--",
            "guestpass.invalid",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status();
    let knows = matches!(
        tokio::time::timeout(Duration::from_secs(5), asked).await,
        Ok(Ok(status)) if status.success()
    );
    if let Ok(mut known) = KNOWN.lock() {
        known.push((program.to_path_buf(), knows));
    }
    knows
}

fn random_hex() -> Result<String, RemoteError> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| RemoteError::Invalid(format!("no randomness: {e}")))?;
    Ok(data_encoding::HEXLOWER.encode(&bytes))
}

/// A directory only the owner can read, removed when dropped.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self, RemoteError> {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("guestpass-ssh-{}", random_hex()?));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| RemoteError::Invalid(format!("no private directory: {e}")))?;
        Ok(Self(path))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn host() -> RemoteHost {
        RemoteHost {
            alias: "web1".into(),
            host_key:
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
                    .into(),
        }
    }

    #[test]
    fn the_command_string_holds_no_value_of_the_call() {
        let args = ssh_args(&host(), Path::new("/tmp/kh"));
        assert_eq!(args.last().unwrap(), BOOTSTRAP);
        assert!(
            !BOOTSTRAP.contains('\\'),
            "fish reads backslashes in quotes"
        );
        assert!(
            !BOOTSTRAP.contains('\n'),
            "csh refuses a line break in quotes"
        );
        assert_eq!(BOOTSTRAP.matches('\'').count(), 2);
        // The host comes after `--`, so it cannot be read as an option.
        let dash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(args[dash + 1], "web1");
        for off in [
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "StrictHostKeyChecking=yes",
            "ControlPath=none",
            "HostKeyAlias=web1",
            "GlobalKnownHostsFile=/dev/null",
        ] {
            assert!(args.iter().any(|a| a == off), "{off}");
        }
    }

    #[test]
    fn arguments_go_on_stdin_one_per_line() {
        let input = bootstrap_input(
            "m1",
            &[
                "journalctl".into(),
                "-u".into(),
                "a b;$(x)".into(),
                "".into(),
            ],
        )
        .unwrap();
        assert_eq!(input, b"m1\n4\njournalctl\n-u\na b;$(x)\n\n");
        assert!(bootstrap_input("m", &["a\nb".into()]).is_err());
        assert!(bootstrap_input("m", &[]).is_err());
    }

    #[test]
    fn what_startup_files_print_is_dropped() {
        assert_eq!(
            after_marker(b"Welcome!\nm1\nreal output\n", "m1").unwrap(),
            b"real output\n"
        );
        assert_eq!(after_marker(b"m1\n", "m1").unwrap(), b"");
        assert!(after_marker(b"no marker here\n", "m1").is_none());
        assert!(after_marker(b"xm1\n", "m1").is_none());
    }

    /// A startup file that prints text with no line break after it, on
    /// either stream, does not hide the marker.
    #[tokio::test]
    async fn startup_text_without_a_line_break_is_still_dropped() {
        let input = bootstrap_input("m7", &["echo".to_string(), "ran".to_string()]).unwrap();
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", &format!("printf motd; printf note >&2; {BOOTSTRAP}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).await.unwrap();
        let out = child.wait_with_output().await.unwrap();
        assert_eq!(after_marker(&out.stdout, "m7").unwrap(), b"ran\n");
        assert_eq!(after_marker(&out.stderr, "m7").unwrap(), b"");
    }

    /// A command that runs out of time keeps what it printed.
    #[tokio::test]
    async fn a_command_that_times_out_keeps_its_output() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("ssh");
        // Stands in for ssh: runs the last argument, the bootstrap.
        std::fs::write(
            &program,
            "#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let host = RemoteHost {
            alias: "web1".into(),
            host_key:
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEr/1jivRd3VWwmIZz+CrvCvuWaQUY1Esk+7y8qOP5S2"
                    .into(),
        };
        let command = ["sh", "-c", "echo started; echo warned >&2; sleep 30"].map(String::from);
        let out = ssh(&program, &host, &command, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(out.exit_code, None);
        assert_eq!(out.stdout, b"started\n");
        assert_eq!(out.stderr, b"warned\n");
        assert!(out.stopped.unwrap().contains("timeout"));
    }

    /// The bootstrap, given to each login shell found here the way sshd
    /// gives it (`SHELL -c STRING`), passes each argument through as one
    /// literal argument.
    #[tokio::test]
    async fn the_bootstrap_keeps_each_argument_whole_in_every_shell() {
        let command: Vec<String> = [
            "printf", "[%s]", "a b", "$(id)", "`id`", "'q'", "\"", "", "*", "!1", "~", "-n",
        ]
        .map(String::from)
        .to_vec();
        let mut tried = 0;
        for shell in [
            "/bin/sh",
            "/bin/bash",
            "/bin/zsh",
            "/bin/dash",
            "/bin/ksh",
            "/bin/csh",
            "/bin/tcsh",
            "/usr/bin/fish",
            "/opt/homebrew/bin/fish",
            "/usr/local/bin/fish",
        ] {
            if !Path::new(shell).exists() {
                continue;
            }
            tried += 1;
            let input = bootstrap_input("m9", &command).unwrap();
            let mut child = tokio::process::Command::new(shell)
                .args(["-c", BOOTSTRAP])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&input).await.unwrap();
            let out = child.wait_with_output().await.unwrap();
            assert_eq!(
                String::from_utf8_lossy(&after_marker(&out.stdout, "m9").unwrap_or_default()),
                "[a b][$(id)][`id`]['q'][\"][][*][!1][~][-n]",
                "{shell}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(after_marker(&out.stderr, "m9").unwrap(), b"", "{shell}");
        }
        assert!(tried > 0);
    }
}
