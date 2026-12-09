//! OS isolation for `run` items (spec §9.4).
//!
//! A run is offline by default: it can use loopback but cannot reach any
//! other host, and it cannot read the always-deny paths or what the
//! sharer's never-share list covers. This crate does not
//! decide *which* commands run (that is `proc_jail`'s job, §9.2); it turns an
//! approved argv into a sandboxed one:
//!
//! - macOS: `/usr/bin/sandbox-exec` with a deny-by-default Seatbelt profile.
//! - Linux with unprivileged user namespaces: a new user, network and mount
//!   namespace (only loopback exists; secret paths are covered by empty
//!   mounts), plus Landlock and seccomp.
//! - Linux without them: seccomp blocks IP sockets, loopback included, and
//!   Landlock restricts files where the kernel supports it.
//!
//! Every platform goes through a launcher (any binary whose `main` calls
//! [`launcher_main`]). It applies what can only be applied from inside the
//! new process, records that the sandbox is in place, then execs the
//! command. A run whose launcher did not record that never counts as having
//! run sandboxed ([`Wrapped::check_applied`]).

mod destination;
pub use destination::Destination;
mod deny;
mod input;
mod keeper;
pub use input::open_command_input;
mod launcher;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod never;
mod npm_config;

pub use never::NeverShare;

pub use deny::{
    GIT_SECRETS, HOME_CACHE_PROGRAMS, HOME_CACHES, HOME_RUNTIMES, HOME_SECRETS,
    MAX_DEPENDENCY_ENTRIES, MAX_HOME_ROOT_ENTRIES, MAX_SCAN_ENTRIES, NPX_INSTALLS,
    PROJECT_READ_ONLY, ProtectedEntries, ProtectedReach, covered, folded, folders_to_keep,
    home_root_secrets, home_roots, inside_any, install_read_only, is_env_file_name, is_secret_file,
    is_secret_name, linked_secret_targets, outside_dependencies, protected_reach,
    protected_second_name_refusal, scan, scan_by, scan_by_until, second_name, second_name_refusal,
    secret_link, secret_link_refusal, writable_outside_project,
};
pub use launcher::{SETUP_FAILED, launcher_main};

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Loopback only (§9.4). The default for every run.
    Offline,
    /// Full network, approved as a step-up. Secret paths stay protected.
    Online,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub reach: Vec<Destination>,
    pub hidden: Vec<PathBuf>,
    pub network: Network,
    /// The shared project. Readable and writable, except secrets and
    /// [`PROJECT_READ_ONLY`] entries.
    pub project_root: PathBuf,
    pub home: PathBuf,
    /// The sharer's never-share list: what it covers in the project is
    /// hidden as secrets are, where this machine hides project secrets.
    pub never: Option<std::sync::Arc<NeverShare>>,
}

/// How to start the launcher: `program` followed by `prefix`, then the
/// launcher's own arguments.
#[derive(Debug, Clone)]
pub struct Launcher {
    pub program: PathBuf,
    pub prefix: Vec<OsString>,
}

/// What this machine can enforce, found by [`probe`]. The UI states it on
/// every run (§9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    Seatbelt,
    /// `landlock` is whether the kernel enforced the home-directory and
    /// write restrictions. Secrets in the project are hidden either way.
    Namespaces {
        landlock: bool,
    },
    /// No user namespaces: all IP sockets are blocked, loopback included.
    /// Without Landlock, file restrictions are not enforced at all.
    Seccomp {
        landlock: bool,
    },
}

impl Isolation {
    /// Whether commands can use `localhost`.
    pub fn loopback(&self) -> bool {
        !matches!(self, Isolation::Seccomp { .. })
    }

    /// Whether secret files inside the project are unreadable.
    pub fn protects_project_secrets(&self) -> bool {
        matches!(self, Isolation::Seatbelt | Isolation::Namespaces { .. })
    }

    /// Whether the home-directory credentials guestpass lists
    /// ([`HOME_SECRETS`]: `~/.ssh`, `~/.aws`, ...) are unreadable. Other
    /// home files may still be readable; see [`Isolation::confines_home_reads`].
    pub fn protects_home_secrets(&self) -> bool {
        match self {
            Isolation::Seatbelt | Isolation::Namespaces { .. } => true,
            Isolation::Seccomp { landlock } => *landlock,
        }
    }

    /// Whether commands can read the home directory only where runtimes
    /// and package caches are (Seatbelt, or Landlock).
    pub fn confines_home_reads(&self) -> bool {
        matches!(
            self,
            Isolation::Seatbelt
                | Isolation::Namespaces { landlock: true }
                | Isolation::Seccomp { landlock: true }
        )
    }

    /// The mechanism, as the session record names it.
    pub fn mechanism(&self) -> &'static str {
        match self {
            Isolation::Seatbelt => "Seatbelt",
            Isolation::Namespaces { landlock: true } => "network namespace and Landlock",
            Isolation::Namespaces { landlock: false } => "network namespace",
            Isolation::Seccomp { landlock: true } => "seccomp and Landlock",
            Isolation::Seccomp { landlock: false } => "seccomp",
        }
    }

    /// The status line shown for every run.
    /// What commands can reach here that they could not under the full
    /// sandbox, for the sharer to weigh before approving commands.
    pub fn caveat(&self) -> Option<&'static str> {
        match self {
            Isolation::Namespaces { landlock: true } | Isolation::Seatbelt => None,
            Isolation::Namespaces { landlock: false } => Some(
                "commands the bot runs can read files in your home folder outside this project, other than the credentials guestpass hides, and write anywhere you can, including shell startup files such as ~/.bashrc, which run later outside the sandbox and stay after this session (this kernel has no Landlock)",
            ),
            Isolation::Seccomp { landlock: true } => Some(
                "commands the bot runs can read secret files inside this project, such as .env, and write .git hooks and .envrc, which run later outside the sandbox (this machine does not allow user namespaces)",
            ),
            Isolation::Seccomp { landlock: false } => Some(
                "commands the bot runs can read any file you can, including secret files and your home directory, and write anywhere you can, including .git hooks, .envrc and shell startup files such as ~/.bashrc, which run later outside the sandbox and stay after this session (this machine has neither user namespaces nor Landlock)",
            ),
        }
    }

    /// Whether commands can write only in the project, package caches and
    /// temporary folders.
    pub fn confines_writes(&self) -> bool {
        matches!(
            self,
            Isolation::Seatbelt
                | Isolation::Namespaces { landlock: true }
                | Isolation::Seccomp { landlock: true }
        )
    }

    /// Whether `.git`, `.envrc` and editor settings, code that runs later
    /// outside the sandbox, are read-only to commands.
    pub fn protects_later_code(&self) -> bool {
        matches!(self, Isolation::Seatbelt | Isolation::Namespaces { .. })
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Isolation::Seatbelt => "commands run offline (Seatbelt)",
            Isolation::Namespaces { landlock: true } => {
                "commands run offline (network namespace, Landlock)"
            }
            Isolation::Namespaces { landlock: false } => {
                "commands run offline (network namespace); this kernel has no Landlock, so files outside the project are not restricted, and what commands write there stays after the session"
            }
            Isolation::Seccomp { landlock: true } => {
                "commands run offline (seccomp); localhost is blocked too, and secret files inside the project are not protected"
            }
            Isolation::Seccomp { landlock: false } => {
                "commands run offline (seccomp); localhost is blocked too, and files are not restricted on this machine, so what commands write stays after the session"
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("no sandbox is available on this machine: {0}")]
    Unavailable(String),
    #[error("the sandbox could not be set up, so the command did not run: {0}")]
    Setup(String),
    #[error("invalid sandbox policy: {0}")]
    BadPolicy(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Host-owned storage for per-invocation Git views on macOS.
#[cfg(target_os = "macos")]
pub fn git_view_root() -> PathBuf {
    macos::git_view_root()
}

/// A sandboxed command line, ready to spawn. Keep it alive until the
/// process exits: it owns the run's private temporary directory.
#[derive(Debug)]
pub struct Wrapped {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Variables the run needs (`TMPDIR` pointing at its private directory,
    /// and `npm_config_userconfig` at the sharer's npm settings without
    /// credentials), to add after the caller's environment allowlist.
    pub env: Vec<(OsString, OsString)>,
    dir: tempfile::TempDir,
}

impl Wrapped {
    /// Grant this Seatbelt invocation read access to its own Git view.
    #[cfg(target_os = "macos")]
    pub fn allow_git_view(&mut self, view: &Path) -> Result<(), SandboxError> {
        if self.program != Path::new(macos::SANDBOX_EXEC)
            || self.args.first().is_none_or(|a| a != "-p")
        {
            return Err(SandboxError::BadPolicy(
                "Git views require a Seatbelt wrapper".into(),
            ));
        }
        let profile = self
            .args
            .get(1)
            .and_then(|a| a.to_str())
            .ok_or_else(|| SandboxError::BadPolicy("missing Seatbelt profile".into()))?;
        self.args[1] = macos::allow_git_view(profile, view)?.into();
        Ok(())
    }

    /// Bind argv positions (including argv[0]) to project-relative file inputs.
    /// Call only on a wrapper prefix, before appending the command.
    pub fn bind_read_paths(&mut self, paths: &[(usize, PathBuf)]) -> Result<(), SandboxError> {
        if self.args.last().is_none_or(|a| a != "--") {
            return Err(SandboxError::BadPolicy(
                "file bindings require a wrapper prefix".into(),
            ));
        }
        self.args.pop();
        for (index, path) in paths {
            self.args.extend([
                "--read-path".into(),
                index.to_string().into(),
                path.clone().into_os_string(),
            ]);
        }
        self.args.push("--".into());
        Ok(())
    }
}

const STATUS_FILE: &str = "status";
const READY: &str = "ready";

impl Wrapped {
    /// A `Command` for the wrapped argv. The caller sets the environment,
    /// working directory and stdio.
    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }

    /// After the process has exited: whether the sandbox was in place when
    /// the command started. An error means the command never ran.
    pub fn check_applied(&self) -> Result<(), SandboxError> {
        match read_small(&self.dir.path().join(STATUS_FILE)) {
            Some(s) if s.starts_with(READY) => Ok(()),
            Some(s) => Err(SandboxError::Setup(
                s.strip_prefix("error: ").unwrap_or(&s).trim().to_string(),
            )),
            None => Err(SandboxError::Setup(
                "the sandbox exited before starting the command".into(),
            )),
        }
    }

    /// The run's private temporary directory, which is also its `TMPDIR`.
    pub fn tmp_dir(&self) -> PathBuf {
        self.dir.path().join("tmp")
    }

    fn status_detail(&self) -> String {
        read_small(&self.dir.path().join(STATUS_FILE)).unwrap_or_default()
    }
}

/// The most of a file the sandbox writes for guestpass that is read.
const SMALL_FILE: u64 = 4096;

/// A file the sandbox writes for guestpass, in the run's folder, which a
/// command can write too: read only as a regular file, not through a
/// link, without waiting on a pipe, and only its first [`SMALL_FILE`]
/// bytes.
pub(crate) fn read_small(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits());
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(SMALL_FILE).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Wraps `argv` (whose first element is an absolute path) to run under
/// `isolation`.
pub fn wrap(
    policy: &Policy,
    isolation: Isolation,
    launcher: &Launcher,
    argv: &[OsString],
) -> Result<Wrapped, SandboxError> {
    match argv.first() {
        Some(bin) if Path::new(bin).is_absolute() => {}
        _ => {
            return Err(SandboxError::BadPolicy(
                "argv[0] must be an absolute path".into(),
            ));
        }
    }
    let mut wrapped = wrap_prefix(policy, isolation, launcher)?;
    wrapped.args.extend(argv.iter().cloned());
    Ok(wrapped)
}

/// Like [`wrap`], but `args` stop before the command: the caller appends
/// the absolute binary path and its arguments. This is the shape
/// `proc_jail`'s `PreparedCommand::wrap_with` expects.
pub fn wrap_prefix(
    policy: &Policy,
    isolation: Isolation,
    launcher: &Launcher,
) -> Result<Wrapped, SandboxError> {
    wrap_inner(policy, isolation, launcher, None, &[], false)
}

/// Like [`wrap_prefix`], passing `argv0` as the executed process's `argv[0]`
/// while still executing the canonical binary path appended after `--`.
pub fn wrap_prefix_with_argv0(
    policy: &Policy,
    isolation: Isolation,
    launcher: &Launcher,
    argv0: Option<&OsStr>,
) -> Result<Wrapped, SandboxError> {
    wrap_inner(policy, isolation, launcher, argv0, &[], false)
}

/// On Linux, this binary by the file it is running from rather than by its
/// path, so a file put at that path since it started is never run as the
/// launcher, outside the sandbox it would set up.
fn pinned_program(program: &Path) -> PathBuf {
    let running = std::env::current_exe().and_then(|e| e.canonicalize()).ok();
    let given = program.canonicalize().ok();
    match (running, given) {
        (Some(r), Some(g)) if cfg!(target_os = "linux") && r == g => {
            PathBuf::from("/proc/self/exe")
        }
        _ => program.to_path_buf(),
    }
}

fn wrap_inner(
    policy: &Policy,
    isolation: Isolation,
    launcher: &Launcher,
    argv0: Option<&OsStr>,
    argv: &[OsString],
    probe: bool,
) -> Result<Wrapped, SandboxError> {
    let policy = canonical(policy)?;
    if !policy.reach.is_empty() && policy.network != Network::Offline {
        return Err(SandboxError::BadPolicy(
            "destination grants cannot be combined with full network access".into(),
        ));
    }
    let dir = tempfile::Builder::new()
        .prefix("guestpass-run-")
        .tempdir()?;
    let dir_path = dir.path().canonicalize()?;
    let tmp = dir_path.join("tmp");
    std::fs::create_dir(&tmp)?;
    // Found now, for this run: what the list covers as the project is when
    // the command starts.
    if !policy.reach.is_empty() && isolation != Isolation::Seatbelt {
        return Err(SandboxError::Unavailable(
            "named destinations require macOS Seatbelt".into(),
        ));
    }
    if !policy.hidden.is_empty() && isolation != Isolation::Seatbelt {
        return Err(SandboxError::Unavailable(
            "secret environment grants require macOS Seatbelt".into(),
        ));
    }
    let mut hidden = match &policy.never {
        Some(never) if isolation.protects_project_secrets() => {
            deny::covered(&policy.project_root, never).map_err(SandboxError::Setup)?
        }
        _ => Vec::new(),
    };

    hidden.extend(policy.hidden.iter().cloned());
    let config = launcher::Config {
        mode: launcher::Mode::for_isolation(isolation),
        network: policy.network,
        project: policy.project_root.clone(),
        home: policy.home.clone(),
        tmp: tmp.clone(),
        status: dir_path.join(STATUS_FILE),
        landlock: launcher::LandlockReq::for_isolation(isolation, probe),
        probe,
        hidden: hidden.clone(),
        path_args: Vec::new(),
        argv0: argv0.map(OsStr::to_os_string),
        argv: argv.to_vec(),
    };
    let mut launcher_args = launcher.prefix.clone();
    launcher_args.extend(config.to_args());

    // npm's cache and logs are the only parts of ~/.npm a run may write,
    // and Yarn's cache folder the only part of ~/.yarn; made here, before
    // the sandbox, so the tools find them.
    for (tool, dirs) in [
        (".npm", &[".npm/_cacache", ".npm/_logs"][..]),
        (".yarn", &[".yarn/berry"][..]),
    ] {
        if policy.home.join(tool).is_dir() {
            for dir in dirs {
                let _ = std::fs::create_dir_all(policy.home.join(dir));
            }
        }
    }
    let (program, args) = match isolation {
        Isolation::Seatbelt => seatbelt_command(&policy, &tmp, launcher, &hidden, launcher_args)?,
        Isolation::Namespaces { .. } | Isolation::Seccomp { .. } => {
            (pinned_program(&launcher.program), launcher_args)
        }
    };
    let mut env: Vec<(OsString, OsString)> = Vec::new();
    // npm settings without credentials, since `.npmrc` itself is a secret.
    // Explicit sources may be structured files. Copying selected fields from
    // an npmrc can expose fragments that whole-value redaction cannot match.
    if policy.hidden.is_empty()
        && let Some(npmrc) = npm_config::write(&policy.project_root, &policy.home, &tmp)?
    {
        env.push((npm_config::USERCONFIG_VAR.into(), npmrc.into_os_string()));
    }
    env.push(("TMPDIR".into(), tmp.into_os_string()));
    Ok(Wrapped {
        program,
        args,
        env,
        dir,
    })
}

#[cfg(target_os = "macos")]
fn seatbelt_command(
    policy: &Policy,
    tmp: &Path,
    launcher: &Launcher,
    hidden: &[PathBuf],
    launcher_args: Vec<OsString>,
) -> Result<(PathBuf, Vec<OsString>), SandboxError> {
    let run_dir = tmp.parent().unwrap_or(tmp);
    let profile = macos::profile(policy, run_dir, &launcher.program, hidden)?;
    let mut args: Vec<OsString> =
        vec!["-p".into(), profile.into(), launcher.program.clone().into()];
    args.extend(launcher_args);
    Ok((PathBuf::from(macos::SANDBOX_EXEC), args))
}

#[cfg(not(target_os = "macos"))]
fn seatbelt_command(
    _: &Policy,
    _: &Path,
    _: &Launcher,
    _: &[PathBuf],
    _: Vec<OsString>,
) -> Result<(PathBuf, Vec<OsString>), SandboxError> {
    Err(SandboxError::Unavailable(
        "Seatbelt exists only on macOS".into(),
    ))
}

fn canonical(policy: &Policy) -> Result<Policy, SandboxError> {
    let canon = |p: &Path, what: &str| {
        p.canonicalize()
            .map_err(|e| SandboxError::BadPolicy(format!("{what} {}: {e}", p.display())))
    };
    let project_root = canon(&policy.project_root, "project root")?;
    let home = canon(&policy.home, "home directory")?;
    if home.starts_with(&project_root) {
        return Err(SandboxError::BadPolicy(
            "the project root cannot be your home directory or contain it".into(),
        ));
    }
    for p in [&project_root, &home] {
        // Paths are embedded in Seatbelt profiles and launcher arguments.
        if p.to_str().is_none_or(|s| s.contains(['"', '\\', '\n'])) {
            return Err(SandboxError::BadPolicy(format!(
                "unsupported characters in {}",
                p.display()
            )));
        }
    }
    Ok(Policy {
        reach: policy.reach.clone(),
        hidden: policy.hidden.clone(),
        network: policy.network,
        project_root,
        home,
        never: policy.never.clone(),
    })
}

/// Finds the strongest isolation this machine supports by setting it up
/// for real on a scratch project. Errors mean no sandbox is available, so
/// every run needs a labelled step-up (§9.4).
/// Restricts this process and everything it starts the way the bot's agent
/// is restricted (Linux only): see `linux::restrict_agent`. Call it before
/// starting threads: a seccomp filter covers the threads created after it.
pub fn restrict_agent() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return linux::restrict_agent();
    #[cfg(not(target_os = "linux"))]
    Err("the agent can be restricted only on Linux".into())
}

pub fn probe(launcher: &Launcher) -> Result<Isolation, SandboxError> {
    let scratch = tempfile::Builder::new()
        .prefix("guestpass-probe-")
        .tempdir()?;
    let home = scratch.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(&project)?;
    let policy = Policy {
        reach: Vec::new(),
        hidden: Vec::new(),
        network: Network::Offline,
        project_root: project,
        home,
        never: None,
    };
    let candidates: &[Isolation] = if cfg!(target_os = "macos") {
        &[Isolation::Seatbelt]
    } else if cfg!(target_os = "linux") {
        &[
            Isolation::Namespaces { landlock: true },
            Isolation::Seccomp { landlock: true },
        ]
    } else {
        &[]
    };
    let mut reasons = Vec::new();
    for &candidate in candidates {
        let wrapped = wrap_inner(&policy, candidate, launcher, None, &[], true)?;
        let output = wrapped
            .command()
            .env_clear()
            .envs(wrapped.env.iter().cloned())
            .output()?;
        match wrapped.check_applied() {
            Ok(()) if output.status.success() => {
                let landlock = wrapped.status_detail().contains("landlock=enforced");
                return Ok(match candidate {
                    Isolation::Namespaces { .. } => Isolation::Namespaces { landlock },
                    Isolation::Seccomp { .. } => Isolation::Seccomp { landlock },
                    other => other,
                });
            }
            Ok(()) => reasons.push(format!(
                "{candidate:?}: probe exited with {}",
                output.status
            )),
            Err(e) => reasons.push(format!(
                "{candidate:?}: {e} {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )),
        }
    }
    if reasons.is_empty() {
        reasons.push(format!("{} is not supported", std::env::consts::OS));
    }
    Err(SandboxError::Unavailable(reasons.join("; ")))
}
