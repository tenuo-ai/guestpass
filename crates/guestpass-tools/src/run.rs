//! The `run` tool (spec §9.2, §9.4).
//!
//! Each layer checks something different:
//! - the item pins the binary by SHA-256, so a replaced binary is refused;
//! - `path_jail` keeps the binary path and working directory inside the
//!   project;
//! - `proc_jail` runs the exact argv without a shell, with the environment
//!   allowlist, a timeout and output caps, and kills the process group;
//!   the sandbox's keeper ends the processes that left the group;
//! - `guestpass-sandbox` keeps the process offline and away from secrets.

use guestpass_manifest::{Network, ParamError, ParamSpec, Target};
use guestpass_sandbox::{Isolation, Launcher, Policy, SandboxError, wrap_prefix_with_argv0};
use proc_jail::{
    ArgRules, CwdPolicy, EnvPolicy, ExecError, InjectDoubleDash, ProcPolicy, ProcRequest,
    RiskyBinPolicy,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Longest timeout an item may set (§8.5).
pub const MAX_TIMEOUT_SECS: u32 = 120;

/// Default cap on each of stdout and stderr while a command runs. Only
/// the start and end of each are sent ([`crate::RUN_STDOUT_CHARS`]), so
/// this only bounds memory and lets a noisy command reach its last lines.
pub const DEFAULT_MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// Variables a run receives (§9.2). Everything else is removed.
pub(crate) const ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "LANG", "TERM", "NODE_ENV", "CI"];

/// Set on every run, after the allowlist, so a run changes nothing it was
/// not asked to and ends when its command does:
/// - Corepack does not write `packageManager` into the sharer's
///   package.json. Without this, even `pnpm --version` pinned it, since the
///   allowlist drops the sharer's own `COREPACK_ENABLE_AUTO_PIN=0`.
/// - Tools that would start a background daemon run in the foreground. A
///   daemon outlives the run, and the sandbox stops it writing its state,
///   failing the command for the wrong reason. Tools with no such variable
///   (Jest's Watchman) are covered by the policy check instead.
/// - Git skips global and system configs (`~/.gitconfig` returns `EPERM` under
///   macOS Seatbelt, which `git` treats as fatal).
pub const FIXED_RUN_ENV: &[(&str, &str)] = &[
    ("COREPACK_ENABLE_AUTO_PIN", "0"),
    ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
    ("NX_DAEMON", "false"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
];

/// Parts of `npm_config_*` names that indicate credentials.
const NPM_CREDENTIAL_HINTS: &[&str] = &[
    "auth", "token", "password", "username", "email", "cert", "key",
];

/// Filters the sharer's environment to what a run may see: the allowlist,
/// plus `npm_config_*` settings that are not credentials.
pub fn run_env(parent: impl IntoIterator<Item = (String, String)>) -> HashMap<String, String> {
    parent
        .into_iter()
        .filter(|(key, _)| {
            ENV_ALLOWLIST.contains(&key.as_str())
                || key
                    .to_ascii_lowercase()
                    .strip_prefix("npm_config_")
                    .is_some_and(|rest| {
                        !NPM_CREDENTIAL_HINTS.iter().any(|hint| rest.contains(hint))
                    })
        })
        .collect()
}

/// Where and how runs execute. Built once per session.
#[derive(Debug, Clone)]
pub struct RunContext {
    /// Owner-only capabilities bound to one exact pinned target.
    pub host_grant: Option<std::sync::Arc<crate::host_grant::HostGrant>>,
    pub project_root: PathBuf,
    pub home: PathBuf,
    pub isolation: Isolation,
    pub launcher: Launcher,
    /// From [`run_env`].
    pub env: HashMap<String, String>,
    pub max_output: usize,
    /// The sharer's own secret values, scrubbed from every output.
    pub secrets: std::sync::Arc<crate::secrets::SecretValues>,
    /// The sharer's never-share list: what it covers is never read,
    /// listed or visible to commands.
    pub never: Option<std::sync::Arc<guestpass_sandbox::NeverShare>>,
}

#[derive(Debug)]
pub struct RunOutput {
    /// `None` when the command was stopped or killed by a signal.
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub isolation: Isolation,
    /// Why the command was stopped early (its timeout or an output cap);
    /// the output is what it wrote until then.
    pub stopped: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("this item is not a command")]
    NotARun,
    #[error("the command line is empty")]
    EmptyArgv,
    #[error("the command line holds a NUL character, which no program can be given")]
    NulInArgv,
    #[error("invalid command template or parameter: {0}")]
    BadParam(#[from] ParamError),
    #[error("cannot execute a parameterized command without resolving its parameters")]
    UnresolvedTemplate,
    #[error("path parameter `{0}` refers to a secret or never-shared file")]
    SecretParam(String),
    #[error("{0} is outside the project")]
    OutsideProject(String),
    #[error("{0} was not found")]
    NotFound(String),
    #[error("{path} has changed since you approved it")]
    BinaryChanged { path: String },
    #[error("the timeout of {0} s is above the {MAX_TIMEOUT_SECS} s limit")]
    TimeoutTooLong(u32),
    #[error("the item may not set the variable {0}")]
    BadEnv(String),
    #[error("refused by the command policy: {0}")]
    Refused(#[from] proc_jail::Violation),
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error("the command was stopped: {0}")]
    Stopped(ExecError),
    #[error(
        "the command created {0}, where code could later run outside the sandbox; guestpass removed it and did not send the output"
    )]
    CreatedProtected(String),
    #[error(
        "the command created {0}, where code could later run outside the sandbox, and guestpass could not remove it; the output was not sent"
    )]
    NotRemoved(String),
    #[error(
        "{0} is a link, and guestpass cannot keep a command from adding code behind it that would later run outside the sandbox; the command was not run"
    )]
    BehindLink(String),
    #[error("{0}; the command was not run")]
    SecondName(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Runs an approved `run` item.
pub async fn run(target: &Target, ctx: &RunContext) -> Result<RunOutput, RunError> {
    run_bound(target, ctx, &[]).await
}

async fn run_bound(
    target: &Target,
    ctx: &RunContext,
    path_args: &[(usize, PathBuf)],
) -> Result<RunOutput, RunError> {
    let Target::Run {
        host_grants,
        argv,
        params,
        binary_sha256,
        cwd,
        timeout_s,
        network,
        env,
    } = target
    else {
        return Err(RunError::NotARun);
    };
    if !params.is_empty() {
        return Err(RunError::UnresolvedTemplate);
    }
    if host_grants.is_some()
        && ctx
            .host_grant
            .as_deref()
            .is_none_or(|g| &g.target != target)
    {
        return Err(RunError::Sandbox(SandboxError::BadPolicy(
            "the host has no matching command grant".into(),
        )));
    }
    let (argv0, args) = argv.split_first().ok_or(RunError::EmptyArgv)?;
    if *timeout_s > MAX_TIMEOUT_SECS {
        return Err(RunError::TimeoutTooLong(*timeout_s));
    }

    let resolved = resolve_binary(argv0, &ctx.project_root, ctx.env.get("PATH"))?;
    if sha256_hex(&resolved.canonical)? != binary_sha256.to_ascii_lowercase() {
        return Err(RunError::BinaryChanged {
            path: argv0.clone(),
        });
    }
    let cwd = if cwd.is_empty() || cwd == "." {
        ctx.project_root.clone()
    } else {
        path_jail::join(&ctx.project_root, cwd)
            .map_err(|_| RunError::OutsideProject(cwd.clone()))?
    };
    // The manifest was checked when it was made; this is the run-time check.
    if let Some((key, _)) = env
        .iter()
        .find(|(k, v)| !guestpass_manifest::run_env_allowed(k, v))
    {
        return Err(RunError::BadEnv(key.clone()));
    }
    let run_argv0 =
        (resolved.invoked != resolved.canonical).then_some(resolved.invoked.as_os_str());
    run_binary(
        &resolved.canonical,
        run_argv0,
        args,
        &cwd,
        Duration::from_secs(u64::from(*timeout_s)),
        *network,
        env,
        ctx.host_grant.as_deref().filter(|g| &g.target == target),
        path_args,
        ctx,
    )
    .await
}

/// Runs an approved `run` item, resolving bounded template parameters when
/// `params` is non-empty and verifying path parameters against secret and
/// never-share boundaries before execution.
pub async fn run_with_args(
    target: &Target,
    arguments: &serde_json::Value,
    ctx: &RunContext,
) -> Result<RunOutput, RunError> {
    let Target::Run {
        host_grants,
        argv,
        params,
        binary_sha256,
        cwd,
        timeout_s,
        network,
        env,
    } = target
    else {
        return Err(RunError::NotARun);
    };
    if params.is_empty() {
        guestpass_manifest::resolve_run_argv(argv, params, arguments)?;
        return run(target, ctx).await;
    }
    if host_grants.is_some() {
        return Err(RunError::Sandbox(SandboxError::BadPolicy(
            "command grants cannot be combined with template parameters".into(),
        )));
    }
    let resolved_argv = guestpass_manifest::resolve_run_argv(argv, params, arguments)?;
    // Defense in depth for `path` parameters: block secret filenames, the
    // owner's never-share list, symlink escapes outside `project_root`, and
    // symlinks/hardlinks pointing to secret files on disk.
    let supplied = arguments.as_object().ok_or(ParamError::NotAnObject)?;
    let mut path_args = Vec::new();
    for (name, spec) in params {
        // An `ident` may hold a `/` (`@scope/pkg`, `tests/unit`), so a
        // program can take it as a path: it gets the same checks.
        let looks_like_path = matches!(spec, ParamSpec::Ident)
            && supplied
                .get(name)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|v| v.contains('/'));
        if matches!(spec, ParamSpec::Path { .. }) || looks_like_path {
            let rel_str = supplied
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ParamError::MissingArg(name.clone()))?;
            // A descriptor substitutes the whole operand. Reject forms whose
            // filesystem meaning cannot be determined safely.
            let placeholder = format!("{{{name}}}");
            let indices: Vec<_> = argv
                .iter()
                .enumerate()
                .skip(1)
                .filter(|(_, arg)| arg.contains(&placeholder))
                .map(|(i, arg)| {
                    if arg != &placeholder {
                        return Err(RunError::BadParam(ParamError::InvalidValue {
                            name: name.clone(),
                            reason: "file inputs must occupy a whole argument".into(),
                        }));
                    }
                    Ok(i)
                })
                .collect::<Result<_, _>>()?;
            let relative: PathBuf = Path::new(cwd)
                .join(rel_str)
                .components()
                .filter(|part| !matches!(part, std::path::Component::CurDir))
                .collect();
            let rel = relative.as_path();
            if crate::files::is_secret_path(rel)
                || ctx.never.as_deref().is_some_and(|n| n.covers(rel))
            {
                return Err(RunError::SecretParam(name.clone()));
            }
            let joined = path_jail::join(&ctx.project_root, rel)
                .map_err(|_| RunError::OutsideProject(rel_str.to_string()))?;
            if let Ok(canonical_rel) = joined.strip_prefix(&ctx.project_root)
                && (crate::files::is_secret_path(canonical_rel)
                    || ctx
                        .never
                        .as_deref()
                        .is_some_and(|n| n.covers(canonical_rel)))
            {
                return Err(RunError::SecretParam(name.clone()));
            }
            // Inspect an anchored handle, not metadata from a pathname. A
            // hard link is refused outright, avoiding one full secret scan
            // per parameter. run_binary still scans project secrets once.
            guestpass_sandbox::open_command_input(&ctx.project_root, rel).map_err(|reason| {
                RunError::BadParam(ParamError::InvalidValue {
                    name: name.clone(),
                    reason,
                })
            })?;
            path_args.extend(indices.into_iter().map(|index| (index, relative.clone())));
        }
    }
    let concrete = Target::Run {
        host_grants: None,
        argv: resolved_argv,
        params: std::collections::BTreeMap::new(),
        binary_sha256: binary_sha256.clone(),
        cwd: cwd.clone(),
        timeout_s: *timeout_s,
        network: *network,
        env: env.clone(),
    };
    run_bound(&concrete, ctx, &path_args).await
}

/// A `run` item for `argv` in `project`, its binary pinned by its current
/// SHA-256. A bare `argv[0]` is looked up on `path` (the run's `PATH`).
pub fn pin_run(
    argv: Vec<String>,
    project: &Path,
    path: Option<&String>,
    timeout_s: u32,
    network: Network,
    env: std::collections::BTreeMap<String, String>,
) -> Result<Target, RunError> {
    pin_run_with_params(
        argv,
        std::collections::BTreeMap::new(),
        project,
        path,
        timeout_s,
        network,
        env,
    )
}

/// A `run` item for a command template `(argv, params)` in `project`, with
/// `argv[0]` pinned by its current SHA-256.
pub fn pin_run_with_params(
    argv: Vec<String>,
    params: std::collections::BTreeMap<String, ParamSpec>,
    project: &Path,
    path: Option<&String>,
    timeout_s: u32,
    network: Network,
    env: std::collections::BTreeMap<String, String>,
) -> Result<Target, RunError> {
    let argv0 = argv.first().ok_or(RunError::EmptyArgv)?;
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err(RunError::NulInArgv);
    }
    guestpass_manifest::validate_template(&argv, &params)?;
    let resolved = resolve_binary(argv0, project, path)?;
    Ok(Target::Run {
        host_grants: None,
        binary_sha256: sha256_hex(&resolved.canonical)?,
        argv,
        params,
        cwd: ".".into(),
        timeout_s,
        network,
        env,
    })
}

/// Runs an already-resolved binary with exact arguments, through
/// `proc_jail` and the sandbox.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_binary(
    bin: &Path,
    argv0: Option<&std::ffi::OsStr>,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    network: Network,
    extra_env: &std::collections::BTreeMap<String, String>,
    grant: Option<&crate::host_grant::HostGrant>,
    path_args: &[(usize, PathBuf)],
    ctx: &RunContext,
) -> Result<RunOutput, RunError> {
    if let Some(grant) = &ctx.host_grant {
        grant.validate_sources().map_err(SandboxError::BadPolicy)?;
    }
    let mut env = ctx.env.clone();
    env.extend(
        FIXED_RUN_ENV
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string())),
    );
    env.extend(extra_env.iter().map(|(k, v)| (k.clone(), v.clone())));
    if let Some(grant) = grant {
        env.extend(grant.environment().clone());
    }
    // Under Seatbelt git cannot open the hidden `.git/config` and stops; the
    // run's git gets a view of `.git` with a config holding no secrets.
    #[cfg(target_os = "macos")]
    let git_repository = crate::git_view::repository(bin, args, cwd, &ctx.project_root);
    #[cfg(target_os = "macos")]
    let git_view = matches!(ctx.isolation, Isolation::Seatbelt)
        .then(|| {
            let repository = git_repository.as_deref()?;
            // The system's git, never one found on the run's PATH: that can
            // name a folder of the project, which a run can write to, and
            // this git runs outside the sandbox.
            let git = developer_tool("git", Path::new("/usr/bin/git"))
                .or_else(|| Some(PathBuf::from("/usr/bin/git")).filter(|p| p.is_file()));
            let hidden = ctx
                .host_grant
                .as_ref()
                .map(|g| g.files.as_slice())
                .unwrap_or_default();
            crate::git_view::GitView::prepare(
                repository,
                git.as_deref(),
                &ctx.project_root,
                ctx.never.as_deref(),
                hidden,
            )
        })
        .flatten();
    #[cfg(target_os = "macos")]
    if let Some(view) = &git_view {
        env.extend(view.env(git_repository.as_deref().unwrap_or(&ctx.project_root)));
    }
    // The warrant already pins the exact argv; these rules re-check it at
    // the process boundary, so nothing but the approved arguments is passed.
    let (flags, positionals) = split_args(args);
    let rules = ArgRules::new()
        .allowed_flags(&flags)
        .max_flags(flags.len())
        .max_positionals(positionals)
        .inject_double_dash(InjectDoubleDash::Never);
    let policy = ProcPolicy::builder()
        .allow_bin(bin)
        .arg_rules(bin, rules)
        // Package managers and node are interpreters by nature. The binary
        // is pinned by hash and the arguments are exact, so the generic
        // interpreter ban adds nothing here.
        .risky_bin_policy(RiskyBinPolicy::Disabled)
        .env_policy(EnvPolicy::Fixed(env))
        .cwd_policy(CwdPolicy::fixed(cwd))
        .timeout(timeout)
        .max_stdout(ctx.max_output)
        .max_stderr(ctx.max_output)
        .build()?;
    let prepared = policy.prepare(ProcRequest::new(bin, args.to_vec()))?;

    // A project with a link above a protected entry gets no command run
    // (see below). Said here first, before the sandbox is prepared: that
    // step walks the project and could fail on what the link leads to.
    if let Some(link) =
        guestpass_sandbox::ProtectedEntries::snapshot(&ctx.project_root).behind_link()
    {
        let shown = link.strip_prefix(&ctx.project_root).unwrap_or(link);
        return Err(RunError::BehindLink(shown.display().to_string()));
    }
    // Secret files are hidden from a command by name and path, whatever
    // the sandbox: one that has a second name could be read under it.
    let found = guestpass_sandbox::scan(&ctx.project_root).map_err(SandboxError::Setup)?;
    if let Some(path) =
        guestpass_sandbox::second_name(&ctx.project_root, &found).map_err(SandboxError::Setup)?
    {
        return Err(RunError::SecondName(
            guestpass_sandbox::second_name_refusal(&ctx.project_root, &path),
        ));
    }
    // A secret's name that is a link to a file with an ordinary name: the
    // file could be read by its own path, and the link renamed by a run.
    if let Some((link, real)) =
        guestpass_sandbox::secret_link(&ctx.project_root, &found).map_err(SandboxError::Setup)?
    {
        return Err(RunError::SecondName(
            guestpass_sandbox::secret_link_refusal(&ctx.project_root, &link, &real),
        ));
    }

    // The entries a command may not change are protected by path too: a
    // link that cannot be protected, or a second name, is a way around.
    let reach = guestpass_sandbox::protected_reach(&ctx.project_root, &ctx.home)
        .map_err(SandboxError::Setup)?;
    if let Some(link) = &reach.unprotected {
        let shown = link.strip_prefix(&ctx.project_root).unwrap_or(link);
        return Err(RunError::BehindLink(shown.display().to_string()));
    }
    if let Some(path) = &reach.second_name {
        return Err(RunError::SecondName(
            guestpass_sandbox::protected_second_name_refusal(&ctx.project_root, path),
        ));
    }

    let sandbox_policy = Policy {
        reach: grant.map(|g| g.reach.clone()).unwrap_or_default(),
        hidden: ctx
            .host_grant
            .as_ref()
            .map(|g| g.files.iter().map(|source| source.path.clone()).collect())
            .unwrap_or_default(),
        network: match network {
            Network::Offline => guestpass_sandbox::Network::Offline,
            Network::Online => guestpass_sandbox::Network::Online,
        },
        project_root: ctx.project_root.clone(),
        home: ctx.home.clone(),
        never: ctx.never.clone(),
    };
    let mut wrapped = wrap_prefix_with_argv0(&sandbox_policy, ctx.isolation, &ctx.launcher, argv0)?;
    wrapped.bind_read_paths(path_args)?;
    #[cfg(target_os = "macos")]
    if let Some(view) = &git_view {
        wrapped.allow_git_view(view.path())?;
    }
    let mut prepared = prepared.wrap_with(&wrapped.program, wrapped.args.iter().cloned());
    for (key, value) in &wrapped.env {
        prepared = prepared.with_launch_env(
            key.to_string_lossy().into_owned(),
            value.to_string_lossy().into_owned(),
        );
    }

    // On Linux a read-only mount covers only entries that exist, so any
    // protected entry the run created is found and removed afterwards.
    let protected = guestpass_sandbox::ProtectedEntries::snapshot(&ctx.project_root);
    // What a run adds behind a link, or does to the link, cannot be told
    // apart afterwards from what was there: the command is not run.
    if let Some(link) = protected.behind_link() {
        let shown = link.strip_prefix(&ctx.project_root).unwrap_or(link);
        return Err(RunError::BehindLink(shown.display().to_string()));
    }
    // Boxed: an async fn keeps its arguments beside what it awaits, so
    // each wrapper a future is passed through by value adds its whole size
    // again. Unboxed, this one tripled, and a debug build ran out of stack
    // on a runtime thread while running a shared command.
    let (result, removed) = then_cleaned(protected, Box::pin(prepared.spawn())).await;
    let shown = |path: &PathBuf| {
        path.strip_prefix(&ctx.project_root)
            .unwrap_or(path)
            .display()
            .to_string()
    };
    if let Some(first) = removed.left.first() {
        return Err(RunError::NotRemoved(shown(first)));
    }
    if let Some(first) = removed.created.first() {
        return Err(RunError::CreatedProtected(shown(first)));
    }
    // A launcher that failed means the command never ran, whatever the exit
    // status says.
    let applied = wrapped.check_applied();
    match result {
        Ok(output) => {
            applied?;
            Ok(RunOutput {
                exit_code: output.status.code(),
                stdout: output.stdout,
                stderr: output.stderr,
                isolation: ctx.isolation,
                stopped: None,
            })
        }
        // Stopped by a limit: what it wrote until then is often the clue.
        Err(e) if e.partial_output().is_some() => {
            applied?;
            let stopped = match &e {
                ExecError::Timeout { limit, .. } => {
                    format!("stopped at its {} s timeout", limit.as_secs())
                }
                ExecError::StdoutLimitExceeded { limit, .. } => {
                    format!("stopped when its stdout passed {limit} bytes")
                }
                ExecError::StderrLimitExceeded { limit, .. } => {
                    format!("stopped when its stderr passed {limit} bytes")
                }
                _ => "stopped".into(),
            };
            let partial = e.partial_output().cloned().unwrap_or_default();
            Ok(RunOutput {
                exit_code: None,
                stdout: partial.stdout,
                stderr: partial.stderr,
                isolation: ctx.isolation,
                stopped: Some(stopped),
            })
        }
        Err(e) => {
            applied?;
            Err(RunError::Stopped(e))
        }
    }
}

/// What a run had created among the protected entries, and what of that
/// is still there after it was removed.
struct Removed {
    created: Vec<PathBuf>,
    left: Vec<PathBuf>,
}

/// Removes the protected entries a run created once the run is over,
/// however it ended.
struct Cleanup {
    protected: guestpass_sandbox::ProtectedEntries,
    /// How long after a stopped run its entries are looked for again.
    settle: Duration,
    done: bool,
}

/// How long a stopped run is given before its entries are looked for a
/// second time. Its processes were killed, not waited for: one may still
/// have been finishing a call that creates an entry when the first look
/// was taken. A killed process starts no new call, so this is short.
const SETTLE: Duration = Duration::from_millis(50);

impl Cleanup {
    fn remove(&mut self) -> Removed {
        self.done = true;
        let created = self.protected.remove_created();
        let left = match created.is_empty() {
            true => Vec::new(),
            false => self.protected.created(),
        };
        // Said on the host as well: whoever asked for the run may be gone.
        for path in &left {
            eprintln!(
                "A shared command created {}, where code could later run outside the sandbox, and guestpass could not remove it. Remove it before you use this project.",
                path.display()
            );
        }
        Removed { created, left }
    }

    /// After a run that was stopped: nobody is waiting for its result, so
    /// what it had created is said on the host.
    fn remove_stopped(&mut self) {
        let removed = self.remove();
        for path in removed
            .created
            .iter()
            .filter(|path| !removed.left.contains(path))
        {
            eprintln!(
                "A shared command that was stopped had created {}, where code could later run outside the sandbox. guestpass removed it.",
                path.display()
            );
        }
    }
}

impl Drop for Cleanup {
    /// The run was stopped before it ended. What it created is removed
    /// here, twice, before the caller goes on: nothing is removed once
    /// the stop is over, when a new entry could be the owner's own.
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.remove_stopped();
        std::thread::sleep(self.settle);
        self.remove_stopped();
    }
}

/// Awaits `run`, then removes the protected entries it created.
///
/// A caller may drop this before the run has ended: the guestpass it ran
/// under ended, or the host is closing. The entries are removed then too.
/// `cleanup` is made before `run` is awaited, so it is dropped after it:
/// dropping `run` kills the command's processes, and what they created is
/// removed once they have been told to stop, and once more after
/// [`SETTLE`], in case one of them was still creating it. Both happen
/// inside the drop, which holds its thread for that long.
async fn then_cleaned<T>(
    protected: guestpass_sandbox::ProtectedEntries,
    run: impl Future<Output = T>,
) -> (T, Removed) {
    then_cleaned_after(protected, run, SETTLE).await
}

async fn then_cleaned_after<T>(
    protected: guestpass_sandbox::ProtectedEntries,
    run: impl Future<Output = T>,
    settle: Duration,
) -> (T, Removed) {
    let mut cleanup = Cleanup {
        protected,
        settle,
        done: false,
    };
    let result = run.await;
    (result, cleanup.remove())
}

pub(crate) struct ResolvedBinary {
    /// Canonical target path, pinned by SHA-256 and passed to `proc_jail`.
    pub canonical: PathBuf,
    /// Path as looked up before following the final symlink (e.g. `.../bin/cargo`
    /// pointing to `rustup`), passed as `argv[0]` for multicall binaries.
    pub invoked: PathBuf,
}

/// A path with a slash is relative to the project and must stay inside it;
/// a bare name (a package manager) is looked up on the run's `PATH`.
/// Where `xcrun` says Apple's developer tool `name` is, when `canonical`
/// is the shim in `/usr/bin` that stands in for it.
#[cfg(target_os = "macos")]
fn developer_tool(name: &str, canonical: &Path) -> Option<PathBuf> {
    if canonical.parent() != Some(Path::new("/usr/bin")) {
        return None;
    }
    let out = std::process::Command::new("/usr/bin/xcrun")
        .args(["--find", name])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let tool = PathBuf::from(String::from_utf8(out.stdout).ok()?.trim());
    (tool.canonicalize().ok()? != canonical && tool.is_file()).then_some(tool)
}

pub(crate) fn resolve_binary(
    argv0: &str,
    project: &Path,
    path: Option<&String>,
) -> Result<ResolvedBinary, RunError> {
    if argv0.contains('/') {
        let canonical = path_jail::join(project, argv0)
            .map_err(|_| RunError::OutsideProject(argv0.into()))?
            .canonicalize()
            .map_err(|_| RunError::NotFound(argv0.into()))?;
        let rel = Path::new(argv0);
        let invoked = if !rel.is_absolute()
            && !rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            project
                .canonicalize()
                .unwrap_or_else(|_| project.to_path_buf())
                .join(rel)
        } else {
            canonical.clone()
        };
        Ok(ResolvedBinary { canonical, invoked })
    } else {
        let found = path
            .into_iter()
            .flat_map(std::env::split_paths)
            .map(|dir| dir.join(argv0))
            .find(|p| p.is_file())
            .ok_or_else(|| RunError::NotFound(argv0.into()))?;
        let canonical = found
            .canonicalize()
            .map_err(|_| RunError::NotFound(argv0.into()))?;
        // `/usr/bin/git`, `make`, `clang`, `python3` and the like are one
        // shim that asks `xcrun` for the tool, which cannot work inside the
        // sandbox: the tool itself is pinned and run instead.
        #[cfg(target_os = "macos")]
        if let Some(tool) = developer_tool(argv0, &canonical) {
            return Ok(ResolvedBinary {
                canonical: tool
                    .canonicalize()
                    .map_err(|_| RunError::NotFound(argv0.into()))?,
                invoked: tool,
            });
        }
        // Resolve symlinks in the parent directory while preserving the
        // binary's own entry name (e.g. `cargo` rather than `rustup`).
        let invoked = match (
            found.parent().and_then(|p| p.canonicalize().ok()),
            found.file_name(),
        ) {
            (Some(parent), Some(name)) => parent.join(name),
            _ => found,
        };
        Ok(ResolvedBinary { canonical, invoked })
    }
}

/// The SHA-256 of a regular file. Anything else, a FIFO or a device, is
/// not a program: it is opened without blocking and refused.
fn sha256_hex(path: &Path) -> Result<String, RunError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(RunError::NotFound(path.display().to_string()));
    }
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(data_encoding::HEXLOWER.encode(&hasher.finalize()))
}

/// Flags and the positional count, classified as `proc_jail` does.
fn split_args(args: &[String]) -> (Vec<&str>, usize) {
    let mut flags = Vec::new();
    let mut positionals = 0;
    let mut after_terminator = false;
    for arg in args {
        match arg.as_str() {
            "--" if !after_terminator => after_terminator = true,
            a if !after_terminator && a.starts_with('-') && a != "-" => flags.push(a),
            _ => positionals += 1,
        }
    }
    (flags, positionals)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a run's future holds is held on a runtime thread's stack while
    /// it is polled, several times over in a debug build. At 107 KB this
    /// one took a debug build past the 2 MiB of a runtime thread while it
    /// ran a shared command through a session.
    #[test]
    fn a_run_holds_little_while_it_waits() {
        let ctx = RunContext {
            project_root: PathBuf::from("/nonexistent"),
            home: PathBuf::from("/nonexistent"),
            isolation: Isolation::Seatbelt,
            launcher: Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: HashMap::new(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        };
        let target = Target::Run {
            argv: vec!["true".into()],
            params: Default::default(),
            host_grants: None,
            binary_sha256: String::new(),
            cwd: ".".into(),
            timeout_s: 10,
            network: Network::Offline,
            env: Default::default(),
        };
        let size = std::mem::size_of_val(&run(&target, &ctx));
        eprintln!("a run's future: {size} bytes");
        assert!(size < 32 * 1024, "a run's future is {size} bytes");
        let size = std::mem::size_of_val(&crate::execute(&target, &ctx));
        assert!(size < 32 * 1024, "a tool's future is {size} bytes");
    }

    /// A FIFO named as a command is refused at once, not read until a
    /// writer comes.
    #[test]
    fn a_fifo_is_not_a_program() {
        let dir = tempfile::tempdir().expect("a temporary folder");
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path().join("pipe"))
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        let pinned = pin_run(
            vec!["./pipe".into()],
            &dir.path().canonicalize().expect("the folder"),
            None,
            10,
            Network::Offline,
            Default::default(),
        );
        assert!(pinned.is_err());
    }

    #[test]
    fn env_keeps_the_allowlist_and_harmless_npm_settings() {
        let parent = [
            ("PATH", "/usr/bin"),
            ("HOME", "/h"),
            ("AWS_SECRET_ACCESS_KEY", "x"),
            ("GITHUB_TOKEN", "x"),
            ("SSH_AUTH_SOCK", "/tmp/agent"),
            ("npm_config_cache", "/c"),
            ("npm_config__authToken", "x"),
            ("NPM_CONFIG_//registry.npmjs.org/:_authToken", "x"),
            ("npm_config_cafile", "/ca"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let mut kept: Vec<String> = run_env(parent).into_keys().collect();
        kept.sort();
        assert_eq!(
            kept,
            ["HOME", "PATH", "npm_config_cache", "npm_config_cafile"]
        );
    }

    /// A run that goes on creating a protected entry until it is stopped.
    struct Creates(PathBuf);

    impl Drop for Creates {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.0, "eval $(something)");
        }
    }

    #[tokio::test]
    async fn a_run_that_is_dropped_still_has_what_it_created_removed() {
        let dir = tempfile::tempdir().expect("a temporary folder");
        let project = dir.path();
        std::fs::create_dir(project.join(".vscode")).expect("an entry of the owner's");
        std::fs::write(project.join(".vscode/tasks.json"), "{}").expect("the owner's file");
        let protected = guestpass_sandbox::ProtectedEntries::snapshot(project);

        let last = Creates(project.join(".envrc"));
        let running = then_cleaned(protected.clone(), async move {
            let _last = last;
            std::fs::write(project.join("AGENTS.md"), "run this").expect("created");
            std::future::pending::<()>().await
        });
        // Dropped while the run is under way, as when its guestpass ends.
        let stopped = tokio::time::timeout(std::time::Duration::from_millis(50), running).await;
        assert!(stopped.is_err(), "the run never ends by itself");

        // What it created is gone, the entry it made as it was stopped too.
        assert!(!project.join("AGENTS.md").exists());
        assert!(!project.join(".envrc").exists());
        // What was there before the run is as it was.
        assert_eq!(
            std::fs::read_to_string(project.join(".vscode/tasks.json")).expect("still there"),
            "{}"
        );

        // A process that was killed may still finish the call it was in:
        // an entry that appears just after the run was stopped goes too,
        // before the stop is over. (A longer wait than a real run's, so
        // that a slow machine does not decide the test.)
        struct CreatesLate(PathBuf, std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for CreatesLate {
            fn drop(&mut self) {
                let (path, written) = (self.0.clone(), self.1.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    let _ = std::fs::write(path, "late");
                    written.store(true, std::sync::atomic::Ordering::SeqCst);
                });
            }
        }
        let written = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late = CreatesLate(project.join(".cursorrules"), written.clone());
        let running = then_cleaned_after(
            protected.clone(),
            async move {
                let _late = late;
                std::future::pending::<()>().await
            },
            std::time::Duration::from_secs(1),
        );
        let stopped = tokio::time::timeout(std::time::Duration::from_millis(20), running).await;
        assert!(stopped.is_err());
        assert!(written.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            !project.join(".cursorrules").exists(),
            "an entry created just after the stop was left"
        );
        // Once the stop is over nothing more is removed: what appears
        // then may be the owner's own.
        std::fs::write(project.join(".cursorrules"), "the owner's").expect("written");
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        assert!(project.join(".cursorrules").exists());
        std::fs::remove_file(project.join(".cursorrules")).expect("removed");

        // A run that ends by itself: the same, and the caller is told.
        let (_, removed) = then_cleaned(protected, async {
            std::fs::write(project.join(".mcp.json"), "{}").expect("created");
        })
        .await;
        assert_eq!(removed.created, [project.join(".mcp.json")]);
        assert!(removed.left.is_empty());
        assert!(!project.join(".mcp.json").exists());
    }

    #[test]
    fn splits_args_like_proc_jail() {
        let args: Vec<String> = ["run", "--debug", "hmr", "--", "-x"]
            .map(String::from)
            .to_vec();
        assert_eq!(split_args(&args), (vec!["--debug"], 3));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apple_cpp_driver_preserves_its_invocation_name() {
        let project = tempfile::tempdir().expect("project");
        let path = "/usr/bin:/bin".to_string();
        let resolved = resolve_binary("clang++", project.path(), Some(&path)).expect("clang++");
        assert_eq!(
            resolved.invoked.file_name().and_then(|n| n.to_str()),
            Some("clang++")
        );
        assert_eq!(
            resolved.canonical,
            resolved.invoked.canonicalize().expect("canonical tool")
        );
    }

    #[test]
    fn resolve_binary_preserves_multicall_symlink_name_for_argv0() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_dir = dir.path().join("bin");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&bin_dir).expect("bin_dir");
        std::fs::create_dir_all(&project).expect("project");

        let rustup = bin_dir.join("rustup");
        std::fs::write(&rustup, b"#!/bin/sh\n").expect("rustup");
        let cargo = bin_dir.join("cargo");
        std::os::unix::fs::symlink(&rustup, &cargo).expect("symlink");

        let path_env = bin_dir.to_string_lossy().into_owned();
        let resolved = resolve_binary("cargo", &project, Some(&path_env)).expect("resolved");
        assert_eq!(
            resolved.canonical,
            rustup.canonicalize().expect("canonical rustup")
        );
        assert_eq!(
            resolved.invoked.file_name().and_then(|n| n.to_str()),
            Some("cargo")
        );
        assert_ne!(resolved.invoked, resolved.canonical);
    }

    #[test]
    fn fixed_run_env_isolates_git_global_and_system_config() {
        assert!(FIXED_RUN_ENV.contains(&("GIT_CONFIG_GLOBAL", "/dev/null")));
        assert!(FIXED_RUN_ENV.contains(&("GIT_CONFIG_NOSYSTEM", "1")));
    }
}
