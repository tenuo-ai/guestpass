//! The launcher: applies in-process restrictions, records that the
//! sandbox is in place, then starts the command through the keeper
//! ([`crate::keeper`]), which ends the run with every process in it.

use crate::{Isolation, Network, READY};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

/// Exit code when the sandbox could not be set up (the command never ran).
pub const SETUP_FAILED: u8 = 125;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Already inside `sandbox-exec`; nothing to apply.
    Seatbelt,
    Namespaces,
    Seccomp,
}

impl Mode {
    pub(crate) fn for_isolation(isolation: Isolation) -> Mode {
        match isolation {
            Isolation::Seatbelt => Mode::Seatbelt,
            Isolation::Namespaces { .. } => Mode::Namespaces,
            Isolation::Seccomp { .. } => Mode::Seccomp,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Mode::Seatbelt => "seatbelt",
            Mode::Namespaces => "namespaces",
            Mode::Seccomp => "seccomp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LandlockReq {
    /// Refuse to run unless the kernel enforces the ruleset.
    Required,
    /// Apply if the kernel supports it; used by the probe.
    BestEffort,
    Off,
}

impl LandlockReq {
    pub(crate) fn for_isolation(isolation: Isolation, probe: bool) -> LandlockReq {
        match isolation {
            _ if probe => LandlockReq::BestEffort,
            Isolation::Seatbelt => LandlockReq::Off,
            Isolation::Namespaces { landlock } | Isolation::Seccomp { landlock } => {
                if landlock {
                    LandlockReq::Required
                } else {
                    LandlockReq::Off
                }
            }
        }
    }

    fn name(self) -> &'static str {
        match self {
            LandlockReq::Required => "required",
            LandlockReq::BestEffort => "best-effort",
            LandlockReq::Off => "off",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub mode: Mode,
    pub network: Network,
    pub project: PathBuf,
    pub home: PathBuf,
    pub tmp: PathBuf,
    pub status: PathBuf,
    pub landlock: LandlockReq,
    pub probe: bool,
    /// Covered by the sharer's never-share list: hidden like secrets.
    pub hidden: Vec<PathBuf>,
    /// Whole argv positions to replace with handles opened beneath project.
    pub path_args: Vec<(usize, PathBuf)>,
    /// Optional `argv[0]` to pass to `exec` (for symlinked multicall binaries
    /// such as `cargo` -> `rustup` or virtualenv Python).
    pub argv0: Option<OsString>,
    pub argv: Vec<OsString>,
}

impl Config {
    pub(crate) fn to_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec![
            "--mode".into(),
            self.mode.name().into(),
            "--network".into(),
            match self.network {
                Network::Offline => "offline",
                Network::Online => "online",
            }
            .into(),
            "--project".into(),
            self.project.clone().into(),
            "--home".into(),
            self.home.clone().into(),
            "--tmp".into(),
            self.tmp.clone().into(),
            "--status".into(),
            self.status.clone().into(),
            "--landlock".into(),
            self.landlock.name().into(),
        ];
        for path in &self.hidden {
            args.push("--hide".into());
            args.push(path.clone().into());
        }
        if let Some(argv0) = &self.argv0 {
            args.push("--argv0".into());
            args.push(argv0.clone());
        }
        if self.probe {
            args.push("--probe".into());
        }
        for (index, path) in &self.path_args {
            args.extend([
                "--read-path".into(),
                index.to_string().into(),
                path.clone().into_os_string(),
            ]);
        }
        args.push("--".into());
        args.extend(self.argv.iter().cloned());
        args
    }

    pub(crate) fn parse(args: Vec<OsString>) -> Result<Config, String> {
        let mut it = args.into_iter();
        let mut get = |want: &str| -> Result<OsString, String> {
            match it.next() {
                Some(flag) if flag == want => it.next().ok_or(format!("missing value for {want}")),
                other => Err(format!("expected {want}, found {other:?}")),
            }
        };
        let mode = match get("--mode")?.to_str() {
            Some("seatbelt") => Mode::Seatbelt,
            Some("namespaces") => Mode::Namespaces,
            Some("seccomp") => Mode::Seccomp,
            other => return Err(format!("unknown mode {other:?}")),
        };
        let network = match get("--network")?.to_str() {
            Some("offline") => Network::Offline,
            Some("online") => Network::Online,
            other => return Err(format!("unknown network {other:?}")),
        };
        let project = get("--project")?.into();
        let home = get("--home")?.into();
        let tmp = get("--tmp")?.into();
        let status = get("--status")?.into();
        let landlock = match get("--landlock")?.to_str() {
            Some("required") => LandlockReq::Required,
            Some("best-effort") => LandlockReq::BestEffort,
            Some("off") => LandlockReq::Off,
            other => return Err(format!("unknown landlock setting {other:?}")),
        };
        let mut probe = false;
        let mut rest: Vec<OsString> = it.collect();
        let mut hidden = Vec::new();
        while rest.first().is_some_and(|a| a == "--hide") {
            rest.remove(0);
            if rest.is_empty() {
                return Err("missing value for --hide".into());
            }
            hidden.push(PathBuf::from(rest.remove(0)));
        }
        let mut argv0 = None;
        if rest.first().is_some_and(|a| a == "--argv0") {
            rest.remove(0);
            if rest.is_empty() {
                return Err("missing value for --argv0".into());
            }
            argv0 = Some(rest.remove(0));
        }
        if rest.first().is_some_and(|a| a == "--probe") {
            probe = true;
            rest.remove(0);
        }
        let mut path_args = Vec::new();
        while rest.first().is_some_and(|a| a == "--read-path") {
            if rest.len() < 3 || path_args.len() >= 256 {
                return Err("invalid file bindings".into());
            }
            rest.remove(0);
            let index = rest
                .remove(0)
                .to_str()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or("invalid file argument index")?;
            if index == 0 || path_args.iter().any(|(i, _)| *i == index) {
                return Err("invalid file argument index".into());
            }
            path_args.push((index, PathBuf::from(rest.remove(0))));
        }
        if rest.first().is_none_or(|a| a != "--") {
            return Err("expected -- before the command".into());
        }
        rest.remove(0);
        if !probe && rest.is_empty() {
            return Err("no command".into());
        }
        Ok(Config {
            mode,
            network,
            project,
            home,
            tmp,
            status,
            landlock,
            probe,
            hidden,
            argv0,
            path_args,
            argv: rest,
        })
    }
}

/// The launcher's entry point. `args` are the arguments after the
/// launcher's prefix. Returns once the command and every process it
/// started have ended, or if the sandbox could not be set up.
pub fn launcher_main(args: Vec<OsString>) -> ExitCode {
    // What this binary was started with before `args`, to start it again
    // as the keeper.
    let prefix: Vec<OsString> = {
        let all: Vec<OsString> = std::env::args_os().skip(1).collect();
        let before = all.len().saturating_sub(args.len());
        all.into_iter().take(before).collect()
    };
    if args.first().is_some_and(|a| a == crate::keeper::KEEP) {
        return crate::keeper::keeper_main(args.into_iter().skip(1).collect());
    }
    let config = match Config::parse(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("guestpass sandbox: {e}");
            return ExitCode::from(SETUP_FAILED);
        }
    };
    // On Linux the keeper sets the sandbox up, around itself and the
    // command; on macOS `sandbox-exec` has, around this process.
    if config.probe || !cfg!(target_os = "linux") {
        if let Err(code) = config.set_up(|| Ok(())) {
            return code;
        }
        if config.probe {
            return ExitCode::SUCCESS;
        }
    }
    crate::keeper::launch(&config, prefix)
}

impl Config {
    /// Records why the sandbox could not be set up: the command never ran.
    pub(crate) fn fail(&self, msg: String) -> ExitCode {
        let _ = std::fs::write(&self.status, format!("error: {msg}\n"));
        eprintln!("guestpass sandbox: {msg}");
        ExitCode::from(SETUP_FAILED)
    }

    /// Applies the sandbox to this process, then `more`, and records that
    /// the sandbox is in place.
    pub(crate) fn set_up(&self, more: impl FnOnce() -> Result<(), String>) -> Result<(), ExitCode> {
        let detail = apply(self).map_err(|e| self.fail(e))?;
        more().map_err(|e| self.fail(e))?;
        std::fs::write(&self.status, format!("{READY} {detail}\n"))
            .map_err(|e| self.fail(format!("cannot record sandbox status: {e}")))
    }

    /// The command, to start.
    #[cfg(unix)]
    pub(crate) fn command(&self) -> Result<(std::process::Command, Vec<std::fs::File>), String> {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let mut argv = self.argv.clone();
        let mut inputs = Vec::new();
        for (index, path) in &self.path_args {
            let arg = argv
                .get_mut(*index)
                .ok_or("file argument index is out of range")?;
            let file = crate::open_command_input(&self.project, path)?;
            // Only this single-threaded, already sandboxed launcher inherits
            // these handles. They never leak from the multithreaded host.
            fcntl(&file, FcntlArg::F_SETFD(FdFlag::empty())).map_err(|e| e.to_string())?;
            *arg = format!("/dev/fd/{}", file.as_raw_fd()).into();
            inputs.push(file);
        }
        let (program, args) = argv.split_first().ok_or("missing command")?;
        let mut cmd = std::process::Command::new(program);
        if let Some(arg0) = &self.argv0 {
            cmd.arg0(arg0);
        }
        cmd.args(args);
        Ok((cmd, inputs))
    }

    /// Said when the command could not be started.
    pub(crate) fn cannot_run(&self, err: &std::io::Error) -> ExitCode {
        let program = self
            .argv
            .first()
            .map(|p| p.to_string_lossy())
            .unwrap_or_default();
        eprintln!("guestpass sandbox: cannot run {program}: {err}");
        ExitCode::from(127)
    }
}

#[cfg(target_os = "linux")]
fn apply(config: &Config) -> Result<String, String> {
    match config.mode {
        Mode::Seatbelt => Err("Seatbelt exists only on macOS".into()),
        _ => crate::linux::apply(config),
    }
}

#[cfg(target_os = "macos")]
fn apply(config: &Config) -> Result<String, String> {
    match config.mode {
        // sandbox-exec applied the profile before starting the launcher.
        Mode::Seatbelt => Ok("seatbelt".into()),
        _ => Err("namespaces and seccomp exist only on Linux".into()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn apply(_: &Config) -> Result<String, String> {
    Err(format!("no sandbox on {}", std::env::consts::OS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_through_args() {
        let config = Config {
            mode: Mode::Namespaces,
            network: Network::Offline,
            project: "/p".into(),
            home: "/h".into(),
            tmp: "/t".into(),
            status: "/s".into(),
            landlock: LandlockReq::Required,
            probe: false,
            hidden: vec!["/p/customers".into(), "/p/--hide".into()],
            path_args: vec![(1, "data/file".into())],
            argv0: Some("/home/runner/.cargo/bin/cargo".into()),
            argv: vec!["/bin/echo".into(), "--hide".into(), "--".into()],
        };
        let parsed = Config::parse(config.to_args()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.mode, Mode::Namespaces);
        assert_eq!(parsed.landlock, LandlockReq::Required);
        assert_eq!(parsed.argv0, config.argv0);
        assert_eq!(parsed.argv, config.argv);
        assert_eq!(parsed.path_args, config.path_args);
        assert_eq!(parsed.hidden, config.hidden);
        assert!(!parsed.probe);
    }
}
