//! The keeper: a run ends with every process it started.
//!
//! `proc_jail` stops a run by killing its process group. A process that
//! starts its own session or group (`setsid`, as a test runner does for a
//! browser) leaves that group, and would outlive the run. The keeper is a
//! process of the run's that is outside the group, so stopping the group
//! does not stop it. Once the command has ended or been stopped, it ends
//! whatever else the run started.
//!
//! - Linux: the keeper is the command's parent and the parent of every
//!   process whose own parent ends (a child subreaper), so the run's
//!   processes are the keeper's descendants. When the command ends, it
//!   kills them, then the launcher, its parent, ends as the command did.
//!   When the launcher is killed, the keeper is told (SIGCHLD, as the
//!   launcher's death signal): it kills them, then
//!   removes the protected entries they created, so none is created after
//!   that. A seccomp filter keeps the run from signalling it or changing
//!   its limits.
//! - macOS: the sandbox lets a process signal only processes in the same
//!   sandbox, and `kill(-1)` reaches just those. The launcher runs the
//!   command and ends as it did; the keeper waits for the launcher to end,
//!   however it ends, then kills every process left in the sandbox. The
//!   sandbox lets the run signal the keeper too: a command that stops it
//!   on purpose can leave a process running, inside the sandbox.

use crate::launcher::{Config, SETUP_FAILED};
use std::ffi::OsString;
use std::process::ExitCode;

/// The argument, after the launcher's prefix, that starts the keeper.
pub(crate) const KEEP: &str = "--keep";

#[cfg(unix)]
use nix::sys::signal::Signal;

/// Ends this process as `signal` ended the command, so whoever waits for
/// it sees the same; `128 + signal` if the signal leaves it running.
#[cfg(unix)]
fn end_like(signal: Signal) -> ExitCode {
    use nix::sys::resource::{Resource, setrlimit};
    use nix::sys::signal::{SigSet, SigmaskHow, pthread_sigmask, raise};
    // The command may have dumped core; this process does not as well.
    let _ = setrlimit(Resource::RLIMIT_CORE, 0, 0);
    default_action(signal);
    let _ = pthread_sigmask(SigmaskHow::SIG_UNBLOCK, Some(&SigSet::from(signal)), None);
    let _ = raise(signal);
    ExitCode::from(128u8.wrapping_add(signal as u8))
}

/// Gives `signal` its default action here. Rust's runtime ignores
/// SIGPIPE, which would leave this process running when it raises it.
#[cfg(unix)]
#[allow(unsafe_code)]
fn default_action(signal: Signal) {
    use nix::sys::signal::SigHandler;
    // SAFETY: the default action runs no code in this process, so there
    // is no handler whose safety to uphold.
    let _ = unsafe { nix::sys::signal::signal(signal, SigHandler::SigDfl) };
}

/// Ends this process as `status` ended the command.
#[cfg(unix)]
fn end_as(status: std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal().map(Signal::try_from)) {
        (Some(code), _) => ExitCode::from(code as u8),
        (None, Some(Ok(signal))) => end_like(signal),
        _ => ExitCode::from(SETUP_FAILED),
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{keeper_main, launch};

#[cfg(target_os = "macos")]
pub(crate) use macos::{keeper_main, launch};

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn launch(config: &Config, _: Vec<OsString>) -> ExitCode {
    config.fail(format!("no sandbox on {}", std::env::consts::OS))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn keeper_main(_: Vec<OsString>) -> ExitCode {
    ExitCode::from(SETUP_FAILED)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use nix::sys::signal::{SigSet, SigmaskHow, pthread_sigmask};
    use nix::unistd::{Pid, getpid, getppid};
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    /// In the launcher, outside the sandbox: starts the keeper, which sets
    /// the sandbox up and runs the command, and ends as it does.
    pub(crate) fn launch(config: &Config, prefix: Vec<OsString>) -> ExitCode {
        // The run ends when guestpass does, however guestpass ends: this
        // process with it, then the keeper with this process.
        if let Err(e) = crate::linux::die_with_parent() {
            return config.fail(e);
        }
        let mut args = prefix;
        args.push(KEEP.into());
        args.push(getpid().to_string().into());
        args.extend(config.to_args());
        // Its own process group: stopping the run's group leaves it to
        // end the rest. The command joins this process's group, and has
        // this process's stdin, stdout and stderr.
        let keeper = Command::new("/proc/self/exe")
            .args(args)
            .process_group(0)
            .spawn();
        let mut keeper = match keeper {
            Ok(keeper) => keeper,
            Err(e) => return config.fail(format!("cannot start the run's keeper: {e}")),
        };
        let status = match keeper.wait() {
            Ok(status) => status,
            Err(e) => return config.fail(format!("cannot wait for the run's keeper: {e}")),
        };
        match signalled(config, status) {
            Some(signal) => match Signal::try_from(signal) {
                Ok(signal) => end_like(signal),
                // Real-time signals, which `nix` does not name.
                Err(_) => {
                    raise_raw(signal);
                    ExitCode::from(128u8.wrapping_add(signal as u8))
                }
            },
            None => end_as(status),
        }
    }

    /// Raises signal number `signal` here. Its default action is the one
    /// in place: Rust's runtime changes only SIGPIPE's.
    #[allow(unsafe_code)]
    fn raise_raw(signal: i32) {
        let _ = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
        // SAFETY: raising a signal touches no memory of this process's.
        let _ = unsafe { libc::raise(signal) };
    }

    /// The keeper cannot signal itself (its filter is the command's): when
    /// a signal ended the command, it writes the signal's number here and
    /// exits with 128 and that number.
    fn signal_file(config: &Config) -> std::path::PathBuf {
        config.status.with_file_name("signal")
    }

    /// The signal that ended the command, if one did. The command could
    /// write the file too, but to be taken it has to agree with how the
    /// keeper exited, and the command could have ended by that signal.
    fn signalled(config: &Config, keeper: std::process::ExitStatus) -> Option<i32> {
        let code = keeper.code()?;
        let said = crate::read_small(&signal_file(config))?;
        let signal = said.trim().parse::<i32>().ok()?;
        ((1..=libc::SIGRTMAX()).contains(&signal) && code == 128 + signal).then_some(signal)
    }

    /// Writes the signal that ended the command for the launcher, into a
    /// file that is new: one already there, or a link, is not written
    /// through.
    fn say_signalled(config: &Config, signal: i32) {
        use std::io::Write;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(signal_file(config))
            .and_then(|mut file| file.write_all(signal.to_string().as_bytes()));
    }

    /// The keeper (see the module). `args`: the launcher's process ID,
    /// then the launcher's configuration.
    pub(crate) fn keeper_main(args: Vec<OsString>) -> ExitCode {
        let mut args = args.into_iter();
        let launcher = args
            .next()
            .and_then(|a| a.to_str()?.parse::<i32>().ok())
            .map(Pid::from_raw);
        let config = match Config::parse(args.collect()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("guestpass sandbox: {e}");
                return ExitCode::from(SETUP_FAILED);
            }
        };
        let Some(launcher) = launcher else {
            return config.fail("the keeper was not given the launcher".into());
        };
        // The command joins the launcher's process group, which is the
        // run's when `proc_jail` started it.
        let group = match nix::unistd::getpgid(Some(launcher)) {
            Ok(group) => group,
            Err(e) => return config.fail(format!("cannot find the run's process group: {e}")),
        };
        // SIGCHLD says that the command, a process left to the keeper, or
        // the launcher (below) has ended. Blocked, it waits to be asked
        // for. Its default is to be ignored, so it is harmless unblocked.
        let chld = SigSet::from(Signal::SIGCHLD);
        if let Err(e) = pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&chld), None) {
            return config.fail(format!("cannot block signals: {e}"));
        }
        let me = getpid();
        let set_up = config.set_up(|| {
            // After the sandbox: entering a user namespace clears these.
            nix::sys::prctl::set_child_subreaper(true)
                .map_err(|e| format!("cannot keep the run's processes: {e}"))?;
            nix::sys::prctl::set_pdeathsig(Signal::SIGCHLD)
                .map_err(|e| format!("cannot watch the launcher: {e}"))?;
            if getppid() != launcher {
                return Err("guestpass ended before the command started".into());
            }
            crate::linux::protect_keeper(me)
        });
        if let Err(code) = set_up {
            return code;
        }
        // To remove, once the run is stopped, the protected entries it
        // created (see `guestpass-tools`' run).
        let protected = crate::ProtectedEntries::snapshot(&config.project);
        let (mut command, _inputs) = match config.command() {
            Ok(bound) => bound,
            Err(error) => return config.fail(error),
        };
        command.process_group(group.as_raw());
        // A child starts with its parent's signal mask: unblocked while it
        // starts, so the command starts with none blocked. A SIGCHLD sent
        // meanwhile is lost; what it would say is checked below.
        let _ = pthread_sigmask(SigmaskHow::SIG_UNBLOCK, Some(&chld), None);
        let spawned = command.spawn();
        let _ = pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&chld), None);
        let mut command = match spawned {
            Ok(child) => child,
            Err(e) => return config.cannot_run(&e),
        };

        loop {
            if getppid() != launcher {
                // Stopped: nobody waits for how it ended. guestpass
                // removes these too, perhaps before this; these are the
                // ones made until the run's processes were killed.
                crate::linux::stop_descendants();
                protected.remove_created();
                return ExitCode::from(SETUP_FAILED);
            }
            // The command ended? Its status is read in full, whatever
            // signal ended it.
            if let Ok(Some(status)) = command.try_wait() {
                use std::os::unix::process::ExitStatusExt;
                crate::linux::stop_descendants();
                return match (status.code(), status.signal()) {
                    (Some(code), _) => ExitCode::from(code as u8),
                    (None, Some(signal)) => {
                        say_signalled(&config, signal);
                        ExitCode::from(128u8.wrapping_add(signal as u8))
                    }
                    _ => ExitCode::from(SETUP_FAILED),
                };
            }
            // Processes left to the keeper that ended.
            crate::linux::collect_ended(command.id() as i32);
            let _ = chld.wait();
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::{Pid, getppid};
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    /// In the launcher, inside the sandbox: starts the keeper, runs the
    /// command and ends as it did.
    pub(crate) fn launch(config: &Config, prefix: Vec<OsString>) -> ExitCode {
        // `sandbox-exec` became this process: its parent is guestpass,
        // outside the sandbox.
        let guestpass = getppid();
        if !confined(guestpass) {
            return config.fail(
                "the sandbox does not keep signals inside it, so the run's processes could not be ended with it".into(),
            );
        }
        let (ended, launcher) = match std::io::pipe() {
            Ok(pipe) => pipe,
            Err(e) => return config.fail(format!("cannot start the run's keeper: {e}")),
        };
        // Closed by the system as this process exits, once how it ended is
        // recorded: closed any earlier, the keeper could kill it first, and
        // guestpass would see a kill instead of the command's exit code.
        // Not passed to the command, which it is closed for.
        std::mem::forget(launcher);
        let mut args = prefix;
        args.push(KEEP.into());
        args.push(guestpass.to_string().into());
        let program = match std::env::current_exe() {
            Ok(program) => program,
            Err(e) => return config.fail(format!("cannot start the run's keeper: {e}")),
        };
        // Its own process group: stopping the run's group leaves it to
        // end the rest. It reads until this process has ended. It keeps
        // the run's output open, so the run is over for guestpass only
        // once it has ended the rest.
        let keeper = Command::new(program)
            .args(args)
            .process_group(0)
            .stdin(ended)
            .spawn();
        let keeper = match keeper {
            Ok(keeper) => Pid::from_raw(keeper.id() as i32),
            Err(e) => return config.fail(format!("cannot start the run's keeper: {e}")),
        };
        let (mut command, _inputs) = match config.command() {
            Ok(bound) => bound,
            Err(error) => return config.fail(error),
        };
        let status = match command.spawn().and_then(|mut child| child.wait()) {
            Ok(status) => status,
            Err(e) => return config.cannot_run(&e),
        };
        // The keeper ended or was stopped before the command ended: this
        // process ends the rest, and itself with them.
        let waiting = waitpid(keeper, Some(WaitPidFlag::WNOHANG | WaitPidFlag::WUNTRACED));
        if waiting != Ok(WaitStatus::StillAlive) {
            kill_sandbox();
        }
        end_as(status)
    }

    /// The keeper (see the module). `args`: guestpass's process ID.
    pub(crate) fn keeper_main(args: Vec<OsString>) -> ExitCode {
        let Some(guestpass) = args
            .first()
            .and_then(|a| a.to_str()?.parse::<i32>().ok())
            .map(Pid::from_raw)
        else {
            return ExitCode::from(SETUP_FAILED);
        };
        // Checked now, while guestpass is surely running: it may have
        // ended by the time the run has.
        let confined = confined(guestpass);
        // Ends when the launcher has ended, however it ended.
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        if confined {
            kill_sandbox();
        }
        ExitCode::SUCCESS
    }

    /// Whether the sandbox keeps signals inside it: guestpass, outside
    /// it, cannot be signalled. Only then does `kill(-1)` reach just the
    /// run's processes.
    fn confined(guestpass: Pid) -> bool {
        kill(guestpass, None) == Err(Errno::EPERM)
    }

    /// Kills every process in this sandbox, this one too. Only once
    /// [`confined`].
    fn kill_sandbox() {
        let _ = kill(Pid::from_raw(-1), Signal::SIGKILL);
    }
}
