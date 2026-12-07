//! Linux isolation, applied by the launcher to itself before it execs the
//! command (spec §9.4). Children inherit all of it.
//!
//! - Namespaces mode: a new user, network and mount namespace. The network
//!   namespace has only a loopback interface. Secret files and directories
//!   are covered with empty read-only mounts (they appear empty; on macOS
//!   they appear absent), in the project and in the home folders a run
//!   may read, and [`PROJECT_READ_ONLY`] entries are remounted read-only.
//! - Both modes: Landlock limits reads to everything outside the home
//!   directory plus the project, runtimes and caches, and writes to the
//!   project, caches and temporary directories. seccomp blocks `io_uring`,
//!   `ptrace`, and sockets other than the allowed families.

use crate::Network;
use crate::deny::{
    self, HOME_CACHE_PROGRAMS, HOME_CACHES, HOME_RUNTIMES, HOME_SECRETS, PROJECT_READ_ONLY,
};
use crate::launcher::{Config, LandlockReq, Mode};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(crate) fn apply(config: &Config) -> Result<String, String> {
    if config.mode == Mode::Namespaces {
        enter_namespaces(config)?;
    }
    let landlock = match config.landlock {
        LandlockReq::Off => false,
        req => {
            let enforced = restrict_files(config)?;
            if req == LandlockReq::Required && !enforced {
                return Err("Landlock is not enforced by this kernel".into());
            }
            enforced
        }
    };
    restrict_syscalls(config)?;
    if config.probe && config.mode == Mode::Namespaces && config.network == Network::Offline {
        check_loopback()?;
    }
    Ok(format!(
        "{} landlock={}",
        match config.mode {
            Mode::Namespaces => "namespaces",
            _ => "seccomp",
        },
        if landlock { "enforced" } else { "off" }
    ))
}

fn enter_namespaces(config: &Config) -> Result<(), String> {
    use nix::sched::{CloneFlags, unshare};
    let uid = nix::unistd::getuid();
    let gid = nix::unistd::getgid();
    let mut flags = CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS;
    if config.network == Network::Offline {
        flags |= CloneFlags::CLONE_NEWNET;
    }
    unshare(flags).map_err(|e| format!("cannot create namespaces: {e}"))?;
    map_ids(uid, gid)?;
    if config.network == Network::Offline {
        loopback_up()?;
    }
    // This process stands in the folder the command will run in. The
    // mounts made next cover folders by path, and a working directory
    // entered before them still names what is underneath, where nothing
    // is covered: it is entered again, by path, once they are made.
    let cwd = std::env::current_dir().map_err(|e| format!("working directory: {e}"))?;
    hide_secrets(config)?;
    std::env::set_current_dir(&cwd)
        .map_err(|e| format!("cannot enter {} again: {e}", cwd.display()))?;
    // The command could unmount the covers, since this namespace owns them.
    // Moving into a nested user and mount namespace locks them.
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS)
        .map_err(|e| format!("cannot lock mounts: {e}"))?;
    map_ids(uid, gid)
}

/// Maps the user to itself in a new user namespace, so file ownership and
/// `id` look unchanged to the command.
fn map_ids(uid: nix::unistd::Uid, gid: nix::unistd::Gid) -> Result<(), String> {
    let write =
        |file: &str, data: String| std::fs::write(file, data).map_err(|e| format!("{file}: {e}"));
    write("/proc/self/setgroups", "deny".into())?;
    write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
    write("/proc/self/gid_map", format!("{gid} {gid} 1"))
}

fn hide_secrets(config: &Config) -> Result<(), String> {
    use nix::mount::{MsFlags, mount};
    let none: Option<&str> = None;
    mount(none, "/", none, MsFlags::MS_REC | MsFlags::MS_PRIVATE, none)
        .map_err(|e| format!("cannot make mounts private: {e}"))?;

    // The folders on the way to what a protected entry links to stay where
    // they are: a folder that is a mount point cannot be moved or removed.
    // Made first, so that what is mounted inside them later stays on top.
    let reach = deny::protected_reach(&config.project, &config.home)?;
    for dir in &reach.pinned {
        mount(
            Some(dir),
            dir,
            none,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            none,
        )
        .map_err(|e| format!("cannot keep {} in place: {e}", dir.display()))?;
    }

    let mut secrets = deny::scan(&config.project)?;
    // What stays where it is for the sake of these: all but what the scan
    // found inside dependency folders.
    let mut anchored = deny::outside_dependencies(&config.project, &secrets);
    let scanned = secrets.len();
    secrets.extend(config.hidden.iter().cloned());
    for entry in HOME_SECRETS {
        let path = config.home.join(entry);
        if path.symlink_metadata().is_ok() {
            secrets.push(path);
        }
    }
    // Secret names directly in the home directory (`~/.netrc`, ...).
    // Deeper ones are unreadable through Landlock's home allowlist, except
    // in the folders that list allows, which are searched below.
    if let Ok(entries) = std::fs::read_dir(&config.home) {
        for entry in entries.flatten() {
            if deny::is_secret_name(&entry.file_name().to_string_lossy()) {
                secrets.push(entry.path());
            }
        }
    }

    // Secret names inside the home folders a run may read. Landlock allows
    // each of those folders whole, so each is searched, and what is found
    // is covered like the project's secrets. A folder that cannot be
    // searched whole is kept from the run: it appears empty.
    //
    // So is one that is itself under a secret's name, as a cache that is a
    // link into such a folder would be: what has that name is hidden with
    // all that is in it, wherever it is under the home folder.
    let mut unsearched = Vec::new();
    let real_home = config.home.canonicalize();
    for root in deny::home_roots(&config.home) {
        let named = real_home
            .as_ref()
            .ok()
            .and_then(|home| root.strip_prefix(home).ok())
            .is_some_and(|inside| {
                inside
                    .components()
                    .any(|part| deny::is_secret_name(&part.as_os_str().to_string_lossy()))
            });
        match deny::home_root_secrets(&root, deny::MAX_HOME_ROOT_ENTRIES) {
            Some(found) if !named => secrets.extend(found),
            _ => unsearched.push((root, named)),
        }
    }

    // The folders above what is hidden stay where they are: a run that
    // moved one to a temporary folder would find its secrets uncovered
    // there in a later run. A folder that is a mount point cannot be
    // moved or removed; what is in it is as writable as before. Made
    // before the covers, so that those stay on top.
    //
    // Such a folder becomes a mount of its own, so a rename or a hard link
    // between it and the rest of the project is refused as one across
    // file systems, which tools answer by copying.
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let project = real(&config.project);
    let elsewhere = deny::writable_outside_project(&config.home);
    let mut writable = elsewhere.clone();
    writable.push(project.clone());
    let confined = deny::inside_any(&writable);
    // Without Landlock a run writes wherever this user may, so that is
    // what is asked of each folder.
    let anywhere =
        |parent: &Path| nix::unistd::access(parent, nix::unistd::AccessFlags::W_OK).is_ok();
    let may_write: &dyn Fn(&Path) -> bool = match config.landlock {
        LandlockReq::Off => &anywhere,
        _ => &confined,
    };
    anchored.extend(secrets[scanned..].iter().cloned());
    // A folder hidden whole is kept from being moved with what is above
    // it, like any other.
    anchored.extend(unsearched.iter().map(|(root, _)| root.clone()));
    let mut kept = deny::folders_to_keep(&anchored, may_write);
    // A project that is itself somewhere a run may write outside it, a
    // temporary folder or a cache, could be moved whole: it is kept, with
    // what is above it there.
    let elsewhere_only = deny::inside_any(&elsewhere);
    let outside: &dyn Fn(&Path) -> bool = match config.landlock {
        LandlockReq::Off => &anywhere,
        _ => &elsewhere_only,
    };
    kept.extend(deny::folders_to_keep(&[project.join("it")], outside));
    kept.sort();
    kept.dedup();
    for dir in kept {
        if dir.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
            mount(
                Some(&dir),
                &dir,
                none,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                none,
            )
            .map_err(|e| format!("cannot keep {} in place: {e}", dir.display()))?;
        }
    }

    // Covers are empty rather than unreadable: tools such as Vite treat an
    // unreadable `.env` as a fatal error but an empty one as no settings,
    // which matches macOS, where the file appears absent.
    let empty_file = config.tmp.join(".guestpass-hidden");
    std::fs::write(&empty_file, b"").map_err(|e| e.to_string())?;
    for path in secrets {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue; // dangling symlink: nothing to read
        };
        let result = if meta.is_dir() {
            mount(
                Some("tmpfs"),
                &path,
                Some("tmpfs"),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                Some("size=4k,mode=555"),
            )
        } else {
            bind_read_only(&empty_file, &path)
        };
        result.map_err(|e| format!("cannot hide {}: {e}", path.display()))?;
    }
    for (root, named) in unsearched {
        mount(
            Some("tmpfs"),
            &root,
            Some("tmpfs"),
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("size=4k,mode=555"),
        )
        .map_err(|e| format!("cannot keep {} from the command: {e}", root.display()))?;
        // On the command's own stderr: whoever reads its output sees why
        // a runtime or a cache was not there.
        eprintln!(
            "guestpass: {} {}, so this command runs without it",
            root.display(),
            match named {
                true => "is under a secret's name",
                false => "could not be searched for secret files",
            }
        );
    }
    for entry in PROJECT_READ_ONLY {
        let path = config.project.join(entry);
        if path.exists() {
            bind_read_only(&path, &path)
                .map_err(|e| format!("cannot protect {}: {e}", path.display()))?;
        }
    }
    // What a link at or inside one of those entries leads to: writable
    // under its own path otherwise.
    for real in &reach.linked {
        if real.exists() {
            bind_read_only(real, real)
                .map_err(|e| format!("cannot protect {}: {e}", real.display()))?;
        }
    }
    // guestpass's own installation. Without Landlock the home directory is
    // writable, so this mount is what keeps it unchanged.
    for path in deny::install_read_only(&config.home, &config.project) {
        if path.exists() {
            bind_read_only(&path, &path)
                .map_err(|e| format!("cannot protect {}: {e}", path.display()))?;
        }
    }
    // Programs kept in a cache: the owner runs them later. The folders
    // between the cache and the program are kept in place first, as above.
    for dir in deny::cache_program_pins(&config.home) {
        if dir.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
            mount(
                Some(&dir),
                &dir,
                none,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                none,
            )
            .map_err(|e| format!("cannot keep {} in place: {e}", dir.display()))?;
        }
    }
    for entry in HOME_CACHE_PROGRAMS {
        let path = config.home.join(entry);
        if path.exists() {
            bind_read_only(&path, &path)
                .map_err(|e| format!("cannot protect {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

fn bind_read_only(source: &Path, target: &Path) -> nix::Result<()> {
    use nix::mount::{MsFlags, mount};
    let none: Option<&str> = None;
    mount(
        Some(source),
        target,
        none,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        none,
    )?;
    mount(
        none,
        target,
        none,
        MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | MsFlags::MS_NOSUID,
        none,
    )
}

/// Brings up `lo` in the new network namespace, where it starts down.
#[allow(unsafe_code)]
fn loopback_up() -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let err = |what: &str| {
        format!(
            "cannot bring up loopback ({what}): {}",
            std::io::Error::last_os_error()
        )
    };
    // SAFETY: plain syscalls on a socket this function owns, with an
    // `ifreq` that is zero-initialised and NUL-terminated.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(err("socket"));
        }
        let sock = OwnedFd::from_raw_fd(fd);
        let mut req: libc::ifreq = std::mem::zeroed();
        for (dst, src) in req.ifr_name.iter_mut().zip(b"lo\0") {
            *dst = *src as libc::c_char;
        }
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut req) < 0 {
            return Err(err("get flags"));
        }
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &req) < 0 {
            return Err(err("set flags"));
        }
    }
    Ok(())
}

fn check_loopback() -> Result<(), String> {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("loopback: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    std::net::TcpStream::connect(addr).map_err(|e| format!("loopback: {e}"))?;
    Ok(())
}

/// Applies the Landlock ruleset. Returns whether the kernel enforced it.
fn restrict_files(config: &Config) -> Result<bool, String> {
    use landlock::{
        ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus,
    };
    let abi = ABI::V5;
    let read = AccessFs::from_read(abi);
    let write = AccessFs::from_write(abi);
    let err = |e: &dyn std::fmt::Display| format!("Landlock: {e}");

    let mut rules: Vec<(PathBuf, landlock::BitFlags<AccessFs>)> = Vec::new();
    // Directory listings are allowed everywhere; file contents are not.
    rules.push(("/".into(), AccessFs::ReadDir.into()));
    for path in readable_outside_home(&config.home)? {
        rules.push((path, read));
    }
    for entry in HOME_RUNTIMES.iter().chain(HOME_CACHES) {
        rules.push((config.home.join(entry), read));
    }
    rules.push((config.project.clone(), read));
    for path in [
        config.project.as_path(),
        config.tmp.as_path(),
        Path::new("/tmp"),
        Path::new("/var/tmp"),
        Path::new("/dev"),
        Path::new("/proc"),
    ] {
        rules.push((path.to_path_buf(), write));
    }
    for entry in HOME_CACHES {
        rules.push((config.home.join(entry), write));
    }

    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| err(&e))?
        .create()
        .map_err(|e| err(&e))?;
    for (path, access) in rules {
        // Paths that do not exist (an absent cache, say) are skipped.
        if let Ok(fd) = PathFd::new(&path) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| err(&e))?;
        }
    }
    let status = ruleset.restrict_self().map_err(|e| err(&e))?;
    Ok(status.ruleset != RulesetStatus::NotEnforced)
}

/// Every path outside `home`, as the siblings along the way down to it
/// (Landlock can only grant, so "all but home" is spelled out).
fn readable_outside_home(home: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut dir = PathBuf::from("/");
    for component in home
        .strip_prefix("/")
        .map_err(|e| e.to_string())?
        .components()
    {
        let next = dir.join(component);
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries.flatten() {
            if entry.path() != next {
                out.push(entry.path());
            }
        }
        dir = next;
    }
    Ok(out)
}

fn restrict_syscalls(config: &Config) -> Result<(), String> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };
    let err = |e: &dyn std::fmt::Display| format!("seccomp: {e}");
    let arch = match std::env::consts::ARCH {
        "x86_64" => TargetArch::x86_64,
        "aarch64" => TargetArch::aarch64,
        other => return Err(format!("seccomp: unsupported architecture {other}")),
    };

    // Socket families a run may create. Unix sockets are excluded so that
    // agents and daemons listening on the filesystem (ssh-agent, D-Bus,
    // Docker) are out of reach; `socketpair` still works for pipes.
    let mut families = vec![libc::AF_NETLINK];
    if config.network == Network::Online || config.mode == Mode::Namespaces {
        // Online, or offline inside a namespace with only loopback.
        families.extend([libc::AF_INET, libc::AF_INET6]);
    }
    let not_allowed = families
        .iter()
        .map(|&f| SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, f as u64))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| err(&e))?;

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(
        libc::SYS_socket,
        vec![SeccompRule::new(not_allowed).map_err(|e| err(&e))?],
    );
    for syscall in [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
    ] {
        rules.insert(syscall, vec![]);
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|e| err(&e))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| err(&e))?;
    seccompiler::apply_filter(&program).map_err(|e| err(&e))
}

/// The bot's agent's filter (spec §10.4), applied before it runs: no new
/// user namespaces (the kernel surface that unprivileged users can reach
/// through them), no tracing or reading other processes, no io_uring,
/// kernel keyrings, BPF or perf events. `clone3` reports ENOSYS, so libc
/// falls back to `clone`, whose flags the filter can see.
pub fn restrict_agent() -> Result<(), String> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };
    let err = |e: &dyn std::fmt::Display| format!("seccomp: {e}");
    let arch = match std::env::consts::ARCH {
        "x86_64" => TargetArch::x86_64,
        "aarch64" => TargetArch::aarch64,
        other => return Err(format!("seccomp: unsupported architecture {other}")),
    };
    let apply = |rules: BTreeMap<i64, Vec<SeccompRule>>, errno: i32| -> Result<(), String> {
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(errno as u32),
            arch,
        )
        .map_err(|e| err(&e))?;
        let program: BpfProgram = filter
            .try_into()
            .map_err(|e: seccompiler::BackendError| err(&e))?;
        seccompiler::apply_filter(&program).map_err(|e| err(&e))
    };
    let new_user = || {
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(libc::CLONE_NEWUSER as u64),
            libc::CLONE_NEWUSER as u64,
        )
        .and_then(|c| SeccompRule::new(vec![c]))
        .map_err(|e| err(&e))
    };
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(libc::SYS_unshare, vec![new_user()?]);
    rules.insert(libc::SYS_clone, vec![new_user()?]);
    for syscall in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
    ] {
        rules.insert(syscall, vec![]);
    }
    apply(rules, libc::EPERM)?;
    apply(BTreeMap::from([(libc::SYS_clone3, vec![])]), libc::ENOSYS)
}

/// The run is killed when guestpass is, however guestpass ends, so it
/// cannot outlive the session with nothing enforcing its time limit. The
/// signal is kept across `exec`.
pub(crate) fn die_with_parent() -> Result<(), String> {
    use nix::sys::signal::Signal;
    // If guestpass ended in the moment before this, the run is not tied to
    // it; guestpass running as PID 1 (in a container) rules out checking
    // the parent here.
    nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)
        .map_err(|e| format!("cannot tie the run to guestpass: {e}"))
}

/// Keeps the run from signalling its keeper (`keeper`, this process),
/// which ends the run's processes once the command has ended: not by its
/// process ID, its process group, `kill(-1)`, a process ID file
/// descriptor, or a signal sent for I/O. Nor can a process join the
/// keeper's group or change its limits. Ptrace is refused already
/// ([`restrict_syscalls`]).
pub(crate) fn protect_keeper(keeper: nix::unistd::Pid) -> Result<(), String> {
    use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};
    let err = |e: &dyn std::fmt::Display| format!("seccomp: {e}");
    let pid = keeper.as_raw();
    // Argument `arg`, as a 32-bit value, is `value`.
    let is = |arg: u8, value: i32| {
        SeccompCondition::new(
            arg,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            value as u32 as u64,
        )
        .and_then(|c| SeccompRule::new(vec![c]))
        .map_err(|e| err(&e))
    };
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(libc::SYS_kill, vec![is(0, pid)?, is(0, -pid)?, is(0, -1)?]);
    rules.insert(libc::SYS_tkill, vec![is(0, pid)?]);
    rules.insert(libc::SYS_tgkill, vec![is(0, pid)?, is(1, pid)?]);
    rules.insert(libc::SYS_rt_sigqueueinfo, vec![is(0, pid)?]);
    rules.insert(libc::SYS_rt_tgsigqueueinfo, vec![is(0, pid)?, is(1, pid)?]);
    rules.insert(libc::SYS_setpgid, vec![is(1, pid)?]);
    // Its limits: with no file descriptors, it could not read `/proc`.
    rules.insert(libc::SYS_prlimit64, vec![is(0, pid)?]);
    // A file's owner can be sent any signal on I/O, SIGKILL included.
    // `F_SETSIG` (10 on Linux; these are not in `libc`).
    const F_SETSIG: i32 = 10;
    // And a file's owner is sent SIGIO, which ends a process by default:
    // the keeper cannot be made one.
    const F_SETOWN: i32 = 8;
    const F_SETOWN_EX: i32 = 15;
    let owner = |value: i32| {
        [
            SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                F_SETOWN as u64,
            ),
            SeccompCondition::new(
                2,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                value as u32 as u64,
            ),
        ]
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .and_then(SeccompRule::new)
        .map_err(|e| err(&e))
    };
    rules.insert(
        libc::SYS_fcntl,
        vec![
            is(1, F_SETSIG)?,
            is(1, F_SETOWN_EX)?,
            owner(pid)?,
            owner(-pid)?,
        ],
    );
    // The same, set by `ioctl`, whose argument a filter cannot read.
    const FIOSETOWN: i32 = 0x8901;
    const SIOCSPGRP: i32 = 0x8902;
    rules.insert(libc::SYS_ioctl, vec![is(1, FIOSETOWN)?, is(1, SIOCSPGRP)?]);
    install(rules, libc::EPERM)?;
    // Reported as missing, so programs that use them fall back to the
    // calls above.
    install(
        BTreeMap::from([
            (libc::SYS_pidfd_open, vec![]),
            (libc::SYS_pidfd_send_signal, vec![]),
        ]),
        libc::ENOSYS,
    )
}

/// Applies a filter that fails the calls `rules` match with `errno`.
fn install(rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>>, errno: i32) -> Result<(), String> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
    let err = |e: &dyn std::fmt::Display| format!("seccomp: {e}");
    let arch = match std::env::consts::ARCH {
        "x86_64" => TargetArch::x86_64,
        "aarch64" => TargetArch::aarch64,
        other => return Err(format!("seccomp: unsupported architecture {other}")),
    };
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(errno as u32),
        arch,
    )
    .map_err(|e| err(&e))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| err(&e))?;
    seccompiler::apply_filter(&program).map_err(|e| err(&e))
}

/// How long the keeper keeps ending the run's processes. A killed process
/// ends at once unless it is waiting in the kernel; this bounds that.
const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Kills every process the run started until none is left. This process
/// is a child subreaper, so each is its descendant.
///
/// Each pass signals the whole tree, each parent before its children. A
/// process's ID can be taken by another process only once it has been
/// collected: by its parent, which has been sent SIGKILL first and so
/// does not run again to collect it, or, once its parent is gone, only
/// here. A process forked while its parent was being killed is found on
/// the next pass.
pub(crate) fn stop_descendants() {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, kill};
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::{Pid, getpid};
    let me = getpid().as_raw();
    let deadline = std::time::Instant::now() + STOP_WAIT;
    loop {
        let tree = descendants(me).unwrap_or_default();
        let in_tree: std::collections::HashSet<i32> =
            tree.iter().map(|(pid, _)| *pid).chain([me]).collect();
        for (pid, started) in tree {
            // Still the process found, and still in the run: its parent
            // may have collected it since, and its ID been taken.
            let now = std::fs::read(format!("/proc/{pid}/stat"))
                .ok()
                .as_deref()
                .and_then(parse_stat);
            if now.is_some_and(|now| now.started == started && in_tree.contains(&now.parent)) {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
        }
        // None left to wait for means none left at all. Another error
        // (a status `nix` cannot read, for one ended by a real-time
        // signal) still collected that process.
        let mut collected = 0;
        loop {
            match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => break,
                Err(Errno::ECHILD) => return,
                _ if collected > 100_000 => break,
                _ => collected += 1,
            }
        }
        if std::time::Instant::now() >= deadline {
            eprintln!("guestpass sandbox: a process the command started could not be stopped");
            return;
        }
        if collected == 0 {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

/// Collects this process's children that have ended, except `command`,
/// whose status the keeper reads itself.
pub(crate) fn collect_ended(command: i32) {
    use nix::sys::wait::{WaitPidFlag, waitpid};
    use nix::unistd::{Pid, getpid};
    let me = getpid().as_raw();
    for (pid, stat) in processes().unwrap_or_default() {
        if pid != command && stat.parent == me && stat.state == b'Z' {
            let _ = waitpid(Pid::from_raw(pid), Some(WaitPidFlag::WNOHANG));
        }
    }
}

/// The descendants of `root`, each parent before its children, with
/// when each started. `None` if `/proc` could not be listed: the next
/// pass tries again.
fn descendants(root: i32) -> Option<Vec<(i32, u64)>> {
    let mut children: std::collections::HashMap<i32, Vec<(i32, u64)>> = Default::default();
    for (pid, stat) in processes()? {
        children
            .entry(stat.parent)
            .or_default()
            .push((pid, stat.started));
    }
    let mut found = Vec::new();
    let mut next = std::collections::VecDeque::from([root]);
    while let Some(pid) = next.pop_front() {
        for &(child, started) in children.get(&pid).into_iter().flatten() {
            found.push((child, started));
            next.push_back(child);
        }
    }
    Some(found)
}

/// What `/proc/<pid>/stat` says of a process.
struct Stat {
    state: u8,
    parent: i32,
    /// When it started, in clock ticks since boot: a process that took a
    /// freed ID has a later one.
    started: u64,
}

/// Every process in `/proc`.
fn processes() -> Option<Vec<(i32, Stat)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").ok()? {
        let entry = entry.ok()?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        // Read as bytes: a process can give itself a name that is not
        // UTF-8.
        if let Some(stat) = std::fs::read(entry.path().join("stat"))
            .ok()
            .as_deref()
            .and_then(parse_stat)
        {
            found.push((pid, stat));
        }
    }
    Some(found)
}

/// A `/proc/<pid>/stat` line: `pid (name) state ppid ...`, where the name
/// may hold spaces, parentheses, and any byte.
fn parse_stat(stat: &[u8]) -> Option<Stat> {
    let end = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&stat[end + 1..]).ok()?;
    let mut fields = rest.split_whitespace();
    let state = *fields.next()?.as_bytes().first()?;
    let parent = fields.next()?.parse().ok()?;
    // Field 22 of the line; 3 and 4 were the state and parent.
    let started = fields.nth(17)?.parse().ok()?;
    Some(Stat {
        state,
        parent,
        started,
    })
}

#[cfg(test)]
mod keeper_tests {
    use super::*;

    #[test]
    fn the_parent_is_read_past_any_name() {
        let parent = |stat: &[u8]| parse_stat(stat).map(|s| (s.state, s.parent, s.started));
        let rest = b" 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 4321 0 0";
        let line = |head: &[u8]| [head, &rest[..]].concat();
        assert_eq!(parent(&line(b"42 (a) b) c) S 7 42")), Some((b'S', 7, 4321)));
        assert_eq!(parent(&line(b"5 (\xff\xfe) Z 9 5")), Some((b'Z', 9, 4321)));
        assert_eq!(parent(b"1 (init) S 0 1 1"), None);
        assert_eq!(parent(b"garbage"), None);
    }
}
