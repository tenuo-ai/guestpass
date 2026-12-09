//! The `run` tool end to end: real binaries, `proc_jail`, and the sandbox
//! this machine supports.
#![allow(clippy::unwrap_used)]

use guestpass_manifest::{Network, Target};
use guestpass_sandbox::{Launcher, probe};
use guestpass_tools::{RunContext, RunError, run, run_env};
use sha2::Digest;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Fixture {
    _dir: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
}

fn launcher() -> Launcher {
    Launcher {
        program: env!("CARGO_BIN_EXE_guestpass-tools-test-launcher").into(),
        prefix: vec![],
    }
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let home = dir.path().canonicalize().unwrap().join("home");
    let project = home.join("app");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "PRIVATE KEY").unwrap();
    std::fs::create_dir_all(project.join("tools")).unwrap();
    std::fs::create_dir_all(project.join("sub")).unwrap();
    std::fs::write(project.join(".env"), "TOKEN=dotenv-secret").unwrap();
    Fixture {
        _dir: dir,
        home,
        project,
    }
}

impl Fixture {
    /// Writes an executable shell script into the project.
    fn script(&self, rel: &str, body: &str) -> String {
        let path = self.project.join(rel);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        hash(&path)
    }

    fn ctx(&self) -> RunContext {
        let parent = [
            ("PATH", "/usr/bin:/bin"),
            ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into_iter()
        .chain([("HOME".to_string(), self.home.to_string_lossy().into_owned())]);
        RunContext {
            project_root: self.project.clone(),
            home: self.home.clone(),
            isolation: probe(&launcher()).unwrap(),
            launcher: launcher(),
            env: run_env(parent),
            max_output: 64 * 1024,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }
    }
}

fn hash(path: &Path) -> String {
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(std::fs::read(path).unwrap()))
}

fn item(argv: &[&str], sha: &str, cwd: &str, timeout_s: u32) -> Target {
    Target::Run {
        argv: argv.iter().map(|s| s.to_string()).collect(),
        params: Default::default(),
        host_grants: None,
        binary_sha256: sha.into(),
        cwd: cwd.into(),
        timeout_s,
        network: Network::Offline,
        env: Default::default(),
    }
}

#[tokio::test]
async fn runs_the_exact_item_with_a_reduced_environment() {
    let fx = fixture();
    let sha = fx.script(
        "tools/report.sh",
        r#"echo "args=$*"; echo "cwd=$(pwd)"; echo "aws=${AWS_SECRET_ACCESS_KEY:-unset}"; echo "tmp=$TMPDIR""#,
    );
    let out = run(
        &item(&["tools/report.sh", "--name", "x"], &sha, "sub", 10),
        &fx.ctx(),
    )
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.exit_code, Some(0), "{stdout}");
    assert!(stdout.contains("args=--name x"), "{stdout}");
    assert!(
        stdout.contains(&format!("cwd={}", fx.project.join("sub").display())),
        "{stdout}"
    );
    assert!(stdout.contains("aws=unset"), "{stdout}");
    assert!(
        stdout.contains("tmp=") && stdout.contains("guestpass-run-"),
        "{stdout}"
    );
}

#[tokio::test]
async fn the_command_is_sandboxed() {
    let fx = fixture();
    let ctx = fx.ctx();
    let sha = fx.script(
        "tools/peek.sh",
        r#"cat "$HOME/.ssh/id_ed25519" 2>/dev/null; cat .env 2>/dev/null; echo done"#,
    );
    let out = run(&item(&["tools/peek.sh"], &sha, "", 10), &ctx)
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("done"), "{stdout}");
    if ctx.isolation.protects_home_secrets() {
        assert!(!stdout.contains("PRIVATE KEY"), "{stdout}");
    }
    if ctx.isolation.protects_project_secrets() {
        assert!(!stdout.contains("dotenv-secret"), "{stdout}");
    }
}

/// A command that runs in a subfolder reads what is there by relative
/// paths. A secret beside it is as hidden as by its full path.
#[tokio::test]
async fn a_secret_beside_the_working_directory_is_hidden_too() {
    let fx = fixture();
    let ctx = fx.ctx();
    std::fs::write(fx.project.join("sub/.env.local"), "TOKEN=beside-secret").unwrap();
    std::fs::write(fx.project.join("sub/notes.txt"), "ordinary").unwrap();
    let sha = fx.script(
        "tools/beside.sh",
        r#"cat .env.local 2>/dev/null; cat ../.env 2>/dev/null; cat notes.txt; echo done"#,
    );
    let out = run(&item(&["tools/beside.sh"], &sha, "sub", 10), &ctx)
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("ordinary") && stdout.contains("done"),
        "{stdout}"
    );
    if ctx.isolation.protects_project_secrets() {
        assert!(!stdout.contains("beside-secret"), "{stdout}");
        assert!(!stdout.contains("dotenv-secret"), "{stdout}");
    }
}

#[tokio::test]
async fn a_changed_binary_is_refused_and_not_run() {
    let fx = fixture();
    let sha = fx.script("tools/build.sh", "echo approved");
    fx.script("tools/build.sh", "touch replaced-ran");
    let err = run(&item(&["tools/build.sh"], &sha, "", 10), &fx.ctx())
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::BinaryChanged { .. }), "{err}");
    assert!(!fx.project.join("replaced-ran").exists());
}

/// A project whose `node_modules` is a link, inside the project or out:
/// what a command adds behind it could not be told apart afterwards, so
/// the command is not run.
#[tokio::test]
async fn a_command_is_not_run_in_a_project_whose_node_modules_is_a_link() {
    for inside in [true, false] {
        let f = fixture();
        let sha = f.script("tools/mark.sh", "touch ran.txt");
        let target = if inside {
            f.project.join("deps")
        } else {
            f.home.join("shared-modules")
        };
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, f.project.join("node_modules")).unwrap();
        let error = run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
            .await
            .unwrap_err();
        assert!(
            matches!(&error, RunError::BehindLink(link) if link == "node_modules"),
            "{error}"
        );
        assert!(!f.project.join("ran.txt").exists());
    }
}

/// What a command may not change is protected by path. A second name, or
/// a link that leads nowhere yet, would be a way to it, so no command runs.
#[tokio::test]
async fn a_command_is_not_run_while_a_protected_file_can_be_reached_another_way() {
    let f = fixture();
    let sha = f.script("tools/mark.sh", "touch ran.txt");
    std::fs::create_dir_all(f.project.join(".claude")).unwrap();
    std::fs::write(f.project.join(".claude/settings.json"), "{}").unwrap();
    std::fs::hard_link(
        f.project.join(".claude/settings.json"),
        f.project.join("notes.json"),
    )
    .unwrap();
    let error = run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(".claude/settings.json has a second name"),
        "{error}"
    );
    std::fs::remove_file(f.project.join("notes.json")).unwrap();

    std::os::unix::fs::symlink("../later.json", f.project.join(".claude/hooks.json")).unwrap();
    let error = run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, RunError::BehindLink(link) if link == ".claude/hooks.json"),
        "{error}"
    );
    assert!(!f.project.join("ran.txt").exists());
}

/// Secret files are hidden from commands by name and path. One that has a
/// second name could be read under it, so no command runs until it has one.
#[tokio::test]
async fn a_command_is_not_run_while_a_secret_file_has_a_second_name() {
    let f = fixture();
    let sha = f.script("tools/mark.sh", "touch ran.txt");
    std::fs::write(f.project.join(".env"), "TOKEN=abc").unwrap();
    std::fs::hard_link(f.project.join(".env"), f.project.join("notes.txt")).unwrap();
    let error = run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains(".env has a second name"),
        "{error}"
    );
    assert!(!f.project.join("ran.txt").exists());

    std::fs::remove_file(f.project.join("notes.txt")).unwrap();
    run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
        .await
        .unwrap();
    assert!(f.project.join("ran.txt").exists());
}

/// A secret's name that is a link to an ordinary file: the file could be
/// read by its own path, so no command runs while the link is there.
#[tokio::test]
async fn a_command_is_not_run_while_a_secret_name_links_to_an_ordinary_file() {
    let f = fixture();
    let sha = f.script("tools/mark.sh", "touch ran.txt");
    std::fs::create_dir_all(f.project.join("storage")).unwrap();
    std::fs::write(f.project.join("storage/payload"), "TOKEN=abc").unwrap();
    std::os::unix::fs::symlink("storage/payload", f.project.join("prod.env")).unwrap();
    let error = run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("prod.env has a secret's name but is a link to storage/payload"),
        "{error}"
    );
    assert!(!f.project.join("ran.txt").exists());

    std::fs::remove_file(f.project.join("prod.env")).unwrap();
    run(&item(&["tools/mark.sh"], &sha, ".", 10), &f.ctx())
        .await
        .unwrap();
    assert!(f.project.join("ran.txt").exists());
}

#[test]
fn a_command_line_with_a_nul_character_is_not_offered() {
    let fx = fixture();
    fx.script("tools/build.sh", "echo ok");
    let pin = |argv: &[&str]| {
        guestpass_tools::pin_run(
            argv.iter().map(|a| a.to_string()).collect(),
            &fx.project,
            None,
            10,
            guestpass_manifest::Network::Offline,
            Default::default(),
        )
    };
    assert!(pin(&["tools/build.sh", "--flag"]).is_ok());
    assert!(matches!(
        pin(&["tools/build.sh", "--flag\0--other"]),
        Err(RunError::NulInArgv)
    ));
}

#[tokio::test]
async fn paths_outside_the_project_are_refused() {
    let fx = fixture();
    let sha = fx.script("tools/ok.sh", "echo ok");
    let ctx = fx.ctx();
    let err = run(&item(&["../escape.sh"], &sha, "", 10), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::OutsideProject(_)), "{err}");
    let err = run(&item(&["tools/ok.sh"], &sha, "../..", 10), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::OutsideProject(_)), "{err}");
}

#[tokio::test]
async fn timeouts_kill_the_whole_process_tree() {
    let fx = fixture();
    let sha = fx.script(
        "tools/hang.sh",
        r#"sleep 60 & echo $! > grandchild.pid; wait"#,
    );
    let started = Instant::now();
    // Long enough to start and write the PID under a loaded test run.
    let out = run(&item(&["tools/hang.sh"], &sha, "", 3), &fx.ctx())
        .await
        .unwrap();
    assert_eq!(out.stopped.as_deref(), Some("stopped at its 3 s timeout"));
    assert_eq!(out.exit_code, None);
    assert!(started.elapsed() < Duration::from_secs(10));

    let pid = std::fs::read_to_string(fx.project.join("grandchild.pid")).unwrap();
    let alive = || {
        std::process::Command::new("/bin/kill")
            .args(["-0", pid.trim()])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    for _ in 0..20 {
        if !alive() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the grandchild (pid {}) survived the timeout", pid.trim());
}

/// Starts a process in its own session that records its process ID in
/// `escaped.pid` and stays, and waits until it has.
const ESCAPE: &str = r#"perl -MPOSIX -e 'POSIX::setsid() or die; open(F, ">", "escaped.tmp") or die; print F $$; close F; rename("escaped.tmp", "escaped.pid"); sleep 60' &
i=0; while [ ! -s escaped.pid ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
echo "own session: $(cat escaped.pid)""#;

/// Waits for the process in `pid_file` to be gone, or ended and not yet
/// collected.
async fn assert_gone(pid_file: &Path, what: &str) {
    let pid = std::fs::read_to_string(pid_file).unwrap();
    for _ in 0..30 {
        let state = std::process::Command::new("/bin/ps")
            .args(["-o", "stat=", "-p", pid.trim()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&state.stdout);
        if state.trim().is_empty() || state.trim().starts_with('Z') {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what} (pid {}) survived the run", pid.trim());
}

/// A process that starts its own session works while the run lasts and
/// ends with it, though it left the run's process group.
#[tokio::test]
async fn a_process_in_its_own_session_ends_with_the_run() {
    let fx = fixture();
    let sha = fx.script("tools/escape.sh", ESCAPE);
    let started = Instant::now();
    let out = run(&item(&["tools/escape.sh"], &sha, "", 20), &fx.ctx())
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.exit_code, Some(0), "{stdout}");
    assert!(stdout.contains("own session: "), "{stdout}");
    assert_eq!(out.stopped, None);
    // The process held the output open; it ended with the run, not at
    // the timeout.
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_gone(
        &fx.project.join("escaped.pid"),
        "a process in its own session",
    )
    .await;
}

/// Ending the processes left behind does not change how the command
/// ended, run after run.
#[tokio::test]
async fn the_command_s_exit_code_is_kept_when_processes_are_left_behind() {
    let fx = fixture();
    let sha = fx.script("tools/escape-then-fail.sh", &format!("{ESCAPE}\nexit 3"));
    let ctx = fx.ctx();
    for i in 0..20 {
        let _ = std::fs::remove_file(fx.project.join("escaped.pid"));
        let out = run(&item(&["tools/escape-then-fail.sh"], &sha, "", 20), &ctx)
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(3), "run {i}: {:?}", out.stopped);
        assert_gone(
            &fx.project.join("escaped.pid"),
            "a process in its own session",
        )
        .await;
    }
}

/// A command ended by a signal is reported as one, not as an exit code.
#[tokio::test]
async fn a_command_ended_by_a_signal_is_reported_as_such() {
    let fx = fixture();
    // SIGPIPE too, which Rust programs ignore unless told otherwise, and
    // on Linux a real-time signal (SIGRTMIN is 34 with glibc).
    let signals: &[&str] = if cfg!(target_os = "linux") {
        &["TERM", "PIPE", "34"]
    } else {
        &["TERM", "PIPE"]
    };
    for signal in signals {
        let sha = fx.script(
            "tools/terminated.sh",
            &format!("{ESCAPE}\nkill -{signal} $$"),
        );
        let _ = std::fs::remove_file(fx.project.join("escaped.pid"));
        let out = run(&item(&["tools/terminated.sh"], &sha, "", 20), &fx.ctx())
            .await
            .unwrap();
        assert_eq!(
            out.exit_code,
            None,
            "{signal}: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stopped, None);
        assert_gone(
            &fx.project.join("escaped.pid"),
            "a process in its own session",
        )
        .await;
    }
}

/// A command starts with no signal blocked, though the keeper that
/// starts it blocks one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_command_starts_with_no_signal_blocked() {
    let fx = fixture();
    let sha = fx.script(
        "tools/mask.sh",
        "exec grep -E '^Sig(Blk|Ign)' /proc/self/status",
    );
    let out = run(&item(&["tools/mask.sh"], &sha, "", 20), &fx.ctx())
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SigBlk:\t0000000000000000"), "{stdout}");
}

/// A chain of processes, each the child of the one before, ends with the
/// run however deep it is.
#[tokio::test]
async fn a_deep_chain_of_processes_ends_with_the_run() {
    let fx = fixture();
    let sha = fx.script(
        "tools/chain.sh",
        r#"perl -MPOSIX -e 'POSIX::setsid(); for (1..200) { my $p = fork(); die unless defined $p; if ($p) { open(F, ">>", "chain.pids"); print F "$$\n"; close F; sleep 60; exit } } open(F, ">", "chain.tmp"); print F $$; close F; rename("chain.tmp", "chain.done"); sleep 60' &
i=0; while [ ! -s chain.done ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
echo "chain: $(wc -l < chain.pids | tr -d ' ')""#,
    );
    let out = run(&item(&["tools/chain.sh"], &sha, "", 30), &fx.ctx())
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("chain: 200"), "{stdout}");
    assert_gone(&fx.project.join("chain.done"), "the end of a chain").await;
    for pid in std::fs::read_to_string(fx.project.join("chain.pids"))
        .unwrap()
        .lines()
    {
        let one = fx.project.join("one.pid");
        std::fs::write(&one, pid).unwrap();
        assert_gone(&one, "a process in a chain").await;
    }
}

/// The files the sandbox writes for guestpass, which a command can
/// replace, are not followed or read without end.
#[tokio::test]
async fn a_command_cannot_make_guestpass_read_without_end() {
    let fx = fixture();
    let sha = fx.script(
        "tools/zero.sh",
        r#"run="${TMPDIR%/tmp}"; ln -sf /dev/zero "$run/signal" 2>/dev/null; rm -f "$run/status" 2>/dev/null; ln -s /dev/zero "$run/status" 2>/dev/null; kill -TERM $$"#,
    );
    let started = Instant::now();
    let _ = run(&item(&["tools/zero.sh"], &sha, "", 20), &fx.ctx()).await;
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_process_in_its_own_session_ends_when_the_run_is_stopped() {
    let fx = fixture();
    let sha = fx.script("tools/escape-and-wait.sh", &format!("{ESCAPE}\nsleep 60"));
    let out = run(&item(&["tools/escape-and-wait.sh"], &sha, "", 3), &fx.ctx())
        .await
        .unwrap();
    assert_eq!(out.stopped.as_deref(), Some("stopped at its 3 s timeout"));
    assert_gone(
        &fx.project.join("escaped.pid"),
        "a process in its own session",
    )
    .await;
}

/// The process that ends the run's processes is not the command's to
/// stop. On Linux the command cannot signal it; on macOS, where it can be
/// found, the run's processes end anyway when the command kills what
/// started it.
#[tokio::test]
async fn a_command_that_kills_what_started_it_leaves_nothing_running() {
    let fx = fixture();
    let sha = fx.script(
        "tools/kill-parent.sh",
        &format!("{ESCAPE}\nkill -9 $PPID 2>/dev/null; echo \"parent: $?\"\nkill -9 -1 2>/dev/null; echo \"all: $?\""),
    );
    let out = run(&item(&["tools/kill-parent.sh"], &sha, "", 20), &fx.ctx())
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    if cfg!(target_os = "linux") {
        assert!(stdout.contains("parent: 1"), "{stdout}");
        assert!(stdout.contains("all: 1"), "{stdout}");
    }
    assert_gone(
        &fx.project.join("escaped.pid"),
        "a process in its own session",
    )
    .await;
}

/// A run whose guestpass ends is dropped where it is. Its processes are
/// killed, and a protected entry it had created is removed all the same.
#[tokio::test]
async fn a_run_stopped_midway_leaves_no_protected_entry() {
    let fx = fixture();
    let sha = fx.script(
        "tools/plant.sh",
        r#"echo 'eval "$(cat /etc/hostname)"' > .envrc 2>/dev/null; echo $$ > started; sleep 60"#,
    );
    let ctx = fx.ctx();
    let target = item(&["tools/plant.sh"], &sha, "", 30);
    let mut running = Box::pin(run(&target, &ctx));
    let started = fx.project.join("started");
    let mut created = false;
    for _ in 0..100 {
        tokio::select! {
            ended = &mut running => panic!("the run ended by itself: {:?}", ended.map(|o| o.stopped)),
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
        if started.exists() {
            created = fx.project.join(".envrc").exists();
            break;
        }
    }
    assert!(started.exists(), "the command never started");
    // Where the sandbox keeps a command from creating the entry at all
    // (macOS), there is nothing to remove; elsewhere it was there.
    assert_eq!(
        created,
        !cfg!(target_os = "macos"),
        "whether the entry could be created"
    );

    drop(running);
    assert!(
        !fx.project.join(".envrc").exists(),
        "a stopped run left .envrc"
    );
    // And the command is no longer running: gone, or ended and not yet
    // collected.
    let pid = std::fs::read_to_string(&started).unwrap();
    for _ in 0..20 {
        let state = std::process::Command::new("/bin/ps")
            .args(["-o", "stat=", "-p", pid.trim()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&state.stdout);
        if state.trim().is_empty() || state.trim().starts_with('Z') {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the command (pid {}) survived being stopped", pid.trim());
}

#[tokio::test]
async fn timeouts_above_the_limit_are_refused() {
    let fx = fixture();
    let sha = fx.script("tools/ok.sh", "echo ok");
    let err = run(&item(&["tools/ok.sh"], &sha, "", 600), &fx.ctx())
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::TimeoutTooLong(600)), "{err}");
}

#[tokio::test]
async fn a_failed_sandbox_means_the_command_did_not_run() {
    let fx = fixture();
    let sha = fx.script("tools/mark.sh", "touch ran");
    let mut ctx = fx.ctx();
    ctx.launcher.prefix = vec!["--not-a-flag".into()];
    let err = run(&item(&["tools/mark.sh"], &sha, "", 10), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::Sandbox(_)), "{err}");
    assert!(!fx.project.join("ran").exists());
}

#[tokio::test]
async fn a_stopped_run_returns_what_it_wrote() {
    let fx = fixture();
    let sha = fx.script(
        "tools/wait.sh",
        r#"echo "waiting for the queue"; echo "no worker yet" >&2; exec sleep 60"#,
    );
    // Long enough that, on a busy machine, the sandbox has started the
    // script and its lines have been read from the pipes before the run is
    // stopped: what is still in a pipe at the timeout is not returned.
    let out = run(&item(&["tools/wait.sh"], &sha, "", 5), &fx.ctx())
        .await
        .unwrap();
    assert_eq!(out.stopped.as_deref(), Some("stopped at its 5 s timeout"));
    assert_eq!(out.stdout, b"waiting for the queue\n");
    assert_eq!(out.stderr, b"no worker yet\n");
}

#[tokio::test]
async fn a_noisy_run_finishes_and_keeps_its_last_lines() {
    let fx = fixture();
    let sha = fx.script(
        "tools/flood.sh",
        r#"i=0; while [ $i -lt 60000 ]; do echo "tick $i xxxxxxxxxxxxxxxxxxxx"; i=$((i+1)); done; echo "fatal: queue overflow" >&2; exit 2"#,
    );
    let ctx = RunContext {
        max_output: guestpass_tools::DEFAULT_MAX_OUTPUT,
        host_grant: None,
        secrets: Default::default(),
        never: None,
        ..fx.ctx()
    };
    let out = guestpass_tools::execute(&item(&["tools/flood.sh"], &sha, "", 60), &ctx)
        .await
        .unwrap();
    let guestpass_tools::ToolOutput::Run {
        exit_code,
        stdout,
        stderr,
        stopped,
        ..
    } = out
    else {
        panic!("not a run");
    };
    assert_eq!(exit_code, Some(2));
    assert_eq!(stopped, None);
    assert_eq!(stderr, "fatal: queue overflow\n");
    assert!(stdout.starts_with("tick 0 "));
    assert!(stdout.ends_with("tick 59999 xxxxxxxxxxxxxxxxxxxx\n"));
    assert!(stdout.contains("characters not shown"));
    assert!(stdout.chars().count() < 21_000);
}

/// Corepack must not pin `packageManager` into the sharer's package.json
/// (it did, from a plain `pnpm --version`), daemons stay off, and an item's
/// own variables arrive.
#[tokio::test]
async fn runs_get_the_fixed_variables_and_the_items_own() {
    let fx = fixture();
    let sha = fx.script(
        "tools/env.sh",
        r#"echo "$COREPACK_ENABLE_AUTO_PIN $NX_DAEMON $FORCE_COLOR""#,
    );
    let mut target = item(&["tools/env.sh"], &sha, "", 10);
    let Target::Run { env, .. } = &mut target else {
        panic!("not a run");
    };
    env.insert("FORCE_COLOR".into(), "replay".into());
    let out = run(&target, &fx.ctx()).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "0 false replay\n");

    // A variable no item may set is refused at run time too.
    let Target::Run { env, .. } = &mut target else {
        panic!("not a run");
    };
    env.insert("NODE_OPTIONS".into(), "--require ./x.js".into());
    let err = run(&target, &fx.ctx()).await.unwrap_err();
    assert!(matches!(err, RunError::BadEnv(_)), "{err}");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn host_grants_match_the_entire_pinned_target() {
    let fx = fixture();
    let sha = fx.script("tools/granted.sh", "printf '%s' \"${PGPASSWORD:-absent}\"");
    let mut target = item(&["tools/granted.sh"], &sha, ".", 10);
    if let Target::Run { host_grants, .. } = &mut target {
        *host_grants = Some(guestpass_manifest::HostGrants {
            destinations: Vec::new(),
            secret_env: vec!["PGPASSWORD".into()],
        });
    }
    let mut ctx = fx.ctx();
    ctx.host_grant = Some(std::sync::Arc::new(
        guestpass_tools::host_grant::HostGrant::new(
            target.clone(),
            Vec::new(),
            Vec::new(),
            [("PGPASSWORD".into(), "exact-command-only".into())].into(),
        ),
    ));
    assert_eq!(
        run(&target, &ctx).await.unwrap().stdout,
        b"exact-command-only"
    );
    let mut other = target.clone();
    if let Target::Run { timeout_s, .. } = &mut other {
        *timeout_s = 11;
    }
    assert!(run(&other, &ctx).await.is_err());
    let mut other = target.clone();
    if let Target::Run { argv, .. } = &mut other {
        argv.push("extra".into());
    }
    assert!(run(&other, &ctx).await.is_err());
    let mut other = target.clone();
    if let Target::Run { cwd, .. } = &mut other {
        *cwd = "sub".into();
    }
    assert!(run(&other, &ctx).await.is_err());
    let mut unprivileged = target.clone();
    if let Target::Run { host_grants, .. } = &mut unprivileged {
        *host_grants = None;
    }
    assert_eq!(run(&unprivileged, &ctx).await.unwrap().stdout, b"absent");
    ctx.host_grant = None;
    assert!(run(&target, &ctx).await.is_err());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn every_run_revalidates_explicit_sources_inside_and_outside_the_project() {
    use guestpass_tools::host_grant::{HostGrant, SecretSource};
    for outside in [false, true] {
        let fx = fixture();
        let source = if outside {
            fx.home.join("source")
        } else {
            fx.project.join("source")
        };
        std::fs::write(&source, "fixture-value").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        let captured =
            SecretSource::capture(source.clone(), std::fs::File::open(&source).unwrap()).unwrap();
        let sha = fx.script("tools/check.sh", "echo executed");
        let target = item(&["tools/check.sh"], &sha, ".", 10);
        let mut ctx = fx.ctx();
        // This command has no capability grant, but must still hide every source.
        ctx.host_grant = Some(std::sync::Arc::new(HostGrant::new(
            Target::EnvInfo,
            Vec::new(),
            vec![captured],
            Default::default(),
        )));
        assert_eq!(run(&target, &ctx).await.unwrap().exit_code, Some(0));
        let alias = fx.project.join("alias");
        std::fs::hard_link(&source, &alias).unwrap();
        assert!(run(&target, &ctx).await.is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::rename(&source, &alias).unwrap();
        std::fs::write(&source, "replacement").unwrap();
        assert!(run(&target, &ctx).await.is_err());
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn ungranted_commands_cannot_read_copied_explicit_npm_credentials() {
    use guestpass_tools::host_grant::{HostGrant, SecretSource};
    for outside in [false, true] {
        let fx = fixture();
        let source = if outside {
            fx.home.join(".npmrc")
        } else {
            fx.project.join(".npmrc")
        };
        std::fs::write(
            &source,
            "registry = https://PrivateComponent2749.invalid/\n",
        )
        .unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        let captured =
            SecretSource::capture(source.clone(), std::fs::File::open(&source).unwrap()).unwrap();
        let sha = fx.script(
            "tools/check.sh",
            r#"if [ -f "$TMPDIR/npmrc" ]; then cat "$TMPDIR/npmrc"; exit 1; fi
if [ -n "${NPM_CONFIG_USERCONFIG:-}" ]; then cat "$NPM_CONFIG_USERCONFIG"; exit 1; fi
echo safe"#,
        );
        let target = item(&["tools/check.sh"], &sha, ".", 10);
        let mut ctx = fx.ctx();
        ctx.host_grant = Some(std::sync::Arc::new(HostGrant::new(
            Target::EnvInfo,
            Vec::new(),
            vec![captured],
            Default::default(),
        )));
        let output = run(&target, &ctx).await.unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("PrivateComponent2749"));
    }
}

#[tokio::test]
async fn parameterized_run_resolves_arguments_and_blocks_secret_and_escaped_paths() {
    use guestpass_manifest::parse_command_template;
    use guestpass_tools::{pin_run_with_params, run_with_args};
    use serde_json::json;

    let fx = fixture();
    std::fs::create_dir_all(fx.project.join("tests")).unwrap();
    std::fs::write(fx.project.join("tests/unit.txt"), "hello-from-unit").unwrap();
    std::fs::write(fx.project.join(".env"), "API_KEY=secret123").unwrap();
    std::fs::write(fx.project.join("private.csv"), "customer,email").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../.env", fx.project.join("tests/link-env.txt")).unwrap();
        std::os::unix::fs::symlink("../private.csv", fx.project.join("tests/link-never.txt"))
            .unwrap();
        std::os::unix::fs::symlink("/etc/hosts", fx.project.join("tests/link-outside.txt"))
            .unwrap();
    }
    fx.script(
        "tools/echo-args.sh",
        r#"printf '%s|%s|%s\n' "$1" "$2" "$(cat "$3")""#,
    );
    let raw = vec![
        "tools/echo-args.sh".into(),
        "{n:int:1..5}".into(),
        "{mode:enum:fast,full}".into(),
        "{file:path:tests/**}".into(),
    ];
    let (argv, params) = parse_command_template(&raw).unwrap();
    let target = pin_run_with_params(
        argv,
        params,
        &fx.project,
        None,
        10,
        Network::Offline,
        Default::default(),
    )
    .unwrap();

    let mut ctx = fx.ctx();
    let never =
        guestpass_sandbox::NeverShare::parse("private.csv\n", fx.project.join("never")).unwrap();
    ctx.never = Some(std::sync::Arc::new(never));

    // Unresolved template cannot be passed directly to `run`.
    assert!(matches!(
        run(&target, &ctx).await,
        Err(RunError::UnresolvedTemplate)
    ));

    // Valid parameterized invocation executes in the sandbox.
    let out = run_with_args(
        &target,
        &json!({"n": 3, "mode": "fast", "file": "tests/unit.txt"}),
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "3|fast|hello-from-unit"
    );

    // Out-of-range int and invalid enum are rejected.
    assert!(
        run_with_args(
            &target,
            &json!({"n": 9, "mode": "fast", "file": "tests/unit.txt"}),
            &ctx,
        )
        .await
        .is_err()
    );
    assert!(
        run_with_args(
            &target,
            &json!({"n": 2, "mode": "other", "file": "tests/unit.txt"}),
            &ctx,
        )
        .await
        .is_err()
    );

    // Symlink to secret file, never-share file, or outside project are all blocked.
    #[cfg(unix)]
    {
        assert!(matches!(
            run_with_args(
                &target,
                &json!({"n": 2, "mode": "fast", "file": "tests/link-env.txt"}),
                &ctx,
            )
            .await,
            Err(RunError::SecretParam(_))
        ));
        assert!(matches!(
            run_with_args(
                &target,
                &json!({"n": 2, "mode": "fast", "file": "tests/link-never.txt"}),
                &ctx,
            )
            .await,
            Err(RunError::SecretParam(_))
        ));
        assert!(matches!(
            run_with_args(
                &target,
                &json!({"n": 2, "mode": "fast", "file": "tests/link-outside.txt"}),
                &ctx,
            )
            .await,
            Err(RunError::OutsideProject(_))
        ));
    }

    // An `ident` holding a `/` is checked like a path: a program can take it as one.
    let (argv, params) = parse_command_template(&[
        "tools/echo-args.sh".into(),
        "1".into(),
        "x".into(),
        "{name:ident}".into(),
    ])
    .unwrap();
    let ident_target = pin_run_with_params(
        argv,
        params,
        &fx.project,
        None,
        10,
        Network::Offline,
        Default::default(),
    )
    .unwrap();
    let out = run_with_args(&ident_target, &json!({"name": "tests/unit.txt"}), &ctx)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "1|x|hello-from-unit"
    );
    #[cfg(unix)]
    {
        assert!(matches!(
            run_with_args(&ident_target, &json!({"name": "tests/link-env.txt"}), &ctx).await,
            Err(RunError::SecretParam(_))
        ));
        assert!(matches!(
            run_with_args(
                &ident_target,
                &json!({"name": "tests/link-never.txt"}),
                &ctx
            )
            .await,
            Err(RunError::SecretParam(_))
        ));
    }
    // A slash-free ident is not a path, and is not checked as one.
    assert!(!matches!(
        run_with_args(&ident_target, &json!({"name": "unit"}), &ctx).await,
        Err(RunError::SecretParam(_) | RunError::OutsideProject(_))
    ));
}

#[tokio::test]
async fn parameterized_run_binds_files_across_parent_and_leaf_replacement() {
    use guestpass_manifest::parse_command_template;
    use guestpass_tools::{pin_run_with_params, run_with_args};
    let fx = fixture();
    std::fs::create_dir(fx.project.join("inputs")).unwrap();
    std::fs::write(fx.project.join("inputs/file"), "checked-input").unwrap();
    fx.script(
        "tools/swap.sh",
        r#"
mv inputs moved
ln -s /etc inputs
rm moved/file
ln -s /etc/hosts moved/file
cat "$1"
"#,
    );
    let (argv, params) =
        parse_command_template(&["tools/swap.sh".into(), "{file:path}".into()]).unwrap();
    let target = pin_run_with_params(
        argv,
        params,
        &fx.project,
        None,
        10,
        Network::Offline,
        Default::default(),
    )
    .unwrap();
    let out = run_with_args(
        &target,
        &serde_json::json!({"file":"inputs/file"}),
        &fx.ctx(),
    )
    .await
    .unwrap();
    assert_eq!(
        out.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"checked-input");
}

#[tokio::test]
async fn parameterized_run_checks_files_relative_to_the_command_cwd() {
    use guestpass_manifest::parse_command_template;
    use guestpass_tools::{pin_run_with_params, run_with_args};
    let fx = fixture();
    std::fs::create_dir(fx.project.join("inputs")).unwrap();
    std::fs::write(fx.project.join("file"), "wrong-root-file").unwrap();
    std::fs::write(fx.project.join("inputs/file"), "cwd-file").unwrap();
    fx.script("tools/read.sh", "cat \"$1\"");
    let (argv, params) =
        parse_command_template(&["tools/read.sh".into(), "{file:path}".into()]).unwrap();
    let mut target = pin_run_with_params(
        argv,
        params,
        &fx.project,
        None,
        10,
        Network::Offline,
        Default::default(),
    )
    .unwrap();
    if let Target::Run { cwd, .. } = &mut target {
        *cwd = "inputs".into();
    }
    let out = run_with_args(&target, &serde_json::json!({"file":"file"}), &fx.ctx())
        .await
        .unwrap();
    assert_eq!(out.stdout, b"cwd-file");
    let mut ctx = fx.ctx();
    ctx.never = Some(std::sync::Arc::new(
        guestpass_sandbox::NeverShare::parse("inputs/file\n", fx.project.join("never")).unwrap(),
    ));
    assert!(matches!(
        run_with_args(&target, &serde_json::json!({"file":"file"}), &ctx).await,
        Err(RunError::SecretParam(_))
    ));
    std::fs::remove_file(fx.project.join("inputs/file")).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", fx.project.join("inputs/file")).unwrap();
    assert!(
        run_with_args(&target, &serde_json::json!({"file":"file"}), &fx.ctx())
            .await
            .is_err()
    );
}

/// Git runs as a shared command, on macOS as on Linux, without the
/// repository's config reaching it: a token in `.git/config` (a remote URL,
/// a CI checkout's `http.extraheader`) stays on the host.
#[tokio::test]
async fn git_runs_without_the_repository_config() {
    let fx = fixture();
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(&fx.project)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
    };
    // A machine without git has nothing to test.
    if git(&["--version"]).is_err() {
        return;
    }
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "t"],
        &[
            "remote",
            "add",
            "origin",
            "https://x-access-token:ghs_planted_token@github.com/o/r.git",
        ],
        &[
            "config",
            "http.https://github.com/.extraheader",
            "AUTHORIZATION: basic cGxhbnRlZA==",
        ],
        &["config", "extensions.worktreeConfig", "true"],
        &[
            "config",
            "--worktree",
            "http.extraheader",
            "worktree-planted-token",
        ],
        &[
            "config",
            "branch.main.remote",
            "https://alice:branch-planted-password@host/repo.git",
        ],
        &["config", "branch.main.merge", "refs/heads/main"],
        &["add", "tools"],
        &["commit", "-q", "--allow-empty", "-m", "first"],
    ] {
        assert!(git(args).unwrap().status.success(), "git {args:?}");
    }
    let path = "/usr/bin:/bin".to_string();
    let ctx = fx.ctx();
    // Seccomp-only isolation cannot mask repository configuration. The
    // namespace CI job explicitly runs this test with filesystem isolation.
    if matches!(ctx.isolation, guestpass_sandbox::Isolation::Seccomp { .. }) {
        return;
    }
    for (argv, expect) in [
        (&["git", "log", "-n", "1", "--oneline"][..], "first"),
        (&["git", "status", "--short", "--branch"], "## main"),
        // macOS gives git the config's harmless settings; Linux an empty one.
        (
            &["git", "config", "--list"],
            if cfg!(target_os = "macos") {
                "core.repositoryformatversion"
            } else {
                ""
            },
        ),
    ] {
        let target = guestpass_tools::pin_run(
            argv.iter().map(|a| a.to_string()).collect(),
            &fx.project,
            Some(&path),
            30,
            Network::Offline,
            Default::default(),
        )
        .unwrap();
        let out = run(&target, &ctx).await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, Some(0), "{argv:?}: {stderr}");
        assert!(stdout.contains(expect), "{argv:?}: {stdout}");
        for planted in [
            "ghs_planted_token",
            "cGxhbnRlZA",
            "extraheader",
            "worktree-planted-token",
            "branch-planted-password",
        ] {
            assert!(
                !stdout.contains(planted) && !stderr.contains(planted),
                "{argv:?} showed {planted}"
            );
        }
    }
    let target = guestpass_tools::pin_run(
        ["git", "config", "--file", ".git/config.worktree", "--list"]
            .map(str::to_string)
            .to_vec(),
        &fx.project,
        Some(&path),
        30,
        Network::Offline,
        Default::default(),
    )
    .unwrap();
    let out = run(&target, &ctx).await.unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains("worktree-planted-token"));
    if cfg!(target_os = "macos") {
        assert_ne!(out.exit_code, Some(0));
    }
}

/// What prepares a run's view of `.git` runs outside the sandbox, so it
/// never uses a `git` from the run's PATH: a run can write one into the
/// project for the next run to pick up.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_git_on_the_run_path_is_not_used_outside_the_sandbox() {
    let fx = fixture();
    std::fs::create_dir_all(fx.project.join(".git")).unwrap();
    std::fs::write(fx.project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::create_dir_all(fx.project.join("bin")).unwrap();
    let marker = fx.home.join("ran-outside");
    fx.script("bin/git", &format!("touch '{}'; echo ok", marker.display()));
    let mut ctx = fx.ctx();
    ctx.env.insert(
        "PATH".into(),
        format!("{}:/usr/bin:/bin", fx.project.join("bin").display()),
    );
    let target = guestpass_tools::pin_run(
        vec!["bin/git".into(), "log".into()],
        &fx.project,
        ctx.env.get("PATH"),
        10,
        Network::Offline,
        Default::default(),
    )
    .unwrap();
    run(&target, &ctx).await.unwrap();
    assert!(
        !marker.exists(),
        "the project's git ran outside the sandbox"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn git_view_selects_nested_repository_without_changing_build_environment() {
    let fx = fixture();
    for (dir, message) in [
        (&fx.project, "outer-history"),
        (&fx.project.join("sub"), "nested-history"),
    ] {
        for args in [
            vec!["init", "-q", "-b", "main"],
            vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "commit",
                "--allow-empty",
                "-qm",
                message,
            ],
        ] {
            assert!(
                std::process::Command::new("/usr/bin/git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    let ctx = fx.ctx();
    let path = "/usr/bin:/bin".to_string();
    let target = guestpass_tools::pin_run(
        vec![
            "git".into(),
            "-C".into(),
            "sub".into(),
            "log".into(),
            "-1".into(),
            "--oneline".into(),
        ],
        &fx.project,
        Some(&path),
        30,
        Network::Offline,
        Default::default(),
    )
    .unwrap();
    let out = run(&target, &ctx).await.unwrap();
    assert_eq!(
        out.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("nested-history"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("outer-history"));
    let sha = fx.script(
        "tools/env.sh",
        "printf '%s|%s' \"${GIT_DIR-unset}\" \"${GIT_WORK_TREE-unset}\"",
    );
    let target = item(&["tools/env.sh"], &sha, "", 10);
    assert_eq!(run(&target, &ctx).await.unwrap().stdout, b"unset|unset");
}

#[cfg(target_os = "macos")]
fn git_views_root() -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let root = guestpass_sandbox::git_view_root();
    match std::fs::DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => panic!("{e}"),
    }
    root
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn git_view_directories_are_read_only_to_other_commands() {
    let fx = fixture();
    let view = tempfile::Builder::new()
        .prefix("guestpass-git-")
        .tempdir_in(git_views_root())
        .unwrap();
    let dir = view.path().canonicalize().unwrap();
    let owner = fx.home.join("owner-private");
    std::fs::write(&owner, "untouched").unwrap();
    std::fs::write(dir.join("HEAD"), "original-head").unwrap();
    let script = format!(
        r#"
if ln -s '{}' '{}/config'; then echo planted; fi
if echo poison > '{}/HEAD'; then echo overwritten; fi
if mv '{}' '{}-moved'; then echo renamed; fi
if rm '{}/HEAD'; then echo removed; fi
if mkdir '{}-new'; then echo created; fi
echo finished
"#,
        owner.display(),
        dir.display(),
        dir.display(),
        dir.display(),
        dir.display(),
        dir.display(),
        dir.display()
    );
    let sha = fx.script("tools/attack-view.sh", &script);
    let out = run(&item(&["tools/attack-view.sh"], &sha, "", 10), &fx.ctx())
        .await
        .unwrap();
    assert_eq!(
        out.stdout,
        b"finished\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&owner).unwrap(), "untouched");
    assert_eq!(
        std::fs::read_to_string(dir.join("HEAD")).unwrap(),
        "original-head"
    );
    assert!(dir.join("config").symlink_metadata().is_err());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn git_view_reads_are_private_to_the_owning_invocation() {
    let fx = fixture();
    let foreign = tempfile::Builder::new()
        .prefix("guestpass-git-")
        .tempdir_in(git_views_root())
        .unwrap();
    let foreign_path = foreign.path().canonicalize().unwrap();
    std::fs::write(foreign_path.join("HEAD"), "foreign-secret-head").unwrap();
    std::fs::write(foreign_path.join("config"), "foreign-secret-config").unwrap();
    std::fs::create_dir(fx.project.join(".git")).unwrap();
    std::fs::write(
        fx.project.join(".git/config"),
        "[core]\nrepositoryformatversion = 0\n",
    )
    .unwrap();
    std::fs::write(fx.project.join(".git/HEAD"), "own-head\n").unwrap();
    std::os::unix::fs::symlink(&foreign_path, fx.project.join("foreign-view")).unwrap();
    let sha = fx.script(
        "tools/git",
        &format!(
            r#"
cat "$GIT_DIR/HEAD"
cat '{}/HEAD' 2>/dev/null
cat '{}/config' 2>/dev/null
cat foreign-view/HEAD 2>/dev/null
ls '{}' 2>/dev/null
echo finished
"#,
            foreign_path.display(),
            foreign_path.display(),
            foreign_path.display()
        ),
    );
    let target = item(&["tools/git", "log"], &sha, "", 10);
    let out = run(&target, &fx.ctx()).await.unwrap();
    assert_eq!(
        out.stdout,
        b"own-head\nfinished\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn git_view_prefix_does_not_block_project_directories() {
    let fx = fixture();
    std::fs::create_dir(fx.project.join("guestpass-git-demo")).unwrap();
    std::fs::create_dir_all(fx.project.join("node_modules/guestpass-git-helper")).unwrap();
    let sha = fx.script("tools/ordinary.sh", "echo project > guestpass-git-demo/data; cat guestpass-git-demo/data; echo dependency > node_modules/guestpass-git-helper/data; cat node_modules/guestpass-git-helper/data");
    let out = run(&item(&["tools/ordinary.sh"], &sha, "", 10), &fx.ctx())
        .await
        .unwrap();
    assert_eq!(
        out.stdout,
        b"project\ndependency\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn git_split_indexes_work_in_filtered_views() {
    for version in ["2", "4"] {
        let fx = fixture();
        let git = |args: &[&str]| {
            assert!(
                std::process::Command::new("/usr/bin/git")
                    .args(args)
                    .current_dir(&fx.project)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "index.version", version]);
        std::fs::write(fx.project.join("tracked"), "tracked-data").unwrap();
        git(&["add", "tracked"]);
        git(&["update-index", "--split-index"]);
        std::fs::write(fx.project.join("tracked-again"), "second").unwrap();
        git(&["add", "tracked-again"]);
        // Git uses the last value. An earlier SHA-256 setting must not
        // change the SHA-1 index parser's checksum width.
        use std::io::Write;
        std::fs::OpenOptions::new().append(true).open(fx.project.join(".git/config")).unwrap()
            .write_all(b"\n[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\nobjectformat = sha1\n").unwrap();
        let actual = std::process::Command::new("/usr/bin/git")
            .args(["rev-parse", "--show-object-format"])
            .current_dir(&fx.project)
            .output()
            .unwrap();
        assert!(actual.status.success());
        assert_eq!(actual.stdout, b"sha1\n");
        let path = "/usr/bin:/bin".to_string();
        let ctx = fx.ctx();
        for args in [
            vec!["git", "status", "--short"],
            vec!["git", "diff", "--cached", "--stat"],
            vec!["git", "ls-files"],
        ] {
            let target = guestpass_tools::pin_run(
                args.into_iter().map(str::to_string).collect(),
                &fx.project,
                Some(&path),
                30,
                Network::Offline,
                Default::default(),
            )
            .unwrap();
            let out = run(&target, &ctx).await.unwrap();
            assert_eq!(
                out.exit_code,
                Some(0),
                "v{version}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("tracked"));
        }
    }
}
