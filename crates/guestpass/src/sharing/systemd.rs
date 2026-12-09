//! Generates a ready-to-install systemd service unit for running an always-on
//! headless Guestpass host (`guestpass expose --listen --keep-listening`).
//!
//! Guestpass never modifies `/etc/systemd` or requires root: it prints the unit
//! file to stdout for the user or administrator to install.

use super::apparmor;
use anyhow::{Result, ensure};
use clap::Args;
use guestpass_manifest::is_one_line;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct SystemdUnit {
    /// Project directory to share from (becomes `WorkingDirectory=`).
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub project: PathBuf,
    /// Saved preset from `~/.guestpass/presets.json` to run (recommended).
    #[arg(long, value_name = "NAME")]
    pub preset: Option<String>,
    /// A file to offer, as a path inside `--project`. Repeatable.
    #[arg(long = "read", value_name = "FILE")]
    pub reads: Vec<String>,
    /// A folder whose non-secret files are offered for reading. Repeatable.
    #[arg(long = "read-dir", value_name = "DIR")]
    pub read_dirs: Vec<String>,
    /// A folder whose file names guests may list. Repeatable.
    #[arg(long = "list", value_name = "DIR")]
    pub lists: Vec<String>,
    /// Offer OS, architecture and project tool versions.
    #[arg(long)]
    pub env_info: bool,
    /// A command to offer as a JSON array (for example `'["npm","test"]'`). Repeatable.
    #[arg(long = "run-json", value_name = "JSON")]
    pub runs: Vec<String>,
    /// Share the tools of upstream MCP servers from FILE.
    #[arg(long, value_name = "FILE")]
    pub upstreams: Option<PathBuf>,
    /// Do not auto-offer top-level configuration files.
    #[arg(long)]
    pub no_auto: bool,
    /// Approve incoming requests and gated calls from Telegram.
    #[arg(long)]
    pub telegram: bool,
    /// Write the owner control descriptor to FILE for `guestpass owner`.
    #[arg(long, value_name = "FILE")]
    pub control_file: Option<PathBuf>,
    /// Directory where each rotated session writes its signed `sharing-<id>.json` record.
    #[arg(long, value_name = "DIR")]
    pub evidence_dir: Option<PathBuf>,
    /// Duration of each rotated listening session in seconds (1..=86400; default 86400).
    #[arg(long, value_name = "SECONDS")]
    pub seconds: Option<u64>,
    /// Optional `EnvironmentFile=` path (for example Telegram credentials on a headless VM).
    #[arg(long, value_name = "FILE")]
    pub env_file: Option<PathBuf>,
    /// Print a system unit (`/etc/systemd/system/guestpass.service`) instead of a user unit.
    /// Requires `--user NAME` (cannot be `root`).
    #[arg(long)]
    pub system: bool,
    /// Non-root Linux user to run the system unit as (required with `--system`).
    #[arg(long, value_name = "NAME", requires = "system")]
    pub user: Option<String>,
}

/// Validates that a systemd directive value is a single visible line without NUL.
fn check_line(label: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && !value.contains('\0') && is_one_line(value),
        "{label} must be a non-empty visible single line"
    );
    Ok(())
}

/// Quotes one argument for systemd `ExecStart=`: wraps in double quotes and
/// escapes `\`, `"`, `$` (`$$`), and `%` (`%%`) so systemd never expands
/// environment variables or specifiers unexpectedly.
fn quote_exec_arg(arg: &str) -> Result<String> {
    check_line("command argument", arg)?;
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// `WorkingDirectory=` and `EnvironmentFile=` take the rest of the line as
/// the path, with no quoting: quotes would become part of it, and systemd
/// would refuse the path. Only specifiers are escaped.
fn format_path_directive(label: &str, path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} must be valid UTF-8"))?;
    ensure!(
        path.is_absolute(),
        "{label} must be an absolute path: {text}"
    );
    check_line(label, text)?;
    // A backslash at the end of a line continues the directive onto the next.
    ensure!(
        !text.ends_with('\\'),
        "{label} cannot end with a backslash: {text}"
    );
    Ok(text.replace('%', "%%"))
}

fn validate_unix_user(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    ensure!(
        !bytes.is_empty()
            && bytes.len() <= 32
            && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')),
        "invalid Linux user name `{name}`"
    );
    ensure!(
        name != "root",
        "refusing to generate a guestpass systemd unit running as root; pass a non-root --user"
    );
    Ok(())
}

fn absolutize(path: &Path, cwd: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// Renders a systemd unit file for the binary at `exe` and options in `args`.
pub fn render(exe: &Path, cwd: &Path, args: &SystemdUnit) -> Result<String> {
    let exe_str = exe
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("guestpass binary path must be valid UTF-8"))?;
    ensure!(
        exe.is_absolute(),
        "guestpass binary path must be absolute: {exe_str}"
    );
    check_line("binary path", exe_str)?;

    if args.system {
        let user = args
            .user
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--system requires a non-root --user NAME"))?;
        validate_unix_user(user)?;
    }

    let has_inline_scope = !args.reads.is_empty()
        || !args.read_dirs.is_empty()
        || !args.lists.is_empty()
        || args.env_info
        || !args.runs.is_empty()
        || args.upstreams.is_some();
    ensure!(
        args.preset.is_some() || args.telegram || args.control_file.is_some(),
        "a service has nobody at a terminal: name how you will answer requests with --telegram or --control-file FILE (or a --preset that sets one)"
    );
    ensure!(
        args.preset.is_some() || has_inline_scope,
        "name what the service exposes with --preset NAME or --read / --read-dir / --list / --env-info / --run-json / --upstreams"
    );
    if let Some(secs) = args.seconds {
        ensure!(
            (1..=guestpass_session::room::MAX_TTL).contains(&secs),
            "--seconds must be between 1 and {}",
            guestpass_session::room::MAX_TTL
        );
    }

    let project = absolutize(&args.project, cwd);
    let working_dir = format_path_directive("--project", &project)?;

    let mut argv: Vec<String> = vec![
        exe_str.to_string(),
        "expose".into(),
        project
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("--project path must be valid UTF-8"))?
            .to_string(),
        "--listen".into(),
        "--keep-listening".into(),
    ];
    if let Some(preset) = &args.preset {
        check_line("--preset", preset)?;
        argv.push("--preset".into());
        argv.push(preset.clone());
    }
    for f in &args.reads {
        check_line("--read", f)?;
        argv.push("--read".into());
        argv.push(f.clone());
    }
    for d in &args.read_dirs {
        check_line("--read-dir", d)?;
        argv.push("--read-dir".into());
        argv.push(d.clone());
    }
    for d in &args.lists {
        check_line("--list", d)?;
        argv.push("--list".into());
        argv.push(d.clone());
    }
    if args.env_info {
        argv.push("--env-info".into());
    }
    for r in &args.runs {
        check_line("--run-json", r)?;
        argv.push("--run-json".into());
        argv.push(r.clone());
    }
    if let Some(up) = &args.upstreams {
        let up = absolutize(up, cwd);
        let text = up
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("--upstreams path must be valid UTF-8"))?;
        check_line("--upstreams", text)?;
        argv.push("--upstreams".into());
        argv.push(text.to_string());
    }
    if args.no_auto {
        argv.push("--no-auto".into());
    }
    if args.telegram {
        argv.push("--telegram".into());
    }
    if let Some(cf) = &args.control_file {
        let cf = super::absolute_unresolved(cf, cwd);
        let text = cf
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("--control-file path must be valid UTF-8"))?;
        check_line("--control-file", text)?;
        argv.push("--control-file".into());
        argv.push(text.to_string());
    }
    if let Some(ed) = &args.evidence_dir {
        let ed = super::absolute_unresolved(ed, cwd);
        let text = ed
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("--evidence-dir path must be valid UTF-8"))?;
        check_line("--evidence-dir", text)?;
        argv.push("--evidence-dir".into());
        argv.push(text.to_string());
    }
    if let Some(secs) = args.seconds {
        argv.push("--seconds".into());
        argv.push(secs.to_string());
    }

    let exec_start = argv
        .iter()
        .map(|a| quote_exec_arg(a))
        .collect::<Result<Vec<_>>>()?
        .join(" ");

    let env_file_line = match &args.env_file {
        Some(path) => {
            let abs = absolutize(path, cwd);
            format!(
                "EnvironmentFile={}\n",
                format_path_directive("--env-file", &abs)?
            )
        }
        None => String::new(),
    };

    let (install_hint, user_line, target) = if args.system {
        let user = args.user.as_deref().unwrap_or("");
        (
            "# Install as a system service:\n\
             #   guestpass systemd-unit ... | sudo tee /etc/systemd/system/guestpass.service >/dev/null\n\
             #   sudo systemctl daemon-reload && sudo systemctl enable --now guestpass.service\n",
            format!("User={user}\n"),
            "multi-user.target",
        )
    } else {
        (
            "# Install as a user service (no root required):\n\
             #   mkdir -p ~/.config/systemd/user\n\
             #   guestpass systemd-unit ... > ~/.config/systemd/user/guestpass.service\n\
             #   systemctl --user daemon-reload && systemctl --user enable --now guestpass.service\n\
             # Keep running when logged out:\n\
             #   loginctl enable-linger \"$USER\"\n",
            String::new(),
            "default.target",
        )
    };

    Ok(format!(
        "# Printed by `guestpass systemd-unit`.\n\
         {install_hint}\
         # Note: NoNewPrivileges is intentionally omitted so Ubuntu 23.10+ AppArmor\n\
         # user-namespace profile transitions continue to work for sandboxed commands.\n\
         \n\
         [Unit]\n\
         Description=Guestpass scoped MCP host\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         {user_line}\
         WorkingDirectory={working_dir}\n\
         {env_file_line}\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         KillSignal=SIGTERM\n\
         TimeoutStopSec=60\n\
         UMask=0077\n\
         \n\
         [Install]\n\
         WantedBy={target}\n"
    ))
}

/// `guestpass systemd-unit`: prints a systemd unit file to stdout.
pub fn run(args: SystemdUnit) -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let temp = std::env::temp_dir();
    ensure!(
        !apparmor::disposable_copy(&exe, &temp.canonicalize().unwrap_or(temp)),
        "installed through npm, guestpass runs from a fresh copy at a new path each time, and a systemd unit needs a binary path that stays. Install a release binary from https://github.com/tenuo-ai/guestpass/releases/latest and run `guestpass systemd-unit` from there"
    );
    let cwd = std::env::current_dir()?;
    print!("{}", render(&exe, &cwd, &args)?);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn base_args() -> SystemdUnit {
        SystemdUnit {
            project: PathBuf::from("/srv/app"),
            preset: Some("staging".into()),
            reads: vec![],
            read_dirs: vec![],
            lists: vec![],
            env_info: false,
            runs: vec![],
            upstreams: None,
            no_auto: false,
            telegram: true,
            control_file: None,
            evidence_dir: Some(PathBuf::from("/var/lib/guestpass/records")),
            seconds: Some(86_400),
            env_file: Some(PathBuf::from("/etc/guestpass/telegram.env")),
            system: false,
            user: None,
        }
    }

    #[test]
    fn renders_user_unit_with_preset_and_evidence_dir() {
        let unit = render(
            Path::new("/usr/local/bin/guestpass"),
            Path::new("/srv"),
            &base_args(),
        )
        .unwrap();
        assert!(unit.contains("WorkingDirectory=/srv/app\n"));
        assert!(unit.contains("EnvironmentFile=/etc/guestpass/telegram.env\n"));
        assert!(unit.contains(
            "ExecStart=\"/usr/local/bin/guestpass\" \"expose\" \"/srv/app\" \"--listen\" \"--keep-listening\" \"--preset\" \"staging\" \"--telegram\" \"--evidence-dir\" \"/var/lib/guestpass/records\" \"--seconds\" \"86400\"\n"
        ));
        assert!(unit.contains("WantedBy=default.target\n"));
        assert!(!unit.contains("\nUser="));
        assert!(unit.contains("UMask=0077\n"));
        assert!(unit.contains("KillSignal=SIGTERM\n"));
    }

    #[test]
    fn working_directory_is_written_unquoted() {
        let mut args = base_args();
        args.project = PathBuf::from("/srv/my app 100%");
        args.env_file = Some(PathBuf::from("/etc/guestpass/my env.env"));
        let unit = render(
            Path::new("/usr/local/bin/guestpass"),
            Path::new("/srv"),
            &args,
        )
        .unwrap();
        assert!(
            unit.contains("WorkingDirectory=/srv/my app 100%%\n"),
            "{unit}"
        );
        assert!(
            unit.contains("EnvironmentFile=/etc/guestpass/my env.env\n"),
            "{unit}"
        );
        assert!(unit.contains("TimeoutStopSec=60\n"));
    }

    #[test]
    fn a_path_ending_in_a_backslash_is_refused() {
        let mut args = base_args();
        args.project = PathBuf::from("/srv/app\\");
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_err()
        );
    }

    #[test]
    fn a_unit_without_a_way_to_answer_requests_is_refused() {
        let mut args = base_args();
        args.preset = None;
        args.telegram = false;
        args.reads = vec!["package.json".into()];
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_err()
        );
        args.control_file = Some(PathBuf::from("/run/user/1000/guestpass.json"));
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_ok()
        );
    }

    #[test]
    fn a_linked_evidence_dir_is_written_as_given() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = temp.path().join("records");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut args = base_args();
        args.evidence_dir = Some(PathBuf::from("records/"));
        let unit = render(Path::new("/usr/local/bin/guestpass"), temp.path(), &args).unwrap();
        assert!(
            unit.contains(&format!("\"--evidence-dir\" \"{}\"", link.display())),
            "{unit}"
        );
    }

    #[test]
    fn system_unit_requires_non_root_user() {
        let mut args = base_args();
        args.system = true;
        args.user = None;
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_err()
        );

        args.user = Some("root".into());
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_err()
        );

        args.user = Some("guestpass-svc".into());
        let unit = render(
            Path::new("/usr/local/bin/guestpass"),
            Path::new("/srv"),
            &args,
        )
        .unwrap();
        assert!(unit.contains("User=guestpass-svc\n"));
        assert!(unit.contains("WantedBy=multi-user.target\n"));
    }

    #[test]
    fn escapes_systemd_special_chars_and_blocks_directive_injection() {
        let mut args = base_args();
        args.preset = None;
        args.reads = vec!["logs/$HOME/%u.log".into()];
        let unit = render(
            Path::new("/usr/local/bin/guestpass"),
            Path::new("/srv"),
            &args,
        )
        .unwrap();
        assert!(unit.contains("\"logs/$$HOME/%%u.log\""));

        // Newline injection rejected.
        args.reads = vec!["ok.log\nExecStartPre=/bin/evil".into()];
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_err()
        );
    }

    #[test]
    fn requires_preset_or_scope() {
        let mut args = base_args();
        args.preset = None;
        assert!(
            render(
                Path::new("/usr/local/bin/guestpass"),
                Path::new("/srv"),
                &args
            )
            .is_err()
        );
    }
}
