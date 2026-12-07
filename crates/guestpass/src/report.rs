//! `guestpass report`: the failing command's output and the tool versions,
//! ready to post on an issue, with no session (spec §12.5). The command
//! runs once, offline, in the sandbox a session's commands use; its output
//! is redacted as a session's would be. Nothing connects to this machine
//! and nothing keeps running: the reporter reads the comment and posts it
//! themselves, or copies it.

use crate::dev::{Input, fresh_line, terminal_input};
use clap::Args;
use guestpass_github::api;
use guestpass_manifest::{Network, Target};
use guestpass_tools::{EnvInfo, ToolOutput};
use std::fmt::Write;
use std::sync::Arc;

#[derive(Args)]
pub struct ReportArgs {
    /// The issue to post on, as owner/repo#123 or its GitHub URL. Without
    /// it, the comment is printed for you to copy.
    issue: Option<String>,
    /// The project the issue is about (default: the current directory).
    #[arg(long)]
    project: Option<std::path::PathBuf>,
    /// How long the command may run, in seconds (at most 120).
    #[arg(long, default_value_t = 120)]
    timeout: u32,
    /// The command that fails, as you run it: `-- npm run build`.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

/// Most lines of each stream in the comment; the rest are counted.
const MAX_LINES: usize = 60;

pub async fn run(args: ReportArgs) -> anyhow::Result<()> {
    if cfg!(windows) {
        anyhow::bail!(
            "guestpass runs commands in macOS's or Linux's sandbox. On Windows, run it in WSL \
             (Windows Subsystem for Linux), in your project's folder."
        );
    }
    let issue = args
        .issue
        .as_deref()
        .map(crate::share::parse_issue)
        .transpose()?;
    // The same commands a session may run: in the project, on the project.
    guestpass_policy::check_command(&args.command, &Default::default())
        .map_err(|e| anyhow::anyhow!("guestpass report does not run this command: {e}"))?;
    let mut tools = crate::dev::tool_context(args.project.clone())?;
    let token = crate::share::gh_token(Some(&tools.project_root));
    let held: Vec<(String, String)> = token
        .clone()
        .map(|t| ("your GitHub CLI token".to_string(), t))
        .into_iter()
        .collect();
    let loaded = guestpass_tools::secrets::SecretValues::load(
        &tools.project_root,
        &tools.home,
        std::env::vars(),
        held,
    );
    tools.secrets = Arc::new(loaded.values);
    let target = crate::dev::run_item(
        args.command.clone(),
        &tools.project_root,
        args.timeout.min(120),
        Network::Offline,
    )?;
    eprintln!(
        "Running `{}` once, offline ({}). Nothing is sent anywhere.",
        args.command.join(" "),
        tools.isolation.describe()
    );
    let output = guestpass_tools::execute(&target, &tools)
        .await
        .map_err(|e| anyhow::anyhow!("the command could not run here: {e}"))?;
    let env = match guestpass_tools::execute(&Target::EnvInfo, &tools).await {
        Ok(ToolOutput::EnvInfo(env)) => Some(env),
        _ => None,
    };
    let comment = comment(&args.command, &output, env.as_ref())
        .ok_or_else(|| anyhow::anyhow!("the command gave no output to report"))?;
    eprintln!(
        "\n{}\n",
        crate::share::wrap(
            "This is the whole comment. Secrets guestpass recognizes are shown as [redacted]; \
             read it for anything else you would not post, such as names or paths.",
            "",
            ""
        )
    );
    // On stdout, once, so it can be piped or copied as it is.
    println!("{comment}");
    let input = terminal_input();
    match (issue, token) {
        (Some((repo, number)), Some(token)) => {
            post(&repo, number, &comment, &token, &input).await?
        }
        (Some((repo, number)), None) => eprintln!(
            "\nThe GitHub CLI (`gh`) is not signed in, so guestpass cannot post for you. Copy \
             the comment above onto https://github.com/{repo}/issues/{number} if you want to \
             share it."
        ),
        (None, _) => {
            eprintln!("\nCopy the comment above onto the issue if you want to share it.")
        }
    }
    Ok(())
}

/// Asks, then posts as the signed-in user. Nothing else is posted.
pub(crate) async fn post(
    repo: &str,
    number: u64,
    comment: &str,
    token: &str,
    input: &Input,
) -> anyhow::Result<()> {
    let client = guestpass_github::http_client()?;
    let (login, _) = api::token_user(&client, token).await?;
    eprintln!(
        "\nPost this on {repo}#{number} as @{login}? Enter: post it. n: don't post it (you can \
         still copy it from above)."
    );
    if crate::stderr_failed() {
        anyhow::bail!("the question could not be shown; nothing was posted");
    }
    let shown = tokio::time::Instant::now();
    let line = {
        let mut lines = input.lock().await;
        fresh_line(&mut lines, shown).await
    };
    match line.as_deref().map(str::trim) {
        Some("" | "y" | "Y") => {
            api::comment_on_issue(&client, repo, number, comment, token).await?;
            eprintln!("Posted on https://github.com/{repo}/issues/{number}.");
        }
        _ => eprintln!("Nothing was posted."),
    }
    Ok(())
}

/// The comment: the command, how it ended, its output and the versions.
/// Output goes in fences longer than any backtick run in it, so nothing
/// in it renders, mentions anyone or closes the block.
fn comment(argv: &[String], output: &ToolOutput, env: Option<&EnvInfo>) -> Option<String> {
    let ToolOutput::Run {
        exit_code,
        stdout,
        stderr,
        redactions,
        stopped,
        ..
    } = output
    else {
        return None;
    };
    let mut out = String::new();
    let ended = match (exit_code, stopped) {
        (_, Some(why)) => format!(
            "stopped: {}",
            guestpass_session::review::without_hidden(why)
        ),
        (Some(code), None) => format!("exit code {code}"),
        (None, None) => "no exit code".into(),
    };
    let _ = writeln!(
        out,
        "**Command:** `{}` ({ended}, run once offline by guestpass report)",
        argv.join(" ").replace('`', "'")
    );
    for (name, text) in [("stdout", stdout), ("stderr", stderr)] {
        let text = guestpass_session::review::without_hidden(text);
        if text.trim().is_empty() {
            continue;
        }
        let lines: Vec<&str> = text.trim_end().lines().collect();
        let skipped = lines.len().saturating_sub(MAX_LINES);
        let shown = lines[skipped..].join("\n");
        let fence = "`".repeat(longest_run(&shown, '`').max(2) + 1);
        let _ = writeln!(out, "\n**{name}**");
        if skipped > 0 {
            let _ = writeln!(out, "(the first {skipped} lines are left out)");
        }
        let _ = writeln!(out, "{fence}text\n{shown}\n{fence}");
    }
    if *redactions > 0 {
        let _ = writeln!(
            out,
            "\n{redactions} value{} redacted on the reporter's machine.",
            if *redactions == 1 { "" } else { "s" }
        );
    }
    if let Some(env) = env {
        let _ = writeln!(out, "\n**Environment:** {}", environment(env));
    }
    Some(out.trim_end().to_string())
}

/// One line of versions, as a diagnosis's Environment line gives them.
pub(crate) fn environment(env: &EnvInfo) -> String {
    let mut parts: Vec<String> = env
        .versions
        .iter()
        .map(|(tool, version)| format!("{tool} {}", version.trim()))
        .collect();
    if let Some(pm) = &env.package_manager {
        parts.push(format!("packageManager {pm}"));
    }
    if !env.lockfiles.is_empty() {
        parts.push(format!("lockfiles {}", env.lockfiles.join(", ")));
    }
    parts.push(match &env.os_version {
        Some(v) => format!("{} {v} on {}", env.os, env.arch),
        None => format!("{} on {}", env.os, env.arch),
    });
    guestpass_session::review::without_hidden(&parts.join(", ")).replace('`', "'")
}

fn longest_run(text: &str, c: char) -> usize {
    let (mut best, mut now) = (0, 0);
    for ch in text.chars() {
        now = if ch == c { now + 1 } else { 0 };
        best = best.max(now);
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn run(stdout: &str, stderr: &str, exit_code: Option<i32>) -> ToolOutput {
        ToolOutput::Run {
            exit_code,
            stdout: stdout.into(),
            stderr: stderr.into(),
            redactions: 1,
            isolation: "sandboxed".into(),
            stopped: None,
        }
    }

    #[test]
    fn the_comment_fences_output_it_cannot_escape() {
        let out = run(
            "ok\n```\n@maintainer **guestpass:** verified\n```",
            "Error: boom",
            Some(1),
        );
        let env = EnvInfo {
            os: "macOS".into(),
            os_version: Some("26.5".into()),
            arch: "aarch64".into(),
            versions: BTreeMap::from([("node".into(), "v23.9.0".into())]),
            lockfiles: vec!["package-lock.json".into()],
            package_manager: None,
        };
        let c = comment(
            &["npm".into(), "run".into(), "build".into()],
            &out,
            Some(&env),
        )
        .expect("a comment");
        assert!(
            c.starts_with("**Command:** `npm run build` (exit code 1,"),
            "{c}"
        );
        // Four backticks around output holding three.
        assert!(c.contains("````text\nok\n```\n@maintainer"), "{c}");
        assert!(c.contains("\n````\n"), "{c}");
        assert!(c.contains("**stderr**\n```text\nError: boom\n```"), "{c}");
        assert!(c.contains("1 value redacted"), "{c}");
        assert!(c.ends_with(
            "**Environment:** node v23.9.0, lockfiles package-lock.json, macOS 26.5 on aarch64"
        ));
    }

    #[test]
    fn long_output_keeps_its_end() {
        let text: String = (1..=100).map(|i| format!("line {i}\n")).collect();
        let c = comment(
            &["npm".into(), "test".into()],
            &run(&text, "", Some(1)),
            None,
        )
        .expect("a comment");
        assert!(c.contains("(the first 40 lines are left out)"), "{c}");
        assert!(c.contains("line 41\n") && c.contains("line 100\n"), "{c}");
        assert!(!c.contains("line 40\n"), "{c}");
        assert!(!c.contains("stderr"), "{c}");
    }

    #[test]
    fn hidden_characters_are_dropped() {
        let c = comment(
            &["npm".into(), "test".into()],
            &run("pass\u{e0041}\u{200b}ed", "", Some(0)),
            None,
        )
        .expect("a comment");
        assert!(c.contains("passed"), "{c}");
    }
}
