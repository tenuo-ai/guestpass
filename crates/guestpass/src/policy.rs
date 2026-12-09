//! `guestpass policy check` (spec §10.8): what a published policy resolves
//! to on a project, as a reporter sharing it would see.

use anyhow::Context;
use clap::{Args, Subcommand};
use guestpass_manifest::{Manifest, PolicyRef, Target};
use guestpass_policy::{POLICY_PATH, Policy, Resolution};
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum PolicyCommand {
    /// Check a policy file and show the items it gives a bot on a project.
    Check(CheckArgs),
}

#[derive(Args)]
pub struct CheckArgs {
    /// The policy file.
    #[arg(long, default_value = POLICY_PATH)]
    file: PathBuf,
    /// A project to resolve it on (default: the current directory).
    #[arg(long)]
    project: Option<PathBuf>,
}

pub fn run(command: PolicyCommand) -> anyhow::Result<()> {
    match command {
        PolicyCommand::Check(args) => check(args),
    }
}

fn check(args: CheckArgs) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(&args.file)
        .with_context(|| format!("cannot read {}", args.file.display()))?;
    let policy = Policy::parse(&text)?;
    let project = match args.project {
        Some(p) => p,
        None => std::env::current_dir()?,
    }
    .canonicalize()?;
    let (manifest, resolution) = resolve(
        &policy,
        &project,
        PolicyRef {
            source: args.file.display().to_string(),
            commit: "local".into(),
        },
    )?;
    println!(
        "{} ({} selectors) is valid. On {}:\n",
        args.file.display(),
        policy.selectors.len(),
        project.display()
    );
    print_manifest(&manifest, &resolution, true, &mut std::io::stdout())?;
    Ok(())
}

/// Resolves `policy` on `project` and builds the manifest from its
/// grant-tier selectors.
pub fn resolve(
    policy: &Policy,
    project: &Path,
    source: PolicyRef,
) -> anyhow::Result<(Manifest, Resolution)> {
    let path = std::env::var("PATH").ok();
    let resolution = guestpass_policy::resolve(policy, project, path.as_ref())?;
    // In the order reporters see, so the numbers match theirs.
    let groups = crate::approval::by_purpose(
        resolution.groups.clone(),
        &guestpass_policy::project_scripts(project),
    );
    let manifest = Manifest::from_groups(source, groups)?;
    Ok((manifest, resolution))
}

/// The manifest as the sharer reads it: every item by selector, then what
/// was found and kept out, and what the policy describes but could not
/// offer. `notes` lists the latter one by one, for maintainers; sharers
/// get a count.
pub fn print_manifest(
    manifest: &Manifest,
    resolution: &Resolution,
    notes: bool,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    let mut selector = "";
    for item in &manifest.items {
        if item.selector != selector {
            selector = &item.selector;
            writeln!(out, "  {selector}")?;
        }
        writeln!(out, "    [{:>3}] {}", item.id, describe(&item.target))?;
    }
    if manifest.items.is_empty() {
        writeln!(out, "  (no items)")?;
    }
    print_extras(resolution, notes, out)
}

/// What the policy found and kept out, what it asks for later, and what
/// does not apply here.
pub fn print_extras(
    resolution: &Resolution,
    notes: bool,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    if !resolution.never_shared.is_empty() {
        writeln!(
            out,
            "\n  Found here and never shared: {}",
            resolution.never_shared.join(", ")
        )?;
    }
    if !resolution.ask.is_empty() {
        writeln!(
            out,
            "  Asked one item at a time, not offered now: {}",
            resolution.ask.join(", ")
        )?;
    }
    match (notes, resolution.notes.len()) {
        (_, 0) => {}
        (true, _) => {
            for note in &resolution.notes {
                writeln!(out, "  Note: {note}")?;
            }
        }
        (false, n) => writeln!(
            out,
            "  {n} more {} in the policy {} not apply to this project.",
            if n == 1 { "item" } else { "items" },
            if n == 1 { "does" } else { "do" }
        )?,
    }
    Ok(())
}

/// One item in words.
pub fn describe(target: &Target) -> String {
    match target {
        Target::Mcp { server, tool, .. } => format!("mcp {server}/{tool}"),
        Target::EnvInfo => {
            "env_info: OS, runtime and package manager versions, lockfiles (read from files)".into()
        }
        Target::List { path, depth } => format!("list   {path} (names only, depth {depth})"),
        Target::Read { path, .. } => format!("read   {path}"),
        Target::Stat { path } => format!("stat   {path} (metadata only)"),
        Target::Run {
            argv,
            params,
            timeout_s,
            env,
            ..
        } => {
            let env: String = env.iter().map(|(k, v)| format!(", {k}={v}")).collect();
            let rendered = guestpass_manifest::format_run_command(argv, params);
            format!("run    {rendered} (offline, {timeout_s} s{env})")
        }
        target @ Target::Remote { timeout_s, .. } => format!(
            "run    {} (over SSH, {timeout_s} s)",
            guestpass_manifest::remote_summary(target).unwrap_or_default()
        ),
        target @ Target::SignIn { .. } => format!(
            "ssh    {}",
            guestpass_manifest::sign_in_summary(target).unwrap_or_default()
        ),
    }
}
