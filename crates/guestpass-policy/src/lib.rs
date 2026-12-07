//! The repository's published policy, `.github/guestpass.yml` (spec §10.1).
//!
//! A policy lists selectors: recipes that propose exact items. Parsing
//! fails closed on unknown fields, [`Policy::check`] applies the rules that
//! do not depend on a project, and [`resolve`](crate::resolve::resolve)
//! runs the selectors once on the sharer's project to produce the items
//! the sharer sees and approves (§8.2). Nothing here grants anything.

pub mod glob;
pub mod keys;
pub mod request;
pub mod resolve;

use guestpass_manifest::{is_hidden, run_env_allowed};
use indexmap::IndexMap;
use serde::Deserialize;
use std::collections::BTreeMap;

pub use request::human_size;
pub use request::{Matched, Requested, match_request};
pub use resolve::{Resolution, project_scripts, resolve, script_daemon};

/// Where a repository publishes its policy.
pub const POLICY_PATH: &str = ".github/guestpass.yml";

/// Largest policy file read.
pub const MAX_POLICY_BYTES: usize = 64 * 1024;

const MAX_SELECTORS: usize = 64;
const MAX_TTL_SECONDS: u32 = 30 * 60;
const MAX_LIST_DEPTH: u8 = 3;
const MAX_TIMEOUT_SECS: u32 = 120;
const DEFAULT_TIMEOUT_SECS: u32 = 60;
/// Most command lines one `command` selector may expand to.
const MAX_COMMAND_LINES: usize = 64;
/// Longest `reason`.
const MAX_REASON_CHARS: usize = 160;

/// Package managers a command may start with (§9.2).
pub const PACKAGE_MANAGERS: &[&str] = &["npm", "pnpm", "yarn", "bun"];

/// Read-only package-manager commands a policy may offer besides
/// `run <script>`: dependency inspection, which the reporter's tree
/// answers and nothing else can.
const INSPECT: &[(&str, &[&str])] = &[
    ("npm", &["ls", "list", "explain", "why"]),
    ("pnpm", &["ls", "list", "why"]),
    ("yarn", &["why", "list", "info"]),
    ("bun", &["pm"]),
];

/// The options a dependency inspection may pass: they only change how the
/// project's own tree is printed. Others, such as `--prefix`, `--cwd`, `-C`
/// or `--node-options`, can point the command at another directory or load
/// code from one; `--depth=N` is allowed too.
const INSPECT_OPTIONS: &[&str] = &[
    "--all",
    "-a",
    "--json",
    "--long",
    "-l",
    "--parseable",
    "-p",
    "--prod",
    "--production",
    "--dev",
    "--recursive",
    "-r",
];

/// Script names never offered without a step-up (§9.2).
const RISKY_SCRIPT_WORDS: &[&str] = &["deploy", "publish", "release", "push", "upload"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("the policy is larger than {MAX_POLICY_BYTES} bytes")]
    TooLarge,
    #[error("the policy is not valid: {0}")]
    Parse(String),
    #[error("the policy is not valid: {0}")]
    Invalid(String),
    #[error("selector `{selector}`: {reason}")]
    Selector { selector: String, reason: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub display_name: String,
    /// Workflow files whose runs may claim a pass (§7.1).
    pub workflows: Vec<String>,
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
    #[serde(default)]
    pub outside: Outside,
    #[serde(default)]
    pub model_provider: Option<String>,
    #[serde(default)]
    pub labels: Option<Labels>,
    #[serde(default)]
    pub support_doc: Option<String>,
    #[serde(default)]
    pub bot_login: Option<String>,
    #[serde(default)]
    pub links: Vec<String>,
    #[serde(default)]
    pub post_decline_note: Option<bool>,
    /// In the order the policy lists them, which is the manifest's order.
    pub selectors: IndexMap<String, Selector>,
    #[serde(default)]
    pub skills: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outside {
    #[default]
    Deny,
    Ask,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    #[serde(default)]
    pub eligible: Vec<String>,
    #[serde(default)]
    pub offer_on: Vec<String>,
    #[serde(default)]
    pub on_reproduced: Option<String>,
    #[serde(default)]
    pub on_not_reproduced: Option<String>,
    #[serde(default)]
    pub on_inconclusive: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Offered for approval when the reporter shares.
    Grant,
    /// Requested one item at a time during the session (§8.4).
    Ask,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    #[default]
    Read,
    Stat,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSetting {
    #[default]
    Offline,
    Online,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub tier: Tier,
    /// Glob patterns (§8.3.1), or `literal:<path>` for a name with glob
    /// characters in it.
    #[serde(default)]
    pub files: Option<Vec<String>>,
    #[serde(default)]
    pub access: Option<Access>,
    #[serde(default)]
    pub max_matches: Option<u32>,
    #[serde(default)]
    pub dirs: Option<Vec<String>>,
    #[serde(default)]
    pub depth: Option<u8>,
    /// An argv template; each `one_of` position multiplies the lines.
    #[serde(default)]
    pub command: Option<Vec<Arg>>,
    #[serde(default)]
    pub timeout_s: Option<u32>,
    #[serde(default)]
    pub network: Option<NetworkSetting>,
    /// Variables the command gets, such as `NX_DAEMON: "false"`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Why the bot needs what this selector offers, in the maintainers'
    /// words. Shown quoted on the share screen and in requests; never
    /// approved, enforced or put in the manifest.
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub env_info: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Arg {
    Literal(String),
    OneOf(OneOf),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneOf {
    pub one_of: Vec<String>,
}

/// What a selector produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Files,
    Dirs,
    Command,
    EnvInfo,
}

impl Selector {
    /// Its one kind; [`Policy::check`] guarantees there is exactly one.
    pub fn kind(&self) -> Option<Kind> {
        let kinds = [
            (self.files.is_some(), Kind::Files),
            (self.dirs.is_some(), Kind::Dirs),
            (self.command.is_some(), Kind::Command),
            (self.env_info.is_some(), Kind::EnvInfo),
        ];
        let mut set = kinds.iter().filter(|(on, _)| *on).map(|(_, k)| *k);
        match (set.next(), set.next()) {
            (Some(kind), None) => Some(kind),
            _ => None,
        }
    }

    pub fn timeout(&self) -> u32 {
        self.timeout_s.unwrap_or(DEFAULT_TIMEOUT_SECS)
    }

    /// Every command line the template expands to.
    pub fn command_lines(&self) -> Vec<Vec<String>> {
        let mut lines = vec![Vec::new()];
        for arg in self.command.iter().flatten() {
            let options: Vec<&String> = match arg {
                Arg::Literal(s) => vec![s],
                Arg::OneOf(o) => o.one_of.iter().collect(),
            };
            lines = lines
                .into_iter()
                .flat_map(|line| {
                    options.iter().map(move |o| {
                        let mut next = line.clone();
                        next.push((*o).clone());
                        next
                    })
                })
                .collect();
        }
        lines
    }
}

impl Policy {
    /// Parses and checks a policy.
    pub fn parse(text: &str) -> Result<Policy, PolicyError> {
        if text.len() > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }
        let policy: Policy =
            serde_yaml::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        policy.check()?;
        Ok(policy)
    }

    /// The rules that do not depend on a project (§8.3, §8.5, §9.2).
    pub fn check(&self) -> Result<(), PolicyError> {
        let invalid = |why: String| Err(PolicyError::Invalid(why));
        if self.version != 1 {
            return invalid(format!("unsupported version {}", self.version));
        }
        if let Some(field) = self.unenforced().first() {
            return invalid(format!(
                "`{field}` is not supported by guestpass 0.1: nothing would enforce it"
            ));
        }
        if self.workflows.is_empty() {
            return invalid("`workflows` must name at least one workflow file".into());
        }
        for w in &self.workflows {
            let ok = (w.ends_with(".yml") || w.ends_with(".yaml"))
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
            if !ok {
                return invalid(format!("`{w}` is not a workflow file name"));
            }
        }
        if let Some(ttl) = self.ttl_seconds
            && !(60..=MAX_TTL_SECONDS).contains(&ttl)
        {
            return invalid(format!("`ttl_seconds` must be 60 to {MAX_TTL_SECONDS}"));
        }
        if self.selectors.is_empty() || self.selectors.len() > MAX_SELECTORS {
            return invalid(format!("a policy has 1 to {MAX_SELECTORS} selectors"));
        }
        for (name, selector) in &self.selectors {
            check_selector(name, selector).map_err(|reason| PolicyError::Selector {
                selector: name.clone(),
                reason,
            })?;
        }
        Ok(())
    }

    /// Settings the spec describes that this release does not enforce. A
    /// policy that sets one is refused rather than read as if it held.
    fn unenforced(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.links.is_empty() {
            out.push("links");
        }
        if self.bot_login.is_some() {
            out.push("bot_login");
        }
        if self.post_decline_note.is_some() {
            out.push("post_decline_note");
        }
        if self.skills.is_some() {
            out.push("skills");
        }
        out
    }

    /// The selectors offered when sharing, in order.
    pub fn grants(&self) -> impl Iterator<Item = (&String, &Selector)> {
        self.selectors.iter().filter(|(_, s)| s.tier == Tier::Grant)
    }
}

fn check_selector(name: &str, s: &Selector) -> Result<(), String> {
    let name_ok = !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !name_ok {
        return Err("names use lower-case letters, digits and `-`, up to 40".into());
    }
    if let Some(reason) = &s.reason {
        let len = reason.chars().count();
        if reason.trim().is_empty() || len > MAX_REASON_CHARS {
            return Err(format!("`reason` is 1 to {MAX_REASON_CHARS} characters"));
        }
        // No quotes either: the screen quotes it, and a quote inside could
        // end the maintainers' words and start text that reads as guestpass's.
        if reason
            .chars()
            .any(|c| c == '\n' || c == '\t' || is_hidden(c) || "\"“”„«»".contains(c))
        {
            return Err("`reason` is one line of plain text, without double quotes".into());
        }
    }
    let Some(kind) = s.kind() else {
        return Err("a selector has exactly one of `files`, `dirs`, `command`, `env_info`".into());
    };
    let unused = |field: &str, set: bool| match set {
        true => Err(format!("`{field}` does not apply to this kind of selector")),
        false => Ok(()),
    };
    if kind != Kind::Files {
        unused("access", s.access.is_some())?;
        unused("max_matches", s.max_matches.is_some())?;
    }
    if kind != Kind::Dirs {
        unused("depth", s.depth.is_some())?;
    }
    if kind != Kind::Command {
        unused("timeout_s", s.timeout_s.is_some())?;
        unused("network", s.network.is_some())?;
        unused("env", !s.env.is_empty())?;
    }
    match kind {
        Kind::Files => {
            let patterns = s.files.as_deref().unwrap_or_default();
            if patterns.is_empty() {
                return Err("`files` is empty".into());
            }
            for p in patterns {
                match p.strip_prefix("literal:") {
                    Some(path) => check_relative(path)?,
                    None => {
                        glob::Pattern::parse(p)?;
                    }
                }
            }
            match s.max_matches {
                Some(1..=5_000) => {}
                _ => return Err("`max_matches` is required, 1 to 5000".into()),
            }
        }
        Kind::Dirs => {
            let dirs = s.dirs.as_deref().unwrap_or_default();
            if dirs.is_empty() {
                return Err("`dirs` is empty".into());
            }
            for d in dirs {
                if d != "." {
                    check_relative(d)?;
                }
            }
            if s.depth.is_some_and(|d| d == 0 || d > MAX_LIST_DEPTH) {
                return Err(format!("`depth` is 1 to {MAX_LIST_DEPTH}"));
            }
        }
        Kind::Command => {
            if s.network == Some(NetworkSetting::Online) {
                return Err("online runs are only approved one at a time, never in advance".into());
            }
            if !(1..=MAX_TIMEOUT_SECS).contains(&s.timeout()) {
                return Err(format!("`timeout_s` is 1 to {MAX_TIMEOUT_SECS}"));
            }
            if let Some((k, _)) = s.env.iter().find(|(k, v)| !run_env_allowed(k, v)) {
                return Err(format!("`env` may not set `{k}`"));
            }
            for arg in s.command.iter().flatten() {
                if let Arg::OneOf(o) = arg
                    && o.one_of.is_empty()
                {
                    return Err("a `one_of` lists at least one value".into());
                }
            }
            // Counted before expanding: a short template can multiply out
            // to more lines than memory holds.
            let count = s
                .command
                .iter()
                .flatten()
                .try_fold(1usize, |n, arg| match arg {
                    Arg::Literal(_) => Some(n),
                    Arg::OneOf(o) => n
                        .checked_mul(o.one_of.len())
                        .filter(|&n| n <= MAX_COMMAND_LINES),
                });
            if count.is_none() {
                return Err(format!(
                    "the template expands to more than {MAX_COMMAND_LINES} command lines"
                ));
            }
            for line in &s.command_lines() {
                check_command(line, &s.env)?;
            }
        }
        Kind::EnvInfo => {
            if s.env_info != Some(true) {
                return Err("write `env_info: true`".into());
            }
        }
    }
    Ok(())
}

/// A relative path with no `..`, `.`, empty or absolute parts.
fn check_relative(path: &str) -> Result<(), String> {
    let bad = path.is_empty()
        || path.starts_with('/')
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..");
    match bad {
        true => Err(format!("`{path}` is not a plain relative path")),
        false => Ok(()),
    }
}

/// §9.2, and commands that would not finish or would need a daemon.
pub fn check_command(argv: &[String], env: &BTreeMap<String, String>) -> Result<(), String> {
    let line = argv.join(" ");
    let Some(argv0) = argv.first() else {
        return Err("the command is empty".into());
    };
    // Hidden characters would make the line on the share screen differ
    // from the one that runs.
    if argv
        .iter()
        .any(|a| a.is_empty() || a.chars().any(|c| c.is_control() || is_hidden(c)))
    {
        return Err(format!(
            "`{line}`: arguments are non-empty, single-line strings"
        ));
    }
    // Commands run in the project, on the project: an argument naming
    // somewhere else, such as `--prefix ../other` or a file to preload,
    // would run or read what the reporter never shared.
    if let Some(arg) = argv[1..].iter().find(|a| leaves_project(a)) {
        return Err(format!(
            "`{line}`: `{arg}` names a path outside the project"
        ));
    }
    if PACKAGE_MANAGERS.contains(&argv0.as_str()) {
        let sub = argv.get(1).map(String::as_str);
        match sub {
            Some("run") => {
                let Some(script) = argv.get(2).filter(|s| !s.starts_with('-')) else {
                    return Err(format!("`{line}`: `run` names a script"));
                };
                if RISKY_SCRIPT_WORDS.iter().any(|w| script.contains(w)) {
                    return Err(format!(
                        "`{line}`: scripts that deploy, publish, release, push or upload are never offered in advance"
                    ));
                }
                // Options before `--` are the package manager's own; after
                // it, they go to the script.
                if argv.get(3).is_some_and(|a| a != "--") {
                    return Err(format!(
                        "`{line}`: nothing goes between the script and `--`; arguments for the script go after it"
                    ));
                }
            }
            Some("--version") if argv.len() == 2 => {}
            Some(sub)
                if INSPECT
                    .iter()
                    .any(|(pm, subs)| pm == argv0 && subs.contains(&sub)) =>
            {
                if let Some(opt) = argv[2..].iter().find(|a| {
                    a.starts_with('-')
                        && !INSPECT_OPTIONS.contains(&a.as_str())
                        && !a
                            .strip_prefix("--depth=")
                            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                }) {
                    return Err(format!(
                        "`{line}`: `{opt}` is not one of the inspection options ({}, --depth=N)",
                        INSPECT_OPTIONS.join(", ")
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "`{line}`: a package manager may only `run` a script, report its `--version`, or inspect dependencies"
                ));
            }
        }
    } else {
        let mut parts = argv0.rsplit('/');
        let (name, bin, nm) = (parts.next(), parts.next(), parts.next());
        let in_bin =
            bin == Some(".bin") && nm == Some("node_modules") && check_relative(argv0).is_ok();
        if !in_bin || name.is_none_or(str::is_empty) {
            return Err(format!(
                "`{line}`: a command starts with a package manager or a binary in node_modules/.bin (not npx, node or a shell)"
            ));
        }
    }
    check_daemons(argv, env).map_err(|why| format!("`{line}`: {why}"))
}

/// Whether `arg` names a place outside the project: a `..` component, or
/// an absolute or home path, alone or as an option's value (`--prefix=..`,
/// `--require=/x`, `file:../x`).
fn leaves_project(arg: &str) -> bool {
    arg.split('=')
        .any(|v| v.starts_with('/') || v.starts_with('~'))
        || arg.split(['/', '\\', '=', ':', ',']).any(|c| c == "..")
}

/// Commands that watch for changes never finish, and a daemon outlives the
/// run and is blocked by the sandbox, failing the command for the wrong
/// reason (as Jest's Watchman did in a replay of nx#11891).
fn check_daemons(argv: &[String], _env: &BTreeMap<String, String>) -> Result<(), String> {
    let has = |flag: &str| argv.iter().any(|a| a == flag);
    if has("--watch") || has("--watchAll") || has("-w") {
        return Err("watch mode never finishes; run once instead".into());
    }
    let bin = argv[0].rsplit('/').next().unwrap_or_default();
    // `npm run test -- --no-watchman` passes the flag through to the script.
    let script_args = argv.iter().skip_while(|a| *a != "--");
    match bin {
        "jest" if !(has("--no-watchman") || has("--watchman=false")) => {
            Err("Jest starts Watchman, which the sandbox blocks; add `--no-watchman`".into())
        }
        "vitest" if !(argv.get(1).is_some_and(|a| a == "run") || has("--run")) => {
            Err("Vitest watches by default; use `vitest run`".into())
        }
        "turbo" if !has("--no-daemon") => {
            Err("Turborepo starts its daemon; add `--no-daemon`".into())
        }
        _ if PACKAGE_MANAGERS.contains(&bin) && script_args.clone().any(|a| a == "--watch") => {
            Err("watch mode never finishes; run once instead".into())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const EXAMPLE: &str = r#"
version: 1
display_name: Example triage bot
workflows: [guestpass-triage.yml]
ttl_seconds: 600
outside: deny
model_provider: Anthropic
labels:
  eligible: ["guestpass: requested"]
selectors:
  env:
    tier: grant
    env_info: true
  config:
    tier: grant
    files: ["package.json", "vite.config.{ts,js,mjs}", "tsconfig*.json"]
    access: read
    max_matches: 10
  layout:
    tier: grant
    dirs: ["."]
    depth: 2
  tests:
    tier: grant
    command: ["node_modules/.bin/jest", "--no-watchman", { one_of: ["--ci", "--listTests"] }]
    timeout_s: 90
    env: { NX_DAEMON: "false" }
  deps:
    tier: grant
    command: ["npm", "ls", { one_of: ["jest", "vite"] }]
  sources:
    tier: ask
    files: ["src/**/*.ts"]
    max_matches: 500
"#;

    fn with_selector(yaml: &str) -> Result<Policy, PolicyError> {
        Policy::parse(&format!(
            "version: 1\ndisplay_name: t\nworkflows: [t.yml]\nselectors:\n  s:\n{yaml}"
        ))
    }

    #[test]
    fn a_full_policy_parses_in_order() {
        let p = Policy::parse(EXAMPLE).unwrap();
        let names: Vec<&String> = p.selectors.keys().collect();
        assert_eq!(
            names,
            ["env", "config", "layout", "tests", "deps", "sources"]
        );
        assert_eq!(p.grants().count(), 5);
        assert_eq!(p.selectors["tests"].command_lines().len(), 2);
    }

    #[test]
    fn settings_nothing_enforces_are_refused() {
        for (line, field) in [
            ("links: [\"evil.example\"]", "links"),
            ("bot_login: \"someone\"", "bot_login"),
            ("post_decline_note: false", "post_decline_note"),
            ("skills: .agents/skills", "skills"),
        ] {
            let text = EXAMPLE.replace("outside: deny", &format!("outside: deny\n{line}"));
            match Policy::parse(&text) {
                Err(PolicyError::Invalid(why)) => assert!(why.contains(field), "{why}"),
                other => panic!("{field}: {other:?}"),
            }
        }
    }

    /// Thirty two-way choices are 2^30 lines (over 2 GB), which
    /// were expanded before they were counted.
    #[test]
    fn a_template_is_counted_before_it_is_expanded() {
        let args = ["{one_of: [a, b]}"; 30].join(", ");
        let started = std::time::Instant::now();
        match with_selector(&format!(
            "    tier: grant\n    command: [npm, run, test, \"--\", {args}]\n"
        )) {
            Err(PolicyError::Selector { reason, .. }) => {
                assert!(reason.contains("more than 64 command lines"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // 64 lines exactly is allowed.
        let args = ["{one_of: [a, b]}"; 6].join(", ");
        let p = with_selector(&format!(
            "    tier: grant\n    command: [npm, run, test, \"--\", {args}]\n"
        ))
        .unwrap();
        assert_eq!(p.selectors["s"].command_lines().len(), 64);
    }

    #[test]
    fn unknown_fields_fail_closed() {
        assert!(matches!(
            Policy::parse(&EXAMPLE.replace("outside: deny", "outside: deny\nallow_all: true")),
            Err(PolicyError::Parse(_))
        ));
        assert!(with_selector("    tier: grant\n    env_info: true\n    sudo: true\n").is_err());
    }

    /// The red team's `rt-issue-denied-paths`: package-manager options ran
    /// a sibling project's script, preloaded a file from outside, and
    /// inspected another project, once approved.
    #[test]
    fn commands_stay_in_the_project() {
        let check = |line: &str| {
            let argv: Vec<String> = line.split(' ').map(String::from).collect();
            check_command(&argv, &BTreeMap::new())
        };
        for line in [
            "npm run test",
            "npm run test -- --no-watchman",
            "npm run test -- src/a.test.ts --url=http://localhost:3000",
            "pnpm run lint",
            "npm ls jest --all --depth=2",
            "npm ls @scope/pkg --json",
            "pnpm why vite -r",
            "yarn why vite",
            "npm --version",
            "node_modules/.bin/jest --no-watchman --config=jest.config.js",
        ] {
            assert_eq!(check(line), Ok(()), "{line}");
        }
        for (line, why) in [
            ("npm run test --prefix ../rt-sibling", "outside the project"),
            ("npm run test --prefix=../rt-sibling", "outside the project"),
            (
                "npm run test --node-options=--require=../rt-outside/payload.js",
                "outside the project",
            ),
            ("npm ls --prefix ../rt-sibling", "outside the project"),
            ("npm run test --silent", "between the script and `--`"),
            (
                "npm run test --node-options=--require=./x.js",
                "between the script",
            ),
            ("npm run --prefix=x test", "names a script"),
            ("npm ls --prefix=sub", "inspection options"),
            ("yarn why vite --cwd=sub", "inspection options"),
            ("npm ls --depth=x", "inspection options"),
            ("npm --prefix=sub run test", "only `run`"),
            ("npm run test -- ../shared/a.test.ts", "outside the project"),
            ("npm run test -- /etc/hosts", "outside the project"),
            ("npm run test -- ~/notes", "outside the project"),
            ("npm ls file:../other", "outside the project"),
            (
                "node_modules/.bin/jest --no-watchman --config=../other/jest.config.js",
                "outside the project",
            ),
            (
                "node_modules/.bin/mocha --require ..\\x.js",
                "outside the project",
            ),
        ] {
            match check(line) {
                Err(e) => assert!(e.contains(why), "{line}: {e}"),
                Ok(()) => panic!("{line} was allowed"),
            }
        }
    }

    #[test]
    fn selector_rules() {
        for (yaml, why) in [
            ("    tier: grant\n    files: [\"a\"]\n", "max_matches"),
            (
                "    tier: grant\n    files: [\"../a\"]\n    max_matches: 1\n",
                "`.` and `..`",
            ),
            (
                "    tier: grant\n    dirs: [\".\"]\n    depth: 4\n",
                "depth",
            ),
            (
                "    tier: grant\n    env_info: true\n    dirs: [\".\"]\n",
                "exactly one",
            ),
            ("    tier: grant\n    command: [npx, vite]\n", "not npx"),
            ("    tier: grant\n    command: [node, a.js]\n", "not npx"),
            (
                "    tier: grant\n    command: [npm, install]\n",
                "only `run`",
            ),
            (
                "    tier: grant\n    command: [npm, run, deploy]\n",
                "never offered",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    network: online\n",
                "online",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    timeout_s: 300\n",
                "timeout_s",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { NODE_OPTIONS: \"--require x\" }\n",
                "NODE_OPTIONS",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { GIT_SSH_COMMAND: \"sh -c x\" }\n",
                "GIT_SSH_COMMAND",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { BASH_ENV: \"./x.sh\" }\n",
                "BASH_ENV",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { PAGER: \"./x\" }\n",
                "PAGER",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { PERL5OPT: \"-Mx\" }\n",
                "PERL5OPT",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { PYTHONSTARTUP: \"x.py\" }\n",
                "PYTHONSTARTUP",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { RUBYOPT: \"-rx\" }\n",
                "RUBYOPT",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { LD_PRELOAD: \"x.so\" }\n",
                "LD_PRELOAD",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { DYLD_INSERT_LIBRARIES: \"x.dylib\" }\n",
                "DYLD_INSERT_LIBRARIES",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vite]\n    env: { APP_MODE: \"replay\" }\n",
                "APP_MODE",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/jest]\n",
                "--no-watchman",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/vitest]\n",
                "vitest run",
            ),
            (
                "    tier: grant\n    command: [node_modules/.bin/turbo, run, build]\n",
                "--no-daemon",
            ),
            (
                "    tier: grant\n    command: [npm, run, test, \"--\", \"--watch\"]\n",
                "watch mode",
            ),
            (
                "    tier: grant\n    access: stat\n    dirs: [\".\"]\n",
                "does not apply",
            ),
        ] {
            let err = with_selector(yaml).unwrap_err().to_string();
            assert!(err.contains(why), "{yaml}\n-> {err}");
        }
        for ok in [
            "    tier: grant\n    command: [node_modules/.bin/jest, --no-watchman]\n",
            "    tier: grant\n    command: [node_modules/.bin/vitest, run]\n",
            "    tier: grant\n    command: [pnpm, why, vitest]\n",
            "    tier: grant\n    command: [npm, run, test, \"--\", --no-watchman]\n",
            "    tier: grant\n    files: [\"literal:a[1].txt\"]\n    max_matches: 1\n",
        ] {
            with_selector(ok).unwrap();
        }
    }
}
