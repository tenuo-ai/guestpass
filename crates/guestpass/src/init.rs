//! `guestpass init` (spec §10.8): writes a starter `.github/guestpass.yml`
//! for the project's stack and the triage workflow pinned to this release,
//! then shows what the policy offers here and what is left to do.

use anyhow::{Context, bail};
use clap::Args;
use guestpass_manifest::{Manifest, PolicyRef};
use guestpass_policy::{POLICY_PATH, Policy};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub const WORKFLOW_FILE: &str = "guestpass-triage.yml";
pub const LABEL: &str = "guestpass: requested";

/// The labels guestpass uses: the request, and each outcome the post job
/// applies. Name, color and description.
pub const LABELS: &[(&str, &str, &str)] = &[
    (
        LABEL,
        "5319e7",
        "Ask the reporter to share a guestpass session",
    ),
    (
        "guestpass: reproduced",
        "0e8a16",
        "A guestpass session reproduced the problem",
    ),
    (
        "guestpass: not reproduced",
        "fbca04",
        "A guestpass session did not reproduce the problem",
    ),
    (
        "guestpass: inconclusive",
        "c5def5",
        "A guestpass session could not settle the cause",
    ),
];

#[derive(Args)]
pub struct InitArgs {
    /// The repository's root (default: the current directory).
    #[arg(long)]
    dir: Option<PathBuf>,
    /// The bot's name, shown to reporters (default: from package.json).
    #[arg(long)]
    name: Option<String>,
    /// Who reports bugs: people whose own projects use this repository's
    /// packages, or people running a checkout of it. Default: consumers
    /// if the repository publishes packages.
    #[arg(long = "for", value_enum)]
    mode: Option<Mode>,
    /// Replace files that already exist, and the generated part of an
    /// existing trust page section (its first paragraph is kept).
    #[arg(long)]
    force: bool,
    /// The repository to set up, as owner/name. Default: the `origin`
    /// remote on github.com, or the repository it is a fork of.
    #[arg(long)]
    repo: Option<String>,
    /// Where the "Why this repository uses guestpass" section goes,
    /// relative to the repository's root.
    #[arg(long, default_value = DEFAULT_SUPPORT_DOC)]
    support_doc: PathBuf,
    /// Create the label (and, on a terminal, set the secret through `gh`)
    /// without asking.
    #[arg(long)]
    yes: bool,
    /// Make no network calls: pin the release by tag, and leave the label
    /// and the secret to the checklist.
    #[arg(long, hide = true)]
    offline: bool,
    /// Show what init would write, what reporters would be offered and
    /// what the repository would still need, without writing anything or
    /// contacting GitHub.
    #[arg(long, conflicts_with = "yes")]
    preview: bool,
}

#[cfg(test)]
impl InitArgs {
    /// `guestpass init --offline` in `dir`, as the checks' tests run it.
    pub fn offline_for_tests(dir: PathBuf, mode: Option<Mode>) -> InitArgs {
        InitArgs {
            dir: Some(dir),
            name: None,
            mode,
            force: false,
            repo: None,
            support_doc: DEFAULT_SUPPORT_DOC.into(),
            yes: false,
            offline: true,
            preview: false,
        }
    }
}

/// Where the trust page section goes by default.
pub const DEFAULT_SUPPORT_DOC: &str = "SUPPORT.md";

/// The trust page section's heading, and its anchor on GitHub.
pub const TRUST_HEADING: &str = "Why this repository uses guestpass";
pub const TRUST_ANCHOR: &str = "why-this-repository-uses-guestpass";

/// The secret the workflow reads the model key from.
pub const SECRET: &str = "ANTHROPIC_API_KEY";

/// What `init` learned about the project.
#[derive(Debug, Default, PartialEq)]
pub struct Stack {
    pub name: Option<String>,
    pub package_manager: &'static str,
    /// Workspace globs, such as `packages/*`.
    pub workspaces: Vec<String>,
    /// Scripts safe to offer: they finish and change nothing outside.
    pub scripts: Vec<String>,
    /// Arguments some of them need passed through to finish in the
    /// sandbox, such as `-- --no-watchman` for Jest.
    pub script_args: std::collections::BTreeMap<String, Vec<String>>,
    /// Scripts left out, and why.
    pub skipped_scripts: Vec<(String, String)>,
    /// Tools found among the dependencies.
    pub tools: BTreeSet<&'static str>,
    /// Other well-known dependencies worth asking the tree about.
    pub frameworks: BTreeSet<&'static str>,
    /// Packages this repository publishes: named and not private.
    pub published: Vec<String>,
}

/// A framework or tool pack: the dependency that declares it, its short
/// name (the selector's), its config files, the command that runs it once
/// (if one finishes and is useful), variables for that run, and why the
/// bot would run it, in the maintainers' words.
pub struct Tool {
    pub dep: &'static str,
    pub name: &'static str,
    pub configs: &'static [&'static str],
    pub command: Option<&'static [&'static str]>,
    pub env: &'static [(&'static str, &'static str)],
    pub reason: &'static str,
}

const fn tool(dep: &'static str, name: &'static str, configs: &'static [&'static str]) -> Tool {
    Tool {
        dep,
        name,
        configs,
        command: None,
        env: &[],
        reason: "",
    }
}

pub const TOOLS: &[Tool] = &[
    Tool {
        command: Some(&["node_modules/.bin/jest", "--no-watchman", "--ci"]),
        reason: "Runs the tests once with Jest, as CI would, to show the failure as the reporter sees it.",
        ..tool("jest", "jest", &["jest.config.{js,cjs,mjs,ts,json}"])
    },
    Tool {
        command: Some(&["node_modules/.bin/vitest", "run"]),
        reason: "Runs the tests once with Vitest, to show the failure as the reporter sees it.",
        ..tool(
            "vitest",
            "vitest",
            &[
                "vitest.config.{js,mjs,cjs,ts,mts}",
                "vitest.workspace.{js,ts,json}",
            ],
        )
    },
    Tool {
        command: Some(&["node_modules/.bin/tsc", "--noEmit"]),
        reason: "Type-checks the project without writing output; type errors often name the cause.",
        ..tool("typescript", "tsc", &["tsconfig*.json"])
    },
    Tool {
        command: Some(&["node_modules/.bin/eslint", "."]),
        reason: "Lints the project as configured, to see the rule or parser error the reporter gets.",
        ..tool(
            "eslint",
            "eslint",
            &[
                "eslint.config.{js,cjs,mjs,ts}",
                ".eslintrc",
                ".eslintrc.{js,cjs,json,yml,yaml}",
            ],
        )
    },
    Tool {
        command: Some(&["node_modules/.bin/vite", "build"]),
        reason: "A Vite build shows plugin, config and dependency-resolution errors the way the reporter's setup produces them.",
        ..tool("vite", "vite", &["vite.config.{js,mjs,cjs,ts,mts}"])
    },
    Tool {
        command: Some(&["node_modules/.bin/next", "build"]),
        env: &[("NEXT_TELEMETRY_DISABLED", "1")],
        reason: "A Next.js build shows route, config and dependency errors the way the reporter's project hits them.",
        ..tool("next", "next", &["next.config.{js,mjs,cjs,ts}"])
    },
    Tool {
        command: Some(&["node_modules/.bin/nuxi", "build"]),
        env: &[("NUXT_TELEMETRY_DISABLED", "1")],
        reason: "A Nuxt build shows module and config errors the way the reporter's project hits them.",
        ..tool(
            "nuxt",
            "nuxt",
            &["nuxt.config.{js,mjs,ts}", "app.config.{js,mjs,ts}"],
        )
    },
    Tool {
        command: Some(&["node_modules/.bin/astro", "build"]),
        env: &[("ASTRO_TELEMETRY_DISABLED", "1")],
        reason: "An Astro build shows integration and config errors the way the reporter's project hits them.",
        ..tool("astro", "astro", &["astro.config.{js,mjs,cjs,ts,mts}"])
    },
    // SvelteKit builds with Vite: its config is what differs.
    tool(
        "@sveltejs/kit",
        "sveltekit",
        &["svelte.config.{js,mjs,cjs,ts}"],
    ),
    Tool {
        command: Some(&["node_modules/.bin/webpack"]),
        reason: "A webpack build shows loader and resolution errors the way the reporter's config produces them.",
        ..tool("webpack", "webpack", &["webpack.config.{js,cjs,mjs,ts}"])
    },
    tool(
        "@babel/core",
        "babel",
        &[
            ".babelrc",
            ".babelrc.{js,json}",
            "babel.config.{js,cjs,mjs,json}",
        ],
    ),
    tool(
        "prettier",
        "prettier",
        &[
            ".prettierrc",
            ".prettierrc.{js,cjs,json,yml,yaml}",
            "prettier.config.{js,cjs,mjs}",
        ],
    ),
    tool("rollup", "rollup", &["rollup.config.{js,mjs,ts}"]),
    tool("esbuild", "esbuild", &[]),
    Tool {
        command: Some(&["node_modules/.bin/turbo", "run", "build", "--no-daemon"]),
        reason: "Runs the monorepo's build through Turborepo, without its daemon, as the reporter would.",
        ..tool("turbo", "turbo", &["turbo.json"])
    },
    tool("nx", "nx", &["nx.json"]),
    tool("lerna", "lerna", &["lerna.json"]),
];

/// Dependencies whose resolved versions often explain a bug.
const FRAMEWORKS: &[&str] = &[
    "react",
    "react-dom",
    "vue",
    "svelte",
    "@angular/core",
    "next",
    "nuxt",
    "astro",
    "@sveltejs/kit",
    "express",
    "@types/node",
];

/// Script names offered. Variants such as `lint:fix` or `test:e2e` are
/// left to the maintainer: they may change files or need a browser.
const SCRIPTS: &[&str] = &[
    "build",
    "test",
    "lint",
    "typecheck",
    "type-check",
    "check",
    "compile",
];

/// Whether a script's command would not finish: it runs a server or a
/// watcher. Whole words are matched, so `server.ts` or `--preserveSymlinks`
/// is not taken for `serve`. A program is known by its name, whatever
/// folder it is run from.
fn never_finishes(body: &str) -> bool {
    let words: Vec<&str> = body
        .split(|c: char| c.is_whitespace() || "&;|\"'".contains(c))
        .filter(|w| !w.is_empty())
        .collect();
    fn name(word: &str) -> &str {
        word.rsplit('/').next().unwrap_or(word)
    }
    words.iter().any(|word| {
        let program = name(word);
        matches!(
            program,
            "serve" | "nodemon" | "http-server" | "live-server" | "start-storybook"
        ) || program.ends_with("dev-server")
            || *word == "-w"
            // With a value too, as in `--serve=8000` or `--servedir=www`.
            || *word == "--serve"
            || word.starts_with("--serve=")
            || word.starts_with("--servedir=")
            // `--watch`, `--watchAll` and the like, unless switched off.
            || (word.starts_with("--watch") && !word.ends_with("=false"))
    }) || words.windows(2).any(|w| {
        matches!(
            [name(w[0]), w[1]],
            ["storybook" | "next" | "nuxt" | "vite", "dev"]
        )
    })
}

pub async fn run(args: InitArgs) -> anyhow::Result<()> {
    let dir = match args.dir {
        Some(d) => d,
        None => std::env::current_dir()?,
    }
    .canonicalize()?;
    let stack = detect(&dir)?;
    // GitHub reads `.github/` at the repository's root, which may be above
    // the project (an app in `web/`): files go there, and the policy stays
    // relative to the project, where reporters run guestpass share.
    let root = git_toplevel(&dir).unwrap_or_else(|| dir.clone());
    // A preview contacts nothing: it pins by tag, as offline.
    let offline = args.offline || args.preview;
    let repo = resolve_repo(&dir, args.repo.as_deref(), offline, args.yes)?;
    let name = args
        .name
        .or_else(|| {
            repo.clone()
                .or_else(|| stack.name.clone())
                .map(|n| format!("{n} triage bot"))
        })
        .unwrap_or_else(|| "Triage bot".into());
    let mode = args.mode.unwrap_or(match stack.published.is_empty() {
        true => Mode::Checkout,
        false => Mode::Consumers,
    });
    let profile = Profile::of(&stack, mode);
    let source = || PolicyRef {
        source: POLICY_PATH.into(),
        commit: "local".into(),
    };
    // A checkout's policy is resolved here: once at the ceiling to size the
    // file selectors, then as written. Everything must hold before anything
    // is written.
    let (policy_text, preview) = match mode {
        Mode::Consumers => (policy(&profile, &name, &Limits::CONSUMERS), None),
        Mode::Checkout => {
            let wide = Policy::parse(&policy(&profile, &name, &Limits::default()))
                .context("the generated policy is not valid")?;
            let (found, _) = crate::policy::resolve(&wide, &dir, source())?;
            let text = policy(&profile, &name, &Limits::fitted(&found));
            let parsed = Policy::parse(&text).context("the generated policy is not valid")?;
            let preview = crate::policy::resolve(&parsed, &dir, source())?;
            (text, Some(preview))
        }
    };
    let support_doc = relative_doc(&args.support_doc)?;
    // The offer comment links to the trust page. A path, not an address:
    // the bot makes the link from the repository it runs in, so a renamed
    // repository's offers never point at its old name.
    let policy_text = with_support_doc(&policy_text, &format!("{support_doc}#{TRUST_ANCHOR}"));
    let policy = Policy::parse(&policy_text).context("the generated policy is not valid")?;
    let workflow_rel = format!(".github/workflows/{WORKFLOW_FILE}");
    let check_rel = format!(".github/workflows/{CHECK_WORKFLOW_FILE}");
    for rel in [
        POLICY_PATH,
        workflow_rel.as_str(),
        check_rel.as_str(),
        support_doc.as_str(),
    ] {
        refuse_links(&root, rel)?;
    }
    let existing: Vec<&str> = [POLICY_PATH, workflow_rel.as_str(), check_rel.as_str()]
        .into_iter()
        .filter(|rel| root.join(rel).symlink_metadata().is_ok())
        .collect();
    if let Some(rel) = existing.first()
        && !args.force
        && !args.preview
    {
        bail!(
            "{} already exists; review it, or run again with --force to replace it",
            root.join(rel).display()
        );
    }
    // Pinned to this release's commit, so the reference cannot move. Offline
    // the commit is unknown: the tag is pinned, which can move, and the
    // setup check says so until it is replaced.
    let pin = match offline {
        true => Pin::tag(env!("CARGO_PKG_VERSION")),
        false => Pin::lookup(env!("CARGO_PKG_VERSION"), &root).await?,
    };
    let workflow_text = workflow(&pin);
    let findings = guestpass_github::workflow::analyze(&workflow_text).findings;
    if !findings.is_empty() {
        bail!("the generated workflow would fail the reporter's check: {findings:?}");
    }
    let branch = default_branch(&root);
    let check_text = check_workflow(
        &pin,
        &branch,
        &support_doc,
        repo.as_deref().unwrap_or(&name),
    );

    let setup = Setup {
        files: vec![
            POLICY_PATH.to_string(),
            workflow_rel.clone(),
            check_rel.clone(),
            support_doc.clone(),
        ],
        label: Step::Todo,
        secret: Step::Todo,
        federation_incomplete: false,
        stale: close_automations(&root, &crate::check::guestpass_labels(&policy)),
        repo: repo.clone(),
    };
    if args.preview {
        println!("guestpass init --preview: nothing was written, and GitHub was not contacted.\n");
        println!(
            "{}",
            match (&repo, args.repo.is_some()) {
                (Some(repo), true) => format!("Repository: {repo}, from --repo."),
                (Some(repo), false) if args.offline => format!(
                    "Repository: {repo}, from the origin remote. Offline, init does not check \
                     whether it is a fork; --repo owner/name chooses."
                ),
                (Some(repo), false) => format!(
                    "Repository: {repo}, from the origin remote. If it is a fork, `guestpass init` \
                     asks whether to set up the repository it was forked from instead, which \
                     changes the bot's name and the commands below; --repo owner/name chooses."
                ),
                (None, _) => "Repository: none found (no origin remote on github.com); --repo \
                              owner/name names it."
                    .to_string(),
            }
        );
        if root != dir {
            println!(
                "The policy would describe the project in {}, where reporters run guestpass share.",
                dir.strip_prefix(&root).unwrap_or(&dir).display()
            );
        }
        let replaces = |rel: &str| match (existing.contains(&rel), args.force) {
            (true, true) => " (it exists: --force replaces it)",
            (true, false) => " (it exists: init stops unless you pass --force)",
            (false, _) => "",
        };
        let trust = match trust_outcome(&root, &support_doc, args.force)? {
            Trust::Created => format!("a new file with the \"{TRUST_HEADING}\" section"),
            Trust::Added => format!("the \"{TRUST_HEADING}\" section, added to its end"),
            Trust::Updated => format!(
                "the generated part of its \"{TRUST_HEADING}\" section; your first paragraph is kept"
            ),
            Trust::Kept => format!(
                "nothing: it already has the \"{TRUST_HEADING}\" section (after reviewing it, \
                 `guestpass check --dir . --fix` updates its generated part)"
            ),
        };
        println!("\nIt would write, in {}:", root.display());
        for (rel, what) in [
            (
                POLICY_PATH,
                format!(
                    "what the bot may ask reporters for, below{}",
                    replaces(POLICY_PATH)
                ),
            ),
            (
                workflow_rel.as_str(),
                format!(
                    "the bot: offers, sessions and posting, below{}",
                    replaces(&workflow_rel)
                ),
            ),
            (
                check_rel.as_str(),
                format!("the setup check, below{}", replaces(&check_rel)),
            ),
            (support_doc.as_str(), trust),
        ] {
            println!("  {rel:<40} {what}");
        }
        for (rel, text) in [
            (POLICY_PATH, &policy_text),
            (workflow_rel.as_str(), &workflow_text),
            (check_rel.as_str(), &check_text),
        ] {
            println!("\n{rel}, as it would be written:\n");
            for line in text.lines() {
                println!("    {line}");
            }
        }
        println!(
            "\nThe workflows pin guestpass {} by its tag here; {}.\n",
            pin.tag,
            match args.offline {
                true =>
                    "offline, `guestpass init` pins the tag too, and online it pins that \
                         release's commit",
                false => "`guestpass init` pins that release's commit instead",
            }
        );
        print_offer(preview.as_ref(), &stack, &profile, &policy)?;
        println!(
            "\nWhat the repository would still need:\n{}",
            checklist(&setup)
        );
        println!(
            "\nEach session's model requests are billed to the {SECRET} key. The bot's model \
             proxy ends a session at {} requests or {} tokens (input, cached and output together), \
             whichever comes first; what a session costs within that depends on the model and the \
             issue.\n\n\
             To write these files: guestpass init, with the same options and without --preview.",
            crate::model_proxy::MAX_REQUESTS,
            thousands(crate::model_proxy::MAX_SESSION_TOKENS)
        );
        return Ok(());
    }
    let new = !args.force;
    write_inside(&root, POLICY_PATH, &policy_text, new)?;
    write_inside(&root, &workflow_rel, &workflow_text, new)?;
    write_inside(&root, &check_rel, &check_text, new)?;
    // The maintainers' paragraph stays; the rest follows this policy.
    let existing = read_inside(&root, &support_doc)?.unwrap_or_default();
    let intro = find_block(&existing)
        .map(|b| b.intro)
        .filter(|i| !i.is_empty())
        .unwrap_or_else(|| DEFAULT_INTRO.to_string());
    let block = trust_block(
        &policy_text,
        &policy,
        repo.as_deref(),
        &support_doc,
        security_doc(&root),
        &intro,
    );
    let trust = write_trust_page(&root, &support_doc, &block, args.force)?;

    if root != dir {
        println!(
            "Wrote the files at the repository's root, {}; the policy describes the project in \
             {}, where reporters run guestpass share.",
            root.display(),
            dir.strip_prefix(&root).unwrap_or(&dir).display()
        );
    }
    println!(
        "Wrote {POLICY_PATH}, .github/workflows/{WORKFLOW_FILE} and \
         .github/workflows/{CHECK_WORKFLOW_FILE}; {} the \"{TRUST_HEADING}\" section {} \
         {support_doc}.\n",
        match trust {
            Trust::Added => "added",
            Trust::Created => "wrote",
            Trust::Updated => "updated the generated part of",
            Trust::Kept => "kept",
        },
        match trust {
            Trust::Kept | Trust::Updated => "in",
            _ => "to",
        }
    );
    if trust == Trust::Kept {
        println!(
            "The existing section was left as it is. After reviewing it, run \
             `guestpass check --dir . --fix` to update its generated part for this policy.\n"
        );
    }
    print_offer(preview.as_ref(), &stack, &profile, &policy)?;
    let mut setup = setup;
    if let Some(repo) = &repo
        && !args.offline
        && let Some(gh) = gh::Gh::find(&root)
        && gh.ready(repo)
    {
        finish_with_gh(&gh, repo, &mut setup, args.yes);
    }
    println!("\n{}", checklist(&setup));
    println!("\n{}", test_issue(repo.as_deref()));
    println!(
        "\n{}",
        afterwards(repo.as_deref(), &branch, &support_doc, &pin)
    );
    Ok(())
}

/// What reporters would be offered: on this checkout, item by item, or for
/// consumers' projects, selector by selector.
fn print_offer(
    preview: Option<&(Manifest, guestpass_policy::Resolution)>,
    stack: &Stack,
    profile: &Profile,
    policy: &Policy,
) -> anyhow::Result<()> {
    match preview {
        Some((manifest, resolution)) => {
            println!(
                "For reporters running a checkout of this repository ({} project, {}).\n\
                 On this checkout, a reporter would be offered:\n",
                stack.package_manager,
                describe_tools(&stack.tools)
            );
            crate::policy::print_manifest(manifest, resolution, true, &mut std::io::stdout())?;
        }
        None => {
            println!(
                "For reporters whose own projects use {} (any package manager; tools: {}).\n\
                 The bot is offered what each reporter's project has of these selectors:\n",
                stack
                    .published
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
                    + if stack.published.len() > 5 {
                        ", ..."
                    } else {
                        ""
                    },
                describe_tools(&profile.tools)
            );
            for (name, selector) in &policy.selectors {
                let tier = match selector.tier {
                    guestpass_policy::Tier::Grant => "offered when sharing",
                    guestpass_policy::Tier::Ask => "asked one item at a time",
                };
                println!("  {name:<14} {tier}");
            }
            println!(
                "\nTo see what it offers on a project that uses them:\n    guestpass policy check --project <path>\n\
                 If reporters run a checkout of this repository instead, use --for checkout."
            );
        }
    }
    for (script, why) in &stack.skipped_scripts {
        println!("Left out the `{script}` script: {why}.");
    }
    Ok(())
}

/// `n` with commas between thousands.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The default branch: `origin`'s, else the current branch, else `main`.
fn default_branch(dir: &Path) -> String {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    git(&["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
        .and_then(|r| r.strip_prefix("origin/").map(String::from))
        .or_else(|| git(&["branch", "--show-current"]))
        .unwrap_or_else(|| "main".into())
}

/// The badge, the topic, and keeping the pins current.
pub fn afterwards(repo: Option<&str>, branch: &str, support_doc: &str, pin: &Pin) -> String {
    let repo = repo.unwrap_or("<owner/repo>");
    let mut out = String::from("Once the setup check passes on GitHub:\n");
    let _ = writeln!(
        out,
        "  • Show it in your README; the badge links to the trust page:\n      \
         [![guestpass setup check](https://github.com/{repo}/actions/workflows/{CHECK_WORKFLOW_FILE}/badge.svg?branch={branch})](https://github.com/{repo}/blob/{branch}/{support_doc}#{TRUST_ANCHOR})"
    );
    let _ = writeln!(
        out,
        "  • Let people find repositories that use guestpass:\n      \
         gh repo edit {repo} --add-topic guestpass"
    );
    let _ = write!(
        out,
        "  • The workflows pin guestpass {}{}. To get pull requests for new releases, add to \
         .github/dependabot.yml:\n      \
         version: 2\n      \
         updates:\n        \
         - package-ecosystem: github-actions\n          \
         directory: /\n          \
         schedule:\n            \
         interval: weekly",
        pin.tag,
        match pin.at == pin.tag {
            true => " by its tag, which can be moved to other code: run `guestpass init --force` \
                     online to pin its commit"
                .to_string(),
            false => format!(" at its commit {}", &pin.at[..pin.at.len().min(12)]),
        }
    );
    out
}

/// How far setup got, for the checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Done,
    Todo,
}

/// What is set up and what is left.
#[derive(Debug, Clone)]
pub struct Setup {
    /// Files to commit and push.
    pub files: Vec<String>,
    pub label: Step,
    pub secret: Step,
    pub federation_incomplete: bool,
    /// Automations that close issues or mark them stale.
    pub stale: Vec<crate::check::Automation>,
    /// `owner/repo`, from the `origin` remote.
    pub repo: Option<String>,
}

/// With `gh` signed in: notes what is already there, and offers to create
/// the label and set the secret. The secret is typed into `gh`'s own
/// prompt; guestpass never sees it.
fn finish_with_gh(gh: &gh::Gh, repo: &str, setup: &mut Setup, yes: bool) {
    use std::io::IsTerminal;
    // gh's own hidden prompt needs both: with stdout redirected it reads
    // the secret from stdin with no prompt, and the terminal echoes it.
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    println!("\nWith gh, on {repo}:");
    let ask = |question: &str| -> bool {
        if yes {
            return true;
        }
        if !terminal {
            return false;
        }
        print!("{question} [y/N] ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok() && line.trim().eq_ignore_ascii_case("y")
    };
    let missing: Vec<&(&str, &str, &str)> = LABELS
        .iter()
        .filter(|(name, _, _)| !gh.has_label(repo, name))
        .collect();
    setup.label = match missing.is_empty() {
        true => Step::Done,
        false
            if ask(&format!(
                "Create the labels {} on {repo} with gh?",
                missing
                    .iter()
                    .map(|(n, _, _)| quote(n))
                    .collect::<Vec<_>>()
                    .join(", ")
            )) =>
        {
            match missing
                .iter()
                .all(|(name, color, about)| gh.create_label(repo, name, color, about))
            {
                true => Step::Done,
                false => Step::Todo,
            }
        }
        false => Step::Todo,
    };
    match gh.federation(repo) {
        Some(true) => {
            setup.secret = Step::Done;
            return;
        }
        Some(false) => {
            setup.secret = Step::Todo;
            setup.federation_incomplete = true;
            return;
        }
        None => {}
    }
    setup.secret = match gh.has_secret(repo, SECRET) {
        true => Step::Done,
        // gh reads the key from its own hidden prompt, so only on a terminal.
        false
            if terminal
                && ask(&format!(
                    "Set the {SECRET} secret on {repo} with gh (it asks for the key)?"
                )) =>
        {
            match gh.set_secret(repo, SECRET) {
                true => Step::Done,
                false => Step::Todo,
            }
        }
        false => Step::Todo,
    };
}

/// None means absent; Some(false) means incomplete and must not fall back to a key.
fn federation_configuration(vars: &serde_json::Value) -> Option<bool> {
    let vars = vars.as_array()?;
    let present = |name| {
        vars.iter().any(|v| {
            v["name"].as_str() == Some(name) && v["value"].as_str().is_some_and(|s| !s.is_empty())
        })
    };
    let rule = present("ANTHROPIC_FEDERATION_RULE_ID");
    let org = present("ANTHROPIC_ORGANIZATION_ID");
    (rule || org).then_some(rule && org)
}

/// The GitHub CLI, for the steps that change the repository's settings.
mod gh {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// The GitHub CLI init runs: a system or package-manager installation,
    /// never one the project could put on `PATH`. Without one, init gives
    /// its checklist of manual steps.
    pub struct Gh(PathBuf);

    impl Gh {
        /// The trusted installation for the repository at `root`.
        pub fn find(root: &Path) -> Option<Gh> {
            crate::share::trusted_gh(root).map(Gh)
        }

        fn quiet(&self, args: &[&str]) -> Option<std::process::Output> {
            Command::new(&self.0)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .ok()
        }

        /// The repository `repo` is a fork of, if gh can tell.
        pub fn fork_parent(&self, repo: &str) -> Option<String> {
            let out = self.quiet(&[
                "repo",
                "view",
                repo,
                "--json",
                "isFork,parent",
                "--jq",
                r#"select(.isFork) | "\(.parent.owner.login)/\(.parent.name)""#,
            ])?;
            let parent = String::from_utf8(out.stdout).ok()?.trim().to_string();
            (out.status.success() && parent.split('/').count() == 2 && !parent.contains("null"))
                .then_some(parent)
        }

        /// `gh` is installed, signed in, and can see `repo`.
        pub fn ready(&self, repo: &str) -> bool {
            self.quiet(&["repo", "view", repo, "--json", "name"])
                .is_some_and(|o| o.status.success())
        }

        pub fn has_label(&self, repo: &str, label: &str) -> bool {
            self.quiet(&[
                "label", "list", "--repo", repo, "--search", label, "--json", "name", "--jq",
                ".[].name",
            ])
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l == label)
            })
        }

        pub fn create_label(&self, repo: &str, label: &str, color: &str, about: &str) -> bool {
            self.quiet(&[
                "label",
                "create",
                label,
                "--repo",
                repo,
                "--color",
                color,
                "--description",
                about,
                "--force",
            ])
            .is_some_and(|o| o.status.success())
        }

        /// Only the names of the repository's secrets are listed.
        pub fn has_secret(&self, repo: &str, name: &str) -> bool {
            self.quiet(&[
                "secret", "list", "--repo", repo, "--json", "name", "--jq", ".[].name",
            ])
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l == name)
            })
        }

        pub fn federation(&self, repo: &str) -> Option<bool> {
            let out = self.quiet(&["variable", "list", "--repo", repo, "--json", "name,value"])?;
            if !out.status.success() {
                return None;
            }
            let vars: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
            super::federation_configuration(&vars)
        }

        /// `gh secret set` with this terminal, so gh asks for the value itself.
        pub fn set_secret(&self, repo: &str, name: &str) -> bool {
            Command::new(&self.0)
                .args(["secret", "set", name, "--repo", repo])
                .status()
                .is_ok_and(|s| s.success())
        }
    }
}

/// The trust page's place, relative to the repository's root, in `/`
/// form: no absolute paths or `..`.
fn relative_doc(path: &Path) -> anyhow::Result<String> {
    let text = path.to_string_lossy().replace('\\', "/");
    if path.is_absolute() || text.split('/').any(|c| c == ".." || c.is_empty()) {
        bail!(
            "--support-doc is a path inside the repository, such as SUPPORT.md or docs/SUPPORT.md"
        );
    }
    Ok(text.trim_start_matches("./").to_string())
}

/// The policy with `support_doc` set, after `model_provider`.
fn with_support_doc(policy: &str, url: &str) -> String {
    let line = format!("support_doc: {}\n", quote(url));
    match policy.find("model_provider:") {
        Some(at) => {
            let end = policy[at..].find('\n').map_or(policy.len(), |i| at + i + 1);
            format!("{}{line}{}", &policy[..end], &policy[end..])
        }
        None => format!("{line}{policy}"),
    }
}

/// The repository's security policy, if it has one.
fn security_doc(dir: &Path) -> Option<String> {
    ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"]
        .into_iter()
        .find(|p| dir.join(p).is_file())
        .map(String::from)
}

/// What happened to the trust page section.
#[derive(Debug, PartialEq, Eq)]
pub enum Trust {
    /// A new file.
    Created,
    /// Appended to an existing file.
    Added,
    /// The generated part of an existing section was replaced.
    Updated,
    /// The file already had the section; it was left as it is.
    Kept,
}

/// The trust page block's markers. What lies between `generated` and
/// `end` is rendered from the policy and checked by `guestpass check`
/// (`support.current`); the maintainers' paragraph above it is theirs.
pub const BLOCK_BEGIN: &str = "<!-- guestpass:begin";
pub const BLOCK_GENERATED: &str = "<!-- guestpass:generated -->";
pub const BLOCK_END: &str = "<!-- guestpass:end -->";
/// The version of the generated text, in the begin marker.
pub const TRUST_TEMPLATE: u32 = 2;

/// The maintainers' paragraph, until they write their own.
pub const DEFAULT_INTRO: &str = "Some bugs only show up on the reporter's machine. When we cannot \
reproduce one, a maintainer may label the issue `guestpass: requested` and ask you to share a \
guestpass session. Our triage bot then looks at your project, only as far as you allow, and posts \
a diagnosis after you have reviewed it. It is always optional.";

/// The promises maintainers publish with the page (Good Guest pledge v1).
/// Code cannot check them; `guestpass check` checks they are published.
pub const PLEDGE: &[(&str, &str)] = &[
    (
        "We ask; we don't push.",
        "A maintainer applies the label, and nobody chases. The bot comments once.",
    ),
    (
        "No is a fine answer.",
        "Declining, removing passages or not running guestpass never closes the issue or \
         lowers its priority. A public reproduction still works.",
    ),
    (
        "Nothing more in private.",
        "We never ask for the kept diagnosis, removed passages or anything else from your \
         machine, and never ask you to run anything except the guestpass commands in the bot's offer.",
    ),
    (
        "A person reads it.",
        "The bot labels the issue with the session's result. No automation closes an issue on \
         that label; a maintainer reads the diagnosis and decides.",
    ),
    (
        "Changes in public.",
        "Changes to the policy are commits that say what the bot gains.",
    ),
    (
        "We answer concerns",
        "through the contact below, and we remove this section and the badge if we stop \
         keeping these promises.",
    ),
];

/// SHA-256 of the policy file as written, in hex.
pub fn policy_sha256(policy_text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(policy_text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A trust page block found in a file.
#[derive(Debug, PartialEq, Eq)]
pub struct Block {
    /// Byte range of the whole block, markers included.
    pub range: std::ops::Range<usize>,
    pub template: Option<u32>,
    pub policy_sha256: Option<String>,
    /// The maintainers' paragraph.
    pub intro: String,
    /// Everything after the generated marker, up to the end marker.
    pub generated: String,
}

/// The block in `text`, if it has one with all three markers.
pub fn find_block(text: &str) -> Option<Block> {
    let start = text.find(BLOCK_BEGIN)?;
    let header_end = start + text[start..].find("-->")? + 3;
    let header = &text[start..header_end];
    let field = |name: &str| {
        header
            .split_whitespace()
            .find_map(|w| w.strip_prefix(&format!("{name}=")))
            .map(String::from)
    };
    let generated_at = start + text[start..].find(BLOCK_GENERATED)?;
    let end_at = generated_at + text[generated_at..].find(BLOCK_END)?;
    let generated = text[generated_at + BLOCK_GENERATED.len()..end_at]
        .trim_start_matches('\n')
        .to_string();
    // The paragraph between the heading's editing note and the generated
    // marker.
    let between = &text[header_end..generated_at];
    let intro = match between.rfind("-->") {
        Some(i) => &between[i + 3..],
        None => between
            .trim_start()
            .strip_prefix(&format!("## {TRUST_HEADING}"))
            .unwrap_or(between),
    };
    Some(Block {
        range: start..end_at + BLOCK_END.len(),
        template: field("template").and_then(|t| t.parse().ok()),
        policy_sha256: field("policy-sha256"),
        intro: intro.trim().to_string(),
        generated,
    })
}

/// The whole block for `policy`, with `intro` as the maintainers' paragraph.
pub fn trust_block(
    policy_text: &str,
    policy: &Policy,
    repo: Option<&str>,
    support_doc: &str,
    security: Option<String>,
    intro: &str,
) -> String {
    format!(
        "{BLOCK_BEGIN} template={TRUST_TEMPLATE} policy-sha256={} -->\n\
         ## {TRUST_HEADING}\n\n\
         <!-- Maintainers: the next paragraph is yours to edit. The rest is generated from \
         .github/guestpass.yml; after changing the policy, run `guestpass check --fix` to update \
         it. -->\n\
         {intro}\n\n\
         {BLOCK_GENERATED}\n\
         {}{BLOCK_END}\n",
        policy_sha256(policy_text),
        trust_generated(policy, repo, support_doc, security)
    )
}

/// What [`write_trust_page`] would do to `rel`, without writing.
pub fn trust_outcome(root: &Path, rel: &str, replace: bool) -> anyhow::Result<Trust> {
    let heading = format!("## {TRUST_HEADING}");
    Ok(match read_inside(root, rel)? {
        Some(text) => match find_block(&text) {
            Some(_) if replace => Trust::Updated,
            Some(_) => Trust::Kept,
            None if text.lines().any(|l| l.trim() == heading) => Trust::Kept,
            None => Trust::Added,
        },
        None => Trust::Created,
    })
}

/// Adds the block to `root/rel`. A file that already has the section
/// keeps it, unless `replace`: then the block between its markers is
/// replaced (build `block` with the existing intro to keep it). Writes only
/// plain files inside `root`.
pub fn write_trust_page(
    root: &Path,
    rel: &str,
    block: &str,
    replace: bool,
) -> anyhow::Result<Trust> {
    let heading = format!("## {TRUST_HEADING}");
    match read_inside(root, rel)? {
        Some(text) => match find_block(&text) {
            Some(b) if replace => {
                let updated = format!(
                    "{}{}{}",
                    &text[..b.range.start],
                    block.trim_end(),
                    &text[b.range.end..]
                );
                write_inside(root, rel, &updated, false)?;
                Ok(Trust::Updated)
            }
            Some(_) => Ok(Trust::Kept),
            // A section from before the markers: left for the maintainer.
            None if text.lines().any(|l| l.trim() == heading) => Ok(Trust::Kept),
            None => {
                let sep = match text.ends_with("\n\n") {
                    true => "",
                    false if text.ends_with('\n') => "\n",
                    false => "\n\n",
                };
                write_inside(root, rel, &format!("{text}{sep}{block}"), false)?;
                Ok(Trust::Added)
            }
        },
        None => {
            write_inside(root, rel, &format!("# Support\n\n{block}"), true)?;
            Ok(Trust::Created)
        }
    }
}

/// The generated part of the trust page: what the bot may use and never
/// use, how the reporter stays in control, the pledge, how to check it,
/// and how to report a concern. Rendered from the policy so that it stays
/// true; `guestpass check` compares it byte for byte.
pub fn trust_generated(
    policy: &Policy,
    repo: Option<&str>,
    support_doc: &str,
    security: Option<String>,
) -> String {
    // Links that work from the page's own folder, under any repository
    // name.
    let link = |path: &str| format!("{}{path}", "../".repeat(support_doc.matches('/').count()));
    let mut p = String::new();
    let _ = writeln!(p, "### What the bot may use\n");
    let reasons = |tier: guestpass_policy::Tier| -> Vec<String> {
        policy
            .selectors
            .iter()
            .filter(|(_, s)| s.tier == tier)
            .map(|(name, s)| match &s.reason {
                Some(r) => format!("- **{name}**: {r}"),
                None => format!("- **{name}**"),
            })
            .collect()
    };
    let _ = writeln!(
        p,
        "Offered when you share; you see each file and command first and can remove any of them:\n\n{}\n",
        reasons(guestpass_policy::Tier::Grant).join("\n")
    );
    let ask = reasons(guestpass_policy::Tier::Ask);
    if !ask.is_empty() {
        let _ = writeln!(
            p,
            "Asked for one item at a time, each shown to you and approved or refused by you:\n\n{}\n",
            ask.join("\n")
        );
    }
    let outside = match policy.outside {
        guestpass_policy::Outside::Deny => "is refused without asking you",
        guestpass_policy::Outside::Ask => {
            "can only be asked for, one item at a time, with your answer"
        }
    };
    // Named from the lists the sandbox and the file tools enforce, so the
    // page claims no more than they do.
    let home: Vec<String> = guestpass_sandbox::HOME_SECRETS
        .iter()
        .map(|p| format!("`~/{p}`"))
        .collect();
    let _ = writeln!(
        p,
        "### What it can never use\n\n\
         - Secret files in your project, even if the bot asks: `.env` and `.env.*`, `.npmrc`, \
         `.pypirc`, `.netrc`, `pip.conf`, `.vercel`, `.wrangler`, private keys (`*.pem`, `*.key`, \
         `*.p12`, `*.pfx`, SSH keys) and git's stored credentials. Commands it runs cannot read \
         them either, except on Linux machines whose sandbox is weaker, which guestpass tells \
         you before you share.\n\
         - Credentials in your home folder: {}, which commands cannot read either, with the same \
         exception. Other files in your home folder are never offered for reading, but commands \
         may be able to read some of them on some systems.\n\
         - Anything the policy above does not list, which {outside}.\n",
        home.join(", ")
    );
    let provider = policy
        .model_provider
        .as_deref()
        .unwrap_or("its model provider");
    let requested = crate::share::labels(policy)
        .iter()
        .map(|l| format!("`{l}`"))
        .collect::<Vec<_>>()
        .join(" or ");
    let _ = writeln!(
        p,
        "### How you stay in control\n\n\
         - A session starts only on an issue labelled {requested}, which people with triage \
         access to this repository apply. `guestpass check` fails if an issue form or a workflow \
         here applies it automatically; it cannot see apps installed on the repository.\n\
         - Commands run your project's own code. They run offline, in a sandbox, with the secret \
         files above unreadable; guestpass tells you before you share if your machine's sandbox is \
         weaker.\n\
         - Your own secret values are replaced with `[redacted]` in anything sent.\n\
         - You see every call as it happens and can stop at any time with Ctrl-C.\n\
         - Nothing is posted until you have reviewed the diagnosis; you can remove passages or decline.\n\
         - What the bot reads goes to this repository's GitHub Actions run and to {provider} for analysis.\n"
    );
    let _ = writeln!(p, "### Our Good Guest pledge (v1)\n");
    for (n, (title, text)) in PLEDGE.iter().enumerate() {
        let _ = writeln!(p, "{}. **{title}** {text}", n + 1);
    }
    let _ = writeln!(
        p,
        "\nThese are promises, not something code can check; `guestpass check` checks only that \
         they are published here.\n"
    );
    let target = repo.unwrap_or("<owner/repo>");
    let runs = match repo {
        Some(repo) => format!(
            " The latest result is [this repository's setup check](https://github.com/{repo}/actions/workflows/{CHECK_WORKFLOW_FILE})."
        ),
        None => String::new(),
    };
    let _ = writeln!(
        p,
        "### Check it yourself\n\n\
         - `guestpass check {target}` checks this repository's setup against guestpass's rules: \
         the policy, the workflows and this page.{runs}\n\
         - Before you share, guestpass checks that the job that connects to you runs only a released \
         guestpass Action, on GitHub's own machines, and shows you the result.\n\
         - Anyone can check a posted diagnosis with `guestpass verify <comment link>`: who ran the \
         session, every call, and that you approved the text.\n\
         - The policy is [.github/guestpass.yml]({}) and the workflow is \
         [.github/workflows/{WORKFLOW_FILE}]({}); every change to either is in the repository's history.\n",
        link(POLICY_PATH),
        link(&format!(".github/workflows/{WORKFLOW_FILE}"))
    );
    let never = crate::NEVER_ASK
        .strip_prefix("Guestpass will never ask you to: ")
        .unwrap_or(crate::NEVER_ASK);
    let _ = writeln!(
        p,
        "### What guestpass will never ask you to do\n\n{}\n",
        never[..1].to_uppercase() + &never[1..]
    );
    let report = match (security, repo) {
        (Some(path), _) => format!("see [our security policy]({})", link(&path)),
        (None, Some(repo)) => format!(
            "use [GitHub's private vulnerability reporting](https://github.com/{repo}/security/advisories/new)"
        ),
        (None, None) => "use GitHub's private vulnerability reporting on this repository".into(),
    };
    let _ = writeln!(
        p,
        "### Reporting a security concern\n\nIf something about a session worries you, {report}. \
         For guestpass itself, see https://github.com/tenuo-ai/guestpass/security."
    );
    p
}

/// What is done and what is left, in order.
pub fn checklist(s: &Setup) -> String {
    let mark = |step: Step| match step {
        Step::Done => "✓",
        Step::Todo => "•",
    };
    let repo = s.repo.as_deref().unwrap_or("<owner/repo>");
    let mut out = String::from("Checklist:\n");
    let _ = writeln!(
        out,
        "  • Review, commit and push to the default branch: {}.",
        s.files.join(", ")
    );
    let _ = match s.secret {
        Step::Done => writeln!(
            out,
            "  {} Model authentication is configured.",
            mark(Step::Done)
        ),
        Step::Todo if s.federation_incomplete => writeln!(
            out,
            "  {} Complete federation: set both ANTHROPIC_FEDERATION_RULE_ID and ANTHROPIC_ORGANIZATION_ID repository variables. An API key cannot replace an incomplete federation configuration.",
            mark(Step::Todo)
        ),
        Step::Todo => writeln!(
            out,
            "  {} Add an Anthropic API key as the {SECRET} secret. A key in its own Anthropic \
             workspace with a spend limit caps what sessions can cost:\n      gh secret set {SECRET} --repo {repo}",
            mark(Step::Todo)
        ),
    };
    let _ = match s.label {
        Step::Done => writeln!(
            out,
            "  {} The labels exist: {}.",
            mark(Step::Done),
            LABELS
                .iter()
                .map(|(n, _, _)| quote(n))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Step::Todo => writeln!(
            out,
            "  {} Create the label maintainers apply to request a session, and the outcome labels:\n{}",
            mark(Step::Todo),
            LABELS
                .iter()
                .map(|(n, color, about)| format!(
                    "      gh label create {} --repo {repo} --color {color} --description {}",
                    quote(n),
                    quote(about)
                ))
                .collect::<Vec<_>>()
                .join("\n")
        ),
    };
    // Only those that do not already leave every guestpass label alone.
    for a in &s.stale {
        let _ = writeln!(
            out,
            "  • {} may close issues waiting for a session or labelled with a result; {}",
            a.file, a.patch
        );
    }
    out.push_str(
        "\nGuestpass never closes issues. A maintainer applies the label, the bot posts the command \
         once, and the reporter shares from their own machine.",
    );
    out
}

/// A test issue for the maintainer to open themselves, and the steps to
/// try a whole session with it.
pub fn test_issue(repo: Option<&str>) -> String {
    let repo = repo.unwrap_or("<owner/repo>");
    format!(
        "Try it end to end once the checklist is done:\n  \
         1. Open an issue on {repo} yourself (the bot answers only an issue's author):\n       \
         Title: guestpass test: does the triage bot connect?\n       \
         Body:  This is a test of guestpass, our triage bot for bugs we cannot reproduce. \
         Nothing needs fixing; it can be closed after the test.\n  \
         2. Apply the label {}. The bot comments once with the command.\n  \
         3. In a project with node_modules (this checkout works), run:\n       \
         guestpass share {repo}#<issue number>\n     \
         Approve the items, watch the calls, review the diagnosis and post or decline it.",
        quote(LABEL)
    )
}

fn describe_tools(tools: &BTreeSet<&str>) -> String {
    match tools.is_empty() {
        true => "no known tools found".into(),
        false => tools.iter().copied().collect::<Vec<_>>().join(", "),
    }
}

/// Reads `package.json`, the lockfile and the workspace config.
pub fn detect(dir: &Path) -> anyhow::Result<Stack> {
    let text = std::fs::read_to_string(dir.join("package.json")).map_err(|_| {
        anyhow::anyhow!(
            "no package.json in {}. guestpass init supports npm, pnpm, Yarn and Bun projects; run it at the repository's root",
            dir.display()
        )
    })?;
    let pkg: Value = serde_json::from_str(&text).context("package.json is not valid JSON")?;
    let mut stack = Stack {
        name: pkg["name"]
            .as_str()
            .map(|n| n.trim_start_matches('@').to_string()),
        package_manager: package_manager(dir, &pkg),
        ..Stack::default()
    };
    stack.workspaces = workspaces(dir, &pkg);
    // In a monorepo the tools are often declared by the packages.
    let mut deps: BTreeSet<String> = BTreeSet::new();
    let mut manifests = vec![pkg.clone()];
    manifests.extend(workspace_manifests(dir, &stack.workspaces));
    for manifest in &manifests {
        if let Some(name) = manifest["name"].as_str()
            && manifest["private"] != Value::Bool(true)
        {
            stack.published.push(name.to_string());
        }
        for field in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(map) = manifest[field].as_object() {
                deps.extend(map.keys().cloned());
            }
        }
    }
    // The main package first: unscoped, then shortest (`vite` before
    // `@vitejs/plugin-react`).
    stack
        .published
        .sort_by_key(|n| (n.starts_with('@'), n.len(), n.clone()));
    stack.published.dedup();
    for t in TOOLS {
        if deps.contains(t.dep) {
            stack.tools.insert(t.name);
        }
    }
    for dep in FRAMEWORKS {
        if deps.contains(*dep) {
            stack.frameworks.insert(*dep);
        }
    }
    if let Some(scripts) = pkg["scripts"].as_object() {
        for (name, body) in scripts {
            let body = format!(" {} ", body.as_str().unwrap_or_default());
            let offered = SCRIPTS.contains(&name.as_str());
            let argv: Vec<String> = vec![stack.package_manager.into(), "run".into(), name.clone()];
            if !offered
                || never_finishes(&body)
                || guestpass_policy::check_command(&argv, &Default::default()).is_err()
            {
                continue;
            }
            // The same check the share screen makes: a watcher or a daemon
            // would hang or fail in the sandbox. Passed-through flags fix
            // the common ones; otherwise the script is left out.
            match guestpass_policy::script_daemon(&body, &argv) {
                None => stack.scripts.push(name.clone()),
                Some(why) => match fixing_args(why) {
                    Some(extra)
                        if guestpass_policy::script_daemon(
                            &body,
                            &[argv.clone(), extra.clone()].concat(),
                        )
                        .is_none() =>
                    {
                        stack.scripts.push(name.clone());
                        stack.script_args.insert(name.clone(), extra);
                    }
                    _ => stack.skipped_scripts.push((name.clone(), why.to_string())),
                },
            }
        }
    }
    stack.scripts.truncate(16);
    Ok(stack)
}

/// The pass-through arguments a daemon or watch warning asks for, such as
/// `["--", "--no-watchman"]` for "pass `-- --no-watchman`".
fn fixing_args(why: &str) -> Option<Vec<String>> {
    let start = why.find("pass `")? + "pass `".len();
    let end = start + why[start..].find('`')?;
    let args: Vec<String> = why[start..end]
        .split_whitespace()
        .map(String::from)
        .collect();
    (args.first().is_some_and(|a| a == "--") && args.len() > 1).then_some(args)
}

/// Workspace folders that hold tests, examples and docs, not packages.
const NOT_PACKAGES: &[&str] = &[
    "test",
    "tests",
    "e2e",
    "examples",
    "example",
    "playground",
    "fixtures",
    "docs",
    "website",
];

/// The package.json of each workspace package, up to 200.
fn workspace_manifests(dir: &Path, workspaces: &[String]) -> Vec<Value> {
    let mut out = Vec::new();
    for w in workspaces {
        let base = w.trim_end_matches("/*");
        if NOT_PACKAGES
            .iter()
            .any(|n| base.split('/').any(|c| c == *n))
        {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir.join(w.trim_end_matches("/*"))) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths.into_iter().take(200 - out.len().min(200)) {
            if let Ok(text) = std::fs::read_to_string(path.join("package.json"))
                && let Ok(value) = serde_json::from_str(&text)
            {
                out.push(value);
            }
        }
    }
    out
}

/// The repository's name from its `origin` remote, such as `vitejs/vite`.
pub(crate) fn repo_name(dir: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(dir)
        .output()
        .ok()?;
    github_repo(String::from_utf8(out.stdout).ok()?.trim())
}

/// `owner/name` of a remote URL whose host is exactly github.com: the
/// `git@github.com:o/r` form, or `https`, `ssh` or `git` URLs.
pub(crate) fn github_repo(url: &str) -> Option<String> {
    let (host, path) = match url.split_once("://") {
        Some((_, rest)) => {
            let (authority, path) = rest.split_once('/')?;
            let host = authority.rsplit('@').next()?;
            (host.split(':').next()?, path)
        }
        // scp-like: [user@]host:path
        None => {
            let (authority, path) = url.split_once(':')?;
            (authority.rsplit('@').next()?, path)
        }
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.split('/');
    let (owner, name) = (parts.next()?, parts.next()?);
    (parts.next().is_none() && valid_repo_part(owner) && valid_repo_part(name))
        .then(|| format!("{owner}/{name}"))
}

fn valid_repo_part(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The repository's top folder, if `dir` is in a git checkout.
fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(dir)
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    PathBuf::from(String::from_utf8(out.stdout).ok()?.trim())
        .canonicalize()
        .ok()
}

/// The repository to set up: `--repo`, else `origin` on github.com. When
/// `origin` is a fork, its parent, unless the maintainer says otherwise:
/// links and settings belong where the bot runs, not in a personal fork.
fn resolve_repo(
    dir: &Path,
    given: Option<&str>,
    offline: bool,
    yes: bool,
) -> anyhow::Result<Option<String>> {
    if let Some(given) = given {
        let mut parts = given.split('/');
        let ok = matches!((parts.next(), parts.next(), parts.next()),
            (Some(o), Some(n), None) if valid_repo_part(o) && valid_repo_part(n));
        if !ok {
            bail!("--repo is owner/name, such as vitejs/vite");
        }
        return Ok(Some(given.to_string()));
    }
    let Some(origin) = repo_name(dir) else {
        return Ok(None);
    };
    if offline {
        return Ok(Some(origin));
    }
    #[cfg(test)]
    tests::LOOKUPS.with(|n| n.set(n.get() + 1));
    let top = git_toplevel(dir).unwrap_or_else(|| dir.to_path_buf());
    let Some(parent) = gh::Gh::find(&top).and_then(|gh| gh.fork_parent(&origin)) else {
        return Ok(Some(origin));
    };
    use std::io::IsTerminal;
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if interactive && !yes {
        print!(
            "origin is {origin}, a fork of {parent}. Set up {parent}, where the bot will run? [Y/n] "
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim().eq_ignore_ascii_case("n") {
            return Ok(Some(origin));
        }
    } else {
        println!(
            "origin is {origin}, a fork of {parent}: setting up {parent} (choose with --repo)."
        );
    }
    Ok(Some(parent))
}

/// Refuses a symbolic link anywhere from `root` down to `rel`: init writes
/// only inside the repository.
fn refuse_links(root: &Path, rel: &str) -> anyhow::Result<()> {
    let mut at = root.to_path_buf();
    for part in Path::new(rel).components() {
        at.push(part);
        match at.symlink_metadata() {
            Ok(m) if m.file_type().is_symlink() => bail!(
                "{} is a symbolic link; guestpass init writes only plain files inside the repository",
                at.display()
            ),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", at.display())),
        }
    }
    Ok(())
}

/// Writes `root/rel`, creating its folders, without following a symbolic
/// link and only inside `root`. `new`: the file must not exist yet.
fn write_inside(root: &Path, rel: &str, contents: &str, new: bool) -> anyhow::Result<()> {
    refuse_links(root, rel)?;
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        refuse_links(root, rel)?;
        if !parent.canonicalize()?.starts_with(root.canonicalize()?) {
            bail!("{} is outside the repository", path.display());
        }
    }
    let mut open = std::fs::OpenOptions::new();
    open.write(true);
    match new {
        true => open.create_new(true),
        false => open.create(true).truncate(true),
    };
    let mut file = open
        .open(&path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    std::io::Write::write_all(&mut file, contents.as_bytes())?;
    Ok(())
}

/// `root/rel`, if it is a plain file inside the repository.
fn read_inside(root: &Path, rel: &str) -> anyhow::Result<Option<String>> {
    refuse_links(root, rel)?;
    match std::fs::read_to_string(root.join(rel)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", root.join(rel).display())),
    }
}

fn package_manager(dir: &Path, pkg: &Value) -> &'static str {
    if let Some(pm) = pkg["packageManager"].as_str() {
        for name in guestpass_policy::PACKAGE_MANAGERS {
            if pm.starts_with(&format!("{name}@")) {
                return name;
            }
        }
    }
    for (file, pm) in [
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
    ] {
        if dir.join(file).exists() {
            return pm;
        }
    }
    "npm"
}

/// Workspace globs from package.json or pnpm-workspace.yaml, kept to the
/// plain `dir/*` and `dir/**` shapes the policy's patterns can extend.
fn workspaces(dir: &Path, pkg: &Value) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let listed = match &pkg["workspaces"] {
        Value::Array(a) => a.clone(),
        Value::Object(o) => o
            .get("packages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    found.extend(listed.iter().filter_map(|v| v.as_str().map(String::from)));
    if let Ok(text) = std::fs::read_to_string(dir.join("pnpm-workspace.yaml"))
        && let Ok(yaml) = pnpm_packages(&text)
    {
        found.extend(yaml);
    }
    let mut out: Vec<String> = found
        .into_iter()
        .map(|w| w.trim_end_matches('/').to_string())
        .filter_map(|w| {
            let base = w.strip_suffix("/**").or_else(|| w.strip_suffix("/*"))?;
            let plain = !base.is_empty()
                && base.split('/').all(|c| {
                    !c.is_empty() && c != "." && c != ".." && !c.contains(['*', '!', '{'])
                });
            plain.then(|| format!("{base}/*"))
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(8);
    out
}

/// The `packages:` list of pnpm-workspace.yaml.
fn pnpm_packages(text: &str) -> Result<Vec<String>, ()> {
    #[derive(serde::Deserialize)]
    struct Workspace {
        #[serde(default)]
        packages: Vec<String>,
    }
    serde_yaml::from_str::<Workspace>(text)
        .map(|w| w.packages)
        .map_err(|_| ())
}

fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

fn list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| quote(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// `max_matches` of the file selectors whose size depends on the project.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub manifests: u32,
    pub tool_config: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            manifests: MAX_MATCHES,
            tool_config: MAX_MATCHES,
        }
    }
}

impl Limits {
    /// For projects not seen here: a large monorepo's manifests fit.
    pub const CONSUMERS: Limits = Limits {
        manifests: 500,
        tool_config: 200,
    };
}

/// The policy's ceiling on a file selector.
const MAX_MATCHES: u32 = 5_000;

impl Limits {
    /// Room for twice what this checkout has, so new packages fit.
    fn fitted(manifest: &Manifest) -> Limits {
        let fit = |selector: &str| {
            let n = manifest
                .items
                .iter()
                .filter(|i| i.selector == selector)
                .count() as u32;
            (n * 2).clamp(20, MAX_MATCHES)
        };
        Limits {
            manifests: fit("manifests"),
            tool_config: fit("tool-config"),
        }
    }
}

/// Who reports bugs, which decides what projects the policy is resolved on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    /// Reporters' own projects, which use this repository's packages.
    Consumers,
    /// Reporters' checkouts of this repository, such as an application's.
    Checkout,
}

/// What the policy is written for.
#[derive(Debug, PartialEq)]
pub struct Profile {
    pub package_managers: Vec<&'static str>,
    pub workspaces: Vec<String>,
    pub scripts: Vec<String>,
    /// Pass-through arguments for some scripts (a checkout's only).
    pub script_args: std::collections::BTreeMap<String, Vec<String>>,
    pub tools: BTreeSet<&'static str>,
    /// Dependencies whose resolved versions the bot may ask about.
    pub packages: Vec<String>,
}

impl Profile {
    pub fn of(stack: &Stack, mode: Mode) -> Profile {
        let tool_deps = |tools: &BTreeSet<&str>| -> Vec<String> {
            TOOLS
                .iter()
                .filter(|t| tools.contains(t.name))
                .map(|t| t.dep.to_string())
                .collect()
        };
        let mut profile = match mode {
            Mode::Checkout => Profile {
                package_managers: vec![stack.package_manager],
                workspaces: stack.workspaces.clone(),
                scripts: stack.scripts.clone(),
                script_args: stack.script_args.clone(),
                tools: stack.tools.clone(),
                packages: tool_deps(&stack.tools)
                    .into_iter()
                    .chain(stack.frameworks.iter().map(|f| f.to_string()))
                    .collect(),
            },
            // A reporter's project can use any package manager and layout;
            // lines for another manager or a missing script are left out
            // when they share.
            Mode::Consumers => {
                let tools: BTreeSet<&'static str> = TOOLS
                    .iter()
                    .filter(|t| stack.published.iter().any(|p| p == t.dep))
                    .map(|t| t.name)
                    .collect();
                Profile {
                    package_managers: guestpass_policy::PACKAGE_MANAGERS.to_vec(),
                    workspaces: vec!["apps/*".into(), "packages/*".into()],
                    scripts: ["build", "test", "lint", "typecheck"]
                        .map(String::from)
                        .to_vec(),
                    script_args: Default::default(),
                    packages: stack
                        .published
                        .iter()
                        .cloned()
                        .chain(tool_deps(&tools))
                        .chain(["typescript".to_string()])
                        .collect(),
                    tools,
                }
            }
        };
        let mut seen = BTreeSet::new();
        profile
            .packages
            .retain(|p| plain_package_name(p) && seen.insert(p.clone()));
        profile.packages.truncate(16);
        profile
    }
}

/// Whether `name` has the plain shape of a package name, scoped or not.
/// Names from a project's files are written into the policy's commands,
/// so one shaped like an option, a path or a pattern is left out.
fn plain_package_name(name: &str) -> bool {
    let part = |p: &str| {
        p.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && p.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, name)| part(scope) && part(name)),
        None => part(name),
    }
}

/// The starter policy, written out in full so what is published is what
/// is reviewed.
pub fn policy(profile: &Profile, name: &str, limits: &Limits) -> String {
    let mut y = String::new();
    let _ = writeln!(
        y,
        "# What this repository's triage bot may ask a reporter for (guestpass, spec §10.1).\n\
         # Generated by `guestpass init`; review it like code. `guestpass policy check\n\
         # --project <path>` shows what it offers on a project.\n\
         version: 1\n\
         display_name: {}\n\
         workflows: [{WORKFLOW_FILE}]\n\
         ttl_seconds: 900\n\
         outside: deny\n\
         model_provider: Anthropic\n\
         labels:\n  eligible: [{}]\n\nselectors:",
        quote(name),
        quote(LABEL)
    );
    let _ = writeln!(
        y,
        "  env:\n    tier: grant\n    env_info: true\n    reason: {}\n",
        quote(
            "Most setup bugs depend on the OS, runtime and package manager versions. They are read from files; no command runs."
        )
    );

    let mut dirs = vec![".".to_string()];
    dirs.extend(
        profile
            .workspaces
            .iter()
            .map(|w| w.trim_end_matches("/*").to_string())
            .filter(|d| !d.contains('/')),
    );
    dirs.dedup();
    let _ = writeln!(
        y,
        "  layout:\n    tier: grant\n    dirs: {}\n    depth: 2\n    reason: {}\n",
        list(&dirs),
        quote("Where the project's configs and workspaces are; names only.")
    );

    let mut manifests = vec!["package.json".to_string()];
    manifests.extend(
        profile
            .workspaces
            .iter()
            .map(|w| format!("{w}/package.json")),
    );
    manifests.extend(
        [
            "{package-lock.json,npm-shrinkwrap.json,yarn.lock,pnpm-lock.yaml,pnpm-workspace.yaml,bun.lock}",
            ".yarnrc.yml",
            ".nvmrc",
            ".node-version",
        ]
        .map(String::from),
    );
    let _ = writeln!(
        y,
        "  manifests:\n    tier: grant\n    files: {}\n    max_matches: {}\n    reason: {}\n",
        list(&manifests),
        limits.manifests,
        quote("Dependencies, scripts and the lockfile decide what installs and runs.")
    );

    let mut configs: Vec<String> = TOOLS
        .iter()
        .filter(|t| profile.tools.contains(t.name))
        .flat_map(|t| t.configs.iter().map(|f| f.to_string()))
        .collect();
    if !configs.iter().any(|c| c.starts_with("tsconfig")) {
        configs.push("tsconfig*.json".into());
    }
    let root = configs.clone();
    for w in &profile.workspaces {
        configs.extend(
            root.iter()
                .filter(|c| !matches!(c.as_str(), "turbo.json" | "nx.json" | "lerna.json"))
                .map(|c| format!("{w}/{c}")),
        );
    }
    let _ = writeln!(
        y,
        "  tool-config:\n    tier: grant\n    files: {}\n    max_matches: {}\n    reason: {}\n",
        list(&configs),
        limits.tool_config,
        quote("The settings of the tools the project uses shape how it builds and runs.")
    );

    // Checks apart from builds, so the share screen does not list test
    // and lint runs as writing files.
    let (build, checks): (Vec<String>, Vec<String>) = profile
        .scripts
        .iter()
        .filter(|s| !profile.script_args.contains_key(*s))
        .cloned()
        .partition(|s| matches!(s.as_str(), "build" | "compile"));
    // A script that needs flags passed through to finish gets its own
    // line, so the reporter sees exactly what runs.
    for (script, extra) in &profile.script_args {
        let mut argv = vec!["run".to_string(), script.clone()];
        argv.extend(extra.iter().cloned());
        let _ = writeln!(
            y,
            "  run-{}:\n    tier: grant\n    command: [{}, {}]\n    timeout_s: 120\n    reason: {}\n",
            script
                .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
                .to_ascii_lowercase(),
            one_of(&profile.package_managers),
            argv.iter().map(|a| quote(a)).collect::<Vec<_>>().join(", "),
            quote(&format!(
                "The project's own `{script}` script, run once, shows the failure as the reporter sees it."
            ))
        );
    }
    for (name, scripts, reason) in [
        (
            "checks",
            checks,
            "The project's own tests, linter and type checks show the failure as the reporter sees it.",
        ),
        (
            "build",
            build,
            "A build shows the error the way the reporter's setup produces it.",
        ),
    ] {
        if !scripts.is_empty() {
            let _ = writeln!(
                y,
                "  {name}:\n    tier: grant\n    command: [{}, \"run\", {{ one_of: {} }}]\n    timeout_s: 120\n    reason: {}\n",
                one_of(&profile.package_managers),
                list(&scripts),
                quote(reason)
            );
        }
    }
    for t in TOOLS {
        if let Some(argv) = t.command
            && profile.tools.contains(t.name)
        {
            let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
            let env = match t.env {
                [] => String::new(),
                vars => format!(
                    "    env: {{ {} }}\n",
                    vars.iter()
                        .map(|(k, v)| format!("{k}: {}", quote(v)))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            let _ = writeln!(
                y,
                "  {}:\n    tier: grant\n    command: {}\n    timeout_s: 120\n{env}    reason: {}\n",
                t.name,
                list(&argv),
                quote(t.reason)
            );
        }
    }

    if !profile.packages.is_empty() {
        let _ = writeln!(y, "  # Which versions the reporter's tree resolved.");
        // npm and pnpm take several packages in one run; Yarn one.
        let all = profile
            .packages
            .iter()
            .map(|p| quote(p))
            .collect::<Vec<_>>()
            .join(", ");
        for (pm, command) in [
            ("npm", format!("[\"npm\", \"ls\", {all}]")),
            ("pnpm", format!("[\"pnpm\", \"why\", {all}]")),
            (
                "yarn",
                format!(
                    "[\"yarn\", \"why\", {{ one_of: {} }}]",
                    list(&profile.packages)
                ),
            ),
        ] {
            if profile.package_managers.contains(&pm) {
                let _ = writeln!(
                    y,
                    "  deps-{pm}:\n    tier: grant\n    command: {command}\n    reason: {}\n",
                    quote("Which versions of these packages the reporter's install resolved.")
                );
            }
        }
    }

    let mut sources = vec!["src/**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts,vue,svelte}".to_string()];
    sources.extend(
        profile
            .workspaces
            .iter()
            .map(|w| format!("{w}/src/**/*.{{js,jsx,mjs,cjs,ts,tsx,mts,cts,vue,svelte}}")),
    );
    // Files beside each package.json, such as an index.js or server.ts
    // entry point. `*` stays at that level and skips dotfiles; a config
    // that tool-config also matches is offered when sharing, and if the
    // reporter removes it there the bot cannot ask for it back.
    sources.push("*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}".into());
    sources.extend(
        profile
            .workspaces
            .iter()
            .map(|w| format!("{w}/*.{{js,jsx,mjs,cjs,ts,tsx,mts,cts}}")),
    );
    sources.push("{test,tests,__tests__}/**/*.{js,jsx,mjs,cjs,ts,tsx}".into());
    let _ = writeln!(
        y,
        "  # Asked for one file at a time, each approved by the reporter.\n  sources:\n    tier: ask\n    files: {}\n    max_matches: 2000\n    reason: {}",
        list(&sources),
        quote("A source file the diagnosis turns on, asked for one at a time.")
    );
    y
}

/// One value as itself, several as a `one_of`.
fn one_of(values: &[&str]) -> String {
    match values {
        [one] => quote(one),
        _ => format!(
            "{{ one_of: {} }}",
            list(&values.iter().map(|v| v.to_string()).collect::<Vec<_>>())
        ),
    }
}

/// Where a workflow points at the guestpass Action: a release tag, or the
/// tag's commit with the tag in a comment, so the reference cannot move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// What follows `@`: a commit SHA, or the tag itself.
    pub at: String,
    /// Such as `v0.1.3`.
    pub tag: String,
}

impl Pin {
    /// The tag alone, when its commit is not known (offline).
    pub fn tag(version: &str) -> Pin {
        let tag = format!("v{version}");
        Pin {
            at: tag.clone(),
            tag,
        }
    }

    /// The release's commit, confirmed on GitHub as a guestpass release.
    pub async fn lookup(version: &str, project: &Path) -> anyhow::Result<Pin> {
        #[cfg(test)]
        tests::LOOKUPS.with(|n| n.set(n.get() + 1));
        use guestpass_github::workflow::{ACTION_REPO, Releases};
        let tag = format!("v{version}");
        // Signed in, guestpass's releases can be read while it is private.
        let token = std::env::var("GITHUB_TOKEN")
            .or_else(|_| std::env::var("GH_TOKEN"))
            .ok()
            .filter(|t| !t.is_empty())
            .or_else(|| crate::share::gh_token(Some(project)));
        let found = async {
            let client = guestpass_github::http_client().map_err(|e| e.to_string())?;
            let known = Releases::fetch(&client, token.as_deref())
                .await
                .map_err(|e| format!("could not read {ACTION_REPO}'s releases: {e}"))?;
            known
                .commit_of(&client, &tag, token.as_deref())
                .await
                .map_err(|why| format!("`{tag}`, {why}"))
        };
        match tokio::time::timeout(std::time::Duration::from_secs(20), found).await {
            Ok(Ok(at)) => Ok(Pin { at, tag }),
            Ok(Err(why)) => bail!(
                "could not pin the guestpass Action to {tag}'s commit: {why}. Run again, or pass \
                 --offline to pin the tag {tag}, which can be moved to other code"
            ),
            Err(_) => bail!(
                "could not pin the guestpass Action to {tag}'s commit: GitHub did not answer. Run \
                 again, or pass --offline to pin the tag {tag}, which can be moved to other code"
            ),
        }
    }

    /// `tenuo-ai/guestpass/actions/triage@<sha> # v0.1.3`.
    pub fn uses(&self) -> String {
        let action = guestpass_github::workflow::ACTION;
        match self.at == self.tag {
            true => format!("{action}@{}", self.at),
            false => format!("{action}@{} # {}", self.at, self.tag),
        }
    }
}

/// The workflow (spec §10.3) at this release. The diagnose job runs only
/// the Action, which is what the reporter's machine checks (§7.1.3).
pub fn workflow(pin: &Pin) -> String {
    let uses = pin.uses();
    format!(
        r#"# guestpass triage (spec §10.3). Generated by `guestpass init`.
# The job that connects to a reporter must run only the guestpass Action:
# the reporter's machine checks this file before sharing and refuses a bot
# whose job runs anything else.
name: guestpass-triage
run-name: 'guestpass #${{{{ github.event.issue.number }}}}'

on:
  issue_comment:
    types: [created]
  issues:
    types: [labeled]

permissions: {{}}

jobs:
  # Tells the issue's author, once, how to share.
  offer:
    if: >
      github.event_name == 'issues' &&
      github.event.label.name == '{LABEL}'
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      issues: write
      contents: read
    steps:
      - uses: {uses}
        with:
          mode: offer
          # Without model authentication, no session is offered.
          model-key-set: ${{{{ (vars.ANTHROPIC_FEDERATION_RULE_ID == '' && vars.ANTHROPIC_ORGANIZATION_ID == '' && secrets.ANTHROPIC_API_KEY != '') || (vars.ANTHROPIC_FEDERATION_RULE_ID != '' && vars.ANTHROPIC_ORGANIZATION_ID != '') }}}}

  diagnose:
    # Keep the label in sync with labels.eligible in .github/guestpass.yml.
    if: >
      github.event_name == 'issue_comment' &&
      github.event.comment.user.login == github.event.issue.user.login &&
      contains(github.event.comment.body, 'gp1.') &&
      contains(github.event.issue.labels.*.name, '{LABEL}')
    # One session per issue at a time; a later comment never cancels it.
    concurrency:
      group: guestpass-${{{{ github.event.issue.number }}}}
      cancel-in-progress: false
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      id-token: write
    steps:
      - uses: {uses}
        with:
          mode: diagnose
          # Federation takes precedence when its rule is configured.
          anthropic-api-key: ${{{{ vars.ANTHROPIC_FEDERATION_RULE_ID == '' && secrets.ANTHROPIC_API_KEY || '' }}}}
          anthropic-federation-rule-id: ${{{{ vars.ANTHROPIC_FEDERATION_RULE_ID }}}}
          anthropic-organization-id: ${{{{ vars.ANTHROPIC_ORGANIZATION_ID }}}}
          anthropic-service-account-id: ${{{{ vars.ANTHROPIC_SERVICE_ACCOUNT_ID }}}}
          anthropic-workspace-id: ${{{{ vars.ANTHROPIC_WORKSPACE_ID }}}}

  post:
    needs: diagnose
    # Also after a failed diagnose job, to say why there is no diagnosis.
    if: always() && (needs.diagnose.result == 'success' || needs.diagnose.result == 'failure')
    runs-on: ubuntu-latest
    timeout-minutes: 15
    # contents: read reads the policy's label settings, on private
    # repositories too.
    permissions:
      issues: write
      contents: read
    steps:
      - uses: {uses}
        with:
          mode: post
"#
    )
}

/// The setup check's workflow file.
pub const CHECK_WORKFLOW_FILE: &str = "guestpass-check.yml";

/// The setup check (`guestpass check` in the Action's `check` mode), whose
/// badge says the repository meets guestpass's setup rules. It runs on
/// pushes, on label changes and daily, at a time derived from `seed` so
/// repositories do not all run at once.
pub fn check_workflow(pin: &Pin, branch: &str, support_doc: &str, seed: &str) -> String {
    let uses = pin.uses();
    let hash = policy_sha256(seed);
    let n = u32::from_str_radix(&hash[..8], 16).unwrap_or(0);
    let (minute, hour) = (n % 60, (n / 60) % 24);
    format!(
        r#"# guestpass setup check. Generated by `guestpass init`. Keep it as it is:
# guestpass checks this file too, and its badge says this repository meets
# guestpass's setup rules (`guestpass check`).
name: guestpass setup check

on:
  push:
    branches: [{branch}]
  pull_request:
    paths: ['.github/**', '{support_doc}']
  label:
    types: [created, edited, deleted]
  schedule:
    - cron: '{minute} {hour} * * *'
  workflow_dispatch:

permissions: {{}}

jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      issues: read
    steps:
      - uses: {uses}
        with:
          mode: check
          model-key-set: ${{{{ (vars.ANTHROPIC_FEDERATION_RULE_ID == '' && vars.ANTHROPIC_ORGANIZATION_ID == '' && secrets.ANTHROPIC_API_KEY != '') || (vars.ANTHROPIC_FEDERATION_RULE_ID != '' && vars.ANTHROPIC_ORGANIZATION_ID != '') }}}}
"#
    )
}

/// Automations in the checkout that close issues or mark them stale, with
/// patches that exempt `labels`.
fn close_automations(dir: &Path, labels: &[String]) -> Vec<crate::check::Automation> {
    let mut workflows = std::collections::BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(dir.join(".github/workflows")) {
        for entry in entries.flatten() {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                workflows.insert(entry.file_name().to_string_lossy().into_owned(), text);
            }
        }
    }
    let probot = std::fs::read_to_string(dir.join(".github/stale.yml")).ok();
    crate::check::close_automations(&workflows, probot.as_deref(), labels)
        .into_iter()
        .filter(|a| !crate::check::leaves_alone(a, labels))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    thread_local! {
        /// GitHub lookups made on this thread: `Pin::lookup` and the fork
        /// check in `resolve_repo`.
        pub(super) static LOOKUPS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        dir
    }

    #[test]
    fn package_names_and_unending_scripts_are_told_by_their_shape() {
        for name in ["prettier", "@babel/types", "some-tool.v2"] {
            assert!(plain_package_name(name), "{name}");
        }
        for name in [
            "../secret",
            "--help",
            "-g",
            "@scope/*",
            "x/**",
            "@a/../../.env",
            "x\ny",
            "",
            "@scope",
        ] {
            assert!(!plain_package_name(name), "{name}");
        }

        for body in [
            "webpack serve",
            "esbuild app.ts --watch",
            "tsc -w",
            "nodemon src/index.js",
            "node_modules/.bin/http-server dist",
            "next dev",
            "vite dev --port 3000",
            "jest --watch=true",
            "jest --watchAll",
            "jest --watchAll=true",
            "webpack-dev-server --hot",
            "node_modules/.bin/storybook dev -p 6006",
            "./node_modules/.bin/next dev",
            "ng serve",
            "esbuild app.ts --serve",
            "esbuild app.ts --serve=8000",
            "esbuild app.ts --servedir=www",
        ] {
            assert!(never_finishes(body), "{body}");
        }
        for body in [
            "esbuild src/server.ts --outdir=build",
            "tsc --preserveSymlinks",
            "node preserve.js --watch=false",
            "jest --watchAll=false",
            "vite build",
            "next build && node scripts/observe.js",
        ] {
            assert!(!never_finishes(body), "{body}");
        }
    }

    #[test]
    fn the_workflow_passes_the_reporters_check() {
        let analysis = guestpass_github::workflow::analyze(&workflow(&Pin::tag("0.0.8")));
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
        assert_eq!(
            analysis.refs.into_iter().collect::<Vec<_>>(),
            ["v0.0.8".to_string()]
        );
        // Pinned by commit, with the tag in a comment.
        let sha = "1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b";
        let pinned = workflow(&Pin {
            at: sha.into(),
            tag: "v0.0.8".into(),
        });
        assert!(
            pinned.contains(&format!("triage@{sha} # v0.0.8")),
            "{pinned}"
        );
        let analysis = guestpass_github::workflow::analyze(&pinned);
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
        assert_eq!(
            analysis.refs.into_iter().collect::<Vec<_>>(),
            [sha.to_string()]
        );
    }

    #[test]
    fn a_pnpm_monorepo() {
        let dir = project(&[
            (
                "package.json",
                r#"{"name": "@acme/web", "packageManager": "pnpm@9.1.0",
                    "scripts": {"build": "vite build", "dev": "vite", "test": "vitest run",
                                "test:watch": "vitest --watch", "lint": "eslint .", "lint:fix": "eslint --fix .",
                                "release": "changeset publish", "typecheck": "tsc -b"},
                    "devDependencies": {"vite": "5", "vitest": "1", "typescript": "5", "eslint": "9", "react": "18"}}"#,
            ),
            (
                "pnpm-workspace.yaml",
                "packages:\n  - 'packages/*'\n  - 'apps/**'\n  - '!**/test'\n",
            ),
            ("pnpm-lock.yaml", ""),
            ("packages/core/package.json", "{}"),
            ("packages/core/src/index.ts", ""),
        ]);
        let stack = detect(dir.path()).unwrap();
        assert_eq!(stack.package_manager, "pnpm");
        assert_eq!(stack.workspaces, ["apps/*", "packages/*"]);
        assert_eq!(stack.scripts, ["build", "lint", "test", "typecheck"]);
        assert_eq!(
            stack.tools.iter().copied().collect::<Vec<_>>(),
            ["eslint", "tsc", "vite", "vitest"]
        );
        let text = policy(
            &Profile::of(&stack, Mode::Checkout),
            "acme/web triage bot",
            &Limits::default(),
        );
        let parsed = Policy::parse(&text).unwrap();
        assert!(parsed.selectors.contains_key("vitest"));
        assert!(parsed.selectors.contains_key("deps-pnpm"));
        assert!(parsed.selectors.contains_key("checks") && parsed.selectors.contains_key("build"));
        assert!(
            parsed.selectors.values().all(|s| s.reason.is_some()),
            "every generated selector says why"
        );
        assert!(!parsed.selectors.contains_key("deps-npm"));
        let (manifest, _) = crate::policy::resolve(
            &parsed,
            &dir.path().canonicalize().unwrap(),
            PolicyRef {
                source: POLICY_PATH.into(),
                commit: "local".into(),
            },
        )
        .unwrap();
        let described: Vec<String> = manifest
            .items
            .iter()
            .map(|i| crate::policy::describe(&i.target))
            .collect();
        assert!(
            described
                .iter()
                .any(|d| d.contains("packages/core/package.json")),
            "{described:?}"
        );
    }

    #[test]
    fn npm_by_default_and_plain_projects_still_parse() {
        let dir = project(&[("package.json", r#"{"name": "tiny"}"#)]);
        let stack = detect(dir.path()).unwrap();
        assert_eq!(stack.package_manager, "npm");
        assert!(stack.tools.is_empty() && stack.scripts.is_empty());
        Policy::parse(&policy(
            &Profile::of(&stack, Mode::Checkout),
            "tiny triage bot",
            &Limits::default(),
        ))
        .unwrap();
    }

    #[test]
    fn every_package_manager_writes_a_valid_policy() {
        for (lock, pm) in [
            ("package-lock.json", "npm"),
            ("yarn.lock", "yarn"),
            ("bun.lockb", "bun"),
        ] {
            let dir = project(&[
                (
                    "package.json",
                    r#"{"workspaces": ["libs/*"], "scripts": {"test": "jest", "build:types": "tsc"},
                        "devDependencies": {"jest": "29", "@babel/core": "7", "next": "14"}}"#,
                ),
                (lock, ""),
            ]);
            let stack = detect(dir.path()).unwrap();
            assert_eq!(stack.package_manager, pm);
            assert_eq!(stack.scripts, ["test"]);
            for mode in [Mode::Checkout, Mode::Consumers] {
                Policy::parse(&policy(&Profile::of(&stack, mode), "x", &Limits::default()))
                    .unwrap();
            }
        }
    }

    #[test]
    fn tools_declared_by_workspace_packages() {
        let dir = project(&[
            (
                "package.json",
                r#"{"name": "monorepo", "workspaces": ["packages/*"]}"#,
            ),
            ("turbo.json", "{}"),
            (
                "packages/app/package.json",
                r#"{"devDependencies": {"vitest": "1", "turbo": "2"}}"#,
            ),
        ]);
        let stack = detect(dir.path()).unwrap();
        assert_eq!(
            stack.tools.iter().copied().collect::<Vec<_>>(),
            ["turbo", "vitest"]
        );
        let text = policy(
            &Profile::of(&stack, Mode::Checkout),
            "x",
            &Limits::default(),
        );
        Policy::parse(&text).unwrap();
        assert!(text.contains("\"packages/*/vitest.config.{js,mjs,cjs,ts,mts}\""));
        assert!(!text.contains("packages/*/turbo.json"));
    }

    #[test]
    fn entry_points_beside_package_json_can_be_asked_for() {
        let dir = project(&[
            (
                "package.json",
                r#"{"name": "app", "workspaces": ["packages/*"], "devDependencies": {"vite": "5"}}"#,
            ),
            ("app.mjs", ""),
            ("vite.config.ts", ""),
            (".eslintrc.cjs", ""),
            (".env.js", ""),
            ("scripts/seed.js", ""),
            ("packages/api/package.json", "{}"),
            ("packages/api/server.ts", ""),
            ("packages/api/lib/db.ts", ""),
        ]);
        let root = dir.path().canonicalize().unwrap();
        let stack = detect(&root).unwrap();
        let wide = Policy::parse(&policy(
            &Profile::of(&stack, Mode::Checkout),
            "x",
            &Limits::default(),
        ))
        .unwrap();
        let source = || PolicyRef {
            source: POLICY_PATH.into(),
            commit: "local".into(),
        };
        // Sizing counts only what is offered: the config, not the sources.
        let (found, _) = crate::policy::resolve(&wide, &root, source()).unwrap();
        let parsed = Policy::parse(&policy(
            &Profile::of(&stack, Mode::Checkout),
            "x",
            &Limits::fitted(&found),
        ))
        .unwrap();
        let (manifest, resolution) = crate::policy::resolve(&parsed, &root, source()).unwrap();
        let offered: Vec<String> = manifest
            .items
            .iter()
            .map(|i| crate::policy::describe(&i.target))
            .collect();
        assert!(
            offered.contains(&"read   vite.config.ts".to_string()),
            "{offered:?}"
        );
        assert!(
            !offered.iter().any(|d| d.contains("app.mjs")),
            "{offered:?}"
        );
        assert!(resolution.ask.contains(&"sources".to_string()));

        for (path, outcome) in [
            ("app.mjs", "asked"),
            ("packages/api/server.ts", "asked"),
            // Also offered when sharing: if kept, asking gets its number;
            // if removed, the share refuses it (dev.rs `PolicyStepUps`).
            ("vite.config.ts", "asked"),
            ("scripts/seed.js", "outside the published policy"),
            ("packages/api/lib/db.ts", "outside the published policy"),
            (".eslintrc.cjs", "outside the published policy"),
            (".env.js", "never shared"),
        ] {
            let got = guestpass_policy::match_request(
                &parsed,
                &root,
                None,
                &guestpass_policy::Requested::Read(path.into()),
            );
            match got {
                Ok(m) => assert_eq!(
                    (m.selector.as_deref(), outcome),
                    (Some("sources"), "asked"),
                    "{path}"
                ),
                Err(e) => assert!(e.contains(outcome), "{path}: {e}"),
            }
        }
    }

    #[test]
    fn a_library_policy_fits_its_users_projects() {
        let library = project(&[
            (
                "package.json",
                r#"{"name": "root", "private": true, "workspaces": ["packages/*"]}"#,
            ),
            ("packages/vite/package.json", r#"{"name": "vite"}"#),
            (
                "packages/plugin/package.json",
                r#"{"name": "@vitejs/plugin-x"}"#,
            ),
            ("pnpm-lock.yaml", ""),
        ]);
        let stack = detect(library.path()).unwrap();
        assert_eq!(stack.published, ["vite", "@vitejs/plugin-x"]);
        let profile = Profile::of(&stack, Mode::Consumers);
        assert_eq!(profile.tools.iter().copied().collect::<Vec<_>>(), ["vite"]);
        assert_eq!(profile.package_managers, ["npm", "pnpm", "yarn", "bun"]);
        let text = policy(&profile, "vite triage bot", &Limits::CONSUMERS);
        let parsed = Policy::parse(&text).unwrap();

        // A user's npm app: the npm lines and its own files.
        let app = project(&[
            (
                "package.json",
                r#"{"scripts": {"build": "vite build", "dev": "vite"}, "dependencies": {"vite": "5"}}"#,
            ),
            ("package-lock.json", "{}"),
            ("vite.config.ts", ""),
        ]);
        let (manifest, resolution) = crate::policy::resolve(
            &parsed,
            &app.path().canonicalize().unwrap(),
            PolicyRef {
                source: POLICY_PATH.into(),
                commit: "local".into(),
            },
        )
        .unwrap();
        let described: Vec<String> = manifest
            .items
            .iter()
            .map(|i| crate::policy::describe(&i.target))
            .collect();
        for expected in ["read   vite.config.ts", "npm run build", "npm ls vite"] {
            assert!(
                described.iter().any(|d| d.contains(expected)),
                "{expected}: {described:?}"
            );
        }
        assert!(
            !described
                .iter()
                .any(|d| d.contains("pnpm") || d.contains("yarn"))
        );
        assert!(
            resolution
                .notes
                .iter()
                .any(|n| n.contains("this project uses npm"))
        );
    }

    #[test]
    fn not_a_js_project() {
        let dir = project(&[("Cargo.toml", "")]);
        let err = detect(dir.path()).unwrap_err().to_string();
        assert!(err.contains("npm, pnpm, Yarn and Bun"), "{err}");
    }

    #[test]
    fn only_github_com_remotes_name_the_repository() {
        for (url, want) in [
            ("git@github.com:vitejs/vite.git", Some("vitejs/vite")),
            ("https://github.com/vitejs/vite", Some("vitejs/vite")),
            ("https://github.com/vitejs/vite.git/", Some("vitejs/vite")),
            (
                "ssh://git@github.com:22/vitejs/vite.git",
                Some("vitejs/vite"),
            ),
            (
                "https://user:token@GitHub.com/vitejs/vite",
                Some("vitejs/vite"),
            ),
            ("https://notgithub.com/o/r", None),
            ("https://git.example/mirror/github.com/o/r", None),
            ("git@gitlab.com:o/r.git", None),
            ("https://github.com/o", None),
            ("https://github.com/o/r/extra", None),
            ("https://github.com/../r", None),
        ] {
            assert_eq!(github_repo(url).as_deref(), want, "{url}");
        }
        assert!(resolve_repo(Path::new("."), Some("not a repo"), true, true).is_err());
        assert_eq!(
            resolve_repo(Path::new("."), Some("acme/app"), true, true)
                .unwrap()
                .as_deref(),
            Some("acme/app")
        );
    }

    /// A preview writes nothing, here or anywhere, and stops for nothing
    /// already there.
    #[tokio::test]
    async fn a_preview_writes_nothing() {
        let dir = project(&[
            (
                "package.json",
                r#"{"name": "app", "dependencies": {"vite": "^5.0.0"}}"#,
            ),
            (".github/guestpass.yml", "an older policy\n"),
        ]);
        let listing = |root: &Path| {
            let mut all: Vec<String> = walk(root)
                .into_iter()
                .map(|p| p.strip_prefix(root).unwrap().display().to_string())
                .collect();
            all.sort();
            all
        };
        // A github.com origin, which an online init would check for a fork.
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q"]);
        git(&["remote", "add", "origin", "https://github.com/o/r.git"]);
        let before = listing(dir.path());
        let mut args = InitArgs::offline_for_tests(dir.path().into(), Some(Mode::Checkout));
        args.offline = false;
        args.preview = true;
        run(args).await.unwrap();
        assert_eq!(
            LOOKUPS.with(|n| n.get()),
            0,
            "a preview looked something up on GitHub"
        );
        assert_eq!(listing(dir.path()), before);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(".github/guestpass.yml")).unwrap(),
            "an older policy\n"
        );
    }

    /// The preview says what `write_trust_page` will do: both decide alike
    /// on every kind of support doc.
    #[test]
    fn the_preview_predicts_the_trust_page() {
        let dir = project(&[("package.json", r#"{"name": "app"}"#)]);
        let stack = detect(dir.path()).unwrap();
        let text = with_support_doc(
            &policy(
                &Profile::of(&stack, Mode::Checkout),
                "app triage bot",
                &Limits::default(),
            ),
            &format!("SUPPORT.md#{TRUST_ANCHOR}"),
        );
        let parsed = Policy::parse(&text).unwrap();
        let page = trust_block(
            &text,
            &parsed,
            Some("o/r"),
            "SUPPORT.md",
            None,
            DEFAULT_INTRO,
        );
        let docs = [
            None,
            Some("# Support\n\nAsk on Discord.\n".to_string()),
            Some(format!("# Support\n\n{page}")),
            Some(format!("# Support\n\n## {TRUST_HEADING}\n\nOld words.\n")),
        ];
        for doc in &docs {
            for replace in [false, true] {
                let dir = project(&[]);
                if let Some(doc) = doc {
                    std::fs::write(dir.path().join("SUPPORT.md"), doc).unwrap();
                }
                let predicted = trust_outcome(dir.path(), "SUPPORT.md", replace).unwrap();
                let done = write_trust_page(dir.path(), "SUPPORT.md", &page, replace).unwrap();
                assert_eq!(predicted, done, "{doc:?}, replace {replace}");
            }
        }
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .flat_map(|e| match e.path().is_dir() {
                true => walk(&e.path()),
                false => vec![e.path()],
            })
            .collect()
    }

    #[tokio::test]
    async fn init_writes_no_file_through_a_symbolic_link() {
        // A dangling link where the policy goes.
        let dir = project(&[("package.json", r#"{"name": "app"}"#)]);
        std::fs::create_dir_all(dir.path().join(".github")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("planted.yml"),
            dir.path().join(".github/guestpass.yml"),
        )
        .unwrap();
        let err = run(InitArgs::offline_for_tests(dir.path().into(), None))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("symbolic link"), "{err}");
        assert!(!outside.path().join("planted.yml").exists());

        // A support doc linked to a file outside the repository.
        let dir = project(&[("package.json", r#"{"name": "app"}"#)]);
        std::fs::write(outside.path().join("bashrc"), "keep me\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("bashrc"), dir.path().join("SUPPORT.md"))
            .unwrap();
        let err = run(InitArgs::offline_for_tests(dir.path().into(), None))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("symbolic link"), "{err}");
        assert_eq!(
            std::fs::read_to_string(outside.path().join("bashrc")).unwrap(),
            "keep me\n"
        );
        assert!(!dir.path().join(".github/guestpass.yml").exists());
    }

    #[tokio::test]
    async fn a_project_in_a_subfolder_is_set_up_at_the_repository_root() {
        let dir = project(&[("web/package.json", r#"{"name": "app", "private": true}"#)]);
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .unwrap()
        };
        if !git(&["init", "-q"]).status.success() {
            return;
        }
        run(InitArgs::offline_for_tests(dir.path().join("web"), None))
            .await
            .unwrap();
        assert!(dir.path().join(".github/guestpass.yml").is_file());
        assert!(
            dir.path()
                .join(".github/workflows")
                .join(WORKFLOW_FILE)
                .is_file()
        );
        assert!(dir.path().join("SUPPORT.md").is_file());
        assert!(!dir.path().join("web/.github").exists());
    }

    #[test]
    fn scripts_that_would_hang_get_their_flags_or_are_left_out() {
        let dir = project(&[(
            "package.json",
            r#"{"name": "app", "private": true,
                "scripts": {"test": "jest", "lint": "eslint .", "check": "vitest",
                            "typecheck": "ng test"},
                "devDependencies": {"jest": "29"}}"#,
        )]);
        let stack = detect(dir.path()).unwrap();
        assert_eq!(stack.script_args["test"], ["--", "--no-watchman"]);
        assert_eq!(stack.script_args["check"], ["--", "--run"]);
        assert_eq!(
            stack.script_args["typecheck"],
            ["--", "--watch=false", "--browsers=ChromeHeadless"]
        );
        assert!(!stack.script_args.contains_key("lint"));
        let text = policy(
            &Profile::of(&stack, Mode::Checkout),
            "x",
            &Limits::default(),
        );
        let parsed = Policy::parse(&text).unwrap();
        let lines = parsed.selectors["run-test"].command_lines();
        assert_eq!(
            lines,
            [["npm", "run", "test", "--", "--no-watchman"].map(String::from)]
        );
        assert_eq!(
            parsed.selectors["checks"].command_lines(),
            [["npm", "run", "lint"].map(String::from)]
        );
        // The share screen's check finds nothing left to warn about.
        for (name, s) in &parsed.selectors {
            for line in s.command_lines() {
                if line.get(1).map(String::as_str) == Some("run") {
                    let body = r#"{"test": "jest", "lint": "eslint .", "check": "vitest", "typecheck": "ng test"}"#;
                    let scripts: serde_json::Value = serde_json::from_str(body).unwrap();
                    let body = scripts[&line[2]].as_str().unwrap();
                    assert_eq!(guestpass_policy::script_daemon(body, &line), None, "{name}");
                }
            }
        }
    }

    #[test]
    fn the_trust_page_names_what_is_actually_denied() {
        let dir = project(&[("package.json", r#"{"name": "app"}"#)]);
        let stack = detect(dir.path()).unwrap();
        let text = policy(
            &Profile::of(&stack, Mode::Checkout),
            "x",
            &Limits::default(),
        );
        let parsed = Policy::parse(&text).unwrap();
        let page = trust_generated(&parsed, Some("o/r"), "SUPPORT.md", None);
        for home in guestpass_sandbox::HOME_SECRETS {
            assert!(page.contains(&format!("`~/{home}`")), "{home}");
        }
        assert!(page.contains("may be able to read some of them"), "{page}");
        assert!(
            !page.contains("your home folder's credentials, even if"),
            "{page}"
        );
    }

    #[test]
    fn the_post_job_can_read_the_policy() {
        let text = workflow(&Pin::tag("0.1.3"));
        let post = &text[text.find("  post:").unwrap()..];
        assert!(post.contains("contents: read"), "{post}");
        assert!(
            guestpass_github::workflow::analyze(&text)
                .findings
                .is_empty()
        );
    }

    #[test]
    fn each_run_is_named_after_its_issue() {
        // Unquoted, ` #` starts a YAML comment and every run is "guestpass".
        let text = workflow(&Pin::tag("0.1.3"));
        let parsed: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        assert_eq!(
            parsed.get("run-name").and_then(serde_yaml::Value::as_str),
            Some("guestpass #${{ github.event.issue.number }}")
        );
    }

    #[tokio::test]
    async fn existing_files_are_kept_without_force() {
        let dir = project(&[("package.json", "{}"), (".github/guestpass.yml", "mine")]);
        let err = run(InitArgs {
            dir: Some(dir.path().into()),
            name: None,
            mode: None,
            force: false,
            repo: None,
            support_doc: DEFAULT_SUPPORT_DOC.into(),
            yes: false,
            offline: true,
            preview: false,
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("--force"), "{err}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(".github/guestpass.yml")).unwrap(),
            "mine"
        );
    }

    fn setup(dir: &Path) -> Setup {
        Setup {
            files: vec![POLICY_PATH.into()],
            label: Step::Todo,
            secret: Step::Todo,
            federation_incomplete: false,
            stale: close_automations(
                dir,
                &LABELS
                    .iter()
                    .map(|(l, _, _)| l.to_string())
                    .collect::<Vec<_>>(),
            ),
            repo: None,
        }
    }

    #[test]
    fn incomplete_federation_is_not_reported_as_api_key_setup() {
        use serde_json::json;
        let rule = json!({"name":"ANTHROPIC_FEDERATION_RULE_ID", "value":"fdrl_test"});
        let org = json!({"name":"ANTHROPIC_ORGANIZATION_ID", "value":"org-test"});
        assert_eq!(federation_configuration(&json!([])), None);
        assert_eq!(federation_configuration(&json!([rule])), Some(false));
        assert_eq!(federation_configuration(&json!([org])), Some(false));
        assert_eq!(federation_configuration(&json!([rule, org])), Some(true));
        let dir = project(&[("package.json", "{}")]);
        let mut incomplete = setup(dir.path());
        incomplete.federation_incomplete = true;
        let out = checklist(&incomplete);
        assert!(out.contains("Complete federation"));
        assert!(!out.contains("gh secret set"));
    }

    #[test]
    fn without_gh_the_checklist_gives_the_commands() {
        let dir = project(&[(".github/workflows/stale.yml", "uses: actions/stale@v9")]);
        let out = checklist(&setup(dir.path()));
        assert!(
            out.contains(".github/workflows/stale.yml may close issues waiting for a session"),
            "{out}"
        );
        assert!(out.contains("exempt-issue-labels"), "{out}");
        assert!(
            out.contains("gh secret set ANTHROPIC_API_KEY --repo <owner/repo>"),
            "{out}"
        );
        for (label, _, _) in LABELS {
            assert!(
                out.contains(&format!("gh label create \"{label}\"")),
                "{out}"
            );
        }
        let done = Setup {
            label: Step::Done,
            secret: Step::Done,
            repo: Some("o/r".into()),
            stale: vec![],
            ..setup(dir.path())
        };
        let out = checklist(&done);
        assert!(
            out.contains("✓ Model authentication is configured."),
            "{out}"
        );
        assert!(
            out.contains("✓ The labels exist: \"guestpass: requested\", \"guestpass: reproduced\""),
            "{out}"
        );
        assert!(!out.contains("gh secret set"), "{out}");

        // Exempting every guestpass label settles it; closing on a result
        // label does not.
        let all = LABELS
            .iter()
            .map(|(l, _, _)| l.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let dir = project(&[(
            ".github/workflows/stale.yml",
            &format!("uses: actions/stale@v9\nwith:\n  exempt-issue-labels: \"{all}\"\n"),
        )]);
        assert!(setup(dir.path()).stale.is_empty());
        let dir = project(&[(
            ".github/workflows/stale.yml",
            &format!(
                "uses: actions/stale@v9\nwith:\n  exempt-issue-labels: \"{all}\"\n  \
                 only-labels: \"guestpass: not reproduced\"\n"
            ),
        )]);
        assert_eq!(setup(dir.path()).stale.len(), 1);
    }

    #[test]
    fn the_trust_page_comes_from_the_policy_and_is_never_replaced() {
        let dir = project(&[(
            "package.json",
            r#"{"name": "app", "devDependencies": {"vite": "5"}}"#,
        )]);
        let stack = detect(dir.path()).unwrap();
        let text = with_support_doc(
            &policy(
                &Profile::of(&stack, Mode::Checkout),
                "app triage bot",
                &Limits::default(),
            ),
            &format!("SUPPORT.md#{TRUST_ANCHOR}"),
        );
        let parsed = Policy::parse(&text).unwrap();
        assert_eq!(
            parsed.support_doc.as_deref(),
            Some("SUPPORT.md#why-this-repository-uses-guestpass")
        );
        let page = trust_block(
            &text,
            &parsed,
            Some("o/r"),
            "SUPPORT.md",
            None,
            DEFAULT_INTRO,
        );
        // GitHub's anchor for the heading is the one the policy links to.
        let slug = TRUST_HEADING.to_lowercase().replace(' ', "-");
        assert_eq!(slug, TRUST_ANCHOR);
        assert!(page.starts_with(BLOCK_BEGIN), "{page}");
        assert!(page.contains(&format!("\n## {TRUST_HEADING}\n")), "{page}");
        assert!(page.contains(&policy_sha256(&text)), "{page}");
        assert!(page.contains("### Our Good Guest pledge (v1)"), "{page}");
        assert!(page.contains("guestpass check o/r"), "{page}");
        let block = find_block(&page).unwrap();
        assert_eq!(block.intro, DEFAULT_INTRO);
        assert_eq!(
            block.generated,
            trust_generated(&parsed, Some("o/r"), "SUPPORT.md", None)
        );
        for (name, s) in &parsed.selectors {
            let reason = s.reason.as_deref().unwrap();
            assert!(
                page.contains(&format!("- **{name}**: {reason}")),
                "{name} missing"
            );
        }
        assert!(page.contains("security/advisories/new"), "{page}");
        assert!(page.contains("guestpass verify <comment link>"), "{page}");
        assert!(page.contains("Enter a password"), "{page}");

        let support = dir.path().join("SUPPORT.md");
        std::fs::write(&support, "# Support\n\nAsk on Discord.\n").unwrap();
        assert_eq!(
            write_trust_page(dir.path(), "SUPPORT.md", &page, false).unwrap(),
            Trust::Added
        );
        let written = std::fs::read_to_string(&support).unwrap();
        assert!(
            written.starts_with(&format!("# Support\n\nAsk on Discord.\n\n{BLOCK_BEGIN}")),
            "{written}"
        );
        // A second run, even with an edited intro, keeps the section.
        std::fs::write(
            &support,
            written.replace("Some bugs only", "Our own words. Some bugs only"),
        )
        .unwrap();
        assert_eq!(
            write_trust_page(dir.path(), "SUPPORT.md", &page, false).unwrap(),
            Trust::Kept
        );
        assert!(
            std::fs::read_to_string(&support)
                .unwrap()
                .contains("Our own words.")
        );
        // With --force, the generated part follows the policy and the
        // maintainers' paragraph stays.
        let edited = std::fs::read_to_string(&support).unwrap();
        let intro = find_block(&edited).unwrap().intro;
        assert!(intro.starts_with("Our own words."), "{intro}");
        let changed = text.replace("outside: deny", "outside: ask");
        let changed_policy = Policy::parse(&changed).unwrap();
        let fresh = trust_block(
            &changed,
            &changed_policy,
            Some("o/r"),
            "SUPPORT.md",
            None,
            &intro,
        );
        assert_eq!(
            write_trust_page(dir.path(), "SUPPORT.md", &fresh, true).unwrap(),
            Trust::Updated
        );
        let updated = std::fs::read_to_string(&support).unwrap();
        assert!(updated.contains("Our own words."), "{updated}");
        assert!(updated.contains("can only be asked for"), "{updated}");
        assert!(updated.contains(&policy_sha256(&changed)), "{updated}");
        assert!(
            updated.starts_with("# Support\n\nAsk on Discord.\n"),
            "{updated}"
        );
        let docs = dir.path().join("docs/SUPPORT.md");
        assert_eq!(
            write_trust_page(dir.path(), "docs/SUPPORT.md", &page, false).unwrap(),
            Trust::Created
        );
        assert!(docs.is_file());
        // From a page in docs/, local links climb to the root.
        let local = trust_generated(&parsed, None, "docs/SUPPORT.md", Some("SECURITY.md".into()));
        assert!(local.contains("](../.github/guestpass.yml)"), "{local}");
        assert!(
            local.contains("[our security policy](../SECURITY.md)"),
            "{local}"
        );
    }

    #[test]
    fn support_doc_paths_stay_inside_the_repository() {
        assert_eq!(relative_doc(Path::new("SUPPORT.md")).unwrap(), "SUPPORT.md");
        assert_eq!(
            relative_doc(Path::new("./docs/SUPPORT.md")).unwrap(),
            "docs/SUPPORT.md"
        );
        assert!(relative_doc(Path::new("../x.md")).is_err());
        assert!(relative_doc(Path::new("/etc/x.md")).is_err());
    }

    #[test]
    fn framework_packs_write_valid_policies_with_reasons() {
        for (dep, selector, command) in [
            ("vite", "vite", "node_modules/.bin/vite"),
            ("vitest", "vitest", "node_modules/.bin/vitest"),
            ("jest", "jest", "node_modules/.bin/jest"),
            ("next", "next", "node_modules/.bin/next"),
            ("webpack", "webpack", "node_modules/.bin/webpack"),
            ("@babel/core", "tool-config", ""),
            ("eslint", "eslint", "node_modules/.bin/eslint"),
            ("typescript", "tsc", "node_modules/.bin/tsc"),
            ("nuxt", "nuxt", "node_modules/.bin/nuxi"),
            ("astro", "astro", "node_modules/.bin/astro"),
            ("@sveltejs/kit", "tool-config", ""),
        ] {
            let dir = project(&[(
                "package.json",
                &format!(
                    r#"{{"name": "app", "private": true, "devDependencies": {{"{dep}": "1"}}}}"#
                ),
            )]);
            let stack = detect(dir.path()).unwrap();
            let text = policy(
                &Profile::of(&stack, Mode::Checkout),
                "x",
                &Limits::default(),
            );
            let parsed = Policy::parse(&text).unwrap_or_else(|e| panic!("{dep}: {e}\n{text}"));
            assert!(
                parsed.selectors.values().all(|s| s.reason.is_some()),
                "{dep}"
            );
            let s = &parsed.selectors[selector];
            if !command.is_empty() {
                let lines = s.command_lines();
                assert_eq!(lines[0][0], command, "{dep}");
                guestpass_policy::check_command(&lines[0], &s.env).unwrap();
            }
        }
        let tools = TOOLS.iter().filter(|t| t.command.is_some());
        for t in tools {
            assert!(
                !t.reason.is_empty(),
                "{} runs a command without a reason",
                t.name
            );
        }
    }

    #[test]
    fn next_runs_without_telemetry() {
        let dir = project(&[(
            "package.json",
            r#"{"name": "app", "private": true, "dependencies": {"next": "15"}}"#,
        )]);
        let stack = detect(dir.path()).unwrap();
        let parsed = Policy::parse(&policy(
            &Profile::of(&stack, Mode::Checkout),
            "x",
            &Limits::default(),
        ))
        .unwrap();
        assert_eq!(
            parsed.selectors["next"]
                .env
                .get("NEXT_TELEMETRY_DISABLED")
                .map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn the_test_issue_names_the_repository() {
        let out = test_issue(Some("o/r"));
        assert!(out.contains("guestpass share o/r#<issue number>"), "{out}");
        assert!(out.contains("guestpass test"), "{out}");
    }
}
