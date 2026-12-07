//! `guestpass check` (the Good Guest setup check): whether a repository's
//! guestpass setup meets the rules a reporter can rely on, from public data
//! at the head of its default branch, or from a local checkout.
//!
//! Each rule has a stable dotted ID and is either checked by code here or
//! a promise, which is only checked for being published. The badge is the
//! repository's own run of this check (`mode: check`); the reporter's CLI
//! recomputes it and never reads the badge. A failing setup still works
//! with guestpass: it just does not meet the rules.

use crate::init::{self, BLOCK_BEGIN, CHECK_WORKFLOW_FILE, WORKFLOW_FILE};
use anyhow::Context;
use clap::Args;
use guestpass_github::{api, workflow};
use guestpass_policy::{Access, Kind, Outside, POLICY_PATH, Policy};
use serde::Serialize;
use serde_yaml::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct CheckArgs {
    /// The repository, as owner/repo (default: the checkout in --dir).
    repo: Option<String>,
    /// A local checkout to check instead of GitHub's copy.
    #[arg(long, conflicts_with = "repo")]
    dir: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// In a checkout: regenerate the trust page's generated part for the
    /// current policy, keeping the maintainers' paragraph.
    #[arg(long, requires = "dir")]
    fix: bool,
    /// Inside the Action: whether model authentication is configured (API key or federation).
    #[arg(long, hide = true)]
    model_key_set: Option<bool>,
    /// Inside the Action: also write the table to this file
    /// ($GITHUB_STEP_SUMMARY).
    #[arg(long, hide = true)]
    summary: Option<PathBuf>,
}

/// Checked by code here, or a promise that is only checked for being
/// published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind2 {
    Code,
    Promise,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    /// Worth a look, but the rule is met.
    Warn,
    /// Could not be checked here (offline, or outside the repository's run).
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct Criterion {
    pub id: &'static str,
    pub kind: Kind2,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub repo: Option<String>,
    pub commit: Option<String>,
    pub guestpass: &'static str,
    pub criteria: Vec<Criterion>,
}

impl Report {
    pub fn met(&self) -> usize {
        self.criteria
            .iter()
            .filter(|c| matches!(c.status, Status::Pass | Status::Warn))
            .count()
    }

    pub fn checked(&self) -> usize {
        self.criteria
            .iter()
            .filter(|c| c.status != Status::Skip)
            .count()
    }

    pub fn failing(&self) -> Vec<&'static str> {
        self.criteria
            .iter()
            .filter(|c| c.status == Status::Fail)
            .map(|c| c.id)
            .collect()
    }
}

/// Everything the rules read, from a checkout or from GitHub.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    /// `owner/repo`.
    pub repo: Option<String>,
    pub commit: Option<String>,
    pub default_branch: Option<String>,
    pub public: Option<bool>,
    pub policy_text: Option<String>,
    /// `.github/workflows/<name>` → its text.
    pub workflows: BTreeMap<String, String>,
    /// `.github/ISSUE_TEMPLATE/<name>` → its text: issue forms and
    /// templates, which can label every issue opened with them.
    pub issue_templates: BTreeMap<String, String>,
    /// Other files the rules read, by repository path (the trust page,
    /// `.github/stale.yml`, security policies), present or `None`.
    pub files: BTreeMap<String, Option<String>>,
    /// The repository's labels, when known.
    pub labels: Option<BTreeSet<String>>,
    /// The refs the workflows use the guestpass Action at, confirmed.
    /// `None` from a checkout; why not, when guestpass's releases could not
    /// be read.
    pub releases: Option<Result<Confirmed, String>>,
    /// The setup check's newest runs on the default branch, and the head
    /// commit's date, when checked from outside the repository's run.
    pub freshness: Option<(Vec<api::RunInfo>, String)>,
    /// From the Action: whether the model key is set.
    pub model_key_set: Option<bool>,
    /// GitHub's state for each of the policy's workflows (`active` when
    /// turned on), or why one could not be read, when checked from outside
    /// the repository's own check run.
    pub workflow_states: Option<Result<BTreeMap<String, String>, String>>,
}

/// Each ref the guestpass Action is used at → the release it is
/// (`v0.1.3 (3d9e8c2)`), or why it is not one.
pub type Confirmed = BTreeMap<String, Result<String, String>>;

/// Files the rules read besides the policy and the workflows.
const SECURITY_DOCS: [&str; 3] = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"];
const PROBOT_STALE: &str = ".github/stale.yml";
const ISSUE_TEMPLATES: &str = ".github/ISSUE_TEMPLATE";
/// Configurations of bots that label issues by their text.
const LABELER_CONFIGS: [&str; 3] = [
    ".github/labeler.yml",
    ".github/issue-labeler.yml",
    ".github/issue_label_bot.yaml",
];

impl Snapshot {
    /// From a checkout. Labels, releases and freshness are left unknown.
    pub fn local(dir: &Path) -> anyhow::Result<Snapshot> {
        let read = |rel: &str| std::fs::read_to_string(dir.join(rel)).ok();
        let mut s = Snapshot {
            repo: init::repo_name(dir),
            policy_text: read(POLICY_PATH),
            ..Snapshot::default()
        };
        if let Ok(entries) = std::fs::read_dir(dir.join(".github/workflows")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if (name.ends_with(".yml") || name.ends_with(".yaml"))
                    && let Ok(text) = std::fs::read_to_string(entry.path())
                {
                    s.workflows.insert(name, text);
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(dir.join(ISSUE_TEMPLATES)) {
            for entry in entries.flatten().take(40) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if issue_template(&name)
                    && let Ok(text) = std::fs::read_to_string(entry.path())
                {
                    s.issue_templates.insert(name, text);
                }
            }
        }
        for path in s.wanted_files() {
            let text = read(&path);
            s.files.insert(path, text);
        }
        Ok(s)
    }

    /// From GitHub: the default branch's head, the repository's labels,
    /// guestpass's releases and, unless `own_run`, the setup check's runs
    /// and whether the policy's workflows are turned on.
    pub async fn remote(
        repo: &str,
        token: Option<&str>,
        own_run: bool,
    ) -> anyhow::Result<Snapshot> {
        let client = guestpass_github::http_client()?;
        let info = api::repo(&client, repo, token).await?;
        let full = info.full_name.clone();
        let commit = api::head_commit(&client, &info, token).await?;
        let text = |bytes: Option<Vec<u8>>| bytes.and_then(|b| String::from_utf8(b).ok());
        let mut s = Snapshot {
            repo: Some(full.clone()),
            commit: Some(commit.clone()),
            default_branch: Some(info.default_branch.clone()),
            public: Some(!info.private),
            policy_text: text(
                api::file_at(&client, &full, POLICY_PATH, &commit, 64 * 1024, token).await?,
            ),
            ..Snapshot::default()
        };
        if let Some(names) =
            api::list_dir(&client, &full, ".github/workflows", &commit, token).await?
        {
            for name in names
                .into_iter()
                .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
                .take(40)
            {
                let path = format!(".github/workflows/{name}");
                if let Some(t) =
                    text(api::file_at(&client, &full, &path, &commit, 256 * 1024, token).await?)
                {
                    s.workflows.insert(name, t);
                }
            }
        }
        if let Some(names) = api::list_dir(&client, &full, ISSUE_TEMPLATES, &commit, token).await? {
            for name in names.into_iter().filter(|n| issue_template(n)).take(40) {
                let path = format!("{ISSUE_TEMPLATES}/{name}");
                if let Some(t) =
                    text(api::file_at(&client, &full, &path, &commit, 64 * 1024, token).await?)
                {
                    s.issue_templates.insert(name, t);
                }
            }
        }
        for path in s.wanted_files() {
            let t = text(api::file_at(&client, &full, &path, &commit, 256 * 1024, token).await?);
            s.files.insert(path, t);
        }
        s.labels = Some(
            api::labels(&client, &full, token)
                .await?
                .into_iter()
                .collect(),
        );
        // Best effort: without them, a release is reported as unconfirmed,
        // not failed, with why. The error names a repository or URL, never
        // the token, which goes in a header.
        s.releases = Some(match workflow::Releases::fetch(&client, token).await {
            Ok(known) => {
                let refs: BTreeSet<String> = s
                    .workflows
                    .values()
                    .flat_map(|t| jobs(t))
                    .flat_map(|j| j.steps.into_iter().filter_map(|st| st.guestpass_ref))
                    .collect();
                let mut confirmed = BTreeMap::new();
                for at in refs {
                    let found = known.confirm(&client, &at, token).await;
                    confirmed.insert(at, found);
                }
                Ok(confirmed)
            }
            // Long enough for a request error's URL, marked where cut.
            Err(e) => Err(crate::share::one_line(
                &e.to_string().replace('`', "'"),
                160,
            )),
        });
        if !own_run {
            let runs = api::workflow_runs(
                &client,
                &full,
                CHECK_WORKFLOW_FILE,
                &info.default_branch,
                token,
            )
            .await?;
            let date = api::commit_date(&client, &full, &commit, token).await?;
            s.freshness = Some((runs, date));
            // Best effort, like the releases: a paused bot is a warning.
            let mut states = BTreeMap::new();
            for file in s.policy().map(|p| p.workflows).unwrap_or_default() {
                let state = api::workflow_state(&client, &full, &file, token)
                    .await
                    .map_err(|e| crate::share::one_line(&e.to_string(), 120));
                states.insert(file, state);
            }
            s.workflow_states = Some(
                states
                    .into_iter()
                    .map(|(f, st)| st.map(|st| (f, st)))
                    .collect(),
            );
        }
        Ok(s)
    }

    fn policy(&self) -> Option<Policy> {
        Policy::parse(self.policy_text.as_deref()?).ok()
    }

    /// The trust page's path in the repository, from the policy's
    /// `support_doc`: a path, or a link to a file of this repository.
    fn support_path(&self) -> Option<String> {
        let doc = self.policy()?.support_doc?;
        let doc = doc.split('#').next().unwrap_or_default();
        match doc.strip_prefix("https://github.com/") {
            Some(rest) => {
                // GitHub's names ignore case.
                let repo = self.repo.as_deref()?;
                let named = rest.get(..repo.len())?;
                let rest = match named.eq_ignore_ascii_case(repo) {
                    true => rest[repo.len()..].strip_prefix("/blob/")?,
                    false => return None,
                };
                // Past the branch, tag or commit.
                rest.split_once('/').map(|(_, path)| path.to_string())
            }
            None if !doc.contains("://") && !doc.is_empty() => {
                Some(doc.trim_start_matches("./").to_string())
            }
            None => None,
        }
    }

    fn wanted_files(&self) -> Vec<String> {
        let mut out: Vec<String> = SECURITY_DOCS.iter().map(|s| s.to_string()).collect();
        out.push(PROBOT_STALE.into());
        out.extend(LABELER_CONFIGS.iter().map(|s| s.to_string()));
        if let Some(doc) = self.support_path() {
            out.push(doc);
        }
        out
    }

    fn file(&self, path: &str) -> Option<&str> {
        self.files.get(path).and_then(|t| t.as_deref())
    }

    fn security_doc(&self) -> Option<String> {
        SECURITY_DOCS
            .iter()
            .find(|p| self.file(p).is_some())
            .map(|p| p.to_string())
    }
}

pub async fn run(args: CheckArgs) -> std::process::ExitCode {
    use std::process::ExitCode;
    let snapshot = match load(&args).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("guestpass: could not check: {e:#}");
            return ExitCode::from(2);
        }
    };
    if args.fix {
        let dir = args.dir.clone().unwrap_or_default();
        match fix(&dir, &snapshot) {
            Ok(message) => eprintln!("{message}"),
            Err(e) => {
                eprintln!("guestpass: could not fix the trust page: {e:#}");
                return ExitCode::from(2);
            }
        }
        // Checked again after the fix.
        match load(&args).await {
            Ok(s) => return finish(&args, &evaluate(&s)),
            Err(e) => {
                eprintln!("guestpass: could not check: {e:#}");
                return ExitCode::from(2);
            }
        }
    }
    finish(&args, &evaluate(&snapshot))
}

async fn load(args: &CheckArgs) -> anyhow::Result<Snapshot> {
    let mut s = match (&args.repo, &args.dir) {
        (Some(repo), _) => {
            // The GitHub CLI's, outside Actions, so a private repository
            // can be checked too.
            let token = std::env::var("GITHUB_TOKEN")
                .or_else(|_| std::env::var("GH_TOKEN"))
                .ok()
                .filter(|t| !t.is_empty())
                .or_else(|| crate::share::gh_token(args.dir.as_deref()));
            // The repository's own check run: its newest run is this one.
            let own_run = std::env::var("GITHUB_REPOSITORY")
                .is_ok_and(|r| r.eq_ignore_ascii_case(repo))
                && std::env::var("GITHUB_WORKFLOW_REF")
                    .is_ok_and(|w| w.contains(CHECK_WORKFLOW_FILE));
            Snapshot::remote(repo, token.as_deref(), own_run).await?
        }
        (None, dir) => {
            let dir = match dir {
                Some(d) => d.clone(),
                None => std::env::current_dir()?,
            };
            Snapshot::local(&dir.canonicalize().context("no such directory")?)?
        }
    };
    s.model_key_set = args.model_key_set;
    Ok(s)
}

fn finish(args: &CheckArgs, report: &Report) -> std::process::ExitCode {
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_default()
        );
    } else {
        print!("{}", render(report));
    }
    if let Some(path) = &args.summary {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, markdown(report).as_bytes()));
    }
    match report.failing().is_empty() {
        true => std::process::ExitCode::SUCCESS,
        false => std::process::ExitCode::from(1),
    }
}

/// Rewrites the generated part of the trust page for the current policy.
fn fix(dir: &Path, s: &Snapshot) -> anyhow::Result<String> {
    let text = s
        .policy_text
        .as_deref()
        .context("there is no .github/guestpass.yml")?;
    let policy = Policy::parse(text)?;
    let doc = s
        .support_path()
        .unwrap_or_else(|| init::DEFAULT_SUPPORT_DOC.to_string());
    let existing = std::fs::read_to_string(dir.join(&doc)).unwrap_or_default();
    let intro = init::find_block(&existing)
        .map(|b| b.intro)
        .filter(|i| !i.is_empty())
        .unwrap_or_else(|| init::DEFAULT_INTRO.to_string());
    let block = init::trust_block(
        text,
        &policy,
        s.repo.as_deref(),
        &doc,
        s.security_doc(),
        &intro,
    );
    // Plain files inside the repository only, as init writes them.
    Ok(match init::write_trust_page(dir, &doc, &block, true)? {
        init::Trust::Updated => format!("Updated the generated part of the trust page in {doc}."),
        init::Trust::Kept => format!(
            "{doc} has a \"{}\" section without guestpass's markers; delete it and run this again.",
            init::TRUST_HEADING
        ),
        init::Trust::Added | init::Trust::Created => format!("Added the trust page to {doc}."),
    })
}

/// Whether an automation's text uses `label` as what it closes on: in a
/// `labels:` input (issues-helper's close-issues) or an `only-labels` /
/// `onlyLabels` setting.
fn closes_on(text: &str, label: &str) -> bool {
    text.lines().any(|line| {
        let l = line.trim_start();
        [
            "labels:",
            "only-labels:",
            "only-issue-labels:",
            "onlyLabels:",
            "any-of-labels:",
        ]
        .iter()
        .any(|k| l.starts_with(k))
            && !l.starts_with("exempt")
            && l.contains(label)
    })
}

/// Whether `name` in `.github/ISSUE_TEMPLATE` is an issue form or template.
fn issue_template(name: &str) -> bool {
    [".yml", ".yaml", ".md"].iter().any(|e| name.ends_with(e)) && name != "config.yml"
}

/// What applies one of the request `labels` without a maintainer: issue
/// forms and templates that list it, and workflows or labeler bots that add
/// it. GitHub Apps installed on the repository cannot be seen from here.
fn auto_labelled(s: &Snapshot, labels: &[String]) -> Vec<String> {
    let lower: Vec<String> = labels.iter().map(|l| l.to_lowercase()).collect();
    // GitHub compares label names without case.
    let names = |text: &str| -> Vec<&String> {
        let text = text.to_lowercase();
        labels
            .iter()
            .zip(&lower)
            .filter(|(_, l)| text.contains(l.as_str()))
            .map(|(l, _)| l)
            .collect()
    };
    let quoted = |ls: Vec<&String>| {
        ls.iter()
            .map(|l| format!("\"{l}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = Vec::new();
    for (name, text) in &s.issue_templates {
        let applied: Vec<&String> = match template_labels(name, text) {
            Some(given) => labels
                .iter()
                .filter(|l| given.iter().any(|g| g.to_lowercase() == l.to_lowercase()))
                .collect(),
            None => names(text),
        };
        if !applied.is_empty() {
            out.push(format!(
                "{ISSUE_TEMPLATES}/{name} labels every issue opened with it {}",
                quoted(applied)
            ));
        }
    }
    // Ways a workflow adds a label to an issue.
    const ADDS: [&str; 8] = [
        "--add-label",
        "addLabels",
        "add-labels",
        "add_labels",
        "issue-labeler",
        "labeler@",
        "action-add-labels",
        "/labels",
    ];
    for (name, text) in &s.workflows {
        if name == WORKFLOW_FILE || name == CHECK_WORKFLOW_FILE {
            continue;
        }
        let applied = names(text);
        if !applied.is_empty() && ADDS.iter().any(|a| text.contains(a)) {
            out.push(format!(
                ".github/workflows/{name} may add {}",
                quoted(applied)
            ));
        }
    }
    for path in LABELER_CONFIGS {
        if let Some(text) = s.file(path) {
            let applied = names(text);
            if !applied.is_empty() {
                out.push(format!("{path} may add {}", quoted(applied)));
            }
        }
    }
    out
}

/// The labels an issue form (`labels:`) or a Markdown template's front
/// matter gives every issue opened with it; `None` when it cannot be read,
/// so that any mention of a label counts.
fn template_labels(name: &str, text: &str) -> Option<Vec<String>> {
    let yaml = match name.ends_with(".md") {
        true => match text.trim_start().strip_prefix("---") {
            Some(rest) => &rest[..rest.find("\n---")?],
            None => return Some(vec![]),
        },
        false => text,
    };
    let doc = serde_yaml::from_str::<Value>(yaml).ok()?;
    Some(match doc.get("labels") {
        Some(Value::Sequence(ls)) => ls
            .iter()
            .filter_map(Value::as_str)
            .map(|l| l.trim().to_string())
            .collect(),
        Some(Value::String(ls)) => ls
            .split(',')
            .map(|l| l.trim().trim_matches(['"', '\'']).to_string())
            .collect(),
        _ => vec![],
    })
}

/// Whether a recognized automation exempts every one of `labels` and
/// closes on none of them.
pub fn leaves_alone(a: &Automation, labels: &[String]) -> bool {
    a.known
        && labels.iter().all(|l| a.text.contains(l.as_str()))
        && !labels.iter().any(|l| closes_on(&a.text, l))
}

/// Every rule, in order.
pub fn evaluate(s: &Snapshot) -> Report {
    let mut c: Vec<Criterion> = Vec::new();
    let mut add = |id: &'static str, kind: Kind2, status: Status, detail: String| {
        c.push(Criterion {
            id,
            kind,
            status,
            detail,
        })
    };
    use Kind2::Code;
    use Status::{Fail, Pass, Skip, Warn};

    // The policy.
    let policy = match s.policy_text.as_deref() {
        None => {
            add(
                "policy.valid",
                Code,
                Fail,
                format!("there is no {POLICY_PATH}"),
            );
            None
        }
        Some(text) => match Policy::parse(text) {
            Ok(p) => {
                add(
                    "policy.valid",
                    Code,
                    Pass,
                    "the policy parses within guestpass's limits".into(),
                );
                Some(p)
            }
            Err(e) => {
                add("policy.valid", Code, Fail, e.to_string());
                None
            }
        },
    };
    if let Some(p) = &policy {
        add(
            "policy.outside-deny",
            Code,
            if p.outside == Outside::Deny {
                Pass
            } else {
                Fail
            },
            match p.outside {
                Outside::Deny => {
                    "anything the policy does not list is refused without asking".into()
                }
                Outside::Ask => {
                    "`outside: ask` lets the bot ask for anything; use `outside: deny`".into()
                }
            },
        );
        let (reaching, large) = source_reach(p);
        add(
            "policy.sources-ask",
            Code,
            match (reaching.is_empty(), large.is_empty()) {
                (false, _) => Fail,
                (true, false) => Warn,
                (true, true) => Pass,
            },
            match (reaching.is_empty(), large.is_empty()) {
                (false, _) => format!(
                    "offered up front, these selectors reach source files; move them to `tier: ask`: {}",
                    reaching.join(", ")
                ),
                (true, false) => format!(
                    "source files are asked for one at a time; these selectors allow more than 500 files: {}",
                    large.join(", ")
                ),
                (true, true) => {
                    "source files are asked for one at a time, never offered up front".into()
                }
            },
        );
        let missing: Vec<&str> = p
            .selectors
            .iter()
            .filter(|(_, s)| s.reason.is_none())
            .map(|(n, _)| n.as_str())
            .collect();
        add(
            "policy.reasons",
            Code,
            if missing.is_empty() { Pass } else { Fail },
            match missing.is_empty() {
                true => "every selector says why the bot needs it".into(),
                false => format!("these selectors have no `reason`: {}", missing.join(", ")),
            },
        );
        let anthropic = p.model_provider.as_deref() == Some("Anthropic");
        add(
            "policy.provider",
            Code,
            if anthropic { Pass } else { Fail },
            match anthropic {
                true => "the model provider is named: Anthropic, the only one guestpass's proxy reaches".into(),
                false => "`model_provider` must be `Anthropic`, the only provider guestpass's proxy reaches".into(),
            },
        );
        let offer_on: Vec<String> = p
            .labels
            .as_ref()
            .map(|l| l.offer_on.clone())
            .unwrap_or_default();
        let automatic = auto_labelled(s, &crate::share::labels(p));
        add(
            "policy.maintainer-asks",
            Code,
            if offer_on.is_empty() && automatic.is_empty() {
                Pass
            } else {
                Fail
            },
            match (offer_on.is_empty(), automatic.is_empty()) {
                (true, true) => "sessions are offered only on a label a maintainer applies; no \
                                 issue form or workflow here applies it"
                    .into(),
                (false, _) => format!(
                    "`labels.offer_on` offers sessions unprompted ({}); remove it",
                    offer_on.join(", ")
                ),
                (true, false) => format!(
                    "the request label is applied without a maintainer, so anyone opening an \
                     issue could start a session: {}",
                    automatic.join("; ")
                ),
            },
        );
    }

    // The trust page.
    let (status, detail) = support(s, policy.as_ref());
    add("support.current", Code, status, detail);
    let pledge = s
        .support_path()
        .and_then(|doc| s.file(&doc).map(String::from))
        .and_then(|t| init::find_block(&t))
        .is_some_and(|b| {
            init::PLEDGE
                .iter()
                .all(|(title, text)| b.generated.contains(&format!("**{title}** {text}")))
        });
    add(
        "pledge.published",
        Kind2::Promise,
        if pledge { Pass } else { Fail },
        match pledge {
            true => "the Good Guest pledge (v1) is published on the trust page".into(),
            false => "the Good Guest pledge (v1) is not on the trust page".into(),
        },
    );

    // The triage workflows.
    let labels: BTreeSet<String> = policy
        .as_ref()
        .map(|p| crate::share::labels(p).into_iter().collect())
        .unwrap_or_default();
    let declared: Vec<String> = policy
        .as_ref()
        .map(|p| p.workflows.clone())
        .unwrap_or_default();
    let files: Vec<(&String, Option<&String>)> =
        declared.iter().map(|f| (f, s.workflows.get(f))).collect();
    let missing: Vec<&str> = files
        .iter()
        .filter(|(_, t)| t.is_none())
        .map(|(f, _)| f.as_str())
        .collect();
    let texts: Vec<(&String, &String)> = files
        .iter()
        .filter_map(|(f, t)| t.map(|t| (*f, t)))
        .collect();
    let findings: Vec<String> = texts
        .iter()
        .flat_map(|(f, t)| {
            workflow::analyze(t)
                .findings
                .into_iter()
                .map(move |x| format!("{f}: {x}"))
        })
        .collect();
    add(
        "workflow.reporter-check",
        Code,
        if missing.is_empty() && findings.is_empty() && !declared.is_empty() {
            Pass
        } else {
            Fail
        },
        match (missing.is_empty(), findings.is_empty()) {
            (false, _) => format!(
                "the policy names workflows that do not exist: {}",
                missing.join(", ")
            ),
            (true, false) => findings.join("; "),
            (true, true) if declared.is_empty() => "the policy names no workflow".into(),
            (true, true) => {
                "the jobs that connect to reporters run only the guestpass Action".into()
            }
        },
    );
    let jobs: Vec<(String, Job)> = texts
        .iter()
        .flat_map(|(f, t)| jobs(t).into_iter().map(move |j| (f.to_string(), j)))
        .collect();
    let refs: BTreeSet<String> = jobs
        .iter()
        .flat_map(|(_, j)| j.steps.iter().filter_map(|st| st.guestpass_ref.clone()))
        .collect();
    let releases = s
        .releases
        .as_ref()
        .map(|r| r.as_ref().map_err(String::as_str));
    let (status, detail) = release_rule(&refs, releases);
    add("workflow.release", Code, status, detail);

    let claiming: Vec<&(String, Job)> = jobs.iter().filter(|(_, j)| j.id_token).collect();
    let mut problems = Vec::new();
    for (f, j) in &claiming {
        if j.writes_besides_id_token {
            problems.push(format!(
                "{f} job `{}` has write permissions besides the identity token",
                j.name
            ));
        }
        // Off Ubuntu the Action has no bundled binary and refuses to run.
        if !(j.runs_on.len() == 1 && j.runs_on[0].starts_with("ubuntu-")) {
            problems.push(format!(
                "{f} job `{}` runs on {:?}, not a GitHub-hosted Ubuntu runner",
                j.name, j.runs_on
            ));
        }
    }
    add(
        "workflow.agent-no-write",
        Code,
        match problems.is_empty() {
            false => Fail,
            true if claiming.is_empty() => Fail,
            true => Pass,
        },
        match problems.is_empty() {
            false => problems.join("; "),
            true if claiming.is_empty() => "no job can connect to a reporter".into(),
            true => {
                "the job that runs the agent can write nothing and runs on GitHub's own machines"
                    .into()
            }
        },
    );
    let voice: Vec<String> = jobs
        .iter()
        .filter(|(_, j)| j.writes_issues)
        .filter(|(_, j)| {
            j.steps.is_empty()
                || j.steps.iter().any(|st| {
                    st.guestpass_ref.is_none()
                        || !matches!(st.mode.as_deref(), Some("offer" | "post"))
                })
        })
        .map(|(f, j)| format!("{f} job `{}`", j.name))
        .collect();
    let none = texts.is_empty();
    add(
        "workflow.bot-voice",
        Code,
        if voice.is_empty() && !none {
            Pass
        } else {
            Fail
        },
        match (voice.is_empty(), none) {
            (_, true) => "there is no triage workflow to check".into(),
            (true, false) => "only guestpass's offer and post steps can comment as the bot".into(),
            (false, false) => format!(
                "these jobs can write to issues and run other code: {}",
                voice.join(", ")
            ),
        },
    );
    let (status, detail) = match none {
        true => (Fail, "there is no triage workflow to check".to_string()),
        false => gated(&texts, &jobs, &labels),
    };
    add("workflow.gated", Code, status, detail);
    let bounded: Vec<String> = claiming
        .iter()
        .flat_map(|(f, j)| {
            let mut out = Vec::new();
            if j.timeout.is_none_or(|t| t > 30) {
                out.push(format!(
                    "{f} job `{}` needs `timeout-minutes` of 30 or less",
                    j.name
                ));
            }
            if !j.concurrency_on_issue {
                out.push(format!(
                    "{f} job `{}` needs job-level concurrency keyed on the issue number, with \
                     `cancel-in-progress: false`",
                    j.name
                ));
            }
            out
        })
        .collect();
    add(
        "workflow.bounded",
        Code,
        if bounded.is_empty() && !claiming.is_empty() {
            Pass
        } else {
            Fail
        },
        match (bounded.is_empty(), claiming.is_empty()) {
            (_, true) => "no job can connect to a reporter".into(),
            (true, false) => {
                "a session's job is time-limited, and one runs per issue at a time".into()
            }
            (false, false) => bounded.join("; "),
        },
    );

    // The repository.
    add(
        "repo.public",
        Code,
        match s.public {
            Some(true) => Pass,
            Some(false) => Fail,
            None => Skip,
        },
        match s.public {
            Some(true) => "the repository is public, so anyone can review the setup".into(),
            Some(false) => "the repository is private; guestpass is for public repositories".into(),
            None => "not checked in a local checkout".into(),
        },
    );
    match &s.labels {
        Some(have) => {
            let missing: Vec<&String> = labels
                .iter()
                .filter(|l| !have.iter().any(|h| crate::share::same_label(h, l)))
                .collect();
            add(
                "repo.labels",
                Code,
                if missing.is_empty() && !labels.is_empty() {
                    Pass
                } else {
                    Fail
                },
                match (missing.is_empty(), labels.is_empty()) {
                    (_, true) => "there is no valid policy naming labels".into(),
                    (true, false) => "the policy's labels exist".into(),
                    (false, false) => format!(
                        "create the labels: {}",
                        missing
                            .iter()
                            .map(|l| format!("\"{l}\""))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                },
            );
        }
        None => add(
            "repo.labels",
            Code,
            Skip,
            "not checked in a local checkout".into(),
        ),
    }
    let all_labels: Vec<String> = policy.as_ref().map(guestpass_labels).unwrap_or_default();
    let automations = close_automations(&s.workflows, s.file(PROBOT_STALE), &all_labels);
    let unexempt: Vec<String> = automations
        .iter()
        .filter(|a| a.known && !all_labels.iter().all(|l| a.text.contains(l.as_str())))
        .map(|a| format!("{} ({})", a.file, a.patch))
        .collect();
    // A closer whose own trigger is one of guestpass's labels: it closes on
    // a guestpass result.
    let acts_on: Vec<String> = automations
        .iter()
        .filter(|a| a.known)
        .filter_map(|a| {
            let hits: Vec<&String> = all_labels
                .iter()
                .filter(|l| closes_on(&a.text, l))
                .collect();
            (!hits.is_empty()).then(|| {
                format!(
                    "{} closes issues labelled {}",
                    a.file,
                    hits.iter()
                        .map(|l| format!("\"{l}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
        })
        .collect();
    let unknown: Vec<String> = automations
        .iter()
        .filter(|a| !a.known)
        .map(|a| a.file.clone())
        .collect();
    add(
        "repo.stays-open",
        Code,
        match (unexempt.is_empty() && acts_on.is_empty(), unknown.is_empty()) {
            (false, _) => Fail,
            (true, false) => Warn,
            (true, true) => Pass,
        },
        match (unexempt.is_empty() && acts_on.is_empty(), unknown.is_empty()) {
            (false, _) => acts_on
                .iter()
                .cloned()
                .chain(unexempt.iter().map(|u| {
                    format!("this closes or marks issues stale without exempting guestpass's labels: {u}")
                }))
                .collect::<Vec<_>>()
                .join("; "),
            (true, false) => format!(
                "these may close issues; check that they leave guestpass's labels alone: {}",
                unknown.join(", ")
            ),
            (true, true) => "no automation closes issues waiting for a session".into(),
        },
    );
    add(
        "repo.key-set",
        Code,
        match s.model_key_set {
            Some(true) => Pass,
            Some(false) => Fail,
            None => Skip,
        },
        match s.model_key_set {
            Some(true) => "model authentication is configured (API key or federation)".into(),
            Some(false) => {
                "neither an API key nor federation is configured, so sessions would fail".into()
            }
            None => "checked only in the repository's own setup check run".into(),
        },
    );

    let (status, detail) = workflow_on(s.workflow_states.as_ref());
    add("workflow.on", Code, status, detail);

    // The badge.
    let (status, detail) = badge_workflow(s, &refs);
    add("badge.workflow", Code, status, detail);
    let (status, detail) = badge_fresh(s);
    add("badge.fresh", Code, status, detail);

    Report {
        repo: s.repo.clone(),
        commit: s.commit.clone(),
        guestpass: env!("CARGO_PKG_VERSION"),
        criteria: c,
    }
}

/// Whether the policy's workflows are turned on. Turned off, a workflow
/// starts no runs; with all of them off the bot neither offers sessions
/// nor connects. That is how maintainers pause guestpass, so a warning,
/// not a failure.
fn workflow_on(states: Option<&Result<BTreeMap<String, String>, String>>) -> (Status, String) {
    let states = match states {
        None => {
            return (
                Status::Skip,
                "checked only against GitHub, outside the repository's own check run".into(),
            );
        }
        Some(Err(why)) => return (Status::Skip, format!("could not be read ({why})")),
        Some(Ok(states)) if states.is_empty() => {
            return (
                Status::Skip,
                "there is no valid policy naming workflows".into(),
            );
        }
        Some(Ok(states)) => states,
    };
    let (on, other): (Vec<_>, Vec<_>) = states.iter().partition(|(_, state)| *state == "active");
    // Turned off, as GitHub names it; any other state may still run.
    let (off, unknown): (Vec<_>, Vec<_>) = other
        .into_iter()
        .partition(|(_, state)| state.starts_with("disabled_") || state.as_str() == "deleted");
    if off.is_empty() && unknown.is_empty() {
        return (
            Status::Pass,
            format!(
                "turned on: {}",
                on.iter()
                    .map(|(f, _)| f.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let (deleted, turned_off): (Vec<_>, Vec<_>) =
        off.iter().partition(|(_, state)| *state == "deleted");
    let mut detail = vec![match (on.is_empty(), unknown.is_empty()) {
        (true, true) => "the bot neither offers sessions nor connects".to_string(),
        (false, _) => format!(
            "only {} can start a run",
            on.iter()
                .map(|(f, _)| f.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (true, false) => "none is turned on".to_string(),
    }];
    if !unknown.is_empty() {
        detail.push(format!(
            "in a state this guestpass does not know: {}",
            unknown
                .iter()
                .map(|(f, st)| format!("{f} ({})", crate::share::one_line(st, 40)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !turned_off.is_empty() {
        detail.push(format!(
            "turned off: {}; turn it on in the Actions tab or with `gh workflow enable`",
            turned_off
                .iter()
                .map(|(f, st)| format!("{f} ({})", crate::share::one_line(st, 40)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !deleted.is_empty() {
        detail.push(format!(
            "deleted: {}; restore it under .github/workflows",
            deleted
                .iter()
                .map(|(f, _)| f.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    (Status::Warn, detail.join("; "))
}

/// Source file extensions a grant-tier read selector should not reach.
const SOURCE_EXTENSIONS: &[&str] = &[
    "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "vue", "svelte", "astro", "py", "rb",
    "go", "rs", "java", "kt", "php", "cs", "swift", "c", "cc", "cpp", "h",
];

/// Grant-tier read selectors whose patterns reach source files by
/// wildcard (a config file named in full is fine), and selectors allowing
/// more than 500 files.
fn source_reach(p: &Policy) -> (Vec<String>, Vec<String>) {
    let mut reaching = Vec::new();
    let mut large = Vec::new();
    for (name, s) in p.grants() {
        if s.kind() != Some(Kind::Files) || s.access.unwrap_or_default() != Access::Read {
            continue;
        }
        if s.max_matches.is_some_and(|m| m > 500) {
            large.push(name.clone());
        }
        let wild = s.files.iter().flatten().any(|pattern| {
            let last = pattern.rsplit('/').next().unwrap_or(pattern);
            let Some((stem, ext)) = last.rsplit_once('.') else {
                return false;
            };
            let exts: Vec<&str> = ext
                .trim_start_matches('{')
                .trim_end_matches('}')
                .split(',')
                .collect();
            let source = exts.iter().any(|e| SOURCE_EXTENSIONS.contains(e));
            source && (stem.contains('*') || pattern.contains("**"))
        });
        if wild {
            reaching.push(name.clone());
        }
    }
    (reaching, large)
}

fn support(s: &Snapshot, policy: Option<&Policy>) -> (Status, String) {
    use Status::{Fail, Pass};
    let Some(policy) = policy else {
        return (
            Fail,
            "there is no valid policy to render the trust page from".into(),
        );
    };
    let Some(doc) = s.support_path() else {
        // Such as a link made before the repository was renamed.
        let other = policy
            .support_doc
            .as_deref()
            .and_then(|d| d.strip_prefix("https://github.com/"))
            .map(|d| d.split('/').take(2).collect::<Vec<_>>().join("/"));
        return (
            Fail,
            match (other, s.repo.as_deref()) {
                (Some(other), Some(repo)) => format!(
                    "the policy's `support_doc` links to {}, not this repository ({repo}); set it \
                     to the page's path in this repository, such as \
                     SUPPORT.md#{}",
                    workflow::shown(&other),
                    init::TRUST_ANCHOR
                ),
                _ => format!(
                    "the policy's `support_doc` must point at a file in this repository, such as \
                     SUPPORT.md#{}",
                    init::TRUST_ANCHOR
                ),
            },
        );
    };
    let Some(text) = s.file(&doc) else {
        return (Fail, format!("{doc} does not exist"));
    };
    let Some(block) = init::find_block(text) else {
        return (
            Fail,
            format!(
                "{doc} has no generated trust page block (`{BLOCK_BEGIN} …`); run `guestpass check --dir . --fix`"
            ),
        );
    };
    let policy_text = s.policy_text.as_deref().unwrap_or_default();
    if block.template != Some(init::TRUST_TEMPLATE) {
        return (
            Fail,
            format!(
                "{doc}'s trust page uses another template; run `guestpass check --dir . --fix`"
            ),
        );
    }
    if block.policy_sha256.as_deref() != Some(init::policy_sha256(policy_text).as_str()) {
        return (
            Fail,
            format!(
                "{doc}'s trust page was written for another version of the policy; run `guestpass check --dir . --fix`"
            ),
        );
    }
    let want = init::trust_generated(policy, s.repo.as_deref(), &doc, s.security_doc());
    match block.generated == want {
        true => (
            Pass,
            format!("{doc}'s trust page says what the current policy allows"),
        ),
        false => (
            Fail,
            format!(
                "{doc}'s trust page differs from what the policy says; run `guestpass check --dir . --fix`"
            ),
        ),
    }
}

fn release_rule(
    refs: &BTreeSet<String>,
    releases: Option<Result<&Confirmed, &str>>,
) -> (Status, String) {
    use Status::{Fail, Pass, Warn};
    if refs.is_empty() {
        return (Fail, "no job uses the guestpass Action".into());
    }
    let tag_like = |r: &str| {
        r.strip_prefix('v').is_some_and(|v| {
            !v.is_empty()
                && v.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    let quoted = |rs: Vec<&String>| {
        rs.iter()
            .map(|r| format!("`{r}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // A tag can be moved to other code; a commit cannot.
    let by_tag: Vec<&String> = refs.iter().filter(|r| !api::is_commit(r)).collect();
    let Some(Ok(releases)) = releases else {
        let unknown: Vec<&String> = refs
            .iter()
            .filter(|r| !tag_like(r) && !api::is_commit(r))
            .collect();
        if !unknown.is_empty() {
            return (
                Fail,
                format!(
                    "the guestpass Action is used at {}, which is not a release",
                    quoted(unknown)
                ),
            );
        }
        let tags: BTreeSet<&String> = by_tag.iter().copied().collect();
        if tags.len() > 1 {
            return (
                Fail,
                format!(
                    "jobs use different guestpass releases ({}); pin one",
                    quoted(tags.into_iter().collect())
                ),
            );
        }
        // Not read from a checkout, or unreadable online: say which.
        let why = match releases {
            Some(Err(e)) => format!("guestpass's releases could not be read to confirm it ({e})"),
            _ => "it could not be confirmed offline".into(),
        };
        return (
            Warn,
            match by_tag.is_empty() {
                true => format!("the guestpass Action is pinned by commit; {why}"),
                false => format!(
                    "the guestpass Action is used at {}, a tag, which can be moved; {why}",
                    quoted(by_tag)
                ),
            },
        );
    };
    let not: Vec<String> = refs
        .iter()
        .filter_map(|r| match releases.get(r) {
            Some(Ok(_)) => None,
            Some(Err(why)) => Some(format!("`{r}`, {why}")),
            None => Some(format!("`{r}`, which could not be checked")),
        })
        .collect();
    if !not.is_empty() {
        return (
            Fail,
            format!(
                "the guestpass Action is used at refs that are not guestpass releases: {}",
                not.join("; ")
            ),
        );
    }
    let names: BTreeSet<String> = refs
        .iter()
        .filter_map(|r| releases.get(r)?.as_ref().ok())
        .map(|r| r.split(' ').next().unwrap_or_default().to_string())
        .collect();
    let one = names.iter().next().cloned().unwrap_or_default();
    match (names.len(), by_tag.is_empty()) {
        (1, true) => (
            Pass,
            format!("every job uses guestpass {one}, pinned by commit"),
        ),
        (1, false) => (
            Warn,
            format!(
                "every job uses guestpass {one}, but {} pins it by tag, which can be moved; pin \
                 its commit as `guestpass init` does",
                quoted(by_tag)
            ),
        ),
        _ => (
            Fail,
            format!(
                "jobs use different guestpass releases ({}); pin one",
                names.into_iter().collect::<Vec<_>>().join(", ")
            ),
        ),
    }
}

fn gated(
    texts: &[(&String, &String)],
    jobs: &[(String, Job)],
    labels: &BTreeSet<String>,
) -> (Status, String) {
    use Status::{Fail, Pass};
    let mut problems = Vec::new();
    for (file, text) in texts {
        let Ok(Value::Mapping(w)) = serde_yaml::from_str::<Value>(text) else {
            problems.push(format!("{file} could not be read"));
            continue;
        };
        // `on:` reads as the boolean `true` in YAML 1.1.
        let on = w
            .get(Value::String("on".into()))
            .or_else(|| w.get(Value::Bool(true)));
        let triggers_ok = match on {
            Some(Value::Mapping(m)) => m.iter().all(|(k, v)| {
                let types: Vec<&str> = v
                    .get("types")
                    .and_then(Value::as_sequence)
                    .map(|t| t.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                match k.as_str() {
                    Some("issues") => types == ["labeled"],
                    Some("issue_comment") => types == ["created"],
                    _ => false,
                }
            }),
            _ => false,
        };
        if !triggers_ok {
            problems.push(format!(
                "{file} must run only on `issues: [labeled]` and `issue_comment: [created]`"
            ));
        }
        let empty_permissions =
            matches!(w.get("permissions"), Some(Value::Mapping(m)) if m.is_empty());
        if !empty_permissions {
            problems.push(format!("{file} must set `permissions: {{}}` at the top"));
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (file, j) in jobs {
        let cond = j.condition.as_deref().unwrap_or_default();
        for label in quoted_after(cond, "github.event.label.name ==")
            .into_iter()
            .chain(quoted_after(
                cond,
                "contains(github.event.issue.labels.*.name,",
            ))
        {
            seen.insert(label);
        }
        if j.id_token
            && let Err(why) = claim_condition(cond)
        {
            problems.push(format!(
                "{file} job `{}` must run only for the issue's author's ticket on a labelled issue \
                 ({why})",
                j.name
            ));
        }
    }
    // GitHub's expressions compare strings without regard to case.
    let lower = |set: &BTreeSet<String>| -> BTreeSet<String> {
        set.iter().map(|l| l.to_lowercase()).collect()
    };
    if lower(&seen) != lower(labels) {
        problems.push(format!(
            "the workflow's labels ({}) are not the policy's ({})",
            seen.iter().cloned().collect::<Vec<_>>().join(", "),
            labels.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    match problems.is_empty() {
        true => (
            Pass,
            "sessions start only from the issue author's ticket, on an issue a maintainer labelled"
                .into(),
        ),
        false => (Fail, problems.join("; ")),
    }
}

/// Whether a claiming job's `if:` requires, all at once, the issue's
/// author, a ticket in the comment, and one of the labels: read as an
/// expression, so an `||` cannot let anything else through.
fn claim_condition(cond: &str) -> Result<(), String> {
    let cond = cond.trim();
    let cond = cond
        .strip_prefix("${{")
        .and_then(|c| c.strip_suffix("}}"))
        .unwrap_or(cond);
    let terms = conjuncts(cond).ok_or("its `if:` joins conditions with `||` at the top")?;
    let compact = |t: &str| t.split_whitespace().collect::<String>();
    // Exactly `contains(github.event.issue.labels.*.name, '<label>')`.
    let label =
        |t: &str| match quoted_after(t, "contains(github.event.issue.labels.*.name,").as_slice() {
            [l] => {
                compact(t)
                    == format!(
                        "contains(github.event.issue.labels.*.name,'{}')",
                        compact(l)
                    )
            }
            _ => false,
        };
    for (required, why) in [
        (
            "github.event.comment.user.login==github.event.issue.user.login",
            "its `if:` does not require the comment's author to be the issue's",
        ),
        (
            "contains(github.event.comment.body,'gp1.')",
            "its `if:` does not require a ticket in the comment",
        ),
    ] {
        if !terms.iter().any(|t| compact(t) == required) {
            return Err(why.into());
        }
    }
    // One label, or a choice between labels and nothing else.
    let labelled = terms.iter().any(|t| {
        let inner = strip_parens(t);
        let any: Vec<&str> = split_top(inner, "||");
        any.iter().all(|a| label(strip_parens(a)))
    });
    match labelled {
        true => Ok(()),
        false => Err("its `if:` does not require one of the labels".into()),
    }
}

/// The terms of `a && b && (c && d)`, or `None` if `||` joins anything at
/// the top. A term in parentheses that has `||` inside stays one term.
fn conjuncts(expr: &str) -> Option<Vec<&str>> {
    let expr = strip_parens(expr);
    if split_top(expr, "||").len() > 1 {
        return None;
    }
    let mut out = Vec::new();
    for term in split_top(expr, "&&") {
        let inner = strip_parens(term);
        match split_top(inner, "&&").len() > 1 && split_top(inner, "||").len() == 1 {
            true => out.extend(conjuncts(inner)?),
            false => out.push(term.trim()),
        }
    }
    Some(out)
}

/// `expr` split at `op` outside parentheses and quotes.
fn split_top<'a>(expr: &'a str, op: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let (mut depth, mut quoted, mut start) = (0i32, false, 0);
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth -= 1,
            _ if !quoted && depth == 0 && expr[i..].starts_with(op) => {
                out.push(&expr[start..i]);
                i += op.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&expr[start..]);
    out
}

/// `expr` without parentheses around all of it.
fn strip_parens(expr: &str) -> &str {
    let mut e = expr.trim();
    while e.starts_with('(') && e.ends_with(')') {
        // Only if the first `(` closes at the very end.
        let (mut depth, mut quoted) = (0i32, false);
        let mut closes_at_end = false;
        for (i, b) in e.bytes().enumerate() {
            match b {
                b'\'' => quoted = !quoted,
                b'(' if !quoted => depth += 1,
                b')' if !quoted => {
                    depth -= 1;
                    if depth == 0 {
                        closes_at_end = i == e.len() - 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        if !closes_at_end {
            break;
        }
        e = e[1..e.len() - 1].trim();
    }
    e
}

/// The values in `'…'` after each `marker` in an expression.
fn quoted_after(text: &str, marker: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(marker) {
        rest = &rest[i + marker.len()..];
        let trimmed = rest.trim_start();
        if let Some(body) = trimmed.strip_prefix('\'')
            && let Some(end) = body.find('\'')
        {
            out.push(body[..end].to_string());
        }
    }
    out
}

fn badge_workflow(s: &Snapshot, triage_refs: &BTreeSet<String>) -> (Status, String) {
    use Status::{Fail, Pass};
    let Some(text) = s.workflows.get(CHECK_WORKFLOW_FILE) else {
        return (
            Fail,
            format!(
                "there is no .github/workflows/{CHECK_WORKFLOW_FILE}; `guestpass init` writes it"
            ),
        );
    };
    let mut problems = Vec::new();
    match serde_yaml::from_str::<Value>(text) {
        Ok(Value::Mapping(w)) => {
            if !matches!(w.get("permissions"), Some(Value::Mapping(m)) if m.is_empty()) {
                problems.push("`permissions: {}` at the top".to_string());
            }
            if w.get("env").is_some() {
                problems.push("no workflow `env:`".into());
            }
            let on = w
                .get(Value::String("on".into()))
                .or_else(|| w.get(Value::Bool(true)));
            let has = |event: &str| matches!(on, Some(Value::Mapping(m)) if m.contains_key(event));
            for event in ["push", "label", "schedule", "workflow_dispatch"] {
                if !has(event) {
                    problems.push(format!("the `{event}` trigger"));
                }
            }
            if let Some(branch) = &s.default_branch {
                let pushes = on
                    .and_then(|o| o.get("push"))
                    .and_then(|p| p.get("branches"))
                    .and_then(Value::as_sequence)
                    .is_some_and(|b| b.iter().any(|v| v.as_str() == Some(branch.as_str())));
                if !pushes {
                    problems.push(format!("a `push` trigger on `{branch}`"));
                }
            }
            let all = jobs(text);
            match all.as_slice() {
                [job] => {
                    let raw = w
                        .get("jobs")
                        .and_then(Value::as_mapping)
                        .and_then(|m| m.values().next());
                    let perms_ok = raw
                        .and_then(|j| j.get("permissions"))
                        .and_then(Value::as_mapping)
                        .is_some_and(|m| {
                            m.len() == 2
                                && m.get("contents").and_then(Value::as_str) == Some("read")
                                && m.get("issues").and_then(Value::as_str) == Some("read")
                        });
                    if !perms_ok {
                        problems.push(
                            "job permissions of exactly `contents: read` and `issues: read`".into(),
                        );
                    }
                    if raw.is_some_and(|j| {
                        j.get("if").is_some()
                            || j.get("continue-on-error").is_some()
                            || j.get("env").is_some()
                    }) {
                        problems.push("no `if:`, `continue-on-error` or `env:` on the job".into());
                    }
                    match job.steps.as_slice() {
                        [step] if step.mode.as_deref() == Some("check") && !step.extra => {
                            if let Some(at) = &step.guestpass_ref
                                && !triage_refs.is_empty()
                                && !triage_refs.contains(at)
                            {
                                problems.push(
                                    "the same guestpass release as the triage workflow".into(),
                                );
                            }
                        }
                        _ => problems.push(
                            "one step: the guestpass Action in `mode: check`, with no `if:`, \
                             `continue-on-error` or `env:`"
                                .into(),
                        ),
                    }
                }
                _ => problems.push("exactly one job".into()),
            }
        }
        _ => problems.push("a readable workflow".into()),
    }
    match problems.is_empty() {
        true => (
            Pass,
            format!(
                "{CHECK_WORKFLOW_FILE} runs this check, unchanged, on every push, label change and daily"
            ),
        ),
        false => (
            Fail,
            format!("{CHECK_WORKFLOW_FILE} needs: {}", problems.join("; ")),
        ),
    }
}

fn badge_fresh(s: &Snapshot) -> (Status, String) {
    use Status::{Fail, Pass, Skip};
    let Some((runs, head_date)) = &s.freshness else {
        return (
            Skip,
            "checked only from outside the repository's own run".into(),
        );
    };
    let Some(newest) = runs.first() else {
        return (
            Fail,
            format!("{CHECK_WORKFLOW_FILE} has not run on the default branch"),
        );
    };
    let now = unix_now();
    let age = rfc3339_secs(&newest.created_at).map(|t| now.saturating_sub(t));
    let after_head = match (rfc3339_secs(&newest.created_at), rfc3339_secs(head_date)) {
        (Some(run), Some(head)) => run >= head,
        _ => false,
    };
    let ok = newest.status == "completed"
        && newest.conclusion.as_deref() == Some("success")
        && age.is_some_and(|a| a <= 72 * 3600)
        && after_head;
    match ok {
        true => (
            Pass,
            "the setup check's newest run passed, within 72 hours and after the latest commit"
                .into(),
        ),
        false => (
            Fail,
            format!(
                "the setup check's newest run ({}, {}) is not a pass within 72 hours of now and after the latest commit",
                newest.created_at,
                newest
                    .conclusion
                    .as_deref()
                    .unwrap_or(newest.status.as_str())
            ),
        ),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `2026-10-27T19:16:59Z` (or with an offset) as Unix seconds.
fn rfc3339_secs(t: &str) -> Option<u64> {
    let (date, rest) = t.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let time = rest.get(..8)?;
    let mut h = time.split(':').map(|p| p.parse::<i64>().ok());
    let (hh, mm, ss) = (h.next()??, h.next()??, h.next()??);
    let offset = match rest
        .get(8..)
        .map(|o| o.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit()))
    {
        Some("Z") | Some("") | None => 0,
        Some(o) => {
            let sign = if o.starts_with('-') { -1 } else { 1 };
            let mut parts = o[1..].split(':').map(|p| p.parse::<i64>().ok());
            sign * (parts.next()?? * 3600 + parts.next().flatten().unwrap_or(0) * 60)
        }
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss - offset).ok()
}

/// A job, as the strict rules read it.
#[derive(Debug, Clone, Default)]
pub struct Job {
    pub name: String,
    pub condition: Option<String>,
    pub id_token: bool,
    pub writes_issues: bool,
    /// Any write permission besides `id-token`.
    pub writes_besides_id_token: bool,
    pub runs_on: Vec<String>,
    pub timeout: Option<u64>,
    /// Job-level concurrency keyed on the issue number, not cancelling.
    pub concurrency_on_issue: bool,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Default)]
pub struct Step {
    /// The ref, when the step is the guestpass Action.
    pub guestpass_ref: Option<String>,
    pub mode: Option<String>,
    /// `if:`, `continue-on-error`, `env:` or a `run:`.
    pub extra: bool,
}

/// The jobs of a workflow, with the permissions they get (their own, or
/// the workflow's).
pub fn jobs(text: &str) -> Vec<Job> {
    let Ok(Value::Mapping(w)) = serde_yaml::from_str::<Value>(text) else {
        return Vec::new();
    };
    let top = w.get("permissions");
    let mut out = Vec::new();
    for (name, job) in w
        .get("jobs")
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
    {
        let perms = job.get("permissions").or(top);
        let (id_token, writes_issues, other_write) = match perms {
            Some(Value::String(s)) if s == "write-all" => (true, true, true),
            Some(Value::Mapping(m)) => {
                let write = |k: &str| m.get(k).and_then(Value::as_str) == Some("write");
                let other = m
                    .iter()
                    .any(|(k, v)| k.as_str() != Some("id-token") && v.as_str() == Some("write"));
                (write("id-token"), write("issues"), other)
            }
            _ => (false, false, false),
        };
        let runs_on = match job.get("runs-on") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Sequence(l)) => l
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        };
        let timeout = job.get("timeout-minutes").and_then(Value::as_u64);
        let concurrency_on_issue = job.get("concurrency").is_some_and(|c| {
            let group = c.get("group").and_then(Value::as_str).unwrap_or_default();
            group.contains("github.event.issue.number")
                && c.get("cancel-in-progress").and_then(Value::as_bool) == Some(false)
        });
        let steps = job
            .get("steps")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .map(|st| {
                let uses = st.get("uses").and_then(Value::as_str).unwrap_or_default();
                let guestpass_ref = uses
                    .rsplit_once('@')
                    .filter(|(a, _)| a.eq_ignore_ascii_case(workflow::ACTION))
                    .map(|(_, at)| at.to_string());
                Step {
                    mode: st
                        .get("with")
                        .and_then(|w| w.get("mode"))
                        .and_then(Value::as_str)
                        .map(String::from),
                    extra: st.get("if").is_some()
                        || st.get("continue-on-error").is_some()
                        || st.get("env").is_some()
                        || st.get("run").is_some(),
                    guestpass_ref,
                }
            })
            .collect();
        out.push(Job {
            name: name.as_str().unwrap_or("?").to_string(),
            condition: job.get("if").and_then(Value::as_str).map(String::from),
            id_token,
            writes_issues,
            writes_besides_id_token: other_write,
            runs_on,
            timeout,
            concurrency_on_issue,
            steps,
        });
    }
    out
}

/// An automation that closes issues or marks them stale.
#[derive(Debug, Clone)]
pub struct Automation {
    /// Where it is configured: a workflow file or `.github/stale.yml`.
    pub file: String,
    /// Recognized, with a known place for exempt labels.
    pub known: bool,
    /// The text that has to name the guestpass labels to exempt them.
    pub text: String,
    /// How to exempt the labels, as a patch to apply by hand.
    pub patch: String,
}

/// Every label guestpass sets or reads on an issue: the request labels and
/// the outcome labels. A close or stale automation has to leave all of
/// them alone.
pub fn guestpass_labels(policy: &Policy) -> Vec<String> {
    let mut out = crate::share::labels(policy);
    let l = policy.labels.as_ref();
    for (set, default) in [
        (
            l.and_then(|l| l.on_reproduced.clone()),
            "guestpass: reproduced",
        ),
        (
            l.and_then(|l| l.on_not_reproduced.clone()),
            "guestpass: not reproduced",
        ),
        (
            l.and_then(|l| l.on_inconclusive.clone()),
            "guestpass: inconclusive",
        ),
    ] {
        let label = set.unwrap_or_else(|| default.to_string());
        if !out.contains(&label) {
            out.push(label);
        }
    }
    out
}

/// Automations in the repository that close or mark issues stale:
/// `actions/stale`, `actions-cool/issues-helper` close-issues, probot's
/// `.github/stale.yml`, and unrecognized ones that look like they close
/// issues after a period. Each patch names `labels`.
pub fn close_automations(
    workflows: &BTreeMap<String, String>,
    probot: Option<&str>,
    labels: &[String],
) -> Vec<Automation> {
    let joined = labels.join(",");
    let label_list = |key: &str| format!("{key}: \"{joined}\"");
    let skip_all = labels
        .iter()
        .map(|l| format!("!contains(github.event.issue.labels.*.name, '{l}')"))
        .collect::<Vec<_>>()
        .join(" && ");
    let mut out = Vec::new();
    for (file, text) in workflows {
        if file == WORKFLOW_FILE || file == CHECK_WORKFLOW_FILE {
            continue;
        }
        let path = format!(".github/workflows/{file}");
        if text.contains("actions/stale@") {
            out.push(Automation {
                file: path,
                known: true,
                text: text.clone(),
                patch: format!(
                    "in the `actions/stale` step's `with:`, add the labels to the comma-separated list:\n      \
                     {}\n    (or append `,{joined}` to an existing exempt-issue-labels)",
                    label_list("exempt-issue-labels"),
                ),
            });
        } else if text.contains("actions-cool/issues-helper@")
            && (text.contains("close-issues") || text.contains("close-issue"))
        {
            out.push(Automation {
                file: path,
                known: true,
                text: text.clone(),
                patch: format!(
                    "the `close-issues` step closes issues by label; make sure its `labels:` names \
                     none of guestpass's labels ({joined}), or add an `if:` that skips them:\n      \
                     if: \"{skip_all}\""
                ),
            });
        } else if [
            "days-before-close",
            "inactive-day",
            "days-until-close",
            "close-issue-message",
            "state: closed",
            "state: 'closed'",
        ]
        .iter()
        .any(|w| text.contains(w))
        {
            out.push(Automation {
                file: path,
                known: false,
                text: text.clone(),
                patch: format!(
                    "this looks like it closes issues; exempt issues labelled {}",
                    labels
                        .iter()
                        .map(|l| format!("\"{l}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
    }
    if let Some(text) = probot {
        out.push(Automation {
            file: PROBOT_STALE.into(),
            known: true,
            text: text.to_string(),
            patch: format!(
                "add the labels to exemptLabels:\n      exemptLabels:\n{}",
                labels
                    .iter()
                    .map(|l| format!("        - \"{l}\""))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        });
    }
    out
}

fn mark(status: Status) -> &'static str {
    match status {
        Status::Pass => "✓",
        Status::Fail => "✗",
        Status::Warn => "!",
        Status::Skip => "-",
    }
}

pub fn render(r: &Report) -> String {
    let mut out = String::new();
    let at = r
        .commit
        .as_deref()
        .map(|c| format!(" at {}", &c[..c.len().min(7)]))
        .unwrap_or_default();
    out.push_str(&format!(
        "guestpass setup check for {}{at} (guestpass {})\n\n",
        r.repo.as_deref().unwrap_or("this checkout"),
        r.guestpass
    ));
    let width = r.criteria.iter().map(|c| c.id.len()).max().unwrap_or(0);
    for c in &r.criteria {
        let kind = match c.kind {
            Kind2::Code => "",
            Kind2::Promise => " (promise)",
        };
        out.push_str(&crate::share::wrap(
            &format!("{}{kind}", c.detail),
            &format!("  {} {:<width$}  ", mark(c.status), c.id),
            &" ".repeat(width + 6),
        ));
        out.push('\n');
    }
    let skipped = r.criteria.len() - r.checked();
    out.push_str(&format!(
        "\n{} of {} rules met{}.{}\n",
        r.met(),
        r.checked(),
        match skipped {
            0 => String::new(),
            n => format!("; {n} not checked here"),
        },
        match r.failing().is_empty() {
            true => "",
            false => " A setup that does not meet them still works with guestpass; it does not get the badge.",
        }
    ));
    out.push_str(
        "This checks the setup, not the people or any diagnosis. The pledge is a promise; only \
         its publication is checked.\n",
    );
    out
}

/// The table for the Action's run summary.
fn markdown(r: &Report) -> String {
    let mut out = String::from("## guestpass setup check\n\n| | Rule | Result |\n|---|---|---|\n");
    for c in &r.criteria {
        let detail = c.detail.replace('|', "\\|");
        out.push_str(&format!("| {} | `{}` | {detail} |\n", mark(c.status), c.id));
    }
    out.push_str(&format!(
        "\n{} of {} rules met. This checks the setup, not the people or any diagnosis.\n",
        r.met(),
        r.checked()
    ));
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339_secs("2026-10-27T19:16:59Z"), Some(1_793_128_619));
        assert_eq!(
            rfc3339_secs("2026-10-27T21:16:59+02:00"),
            rfc3339_secs("2026-10-27T19:16:59Z")
        );
    }

    #[test]
    fn labels_in_conditions() {
        assert_eq!(
            quoted_after(
                "x && github.event.label.name == 'guestpass: requested'",
                "github.event.label.name =="
            ),
            ["guestpass: requested"]
        );
    }

    /// A git checkout of `o/r` with `files`.
    fn checkout(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .unwrap()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["remote", "add", "origin", "https://github.com/o/r.git"]);
        dir
    }

    async fn init_offline(dir: &Path, mode: Option<init::Mode>) {
        crate::init::run(init::InitArgs::offline_for_tests(dir.into(), mode))
            .await
            .unwrap();
    }

    fn statuses(r: &Report) -> BTreeMap<&'static str, Status> {
        r.criteria.iter().map(|c| (c.id, c.status)).collect()
    }

    fn assert_no_failures(r: &Report) {
        let failing: Vec<String> = r
            .criteria
            .iter()
            .filter(|c| c.status == Status::Fail)
            .map(|c| format!("{}: {}", c.id, c.detail))
            .collect();
        assert!(failing.is_empty(), "{failing:#?}");
    }

    const STACKS: &[&str] = &[
        r#"{"name": "app", "private": true, "scripts": {"build": "vite build", "test": "vitest run"},
            "devDependencies": {"vite": "5", "vitest": "1", "typescript": "5"}}"#,
        r#"{"name": "@acme/web", "private": true, "packageManager": "pnpm@9.1.0", "workspaces": ["packages/*"],
            "scripts": {"build": "next build", "lint": "eslint ."},
            "devDependencies": {"next": "14", "eslint": "9", "jest": "29"}}"#,
        r#"{"name": "vite", "scripts": {"test": "vitest run"}, "devDependencies": {"vitest": "1"}}"#,
        r#"{"name": "tiny"}"#,
    ];

    /// What `init` writes meets every rule a checkout can check.
    #[tokio::test]
    async fn init_output_meets_the_rules() {
        for stack in STACKS {
            let dir = checkout(&[("package.json", stack)]);
            init_offline(dir.path(), None).await;
            let s = Snapshot::local(dir.path()).unwrap();
            assert_eq!(s.repo.as_deref(), Some("o/r"));
            let r = evaluate(&s);
            assert_no_failures(&r);
            let st = statuses(&r);
            for id in [
                "policy.valid",
                "policy.outside-deny",
                "policy.reasons",
                "policy.provider",
                "policy.maintainer-asks",
                "support.current",
                "pledge.published",
                "workflow.reporter-check",
                "workflow.release",
                "workflow.agent-no-write",
                "workflow.bot-voice",
                "workflow.gated",
                "workflow.bounded",
                "repo.stays-open",
                "badge.workflow",
            ] {
                // Offline, init cannot look up a release's commit, so it
                // pins the tag, which the release rule warns about.
                match id {
                    "workflow.release" => assert!(
                        matches!(st[id], Status::Pass | Status::Warn),
                        "{id} for {stack}"
                    ),
                    _ => assert_eq!(st[id], Status::Pass, "{id} for {stack}"),
                }
            }
            for id in [
                "repo.public",
                "repo.labels",
                "repo.key-set",
                "badge.fresh",
                "workflow.on",
            ] {
                assert_eq!(st[id], Status::Skip, "{id}");
            }
            let release = r.criteria.iter().find(|c| c.id == "workflow.release");
            let detail = &release.unwrap().detail;
            assert!(
                detail.ends_with("could not be confirmed offline"),
                "{detail}"
            );
        }
    }

    /// Unconfirmed refs warn, and say why: offline, or online but
    /// guestpass's releases could not be read (a private repository).
    #[tokio::test]
    async fn release_unconfirmed_says_why() {
        let commit = BTreeSet::from(["3d9e8c2a1b4f5e6d7c8b9a0f1e2d3c4b5a6f7e8d".to_string()]);
        let tag = BTreeSet::from(["v0.1.3".to_string()]);
        let unread = Some(Err("tenuo-ai/guestpass was not found on GitHub"));
        for refs in [&commit, &tag] {
            let (status, detail) = release_rule(refs, None);
            assert_eq!(status, Status::Warn);
            assert!(
                detail.ends_with("; it could not be confirmed offline"),
                "{detail}"
            );
            let (status, detail) = release_rule(refs, unread);
            assert_eq!(status, Status::Warn);
            assert!(!detail.contains("offline"), "{detail}");
            assert!(
                detail.ends_with(
                    "; guestpass's releases could not be read to confirm it \
                     (tenuo-ai/guestpass was not found on GitHub)"
                ),
                "{detail}"
            );
        }
        // Either way, a ref that is not release-shaped fails.
        let branch = BTreeSet::from(["main".to_string()]);
        assert_eq!(release_rule(&branch, None).0, Status::Fail);
        assert_eq!(release_rule(&branch, unread).0, Status::Fail);

        // Through the snapshot, as the online check sets it.
        let dir = checkout(&[("package.json", STACKS[0])]);
        init_offline(dir.path(), None).await;
        let mut s = Snapshot::local(dir.path()).unwrap();
        s.releases = Some(Err("GitHub request failed: timed out".into()));
        let r = evaluate(&s);
        let release = r.criteria.iter().find(|c| c.id == "workflow.release");
        let release = release.unwrap();
        assert_eq!(release.status, Status::Warn);
        assert!(
            release
                .detail
                .ends_with("could not be read to confirm it (GitHub request failed: timed out)"),
            "{}",
            release.detail
        );
    }

    /// Writes `path` in `dir`, replacing `from` with `to`.
    fn change(dir: &Path, path: &str, from: &str, to: &str) {
        let p = dir.join(path);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains(from), "{from} not in {path}");
        std::fs::write(&p, text.replacen(from, to, 1)).unwrap();
    }

    fn status_after(dir: &Path, id: &str) -> Status {
        statuses(&evaluate(&Snapshot::local(dir).unwrap()))[id]
    }

    #[tokio::test]
    async fn each_rule_fails_on_its_drift() {
        let fresh = || async {
            let dir = checkout(&[("package.json", STACKS[0])]);
            init_offline(dir.path(), None).await;
            dir
        };
        let triage = ".github/workflows/guestpass-triage.yml";
        let badge = ".github/workflows/guestpass-check.yml";
        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "policy.outside-deny",
                POLICY_PATH,
                "outside: deny",
                "outside: ask",
            ),
            (
                "policy.maintainer-asks",
                POLICY_PATH,
                "  eligible: [\"guestpass: requested\"]",
                "  eligible: [\"guestpass: requested\"]\n  offer_on: [\"bug\"]",
            ),
            (
                "policy.provider",
                POLICY_PATH,
                "model_provider: Anthropic",
                "model_provider: Other",
            ),
            (
                "workflow.reporter-check",
                triage,
                "    steps:\n      - uses: tenuo-ai/guestpass/actions/triage@v0.1.3\n        with:\n          mode: diagnose",
                "    steps:\n      - run: echo hi\n      - uses: tenuo-ai/guestpass/actions/triage@v0.1.3\n        with:\n          mode: diagnose",
            ),
            (
                "workflow.release",
                triage,
                "triage@v0.1.3\n        with:\n          mode: post",
                "triage@v0.1.2\n        with:\n          mode: post",
            ),
            (
                "workflow.bounded",
                triage,
                "    timeout-minutes: 30",
                "    timeout-minutes: 90",
            ),
            (
                "workflow.bounded",
                triage,
                "      cancel-in-progress: false",
                "      cancel-in-progress: true",
            ),
            (
                "workflow.gated",
                triage,
                "contains(github.event.comment.body, 'gp1.') &&",
                "",
            ),
            (
                "workflow.gated",
                triage,
                "    types: [labeled]",
                "    types: [labeled, opened]",
            ),
            (
                "workflow.bot-voice",
                triage,
                "      - uses: tenuo-ai/guestpass/actions/triage@v0.1.3\n        with:\n          mode: post",
                "      - run: gh issue comment\n      - uses: tenuo-ai/guestpass/actions/triage@v0.1.3\n        with:\n          mode: post",
            ),
            (
                "workflow.agent-no-write",
                triage,
                "      id-token: write",
                "      id-token: write\n      contents: write",
            ),
            (
                "badge.workflow",
                badge,
                "      issues: read",
                "      issues: read\n      pull-requests: write",
            ),
            ("badge.workflow", badge, "  workflow_dispatch:\n", ""),
            (
                "badge.workflow",
                badge,
                "          mode: check",
                "          mode: check\n        continue-on-error: true",
            ),
            (
                "support.current",
                "SUPPORT.md",
                "- Your own secret values",
                "- Your own values",
            ),
            (
                "pledge.published",
                "SUPPORT.md",
                "**No is a fine answer.**",
                "**No answer.**",
            ),
        ];
        for (id, path, from, to) in cases {
            let dir = fresh().await;
            let version = env!("CARGO_PKG_VERSION");
            let (from, to) = (from.replace("0.1.3", version), to.replace("0.1.3", version));
            change(dir.path(), path, &from, &to);
            assert_eq!(
                status_after(dir.path(), id),
                Status::Fail,
                "{id} after {to:?}"
            );
        }
    }

    #[tokio::test]
    async fn source_selectors_and_reasons() {
        let dir = checkout(&[("package.json", STACKS[0])]);
        init_offline(dir.path(), None).await;
        let policy = dir.path().join(POLICY_PATH);
        let text = std::fs::read_to_string(&policy).unwrap();
        std::fs::write(
            &policy,
            text.replace("    tier: ask\n", "    tier: grant\n"),
        )
        .unwrap();
        assert_eq!(status_after(dir.path(), "policy.sources-ask"), Status::Fail);
        let text = std::fs::read_to_string(&policy).unwrap();
        let without = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("reason:"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&policy, without).unwrap();
        assert_eq!(status_after(dir.path(), "policy.reasons"), Status::Fail);
    }

    #[tokio::test]
    async fn the_trust_page_follows_the_policy_with_fix() {
        let dir = checkout(&[("package.json", STACKS[0])]);
        init_offline(dir.path(), None).await;
        // The maintainers' paragraph is theirs.
        change(
            dir.path(),
            "SUPPORT.md",
            "Some bugs only show up",
            "We built this. Some bugs only show up",
        );
        assert_eq!(status_after(dir.path(), "support.current"), Status::Pass);
        // A policy change makes the page stale until --fix.
        change(
            dir.path(),
            POLICY_PATH,
            "ttl_seconds: 900",
            "ttl_seconds: 600",
        );
        assert_eq!(status_after(dir.path(), "support.current"), Status::Fail);
        let s = Snapshot::local(dir.path()).unwrap();
        fix(dir.path(), &s).unwrap();
        assert_eq!(status_after(dir.path(), "support.current"), Status::Pass);
        let page = std::fs::read_to_string(dir.path().join("SUPPORT.md")).unwrap();
        assert!(page.contains("We built this."), "{page}");
        assert_eq!(page.matches(BLOCK_BEGIN).count(), 1);
    }

    #[tokio::test]
    async fn close_automations_need_the_exemption() {
        let dir = checkout(&[
            ("package.json", STACKS[0]),
            (
                ".github/workflows/stale.yml",
                "on: schedule\njobs:\n  s:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/stale@v9\n        with:\n          days-before-close: 7\n",
            ),
        ]);
        init_offline(dir.path(), None).await;
        assert_eq!(status_after(dir.path(), "repo.stays-open"), Status::Fail);
        change(
            dir.path(),
            ".github/workflows/stale.yml",
            "          days-before-close: 7\n",
            "          days-before-close: 7\n          exempt-issue-labels: \"guestpass: requested\"\n",
        );
        // Every guestpass label, the outcomes too: a closer acting on a
        // result would close an issue on the reporter's machine's say.
        assert_eq!(status_after(dir.path(), "repo.stays-open"), Status::Fail);
        change(
            dir.path(),
            ".github/workflows/stale.yml",
            "exempt-issue-labels: \"guestpass: requested\"",
            "exempt-issue-labels: \"guestpass: requested,guestpass: reproduced,guestpass: not reproduced,guestpass: inconclusive\"",
        );
        assert_eq!(status_after(dir.path(), "repo.stays-open"), Status::Pass);
        // An unrecognized closer is a warning, not a failure.
        std::fs::write(
            dir.path().join(".github/workflows/closer.yml"),
            "jobs:\n  c:\n    steps:\n      - uses: someone/closer@v1\n        with:\n          inactive-day: 3\n",
        )
        .unwrap();
        assert_eq!(status_after(dir.path(), "repo.stays-open"), Status::Warn);
        // probot's stale config.
        std::fs::write(dir.path().join(".github/stale.yml"), "daysUntilClose: 7\n").unwrap();
        assert_eq!(status_after(dir.path(), "repo.stays-open"), Status::Fail);
    }

    #[test]
    fn freshness() {
        let run = |created: &str, conclusion: &str| api::RunInfo {
            status: "completed".into(),
            conclusion: Some(conclusion.into()),
            created_at: created.into(),
            head_sha: String::new(),
            event: "schedule".into(),
        };
        let now = unix_now();
        let at = |secs_ago: u64| {
            let t = now - secs_ago;
            // Back to RFC 3339 through the civil date.
            let days = (t / 86_400) as i64;
            let z = days + 719_468;
            let era = z.div_euclid(146_097);
            let doe = z - era * 146_097;
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let y = yoe + era * 400 + i64::from(m <= 2);
            let s = t % 86_400;
            format!(
                "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
                s / 3600,
                s % 3600 / 60,
                s % 60
            )
        };
        let snap = |runs: Vec<api::RunInfo>, head: String| Snapshot {
            freshness: Some((runs, head)),
            ..Snapshot::default()
        };
        assert_eq!(
            badge_fresh(&snap(vec![run(&at(3600), "success")], at(7200))).0,
            Status::Pass
        );
        assert_eq!(
            badge_fresh(&snap(vec![run(&at(3600), "failure")], at(7200))).0,
            Status::Fail
        );
        // Older than the latest commit, or than 72 hours.
        assert_eq!(
            badge_fresh(&snap(vec![run(&at(7200), "success")], at(3600))).0,
            Status::Fail
        );
        assert_eq!(
            badge_fresh(&snap(vec![run(&at(80 * 3600), "success")], at(90 * 3600))).0,
            Status::Fail
        );
        assert_eq!(badge_fresh(&snap(Vec::new(), at(3600))).0, Status::Fail);
        assert_eq!(badge_fresh(&Snapshot::default()).0, Status::Skip);
    }

    /// A turned-off bot workflow is how maintainers pause guestpass: a
    /// warning that says how to turn it back on, never a failure.
    #[test]
    fn a_paused_bot_is_a_warning() {
        let states = |pairs: &[(&str, &str)]| {
            Ok(pairs
                .iter()
                .map(|(f, s)| (f.to_string(), s.to_string()))
                .collect::<BTreeMap<_, _>>())
        };
        let on = states(&[("guestpass-triage.yml", "active")]);
        assert_eq!(workflow_on(Some(&on)).0, Status::Pass);
        let off = states(&[("guestpass-triage.yml", "disabled_manually")]);
        let (status, detail) = workflow_on(Some(&off));
        assert_eq!(status, Status::Warn);
        assert!(
            detail.contains("guestpass-triage.yml (disabled_manually)")
                && detail.contains("gh workflow enable"),
            "{detail}"
        );
        assert!(
            detail.contains("neither offers sessions nor connects"),
            "{detail}"
        );
        // One of two off: the other still runs.
        let partly = states(&[("a.yml", "active"), ("b.yml", "disabled_manually")]);
        let (status, detail) = workflow_on(Some(&partly));
        assert_eq!(status, Status::Warn);
        assert!(detail.starts_with("only a.yml can start a run"), "{detail}");
        // A deleted workflow cannot be turned on, only restored.
        let deleted = states(&[("guestpass-triage.yml", "deleted")]);
        let (status, detail) = workflow_on(Some(&deleted));
        assert_eq!(status, Status::Warn);
        assert!(
            detail.contains("restore it") && !detail.contains("gh workflow enable"),
            "{detail}"
        );
        // A state GitHub may add later is not called off.
        let odd = states(&[("guestpass-triage.yml", "paused_for_review")]);
        let (status, detail) = workflow_on(Some(&odd));
        assert_eq!(status, Status::Warn);
        assert!(
            detail.contains("does not know") && !detail.contains("neither offers"),
            "{detail}"
        );
        assert_eq!(workflow_on(None).0, Status::Skip);
        assert_eq!(workflow_on(Some(&Err("403".into()))).0, Status::Skip);
        assert_eq!(workflow_on(Some(&states(&[]))).0, Status::Skip);
    }
}
