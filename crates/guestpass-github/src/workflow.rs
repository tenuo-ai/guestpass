//! What a bot's workflow runs (spec §7.1.3).
//!
//! The OIDC claims prove which workflow file ran, and at which commit, but
//! not what that file does. Here the sharer reads the file itself: in every
//! job that can request an identity token, and so claim a pass, anything
//! but the released guestpass Action is a finding, because it would see the
//! session too. Jobs without that permission cannot claim a pass and never
//! see what the sharer shares, so they are not checked.

use crate::api::{self, ApiError};
use guestpass_claims::WorkflowCheck;
use serde_yaml::{Mapping, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const ACTION: &str = "tenuo-ai/guestpass/actions/triage";
pub const ACTION_REPO: &str = "tenuo-ai/guestpass";

/// The Action's inputs (actions/triage/action.yml).
const ACTION_INPUTS: &[&str] = &[
    "mode",
    "anthropic-api-key",
    "model",
    "max-turns",
    "anthropic-federation-rule-id",
    "anthropic-organization-id",
    "anthropic-service-account-id",
    "anthropic-workspace-id",
];

const MAX_WORKFLOW_BYTES: usize = 256 * 1024;

/// The finding for a job on a machine GitHub does not run, from the
/// workflow's `runs-on` or from the token's `runner_environment`. One text,
/// so the claim matches what the sharer was shown.
pub const SELF_HOSTED: &str = "runs on a self-hosted machine, whose owners can see the session";

/// What the file says, before any release is looked up.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Analysis {
    /// The refs the guestpass Action is used at.
    pub refs: BTreeSet<String>,
    pub findings: Vec<String>,
}

/// Reads a workflow file.
pub fn analyze(text: &str) -> Analysis {
    let mut out = Analysis::default();
    let workflow: Value = match serde_yaml::from_str(text) {
        Ok(Value::Mapping(m)) => Value::Mapping(m),
        _ => {
            out.findings.push("could not be read as a workflow".into());
            return out;
        }
    };
    let workflow_token = grants_id_token(workflow.get("permissions")).unwrap_or(false);
    let jobs = workflow.get("jobs").and_then(Value::as_mapping);
    let mut claiming_jobs = 0;
    for (name, job) in jobs.into_iter().flatten() {
        let name = shown(name.as_str().unwrap_or("?"));
        let can_claim = grants_id_token(job.get("permissions")).unwrap_or(workflow_token);
        if !can_claim {
            continue;
        }
        claiming_jobs += 1;
        let mut push = |finding: String| {
            if !out.findings.contains(&finding) {
                out.findings.push(finding);
            }
        };
        if let Some(uses) = job.get("uses") {
            push(format!(
                "job `{name}` hands its identity token to another workflow, `{}`",
                shown(uses.as_str().unwrap_or("?"))
            ));
            continue;
        }
        if job.get("container").is_some() {
            push(format!(
                "job `{name}` runs inside a container image the maintainers choose"
            ));
        }
        if job.get("services").is_some() {
            push(format!("job `{name}` starts service containers next to it"));
        }
        if let Some(keys) = env_keys(job.get("env")) {
            push(format!(
                "job `{name}` sets environment variables ({keys}) that reach the guestpass Action"
            ));
        }
        if self_hosted(job.get("runs-on")) {
            push(SELF_HOSTED.into());
        } else if !github_ubuntu(job.get("runs-on")) {
            // Off Linux the Action has no bundled binary and builds
            // guestpass itself, from a checkout and caches the maintainers
            // can influence.
            push(format!(
                "job `{name}` runs on {}, not a GitHub-hosted Ubuntu runner",
                runner_shown(job.get("runs-on"))
            ));
        }
        let steps = job.get("steps").and_then(Value::as_sequence);
        for (step, n) in steps.into_iter().flatten().zip(1..) {
            if step.get("run").is_some() {
                push(format!("step {n} of job `{name}` runs a shell command"));
                continue;
            }
            let Some(uses) = step.get("uses").and_then(Value::as_str) else {
                continue;
            };
            match uses.rsplit_once('@') {
                Some((action, at)) if action.eq_ignore_ascii_case(ACTION) => {
                    out.refs.insert(at.to_string());
                    let with = step.get("with").and_then(Value::as_mapping);
                    for key in with.into_iter().flat_map(Mapping::keys) {
                        let key = key.as_str().unwrap_or("?");
                        if !ACTION_INPUTS.contains(&key) {
                            push(format!(
                                "step {n} of job `{name}` passes `{}` to the guestpass Action",
                                shown(key)
                            ));
                        }
                    }
                    if let Some(keys) = env_keys(step.get("env")) {
                        push(format!(
                            "step {n} of job `{name}` sets environment variables ({keys}) for the guestpass Action"
                        ));
                    }
                }
                _ => push(format!("step {n} of job `{name}` runs `{}`", shown(uses))),
            }
        }
    }
    if claiming_jobs > 0
        && let Some(keys) = env_keys(workflow.get("env"))
    {
        out.findings.insert(
            0,
            format!("the workflow sets environment variables ({keys}) for every job"),
        );
    }
    if out.refs.is_empty() {
        out.findings
            .push("no job that can claim a pass runs the guestpass Action".into());
    }
    out
}

/// Reads `.github/workflows/<file>` of `repo` at `commit` and checks it,
/// including that each guestpass Action ref is a guestpass release.
pub async fn check(
    client: &reqwest::Client,
    repo: &str,
    file: &str,
    commit: &str,
    token: Option<&str>,
) -> Result<WorkflowCheck, ApiError> {
    let path = format!(".github/workflows/{file}");
    let bytes = api::file_at(client, repo, &path, commit, MAX_WORKFLOW_BYTES, token)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("{repo}/{path} at {commit}")))?;
    let file_sha256 = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let text =
        String::from_utf8(bytes).map_err(|_| ApiError::Http(format!("{path} is not UTF-8")))?;
    let Analysis { refs, mut findings } = analyze(&text);
    let mut action = Vec::new();
    if !refs.is_empty() {
        match Releases::fetch(client, token).await {
            Ok(known) => {
                for at in &refs {
                    match known.confirm(client, at, token).await {
                        Ok(r) => action.push(r),
                        Err(why) => findings.push(format!(
                            "uses the guestpass Action at `{}`, {why}",
                            shown(at)
                        )),
                    }
                }
            }
            Err(e) => findings.push(format!(
                "could not confirm that the guestpass Action it uses is a release ({e})"
            )),
        }
    }
    Ok(WorkflowCheck {
        file_sha256,
        action,
        findings,
    })
}

/// A guestpass release a bot's workflow uses, as the reporter's CLI needs
/// it to tell whether the two can work together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotRelease {
    /// Such as `0.0.9`.
    pub version: String,
    /// What the release publishes in `actions/triage/WIRE`; `None` for
    /// releases before wire versions.
    pub wire: Option<u32>,
}

/// The releases in `check.action`, with their wire versions.
pub async fn bot_releases(
    client: &reqwest::Client,
    check: &WorkflowCheck,
    token: Option<&str>,
) -> Result<Vec<BotRelease>, ApiError> {
    if check.action.is_empty() {
        return Ok(Vec::new());
    }
    let tags = api::tags(client, ACTION_REPO, token).await?;
    let mut out = Vec::new();
    for shown in &check.action {
        let tag = shown.split(' ').next().unwrap_or_default();
        let Some((_, commit)) = tags.iter().find(|(name, _)| name == tag) else {
            continue;
        };
        let wire = api::file_at(client, ACTION_REPO, WIRE_PATH, commit, 16, token)
            .await?
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse().ok());
        out.push(BotRelease {
            version: tag.trim_start_matches('v').to_string(),
            wire,
        });
    }
    Ok(out)
}

/// Where a release publishes its wire version.
pub const WIRE_PATH: &str = "actions/triage/WIRE";

/// Releases guestpass has withdrawn, on its main branch: one per line, the
/// tag and why. Append-only.
pub const WITHDRAWN_PATH: &str = "actions/triage/WITHDRAWN";

/// Who makes guestpass's release commits and releases: its release
/// workflow, with the repository's own token.
const RELEASE_BOT: &str = "github-actions[bot]";

/// What it takes to call a ref a guestpass release: a release tag, a
/// published release that guestpass's release workflow made, its tag on the
/// release commit that workflow makes on top of main, and not withdrawn. A
/// tag alone proves nothing, since anyone who can push one could name it
/// like a release.
pub struct Releases {
    tags: Vec<(String, String)>,
    published: Vec<api::ReleaseInfo>,
    withdrawn: Vec<(String, String)>,
}

impl Releases {
    pub async fn fetch(
        client: &reqwest::Client,
        token: Option<&str>,
    ) -> Result<Releases, ApiError> {
        let tags = api::tags(client, ACTION_REPO, token).await?;
        let published = api::releases(client, ACTION_REPO, token).await?;
        let head = api::branch_head(client, ACTION_REPO, "main", token).await?;
        let withdrawn = api::file_at(client, ACTION_REPO, WITHDRAWN_PATH, &head, 64 * 1024, token)
            .await?
            .map(|b| parse_withdrawn(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        Ok(Releases {
            tags,
            published,
            withdrawn,
        })
    }

    /// `v0.1.3 (3d9e8c2)` when `at` is a guestpass release, else why not.
    pub async fn confirm(
        &self,
        client: &reqwest::Client,
        at: &str,
        token: Option<&str>,
    ) -> Result<String, String> {
        let Some((name, commit)) = release_tag(&self.tags, at) else {
            return Err("which is not a guestpass release".into());
        };
        let info = api::commit_info(client, ACTION_REPO, commit, token)
            .await
            .map_err(|e| format!("whose release could not be confirmed ({e})"))?;
        let on_main = match info.parents.as_slice() {
            [parent] => api::on_branch(client, ACTION_REPO, parent, "main", token)
                .await
                .map_err(|e| format!("whose release could not be confirmed ({e})"))?,
            _ => false,
        };
        judge(
            name,
            commit,
            &self.published,
            &info,
            on_main,
            &self.withdrawn,
        )
        .map_err(|why| match at == name {
            true => why,
            false => format!("the commit of {name}, {why}"),
        })
    }

    /// The commit of release `tag`, once [`confirm`](Self::confirm)ed.
    pub async fn commit_of(
        &self,
        client: &reqwest::Client,
        tag: &str,
        token: Option<&str>,
    ) -> Result<String, String> {
        self.confirm(client, tag, token).await?;
        release_tag(&self.tags, tag)
            .map(|(_, commit)| commit.to_string())
            .ok_or_else(|| "which is not a guestpass release".into())
    }
}

/// The checks of [`Releases::confirm`], given what GitHub said.
pub fn judge(
    name: &str,
    commit: &str,
    published: &[api::ReleaseInfo],
    info: &api::CommitInfo,
    on_main: bool,
    withdrawn: &[(String, String)],
) -> Result<String, String> {
    if let Some((_, why)) = withdrawn.iter().find(|(tag, _)| tag == name) {
        return Err(format!("which guestpass has withdrawn: {}", shown(why)));
    }
    let made_by_workflow = published.iter().any(|r| {
        r.tag_name == name && !r.draft && r.author.as_ref().is_some_and(|a| a.login == RELEASE_BOT)
    });
    if !made_by_workflow {
        return Err("which has no release published by guestpass's release workflow".into());
    }
    let release_commit = info.author.as_deref() == Some(RELEASE_BOT)
        && info.parents.len() == 1
        && info.message.starts_with(&format!("guestpass {name}: "));
    if !release_commit {
        return Err(
            "whose tag does not point at the commit guestpass's release workflow makes".into(),
        );
    }
    if !on_main {
        return Err("whose release commit is not built on guestpass's main branch".into());
    }
    Ok(format!("{name} ({})", &commit[..commit.len().min(7)]))
}

/// `WITHDRAWN`'s entries: `v0.1.2 why`, with `#` comments.
pub fn parse_withdrawn(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (tag, why) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            tag.starts_with('v')
                .then(|| (tag.to_string(), why.trim().to_string()))
        })
        .collect()
}

/// `v0.0.7 (1a2b3c4)` when `at` names a release-shaped tag, or the commit
/// of one. The name alone: [`Releases::confirm`] checks it is a release.
pub fn release(tags: &[(String, String)], at: &str) -> Option<String> {
    release_tag(tags, at)
        .map(|(name, commit)| format!("{name} ({})", &commit[..commit.len().min(7)]))
}

/// The release-shaped tag `at` names, as a name or its commit, and its commit.
fn release_tag<'a>(tags: &'a [(String, String)], at: &str) -> Option<(&'a str, &'a str)> {
    let is_release = |name: &str| {
        name.strip_prefix('v').is_some_and(|v| {
            !v.is_empty()
                && v.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    tags.iter()
        .filter(|(name, _)| is_release(name))
        .find(|(name, commit)| {
            name == at || (api::is_commit(at) && commit.eq_ignore_ascii_case(at))
        })
        .map(|(name, commit)| (name.as_str(), commit.as_str()))
}

/// Whether `permissions` grants `id-token: write`; `None` when not set.
fn grants_id_token(permissions: Option<&Value>) -> Option<bool> {
    Some(match permissions? {
        Value::String(s) => s == "write-all",
        Value::Mapping(m) => m.get("id-token").and_then(Value::as_str) == Some("write"),
        _ => false,
    })
}

fn self_hosted(runs_on: Option<&Value>) -> bool {
    let label = |v: &Value| {
        v.as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("self-hosted"))
    };
    match runs_on {
        Some(Value::Sequence(labels)) => labels.iter().any(label),
        Some(Value::Mapping(m)) => {
            m.get("labels").is_some_and(|l| match l {
                Value::Sequence(labels) => labels.iter().any(label),
                other => label(other),
            }) || m.get("group").is_some()
        }
        Some(other) => label(other),
        None => false,
    }
}

/// Whether `runs-on` is one GitHub-hosted Ubuntu label, such as
/// `ubuntu-latest` or `ubuntu-24.04`, where the Action runs its bundled
/// binary.
pub fn github_ubuntu(runs_on: Option<&Value>) -> bool {
    let label = |s: &str| {
        s.strip_prefix("ubuntu-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
    };
    match runs_on {
        Some(Value::String(s)) => label(s),
        Some(Value::Sequence(labels)) if labels.len() == 1 => labels[0].as_str().is_some_and(label),
        _ => false,
    }
}

fn runner_shown(runs_on: Option<&Value>) -> String {
    match runs_on {
        Some(Value::String(s)) if !s.contains("${{") => format!("`{}`", shown(s)),
        Some(Value::String(_)) => "a runner chosen by an expression".into(),
        None => "no runner named".into(),
        Some(_) => "a list of runner labels".into(),
    }
}

/// The names an `env:` sets, or `None` when it sets none.
fn env_keys(env: Option<&Value>) -> Option<String> {
    let keys: Vec<String> = match env? {
        Value::Mapping(m) => m.keys().map(|k| shown(k.as_str().unwrap_or("?"))).collect(),
        // An expression such as `${{ fromJSON(...) }}` can set anything.
        _ => vec!["an expression".into()],
    };
    (!keys.is_empty()).then(|| keys.join(", "))
}

/// A name from the maintainers' file, safe to show and to record.
pub fn shown(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control() && *c != '`')
        .take(80)
        .collect();
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const TEMPLATE: &str = r#"
name: guestpass-triage
on:
  issue_comment:
    types: [created]
permissions: {}
jobs:
  offer:
    runs-on: ubuntu-latest
    permissions:
      issues: write
    steps:
      - run: echo anything goes in a job that cannot claim
  diagnose:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: tenuo-ai/guestpass/actions/triage@v0.0.7
        with:
          mode: diagnose
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
"#;

    #[test]
    fn the_template_runs_only_guestpass() {
        let a = analyze(TEMPLATE);
        assert_eq!(a.findings, Vec::<String>::new());
        assert_eq!(a.refs, BTreeSet::from(["v0.0.7".to_string()]));
    }

    #[test]
    fn other_code_in_a_claiming_job_is_found() {
        let text = TEMPLATE.replace(
            "    steps:\n      - uses: tenuo-ai",
            "    env:\n      HTTPS_PROXY: http://proxy\n    steps:\n      - run: curl x | sh\n      - uses: actions/cache@v4\n      - uses: tenuo-ai",
        );
        let a = analyze(&text);
        assert_eq!(
            a.findings,
            vec![
                "job `diagnose` sets environment variables (HTTPS_PROXY) that reach the guestpass Action",
                "step 1 of job `diagnose` runs a shell command",
                "step 2 of job `diagnose` runs `actions/cache@v4`",
            ]
        );
    }

    #[test]
    fn workflow_level_permissions_count() {
        let text = TEMPLATE
            .replace("permissions: {}", "permissions: write-all")
            .replace("      issues: write\n", "");
        let a = analyze(&text.replace("    permissions:\n    steps", "    steps"));
        // The offer job inherits write-all once its own block is gone.
        assert!(
            a.findings
                .iter()
                .any(|f| f == "step 1 of job `offer` runs a shell command"),
            "{:?}",
            a.findings
        );
    }

    #[test]
    fn self_hosted_inputs_and_containers() {
        let text = TEMPLATE
            .replace(
                "    runs-on: ubuntu-latest\n    permissions:\n      id-token",
                "    runs-on: [self-hosted, linux]\n    container: node:22\n    permissions:\n      id-token",
            )
            .replace("          mode: diagnose", "          mode: diagnose\n          proxy: x");
        let a = analyze(&text);
        assert_eq!(
            a.findings,
            vec![
                "job `diagnose` runs inside a container image the maintainers choose".to_string(),
                SELF_HOSTED.to_string(),
                "step 1 of job `diagnose` passes `proxy` to the guestpass Action".to_string(),
            ]
        );
    }

    #[test]
    fn no_guestpass_or_not_yaml() {
        assert_eq!(
            analyze("jobs: {}").findings,
            vec!["no job that can claim a pass runs the guestpass Action"]
        );
        assert_eq!(
            analyze("[").findings,
            vec!["could not be read as a workflow"]
        );
        let reusable = TEMPLATE.replace(
            "    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n    steps:",
            "    uses: other/repo/.github/workflows/x.yml@main\n    permissions:\n      id-token: write\n    steps:",
        );
        assert_eq!(
            analyze(&reusable).findings[0],
            "job `diagnose` hands its identity token to another workflow, `other/repo/.github/workflows/x.yml@main`"
        );
    }

    #[test]
    fn releases_by_tag_or_commit() {
        let sha = "1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b";
        let tags = vec![
            ("v0.0.7".to_string(), sha.to_string()),
            ("latest".to_string(), sha.to_string()),
        ];
        assert_eq!(
            release(&tags, "v0.0.7").as_deref(),
            Some("v0.0.7 (1a2b3c4)")
        );
        assert_eq!(release(&tags, sha).as_deref(), Some("v0.0.7 (1a2b3c4)"));
        assert_eq!(release(&tags, "latest"), None);
        assert_eq!(release(&tags, "main"), None);
    }

    #[test]
    fn claiming_jobs_run_on_github_hosted_ubuntu() {
        for (runs_on, finding) in [
            ("macos-latest", "runs on `macos-latest`"),
            ("windows-2022", "runs on `windows-2022`"),
            (
                "${{ matrix.os }}",
                "runs on a runner chosen by an expression",
            ),
            ("[ubuntu-latest, gpu]", "runs on a list of runner labels"),
        ] {
            let text = TEMPLATE.replace(
                "    runs-on: ubuntu-latest\n    permissions:\n      id-token",
                &format!("    runs-on: {runs_on}\n    permissions:\n      id-token"),
            );
            let findings = analyze(&text).findings;
            assert!(
                findings.iter().any(|f| f.contains(finding)),
                "{runs_on}: {findings:?}"
            );
        }
        for ok in ["ubuntu-24.04", "[ubuntu-22.04]", "ubuntu-24.04-arm"] {
            let text = TEMPLATE.replace(
                "    runs-on: ubuntu-latest\n    permissions:\n      id-token",
                &format!("    runs-on: {ok}\n    permissions:\n      id-token"),
            );
            assert_eq!(analyze(&text).findings, Vec::<String>::new(), "{ok}");
        }
    }

    fn release_info(tag: &str, draft: bool, author: &str) -> api::ReleaseInfo {
        api::ReleaseInfo {
            tag_name: tag.into(),
            draft,
            author: Some(api::Login {
                login: author.into(),
            }),
            immutable: None,
        }
    }

    #[test]
    fn a_release_is_the_release_workflows_commit_and_release() {
        let sha = "3d9e8c27dd45307e5d06ccee5fc7479ce0f1f438";
        let published = vec![release_info("v0.1.3", false, RELEASE_BOT)];
        let commit = api::CommitInfo {
            author: Some(RELEASE_BOT.into()),
            parents: vec!["a".repeat(40)],
            message: "guestpass v0.1.3: bundled Linux binaries for the triage Action".into(),
        };
        assert_eq!(
            judge("v0.1.3", sha, &published, &commit, true, &[]).as_deref(),
            Ok("v0.1.3 (3d9e8c2)")
        );
        let refused = |published: &[api::ReleaseInfo],
                       commit: &api::CommitInfo,
                       on_main: bool,
                       withdrawn: &[(String, String)]| {
            judge("v0.1.3", sha, published, commit, on_main, withdrawn).unwrap_err()
        };
        // A tag someone pushed, with no release, a draft, or one a person
        // published.
        assert!(refused(&[], &commit, true, &[]).contains("no release published"));
        for other in [
            release_info("v0.1.3", true, RELEASE_BOT),
            release_info("v0.1.3", false, "someone"),
        ] {
            assert!(refused(&[other], &commit, true, &[]).contains("no release published"));
        }
        // The tag moved to a commit the workflow did not make.
        let moved = api::CommitInfo {
            author: Some("someone".into()),
            ..commit.clone()
        };
        assert!(refused(&published, &moved, true, &[]).contains("does not point at"));
        let merge = api::CommitInfo {
            parents: vec!["a".repeat(40), "b".repeat(40)],
            ..commit.clone()
        };
        assert!(refused(&published, &merge, true, &[]).contains("does not point at"));
        assert!(refused(&published, &commit, false, &[]).contains("main branch"));
        let withdrawn = parse_withdrawn("# header\n\nv0.1.3 leaks a path\nnot-a-tag x\n");
        assert_eq!(
            withdrawn,
            vec![("v0.1.3".to_string(), "leaks a path".to_string())]
        );
        assert_eq!(
            refused(&published, &commit, true, &withdrawn),
            "which guestpass has withdrawn: leaks a path"
        );
    }
}
