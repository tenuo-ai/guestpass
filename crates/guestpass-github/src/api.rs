//! Repository and user lookups on api.github.com. The sharer pins a bot
//! claim to numeric IDs, which survive renames and transfers (§7.1).

use guestpass_claims::Expected;
use serde::Deserialize;

pub const API: &str = "https://api.github.com";

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0} does not look like a GitHub name")]
    BadName(String),
    #[error("{0} was not found on GitHub")]
    NotFound(String),
    #[error("GitHub request failed: {0}")]
    Http(String),
    /// GitHub answered for something other than what was asked: the issue
    /// was transferred, so following it would land on a stranger's issue.
    #[error("{asked} was moved to {now}")]
    Moved { asked: String, now: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInfo {
    pub full_name: String,
    pub id: u64,
    pub owner_id: u64,
    pub default_branch: String,
    pub private: bool,
}

impl RepoInfo {
    /// The claims a bot of this repository must present. The audience is
    /// filled in per connection.
    pub fn expected(&self, workflows: Vec<String>, sharer_actor_id: Option<u64>) -> Expected {
        Expected {
            repository: self.full_name.clone(),
            repository_id: self.id.to_string(),
            repository_owner_id: self.owner_id.to_string(),
            default_branch: self.default_branch.clone(),
            workflows,
            sharer_actor_id: sharer_actor_id.map(|id| id.to_string()),
            audience: String::new(),
        }
    }
}

fn valid_name(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 100
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Looks up `owner/repo`. `token` is only needed for private repositories.
pub async fn repo(
    client: &reqwest::Client,
    name: &str,
    token: Option<&str>,
) -> Result<RepoInfo, ApiError> {
    #[derive(Deserialize)]
    struct Owner {
        id: u64,
    }
    #[derive(Deserialize)]
    struct Repo {
        id: u64,
        full_name: String,
        default_branch: String,
        private: bool,
        owner: Owner,
    }
    match name.split_once('/') {
        Some((owner, repo)) if valid_name(owner) && valid_name(repo) => {}
        _ => return Err(ApiError::BadName(name.into())),
    }
    let r: Repo = get(client, &format!("{API}/repos/{name}"), name, token).await?;
    Ok(RepoInfo {
        full_name: r.full_name,
        id: r.id,
        owner_id: r.owner.id,
        default_branch: r.default_branch,
        private: r.private,
    })
}

/// The repository's published policy file at the head of its default
/// branch (§10.1): the commit it was read at, and its text if the file
/// exists. Both reads use the same commit, so the policy and the SHA shown
/// to the sharer agree.
pub async fn published_policy(
    client: &reqwest::Client,
    repo: &RepoInfo,
    path: &str,
    max_bytes: usize,
    token: Option<&str>,
) -> Result<(String, Option<String>), ApiError> {
    let commit = head_commit(client, repo, token).await?;
    let Some(bytes) = file_at(client, &repo.full_name, path, &commit, max_bytes, token).await?
    else {
        return Ok((commit, None));
    };
    let text =
        String::from_utf8(bytes).map_err(|_| ApiError::Http(format!("{path} is not UTF-8")))?;
    Ok((commit, Some(text)))
}

/// The commit at the head of the repository's default branch.
pub async fn head_commit(
    client: &reqwest::Client,
    repo: &RepoInfo,
    token: Option<&str>,
) -> Result<String, ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    let commit = request(
        client,
        format!("{API}/repos/{}/commits/HEAD", repo.full_name),
        "application/vnd.github.sha",
        token,
    )
    .send()
    .await
    .map_err(http)?
    .error_for_status()
    .map_err(http)?
    .text()
    .await
    .map_err(http)?;
    let commit = commit.trim().to_string();
    if !is_commit(&commit) {
        return Err(ApiError::Http("unexpected commit SHA from GitHub".into()));
    }
    Ok(commit)
}

/// The bytes of `path` in `repo` (`owner/repo`) at `commit`, or `None` if
/// the file does not exist there.
pub async fn file_at(
    client: &reqwest::Client,
    repo: &str,
    path: &str,
    commit: &str,
    max_bytes: usize,
    token: Option<&str>,
) -> Result<Option<Vec<u8>>, ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    if !is_commit(commit) {
        return Err(ApiError::Http(format!("{commit} is not a commit SHA")));
    }
    let response = request(
        client,
        format!("{API}/repos/{repo}/contents/{path}?ref={commit}"),
        "application/vnd.github.raw",
        token,
    )
    .send()
    .await
    .map_err(http)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let bytes = response
        .error_for_status()
        .map_err(http)?
        .bytes()
        .await
        .map_err(http)?;
    if bytes.len() > max_bytes {
        return Err(ApiError::Http(format!(
            "{path} is larger than {max_bytes} bytes"
        )));
    }
    Ok(Some(bytes.to_vec()))
}

/// The repository's tags, as (name, commit), up to 100 of the newest.
pub async fn tags(
    client: &reqwest::Client,
    repo: &str,
    token: Option<&str>,
) -> Result<Vec<(String, String)>, ApiError> {
    #[derive(Deserialize)]
    struct Commit {
        sha: String,
    }
    #[derive(Deserialize)]
    struct Tag {
        name: String,
        commit: Commit,
    }
    let tags: Vec<Tag> = get(
        client,
        &format!("{API}/repos/{repo}/tags?per_page=100"),
        repo,
        token,
    )
    .await?;
    Ok(tags.into_iter().map(|t| (t.name, t.commit.sha)).collect())
}

/// The names of the files directly in `path` of `repo` at `commit`, or
/// `None` if there is no such directory.
pub async fn list_dir(
    client: &reqwest::Client,
    repo: &str,
    path: &str,
    commit: &str,
    token: Option<&str>,
) -> Result<Option<Vec<String>>, ApiError> {
    #[derive(Deserialize)]
    struct Entry {
        name: String,
        #[serde(rename = "type")]
        kind: String,
    }
    if !is_commit(commit) {
        return Err(ApiError::Http(format!("{commit} is not a commit SHA")));
    }
    let url = format!("{API}/repos/{repo}/contents/{path}?ref={commit}");
    match get::<Vec<Entry>>(client, &url, path, token).await {
        Ok(entries) => Ok(Some(
            entries
                .into_iter()
                .filter(|e| e.kind == "file")
                .map(|e| e.name)
                .collect(),
        )),
        Err(ApiError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The names of the repository's labels, up to 500.
pub async fn labels(
    client: &reqwest::Client,
    repo: &str,
    token: Option<&str>,
) -> Result<Vec<String>, ApiError> {
    #[derive(Deserialize)]
    struct Label {
        name: String,
    }
    let mut out = Vec::new();
    for page in 1..=5 {
        let url = format!("{API}/repos/{repo}/labels?per_page=100&page={page}");
        let batch: Vec<Label> = get(client, &url, repo, token).await?;
        let full = batch.len() == 100;
        out.extend(batch.into_iter().map(|l| l.name));
        if !full {
            break;
        }
    }
    Ok(out)
}

/// A workflow run, as the setup check reads it.
#[derive(Debug, Clone, Deserialize)]
pub struct RunInfo {
    pub status: String,
    pub conclusion: Option<String>,
    pub created_at: String,
    pub head_sha: String,
    pub event: String,
}

/// Whether `.github/workflows/<file>` is turned on, as GitHub says it:
/// `active`, `disabled_manually` (a maintainer turned it off),
/// `disabled_inactivity`, `disabled_fork` or `deleted`. A turned-off
/// workflow starts no runs, so its bot neither offers nor connects.
pub async fn workflow_state(
    client: &reqwest::Client,
    repo: &str,
    file: &str,
    token: Option<&str>,
) -> Result<String, ApiError> {
    #[derive(Deserialize)]
    struct Workflow {
        state: String,
    }
    let url = format!("{API}/repos/{repo}/actions/workflows/{file}");
    get::<Workflow>(client, &url, file, token)
        .await
        .map(|w| w.state)
}

/// The newest runs of `.github/workflows/<file>` on `branch`, newest first.
pub async fn workflow_runs(
    client: &reqwest::Client,
    repo: &str,
    file: &str,
    branch: &str,
    token: Option<&str>,
) -> Result<Vec<RunInfo>, ApiError> {
    #[derive(Deserialize)]
    struct Runs {
        workflow_runs: Vec<RunInfo>,
    }
    let url =
        format!("{API}/repos/{repo}/actions/workflows/{file}/runs?branch={branch}&per_page=10");
    match get::<Runs>(client, &url, file, token).await {
        Ok(runs) => Ok(runs.workflow_runs),
        Err(ApiError::NotFound(_)) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// When `commit` was committed, as GitHub writes it (RFC 3339, UTC).
pub async fn commit_date(
    client: &reqwest::Client,
    repo: &str,
    commit: &str,
    token: Option<&str>,
) -> Result<String, ApiError> {
    #[derive(Deserialize)]
    struct Person {
        date: String,
    }
    #[derive(Deserialize)]
    struct Inner {
        committer: Person,
    }
    #[derive(Deserialize)]
    struct Commit {
        commit: Inner,
    }
    if !is_commit(commit) {
        return Err(ApiError::Http(format!("{commit} is not a commit SHA")));
    }
    let c: Commit = get(
        client,
        &format!("{API}/repos/{repo}/commits/{commit}"),
        repo,
        token,
    )
    .await?;
    Ok(c.commit.committer.date)
}

/// A published (or draft) GitHub release.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub draft: bool,
    /// Who created it: guestpass's release workflow creates its releases
    /// as `github-actions[bot]`.
    pub author: Option<Login>,
    /// Whether GitHub keeps its tag and assets from changing; absent where
    /// the API does not report it.
    #[serde(default)]
    pub immutable: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Login {
    pub login: String,
}

/// The repository's releases, up to 100 of the newest.
pub async fn releases(
    client: &reqwest::Client,
    repo: &str,
    token: Option<&str>,
) -> Result<Vec<ReleaseInfo>, ApiError> {
    get(
        client,
        &format!("{API}/repos/{repo}/releases?per_page=100"),
        repo,
        token,
    )
    .await
}

/// A commit's GitHub author, parents and message.
#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub author: Option<String>,
    pub parents: Vec<String>,
    pub message: String,
}

pub async fn commit_info(
    client: &reqwest::Client,
    repo: &str,
    commit: &str,
    token: Option<&str>,
) -> Result<CommitInfo, ApiError> {
    #[derive(Deserialize)]
    struct Sha {
        sha: String,
    }
    #[derive(Deserialize)]
    struct Inner {
        message: String,
    }
    #[derive(Deserialize)]
    struct Commit {
        commit: Inner,
        author: Option<Login>,
        parents: Vec<Sha>,
    }
    if !is_commit(commit) {
        return Err(ApiError::Http(format!("{commit} is not a commit SHA")));
    }
    let c: Commit = get(
        client,
        &format!("{API}/repos/{repo}/commits/{commit}"),
        repo,
        token,
    )
    .await?;
    Ok(CommitInfo {
        author: c.author.map(|a| a.login),
        parents: c.parents.into_iter().map(|p| p.sha).collect(),
        message: c.commit.message,
    })
}

/// Whether `commit` is on `branch` of `repo`: the branch contains it.
pub async fn on_branch(
    client: &reqwest::Client,
    repo: &str,
    commit: &str,
    branch: &str,
    token: Option<&str>,
) -> Result<bool, ApiError> {
    #[derive(Deserialize)]
    struct Compare {
        status: String,
    }
    if !is_commit(commit) || !valid_name(branch) {
        return Err(ApiError::Http(format!("{commit} on {branch}")));
    }
    let c: Compare = get(
        client,
        &format!("{API}/repos/{repo}/compare/{commit}...{branch}"),
        repo,
        token,
    )
    .await?;
    Ok(matches!(c.status.as_str(), "ahead" | "identical"))
}

/// The commit at the head of `branch` of `repo`.
pub async fn branch_head(
    client: &reqwest::Client,
    repo: &str,
    branch: &str,
    token: Option<&str>,
) -> Result<String, ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    if !valid_name(branch) {
        return Err(ApiError::BadName(branch.into()));
    }
    let commit = request(
        client,
        format!("{API}/repos/{repo}/commits/{branch}"),
        "application/vnd.github.sha",
        token,
    )
    .send()
    .await
    .map_err(http)?
    .error_for_status()
    .map_err(http)?
    .text()
    .await
    .map_err(http)?;
    let commit = commit.trim().to_string();
    if !is_commit(&commit) {
        return Err(ApiError::Http("unexpected commit SHA from GitHub".into()));
    }
    Ok(commit)
}

pub fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn request(
    client: &reqwest::Client,
    url: String,
    accept: &'static str,
    token: Option<&str>,
) -> reqwest::RequestBuilder {
    let r = client
        .get(url)
        .header("Accept", accept)
        .header("X-GitHub-Api-Version", "2022-11-28");
    match token {
        Some(token) => r.bearer_auth(token),
        None => r,
    }
}

/// Looks up a user's numeric ID.
pub async fn user_id(
    client: &reqwest::Client,
    login: &str,
    token: Option<&str>,
) -> Result<u64, ApiError> {
    #[derive(Deserialize)]
    struct User {
        id: u64,
    }
    if !valid_name(login) {
        return Err(ApiError::BadName(login.into()));
    }
    let u: User = get(client, &format!("{API}/users/{login}"), login, token).await?;
    Ok(u.id)
}

/// The user a token belongs to: login and numeric ID.
pub async fn token_user(client: &reqwest::Client, token: &str) -> Result<(String, u64), ApiError> {
    #[derive(Deserialize)]
    struct User {
        login: String,
        id: u64,
    }
    let u: User = get(
        client,
        &format!("{API}/user"),
        "the signed-in user",
        Some(token),
    )
    .await?;
    Ok((u.login, u.id))
}

#[derive(Debug, Clone)]
pub struct IssueInfo {
    pub number: u64,
    pub title: String,
    /// The issue's text, empty if it has none.
    pub body: String,
    pub open: bool,
    pub author: String,
    pub labels: Vec<String>,
    pub pull_request: bool,
}

/// Where an issue now is, if GitHub answered for another repository or
/// number than the one asked for (`repository_url` is the API's own).
fn moved_to(repo: &str, number: u64, repository_url: &str, got: u64) -> Option<String> {
    let now = repository_url.rsplit_once("/repos/").map_or("", |(_, r)| r);
    (got != number || !now.eq_ignore_ascii_case(repo)).then(|| format!("{now}#{got}"))
}

/// Looks up issue `number` of `repo`.
pub async fn issue(
    client: &reqwest::Client,
    repo: &RepoInfo,
    number: u64,
    token: Option<&str>,
) -> Result<IssueInfo, ApiError> {
    #[derive(Deserialize)]
    struct Label {
        name: String,
    }
    #[derive(Deserialize)]
    struct Author {
        login: String,
    }
    #[derive(Deserialize)]
    struct Issue {
        number: u64,
        title: String,
        #[serde(default)]
        body: Option<String>,
        state: String,
        user: Author,
        #[serde(default)]
        labels: Vec<Label>,
        pull_request: Option<serde_json::Value>,
        repository_url: String,
    }
    let full = &repo.full_name;
    let what = format!("{full}#{number}");
    let i: Issue = get(
        client,
        &format!("{API}/repos/{full}/issues/{number}"),
        &what,
        token,
    )
    .await?;
    // A transferred issue redirects to its new home: refuse to follow it.
    if let Some(now) = moved_to(full, number, &i.repository_url, i.number) {
        return Err(ApiError::Moved { asked: what, now });
    }
    Ok(IssueInfo {
        number: i.number,
        title: i.title,
        body: i.body.unwrap_or_default(),
        open: i.state == "open",
        author: i.user.login,
        labels: i.labels.into_iter().map(|l| l.name).collect(),
        pull_request: i.pull_request.is_some(),
    })
}

/// Comments on an issue as the token's identity (the workflow's bot).
/// Removes a label from an issue; a label it does not have is not an error.
pub async fn remove_label(
    client: &reqwest::Client,
    repo: &str,
    issue: u64,
    label: &str,
    token: &str,
) -> Result<(), ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    match repo.split_once('/') {
        Some((owner, name)) if valid_name(owner) && valid_name(name) => {}
        _ => return Err(ApiError::BadName(repo.into())),
    }
    // A label name may hold spaces, `:` and other characters a path cannot.
    let name: String = label
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    let response = client
        .delete(format!("{API}/repos/{repo}/issues/{issue}/labels/{name}"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(token)
        .send()
        .await
        .map_err(http)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    response.error_for_status().map_err(http)?;
    Ok(())
}

/// Adds labels to an issue, creating any the repository does not have.
pub async fn add_labels(
    client: &reqwest::Client,
    repo: &str,
    issue: u64,
    labels: &[&str],
    token: &str,
) -> Result<(), ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    match repo.split_once('/') {
        Some((owner, name)) if valid_name(owner) && valid_name(name) => {}
        _ => return Err(ApiError::BadName(repo.into())),
    }
    client
        .post(format!("{API}/repos/{repo}/issues/{issue}/labels"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(token)
        .json(&serde_json::json!({ "labels": labels }))
        .send()
        .await
        .map_err(http)?
        .error_for_status()
        .map_err(http)?;
    Ok(())
}

pub async fn comment_on_issue(
    client: &reqwest::Client,
    repo: &str,
    issue: u64,
    body: &str,
    token: &str,
) -> Result<(), ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    match repo.split_once('/') {
        Some((owner, name)) if valid_name(owner) && valid_name(name) => {}
        _ => return Err(ApiError::BadName(repo.into())),
    }
    client
        .post(format!("{API}/repos/{repo}/issues/{issue}/comments"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(token)
        .json(&serde_json::json!({ "body": body }))
        .send()
        .await
        .map_err(http)?
        .error_for_status()
        .map_err(http)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct IssueComment {
    pub body: Option<String>,
    pub user: Option<CommentUser>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CommentUser {
    pub login: String,
}

/// The issue's comments, oldest first, up to `max_pages` pages of 100.
pub async fn issue_comments(
    client: &reqwest::Client,
    repo: &str,
    issue: u64,
    token: &str,
    max_pages: u32,
) -> Result<Vec<IssueComment>, ApiError> {
    issue_comments_with(client, repo, issue, Some(token), max_pages).await
}

/// [`issue_comments`], without a token for public repositories.
pub async fn issue_comments_with(
    client: &reqwest::Client,
    repo: &str,
    issue: u64,
    token: Option<&str>,
    max_pages: u32,
) -> Result<Vec<IssueComment>, ApiError> {
    let mut all = Vec::new();
    for page in 1..=max_pages {
        let batch: Vec<IssueComment> = get(
            client,
            &format!("{API}/repos/{repo}/issues/{issue}/comments?per_page=100&page={page}"),
            repo,
            token,
        )
        .await?;
        let last = batch.len() < 100;
        all.extend(batch);
        if last {
            break;
        }
    }
    Ok(all)
}

/// One issue comment by its ID.
pub async fn issue_comment(
    client: &reqwest::Client,
    repo: &str,
    id: u64,
    token: Option<&str>,
) -> Result<IssueComment, ApiError> {
    match repo.split_once('/') {
        Some((owner, name)) if valid_name(owner) && valid_name(name) => {}
        _ => return Err(ApiError::BadName(repo.into())),
    }
    let what = format!("comment {id} in {repo}");
    get(
        client,
        &format!("{API}/repos/{repo}/issues/comments/{id}"),
        &what,
        token,
    )
    .await
}

/// GitHub's HTML for `text` as a comment in `repo` would render it.
pub async fn render_markdown(
    client: &reqwest::Client,
    repo: &str,
    text: &str,
    token: &str,
) -> Result<String, ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    client
        .post(format!("{API}/markdown"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .bearer_auth(token)
        .json(&serde_json::json!({ "text": text, "mode": "gfm", "context": repo }))
        .send()
        .await
        .map_err(http)?
        .error_for_status()
        .map_err(http)?
        .text()
        .await
        .map_err(http)
}

async fn get<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    what: &str,
    token: Option<&str>,
) -> Result<T, ApiError> {
    let http = |e: reqwest::Error| ApiError::Http(e.to_string());
    let mut request = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(http)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(ApiError::NotFound(what.into()));
    }
    response
        .error_for_status()
        .map_err(http)?
        .json()
        .await
        .map_err(http)
}

/// Facts about a repository a reporter may want before trusting it: when it
/// was created, how many stars it has, who owns it and whether it is a
/// fork. Observations only.
#[derive(Debug, Clone)]
pub struct RepoFacts {
    /// RFC 3339.
    pub created_at: String,
    pub stars: u64,
    /// `User` or `Organization`.
    pub owner_type: String,
    /// The repository it was forked from.
    pub parent: Option<String>,
}

/// Looks up [`RepoFacts`] for `repo` (`owner/name`).
pub async fn repo_facts(
    client: &reqwest::Client,
    repo: &str,
    token: Option<&str>,
) -> Result<RepoFacts, ApiError> {
    #[derive(Deserialize)]
    struct Owner {
        #[serde(rename = "type")]
        kind: String,
    }
    #[derive(Deserialize)]
    struct Parent {
        full_name: String,
    }
    #[derive(Deserialize)]
    struct Repo {
        created_at: String,
        stargazers_count: u64,
        owner: Owner,
        #[serde(default)]
        parent: Option<Parent>,
    }
    match repo.split_once('/') {
        Some((owner, name)) if valid_name(owner) && valid_name(name) => {}
        _ => return Err(ApiError::BadName(repo.into())),
    }
    let r: Repo = get(client, &format!("{API}/repos/{repo}"), repo, token).await?;
    Ok(RepoFacts {
        created_at: r.created_at,
        stars: r.stargazers_count,
        owner_type: r.owner.kind,
        parent: r.parent.map(|p| p.full_name),
    })
}

#[cfg(test)]
mod tests {
    use super::moved_to;

    #[test]
    fn a_transferred_or_renumbered_issue_is_not_followed() {
        let api = "https://api.github.com/repos";
        assert_eq!(moved_to("acme/app", 7, &format!("{api}/acme/app"), 7), None);
        // GitHub's own spelling may differ in case.
        assert_eq!(moved_to("Acme/App", 7, &format!("{api}/acme/app"), 7), None);
        assert_eq!(
            moved_to("acme/app", 7, &format!("{api}/acme/lib"), 3),
            Some("acme/lib#3".into())
        );
        assert_eq!(
            moved_to("acme/app", 7, &format!("{api}/acme/app"), 8),
            Some("acme/app#8".into())
        );
    }
}
