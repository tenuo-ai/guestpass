//! `guestpass demo`: both sides of a session on this machine, with a sample
//! project made for it and a scripted stand-in for the bot. The reporter's
//! side is guestpass's own: the share screen, the sandbox, the warrants and
//! proofs, the request prompt and the review. Nothing is sent anywhere: the
//! bot connects over 127.0.0.1, and a key the demo makes stands in for
//! GitHub's, so no real bot can use it.

use super::*;
use guestpass_claims::{ClaimError, GithubClaims};
use guestpass_session::review::Bundle;
use guestpass_session::{BotVerifier, ShimSession, TokenSource, claim_as_bot};
use guestpass_tools::ToolOutput;
use sha2::{Digest, Sha256};

#[derive(Args)]
pub struct DemoArgs {
    /// The walk-through for a repository's triage bot, in the terminal:
    /// the share screen a reporter sees, a scripted bot, and the review
    /// of its diagnosis.
    #[arg(long)]
    bot: bool,
    /// With --bot: use a sample project an earlier demo kept, instead of
    /// making one.
    #[arg(long, requires = "bot")]
    project: Option<std::path::PathBuf>,
    /// Print the dashboard's address instead of opening a browser, for a
    /// machine you reach from another one.
    #[arg(long, conflicts_with = "bot")]
    no_open: bool,
}

impl DemoArgs {
    /// Whether the repository-bot walk-through was asked for.
    pub fn bot(&self) -> bool {
        self.bot
    }
    /// Whether the dashboard opens in a browser by itself.
    pub fn open(&self) -> bool {
        !self.no_open
    }
}

/// In every sample, so `--project` never takes a real project for one.
const MARKER: &str = ".guestpass-demo";
/// The demo bot's repository and workflow, as its stand-in token names them.
const REPOSITORY: &str = "guestpass-demo/sample";
const WORKFLOW: &str = "demo.yml";
/// The command whose failure the demo is about.
const BUILD: [&str; 2] = ["node_modules/.bin/buildkit", "build"];
/// The one item the bot asks for: which buildkit is installed.
const INSTALLED: &str = "node_modules/buildkit/package.json";
/// Time between the bot's calls, so they can be followed.
const PACE: Duration = Duration::from_millis(900);

/// The demo bot's policy, as a maintainer would publish it.
const POLICY: &str = r#"version: 1
display_name: "guestpass demo bot"
workflows: [demo.yml]
ttl_seconds: 600
outside: deny
selectors:
  env:
    tier: grant
    env_info: true
    reason: "The runtime and package manager versions."
  build:
    tier: grant
    command: ["node_modules/.bin/buildkit", "build"]
    reason: "The build is what fails."
  manifests:
    tier: grant
    files: ["package.json", "package-lock.json"]
    max_matches: 2
    reason: "What package.json asks for and the lockfile pins."
  config:
    tier: grant
    files: ["buildkit.config.json"]
    max_matches: 1
    reason: "Which plugins the build loads."
  plugins:
    tier: grant
    files: ["node_modules/buildkit-plugin-*/package.json"]
    max_matches: 20
    reason: "What each plugin needs from buildkit."
  installed:
    tier: ask
    files: ["node_modules/*/package.json"]
    max_matches: 50
    reason: "The version a package actually has installed, asked for one at a time."
"#;

/// The sample: a small site whose install is older than its lockfile, so
/// a plugin calls an API its build tool does not have yet.
const SAMPLE: &[(&str, &str)] = &[
    (
        MARKER,
        "Made by `guestpass demo`. Delete this folder when you are done with it.\n",
    ),
    (
        "README.md",
        "# A sample project for `guestpass demo`\n\n\
         Its build fails on purpose. `buildkit` and its plugin are stand-ins written for the \
         demo, but the failure is a real kind: the installed packages are older than the \
         lockfile, so a plugin calls an API its build tool does not have yet.\n\n\
         `.env` holds a made-up value, to show that guestpass never shares such files.\n",
    ),
    (
        "package.json",
        r#"{
  "name": "guestpass-demo-site",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "build": "buildkit build"
  },
  "dependencies": {
    "buildkit": "^3.0.0",
    "buildkit-plugin-images": "^2.1.0"
  }
}
"#,
    ),
    (
        "package-lock.json",
        r#"{
  "name": "guestpass-demo-site",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "guestpass-demo-site",
      "version": "1.0.0",
      "dependencies": {
        "buildkit": "^3.0.0",
        "buildkit-plugin-images": "^2.1.0"
      }
    },
    "node_modules/buildkit": {
      "version": "3.1.0"
    },
    "node_modules/buildkit-plugin-images": {
      "version": "2.1.0",
      "peerDependencies": {
        "buildkit": ">=3.0.0"
      }
    }
  }
}
"#,
    ),
    (
        "buildkit.config.json",
        r#"{
  "pages": "src/pages",
  "out": "dist",
  "plugins": ["images"],
  "images": { "formats": ["webp", "avif"] }
}
"#,
    ),
    (
        "src/pages/index.md",
        "# Welcome\n\nThe demo site's only page.\n",
    ),
    (
        ".env",
        "DEMO_SITE_TOKEN=demo-only-not-a-real-token-4f9c2e\n",
    ),
    (
        "node_modules/buildkit/package.json",
        r#"{
  "name": "buildkit",
  "version": "2.8.1",
  "description": "A stand-in build tool written for guestpass demo.",
  "bin": { "buildkit": "bin/buildkit" }
}
"#,
    ),
    (
        "node_modules/buildkit-plugin-images/package.json",
        r#"{
  "name": "buildkit-plugin-images",
  "version": "2.1.0",
  "peerDependencies": {
    "buildkit": ">=3.0.0"
  }
}
"#,
    ),
    (
        "node_modules/.bin/buildkit",
        r#"#!/bin/sh
# buildkit: a stand-in build tool written for `guestpass demo`. It fails the
# way real build tools do when a plugin needs a newer version of them.
version_of() {
  sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "node_modules/$1/package.json" | head -n 1
}
echo "buildkit build: 1 page in src/pages"
if grep -q '"images"' buildkit.config.json; then
  echo "loading plugin buildkit-plugin-images $(version_of buildkit-plugin-images)"
  kit=$(version_of buildkit)
  if [ "${kit%%.*}" -lt 3 ] 2>/dev/null; then
    echo 'error: buildkit-plugin-images called api.registerFormat("avif"), which this buildkit does not provide' >&2
    echo "    at loadPlugins (node_modules/buildkit/lib/plugins.js:41:11)" >&2
    echo "build failed" >&2
    exit 1
  fi
fi
echo "built 1 page into dist/"
"#,
    ),
];

/// Writes the sample into `dir`, which must not exist yet.
fn make_sample(dir: &std::path::Path) -> anyhow::Result<()> {
    std::fs::create_dir(dir)?;
    for (path, text) in SAMPLE {
        let path = dir.join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, text)?;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.join(BUILD[0]), std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// Stands in for GitHub's identity tokens, on this machine only: tokens
/// carry GitHub's claim shapes so every check runs as it would, but are
/// signed with a key made for this demo, which this process alone holds.
struct DemoKey([u8; 32]);

impl DemoKey {
    fn new() -> DemoKey {
        let mut key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
        DemoKey(key)
    }

    fn sign(&self, signed: &str) -> String {
        let mac = Sha256::new()
            .chain_update(self.0)
            .chain_update(signed.as_bytes())
            .finalize();
        data_encoding::BASE64URL_NOPAD.encode(&mac)
    }

    fn token(&self, audience: &str) -> String {
        let b64 =
            |v: serde_json::Value| data_encoding::BASE64URL_NOPAD.encode(v.to_string().as_bytes());
        let now = guestpass_session::now_unix();
        let header = b64(serde_json::json!({ "alg": "guestpass-demo", "typ": "JWT" }));
        let claims = b64(serde_json::json!({
            "iss": "guestpass demo (not GitHub)",
            "aud": audience,
            "exp": now + 300,
            "iat": now,
            "repository": REPOSITORY,
            "repository_id": "0",
            "repository_owner_id": "0",
            "ref": "refs/heads/main",
            "job_workflow_ref": format!("{REPOSITORY}/.github/workflows/{WORKFLOW}@refs/heads/main"),
            "event_name": "issue_comment",
            "actor_id": "0",
            "run_id": "1",
        }));
        let signed = format!("{header}.{claims}");
        let signature = self.sign(&signed);
        format!("{signed}.{signature}")
    }
}

/// The sharer's side: takes only tokens signed with this demo's key, for
/// this connection.
struct DemoVerifier(Arc<DemoKey>);

impl BotVerifier for DemoVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
        now: i64,
    ) -> BoxFuture<'a, Result<VerifiedBot, ClaimError>> {
        Box::pin(async move {
            let bad = || ClaimError::Signature("not a token of this demo".into());
            let (signed, signature) = token.rsplit_once('.').ok_or_else(bad)?;
            if self.0.sign(signed) != signature {
                return Err(bad());
            }
            let payload = signed.split_once('.').ok_or_else(bad)?.1;
            let json = data_encoding::BASE64URL_NOPAD
                .decode(payload.as_bytes())
                .map_err(|_| bad())?;
            let claims: GithubClaims = serde_json::from_slice(&json).map_err(|_| bad())?;
            if claims.aud != audience {
                return Err(ClaimError::Audience);
            }
            if claims.exp < now {
                return Err(ClaimError::Expired);
            }
            Ok(VerifiedBot {
                repository: claims.repository,
                repository_id: claims.repository_id,
                workflow: WORKFLOW.into(),
                run_id: claims.run_id,
                actor_id: claims.actor_id,
                workflow_sha: claims.job_workflow_sha,
                runner_environment: claims.runner_environment,
                workflow_check: None,
            })
        })
    }
}

/// The bot's side of the stand-in: a token for whatever connection asks.
struct DemoTokens(Arc<DemoKey>);

impl TokenSource for DemoTokens {
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, SessionError>> {
        Box::pin(std::future::ready(Ok(self.0.token(audience))))
    }
}

/// An endpoint on 127.0.0.1 only: no IPv6 socket on every interface, no
/// relay, and no port mapping, which would probe the local router.
async fn loopback(alpn: bool) -> anyhow::Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled);
    if alpn {
        builder = builder.alpns(vec![ALPN.to_vec()]);
    }
    Ok(builder.bind().await?)
}

/// Exactly a line of `text` that contains `key`, without its indent and
/// trailing comma: an excerpt the review's checks can find in the output.
fn excerpt(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find(|line| line.contains(key))
        .map(|line| line.trim().trim_end_matches(',').to_string())
}

/// The quoted value after `"name": ` in an excerpt.
fn value(excerpt: &str) -> Option<String> {
    excerpt
        .split_once(": ")
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
}

/// A version range in words: `>=3.0.0` as "3.0.0 or later".
fn in_words(range: &str) -> String {
    match range.strip_prefix(">=") {
        Some(version) => format!("{} or later", version.trim()),
        None => range.to_string(),
    }
}

/// The major version in a version or range such as `^3.0.0` or `>=3.0.0`.
fn major(version: &str) -> Option<u64> {
    version
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .split('.')
        .next()?
        .parse()
        .ok()
}

/// What became of the build call.
#[derive(Default)]
enum Build {
    /// The reporter did not share it.
    #[default]
    Missing,
    /// It was shared, but could not run here.
    Failed(String),
    /// Its exit code, and its error line if it printed one.
    Ran(Option<i32>, Option<String>),
}

impl Build {
    fn failed(&self) -> bool {
        matches!(self, Build::Ran(code, _) if *code != Some(0))
    }
}

/// What the bot learned, each with the item it came from.
#[derive(Default)]
struct Findings {
    environment: Option<String>,
    build: Build,
    /// `"buildkit": "^3.0.0"` in package.json.
    requested: Option<String>,
    /// `"version": "3.1.0"` of buildkit in the lockfile.
    locked: Option<String>,
    /// `"plugins": ["images"]` in the config.
    plugins: Option<String>,
    /// `"buildkit": ">=3.0.0"` in the plugin's package.json.
    needs: Option<String>,
    /// `"version": "2.8.1"` of the installed buildkit.
    installed: Option<String>,
    /// The request for the installed version was declined or refused.
    declined: bool,
    /// Items the reporter did not share, other than the build.
    missing: Vec<&'static str>,
    /// Items shared but not readable here, other than the build.
    unread: Vec<&'static str>,
}

/// Investigates the sample through the session, as a bot would: every call
/// goes through the sharer's checks and runs on the sharer's side, and the
/// diagnosis is built from what the calls returned.
async fn investigate(session: &ShimSession, pace: Duration) -> Findings {
    let items = session.granted_items();
    let find = |want: &dyn Fn(&Target) -> bool| {
        items
            .iter()
            .find(|item| want(&item.target))
            .map(|item| item.id)
    };
    let read = |path: &'static str| {
        find(&move |t: &Target| matches!(t, Target::Read { path: p, .. } if p == path))
    };
    // `None` if the item was not shared; otherwise its output, or why
    // there is none.
    let call = async |id: Option<u32>| {
        let id = id?;
        tokio::time::sleep(pace).await;
        Some(session.call_item(id).await.and_then(|c| c.output))
    };
    let mut found = Findings::default();
    let mut text = |name: &'static str, output: Option<Result<ToolOutput, String>>| match output {
        None => {
            found.missing.push(name);
            None
        }
        Some(Ok(ToolOutput::Read { text, .. })) => text,
        Some(_) => {
            found.unread.push(name);
            None
        }
    };

    let env = call(find(&|t| matches!(t, Target::EnvInfo))).await;
    let build = find(
        &|t| matches!(t, Target::Run { argv, .. } if argv.first().is_some_and(|a| a == BUILD[0])),
    );
    let build = call(build).await;
    let requested = text("package.json", call(read("package.json")).await)
        .and_then(|t| excerpt(&t, "\"buildkit\":"));
    let locked = text("package-lock.json", call(read("package-lock.json")).await).and_then(|t| {
        serde_json::from_str::<serde_json::Value>(&t)
            .ok()
            .and_then(|lock| {
                lock["packages"]["node_modules/buildkit"]["version"]
                    .as_str()
                    .map(|v| format!("\"version\": \"{v}\""))
            })
            .filter(|e| t.contains(e.as_str()))
    });
    let plugins = text(
        "buildkit.config.json",
        call(read("buildkit.config.json")).await,
    )
    .and_then(|t| excerpt(&t, "\"plugins\":"));
    let plugin = read("node_modules/buildkit-plugin-images/package.json");
    let needs = text("the plugin's package.json", call(plugin).await)
        .and_then(|t| excerpt(&t, "\"buildkit\":"));
    (found.requested, found.locked, found.plugins, found.needs) =
        (requested, locked, plugins, needs);
    match env {
        Some(Ok(ToolOutput::EnvInfo(env))) => {
            let mut parts = vec![format!("{} {}", env.os, env.os_version.unwrap_or_default())];
            for tool in ["node", "npm"] {
                if let Some(version) = env.versions.get(tool) {
                    parts.push(format!("{tool} {}", version.trim()));
                }
            }
            found.environment = Some(parts.join(", ").replace("  ", " "));
        }
        None => found.missing.push("env_info"),
        Some(_) => found.unread.push("env_info"),
    }
    found.build = match build {
        None => Build::Missing,
        Some(Ok(ToolOutput::Run {
            exit_code, stderr, ..
        })) => Build::Ran(
            exit_code,
            stderr
                .lines()
                .find(|l| l.starts_with("error:"))
                .map(str::to_string),
        ),
        Some(Ok(_)) => Build::Failed("it gave no command output".into()),
        Some(Err(why)) => Build::Failed(why),
    };
    // Nothing the bot has read says which buildkit is installed: the one
    // request, made only when there is a failure to explain.
    if found.build.failed() {
        tokio::time::sleep(pace).await;
        let reason = "The build fails; the installed buildkit's own package.json shows which \
                      version is actually installed, which package.json and the lockfile may \
                      not match.";
        let request = ItemRequest::ReadFile {
            path: INSTALLED.into(),
        };
        match session.request_item(request, reason).await {
            Ok(item) => {
                tokio::time::sleep(pace).await;
                let output = session.call_item(item.id).await.and_then(|c| c.output);
                if let Ok(ToolOutput::Read { text: Some(t), .. }) = output {
                    found.installed = excerpt(&t, "\"version\":");
                }
            }
            Err(_) => found.declined = true,
        }
    }
    found
}

/// The diagnosis, in the bot's comment format, from what the calls
/// returned. Each clause says only what an output showed; excerpts in code
/// spans are copied from the outputs, so the review's checks confirm them.
fn diagnose(found: &Findings) -> String {
    let requested = found.requested.as_deref().and_then(value);
    let locked = found.locked.as_deref().and_then(value);
    let needs = found.needs.as_deref().and_then(value);
    let installed = found.installed.as_deref().and_then(value);
    let mut evidence = Vec::new();
    match &found.build {
        Build::Ran(code, error) => {
            let exit = code.map_or("no exit code".to_string(), |c| format!("exit {c}"));
            evidence.push(match error {
                Some(error) => format!("- `buildkit build`: {exit}, `{error}`"),
                None => format!("- `buildkit build`: {exit}"),
            });
        }
        Build::Failed(why) => evidence.push(format!(
            "- The build was shared but could not run here: {}.",
            crate::share::one_line(why, 100).trim_end_matches('.')
        )),
        Build::Missing => evidence.push("- The build was not shared, so it was not run.".into()),
    }
    if let Some(e) = &found.requested {
        evidence.push(format!("- `package.json`: asks for `{e}`"));
    }
    if let Some(e) = &found.locked {
        evidence.push(format!("- `package-lock.json`: pins buildkit at `{e}`"));
    }
    if let Some(e) = &found.plugins {
        evidence.push(format!("- `buildkit.config.json`: loads the plugin, `{e}`"));
    }
    if let Some(e) = &found.needs {
        evidence.push(format!(
            "- `node_modules/buildkit-plugin-images/package.json`: needs `{e}`"
        ));
    }
    match (&found.installed, found.declined) {
        (Some(e), _) => evidence.push(format!("- `{INSTALLED}`: installed `{e}`")),
        (None, true) => evidence.push(
            "- The request to read the installed buildkit's package.json was declined, so its \
             version was not read."
                .into(),
        ),
        (None, false) => {}
    }
    for name in &found.unread {
        evidence.push(format!("- {name} was shared but could not be read here."));
    }
    for name in &found.missing {
        evidence.push(format!("- {name} was not shared."));
    }

    // What the project asks for, as far as it was read.
    let asks = match (&requested, &locked) {
        (Some(r), Some(l)) => Some(format!(
            "package.json asks for {r} and the lockfile pins {l}"
        )),
        (Some(r), None) => Some(format!("package.json asks for {r}")),
        (None, Some(l)) => Some(format!("the lockfile pins {l}")),
        (None, None) => None,
    };
    let need_major = needs.as_deref().and_then(major);
    // What the project asks for: the lockfile's version if it was read,
    // else package.json's range.
    let wants = locked.as_deref().or(requested.as_deref()).and_then(major);
    let (outcome, cause, confidence, disposition, next, uncertain) = match &found.build {
        Build::Missing => (
            "inconclusive",
            "Not diagnosed: the build was not shared, so the failure could not be seen. Sharing \
             it would settle it."
                .to_string(),
            "low: the failing command was not run",
            "unclear",
            "Run the session again with the build shared.",
            "whether the build fails here, and why".to_string(),
        ),
        Build::Failed(_) => (
            "inconclusive",
            "Not diagnosed: the build was shared but could not run here, so the failure could \
             not be seen."
                .to_string(),
            "low: the failing command did not run",
            "unclear",
            "Run the session again once the build can run on this machine.",
            "whether the build fails here, and why".to_string(),
        ),
        Build::Ran(..) if !found.build.failed() => (
            "not reproduced",
            "Not diagnosed: the build passed here, so there is no failure to explain.".to_string(),
            "medium: one run passed",
            "unclear: possibly already fixed in this setup",
            "Ask the reporter whether the failure still happens.",
            "whether the failure is intermittent".to_string(),
        ),
        Build::Ran(_, error) => match (installed.as_deref(), need_major) {
            (Some(have), Some(need)) if major(have).is_some_and(|m| m < need) => {
                let needs = in_words(needs.as_deref().unwrap_or_default());
                let symptom = match error {
                    Some(_) => ", so the plugin calls an API this buildkit does not have",
                    None => ", and the build fails",
                };
                let sure = match error {
                    Some(_) => {
                        "high: the installed version, what the plugin needs and what the project \
                         asks for were all read"
                    }
                    None => "medium: the build failed without the error that would confirm it",
                };
                let settled = match error {
                    Some(_) => "nothing the evidence leaves open",
                    None => "whether this is all of the build's failure",
                };
                match (wants, &asks) {
                    (Some(wants), Some(asks)) if wants >= need => (
                        "reproduced",
                        format!(
                            "The installed buildkit is {have}, but buildkit-plugin-images needs \
                             {needs}{symptom}. What the project asks for would do ({asks}): the \
                             packages in node_modules are older than that."
                        ),
                        sure,
                        "a problem in the reporter's setup: an install older than the project \
                         asks for",
                        "Reinstall from the lockfile (npm ci), then build again.",
                        settled.to_string(),
                    ),
                    (Some(_), Some(asks)) => (
                        "reproduced",
                        format!(
                            "The installed buildkit is {have}, but buildkit-plugin-images needs \
                             {needs}{symptom}. The project itself asks for no newer one ({asks})."
                        ),
                        sure,
                        "a problem in the reporter's project: it asks for a buildkit older than \
                         its plugin needs",
                        "Raise buildkit in package.json to a version the plugin supports, update \
                         the lockfile, then build again.",
                        settled.to_string(),
                    ),
                    _ => (
                        "reproduced",
                        format!(
                            "The installed buildkit is {have}, but buildkit-plugin-images needs \
                             {needs}{symptom}."
                        ),
                        "medium: what package.json and the lockfile ask for was not read",
                        "a problem in the reporter's setup or project",
                        "Check what package.json and the lockfile ask for: if it is a buildkit the \
                         plugin supports, reinstall from the lockfile (npm ci); if not, raise it.",
                        "whether the install or the project's own versions are behind".to_string(),
                    ),
                }
            }
            (Some(have), Some(_)) => (
                "reproduced",
                format!(
                    "Not diagnosed: the installed buildkit {have} meets what buildkit-plugin-images \
                     needs ({}), so the failure is not an install older than the plugin needs.",
                    in_words(needs.as_deref().unwrap_or_default())
                ),
                "low: the versions read do not explain the error",
                "unclear",
                "Look at the build's full output for where the plugin's call fails.",
                "what the plugin's error comes from".to_string(),
            ),
            (None, Some(need)) => (
                "reproduced",
                format!(
                    "buildkit-plugin-images needs buildkit {}, and the build fails{}.{} The \
                     installed version was not read ({}), so this is not confirmed.",
                    in_words(needs.as_deref().unwrap_or_default()),
                    match error {
                        Some(_) => " as if the loaded buildkit were older",
                        None => "",
                    },
                    match (wants, &asks) {
                        (Some(wants), Some(asks)) if wants >= need => format!(
                            " What the project asks for would do ({asks}), so the install is \
                             most likely older than that."
                        ),
                        (Some(_), Some(asks)) => {
                            format!(" The project itself asks for no newer one ({asks}).")
                        }
                        _ => String::new(),
                    },
                    match found.declined {
                        true => "the request for it was declined",
                        false => "it could not be read",
                    }
                ),
                "medium: the installed version itself was not read",
                match wants {
                    Some(wants) if wants < need => {
                        "most likely a problem in the reporter's project"
                    }
                    _ => "most likely a problem in the reporter's setup",
                },
                match wants {
                    Some(wants) if wants >= need => {
                        "Check the installed version (npm ls buildkit); if it is older than the \
                         plugin needs, reinstall from the lockfile (npm ci)."
                    }
                    Some(_) => {
                        "Raise buildkit in package.json to a version the plugin supports and \
                         update the lockfile."
                    }
                    None => {
                        "Check the installed version (npm ls buildkit) and what package.json and \
                         the lockfile ask for."
                    }
                },
                "which buildkit version is installed".to_string(),
            ),
            (_, None) => (
                "reproduced",
                format!(
                    "Not diagnosed: the build fails, but what buildkit-plugin-images needs from \
                     buildkit was not read{}.",
                    match &installed {
                        Some(have) => format!(" (buildkit {have} is installed)"),
                        None => String::new(),
                    }
                ),
                "low: what the plugin needs was not read",
                "unclear",
                "Share the plugin's package.json to compare it with the installed buildkit.",
                "what the plugin needs, and which buildkit is installed".to_string(),
            ),
        },
    };
    let environment = found
        .environment
        .clone()
        .unwrap_or_else(|| "not shared".into());
    format!(
        "**Outcome:** {outcome}.\n\n\
         **Likely cause:** {cause}\n\n\
         **Confidence:** {confidence}.\n\n\
         **Evidence**\n{}\n\n\
         **Disposition:** {disposition}.\n\n\
         **Next step:** {next}\n\n\
         **Still uncertain:** {uncertain}.\n\n\
         **Environment:** {environment}",
        evidence.join("\n")
    )
}

/// The share screen on the demo bot's policy, as a reporter sees it; with
/// `yes`, everything it offers is shared without asking.
async fn share_screen(
    project: &std::path::Path,
    shown: Shown<'_>,
    input: &Input,
    yes: bool,
) -> anyhow::Result<Shared> {
    let args = ShareArgs {
        repo: REPOSITORY.into(),
        policy_file: None,
        no_policy: false,
        without: Vec::new(),
        yes,
        workflows: vec![WORKFLOW.into()],
        actor: None,
        any_actor: true,
        keep_waiting: false,
        no_notify: true,
        project: Some(project.to_path_buf()),
        reads: Vec::new(),
        runs: Vec::new(),
        preview: false,
    };
    let policy = Policy::parse(POLICY).context("the demo's policy is not valid")?;
    let source = PolicyRef {
        source: REPOSITORY.into(),
        commit: "local".into(),
    };
    from_policy(policy, source, project, shown, &args, input, None).await
}

/// Prints the stage heading and what happens in it.
fn stage(n: u8, title: &str, what: &str) {
    eprintln!("\n── Step {n} of 4 · {title} ──\n");
    eprintln!("{}", crate::share::wrap(what, "", ""));
}

/// Prose, wrapped, then commands to paste, each on its own line.
fn say_with_commands(text: &str, commands: &[String]) {
    eprintln!("\n{}", crate::share::wrap(text, "", ""));
    for command in commands {
        eprintln!("    {command}");
    }
}

/// `path` as one shell word: unquoted if it is plain, otherwise in single
/// quotes, so a pasted command names exactly this path.
pub(crate) fn sh_quote(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    match !text.is_empty() && text.chars().all(plain) {
        true => text,
        false => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// The commands that run the demo again on a kept sample, and remove it.
fn retry_and_remove(project: &std::path::Path) -> [String; 2] {
    [
        format!("guestpass demo --bot --project {}", sh_quote(project)),
        format!("rm -rf {}", sh_quote(project)),
    ]
}

/// The answer to `prompt`, trimmed; `None` at the end of input, or if the
/// prompt could not be shown.
async fn answer(input: &Input, prompt: &str) -> Option<String> {
    crate::stderr_reset();
    eprintln!("\n{prompt}");
    if crate::stderr_failed() {
        return None;
    }
    let shown = tokio::time::Instant::now();
    let mut lines = input.lock().await;
    fresh_line(&mut lines, shown)
        .await
        .map(|line| line.trim().to_string())
}

/// Asks to go on; false on q or the end of input.
async fn go_on(input: &Input, prompt: &str) -> bool {
    !matches!(answer(input, prompt).await.as_deref(), None | Some("q"))
}

/// Stopping on purpose: said, not reported as a failure.
#[derive(Debug)]
struct Quit;

impl std::fmt::Display for Quit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped")
    }
}

impl std::error::Error for Quit {}

/// How the demo was told to stop.
#[derive(Clone, Copy)]
enum Stopped {
    /// Ctrl-C: the participant stopping on purpose.
    Quit,
    /// SIGTERM, SIGQUIT or the terminal closing.
    Signal(&'static str),
}

impl Stopped {
    fn error(self) -> anyhow::Error {
        match self {
            Stopped::Quit => Quit.into(),
            Stopped::Signal(how) => anyhow::anyhow!("stopped ({how})"),
        }
    }
}

/// The stop signals, listened for from the first step to the end. Once
/// listened for, they no longer end the process by themselves, so every
/// wait from then on races [`Stop::wait`].
#[derive(Clone)]
struct Stop(tokio::sync::watch::Receiver<Option<Stopped>>);

impl Stop {
    fn listen() -> std::io::Result<Stop> {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminated = signal(SignalKind::terminate())?;
        let mut hung_up = signal(SignalKind::hangup())?;
        let mut quit = signal(SignalKind::quit())?;
        let (stopped, stop) = tokio::sync::watch::channel(None);
        tokio::spawn(async move {
            let how = tokio::select! {
                _ = tokio::signal::ctrl_c() => Stopped::Quit,
                _ = terminated.recv() => Stopped::Signal("SIGTERM"),
                _ = quit.recv() => Stopped::Signal("SIGQUIT"),
                _ = hung_up.recv() => Stopped::Signal("the terminal closed"),
            };
            let _ = stopped.send(Some(how));
        });
        Ok(Stop(stop))
    }

    /// Resolves once the demo is told to stop, at once if it already was.
    async fn wait(&self) -> Stopped {
        let mut stop = self.0.clone();
        let how = match stop.wait_for(Option::is_some).await {
            Ok(how) => *how,
            Err(_) => None,
        };
        match how {
            Some(how) => how,
            None => std::future::pending().await,
        }
    }

    /// How the demo was told to stop, if it was.
    fn stopped(&self) -> Option<Stopped> {
        *self.0.borrow()
    }
}

/// A sample `guestpass demo` made: only such a folder is ever removed.
fn is_sample(dir: &std::path::Path) -> bool {
    dir.join(MARKER).is_file()
}

/// A kept sample named with `--project`.
fn kept_sample(dir: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
    let dir = dir.canonicalize().with_context(|| {
        format!(
            "no sample project at {} (it may have been removed); run guestpass demo --bot \
             without --project to make a new one",
            dir.display()
        )
    })?;
    if !is_sample(&dir) {
        bail!(
            "{} is not a sample project `guestpass demo` made (it has no {MARKER} file)",
            dir.display()
        );
    }
    Ok(dir)
}

pub async fn run(args: DemoArgs) -> anyhow::Result<()> {
    let (project, made) = match args.project {
        Some(dir) => (kept_sample(&dir)?, false),
        None => {
            let mut suffix = [0u8; 4];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
            let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
            (
                std::env::temp_dir().join(format!("guestpass-demo-{name}")),
                true,
            )
        }
    };
    // Before anything is made: the sample's commands run in the sandbox.
    guestpass_sandbox::probe(&sandbox_launcher()?).map_err(|e| {
        anyhow::anyhow!(
            "guestpass demo runs the sample's commands in the sandbox a real session uses, and it \
             cannot start here ({e}). It does not run inside another sandbox or a restrictive \
             container; on Linux it needs unprivileged user namespaces or seccomp. Nothing was \
             made."
        )
    })?;
    let input = terminal_input();
    eprintln!(
        "\n{}\n\n{}",
        crate::share::wrap(
            &format!(
                "guestpass demo --bot shows both sides of a session with a repository's bot, on this machine. {} a sample \
                 project at {}: a small site whose build fails. You play the reporter: see the \
                 failure, choose what the bot may use, watch it investigate and answer the one \
                 request it makes, then review its diagnosis.",
                match made {
                    true => "It makes",
                    false => "It uses",
                },
                project.display()
            ),
            "",
            ""
        ),
        crate::share::wrap(
            "Nothing leaves this machine. The bot is a script written for this demo, not an AI \
             model. It reaches the sample through guestpass's real handshake, over 127.0.0.1 \
             only, with a key the demo makes standing in for GitHub's. No GitHub, model \
             provider or relay is involved, and nothing is posted. The sample's commands run in \
             the sandbox a real session uses.",
            "",
            ""
        ),
    );
    say_with_commands(
        "At the end you choose whether to remove the sample or keep it. To remove it yourself \
         at any time:",
        &[format!("rm -rf {}", sh_quote(&project))],
    );
    if !go_on(&input, "Enter: start · q: quit").await {
        return Ok(());
    }
    let stop = Stop::listen()?;
    if made {
        make_sample(&project).with_context(|| {
            format!(
                "cannot make the sample project at {} (set TMPDIR to a writable folder)",
                project.display()
            )
        })?;
    }
    // The temporary folder may sit behind a symlink (/var on macOS): the
    // policy resolves paths inside the project as the file system names it.
    let project = project.canonicalize()?;
    if let Err(e) = session(&project, &input, &stop).await {
        // The share screen's own q.
        let quit = e.is::<Quit>() || e.to_string() == "cancelled; nothing was shared";
        say_with_commands(
            &format!(
                "{}. The sample is kept at {}. To try again with it, or to remove it:",
                match quit {
                    true => "Stopped".to_string(),
                    false => format!("The demo stopped: {e:#}"),
                },
                project.display(),
            ),
            &retry_and_remove(&project),
        );
        return match quit {
            true => Ok(()),
            false => Err(anyhow::anyhow!("the demo did not finish")),
        };
    }
    eprintln!(
        "\n{}",
        crate::share::wrap(
            "Demo finished. Nothing from it left this machine, so removing the sample removes \
             everything it made. (In a real session, what the bot reads goes to the bot's \
             GitHub Actions run and its model provider, and removing your project would not \
             recall it.)",
            "",
            ""
        )
    );
    // A stop here keeps the sample: nothing is removed without an answer.
    let keep = tokio::select! {
        keep = answer(&input, "Enter: remove the sample project · k: keep it to inspect") => keep,
        _ = stop.wait() => None,
    };
    match keep.as_deref() {
        Some("") if is_sample(&project) => {
            std::fs::remove_dir_all(&project)
                .with_context(|| format!("could not remove {}", project.display()))?;
            eprintln!("Removed {}.", project.display());
        }
        _ => say_with_commands(
            &format!(
                "Kept {}. Its receipt is in .guestpass/receipts. To run the demo on it again, or \
                 to remove it:",
                project.display()
            ),
            &retry_and_remove(&project),
        ),
    }
    say_with_commands(
        "To see what guestpass would offer and set up for your own repository, without writing \
         anything or contacting GitHub, run this at its root:",
        &["guestpass init --preview".to_string()],
    );
    match stop.stopped() {
        Some(Stopped::Signal(how)) => Err(Stopped::Signal(how).error()),
        _ => Ok(()),
    }
}

/// What the participant chose before the bot connects.
struct Prepared {
    tools: guestpass_tools::RunContext,
    shared: Shared,
    /// The build failed in step 1.
    failed: bool,
}

/// The four steps, on the sample in `project`. The first two are dropped
/// on a stop, which kills a running build; the session in steps 3 and 4
/// handles it itself, so it can stop the bot's runs and keep a receipt.
async fn session(project: &std::path::Path, input: &Input, stop: &Stop) -> anyhow::Result<()> {
    let prepared = tokio::select! {
        prepared = prepare(project, input) => prepared?,
        how = stop.wait() => return Err(how.error()),
    };
    serve(project, input, prepared, stop).await
}

/// Steps 1 and 2: the failure, then the share screen.
async fn prepare(project: &std::path::Path, input: &Input) -> anyhow::Result<Prepared> {
    let mut tools = tool_context(Some(project.to_path_buf()))?;

    stage(
        1,
        "See the failure",
        "The reporter says their build fails. guestpass runs it here, in the sandbox a real \
         session uses for the bot's commands (60 seconds at most).",
    );
    let build = run_item(
        BUILD.iter().map(|s| s.to_string()).collect(),
        project,
        60,
        Network::Offline,
    )?;
    let failed = match guestpass_tools::execute(&build, &tools).await {
        Ok(ToolOutput::Run {
            exit_code,
            stdout,
            stderr,
            stopped,
            ..
        }) => {
            eprintln!("\n$ buildkit build");
            for line in stdout.lines().chain(stderr.lines()) {
                eprintln!("  {line}");
            }
            match (exit_code, stopped) {
                (_, Some(why)) => eprintln!("  (stopped: {why})"),
                (Some(code), None) => eprintln!("  (exited with {code})"),
                (None, None) => eprintln!("  (ended with no exit code)"),
            }
            if exit_code == Some(0) {
                eprintln!(
                    "\n{}",
                    crate::share::wrap(
                        "It passed here: this sample was changed since the demo made it.",
                        "",
                        ""
                    )
                );
            }
            exit_code != Some(0)
        }
        Ok(_) => bail!("the build gave no command output"),
        Err(e) => bail!("the build could not run here: {e}"),
    };
    if !go_on(input, "Enter: continue · q: quit").await {
        return Err(Quit.into());
    }

    stage(
        2,
        "Choose what the bot may use",
        "This is the screen a reporter sees. It lists what the demo bot's policy offers on \
         this project. Remove anything by its number, or press Enter to share the rest. What \
         you remove is never named to the bot, and .env is found and never shared, whatever a \
         policy says.",
    );
    let loaded = guestpass_tools::secrets::SecretValues::load(
        &tools.project_root,
        &tools.home,
        std::env::vars(),
        Vec::new(),
    );
    tools.secrets = Arc::new(loaded.values);
    let shown = Shown {
        reports: &[],
        workflow_lines: &[],
        releases: &[],
        setup: Err("not checked in the demo"),
        repo_facts: None,
        tools: &tools,
        secret_notes: &loaded.notes,
        only_guestpass: true,
        demo: true,
        local: None,
    };
    let shared = share_screen(project, shown, input, false).await?;
    Ok(Prepared {
        tools,
        shared,
        failed,
    })
}

/// Steps 3 and 4: the bot investigates, then the review.
async fn serve(
    project: &std::path::Path,
    input: &Input,
    prepared: Prepared,
    stop: &Stop,
) -> anyhow::Result<()> {
    let Prepared {
        tools,
        shared:
            Shared {
                manifest,
                approved,
                pass_ttl,
                step_ups,
            },
        failed,
    } = prepared;
    let build_shared = manifest.items.iter().any(|item| {
        approved.contains(&item.id)
            && matches!(&item.target, Target::Run { argv, .. } if argv.first().is_some_and(|a| a == BUILD[0]))
    });
    stage(
        3,
        "Watch the bot investigate",
        &format!(
            "The demo bot connects now. Each call is checked against what you approved and runs \
             here; its calls come a second apart so you can follow them. {}",
            match (build_shared, failed) {
                (true, true) => {
                    "It will ask for one more file: answer y or n. Either way it finishes with \
                     what it has."
                }
                (true, false) => {
                    "The build passed in step 1, so it has no failure to follow up and will not \
                     ask for more."
                }
                (false, _) => {
                    "You did not share the build, so it cannot see the failure and will not ask \
                     for more."
                }
            }
        ),
    );
    let key = Arc::new(DemoKey::new());
    let endpoint = loopback(true).await?;
    let reviewer = Arc::new(TerminalReviewer {
        repository: Default::default(),
        sharer: None,
        input: input.clone(),
        tools: tools.clone(),
        notify: None,
        answer: Default::default(),
        claim: tokio::sync::Notify::new(),
        demo: true,
        local: None,
    });
    let daemon = Daemon::new(
        endpoint.secret_key(),
        manifest,
        Arc::new(DemoVerifier(key.clone())),
        Arc::new(tools.clone()),
        reviewer.clone(),
        DaemonConfig {
            approved,
            pass_ttl,
            claim_window: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(10),
        },
    )?;
    if let Some(step_ups) = step_ups {
        daemon.take_requests(step_ups);
    }
    let (tx, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
    let (accepting, serving) = (endpoint.clone(), daemon.clone());
    let accept = tokio::spawn(async move {
        if let Some(incoming) = accepting.accept().await {
            let result = match incoming.await {
                Ok(conn) => serving.handle(conn).await,
                Err(e) => Err(SessionError::Connection(e.to_string())),
            };
            let _ = tx.send(result);
        }
    });
    let mut addr = endpoint.addr();
    for _ in 0..100 {
        if addr.ip_addrs().next().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        addr = endpoint.addr();
    }
    let bot_endpoint = loopback(false).await?;
    let tokens = DemoTokens(key);
    // The bot failing to connect ends the wait at once, with its cause.
    let (unclaimed, not_connected) = tokio::sync::oneshot::channel::<String>();
    let bot = tokio::spawn(async move {
        let session =
            match claim_as_bot(&bot_endpoint, addr, &tokens, tenuo::SigningKey::generate()).await {
                Ok(session) => session,
                Err(e) => {
                    bot_endpoint.close().await;
                    let _ = unclaimed.send(e.to_string());
                    return Err(e.to_string());
                }
            };
        let found = investigate(&session, PACE).await;
        tokio::time::sleep(PACE).await;
        stage(
            4,
            "Review the diagnosis",
            "The bot's draft, checked against what its calls returned (✓ or ✗ beside each \
             evidence line). In a real session Enter posts it on the issue; here nothing is \
             posted, and you see the comment it would make next.",
        );
        let reviewed = session.review(&diagnose(&found)).await;
        session.finish().await;
        bot_endpoint.close().await;
        reviewed
    });

    let waiting_for_stop = stop.clone();
    let interrupted = async move {
        tokio::select! {
            how = waiting_for_stop.wait() => how.error(),
            Ok(why) = not_connected => {
                anyhow::anyhow!("the demo bot could not connect over 127.0.0.1: {why}")
            }
        }
    };
    let waiting = Waiting {
        claim_window: Duration::from_secs(60),
        session_limit: pass_ttl + REVIEW_WAIT + Duration::from_secs(30),
        keep_waiting: false,
        issue: None,
    };
    let sharer = *endpoint.id().as_bytes();
    let (result, ending) = wait_for_session(
        &daemon,
        &mut outcomes,
        &reviewer.claim,
        &|| reviewer.answer(),
        project,
        &sharer,
        &waiting,
        interrupted,
    )
    .await;
    accept.abort();
    close(&endpoint).await;
    print_ending(
        ending.as_ref(),
        endpoint.is_closed(),
        DataDestination::LocalDemo,
    );
    result?;
    let reviewed = tokio::select! {
        joined = tokio::time::timeout(Duration::from_secs(10), bot) => match joined {
            Ok(Ok(reviewed)) => reviewed,
            _ => Err("the demo bot did not finish".into()),
        },
        how = stop.wait() => return Err(how.error()),
    };
    show_result(reviewed, &sharer, ending.as_ref(), input, stop).await;
    Ok(())
}

/// The comment the bot would post, and what was sent.
async fn show_result(
    reviewed: Result<Bundle, String>,
    sharer: &[u8; 32],
    ending: Option<&Ending>,
    input: &Input,
    stop: &Stop,
) {
    let header =
        "\nThe comment the bot would post on the issue (in this demo, nothing is posted):\n";
    match reviewed.and_then(|bundle| {
        let approved = bundle.verify(sharer).map_err(|e| e.to_string())?;
        let body = crate::bot::post_body(&bundle, &approved, None, false, true)
            .map_err(|e| e.to_string())?;
        Ok((body, approved.decision))
    }) {
        Ok((body, decision)) => {
            eprintln!("{header}");
            for line in body.lines() {
                match line.starts_with("<!-- guestpass-proof") {
                    true => eprintln!(
                        "  │ <!-- the proof, hidden in the comment: {} characters -->",
                        line.len()
                    ),
                    false => eprintln!("  │ {line}"),
                }
            }
            if decision == Decision::Post {
                eprintln!(
                    "\n{}",
                    crate::share::wrap(
                        "Its record says GitHub's token ties the bot's key to the run. Here that \
                         token is the demo's stand-in, so `guestpass verify` on this receipt \
                         fails at that check, as it should: no demo session can pass for a \
                         real one.",
                        "",
                        ""
                    )
                );
            }
        }
        // Without a diagnosis the bot posts the note for how it ended.
        Err(why) => {
            eprintln!("{header}");
            eprintln!("  │ {}", crate::bot::review_error_note(&why));
            eprintln!(
                "\n{}",
                crate::share::wrap(&format!("(The review ended: {why}.)"), "", "")
            );
        }
    }
    let Some(Ok(path)) = ending.map(|e| &e.receipt) else {
        return;
    };
    let Ok(receipt) = std::fs::read(path)
        .map_err(anyhow::Error::from)
        .and_then(|b| Ok(serde_json::from_slice::<crate::proof::Receipt>(&b)?))
    else {
        return;
    };
    eprintln!(
        "\nWhat was sent to the bot, as the receipt keeps it ({}):",
        path.display()
    );
    for sent in &receipt.sent {
        let entry = receipt
            .record
            .entries
            .get((sent.entry as usize).wrapping_sub(1));
        let what = match entry {
            Some(guestpass_session::record::Entry::Call {
                outcome:
                    guestpass_session::record::CallOutcome::Answered { item, target, .. }
                    | guestpass_session::record::CallOutcome::Failed { item, target },
                ..
            }) => format!("call {}: {target} (item {item})", sent.entry),
            _ => format!("call {}", sent.entry),
        };
        let size = match &sent.output {
            Some(ToolOutput::Read { size, .. }) => format!(": {size} bytes"),
            Some(ToolOutput::Run { stdout, stderr, .. }) => {
                format!(": {} bytes of output", stdout.len() + stderr.len())
            }
            Some(_) => String::new(),
            None => ": failed".into(),
        };
        eprintln!("  {what}{size}");
    }
    if receipt.sent.is_empty() {
        return;
    }
    let see = tokio::select! {
        see = answer(input, "v: view everything that was sent · Enter: continue") => see,
        _ = stop.wait() => None,
    };
    if see.as_deref() == Some("v")
        && let Err(e) = crate::proof::print_sent(&receipt.record, &receipt.sent)
    {
        eprintln!("Could not show it: {e}");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn demo_endings_never_claim_data_went_to_a_workflow_or_model() {
        for decision in [
            Ended::Posted,
            Ended::Declined,
            Ended::Unreviewed,
            Ended::Unsent(Decision::Post),
            Ended::Saved {
                path: "local-diagnosis.md".into(),
                sent: true,
            },
        ] {
            let ending = Ending {
                decision,
                used: None,
                receipt: Ok("demo-receipt.json".into()),
                on_issue: false,
            };
            let lines = ending_lines(&ending, DataDestination::LocalDemo);
            let text = lines
                .iter()
                .map(|(_, text)| text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(text.contains("nothing left this machine"), "{text}");
            assert!(text.contains("identity is synthetic"), "{text}");
            assert!(!text.contains("GitHub Actions run"), "{text}");
            assert!(!text.contains("its model"), "{text}");
            assert!(!text.contains("verify <file>"), "{text}");
            if matches!(ending.decision, Ended::Posted) {
                assert!(text.contains("nothing was posted"), "{text}");
            }
        }
    }

    #[test]
    fn real_endings_keep_the_external_data_warning() {
        let ending = Ending {
            decision: Ended::Unreviewed,
            used: None,
            receipt: Ok("receipt.json".into()),
            on_issue: true,
        };
        let [_, (_, receipt), (_, stays)] = ending_lines(&ending, DataDestination::Workflow);
        assert_eq!(stays, SENT_STAYS);
        assert!(receipt.contains("verify <file>"));
    }

    #[test]
    fn the_policy_offers_the_sample_and_asks_for_the_installed_version() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("sample");
        make_sample(&project).unwrap();
        let project = project.canonicalize().unwrap();
        let policy = Policy::parse(POLICY).unwrap();
        let resolution = guestpass_policy::resolve(&policy, &project, None).unwrap();
        let offered: Vec<String> = resolution
            .groups
            .iter()
            .flat_map(|(_, targets)| targets.iter().map(guestpass_session::record::describe))
            .collect();
        for want in [
            "env_info",
            "run node_modules/.bin/buildkit build",
            "read package.json",
            "read package-lock.json",
            "read buildkit.config.json",
            "read node_modules/buildkit-plugin-images/package.json",
        ] {
            assert!(offered.iter().any(|o| o == want), "{want} in {offered:?}");
        }
        assert!(!offered.iter().any(|o| o.contains(".env")), "{offered:?}");
        assert!(
            !offered.iter().any(|o| o.contains(INSTALLED)),
            "{offered:?}"
        );
    }

    #[test]
    fn the_demo_key_vouches_only_for_its_own_tokens() {
        let key = Arc::new(DemoKey::new());
        let verifier = DemoVerifier(key.clone());
        let check = |token: &str, audience: &str| {
            futures_util::FutureExt::now_or_never(verifier.verify(
                token,
                audience,
                guestpass_session::now_unix(),
            ))
            .unwrap()
        };
        let token = key.token("guestpass:v1:a:b:c");
        let bot = check(&token, "guestpass:v1:a:b:c").unwrap();
        assert_eq!(bot.repository, REPOSITORY);
        assert!(matches!(
            check(&token, "guestpass:v1:a:b:d"),
            Err(ClaimError::Audience)
        ));
        // Another demo's key.
        let other = DemoKey::new().token("guestpass:v1:a:b:c");
        assert!(matches!(
            check(&other, "guestpass:v1:a:b:c"),
            Err(ClaimError::Signature(_))
        ));
        // Its own token with one claim changed: only the tag can tell.
        let (head, rest) = token.split_once('.').unwrap();
        let (payload, sig) = rest.split_once('.').unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(
            &data_encoding::BASE64URL_NOPAD
                .decode(payload.as_bytes())
                .unwrap(),
        )
        .unwrap();
        claims["repository"] = "o/r".into();
        let forged = data_encoding::BASE64URL_NOPAD.encode(claims.to_string().as_bytes());
        assert!(matches!(
            check(&format!("{head}.{forged}.{sig}"), "guestpass:v1:a:b:c"),
            Err(ClaimError::Signature(_))
        ));
        // Expired.
        let late = futures_util::FutureExt::now_or_never(verifier.verify(
            &token,
            "guestpass:v1:a:b:c",
            guestpass_session::now_unix() + 3600,
        ))
        .unwrap();
        assert!(matches!(late, Err(ClaimError::Expired)));
    }

    /// Only a folder the demo made is taken by --project, and only such a
    /// folder is removed.
    #[test]
    fn only_a_sample_the_demo_made_is_used_or_removed() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("myapp");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("package.json"), "{}").unwrap();
        let err = kept_sample(&real).unwrap_err().to_string();
        assert!(err.contains("is not a sample project"), "{err}");
        assert!(!is_sample(&real));
        let err = kept_sample(&dir.path().join("gone"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no sample project at"), "{err}");
        let sample = dir.path().join("sample");
        make_sample(&sample).unwrap();
        assert_eq!(
            kept_sample(&sample).unwrap(),
            sample.canonicalize().unwrap()
        );
    }

    /// Both demo endpoints bind 127.0.0.1 only, with no relay: what the
    /// intro, README and spec §12.4 promise.
    #[tokio::test]
    async fn the_demo_endpoints_are_loopback_only() {
        for alpn in [true, false] {
            let endpoint = loopback(alpn).await.unwrap();
            let bound = endpoint.bound_sockets();
            assert!(
                !bound.is_empty() && bound.iter().all(|a| a.ip().is_loopback()),
                "{bound:?}"
            );
            assert!(endpoint.addr().addrs.iter().all(|a| !a.is_relay()));
            endpoint.close().await;
        }
    }

    /// A pasted command names exactly the sample, whatever its path.
    #[test]
    fn commands_quote_the_path() {
        let plain = std::path::Path::new("/tmp/guestpass-demo-1a2b");
        assert_eq!(sh_quote(plain), "/tmp/guestpass-demo-1a2b");
        let spaced = std::path::Path::new("/Users/me/my samples/it's here");
        assert_eq!(sh_quote(spaced), r"'/Users/me/my samples/it'\''s here'");
    }

    /// The diagnosis says only what the calls showed, however little was
    /// shared or could run.
    #[test]
    fn the_diagnosis_claims_only_what_was_read() {
        let failed = Findings {
            build: Build::Failed("the sandbox could not be set up".into()),
            ..Findings::default()
        };
        let draft = diagnose(&failed);
        assert!(draft.contains("could not run here"), "{draft}");
        assert!(!draft.contains("not shared, so"), "{draft}");

        let missing = diagnose(&Findings::default());
        assert_eq!(
            missing.matches("build was not shared").count(),
            2,
            "{missing}"
        );
        assert!(
            !missing.contains("buildkit build was not shared"),
            "{missing}"
        );

        // Stale, but package.json and the lockfile were not read.
        let partial = Findings {
            build: Build::Ran(Some(1), None),
            needs: Some(r#""buildkit": ">=3.0.0""#.into()),
            installed: Some(r#""version": "2.8.1""#.into()),
            ..Findings::default()
        };
        let draft = diagnose(&partial);
        assert!(draft.contains("The installed buildkit is 2.8.1"), "{draft}");
        assert!(draft.contains("**Confidence:** medium"), "{draft}");
        assert!(!draft.contains("lockfile pins"), "{draft}");
        assert!(!draft.contains("a newer one"), "{draft}");

        // The project itself asks for the old buildkit: reinstalling would
        // not help.
        let pinned = Findings {
            build: Build::Ran(Some(1), Some("error: buildkit-plugin-images called".into())),
            requested: Some(r#""buildkit": "^2.8.0""#.into()),
            locked: Some(r#""version": "2.8.1""#.into()),
            needs: Some(r#""buildkit": ">=3.0.0""#.into()),
            installed: Some(r#""version": "2.8.1""#.into()),
            ..Findings::default()
        };
        let draft = diagnose(&pinned);
        assert!(draft.contains("asks for no newer one"), "{draft}");
        assert!(draft.contains("Raise buildkit"), "{draft}");
        assert!(!draft.contains("npm ci"), "{draft}");
        assert!(!draft.contains("older than that"), "{draft}");

        // No error line: the plugin's missing API is not claimed.
        let quiet = Findings {
            build: Build::Ran(Some(1), None),
            ..pinned
        };
        let draft = diagnose(&quiet);
        assert!(!draft.contains("calls an API"), "{draft}");
        assert!(draft.contains("**Confidence:** medium"), "{draft}");

        // The plugin's needs were not read: nothing is diagnosed.
        let unread = Findings {
            build: Build::Ran(Some(1), None),
            installed: Some(r#""version": "2.8.1""#.into()),
            ..Findings::default()
        };
        let draft = diagnose(&unread);
        assert!(draft.contains("Not diagnosed"), "{draft}");
        assert!(draft.contains("**Confidence:** low"), "{draft}");
    }

    /// Runs reads with guestpass's tools and the stand-in build directly:
    /// the sandbox's launcher is guestpass's own binary, which unit tests
    /// do not have.
    struct Here(guestpass_tools::RunContext);

    impl guestpass_session::Executor for Here {
        fn execute<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<ToolOutput, String>> {
            Box::pin(async move {
                match target {
                    Target::Run { argv, .. } => {
                        let out = std::process::Command::new(self.0.project_root.join(&argv[0]))
                            .args(&argv[1..])
                            .current_dir(&self.0.project_root)
                            .output()
                            .map_err(|e| e.to_string())?;
                        Ok(ToolOutput::Run {
                            exit_code: out.status.code(),
                            stdout: String::from_utf8_lossy(&out.stdout).into(),
                            stderr: String::from_utf8_lossy(&out.stderr).into(),
                            redactions: 0,
                            isolation: "none (test)".into(),
                            stopped: None,
                        })
                    }
                    _ => guestpass_tools::execute(target, &self.0)
                        .await
                        .map_err(|e| e.to_string()),
                }
            })
        }
    }

    /// Answers the request with `allow` and posts the diagnosis, keeping
    /// the evidence checks it was shown.
    struct Answers {
        allow: bool,
        checks: std::sync::Mutex<Vec<Check>>,
    }

    impl Reviewer for Answers {
        fn review<'a>(
            &'a self,
            _passages: &'a [Passage],
            checks: &'a [Check],
            _record: &'a guestpass_session::record::Record,
        ) -> BoxFuture<'a, Option<Review>> {
            *self.checks.lock().unwrap() = checks.to_vec();
            Box::pin(std::future::ready(Some(Review {
                decision: Decision::Post,
                removed: BTreeSet::new(),
            })))
        }

        fn approve<'a>(&'a self, _ask: &'a StepUpAsk) -> BoxFuture<'a, bool> {
            Box::pin(std::future::ready(self.allow))
        }
    }

    /// The whole demo session in process: the sample shared through the
    /// share screen's own path, the scripted bot through the real handshake
    /// with the demo's stand-in token, its one request allowed or declined,
    /// and the diagnosis it builds from what its calls returned.
    #[tokio::test]
    async fn the_demo_bot_diagnoses_the_sample_from_its_calls() {
        for allow in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let project = dir.path().join("sample");
            make_sample(&project).unwrap();
            let project = project.canonicalize().unwrap();
            let tools = guestpass_tools::RunContext {
                project_root: project.clone(),
                home: dir.path().to_path_buf(),
                isolation: guestpass_sandbox::Isolation::Seatbelt,
                launcher: guestpass_sandbox::Launcher {
                    program: "/nonexistent".into(),
                    prefix: Vec::new(),
                },
                env: Default::default(),
                max_output: guestpass_tools::DEFAULT_MAX_OUTPUT,
                host_grant: None,
                secrets: Default::default(),
                never: None,
            };
            let shown = Shown {
                reports: &[],
                workflow_lines: &[],
                releases: &[],
                setup: Err("not checked"),
                repo_facts: None,
                tools: &tools,
                secret_notes: &[],
                only_guestpass: true,
                demo: true,
                local: None,
            };
            let shared = share_screen(&project, shown, &terminal_input(), true)
                .await
                .unwrap();
            let key = Arc::new(DemoKey::new());
            let sharer = loopback(true).await.unwrap();
            let answers = Arc::new(Answers {
                allow,
                checks: Default::default(),
            });
            let daemon = Daemon::new(
                sharer.secret_key(),
                shared.manifest,
                Arc::new(DemoVerifier(key.clone())),
                Arc::new(Here(tools.clone())),
                answers.clone(),
                DaemonConfig {
                    approved: shared.approved,
                    pass_ttl: shared.pass_ttl,
                    claim_window: Duration::from_secs(60),
                    handshake_timeout: Duration::from_secs(10),
                },
            )
            .unwrap();
            daemon.take_requests(shared.step_ups.unwrap());
            let serving = sharer.clone();
            let outcome = tokio::spawn(async move {
                let conn = serving.accept().await.unwrap().await.unwrap();
                daemon.handle(conn).await
            });
            let mut addr = sharer.addr();
            while addr.ip_addrs().next().is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
                addr = sharer.addr();
            }
            let bot = loopback(false).await.unwrap();
            let session = claim_as_bot(&bot, addr, &DemoTokens(key), tenuo::SigningKey::generate())
                .await
                .unwrap();
            let found = investigate(&session, Duration::ZERO).await;
            let draft = diagnose(&found);
            let bundle = session.review(&draft).await.unwrap();
            session.finish().await;
            bundle.verify(sharer.id().as_bytes()).unwrap();
            let outcome = outcome.await.unwrap().unwrap();
            // Six calls and the request, then the read it allowed.
            assert_eq!(outcome.record.entries.len(), if allow { 8 } else { 7 });

            let checks = answers.checks.lock().unwrap().clone();
            assert!(checks.len() >= 6, "{checks:?}");
            assert!(checks.iter().all(|c| c.ok), "{checks:?}\n{draft}");
            assert!(draft.starts_with("**Outcome:** reproduced."), "{draft}");
            match allow {
                true => {
                    assert!(draft.contains("The installed buildkit is 2.8.1"), "{draft}");
                    assert!(draft.contains("**Confidence:** high"), "{draft}");
                }
                false => {
                    assert!(found.declined);
                    assert!(draft.contains("was not read"), "{draft}");
                    assert!(draft.contains("**Confidence:** medium"), "{draft}");
                }
            }
            sharer.close().await;
            bot.close().await;
        }
    }

    /// Fixed in place, the build passes, and the bot says so rather than
    /// repeating the stale-install story.
    #[test]
    fn a_passing_build_is_not_diagnosed() {
        let found = Findings {
            build: Build::Ran(Some(0), None),
            ..Findings::default()
        };
        let draft = diagnose(&found);
        assert!(draft.starts_with("**Outcome:** not reproduced."), "{draft}");
        assert!(!draft.contains("2.8.1"), "{draft}");
    }
}
