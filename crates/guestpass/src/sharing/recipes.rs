//! Built-in recipes: starting points that write an ordinary named preset.
//!
//! A recipe asks a few questions, writes the tool configuration it needs
//! under `~/.guestpass/`, and saves a preset that `guestpass expose
//! --preset NAME` runs. It adds no enforcement: what it writes is checked
//! by the same code that checks hand-written presets and upstream files.
use super::presets::{self, PresetSpec, RecipeRef};
use super::ssh;
use super::trust;
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

pub struct Recipe {
    pub id: &'static str,
    pub version: u32,
    pub title: &'static str,
    /// What the agent can do, in one sentence.
    pub does: &'static str,
    /// What it never can, in one line.
    pub never: &'static str,
    /// The `--set` keys, with what each asks.
    pub questions: &'static [(&'static str, &'static str)],
}

pub const RECIPES: [Recipe; 3] = [
    Recipe {
        id: "servers",
        version: 1,
        title: "My servers, by named commands",
        does: "Your agent can run the commands you name on your servers. Commands that change a server wait for your OK.",
        never: "No shell. Your SSH key stays on this machine. Every call is in the record.",
        questions: &[
            (
                "servers",
                "SSH hosts, comma-separated (Host aliases from ~/.ssh/config, hostnames or user@host)",
            ),
            (
                "commands",
                "commands to offer, comma-separated (default: status,processes,logs,service_status)",
            ),
            (
                "units.NAME / containers.NAME",
                "systemd units or Docker containers the commands may name, per server",
            ),
        ],
    },
    Recipe {
        id: "postgres-readonly",
        version: 1,
        title: "Staging database, read-only",
        does: "Your agent can look at the schema and run read-only queries you approve one at a time.",
        never: "No writes through this tool. Every query waits for your OK. The password stays on this machine.",
        questions: &[
            ("host", "database host"),
            ("port", "port (default 5432)"),
            ("database", "database name"),
            (
                "user",
                "a role made for reading (superusers and BYPASSRLS roles are refused)",
            ),
            (
                "password-file",
                "a file only you can read that holds the role's password",
            ),
        ],
    },
    Recipe {
        id: "k8s-readonly",
        version: 1,
        title: "Kubernetes, read-only, one deployment",
        does: "Your agent can see one deployment's status and events in one namespace.",
        never: "No Secrets, no exec, no changes. The cluster token stays on this machine.",
        questions: &[
            ("namespace", "namespace"),
            ("deployment", "deployment"),
            ("api-server", "API server URL (https://...)"),
            (
                "token-file",
                "file holding a read-only service-account token",
            ),
            ("ca-file", "cluster CA file (empty to use the system roots)"),
            ("logs", "offer bounded pod logs too? yes or no (default no)"),
        ],
    },
];

pub fn find(id: &str) -> Option<&'static Recipe> {
    RECIPES.iter().find(|r| r.id == id)
}

#[derive(Args)]
pub struct RecipeCmd {
    #[command(subcommand)]
    command: RecipeSubcommand,
}

#[derive(Subcommand)]
enum RecipeSubcommand {
    /// List the built-in recipes.
    List,
    /// Show what a recipe asks and what it offers.
    Show { id: String },
}

pub fn run(args: RecipeCmd) -> Result<()> {
    match args.command {
        RecipeSubcommand::List => {
            for recipe in &RECIPES {
                println!("{:<18} {}", recipe.id, recipe.title);
                println!("{:<18} {}", "", recipe.does);
            }
            println!("\nMake a preset from one: guestpass preset new NAME --from ID");
            Ok(())
        }
        RecipeSubcommand::Show { id } => {
            let recipe = find(&id).with_context(|| unknown(&id))?;
            println!(
                "{} (recipe {}, version {})",
                recipe.title, recipe.id, recipe.version
            );
            println!("Does:  {}", recipe.does);
            println!("Never: {}", recipe.never);
            println!("Asks:");
            for (key, question) in recipe.questions {
                println!("  {key}: {question}");
            }
            if recipe.id == "servers" {
                println!("Commands:");
                for command in ssh::Command::ALL {
                    println!(
                        "  {:<18} {}{}",
                        command.id(),
                        command.shown(),
                        if command.changes_server() {
                            "   (waits for your OK)"
                        } else {
                            ""
                        }
                    );
                }
            }
            Ok(())
        }
    }
}

fn unknown(id: &str) -> String {
    let ids: Vec<_> = RECIPES.iter().map(|r| r.id).collect();
    format!("no recipe \"{id}\"; the recipes are {}", ids.join(", "))
}

#[derive(Args)]
pub struct NewArgs {
    /// Name for the new preset.
    name: String,
    /// The recipe to start from.
    #[arg(long)]
    from: String,
    /// Answer a question ahead, as KEY=VALUE. Repeatable.
    #[arg(long = "set", value_name = "KEY=VALUE")]
    set: Vec<String>,
    /// Save without asking for confirmation. Needed without a terminal.
    #[arg(long)]
    yes: bool,
    /// Replace a preset, and its files, that already have this name.
    #[arg(long)]
    replace: bool,
}

type Ask<'a> = Box<dyn FnMut(&str) -> Result<String> + 'a>;

/// Answers from `--set`, then from the terminal when there is one.
struct Answers<'a> {
    set: BTreeMap<String, String>,
    ask: Option<Ask<'a>>,
}

impl Answers<'_> {
    fn get(&mut self, key: &str, question: &str, default: Option<&str>) -> Result<String> {
        if let Some(value) = self.set.remove(key) {
            return Ok(value.trim().to_string());
        }
        if let Some(ask) = self.ask.as_mut() {
            let prompt = match default {
                Some(d) if !d.is_empty() => format!("{question} [{d}]: "),
                _ => format!("{question}: "),
            };
            let answer = ask(&prompt)?;
            let answer = answer.trim();
            if !answer.is_empty() {
                return Ok(answer.to_string());
            }
        }
        match default {
            Some(d) => Ok(d.to_string()),
            None => bail!("missing an answer: add --set {key}=VALUE"),
        }
    }

    fn finish(self) -> Result<()> {
        ensure!(
            self.set.is_empty(),
            "this recipe does not ask: {}",
            self.set.keys().cloned().collect::<Vec<_>>().join(", ")
        );
        Ok(())
    }
}

fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// What a recipe produces before anything is written.
pub(super) struct Plan {
    /// Files under `~/.guestpass/`, as (folder, content).
    files: Vec<(&'static str, Value)>,
    /// The upstreams file's `mcpServers`, with `CONFIG:folder` standing for
    /// the path of the file written to that folder.
    servers: Value,
    /// Lines for the review screen.
    review: Vec<String>,
    /// Whether some tool waits for the owner at each call.
    asks: bool,
}

/// Where the owner answers calls that wait.
enum Approve {
    Telegram,
    Terminal(PathBuf),
}

fn approval(home: &Path, name: &str, answers: &mut Answers) -> Result<Approve> {
    let linked = super::telegram::load(home)?.is_some();
    let choice = answers.get(
        "approve",
        "Where do you approve calls that wait: telegram or terminal",
        Some(if linked { "telegram" } else { "terminal" }),
    )?;
    match choice.to_ascii_lowercase().as_str() {
        "telegram" => {
            ensure!(
                linked,
                "Telegram is not linked yet: make a bot with @BotFather, then run `guestpass telegram link --token-file FILE`"
            );
            Ok(Approve::Telegram)
        }
        "terminal" => Ok(Approve::Terminal(
            trust::store_dir(home)?
                .join("control")
                .join(format!("{name}.json")),
        )),
        other => bail!("approve takes telegram or terminal, not \"{other}\""),
    }
}

pub fn new_preset(home: &Path, cwd: &Path, args: NewArgs) -> Result<()> {
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    ensure!(
        interactive || args.yes,
        "without a terminal, answer with --set and add --yes to save"
    );
    let ask: Option<Ask> = interactive.then(|| {
        Box::new(|prompt: &str| -> Result<String> {
            eprint!("{prompt}");
            std::io::stderr().flush()?;
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            Ok(line)
        }) as Ask
    });
    let confirm = !args.yes;
    let label = make(home, cwd, &args, ask, |review| {
        eprintln!();
        for line in review {
            eprintln!("{line}");
        }
        if !confirm {
            return Ok(true);
        }
        eprint!("\nSave this preset? [Y/n] ");
        std::io::stderr().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(!line.trim().eq_ignore_ascii_case("n") && !line.trim().eq_ignore_ascii_case("no"))
    })?;
    match label {
        Some(label) => {
            let name = label.trim_start_matches('@');
            eprintln!("\nSaved preset {label}. Start it with: guestpass expose --preset {name}");
        }
        None => eprintln!("Nothing saved."),
    }
    Ok(())
}

/// Builds, reviews and saves. Returns the preset's label, or `None` when
/// the review was declined.
fn make(
    home: &Path,
    cwd: &Path,
    args: &NewArgs,
    ask: Option<Ask>,
    review: impl FnOnce(&[String]) -> Result<bool>,
) -> Result<Option<String>> {
    let recipe = find(&args.from).with_context(|| unknown(&args.from))?;
    ensure!(
        args.replace || !presets::named_exists(home, &args.name)?,
        "a preset named \"{}\" exists; choose another name or add --replace",
        args.name
    );
    let mut set = BTreeMap::new();
    for pair in &args.set {
        let (key, value) = pair
            .split_once('=')
            .with_context(|| format!("--set takes KEY=VALUE, not \"{pair}\""))?;
        ensure!(
            set.insert(key.trim().to_string(), value.to_string())
                .is_none(),
            "--set {key} is given twice"
        );
    }
    let mut answers = Answers { set, ask };
    let mut plan = match recipe.id {
        "servers" => servers(home, &mut answers)?,
        "postgres-readonly" => postgres(&mut answers)?,
        "k8s-readonly" => kubernetes(&mut answers)?,
        _ => bail!(unknown(recipe.id)),
    };
    let approve = match plan.asks {
        true => Some(approval(home, &args.name, &mut answers)?),
        false => None,
    };
    answers.finish()?;
    match &approve {
        Some(Approve::Telegram) => {
            plan.review.push("Calls that wait for your OK go to your Telegram bot.".into());
        }
        Some(Approve::Terminal(path)) => plan.review.push(format!(
            "Calls that wait for your OK are answered with `guestpass owner --control-file {}` (status, then approve-call or deny-call).",
            path.display()
        )),
        None => {}
    }

    let mut lines = vec![
        format!("{} (recipe {})", recipe.title, recipe.id),
        format!("Does:  {}", recipe.does),
        format!("Never: {}", recipe.never),
        String::new(),
    ];
    lines.extend(plan.review.iter().cloned());
    if !review(&lines)? {
        return Ok(None);
    }

    let base = trust::store_dir(home)?;
    let mut servers = plan.servers.to_string();
    for (folder, content) in &plan.files {
        let path = write_private(&base, folder, &args.name, content, args.replace)?;
        let path = serde_json::to_string(&path.to_string_lossy())?;
        servers = servers.replace(&format!("\"CONFIG:{folder}\""), &path);
    }
    let servers: Value = serde_json::from_str(&servers)?;
    let upstreams = write_private(
        &base,
        "upstreams",
        &args.name,
        &json!({ "mcpServers": servers }),
        args.replace,
    )?;
    let telegram = matches!(approve, Some(Approve::Telegram));
    let control_file = match approve {
        Some(Approve::Terminal(path)) => {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(dir) = path.parent()
                && std::fs::symlink_metadata(dir).is_err()
            {
                std::fs::DirBuilder::new().mode(0o700).create(dir)?;
            }
            Some(path)
        }
        _ => None,
    };
    let spec = PresetSpec {
        project_path: Some(cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf())),
        no_auto: true,
        upstreams: Some(upstreams),
        telegram,
        control_file,
        from: Some(RecipeRef {
            recipe: recipe.id.into(),
            version: recipe.version,
        }),
        ..Default::default()
    };
    Ok(Some(presets::save_preset(
        home,
        cwd,
        Some(&args.name),
        spec,
    )?))
}

/// Writes `~/.guestpass/FOLDER/NAME.json`, readable only by its owner.
fn write_private(
    base: &Path,
    folder: &str,
    name: &str,
    content: &Value,
    replace: bool,
) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = base.join(folder);
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => ensure!(
            meta.is_dir(),
            "{} must be a folder, not a link",
            dir.display()
        ),
        Err(_) => std::fs::DirBuilder::new().mode(0o700).create(&dir)?,
    }
    let path = dir.join(format!("{name}.json"));
    ensure!(
        replace || std::fs::symlink_metadata(&path).is_err(),
        "{} exists; add --replace to overwrite it",
        path.display()
    );
    let tmp = dir.join(format!(
        ".{name}.{}.tmp",
        guestpass_session::room::random_id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let mut text = serde_json::to_string_pretty(content)?;
    text.push('\n');
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// The command upstream servers start: `guestpass` when it is on PATH, so
/// an upgrade keeps working, else this program.
fn program() -> String {
    let on_path = std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| dir.join("guestpass").is_file())
    });
    if on_path {
        return "guestpass".into();
    }
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "guestpass".into())
}

/// `Host` aliases in `~/.ssh/config` that name one machine (no patterns).
fn ssh_aliases(home: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(home.join(".ssh").join("config")) else {
        return vec![];
    };
    let mut aliases = vec![];
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next().is_some_and(|w| w.eq_ignore_ascii_case("host")) {
            for alias in words {
                if ssh::host_ok(alias) && !aliases.iter().any(|a| a == alias) {
                    aliases.push(alias.to_string());
                }
            }
        }
    }
    aliases
}

/// A server's short name for tool names: `deploy@web1.example.com` gives `web1`.
fn short_name(host: &str, taken: &BTreeMap<String, ssh::Server>) -> String {
    let after_user = host.rsplit('@').next().unwrap_or(host);
    let first = after_user.split(['.', ':']).next().unwrap_or(after_user);
    let mut name: String = first
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(28)
        .collect();
    name = name.trim_matches('-').to_string();
    if name.is_empty() {
        name = "server".into();
    }
    let mut candidate = name.clone();
    let mut n = 2;
    while taken.contains_key(&candidate) {
        candidate = format!("{name}-{n}");
        n += 1;
    }
    candidate
}

fn servers(home: &Path, answers: &mut Answers) -> Result<Plan> {
    let aliases = ssh_aliases(home);
    let question = if aliases.is_empty() {
        "SSH hosts, comma-separated".to_string()
    } else {
        format!(
            "SSH hosts, comma-separated (from ~/.ssh/config: {})",
            aliases.join(", ")
        )
    };
    let hosts = list(&answers.get("servers", &question, None)?);
    ensure!(!hosts.is_empty(), "name at least one SSH host");
    ensure!(
        hosts.len() <= ssh::MAX_SERVERS,
        "at most {} servers",
        ssh::MAX_SERVERS
    );
    let ids: Vec<_> = ssh::Command::ALL.iter().map(|c| c.id()).collect();
    let chosen = answers.get(
        "commands",
        &format!("Commands to offer ({})", ids.join(", ")),
        Some("status,processes,logs,service_status"),
    )?;
    let mut commands = vec![];
    for id in list(&chosen) {
        let command = ssh::Command::parse(&id)
            .with_context(|| format!("no command \"{id}\"; the commands are {}", ids.join(", ")))?;
        if !commands.contains(&command) {
            commands.push(command);
        }
    }
    ensure!(!commands.is_empty(), "choose at least one command");

    let mut config = ssh::Config {
        servers: BTreeMap::new(),
    };
    for host in hosts {
        ensure!(
            ssh::host_ok(&host),
            "\"{host}\" is not an SSH alias, hostname or user@host"
        );
        let name = short_name(&host, &config.servers);
        let mut server = ssh::Server {
            host: host.clone(),
            commands: commands.clone(),
            units: vec![],
            containers: vec![],
        };
        if commands.iter().any(|c| c.needs_units()) {
            server.units = list(&answers.get(
                &format!("units.{name}"),
                &format!("systemd units on {host} the agent may name, comma-separated"),
                None,
            )?);
        }
        if commands.iter().any(|c| c.needs_containers()) {
            server.containers = list(&answers.get(
                &format!("containers.{name}"),
                &format!("Docker containers on {host} the agent may name, comma-separated"),
                None,
            )?);
        }
        config.servers.insert(name, server);
    }
    config.validate()?;

    let mut review = vec!["The agent gets these tools:".to_string()];
    for (name, server) in &config.servers {
        for command in &server.commands {
            let mut line = format!(
                "  {:<28} {}",
                ssh::tool_name(name, *command),
                command.shown()
            );
            if command.needs_units() {
                line.push_str(&format!("  (UNIT: {})", server.units.join(", ")));
            }
            if command.needs_containers() {
                line.push_str(&format!("  (CONTAINER: {})", server.containers.join(", ")));
            }
            if command.changes_server() {
                line.push_str("  waits for your OK");
            }
            review.push(line);
        }
    }
    review.push(String::new());
    review.push(
        "Each runs with your own ssh client and ~/.ssh/config, with agent and port forwarding off and only hosts already in known_hosts.".into(),
    );
    if commands
        .iter()
        .any(|c| matches!(c, ssh::Command::Restart | ssh::Command::Reboot))
    {
        review.push(
            "restart and reboot use `sudo -n`: they work only where the server's sudoers allows that command without a password.".into(),
        );
    }
    Ok(Plan {
        servers: json!({"servers": {
            "command": program(),
            "args": ["ssh-tools", "--config", "CONFIG:servers"],
            "ask": config.changing_tools(),
        }}),
        asks: !config.changing_tools().is_empty(),
        files: vec![("servers", serde_json::to_value(&config)?)],
        review,
    })
}

/// A file that exists and only its owner can read.
fn private_file(path: &str, what: &str) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let path = PathBuf::from(path);
    let path = path
        .canonicalize()
        .with_context(|| format!("{what} {} does not exist", path.display()))?;
    let meta = std::fs::metadata(&path)?;
    ensure!(
        meta.is_file() && meta.mode() & 0o077 == 0,
        "{what} {} must be a file only you can read (chmod 600)",
        path.display()
    );
    Ok(path)
}

fn plain(value: &str, what: &str) -> Result<String> {
    ensure!(
        !value.is_empty()
            && value.len() <= 255
            && !value.starts_with('-')
            && !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "{what} must be 1..255 characters, without spaces, and not start with '-'"
    );
    Ok(value.to_string())
}

fn postgres(answers: &mut Answers) -> Result<Plan> {
    let host = plain(&answers.get("host", "Database host", None)?, "host")?;
    let port: u16 = answers
        .get("port", "Port", Some("5432"))?
        .parse()
        .context("port must be a number")?;
    let database = plain(&answers.get("database", "Database", None)?, "database")?;
    let user = plain(
        &answers.get("user", "Role made for reading (not a superuser)", None)?,
        "role",
    )?;
    let password = private_file(
        &answers.get(
            "password-file",
            "File only you can read, holding the role's password",
            None,
        )?,
        "password file",
    )?;
    let review = vec![
        "The agent gets these tools:".to_string(),
        format!("  postgres_schema              columns of the tables {user} can see in {database}"),
        "  postgres_query               one read-only query, bounded rows and time  waits for your OK".into(),
        String::new(),
        format!("Connects to {host}:{port} as {user}; what the role can read is set by its grants. See docs/postgres-support.md for a reader role."),
    ];
    Ok(Plan {
        servers: json!({"postgres": {
            "command": program(),
            "args": [
                "postgres-tools",
                "--host", host,
                "--port", port.to_string(),
                "--database", database,
                "--user", user,
                "--password-file", password.to_string_lossy(),
            ],
            "ask": ["postgres_query"],
        }}),
        files: vec![],
        review,
        asks: true,
    })
}

fn kubernetes(answers: &mut Answers) -> Result<Plan> {
    let namespace = answers.get("namespace", "Namespace", None)?;
    super::kubernetes::name(&namespace)?;
    let deployment = answers.get("deployment", "Deployment", None)?;
    super::kubernetes::name(&deployment)?;
    let api = answers.get("api-server", "API server URL", None)?;
    let url = reqwest::Url::parse(&api).context("the API server must be a URL")?;
    ensure!(url.scheme() == "https", "the API server must use https");
    let token = private_file(
        &answers.get(
            "token-file",
            "File holding a read-only service-account token",
            None,
        )?,
        "token file",
    )?;
    let ca = answers.get(
        "ca-file",
        "Cluster CA file (empty to use the system roots)",
        Some(""),
    )?;
    let logs = match answers
        .get("logs", "Offer bounded pod logs too? (yes/no)", Some("no"))?
        .to_ascii_lowercase()
        .as_str()
    {
        "yes" | "y" => true,
        "no" | "n" => false,
        other => bail!("logs takes yes or no, not \"{other}\""),
    };
    let mut args = vec![
        "k8s-tools".to_string(),
        "--namespace".into(),
        namespace.clone(),
        "--deployment".into(),
        deployment.clone(),
        "--api-server".into(),
        api,
        "--token-file".into(),
        token.to_string_lossy().into_owned(),
    ];
    if !ca.is_empty() {
        let ca = PathBuf::from(&ca)
            .canonicalize()
            .with_context(|| format!("CA file {ca} does not exist"))?;
        args.push("--ca-file".into());
        args.push(ca.to_string_lossy().into_owned());
    }
    let mut tools = vec!["k8s_list", "k8s_get", "k8s_events"];
    if logs {
        args.push("--allow-logs".into());
        tools.push("k8s_pod_logs");
    }
    let review = vec![
        "The agent gets these tools:".to_string(),
        format!("  {}", tools.join(", ")),
        String::new(),
        format!(
            "Deployment {deployment} in namespace {namespace}; what the token can read is set by its RBAC role."
        ),
    ];
    Ok(Plan {
        servers: json!({"k8s": {"command": program(), "args": args, "tools": tools}}),
        files: vec![],
        review,
        asks: false,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn args(name: &str, from: &str, set: &[&str]) -> NewArgs {
        NewArgs {
            name: name.into(),
            from: from.into(),
            set: set.iter().map(|s| s.to_string()).collect(),
            yes: true,
            replace: false,
        }
    }

    fn home() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        (dir, home, cwd)
    }

    #[test]
    fn servers_recipe_writes_tools_that_ask_before_changes() {
        let (_dir, home, cwd) = home();
        let a = args(
            "ops",
            "servers",
            &[
                "servers=deploy@web1.example.com, db",
                "commands=status,logs,restart",
                "units.web1=api.service",
                "units.db=postgresql",
                "approve=terminal",
            ],
        );
        let mut reviewed = vec![];
        let label = make(&home, &cwd, &a, None, |lines| {
            reviewed = lines.to_vec();
            Ok(true)
        })
        .unwrap();
        assert_eq!(label.as_deref(), Some("@ops"));
        assert!(
            reviewed
                .iter()
                .any(|l| l.contains("web1_restart") && l.contains("waits for your OK"))
        );

        let config = ssh::Config::load(&home.join(".guestpass/servers/ops.json")).unwrap();
        assert_eq!(config.servers["web1"].host, "deploy@web1.example.com");
        assert_eq!(config.servers["db"].units, ["postgresql"]);

        let upstreams: Value = serde_json::from_slice(
            &std::fs::read(home.join(".guestpass/upstreams/ops.json")).unwrap(),
        )
        .unwrap();
        let entry = &upstreams["mcpServers"]["servers"];
        assert_eq!(entry["args"][0], "ssh-tools");
        assert!(
            entry["args"][2]
                .as_str()
                .unwrap()
                .ends_with("servers/ops.json")
        );
        assert_eq!(entry["ask"], json!(["db_restart", "web1_restart"]));

        let (_, spec) = presets::load_preset(&home, &cwd, Some("ops")).unwrap();
        assert!(spec.no_auto);
        assert!(spec.control_file.unwrap().ends_with("control/ops.json"));
        assert!(!spec.telegram);
        assert_eq!(spec.from.unwrap().recipe, "servers");

        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(home.join(".guestpass/upstreams/ops.json"))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        // Same name again needs --replace.
        assert!(make(&home, &cwd, &a, None, |_| Ok(true)).is_err());
    }

    #[test]
    fn servers_recipe_refuses_unsafe_or_missing_answers() {
        let (_dir, home, cwd) = home();
        for set in [
            &["servers=web1", "commands=shell"][..],
            &["servers=web1;id", "commands=status"],
            &["servers=web1", "commands=logs", "units.web1=api;reboot"],
            &["servers=web1", "commands=logs"],
            &["servers=web1", "commands=status", "extra=1"],
            &[
                "servers=web1",
                "commands=restart",
                "units.web1=api",
                "approve=telegram",
            ],
            &[
                "servers=web1",
                "commands=restart",
                "units.web1=api",
                "approve=phone",
            ],
            &["servers=web1", "commands=status", "approve=terminal"],
        ] {
            let a = args("bad", "servers", set);
            assert!(
                make(&home, &cwd, &a, None, |_| Ok(true)).is_err(),
                "{set:?}"
            );
        }
        assert!(!home.join(".guestpass/upstreams/bad.json").exists());
    }

    #[test]
    fn declining_the_review_writes_nothing() {
        let (_dir, home, cwd) = home();
        let a = args("ops", "servers", &["servers=web1", "commands=status"]);
        assert_eq!(make(&home, &cwd, &a, None, |_| Ok(false)).unwrap(), None);
        assert!(!home.join(".guestpass/servers/ops.json").exists());
        assert!(!presets::named_exists(&home, "ops").unwrap());
    }

    #[test]
    fn questions_come_from_the_terminal_when_not_set() {
        let (_dir, home, cwd) = home();
        let mut asked = vec![];
        let ask: Ask = Box::new(|prompt: &str| {
            asked.push(prompt.to_string());
            Ok(if prompt.starts_with("SSH hosts") {
                "web1\n".into()
            } else {
                "\n".into()
            })
        });
        let a = args("ops", "servers", &[]);
        let label = make(&home, &cwd, &a, Some(ask), |_| Ok(true));
        // The default commands include logs, which needs units: an empty
        // answer has no default, so the recipe stops and writes nothing.
        assert!(label.is_err());
        drop(label);
        assert!(!home.join(".guestpass/servers/ops.json").exists());
    }

    #[test]
    fn postgres_recipe_needs_a_private_password_file() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home, cwd) = home();
        let password = dir.path().join("pw");
        std::fs::write(&password, "secret\n").unwrap();
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o644)).unwrap();
        let file = format!("password-file={}", password.display());
        let set = [
            "approve=terminal",
            "host=db.internal",
            "database=app",
            "user=reader",
            file.as_str(),
        ];
        assert!(
            make(
                &home,
                &cwd,
                &args("db", "postgres-readonly", &set),
                None,
                |_| Ok(true)
            )
            .is_err()
        );
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
        make(
            &home,
            &cwd,
            &args("db", "postgres-readonly", &set),
            None,
            |_| Ok(true),
        )
        .unwrap();
        let upstreams: Value = serde_json::from_slice(
            &std::fs::read(home.join(".guestpass/upstreams/db.json")).unwrap(),
        )
        .unwrap();
        let entry = &upstreams["mcpServers"]["postgres"];
        assert_eq!(entry["ask"], json!(["postgres_query"]));
        assert_eq!(entry["args"][2], "db.internal");
        assert!(!upstreams.to_string().contains("secret"));
    }

    #[test]
    fn kubernetes_recipe_checks_names_and_scheme() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home, cwd) = home();
        let token = dir.path().join("token");
        std::fs::write(&token, "t").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let file = format!("token-file={}", token.display());
        let good = [
            "namespace=staging",
            "deployment=api",
            "api-server=https://k8s.example.com:6443",
            file.as_str(),
            "logs=yes",
        ];
        make(&home, &cwd, &args("k", "k8s-readonly", &good), None, |_| {
            Ok(true)
        })
        .unwrap();
        let upstreams: Value = serde_json::from_slice(
            &std::fs::read(home.join(".guestpass/upstreams/k.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            upstreams["mcpServers"]["k8s"]["tools"],
            json!(["k8s_list", "k8s_get", "k8s_events", "k8s_pod_logs"])
        );
        let mut http = good;
        http[2] = "api-server=http://k8s.example.com";
        assert!(
            make(
                &home,
                &cwd,
                &args("k2", "k8s-readonly", &http),
                None,
                |_| Ok(true)
            )
            .is_err()
        );
        let mut bad_ns = good;
        bad_ns[0] = "namespace=Staging;x";
        assert!(
            make(
                &home,
                &cwd,
                &args("k3", "k8s-readonly", &bad_ns),
                None,
                |_| Ok(true)
            )
            .is_err()
        );
    }

    #[test]
    fn short_names_fit_tool_names() {
        let taken = BTreeMap::new();
        assert_eq!(short_name("deploy@web1.example.com", &taken), "web1");
        assert_eq!(short_name("10.0.0.5", &taken), "10");
        assert_eq!(short_name("My_Box", &taken), "my-box");
        let mut taken = BTreeMap::new();
        taken.insert(
            "web1".into(),
            ssh::Server {
                host: "web1".into(),
                commands: vec![ssh::Command::Status],
                units: vec![],
                containers: vec![],
            },
        );
        assert_eq!(short_name("web1.other.com", &taken), "web1-2");
        assert!(ssh::server_name_ok(&short_name("web1.other.com", &taken)));
    }

    #[test]
    fn aliases_skip_patterns() {
        let (_dir, home, _) = home();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(
            home.join(".ssh/config"),
            "Host web1 web2\n  HostName 10.0.0.1\nHost *.internal\nhost db\nMatch all\n",
        )
        .unwrap();
        assert_eq!(ssh_aliases(&home), ["web1", "web2", "db"]);
    }
}
