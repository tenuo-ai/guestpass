//! Built-in recipes: starting points that write an ordinary named preset.
//!
//! A recipe asks a few questions and saves a preset that `guestpass expose
//! --preset NAME` runs. It adds no enforcement: what it writes is checked
//! by the same code that checks a hand-written preset.
use super::presets::{self, PresetSpec, RecipeRef};
use super::servers::{self, ServerCommand};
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
        title: "Check and fix my servers",
        does: "Your agent can read logs and status on your servers and restart what you list. Restarts wait for your OK.",
        never: "No shell. Your SSH key stays on this machine. Every call is in the record.",
        questions: &[
            (
                "servers",
                "SSH hosts, comma-separated (Host names from ~/.ssh/config, or host names)",
            ),
            (
                "commands",
                "commands to offer, comma-separated (default: status,processes,logs,service_status)",
            ),
            (
                "units.HOST / containers.HOST",
                "systemd units or Docker containers the commands may name, per server (asked with what is running there)",
            ),
            (
                "approve",
                "where calls that wait are answered: telegram or terminal (default: Telegram when linked)",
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
            ("ca-file", "cluster CA file (PEM)"),
            ("logs", "offer bounded pod logs too? yes or no (default no)"),
        ],
    },
];

/// What a command may name on a server.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Names {
    None,
    Units,
    Containers,
}

/// One command the `servers` recipe offers.
struct Offer {
    id: &'static str,
    /// The words run on the server. `{unit}`, `{container}` and `{lines}`
    /// become bounded parameters.
    runs: &'static [&'static str],
    names: Names,
    sudo: bool,
    ask: bool,
}

const OFFERS: &[Offer] = &[
    Offer {
        id: "status",
        runs: &["sh", "-c", "uptime; df -h; free -m"],
        names: Names::None,
        sudo: false,
        ask: false,
    },
    Offer {
        id: "processes",
        runs: &["sh", "-c", "ps aux --sort=-%cpu | head -n 51"],
        names: Names::None,
        sudo: false,
        ask: false,
    },
    Offer {
        id: "logs",
        runs: &["journalctl", "-u", "{unit}", "-n", "{lines}", "--no-pager"],
        names: Names::Units,
        sudo: false,
        ask: false,
    },
    Offer {
        id: "service_status",
        runs: &["systemctl", "status", "{unit}", "--no-pager"],
        names: Names::Units,
        sudo: false,
        ask: false,
    },
    Offer {
        id: "container_logs",
        runs: &["docker", "logs", "--tail", "{lines}", "{container}"],
        names: Names::Containers,
        sudo: false,
        ask: false,
    },
    Offer {
        id: "restart",
        runs: &["systemctl", "restart", "{unit}"],
        names: Names::Units,
        sudo: true,
        ask: true,
    },
    Offer {
        id: "container_restart",
        runs: &["docker", "restart", "{container}"],
        names: Names::Containers,
        sudo: false,
        ask: true,
    },
    Offer {
        id: "reboot",
        runs: &["systemctl", "reboot"],
        names: Names::None,
        sudo: true,
        ask: true,
    },
];

const DEFAULT_COMMANDS: &str = "status,processes,logs,service_status";
const MAX_SERVERS: usize = 16;
const MAX_NAMES: usize = 32;

impl Offer {
    fn shown(&self) -> String {
        let words = self
            .runs
            .iter()
            .map(|w| match w.contains([' ', ';', '|']) {
                true => format!("'{w}'"),
                false => w.to_string(),
            })
            .collect::<Vec<_>>()
            .join(" ");
        if self.sudo {
            format!("sudo -n {words}")
        } else {
            words
        }
    }

    /// The command with its parameters bounded to `names`.
    fn command(&self, names: &[String]) -> Vec<String> {
        self.runs
            .iter()
            .map(|word| match *word {
                "{unit}" => format!("{{unit:enum:{}}}", names.join(",")),
                "{container}" => format!("{{container:enum:{}}}", names.join(",")),
                "{lines}" => "{lines:int:1..2000}".into(),
                other => other.into(),
            })
            .collect()
    }
}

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
                for offer in OFFERS {
                    println!(
                        "  {:<18} {}{}",
                        offer.id,
                        offer.shown(),
                        if offer.ask {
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
    /// Replace a preset that already has this name.
    #[arg(long)]
    replace: bool,
    /// The active kubectl context's cluster, read when the recipe starts.
    #[arg(skip)]
    kube: Option<KubeCluster>,
}

/// The cluster of the active kubectl context, read from the kubeconfig
/// without contacting the cluster.
#[derive(Clone, Debug, Default)]
pub struct KubeCluster {
    context: String,
    server: String,
    namespace: Option<String>,
    ca: Option<KubeCa>,
}

#[derive(Clone, Debug)]
enum KubeCa {
    File(PathBuf),
    Pem(Vec<u8>),
}

/// Reads the active context as kubectl would: the files in `KUBECONFIG`, the
/// first to set a value winning, else `~/.kube/config`.
fn active_cluster(home: &Path) -> Option<KubeCluster> {
    let paths: Vec<PathBuf> = match std::env::var_os("KUBECONFIG").filter(|v| !v.is_empty()) {
        Some(list) => std::env::split_paths(&list).collect(),
        None => vec![home.join(".kube/config")],
    };
    cluster_from(paths)
}

fn cluster_from(paths: Vec<PathBuf>) -> Option<KubeCluster> {
    use serde_yaml::Value as Yaml;
    let docs: Vec<(PathBuf, Yaml)> = paths
        .into_iter()
        .filter_map(|path| {
            let meta = std::fs::metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
                return None;
            }
            let doc = serde_yaml::from_slice(&std::fs::read(&path).ok()?).ok()?;
            Some((path, doc))
        })
        .collect();
    fn text(v: Option<&serde_yaml::Value>) -> Option<&str> {
        v.and_then(serde_yaml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
    let context = docs
        .iter()
        .find_map(|(_, d)| text(d.get("current-context")))?
        .to_string();
    let named = |list: &str, name: &str| {
        docs.iter().find_map(|(path, d)| {
            d.get(list)?
                .as_sequence()?
                .iter()
                .find(|e| text(e.get("name")) == Some(name))
                .map(|e| (path.clone(), e.clone()))
        })
    };
    let (_, ctx) = named("contexts", &context)?;
    let ctx = ctx.get("context")?;
    let namespace = text(ctx.get("namespace")).map(String::from);
    let (file, cluster) = named("clusters", text(ctx.get("cluster"))?)?;
    let cluster = cluster.get("cluster")?;
    let server = text(cluster.get("server"))?.to_string();
    let ca = if let Some(data) = text(cluster.get("certificate-authority-data")) {
        data_encoding::BASE64
            .decode(data.as_bytes())
            .ok()
            .map(KubeCa::Pem)
    } else {
        text(cluster.get("certificate-authority")).map(|path| {
            let path = PathBuf::from(path);
            KubeCa::File(match (path.is_relative(), file.parent()) {
                (true, Some(dir)) => dir.join(path),
                _ => path,
            })
        })
    };
    Some(KubeCluster {
        context,
        server,
        namespace,
        ca,
    })
}

type Ask<'a> = Box<dyn FnMut(&str) -> Result<String> + 'a>;
/// Runs one fixed command on a server for the owner: (host, key, words).
type Look<'a> = Box<dyn FnMut(&str, &str, &[&str]) -> Result<String> + 'a>;

/// Answers from `--set`, then from the terminal when there is one.
struct Answers<'a> {
    set: BTreeMap<String, String>,
    ask: Option<Ask<'a>>,
    /// Looks at what runs on a server, when there is a terminal to show it.
    look: Option<Look<'a>>,
}

impl Answers<'_> {
    fn given(&mut self, key: &str) -> Option<String> {
        self.set.remove(key).map(|v| v.trim().to_string())
    }

    fn get(&mut self, key: &str, question: &str, default: Option<&str>) -> Result<String> {
        if let Some(value) = self.given(key) {
            return Ok(value);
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
    servers: Vec<ServerCommand>,
    /// For a recipe over tool servers: the upstreams file's `mcpServers`.
    upstreams: Option<Value>,
    /// Lines for the review screen.
    review: Vec<String>,
    /// Whether some tool waits for the owner at each call.
    asks: bool,
    /// Files written, private, once the review is accepted.
    files: Vec<(PathBuf, Vec<u8>)>,
}

/// Where the owner answers calls that wait.
enum Approve {
    Telegram,
    Terminal(PathBuf),
}

/// Telegram when it is linked, else the terminal; `approve` says otherwise.
fn approval(home: &Path, name: &str, answers: &mut Answers) -> Result<Approve> {
    let linked = super::telegram::load(home)?.is_some();
    let choice = answers
        .given("approve")
        .unwrap_or_else(|| if linked { "telegram" } else { "terminal" }.into());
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
    let look: Option<Look> = interactive.then(|| {
        Box::new(|host: &str, key: &str, words: &[&str]| servers::look(host, key, words)) as Look
    });
    let confirm = !args.yes;
    let mut args = args;
    if args.from == "k8s-readonly" {
        args.kube = active_cluster(home);
    }
    let label = make(home, cwd, &args, ask, look, |review| {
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
            // A preset says what is shared, not who may ask: that is said
            // when it starts.
            eprintln!(
                "\nSaved preset {label}. Start it for an agent on a box you paired with `guestpass pair`:\n  guestpass expose --preset {name} --listen\nOr for an agent on this machine:\n  guestpass expose --preset {name} --admit \"$(guestpass identity 2>/dev/null)\"\nthen, in another terminal, the connect line it prints, with --identity ~/.guestpass/ci.key --claude if the line has no --identity."
            );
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
    look: Option<Look>,
    review: impl FnOnce(&[String]) -> Result<bool>,
) -> Result<Option<String>> {
    let recipe = find(&args.from).with_context(|| unknown(&args.from))?;
    // The name is checked whether or not it may replace a preset: it also
    // names the files a recipe writes.
    let exists = presets::named_exists(home, &args.name)?;
    ensure!(
        args.replace || !exists,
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
    let mut answers = Answers { set, ask, look };
    let mut plan = match recipe.id {
        "servers" => servers_plan(home, &mut answers)?,
        "postgres-readonly" => postgres(&mut answers)?,
        "k8s-readonly" => kubernetes(home, args, &mut answers)?,
        _ => bail!(unknown(recipe.id)),
    };
    let approve = match plan.asks {
        true => Some(approval(home, &args.name, &mut answers)?),
        false => {
            answers.given("approve");
            None
        }
    };
    answers.finish()?;
    match &approve {
        Some(Approve::Telegram) => {
            plan.review
                .push("Calls that wait for your OK go to your Telegram bot.".into());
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

    for (path, data) in &plan.files {
        if let Some(dir) = path.parent() {
            super::audit::ensure_private_dir(dir)?;
        }
        super::tap::write_private_atomic(path, data)?;
    }

    // A file of its own for each preset made: replacing or removing a
    // preset never touches another's, and its name is the preset's as
    // saved.
    let name = args.name.trim();
    let upstreams = match &plan.upstreams {
        Some(servers) => Some(write_private(
            &trust::store_dir(home)?,
            "upstreams",
            &format!("{name}-{}", &guestpass_session::room::random_id()[..8]),
            &json!({ "mcpServers": servers }),
            false,
        )?),
        None => None,
    };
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
        servers: plan.servers,
        upstreams,
        telegram,
        control_file,
        from: Some(RecipeRef {
            recipe: recipe.id.into(),
            version: recipe.version,
        }),
        ..Default::default()
    };
    let written = spec.upstreams.clone();
    match presets::save_preset_as(home, cwd, Some(name), spec, args.replace) {
        Ok(label) => Ok(Some(label)),
        // Not saved: the file made for it goes, so nothing is left behind.
        Err(error) => {
            if let Some(path) = written {
                let _ = std::fs::remove_file(path);
            }
            Err(error)
        }
    }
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
    ensure!(
        !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\']),
        "\"{name}\" cannot name a file"
    );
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
    if replace {
        std::fs::rename(&tmp, &path)?;
    } else {
        // A link fails if the name is taken, even by a file written a
        // moment ago by another command: nothing is overwritten.
        let linked = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                bail!("{} exists; add --replace to overwrite it", path.display())
            }
            other => other?,
        }
    }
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

/// `Host` names in `~/.ssh/config` that name one machine (no patterns).
fn ssh_aliases(home: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(home.join(".ssh").join("config")) else {
        return vec![];
    };
    let mut aliases = vec![];
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next().is_some_and(|w| w.eq_ignore_ascii_case("host")) {
            for alias in words {
                if guestpass_manifest::remote_alias_ok(alias) && !aliases.iter().any(|a| a == alias)
                {
                    aliases.push(alias.to_string());
                }
            }
        }
    }
    aliases
}

/// A unit or container name a command may take: read by the program as
/// one word, never as an option.
fn word_ok(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 128
        && !word.starts_with('-')
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'-'))
}

/// What runs on `host` that a command could name, for the owner to pick
/// from: running services, or containers. Empty when it cannot be seen.
fn running(answers: &mut Answers, host: &str, key: &str, names: Names) -> Vec<String> {
    let Some(look) = answers.look.as_mut() else {
        return vec![];
    };
    let words: &[&str] = match names {
        Names::Units => &[
            "systemctl",
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--plain",
        ],
        Names::Containers => &["docker", "ps", "--format", "{{.Names}}"],
        Names::None => return vec![],
    };
    match look(host, key, words) {
        Ok(text) => text
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .filter(|w| word_ok(w))
            .map(String::from)
            .take(200)
            .collect(),
        Err(e) => {
            eprintln!("Could not list what runs on {host}: {e}");
            vec![]
        }
    }
}

/// The names the owner picks for `host`: from `--set`, or by name or
/// number from what runs there.
fn pick(answers: &mut Answers, host: &str, key: &str, names: Names) -> Result<Vec<String>> {
    let (set_key, what) = match names {
        Names::Units => (format!("units.{host}"), "systemd units"),
        Names::Containers => (format!("containers.{host}"), "Docker containers"),
        Names::None => return Ok(vec![]),
    };
    let answer = match answers.given(&set_key) {
        Some(value) => value,
        None if answers.ask.is_none() => String::new(),
        None => {
            let found = running(answers, host, key, names);
            if !found.is_empty() {
                eprintln!("\nRunning on {host}:");
                for (n, name) in found.iter().enumerate() {
                    eprintln!("  {:>3}  {name}", n + 1);
                }
            }
            let answer = answers.get(
                &set_key,
                &format!(
                    "{what} on {host} the agent may name: names or numbers, comma-separated (Enter for none)"
                ),
                Some(""),
            )?;
            list(&answer)
                .into_iter()
                .map(|word| match word.parse::<usize>() {
                    Ok(n) if (1..=found.len()).contains(&n) => found[n - 1].clone(),
                    _ => word,
                })
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let mut picked: Vec<String> = Vec::new();
    for word in list(&answer) {
        ensure!(
            word_ok(&word),
            "\"{word}\" is not a unit or container name: letters, digits and @._:- only, not starting with -"
        );
        if !picked.contains(&word) {
            picked.push(word);
        }
    }
    ensure!(
        picked.len() <= MAX_NAMES,
        "at most {MAX_NAMES} {what} per server"
    );
    Ok(picked)
}

fn servers_plan(home: &Path, answers: &mut Answers) -> Result<Plan> {
    let aliases = ssh_aliases(home);
    let question = if aliases.is_empty() {
        "SSH hosts, comma-separated".to_string()
    } else {
        format!(
            "SSH hosts, comma-separated (from ~/.ssh/config: {})",
            aliases.join(", ")
        )
    };
    let mut hosts = list(&answers.get("servers", &question, None)?);
    hosts.dedup();
    ensure!(!hosts.is_empty(), "name at least one SSH host");
    ensure!(hosts.len() <= MAX_SERVERS, "at most {MAX_SERVERS} servers");
    let ids: Vec<_> = OFFERS.iter().map(|o| o.id).collect();
    let chosen = answers.get(
        "commands",
        &format!("Commands to offer ({})", ids.join(", ")),
        Some(DEFAULT_COMMANDS),
    )?;
    let mut offers: Vec<&Offer> = vec![];
    for id in list(&chosen) {
        let offer = OFFERS
            .iter()
            .find(|o| o.id == id)
            .with_context(|| format!("no command \"{id}\"; the commands are {}", ids.join(", ")))?;
        if !offers.iter().any(|o| o.id == offer.id) {
            offers.push(offer);
        }
    }
    ensure!(!offers.is_empty(), "choose at least one command");

    let mut commands = Vec::new();
    let mut review = vec!["The agent gets these tools:".to_string()];
    let mut left_out = Vec::new();
    for host in &hosts {
        let key = servers::known_host_key(home, host)?;
        let mut names = BTreeMap::new();
        for kind in [Names::Units, Names::Containers] {
            if offers.iter().any(|o| o.names == kind) {
                names.insert(kind as u8, pick(answers, host, &key, kind)?);
            }
        }
        for offer in &offers {
            let these = names.get(&(offer.names as u8)).cloned().unwrap_or_default();
            if offer.names != Names::None && these.is_empty() {
                left_out.push(format!("{host}_{}", offer.id));
                continue;
            }
            let command = ServerCommand {
                name: offer.id.into(),
                host: host.clone(),
                host_key: key.clone(),
                command: offer.command(&these),
                sudo: offer.sudo,
                ask: offer.ask,
                timeout_s: None,
            };
            command.target()?;
            let mut line = format!("  {:<28} {}", format!("{host}_{}", offer.id), offer.shown());
            match offer.names {
                Names::Units => line.push_str(&format!("  (UNIT: {})", these.join(", "))),
                Names::Containers => line.push_str(&format!("  (CONTAINER: {})", these.join(", "))),
                Names::None => {}
            }
            if offer.ask {
                line.push_str("  waits for your OK");
            }
            review.push(line);
            commands.push(command);
        }
    }
    ensure!(
        !commands.is_empty(),
        "no command is left: name the units or containers the commands may use"
    );
    if !left_out.is_empty() {
        review.push(format!(
            "Left out, with no units or containers named: {}",
            left_out.join(", ")
        ));
    }
    review.push(String::new());
    for host in &hosts {
        if let Some(command) = commands.iter().find(|c| &c.host == host) {
            review.push(format!(
                "{host} must present the key {} from your known_hosts.",
                guestpass_manifest::host_key_fingerprint(&command.host_key).unwrap_or_default()
            ));
        }
    }
    review.push(
        "Each runs with your own ssh and ~/.ssh/config, with agent and port forwarding off.".into(),
    );
    if commands.iter().any(|c| c.sudo) {
        review.push(
            "restart and reboot use `sudo -n`: they work only where the server's sudoers allows that command without a password.".into(),
        );
    }
    let asks = commands.iter().any(|c| c.ask);
    Ok(Plan {
        servers: commands,
        upstreams: None,
        review,
        asks,
        files: vec![],
    })
}

/// A file that exists and only its owner can read.
/// `path` made absolute, without following links: a link such as a
/// rotated token's is kept, so each read finds what it points to then.
fn absolute(path: &str) -> Result<PathBuf> {
    // `--set key=~/x` reaches us with the tilde unexpanded in most shells.
    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(trust::home_dir()?.join(rest));
    }
    let path = PathBuf::from(path);
    Ok(match path.is_absolute() {
        true => path,
        false => std::env::current_dir()?.join(path),
    })
}

fn private_file(path: &str, what: &str) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let path = absolute(path)?;
    let meta = std::fs::metadata(&path)
        .with_context(|| format!("{what} {} does not exist", path.display()))?;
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
    super::postgres::settings(&host, port, &database, &user)?;
    // Checked as the connector will read it: no link, no other name for
    // the file, and private.
    let password = absolute(&answers.get(
        "password-file",
        "File only you can read, holding the role's password",
        None,
    )?)?;
    super::postgres::password_file(&password)?;
    let review = vec![
        "The agent gets these tools:".to_string(),
        format!("  postgres_schema              columns of the tables {user} can see in {database}"),
        "  postgres_query               one read-only query, bounded rows and time  waits for your OK".into(),
        String::new(),
        format!("Connects to {host}:{port} as {user}; what the role can read is set by its grants. See docs/postgres-support.md for a reader role."),
    ];
    Ok(Plan {
        upstreams: Some(json!({"postgres": {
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
        }})),
        servers: vec![],
        review,
        asks: true,
        files: vec![],
    })
}

/// The commands that make a read-only service account in `namespace` and
/// save a token for it at `token`.
fn token_steps(namespace: &str, logs: bool, token: &str) -> String {
    let sa = "guestpass-diagnostics";
    let mut lines = vec![
        format!(
            "No token file yet. These make a read-only service account in namespace {namespace} and save a token for it. They run with your own cluster access:"
        ),
        format!("  kubectl -n {namespace} create serviceaccount {sa}"),
        format!(
            "  kubectl -n {namespace} create role {sa} --verb=get,list --resource=pods,events,deployments.apps,replicasets.apps,statefulsets.apps,daemonsets.apps,jobs.batch"
        ),
        format!(
            "  kubectl -n {namespace} create rolebinding {sa} --role={sa} --serviceaccount={namespace}:{sa}"
        ),
    ];
    if logs {
        lines.push(format!(
            "  kubectl -n {namespace} create role {sa}-logs --verb=get --resource=pods/log"
        ));
        lines.push(format!("  kubectl -n {namespace} create rolebinding {sa}-logs --role={sa}-logs --serviceaccount={namespace}:{sa}"));
    }
    lines.push(format!(
        "  (umask 077; mkdir -p ~/.guestpass/k8s && kubectl -n {namespace} create token {sa} --duration=24h > {token})"
    ));
    lines.push(
        "The token lasts a day; run the last line again to renew it. Nothing needs restarting."
            .into(),
    );
    lines.join("\n")
}

fn kubernetes(home: &Path, args: &NewArgs, answers: &mut Answers) -> Result<Plan> {
    let cluster = args.kube.as_ref();
    if let Some(c) = cluster
        && answers.ask.is_some()
    {
        eprintln!("From kubectl context {}:", c.context);
    }
    let namespace = answers.get(
        "namespace",
        "Namespace",
        cluster.map(|c| c.namespace.as_deref().unwrap_or("default")),
    )?;
    super::kubernetes::namespace(&namespace)?;
    let deployment = answers.get("deployment", "Deployment", None)?;
    super::kubernetes::name(&deployment)?;
    let api = answers.get(
        "api-server",
        "API server URL",
        cluster.map(|c| c.server.as_str()),
    )?;
    let url = super::kubernetes::api_origin(&api)?;
    ensure!(url.scheme() == "https", "the API server must use https");
    let logs = match answers
        .get("logs", "Offer bounded pod logs too? (yes/no)", Some("no"))?
        .to_ascii_lowercase()
        .as_str()
    {
        "yes" | "y" => true,
        "no" | "n" => false,
        other => bail!("logs takes yes or no, not \"{other}\""),
    };
    // One token file for each preset, beside its CA: two clusters with the
    // same namespace never share one.
    let preset = args.name.trim();
    let shown = format!("~/.guestpass/k8s/{preset}-token");
    let saved = home.join(".guestpass/k8s").join(format!("{preset}-token"));
    let default = saved
        .is_file()
        .then(|| saved.to_string_lossy().into_owned());
    if default.is_none() && !answers.set.contains_key("token-file") {
        let steps = token_steps(&namespace, logs, &shown);
        match answers.ask {
            Some(_) => eprintln!("{steps}"),
            None => bail!("{steps}\nThen run this again with --set token-file={shown}"),
        }
    }
    let token = private_file(
        &answers.get(
            "token-file",
            "File holding the service account's token",
            default.as_deref(),
        )?,
        "token file",
    )?;
    // A CA given inline in the kubeconfig is saved next to the token.
    let inline_ca = home
        .join(".guestpass/k8s")
        .join(format!("{}-ca.pem", args.name.trim()));
    let ca_default = match cluster.and_then(|c| c.ca.as_ref()) {
        Some(KubeCa::File(path)) => Some(path.to_string_lossy().into_owned()),
        Some(KubeCa::Pem(_)) => Some(inline_ca.to_string_lossy().into_owned()),
        None => None,
    };
    let ca = absolute(&answers.get("ca-file", "Cluster CA file (PEM)", ca_default.as_deref())?)?;
    let mut files = vec![];
    match cluster.and_then(|c| c.ca.as_ref()) {
        Some(KubeCa::Pem(pem)) if ca == inline_ca => files.push((ca.clone(), pem.clone())),
        _ => ensure!(ca.is_file(), "CA file {} does not exist", ca.display()),
    }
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
        "--ca-file".into(),
        ca.to_string_lossy().into_owned(),
    ];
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
        upstreams: Some(json!({"k8s": {"command": program(), "args": args, "tools": tools}})),
        servers: vec![],
        review,
        asks: false,
        files,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use guestpass_manifest::Target;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn args(name: &str, set: &[&str]) -> NewArgs {
        NewArgs {
            name: name.into(),
            from: "servers".into(),
            set: set.iter().map(|s| s.to_string()).collect(),
            yes: true,
            replace: false,
            kube: None,
        }
    }

    /// A home whose SSH configuration knows web1 and db, with their keys.
    fn home() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = dir.path().join("project");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        let known = home.join(".ssh/known_hosts");
        std::fs::write(&known, format!("10.0.0.5 {KEY}\n10.0.0.6 {KEY}\n")).unwrap();
        std::fs::write(
            home.join(".ssh/config"),
            format!(
                "Host web1\n  HostName 10.0.0.5\n  UserKnownHostsFile {k}\nHost db\n  HostName 10.0.0.6\n  UserKnownHostsFile {k}\nHost new\n  HostName 10.0.0.9\n  UserKnownHostsFile {k}\n",
                k = known.display()
            ),
        )
        .unwrap();
        (dir, home, cwd)
    }

    #[test]
    fn servers_recipe_saves_remote_items_that_ask_before_changes() {
        let (_dir, home, cwd) = home();
        let a = args(
            "ops",
            &[
                "servers=web1, db",
                "commands=status,logs,restart",
                "units.web1=api.service",
                "units.db=postgresql",
            ],
        );
        let mut reviewed = vec![];
        let label = make(&home, &cwd, &a, None, None, |lines| {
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
        assert!(reviewed.iter().any(|l| l.contains("SHA256:")));

        let (_, spec) = presets::load_preset(&home, &cwd, Some("ops")).unwrap();
        assert!(spec.no_auto);
        assert!(spec.upstreams.is_none());
        // Telegram is not linked, so calls that wait are answered in a terminal.
        assert!(spec.control_file.unwrap().ends_with("control/ops.json"));
        assert!(!spec.telegram);
        assert_eq!(spec.from.unwrap().recipe, "servers");
        assert_eq!(spec.servers.len(), 6);
        let restart = spec
            .servers
            .iter()
            .find(|c| c.host == "web1" && c.name == "restart")
            .unwrap();
        assert!(restart.ask && restart.sudo);
        assert_eq!(restart.host_key, KEY);
        let Target::Remote { argv, params, .. } = restart.target().unwrap() else {
            panic!("not remote");
        };
        assert_eq!(argv, ["systemctl", "restart", "{unit}"]);
        assert_eq!(
            params["unit"],
            guestpass_manifest::ParamSpec::Enum {
                values: vec!["api.service".into()]
            }
        );
        // Nothing else is written: the preset holds it all.
        assert!(!home.join(".guestpass/upstreams").exists());
        assert!(!home.join(".guestpass/servers").exists());

        // Same name again needs --replace.
        assert!(make(&home, &cwd, &a, None, None, |_| Ok(true)).is_err());
    }

    #[test]
    fn servers_recipe_refuses_unsafe_or_missing_answers() {
        let (_dir, home, cwd) = home();
        for set in [
            &["servers=web1", "commands=shell"][..],
            &["servers=web1;id", "commands=status"],
            &["servers=deploy@web1", "commands=status"],
            &["servers=-oProxyCommand=id", "commands=status"],
            &["servers=web1", "commands=logs", "units.web1=api;reboot"],
            &["servers=web1", "commands=logs", "units.web1=-x"],
            // Only commands that need units, and none named.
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
            // A host whose key was never accepted.
            &["servers=new", "commands=status"],
        ] {
            let a = args("bad", set);
            assert!(
                make(&home, &cwd, &a, None, None, |_| Ok(true)).is_err(),
                "{set:?}"
            );
        }
        assert!(!presets::named_exists(&home, "bad").unwrap());
    }

    #[test]
    fn declining_the_review_writes_nothing() {
        let (_dir, home, cwd) = home();
        let a = args("ops", &["servers=web1", "commands=status"]);
        assert_eq!(
            make(&home, &cwd, &a, None, None, |_| Ok(false)).unwrap(),
            None
        );
        assert!(!presets::named_exists(&home, "ops").unwrap());
    }

    /// With a terminal, the owner answers only the host, takes the default
    /// commands and picks units by number from what runs there.
    #[test]
    fn units_are_picked_from_what_runs_on_the_server() {
        let (_dir, home, cwd) = home();
        let mut asked = vec![];
        let ask: Ask = Box::new(|prompt: &str| {
            asked.push(prompt.to_string());
            Ok(if prompt.starts_with("SSH hosts") {
                "web1\n".into()
            } else if prompt.starts_with("systemd units on web1") {
                "2, nginx.service\n".into()
            } else {
                "\n".into()
            })
        });
        let mut looked = vec![];
        let look: Look = Box::new(|host: &str, key: &str, words: &[&str]| {
            looked.push((host.to_string(), key.to_string(), words.join(" ")));
            Ok("api.service loaded active running API\nworker.service loaded active running Jobs\n-bad.service x\n".into())
        });
        let a = args("ops", &[]);
        make(&home, &cwd, &a, Some(ask), Some(look), |_| Ok(true)).unwrap();
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert_eq!(looked.len(), 1);
        assert_eq!(looked[0].0, "web1");
        assert_eq!(looked[0].1, KEY);
        assert!(looked[0].2.starts_with("systemctl list-units"));
        let (_, spec) = presets::load_preset(&home, &cwd, Some("ops")).unwrap();
        // No command waits, so no approval place is set.
        assert!(spec.control_file.is_none() && !spec.telegram);
        let logs = spec.servers.iter().find(|c| c.name == "logs").unwrap();
        assert!(
            logs.command
                .contains(&"{unit:enum:worker.service,nginx.service}".to_string()),
            "{:?}",
            logs.command
        );
    }

    #[test]
    fn commands_without_names_are_left_out_not_failed() {
        let (_dir, home, cwd) = home();
        let a = args("ops", &["servers=web1", "commands=status,logs"]);
        let mut reviewed = vec![];
        make(&home, &cwd, &a, None, None, |lines| {
            reviewed = lines.to_vec();
            Ok(true)
        })
        .unwrap();
        assert!(
            reviewed
                .iter()
                .any(|l| l.contains("Left out") && l.contains("web1_logs"))
        );
        let (_, spec) = presets::load_preset(&home, &cwd, Some("ops")).unwrap();
        assert_eq!(spec.servers.len(), 1);
    }

    /// The upstreams file of the saved preset `name`.
    fn upstreams_of(home: &Path, cwd: &Path, name: &str) -> Value {
        let path = presets::load_preset(home, cwd, Some(name))
            .unwrap()
            .1
            .upstreams
            .unwrap();
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn from(name: &str, recipe: &str, set: &[&str]) -> NewArgs {
        NewArgs {
            from: recipe.into(),
            ..args(name, set)
        }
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
                &from("db", "postgres-readonly", &set),
                None,
                None,
                |_| Ok(true)
            )
            .is_err()
        );
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
        make(
            &home,
            &cwd,
            &from("db", "postgres-readonly", &set),
            None,
            None,
            |_| Ok(true),
        )
        .unwrap();
        let upstreams = upstreams_of(&home, &cwd, "db");
        let entry = &upstreams["mcpServers"]["postgres"];
        assert_eq!(entry["ask"], json!(["postgres_query"]));
        assert_eq!(entry["args"][2], "db.internal");
        assert!(!upstreams.to_string().contains("secret"));
        // The connector's own checks: a link to the file, a port of 0, a
        // socket path or several hosts are refused before saving.
        let link = dir.path().join("pw-link");
        std::os::unix::fs::symlink(&password, &link).unwrap();
        let linked = format!("password-file={}", link.display());
        for (index, value) in [
            (4, linked.as_str()),
            (1, "host=/tmp/socket"),
            (1, "host=a,b"),
        ] {
            let mut bad = set;
            bad[index] = value;
            assert!(
                make(
                    &home,
                    &cwd,
                    &from("db2", "postgres-readonly", &bad),
                    None,
                    None,
                    |_| Ok(true)
                )
                .is_err(),
                "{value}"
            );
        }
        let mut port = set.to_vec();
        port.push("port=0");
        assert!(
            make(
                &home,
                &cwd,
                &from("db3", "postgres-readonly", &port),
                None,
                None,
                |_| Ok(true)
            )
            .is_err()
        );
        // A file a recipe wrote is never overwritten.
        let base = home.join(".guestpass");
        write_private(&base, "upstreams", "taken", &json!({"a": 1}), false).unwrap();
        assert!(write_private(&base, "upstreams", "taken", &json!({}), false).is_err());
        assert!(
            std::fs::read_to_string(base.join("upstreams/taken.json"))
                .unwrap()
                .contains("\"a\"")
        );
        // Each preset has its own file, named as the preset is saved; a
        // replaced preset's file goes, and a refused save leaves none.
        let first = presets::load_preset(&home, &cwd, Some("db"))
            .unwrap()
            .1
            .upstreams
            .unwrap();
        assert!(
            first
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("db-")
        );
        let mut again = from(" db ", "postgres-readonly", &set);
        again.replace = true;
        make(&home, &cwd, &again, None, None, |_| Ok(true)).unwrap();
        let second = presets::load_preset(&home, &cwd, Some("db"))
            .unwrap()
            .1
            .upstreams
            .unwrap();
        assert_ne!(first, second);
        assert!(!first.exists() && second.exists());
        let files = || std::fs::read_dir(base.join("upstreams")).unwrap().count();
        let before = files();
        assert!(
            make(
                &home,
                &cwd,
                &from("db", "postgres-readonly", &set),
                None,
                None,
                |_| Ok(true)
            )
            .is_err()
        );
        assert_eq!(files(), before);
    }

    #[test]
    fn kubernetes_recipe_checks_names_and_scheme() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home, cwd) = home();
        let token = dir.path().join("token");
        std::fs::write(&token, "t").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        // The token is a link, as a projected token is: the link is kept.
        let link = dir.path().join("token-link");
        std::os::unix::fs::symlink(&token, &link).unwrap();
        let file = format!("token-file={}", link.display());
        let ca = dir.path().join("ca.crt");
        std::fs::write(&ca, "pem").unwrap();
        let ca = format!("ca-file={}", ca.display());
        let good = [
            "namespace=staging",
            "deployment=api",
            "api-server=https://k8s.example.com:6443",
            file.as_str(),
            "logs=yes",
            ca.as_str(),
        ];
        make(
            &home,
            &cwd,
            &from("k", "k8s-readonly", &good),
            None,
            None,
            |_| Ok(true),
        )
        .unwrap();
        let upstreams = upstreams_of(&home, &cwd, "k");
        assert_eq!(
            upstreams["mcpServers"]["k8s"]["tools"],
            json!(["k8s_list", "k8s_get", "k8s_events", "k8s_pod_logs"])
        );
        let args = upstreams["mcpServers"]["k8s"]["args"].to_string();
        assert!(args.contains("token-link"), "{args}");
        // Each of these is refused before anything is written.
        for (index, value) in [
            (0, "namespace=staging.api"),
            (
                0,
                "namespace=a234567890123456789012345678901234567890123456789012345678901234",
            ),
            (2, "api-server=https://k8s.example.com/api"),
            (2, "api-server=https://user:pw@k8s.example.com"),
            (2, "api-server=https://k8s.example.com/?x=1"),
        ] {
            let mut bad = good;
            bad[index] = value;
            assert!(
                make(
                    &home,
                    &cwd,
                    &from("kb", "k8s-readonly", &bad),
                    None,
                    None,
                    |_| Ok(true)
                )
                .is_err(),
                "{value}"
            );
        }
        let mut no_ca = good.to_vec();
        no_ca.pop();
        assert!(
            make(
                &home,
                &cwd,
                &from("kc", "k8s-readonly", &no_ca),
                None,
                None,
                |_| Ok(true)
            )
            .is_err()
        );
        // A name that is not a preset name writes nothing, even with
        // --replace.
        let mut traversal = from("./../presets", "k8s-readonly", &good);
        traversal.replace = true;
        assert!(make(&home, &cwd, &traversal, None, None, |_| Ok(true)).is_err());
        let presets = std::fs::read_to_string(home.join(".guestpass/presets.json"));
        assert!(presets.is_ok_and(|text| !text.contains("mcpServers")));
        let mut http = good;
        http[2] = "api-server=http://k8s.example.com";
        assert!(
            make(
                &home,
                &cwd,
                &from("k2", "k8s-readonly", &http),
                None,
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
                &from("k3", "k8s-readonly", &bad_ns),
                None,
                None,
                |_| Ok(true)
            )
            .is_err()
        );
    }

    #[test]
    fn kubernetes_recipe_starts_from_the_active_context() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home, cwd) = home();
        // Two files, as KUBECONFIG may list: the first to set a value wins.
        let first = dir.path().join("a.yaml");
        std::fs::write(&first, "current-context: gke_p_z_c\n").unwrap();
        let second = dir.path().join("b.yaml");
        std::fs::write(
            &second,
            "apiVersion: v1\ncurrent-context: other\nclusters:\n- name: gke_p_z_c\n  cluster:\n    server: https://203.0.113.10\n    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==\ncontexts:\n- name: gke_p_z_c\n  context:\n    cluster: gke_p_z_c\n    user: gke_p_z_c\n    namespace: staging\nusers:\n- name: gke_p_z_c\n  user:\n    exec:\n      command: gke-gcloud-auth-plugin\n",
        )
        .unwrap();
        let cluster = cluster_from(vec![first, second]).unwrap();
        assert_eq!(cluster.context, "gke_p_z_c");
        assert_eq!(cluster.server, "https://203.0.113.10");
        assert_eq!(cluster.namespace.as_deref(), Some("staging"));
        let ca = home.join(".guestpass/k8s/k-ca.pem");

        // No token file yet: the error says how to make one, and where.
        let mut first_try = from("k", "k8s-readonly", &["deployment=api"]);
        first_try.kube = Some(cluster.clone());
        let error = make(&home, &cwd, &first_try, None, None, |_| Ok(true))
            .unwrap_err()
            .to_string();
        for part in [
            "kubectl -n staging create serviceaccount guestpass-diagnostics",
            "--serviceaccount=staging:guestpass-diagnostics",
            "create token guestpass-diagnostics --duration=24h > ~/.guestpass/k8s/k-token",
            "--set token-file=~/.guestpass/k8s/k-token",
        ] {
            assert!(error.contains(part), "{part}\n{error}");
        }
        assert!(!error.contains("pods/log"), "{error}");
        assert!(!ca.exists());

        // With the token where the steps put it, the rest comes from the
        // context, and the CA is saved only once the review is accepted.
        let token = home.join(".guestpass/k8s/k-token");
        std::fs::create_dir_all(token.parent().unwrap()).unwrap();
        for private in [home.join(".guestpass"), home.join(".guestpass/k8s")] {
            std::fs::set_permissions(private, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(&token, "t").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut again = from("k", "k8s-readonly", &["deployment=api"]);
        again.kube = Some(cluster);
        assert!(
            make(&home, &cwd, &again, None, None, |_| Ok(false))
                .unwrap()
                .is_none()
        );
        assert!(!ca.exists());
        make(&home, &cwd, &again, None, None, |_| Ok(true)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&ca).unwrap(),
            "-----BEGIN CERTIFICATE-----\n"
        );
        assert_eq!(
            std::fs::metadata(&ca).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let args = upstreams_of(&home, &cwd, "k")["mcpServers"]["k8s"]["args"].clone();
        let args: Vec<&str> = args
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        for pair in [
            ["--namespace", "staging"],
            ["--api-server", "https://203.0.113.10"],
            ["--token-file", token.to_str().unwrap()],
            ["--ca-file", ca.to_str().unwrap()],
        ] {
            assert!(args.windows(2).any(|w| w == pair), "{pair:?} in {args:?}");
        }
    }

    #[test]
    fn token_steps_add_the_log_role_only_when_asked() {
        let with = token_steps("default", true, "~/t");
        assert!(
            with.contains("--resource=pods/log")
                && with.contains("rolebinding guestpass-diagnostics-logs")
        );
        assert!(!token_steps("default", false, "~/t").contains("pods/log"));
    }

    #[test]
    fn aliases_skip_patterns() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(
            home.join(".ssh/config"),
            "Host web1 web2\n  HostName 10.0.0.1\nHost *.internal\nhost db\nMatch all\n",
        )
        .unwrap();
        assert_eq!(ssh_aliases(home), ["web1", "web2", "db"]);
    }
}
