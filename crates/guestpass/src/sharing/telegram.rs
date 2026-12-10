//! The owner's questions, sent to the owner's Telegram: guests who wait
//! to be let in, and calls that wait for approval.
//!
//! The owner makes a bot of their own with @BotFather and links it once
//! with `guestpass telegram link`, by opening a link shown in their
//! terminal and pressing Start. A session started with `--telegram`
//! then sends each waiting call to that chat, with its exact arguments and
//! two buttons, and takes the answer from that one Telegram account.
//!
//! What this trusts. The approval is signed on this machine, by the
//! session's key, when the answer arrives. So Telegram's servers and the
//! owner's Telegram account are trusted to carry the owner's answer, and
//! Telegram sees the arguments shown. Guestpass only makes requests to
//! Telegram: nothing here listens for it. A call too long to show whole
//! cannot be approved from Telegram, only refused. After a deny, the
//! message offers to end that guest's access.
use super::Host;
use anyhow::{Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const API: &str = "https://api.telegram.org";
/// How many UTF-16 units of a call's arguments one message shows. A
/// Telegram message holds 4096.
const SHOWN: usize = 2400;
const VIA: &str = "telegram";

#[derive(Args)]
pub struct Telegram {
    #[command(subcommand)]
    command: TelegramCommand,
}

#[derive(Subcommand)]
enum TelegramCommand {
    /// Link a Telegram bot of your own, made with @BotFather, and your
    /// Telegram account. A session started with `expose --telegram` then
    /// asks you there before a call that waits for your approval.
    Link {
        /// A file that holds the bot's token and nothing else. The token
        /// is copied to a private file in ~/.guestpass.
        #[arg(long, value_name = "FILE")]
        token_file: PathBuf,
        /// How long to wait for your message to the bot, in seconds.
        #[arg(long, default_value_t = 120)]
        seconds: u64,
        #[arg(long, hide = true, value_name = "URL")]
        api: Option<String>,
    },
    /// Say which bot and which account are linked.
    Status,
    /// Forget the linked bot and its token.
    Unlink,
}

/// A bot and the one Telegram account whose answers count.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Linked {
    token: String,
    /// The owner's Telegram account. In a private chat it is the chat too.
    user: i64,
    pub bot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api: Option<String>,
}

fn path(home: &Path) -> PathBuf {
    home.join(".guestpass").join("telegram.json")
}

/// The linked bot, if there is one. Its file is private to the owner.
pub(super) fn load(home: &Path) -> Result<Option<Linked>> {
    let path = path(home);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    use std::os::unix::fs::MetadataExt;
    ensure!(
        meta.is_file() && meta.len() <= 4096 && meta.mode() & 0o077 == 0,
        "{} must be a private regular file (chmod 600)",
        path.display()
    );
    let linked: Linked = serde_json::from_slice(&std::fs::read(&path)?).map_err(|_| {
        anyhow::anyhow!(
            "{} is not what `guestpass telegram link` wrote: unlink and link again",
            path.display()
        )
    })?;
    Ok(Some(linked))
}

struct Api {
    http: reqwest::Client,
    /// Holds the token: never printed, and left out of every error.
    base: String,
}

impl Api {
    fn new(token: &str, api: Option<&str>) -> Result<Self> {
        let digits = token.split(':').next().unwrap_or("");
        let rest = token.split_once(':').map(|(_, rest)| rest).unwrap_or("");
        ensure!(
            digits.len() >= 5
                && digits.bytes().all(|b| b.is_ascii_digit())
                && rest.len() >= 30
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "that is not a bot token as @BotFather gives it"
        );
        let api = api.unwrap_or(API).trim_end_matches('/');
        let url = reqwest::Url::parse(api).map_err(|_| anyhow::anyhow!("invalid API address"))?;
        let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && local),
            "the Telegram API is reached over https"
        );
        Ok(Self {
            http: super::http_client_builder().build()?,
            base: format!("{api}/bot{token}"),
        })
    }
    async fn call(&self, method: &str, body: Value, wait: Duration) -> Result<Value> {
        let sent = self
            .http
            .post(format!("{}/{method}", self.base))
            .json(&body)
            .timeout(wait)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("Telegram could not be reached: {}", e.without_url()))?;
        let mut answer: Value = sent.json().await.map_err(|e| {
            anyhow::anyhow!("Telegram's answer could not be read: {}", e.without_url())
        })?;
        if answer["ok"] == true {
            return Ok(answer["result"].take());
        }
        if answer["error_code"] == 409 {
            bail!(
                "another program already reads this bot's updates, or it delivers to a webhook. Make a bot for guestpass alone with @BotFather"
            );
        }
        if answer["error_code"] == 401 {
            bail!("Telegram does not know this bot token");
        }
        bail!(
            "Telegram refused {method}: {}",
            plain(
                answer["description"].as_str().unwrap_or("no reason given"),
                200
            )
        )
    }
}

/// How long an update that is not this program's is left for the program
/// it belongs to, before it is taken off the bot's list.
const LEFT_FOR_ITS_OWNER: Duration = Duration::from_secs(20);

/// Reads a bot's updates so that several guestpass programs can share
/// the bot: sessions on this machine or on others, and a link in
/// progress. Telegram keeps one list of updates for a bot and drops an
/// update once any reader has read past it. So a reader here takes only
/// what is its own and reads past another's update only after that one
/// has had time to be taken by its owner. Each read returns at once, so
/// readers do not hold the bot against each other.
#[derive(Default)]
struct Reader {
    /// Everything before this has been dealt with or left long enough.
    offset: i64,
    /// When each update still on the list was first seen here.
    seen: BTreeMap<i64, std::time::Instant>,
    /// Updates this reader has taken.
    taken: BTreeSet<i64>,
}

impl Reader {
    /// The updates on the bot's list that this reader has not taken,
    /// each with whether it is seen for the first time.
    async fn read(&mut self, api: &Api) -> Result<Vec<(Value, bool)>> {
        let body = json!({
            "offset": self.offset, "timeout": 0, "limit": 100,
            "allowed_updates": ["message", "callback_query"],
        });
        let updates = api
            .call("getUpdates", body, Duration::from_secs(20))
            .await?;
        let now = std::time::Instant::now();
        let mut fresh = vec![];
        for update in updates.as_array().map(Vec::as_slice).unwrap_or_default() {
            let Some(id) = update["update_id"].as_i64() else {
                continue;
            };
            if self.taken.contains(&id) {
                continue;
            }
            let new = !self.seen.contains_key(&id);
            self.seen.entry(id).or_insert(now);
            fresh.push((update.clone(), new));
        }
        Ok(fresh)
    }
    /// This update was this reader's, and has been dealt with.
    fn take(&mut self, update: &Value) {
        if let Some(id) = update["update_id"].as_i64() {
            self.taken.insert(id);
            self.seen.entry(id).or_insert_with(std::time::Instant::now);
        }
    }
    /// Moves past what was taken and what was left long enough, in the
    /// list's own order: the next read drops those from the bot's list.
    fn advance(&mut self) {
        for (id, first) in &self.seen {
            if self.taken.contains(id) || first.elapsed() >= LEFT_FOR_ITS_OWNER {
                self.offset = self.offset.max(id + 1);
            } else {
                break;
            }
        }
        let offset = self.offset;
        self.seen.retain(|id, _| *id >= offset);
        self.taken.retain(|id| *id >= offset);
    }
}

/// Text from outside, safe to print on one line: nothing hidden, nothing
/// a terminal or a reader's eye is steered by, and no longer than `most`.
fn plain(text: &str, most: usize) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| !guestpass_manifest::is_hidden(*c) && !matches!(c, '\n' | '\t'))
        .take(most)
        .collect();
    if text.chars().count() > most {
        out.push('…');
    }
    out
}

/// Whether a character of a value from outside is written as its number
/// where the owner reads it: what [`guestpass_manifest::is_hidden`] names,
/// and four it leaves alone. The line and paragraph separators break a
/// line as a line break does, and the zero-width joiners show as nothing.
/// A name may hold a joiner, for an emoji or a script that needs it, so
/// `is_hidden` allows them; a value the owner approves is shown exactly.
pub(super) fn written_as_number(c: char) -> bool {
    guestpass_manifest::is_hidden(c)
        || matches!(c, '\u{200c}' | '\u{200d}' | '\u{2028}' | '\u{2029}')
}

/// Text that came from outside this program, with every hidden character
/// written as its number, so it cannot be made to read differently from
/// what it is.
fn unhidden(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if written_as_number(c) {
            out.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// A call's values, one to a line, as `name: value` with each value in
/// JSON. A string's line breaks appear as `\n` and its line and paragraph
/// separators as their numbers, so a value cannot start a line of its own
/// or pass for another value.
fn values<'a>(entries: impl Iterator<Item = (&'a String, &'a Value)>) -> String {
    let mut out = String::new();
    for (name, value) in entries {
        let simple = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
        let name = match simple {
            true => name.clone(),
            false => serde_json::to_string(name).unwrap_or_default(),
        };
        let short = serde_json::to_string(value).unwrap_or_default();
        let value = match value.is_object() || value.is_array() {
            true if short.len() > 60 => serde_json::to_string_pretty(value).unwrap_or(short),
            _ => short,
        };
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&unhidden(&format!("{name}: {value}")));
    }
    out
}

/// Everything an item grants, as the owner shared it, a line for each
/// part: nothing of it is left to a short label. For a command that is
/// its exact words, where it runs, whether it reaches the network and for
/// how long; for a tool, its server and each value fixed for it.
fn target_lines(target: &guestpass_manifest::Target) -> Vec<String> {
    use guestpass_manifest::Target;
    let lines = match target {
        Target::Mcp {
            server,
            tool,
            fixed,
            ..
        } => {
            let mut lines = vec![format!("tool: {tool}"), format!("server: {}", json(server))];
            match fixed.is_empty() {
                true => lines.push("no value fixed: the guest chooses every one".into()),
                false => lines.extend(values(fixed.iter()).lines().map(String::from)),
            }
            lines
        }
        Target::Run {
            host_grants,
            argv,
            params,
            binary_sha256,
            cwd,
            timeout_s,
            network,
            env,
        } => {
            let mut lines = vec![
                format!("command: {}", json(argv)),
                format!("in: {}", json(cwd)),
                format!("network: {}", json(network).trim_matches('"')),
                format!("time limit: {timeout_s} s"),
                format!(
                    "program: sha256 {}",
                    binary_sha256.chars().take(16).collect::<String>()
                ),
            ];
            if !params.is_empty() {
                lines.push(format!("parameters: {}", json(params)));
            }
            if let Some(grants) = host_grants {
                lines.push(grants.describe());
            }
            if !env.is_empty() {
                lines.push(format!("environment: {}", json(env)));
            }
            lines
        }
        Target::Remote {
            name,
            host,
            argv,
            params,
            sudo,
            timeout_s,
        } => {
            let mut lines = vec![
                format!("command: {}", json(argv)),
                format!("runs on: {} over SSH", json(&host.alias)),
                format!(
                    "server key: {}",
                    guestpass_manifest::host_key_fingerprint(&host.host_key)
                        .unwrap_or_else(|| "unreadable".into())
                ),
                format!(
                    "as root: {}",
                    if *sudo { "yes, with sudo -n" } else { "no" }
                ),
                format!("time limit: {timeout_s} s"),
                format!("name: {}", json(name)),
            ];
            if !params.is_empty() {
                lines.push(format!("parameters: {}", json(params)));
            }
            lines
        }
        Target::SignIn { key, hosts, plain } => {
            let mut lines = vec![format!(
                "SSH key: {}",
                guestpass_manifest::host_key_fingerprint(key)
                    .unwrap_or_else(|| "unreadable".into())
            )];
            for host in hosts {
                lines.push(format!(
                    "host: {} (server key {}{})",
                    json(&host.alias),
                    guestpass_manifest::host_key_fingerprint(&host.host_key)
                        .unwrap_or_else(|| "unreadable".into()),
                    if plain.contains(&host.alias) {
                        ", plain sign-in"
                    } else {
                        ""
                    }
                ));
            }
            lines
        }
        Target::Read {
            path, max_bytes, ..
        } => vec![
            format!("file: {}", json(path)),
            format!("up to {max_bytes} bytes"),
        ],
        Target::List { path, depth } => {
            vec![format!("list: {}", json(path)), format!("depth: {depth}")]
        }
        Target::Stat { path } => vec![format!("stat: {}", json(path))],
        Target::EnvInfo => {
            vec!["environment facts: OS, runtime and package manager versions".into()]
        }
    };
    lines.iter().map(|line| unhidden(line)).collect()
}

/// A value written as JSON, so a line break or a quote inside it shows as
/// what it is.
fn json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// A message and its marked parts. Everything that did not come from
/// guestpass itself goes in a marked part: Telegram shows those in a
/// fixed-width face, apart from guestpass's own words, and makes no link,
/// mention or command of anything inside them.
#[derive(Clone, Default)]
struct Text {
    text: String,
    entities: Vec<Value>,
}
impl Text {
    fn say(&mut self, words: &str) -> &mut Self {
        self.text.push_str(words);
        self
    }
    fn mark(&mut self, kind: &str, words: &str) -> &mut Self {
        let words = words.trim();
        if words.is_empty() {
            return self.say("(empty)");
        }
        // Telegram counts in UTF-16 units.
        let offset = self.text.encode_utf16().count();
        self.entities.push(json!({
            "type": kind, "offset": offset, "length": words.encode_utf16().count()
        }));
        self.say(words)
    }
    /// One line of the guest's or the owner's own text.
    fn quote(&mut self, words: &str, most: usize) -> &mut Self {
        self.mark("code", &plain(words, most))
    }
    /// Lines of values, as a block.
    fn block(&mut self, lines: &str) -> &mut Self {
        self.mark("pre", lines)
    }
    fn heading(&mut self, words: &str) -> &mut Self {
        self.mark("bold", words)
    }
    fn with(&self, last: &str) -> Text {
        let mut all = self.clone();
        all.say("\n\n").say(last);
        all
    }
}

/// What a waiting call is, in the words the owner reads.
struct Call<'a> {
    /// The name the guest goes by. Whoever made the invitation chose it.
    name: &'a str,
    /// The guest's key: what their access is bound to.
    holder: &'a str,
    target: Option<&'a guestpass_manifest::Target>,
    arguments: &'a Value,
    /// The project shared and the machine it is on.
    session: &'a (String, String),
    seconds: u64,
    /// Whether the session has a control file, for `guestpass owner`.
    control_file: bool,
}

/// What `guestpass owner` cannot do in a session started without a
/// control file. The dashboard does not show waiting calls, so such a
/// session answers them from Telegram or not at all.
const NO_CONTROL_FILE: &str = "This session was started without --control-file, so a waiting call cannot be answered on the machine";

/// One waiting call as the owner reads it, and whether all of it is shown.
/// Only a call shown whole can be approved from Telegram.
fn message(call: &Call) -> (Text, bool) {
    use guestpass_manifest::Target;
    let mut text = Text::default();
    // The first line is what a notification shows: the question, and no
    // word of the guest's.
    match call.target {
        Some(Target::Mcp { tool, .. }) => {
            text.say("Allow ").quote(tool, 128).say("?");
        }
        Some(Target::Run { .. }) => {
            text.say("Allow this command to run?");
        }
        Some(Target::Remote { host, .. }) => {
            text.say("Allow this command to run on ")
                .quote(&host.alias, 64)
                .say("?");
        }
        Some(Target::Read { .. }) => {
            text.say("Allow this file to be read?");
        }
        Some(Target::SignIn { .. }) => {
            text.say("Allow a sign-in with your SSH key?");
        }
        _ => {
            text.say("Allow this call?");
        }
    }
    text.say("\n\nGuest: ").quote(call.name, 64);
    text.say("\nTheir key: ").quote(call.holder, 16);
    text.say("\nSession: ").quote(&call.session.0, 64);
    text.say(" on ").quote(&call.session.1, 64);

    let nothing = BTreeMap::new();
    let fixed = match call.target {
        Some(Target::Mcp { fixed, .. }) => fixed,
        _ => &nothing,
    };
    let none = serde_json::Map::new();
    let sent = call.arguments.as_object().unwrap_or(&none);
    let chosen = match (call.target, call.arguments.as_object()) {
        // A sign-in's request is bytes from `ssh`: what they say, once
        // checked, is shown instead. One that fails its checks is refused
        // whatever the answer, and shows nothing to approve.
        (Some(target @ Target::SignIn { .. }), _) => {
            match guestpass_tools::ssh_sign::describe(target, call.arguments) {
                Some(lines) => lines
                    .iter()
                    .map(|line| unhidden(line))
                    .collect::<Vec<_>>()
                    .join("\n"),
                None => "a request that does not pass its checks: it will be refused".into(),
            }
        }
        (_, Some(_)) => values(sent.iter().filter(|(name, _)| !fixed.contains_key(*name))),
        (_, None) => unhidden(&call.arguments.to_string()),
    };
    // All of the item, as the owner shared it: an approval is not offered
    // for something part of which is out of sight.
    let set = call
        .target
        .map(|target| target_lines(target).join("\n"))
        .unwrap_or_default();
    let whole = chosen.encode_utf16().count() + set.encode_utf16().count() <= SHOWN;
    if !whole {
        let cut = |all: &str| all.chars().take(SHOWN / 8).collect::<String>();
        if !chosen.is_empty() {
            text.say("\n\n")
                .heading("Chosen by the guest, the beginning only");
            text.say("\n").block(&cut(&chosen));
        }
        text.say("\n\n").heading("Set by you, the beginning only");
        text.say("\n").block(&cut(&set));
        text.say("\n\nThis call is too long to show whole, so it cannot be approved here. ");
        match call.control_file {
            true => text.say(
                "Read it on the machine with `guestpass owner status` and answer there, or deny it here.",
            ),
            false => text.say(&format!(
                "{NO_CONTROL_FILE} either. Deny it here, or it is refused when its time is up."
            )),
        };
        return (text, false);
    }
    text.say("\n\n").heading("Chosen by the guest");
    match chosen.is_empty() {
        true => text.say("\n(nothing)"),
        false => text.say("\n").block(&chosen),
    };
    if !set.is_empty() {
        text.say("\n\n")
            .heading("Set by you, the guest cannot change these");
        text.say("\n").block(&set);
    }
    let left = match call.seconds {
        seconds if seconds >= 120 => format!("about {} minutes", (seconds + 30) / 60),
        seconds => format!("{seconds} seconds"),
    };
    text.say(&format!(
        "\n\nYour answer covers this one call, exactly as shown. Without an answer it is refused in {left}."
    ));
    (text, whole)
}

/// A guest who waits to be let in, or who has just been let in, in the
/// words the owner reads.
struct Guest<'a> {
    name: &'a str,
    holder: &'a str,
    /// The name the owner keeps this key under, if they keep it.
    kept_as: Option<&'a str>,
    /// Who holds the key for the guest, when it is not the guest.
    custody: Option<&'a str>,
    /// The guest who passes their access on to this one.
    passed_on_by: Option<&'a str>,
    /// Set when the guest asked this machine at its address, without an
    /// invitation: the line they wrote on what they need.
    asked_for: Option<&'a str>,
    /// What they get, one item to a line.
    items: String,
    seconds: u64,
    session: &'a (String, String),
    /// Whether they wait for the owner's answer, or have access already.
    waits: bool,
}

/// The items of a guestpass, one to a line, as the record names them.
fn items_shown(
    manifest: &guestpass_manifest::Manifest,
    items: &BTreeSet<u32>,
    ask: &BTreeSet<u32>,
) -> String {
    let mut lines = vec![];
    for id in items {
        let mut item = match manifest.get(*id) {
            Some(item) => target_lines(&item.target),
            None => vec![format!("item {id}")],
        };
        if ask.contains(id)
            && let Some(first) = item.first_mut()
        {
            first.push_str("  (asks you at each call)");
        }
        // The first line names the item; what else it is follows, set in.
        for (index, line) in item.into_iter().enumerate() {
            lines.push(match index {
                0 => line,
                _ => format!("    {line}"),
            });
        }
    }
    lines.join("\n")
}

/// A waiting guest as the owner reads it, and whether a yes can be given
/// from Telegram: only when everything they would get is shown. A request
/// answered with `--for` does not come this way: it is answered on the
/// machine, where its session was started.
fn guest_message(guest: &Guest) -> (Text, bool) {
    let mut text = Text::default();
    text.say(match guest.waits {
        true => "Let this guest in?",
        false => "A guest was let in.",
    });
    text.say("\n\nGuest: ").quote(guest.name, 64);
    text.say("\nTheir key: ").quote(guest.holder, 16);
    match guest.kept_as {
        Some(kept) => {
            text.say(", which you keep as ").quote(kept, 64);
        }
        None if guest.waits => {
            text.say(", which is not a key you keep");
        }
        None => {}
    }
    if let Some(custody) = guest.custody {
        text.say("\nTheir key is held for them by: ")
            .quote(custody, 100);
    }
    if let Some(by) = guest.passed_on_by {
        text.say("\nAccess passed on to them by: ").quote(by, 64);
    }
    if let Some(want) = guest.asked_for {
        // Their own words, and only a hint: what they would get is what
        // the owner named, listed below.
        text.say("\nThey say they need: ");
        match want.trim().is_empty() {
            true => text.say("(they did not say)"),
            false => text.quote(want, 120),
        };
    }
    text.say("\nSession: ").quote(&guest.session.0, 64);
    text.say(" on ").quote(&guest.session.1, 64);
    let time = match guest.seconds {
        seconds if seconds >= 120 => format!("about {} minutes", (seconds + 30) / 60),
        seconds => format!("{seconds} seconds"),
    };
    let whole = guest.items.encode_utf16().count() <= SHOWN;
    let heading = match (guest.waits, whole) {
        (true, true) => format!("They would get, for {time}"),
        (false, true) => format!("They have, for {time}"),
        (_, false) => "What they get, the beginning only".to_string(),
    };
    text.say("\n\n").heading(&heading);
    let shown: String = match whole {
        true => guest.items.clone(),
        false => guest.items.chars().take(SHOWN / 4).collect(),
    };
    text.say("\n").block(&shown);
    if !guest.waits {
        text.say(
            "\n\nYou were not asked here: their key was named in advance, or the answer was given on the machine.",
        );
        return (text, true);
    }
    if !whole {
        text.say(
            "\n\nThis is too long to show whole, so they cannot be let in from here. Read it on the machine and answer there, or deny it here.",
        );
        return (text, false);
    }
    if guest.asked_for.is_some() {
        text.say(
            "\n\nThey asked this machine at its address: you sent no invitation. Their key is one you keep.",
        );
    }
    text.say(
        "\n\nYour answer is for this key and exactly these items. Items that ask you still ask at each call.",
    );
    (text, true)
}

/// What a button does.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Press {
    Approve,
    Deny,
    /// End a guest's access to the session.
    End,
    /// Let in a guest who waits.
    LetIn,
    /// Do not let them in.
    Refuse,
}

fn keyboard(id: &str, whole: bool) -> Value {
    let button =
        |text: &str, verb: &str| json!({"text": text, "callback_data": format!("{verb}:{id}")});
    match whole {
        true => json!({"inline_keyboard": [[button("Deny", "d"), button("Approve", "a")]]}),
        false => json!({"inline_keyboard": [[button("Deny", "d")]]}),
    }
}

/// The buttons under a guest who waits to be let in.
fn guest_keyboard(id: &str, can_let_in: bool) -> Value {
    let button =
        |text: &str, verb: &str| json!({"text": text, "callback_data": format!("{verb}:{id}")});
    match can_let_in {
        true => json!({"inline_keyboard": [[button("Deny", "n"), button("Let in", "l")]]}),
        false => json!({"inline_keyboard": [[button("Deny", "n")]]}),
    }
}

/// What a message offers once a guest has, or keeps, access.
fn end_button(grant: &str) -> Value {
    json!({"inline_keyboard": [[
        {"text": "End this guest's access", "callback_data": format!("e:{grant}")}
    ]]})
}

/// A button's answer: what it does, and the id it names. That is a
/// waiting call's, or for [`Press::End`] the guestpass's.
fn pressed(data: &str) -> Option<(Press, &str)> {
    let (verb, id) = data.split_once(':')?;
    let press = match verb {
        "a" => Press::Approve,
        "d" => Press::Deny,
        "e" => Press::End,
        "l" => Press::LetIn,
        "n" => Press::Refuse,
        _ => return None,
    };
    (!id.is_empty() && id.len() <= 62).then_some((press, id))
}

/// What a message is about.
#[derive(Clone, Copy, Debug, PartialEq)]
enum About {
    /// A call that waits for the owner's approval.
    Call,
    /// A guest who waits to be let in.
    Guest,
}

struct Sent {
    about: About,
    /// The message's number, once Telegram has given it.
    message: Option<i64>,
    text: Text,
    /// Whether a yes can be given here: all of it is shown, and it is a
    /// yes the owner may give from their phone.
    whole: bool,
    /// The guestpass: the one the call was made under, or the one the
    /// guest would get.
    grant: String,
    /// For a guest: exactly what was shown, checked again before a yes.
    shown: Option<(String, BTreeSet<u32>, BTreeSet<u32>)>,
}
#[derive(Default)]
struct Messages {
    /// Sent and not yet answered, by the id of the call or of the guest's
    /// claim.
    waiting: BTreeMap<String, Sent>,
    /// Messages that still offer to end a guest's access, by their number.
    offers: BTreeMap<i64, Sent>,
    /// Guests let in from here: no notice is owed for them.
    let_in: BTreeSet<String>,
    /// Calls and guests answered from here, each kept while the session's
    /// list still has it: a list read before the answer does not put the
    /// same question to the owner again.
    answered: BTreeSet<String>,
}
type Outbox = std::sync::Mutex<Messages>;

fn outbox(sent: &Outbox) -> std::sync::MutexGuard<'_, Messages> {
    sent.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A session's line to the owner's Telegram.
pub(super) struct Phone {
    api: Api,
    user: i64,
    session: (String, String),
    sent: Arc<Outbox>,
    task: tokio::task::JoinHandle<()>,
}

/// Starts sending this session's questions to the owner's Telegram:
/// guests who wait to be let in and calls that wait for approval.
/// `control_file` says whether the session has one: without it, the
/// owner is not sent to `guestpass owner` for an answer.
pub(super) fn start(host: Arc<Host>, linked: &Linked, control_file: bool) -> Result<Phone> {
    let api = || Api::new(&linked.token, linked.api.as_deref());
    // Which session asks: the owner may run more than one.
    let project = host
        .tools()
        .project_root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "this project".into());
    let machine = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    let session = (project, machine);
    let sent = Arc::new(Outbox::default());
    let user = linked.user;
    let task = {
        let (api, sent, session) = (api()?, sent.clone(), session.clone());
        tokio::spawn(async move {
            tokio::join!(
                send(&host, &api, user, &sent, &session, control_file),
                receive(&host, &api, user, &sent, control_file)
            );
        })
    };
    Ok(Phone {
        api: api()?,
        user,
        session,
        sent,
        task,
    })
}

impl Drop for Phone {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Phone {
    /// The session is over: no message keeps a button, and the owner is
    /// told how it went.
    pub(super) async fn finish(self, host: &Host) {
        self.task.abort();
        let left: Vec<i64> = {
            let sent = outbox(&self.sent);
            sent.waiting
                .values()
                .chain(sent.offers.values())
                .filter_map(|was| was.message)
                .collect()
        };
        let work = async {
            for message in left {
                let body = json!({"chat_id": self.user, "message_id": message});
                let _ = self
                    .api
                    .call("editMessageReplyMarkup", body, Duration::from_secs(10))
                    .await;
            }
            let (ran, refused, guests) = {
                let room = host.room.lock().await;
                let record = room.evidence();
                let count = |kind: &str| {
                    record
                        .events
                        .iter()
                        .filter(|e| e.event.kind == kind)
                        .count()
                };
                (
                    count("allowed"),
                    count("denied") + count("sign_in_refused"),
                    count("admitted"),
                )
            };
            let mut text = Text::default();
            text.say("Session ended: ").quote(&self.session.0, 64);
            text.say(" on ").quote(&self.session.1, 64);
            text.say(&format!(
                ".\n\nGuests let in: {guests}. Calls that ran: {ran}. Calls refused: {refused}.\nThe signed record is on that machine: "
            ));
            text.quote(&host.evidence.display().to_string(), 300);
            let body = json!({
                "chat_id": self.user, "text": text.text, "entities": text.entities,
                "link_preview_options": {"is_disabled": true},
            });
            let _ = self
                .api
                .call("sendMessage", body, Duration::from_secs(10))
                .await;
        };
        // The session's end does not wait long on Telegram.
        let _ = tokio::time::timeout(Duration::from_secs(20), work).await;
    }
}

const GONE: &str = "No longer waiting: answered on the machine, or not in time.";
const GUEST_GONE: &str = "No longer waiting: answered on the machine, or the session is over.";
const ACCESS_OVER: &str = "Their access has ended.";
const NOT_SAVED: &str = "Your answer was taken, but the machine could not save it to the record. Check the session there.";

/// Saves the session after an answer from the phone, and says whether it
/// could. A failure is also said on the machine.
async fn saved(host: &Host) -> bool {
    match host.save().await {
        Ok(()) => true,
        Err(error) => {
            eprintln!("An answer from your Telegram could not be saved: {error}.");
            false
        }
    }
}

/// What the session says at its start about calls that wait: where each
/// can be answered, and what becomes of one when Telegram is the only
/// place and cannot be reached.
pub(super) fn start_note(bot: &str, control_file: bool) -> String {
    match control_file {
        true => format!(
            "Each is sent to your Telegram, by @{bot}, and can be answered there or with `guestpass owner approve-call`."
        ),
        false => format!(
            "Each is sent to your Telegram, by @{bot}, and can be answered only there: one that Telegram does not carry is refused when its time is up. To answer on this machine too, add --control-file FILE and use `guestpass owner`."
        ),
    }
}

/// Where on the machine a question is answered when Telegram did not
/// take it.
fn answered_here(about: About, control_file: bool) -> String {
    match (about, control_file) {
        (_, true) => "Answer it here with `guestpass owner`.".into(),
        (About::Guest, false) => "Answer it here on the dashboard.".into(),
        (About::Call, false) => {
            format!("{NO_CONTROL_FILE}: it is refused when its time is up.")
        }
    }
}

/// What the owner can do on the machine while answers do not arrive.
fn while_unread(control_file: bool) -> String {
    match control_file {
        true => {
            "waiting calls can be answered here with `guestpass owner approve-call` or `deny-call`."
                .into()
        }
        false => format!(
            "until answers arrive, a guest who waits to be let in can be answered on the dashboard. {NO_CONTROL_FILE}: one that gets no answer is refused when its time is up."
        ),
    }
}

/// One thing to put before the owner.
struct Ask {
    id: String,
    about: About,
    grant: String,
    text: Text,
    whole: bool,
    shown: Option<(String, BTreeSet<u32>, BTreeSet<u32>)>,
}

async fn send(
    host: &Host,
    api: &Api,
    user: i64,
    sent: &Outbox,
    session: &(String, String),
    control_file: bool,
) {
    // Tried once: what Telegram did not take is answered on the machine.
    let mut not_sent = BTreeSet::new();
    // Guests with access whom the owner has been told of, or let in here.
    let mut told = BTreeSet::new();
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (asks, admitted, over): (Vec<Ask>, Vec<(String, Text)>, Vec<i64>) = {
            let room = host.room.lock().await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let mut asks: Vec<Ask> = room
                .asking()
                .into_iter()
                .map(|call| {
                    let (text, whole) = message(&Call {
                        name: &call.name,
                        holder: &call.holder,
                        target: room.manifest().get(call.item).map(|item| &item.target),
                        arguments: &call.arguments,
                        session,
                        seconds: call.until.saturating_sub(now),
                        control_file,
                    });
                    Ask {
                        id: call.id.clone(),
                        about: About::Call,
                        grant: call.grant.clone(),
                        text,
                        whole,
                        shown: None,
                    }
                })
                .collect();
            // The keys the owner keeps are read only when someone waits.
            let kept = match room.pending.is_empty() {
                true => BTreeMap::new(),
                false => super::trust::load_best_effort(&host.tools().home),
            };
            for pending in room.pending.values() {
                let (text, whole) = guest_message(&Guest {
                    name: &pending.name,
                    holder: &pending.holder.0,
                    kept_as: kept.get(&pending.holder.0).map(String::as_str),
                    custody: pending.custody.as_deref(),
                    passed_on_by: pending
                        .parent
                        .as_ref()
                        .and_then(|parent| room.grants.get(parent))
                        .map(|parent| parent.name.as_str()),
                    asked_for: pending.asked_for.as_deref(),
                    items: items_shown(room.manifest(), &pending.items, &pending.ask),
                    seconds: pending.expires.saturating_sub(now),
                    session,
                    waits: true,
                });
                asks.push(Ask {
                    id: pending.id.clone(),
                    about: About::Guest,
                    grant: pending.id.clone(),
                    text,
                    whole,
                    shown: Some((
                        pending.holder.0.clone(),
                        pending.items.clone(),
                        pending.ask.clone(),
                    )),
                });
            }
            // Guests who have access now and of whom nothing was said here.
            let admitted = room
                .grants
                .values()
                .filter(|grant| !told.contains(&grant.id) && room.active(&grant.id).is_ok())
                .map(|grant| {
                    let (text, _) = guest_message(&Guest {
                        name: &grant.name,
                        holder: &grant.holder.0,
                        kept_as: None,
                        custody: grant.custody.as_deref(),
                        passed_on_by: grant
                            .parent
                            .as_ref()
                            .and_then(|parent| room.grants.get(parent))
                            .map(|parent| parent.name.as_str()),
                        asked_for: None,
                        items: items_shown(room.manifest(), &grant.items, &grant.ask),
                        seconds: grant.expires.saturating_sub(now),
                        session,
                        waits: false,
                    });
                    (grant.id.clone(), text)
                })
                .collect();
            // Offers to end an access that is over already.
            let over = outbox(sent)
                .offers
                .iter()
                .filter(|(_, was)| room.active(&was.grant).is_err())
                .map(|(message, _)| *message)
                .collect();
            (asks, admitted, over)
        };
        for ask in &asks {
            if !to_send(sent, &not_sent, &ask.id) {
                continue;
            }
            let buttons = match ask.about {
                About::Call => keyboard(&ask.id, ask.whole),
                About::Guest => guest_keyboard(&ask.id, ask.whole),
            };
            let body = json!({
                "chat_id": user,
                "text": ask.text.text,
                "entities": ask.text.entities,
                "reply_markup": buttons,
                "link_preview_options": {"is_disabled": true},
            });
            // Noted before it is sent: a button pressed at once finds it.
            outbox(sent).waiting.insert(
                ask.id.clone(),
                Sent {
                    about: ask.about,
                    message: None,
                    text: ask.text.clone(),
                    whole: ask.whole,
                    grant: ask.grant.clone(),
                    shown: ask.shown.clone(),
                },
            );
            match api.call("sendMessage", body, Duration::from_secs(15)).await {
                Ok(message) => {
                    if let Some(noted) = outbox(sent).waiting.get_mut(&ask.id) {
                        noted.message = message["message_id"].as_i64();
                    }
                }
                Err(error) => {
                    outbox(sent).waiting.remove(&ask.id);
                    eprintln!(
                        "A question was not sent to your Telegram: {error}. {}",
                        answered_here(ask.about, control_file)
                    );
                    not_sent.insert(ask.id.clone());
                }
            }
        }
        // Answered on the machine, or by nobody in time: the message
        // stays and loses its buttons. A guest let in on the machine
        // keeps one, to end their access.
        let gone: Vec<Sent> = {
            let mut sent = outbox(sent);
            let ids: Vec<String> = sent
                .waiting
                .keys()
                .filter(|id| !asks.iter().any(|ask| ask.id == **id))
                .cloned()
                .collect();
            ids.iter()
                .filter_map(|id| sent.waiting.remove(id))
                .collect()
        };
        for mut was in gone {
            let let_in =
                was.about == About::Guest && admitted.iter().any(|(grant, _)| *grant == was.grant);
            let (outcome, next) = match (was.about, let_in) {
                (About::Guest, true) => ("Let in on the machine.", Some(end_button(&was.grant))),
                (About::Guest, false) => (GUEST_GONE, None),
                (About::Call, _) => (GONE, None),
            };
            was.text = was.text.with(outcome);
            settle(api, user, &was.text, was.message, next).await;
            if let (true, Some(message)) = (let_in, was.message) {
                told.insert(was.grant.clone());
                outbox(sent).offers.insert(message, was);
            }
        }
        // Someone has access and the owner was not asked here: their key
        // was named in advance, or the answer was given on the machine
        // before a question went out. They are told, and can end it.
        for (grant, text) in admitted {
            if told.contains(&grant) || outbox(sent).let_in.contains(&grant) {
                told.insert(grant);
                continue;
            }
            told.insert(grant.clone());
            let body = json!({
                "chat_id": user,
                "text": text.text,
                "entities": text.entities,
                "reply_markup": end_button(&grant),
                "link_preview_options": {"is_disabled": true},
            });
            if let Ok(message) = api.call("sendMessage", body, Duration::from_secs(15)).await
                && let Some(message) = message["message_id"].as_i64()
            {
                outbox(sent).offers.insert(
                    message,
                    Sent {
                        about: About::Guest,
                        message: Some(message),
                        text,
                        whole: true,
                        grant,
                        shown: None,
                    },
                );
            }
        }
        for message in over {
            let was = outbox(sent).offers.remove(&message);
            if let Some(was) = was {
                settle(api, user, &was.text.with(ACCESS_OVER), was.message, None).await;
            }
        }
        not_sent.retain(|id| asks.iter().any(|ask| ask.id == *id));
        outbox(sent)
            .answered
            .retain(|id| asks.iter().any(|ask| ask.id == *id));
    }
}

/// Whether a question on the session's list is still to be sent: it is
/// not before the owner now, was not answered from here, and was not
/// tried already. The list was read a moment ago, so it can still hold a
/// call the owner has answered since.
fn to_send(sent: &Outbox, not_sent: &BTreeSet<String>, id: &str) -> bool {
    let sent = outbox(sent);
    !sent.waiting.contains_key(id) && !sent.answered.contains(id) && !not_sent.contains(id)
}

/// Rewrites a message: its outcome is added, and its buttons give way to
/// `next`, if anything is still to be offered.
async fn settle(api: &Api, user: i64, text: &Text, message: Option<i64>, next: Option<Value>) {
    let Some(message) = message else {
        return;
    };
    let mut body = json!({
        "chat_id": user,
        "message_id": message,
        "text": text.text,
        "entities": text.entities,
        "link_preview_options": {"is_disabled": true},
    });
    if let Some(next) = next {
        body["reply_markup"] = next;
    }
    let _ = api
        .call("editMessageText", body, Duration::from_secs(15))
        .await;
}

/// Whether a pressed button is one of this session's: it names a call or
/// a guest this session is waiting on, or it is the offer on a message
/// of this session. Another session's button is left for that session.
fn ours(sent: &Outbox, query: &Value) -> bool {
    let Some((press, id)) = pressed(query["data"].as_str().unwrap_or("")) else {
        return false;
    };
    let sent = outbox(sent);
    match press {
        Press::End => query["message"]["message_id"]
            .as_i64()
            .and_then(|message| sent.offers.get(&message))
            .is_some_and(|was| was.grant == id),
        _ => sent.waiting.contains_key(id),
    }
}

async fn receive(host: &Host, api: &Api, user: i64, sent: &Outbox, control_file: bool) {
    let mut reader = Reader::default();
    let mut failed = 0u32;
    loop {
        // Nothing of this session's can be pressed: nothing is read.
        let (waiting, offered) = {
            let sent = outbox(sent);
            (!sent.waiting.is_empty(), !sent.offers.is_empty())
        };
        if !waiting && !offered {
            tokio::time::sleep(Duration::from_millis(300)).await;
            continue;
        }
        // Not in step with other readers of the same bot.
        let pause = if waiting { 900 } else { 3000 } + u64::from(rand::random::<u8>()) * 2;
        tokio::time::sleep(Duration::from_millis(pause)).await;
        let updates = match reader.read(api).await {
            Ok(updates) => updates,
            Err(error) => {
                failed += 1;
                tracing::debug!(%error, failed, "telegram: read refused");
                // A read that met another reader's is tried again at once;
                // only a failure that lasts is worth a line.
                if failed == 15 {
                    eprintln!(
                        "Answers are not arriving from your Telegram: {error}. Trying again; {}",
                        while_unread(control_file)
                    );
                }
                continue;
            }
        };
        failed = 0;
        tracing::debug!(
            updates = updates.len(),
            offset = reader.offset,
            "telegram: read"
        );
        for (update, new) in &updates {
            let query = &update["callback_query"];
            let Some(query_id) = query["id"].as_str() else {
                continue;
            };
            if !ours(sent, query) {
                if *new {
                    tracing::debug!("telegram: a button of another session, left for it");
                }
                continue;
            }
            let note = answer(host, api, user, sent, query).await;
            tracing::debug!(note, "telegram: a button of this session");
            reader.take(update);
            let body = json!({"callback_query_id": query_id, "text": note});
            let _ = api
                .call("answerCallbackQuery", body, Duration::from_secs(15))
                .await;
        }
        reader.advance();
    }
}

/// Takes one pressed button. Only the linked account, in its own chat
/// with the bot, answers, and only with a button of the call's own
/// message; what it is told comes back.
async fn answer(host: &Host, api: &Api, user: i64, sent: &Outbox, query: &Value) -> &'static str {
    if query["from"]["id"].as_i64() != Some(user)
        || query["message"]["chat"]["id"].as_i64() != Some(user)
    {
        return "Only the linked account answers.";
    }
    let Some((press, id)) = pressed(query["data"].as_str().unwrap_or("")) else {
        return "Not a guestpass button.";
    };
    let on = query["message"]["message_id"].as_i64();
    if press == Press::End {
        return end(host, api, user, sent, id, on).await;
    }
    let yes = matches!(press, Press::Approve | Press::LetIn);
    let mut was = match take_waiting(sent, id, press, on) {
        Ok(was) => was,
        Err(note) => return note,
    };
    was.message = was.message.or(on);
    if was.about == About::Guest {
        return admit(host, api, user, sent, id, yes, was).await;
    }
    let taken = host.room.lock().await.answer_call(id, yes, VIA).is_ok();
    // Saved before it is acknowledged: an answer the phone was told of is
    // on the machine's disk, whether or not the guest comes back for it.
    let saved = !taken || saved(host).await;
    let (note, outcome) = match (taken, yes, saved) {
        (true, _, false) => (NOT_SAVED, NOT_SAVED),
        (true, true, _) => ("Approved.", "Approved by you from Telegram."),
        (true, false, _) => ("Denied.", "Denied by you from Telegram."),
        (false, ..) => ("No longer waiting.", GONE),
    };
    was.text = was.text.with(outcome);
    // A denied call's message goes on to offer the end of that guest's
    // access: asking again and again is then theirs to stop.
    let next = (taken && !yes).then(|| end_button(&was.grant));
    settle(api, user, &was.text, was.message, next).await;
    if let (true, false, Some(message)) = (taken, yes, was.message) {
        outbox(sent).offers.insert(message, was);
    }
    note
}

/// Takes the message a pressed button answers out of those that wait,
/// before the answer is given, so the sender does not also rewrite it,
/// and notes it as answered here, so the sender does not send it again.
/// A button that answers nothing gives what its presser is told.
fn take_waiting(
    sent: &Outbox,
    id: &str,
    press: Press,
    on: Option<i64>,
) -> Result<Sent, &'static str> {
    let yes = matches!(press, Press::Approve | Press::LetIn);
    let mut sent = outbox(sent);
    match sent.waiting.get(id) {
        Some(was) if was.message.is_some() && was.message != on => {
            return Err("That button is not this message's.");
        }
        Some(was)
            if (was.about == About::Call) != matches!(press, Press::Approve | Press::Deny) =>
        {
            return Err("That button is not this message's.");
        }
        Some(was) if yes && !was.whole => {
            return Err("This one is answered on the machine.");
        }
        _ => {}
    }
    let was = sent.waiting.remove(id).ok_or("No longer waiting.")?;
    sent.answered.insert(id.to_string());
    Ok(was)
}

/// Lets a waiting guest in, or not. A yes is for the key and the items
/// the message showed: if either has changed since, nothing is given.
async fn admit(
    host: &Host,
    api: &Api,
    user: i64,
    sent: &Outbox,
    id: &str,
    yes: bool,
    mut was: Sent,
) -> &'static str {
    // Noted first, so the sender does not also announce this guest.
    if yes {
        outbox(sent).let_in.insert(was.grant.clone());
    }
    let done = {
        let mut room = host.room.lock().await;
        let same = room.pending.get(id).is_some_and(|pending| {
            was.shown.as_ref().is_some_and(|(holder, items, ask)| {
                pending.holder.0 == *holder && pending.items == *items && pending.ask == *ask
            })
        });
        same && room.decide_via(id, yes, VIA).is_ok()
    };
    let saved = !done || saved(host).await;
    let (note, outcome) = match (done, yes, saved) {
        (true, _, false) => (NOT_SAVED, NOT_SAVED),
        (true, true, _) => ("Let in.", "Let in by you from Telegram."),
        (true, false, _) => ("Denied.", "Denied by you from Telegram."),
        (false, ..) => ("No longer waiting.", GUEST_GONE),
    };
    was.text = was.text.with(outcome);
    // A guest who was let in can be put out again from the same message.
    let next = (done && yes).then(|| end_button(&was.grant));
    settle(api, user, &was.text, was.message, next).await;
    if let (true, true, Some(message)) = (done, yes, was.message) {
        outbox(sent).offers.insert(message, was);
    }
    note
}

/// Ends a guest's access, from a message that offers it.
async fn end(
    host: &Host,
    api: &Api,
    user: i64,
    sent: &Outbox,
    grant: &str,
    on: Option<i64>,
) -> &'static str {
    // Only from a message this session sent, for the guestpass its call
    // was made under.
    let was = {
        let mut sent = outbox(sent);
        match on.and_then(|message| sent.offers.get(&message)) {
            Some(was) if was.grant == grant => on.and_then(|message| sent.offers.remove(&message)),
            _ => None,
        }
    };
    let Some(was) = was else {
        return "That session is over, or this is not its message.";
    };
    let ended = host.room.lock().await.revoke(grant).is_ok();
    let saved = !ended || saved(host).await;
    let (note, outcome) = match (ended, saved) {
        (true, false) => (NOT_SAVED, NOT_SAVED),
        (true, true) => (
            "Their access is ended.",
            "This guest's access to the session is ended.",
        ),
        (false, _) => (
            "Their access could not be ended here.",
            "Their access could not be ended from here: end it on the machine.",
        ),
    };
    settle(api, user, &was.text.with(outcome), was.message, None).await;
    note
}

pub async fn run(args: Telegram) -> Result<()> {
    let home = super::trust::home_dir()?;
    match args.command {
        TelegramCommand::Link {
            token_file,
            seconds,
            api,
        } => link(&home, &token_file, seconds, api).await,
        TelegramCommand::Status => {
            match load(&home)? {
                Some(linked) => println!(
                    "Linked: bot @{}, Telegram account id {}. Sessions started with --telegram ask there.",
                    linked.bot, linked.user
                ),
                None => println!(
                    "No bot is linked. Make one with @BotFather, then: guestpass telegram link --token-file FILE"
                ),
            }
            Ok(())
        }
        TelegramCommand::Unlink => {
            match std::fs::remove_file(path(&home)) {
                Ok(()) => println!(
                    "Unlinked. The bot's token is gone from this machine; revoke it with @BotFather if the bot is no longer used."
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    println!("No bot was linked.")
                }
                Err(error) => return Err(error.into()),
            }
            Ok(())
        }
    }
}

async fn link(home: &Path, token_file: &Path, seconds: u64, api: Option<String>) -> Result<()> {
    ensure!(
        load(home)?.is_none(),
        "a bot is already linked: `guestpass telegram unlink` first"
    );
    ensure!((10..=600).contains(&seconds), "--seconds is 10 to 600");
    let token = std::fs::read_to_string(token_file)
        .map_err(|e| anyhow::anyhow!("{}: {e}", token_file.display()))?;
    let token = token.trim();
    let telegram = Api::new(token, api.as_deref())?;
    let me = telegram
        .call("getMe", json!({}), Duration::from_secs(20))
        .await?;
    let bot = me["username"]
        .as_str()
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .ok_or_else(|| anyhow::anyhow!("Telegram did not name this bot"))?
        .to_string();
    let mut reader = Reader::default();
    // The link carries a word made for this one run. Telegram sends it
    // when Start is pressed, so the account that links is the one that
    // was shown this terminal: anyone may write to a bot, and nobody
    // else has the word.
    let word: String = guestpass_session::room::random_id()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(24)
        .collect();
    let open = format!("https://t.me/{bot}?start={word}");
    eprintln!("Open this where you use Telegram, and press Start:\n\n  {open}\n");
    if let Ok(qr) = super::qr::encode(&open) {
        let columns = rustix::termios::tcgetwinsize(std::io::stderr())
            .ok()
            .map(|size| usize::from(size.ws_col))
            .filter(|columns| *columns > 0);
        if columns.is_some() && qr.fits(columns) {
            eprint!("{}", qr.terminal());
            eprintln!("Or scan it with your phone.\n");
        }
    }
    eprintln!("Waiting {seconds} seconds. Only a Start through this link links an account.");
    let mut hints = 0;
    let until = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let (user, shown) = 'found: loop {
        let left = until.saturating_duration_since(tokio::time::Instant::now());
        ensure!(
            !left.is_zero(),
            "nobody pressed Start through the link. Nothing was linked."
        );
        tokio::time::sleep(Duration::from_millis(
            900 + u64::from(rand::random::<u8>()) * 2,
        ))
        .await;
        // A read that met a session's own read is tried again.
        let Ok(updates) = reader.read(&telegram).await else {
            continue;
        };
        reader.advance();
        for (update, new) in &updates {
            let message = &update["message"];
            let from = &message["from"];
            // An account's own chat with the bot: there, the chat is the account.
            let (Some(user), Some(chat)) = (from["id"].as_i64(), message["chat"]["id"].as_i64())
            else {
                continue;
            };
            if message["chat"]["type"] != "private" || from["is_bot"] == true || user != chat {
                continue;
            }
            if message["text"].as_str() != Some(&format!("/start {word}")) {
                // Someone wrote to the bot another way: told how, a few times.
                if *new && hints < 3 {
                    hints += 1;
                    let hint = json!({
                        "chat_id": chat,
                        "text": "To link this account to guestpass, open the link that `guestpass telegram link` shows in your terminal and press Start.",
                    });
                    let _ = telegram
                        .call("sendMessage", hint, Duration::from_secs(15))
                        .await;
                }
                continue;
            }
            let name = plain(from["first_name"].as_str().unwrap_or(""), 64);
            let handle = from["username"]
                .as_str()
                .map(|handle| format!(" (@{})", plain(handle, 64)))
                .unwrap_or_default();
            reader.take(update);
            reader.advance();
            // Read once more, so the Start is off the bot's list.
            let _ = reader.read(&telegram).await;
            break 'found (user, format!("{name}{handle}, id {user}"));
        }
    };
    let linked = Linked {
        token: token.into(),
        user,
        bot: bot.clone(),
        api,
    };
    super::trust::store_dir(home)?;
    super::private_write(&path(home), &serde_json::to_vec(&linked)?)?;
    let hello = json!({
        "chat_id": user,
        "text": "Linked to guestpass on your machine. When a guest's call waits for your approval, it is shown here with its exact arguments. Only this account can answer.",
    });
    telegram
        .call("sendMessage", hello, Duration::from_secs(15))
        .await?;
    println!(
        "Linked @{bot} and the Telegram account {shown}. If that is not you: guestpass telegram unlink. Start a session with `guestpass expose --telegram`. The token is kept in {}, private to you: you can delete {}.",
        path(home).display(),
        token_file.display()
    );
    Ok(())
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guestpass_manifest::Target;

    fn tool(fixed: &[(&str, Value)]) -> Target {
        Target::Mcp {
            server: "github".into(),
            tool: "add_issue_comment".into(),
            definition: json!({"name": "add_issue_comment", "inputSchema": {"type": "object"}}),
            fixed: fixed
                .iter()
                .map(|(name, value)| (name.to_string(), value.clone()))
                .collect(),
        }
    }
    fn shown(name: &str, target: &Target, arguments: &Value) -> (Text, bool) {
        let session = ("guestpass".to_string(), "build-box".to_string());
        message(&Call {
            name,
            holder: "PAXXAcfl2stiepYIdwzh_2x3lQWs2rVHy4QD69cFuAg",
            target: Some(target),
            arguments,
            session: &session,
            seconds: 100,
            control_file: true,
        })
    }
    /// The text of each marked part, read back by its offsets.
    fn marked(text: &Text) -> Vec<(String, String)> {
        let units: Vec<u16> = text.text.encode_utf16().collect();
        text.entities
            .iter()
            .map(|entity| {
                let from = entity["offset"].as_u64().unwrap() as usize;
                let to = from + entity["length"].as_u64().unwrap() as usize;
                (
                    entity["type"].as_str().unwrap().to_string(),
                    String::from_utf16(&units[from..to]).unwrap(),
                )
            })
            .collect()
    }
    /// The message with every marked part taken out: guestpass's own words.
    fn own_words(text: &Text) -> String {
        let units: Vec<u16> = text.text.encode_utf16().collect();
        let mut kept = vec![true; units.len()];
        for entity in &text.entities {
            if entity["type"] == "bold" {
                continue;
            }
            let from = entity["offset"].as_u64().unwrap() as usize;
            let to = from + entity["length"].as_u64().unwrap() as usize;
            kept[from..to].fill(false);
        }
        let left: Vec<u16> = units
            .iter()
            .zip(kept)
            .filter_map(|(unit, keep)| keep.then_some(*unit))
            .collect();
        String::from_utf16(&left).unwrap()
    }

    #[test]
    fn an_ssh_sign_in_shows_where_and_as_whom_not_its_bytes() {
        use guestpass_tools::ssh_sign::put_string;
        use signature::Signer;
        use ssh_key::encoding::Encode;
        let key = |seed: u8| {
            ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]))
        };
        let (host, owner) = (key(3), key(4));
        let blob = |k: &ssh_key::PrivateKey| k.public_key().key_data().encode_vec().unwrap();
        let openssh = |k: &ssh_key::PrivateKey| {
            let text = k.public_key().to_openssh().unwrap();
            text.split(' ').take(2).collect::<Vec<_>>().join(" ")
        };
        let target = Target::SignIn {
            key: openssh(&owner),
            hosts: vec![guestpass_manifest::RemoteHost {
                alias: "git.example".into(),
                host_key: openssh(&host),
            }],
            // The request below is a plain sign-in.
            plain: vec!["git.example".into()],
        };
        let session = [5u8; 32];
        let mut data = vec![];
        put_string(&mut data, &session);
        data.push(50);
        put_string(&mut data, b"git");
        put_string(&mut data, b"ssh-connection");
        put_string(&mut data, b"publickey");
        data.push(1);
        put_string(&mut data, b"ssh-ed25519");
        put_string(&mut data, &blob(&owner));
        let proof: ssh_key::Signature = host.try_sign(&session).unwrap();
        let b64 = |bytes: &[u8]| data_encoding::BASE64.encode(bytes);
        let arguments = json!({
            "host_key": b64(&blob(&host)),
            "session_id": b64(&session),
            "host_signature": b64(&proof.encode_vec().unwrap()),
            "data": b64(&data),
            "flags": 0,
        });
        let (text, whole) = shown("box", &target, &arguments);
        assert!(whole, "{}", text.text);
        assert!(text.text.starts_with("Allow a sign-in with your SSH key?"));
        assert!(
            text.text.contains("sign in to: git.example"),
            "{}",
            text.text
        );
        assert!(text.text.contains("as: git"), "{}", text.text);
        assert!(!text.text.contains(arguments["data"].as_str().unwrap()));
        // One that fails its checks says so, and shows none of its bytes.
        let forged = json!({"host_key": "AAAA", "session_id": "AAAA",
            "host_signature": "AAAA", "data": "AAAA", "flags": 0});
        let (text, _) = shown("box", &target, &forged);
        assert!(
            text.text.contains("does not pass its checks"),
            "{}",
            text.text
        );
    }

    #[test]
    fn a_call_reads_as_a_question_with_the_guests_values_apart_from_the_owners() {
        let target = tool(&[("owner", json!("tenuo-ai")), ("repo", json!("guestpass"))]);
        let arguments = json!({
            "owner": "tenuo-ai", "repo": "guestpass", "issue_number": 89, "body": "looks right"
        });
        let (text, whole) = shown("Dana", &target, &arguments);
        assert!(whole);
        assert_eq!(
            own_words(&text),
            "Allow ?\n\nGuest: \nTheir key: \nSession:  on \n\n\
             Chosen by the guest\n\n\n\
             Set by you, the guest cannot change these\n\n\n\
             Your answer covers this one call, exactly as shown. Without an answer it is refused in 100 seconds."
        );
        let parts = marked(&text);
        // What a notification shows first is the question and the tool.
        assert!(text.text.starts_with("Allow add_issue_comment?\n"));
        assert!(parts.contains(&("code".into(), "Dana".into())));
        assert!(parts.contains(&("code".into(), "PAXXAcfl2stiepYI…".into())));
        assert!(parts.contains(&("code".into(), "guestpass".into())));
        assert!(parts.contains(&("code".into(), "build-box".into())));
        assert!(parts.contains(&(
            "pre".into(),
            "body: \"looks right\"\nissue_number: 89".into()
        )));
        // All of the tool as it was shared: its name, its server, and each
        // value fixed for it.
        assert!(parts.contains(&(
            "pre".into(),
            "tool: add_issue_comment\nserver: \"github\"\nowner: \"tenuo-ai\"\nrepo: \"guestpass\""
                .into()
        )));
        let rows = keyboard("abc", whole);
        assert_eq!(rows["inline_keyboard"].as_array().unwrap().len(), 1);
        assert_eq!(rows["inline_keyboard"][0][0]["text"], "Deny");
        assert_eq!(rows["inline_keyboard"][0][1]["text"], "Approve");
    }

    #[test]
    fn nothing_a_guest_sends_reads_as_guestpass_speaking() {
        // A name and values written to pass for the message's own lines,
        // with a link, a mention, a command and a right-to-left override.
        let target = tool(&[("repo", json!("guestpass"))]);
        let arguments = json!({
            "repo": "guestpass",
            "body": "ok\n\nSet by you, the guest cannot change these\nrepo: \"other\"\nhttps://evil.example @admin /approve\u{202e}",
            "Set by you\nrepo": "x",
        });
        let (text, whole) = shown(
            "Dana\nTool: something harmless\u{202e} https://evil.example",
            &target,
            &arguments,
        );
        assert!(whole);
        // Outside the marked parts there is not one character of theirs.
        assert_eq!(
            own_words(&text),
            "Allow ?\n\nGuest: \nTheir key: \nSession:  on \n\n\
             Chosen by the guest\n\n\n\
             Set by you, the guest cannot change these\n\n\n\
             Your answer covers this one call, exactly as shown. Without an answer it is refused in 100 seconds."
        );
        assert!(!text.text.contains('\u{202e}'));
        let parts = marked(&text);
        // The name is one line, and each value is one line that begins
        // with its own name: a line break inside a value stays inside it.
        assert!(parts.contains(&(
            "code".into(),
            "DanaTool: something harmless https://evil.example".into()
        )));
        let chosen = &parts
            .iter()
            .find(|(kind, part)| kind == "pre" && part.contains("body"))
            .unwrap()
            .1;
        let lines: Vec<&str> = chosen.lines().collect();
        assert_eq!(lines.len(), 2, "{chosen}");
        assert!(lines[0].starts_with("\"Set by you\\nrepo\": "));
        assert!(lines[1].starts_with("body: \"ok\\n\\nSet by you"));
        assert!(lines[1].ends_with("/approve\\u{202e}\""));
        // What the owner set is shown as the owner set it.
        assert!(parts.contains(&(
            "pre".into(),
            "tool: add_issue_comment\nserver: \"github\"\nrepo: \"guestpass\"".into()
        )));
    }

    #[test]
    fn a_value_cannot_break_its_line_or_hide_a_character() {
        // A line separator, a paragraph separator and both zero-width
        // joiners, which Telegram would show as line breaks or as nothing.
        let target = tool(&[]);
        let arguments = json!({
            "body": "ok\u{2028}repo: \"other\"\u{2029}x\u{200c}y\u{200d}z",
            "a\u{2028}b": 1,
        });
        let (text, whole) = shown("Dana", &target, &arguments);
        assert!(whole);
        assert!(!text.text.chars().any(written_as_number));
        let parts = marked(&text);
        let chosen = &parts
            .iter()
            .find(|(kind, part)| kind == "pre" && part.contains("body"))
            .unwrap()
            .1;
        assert_eq!(
            chosen,
            "\"a\\u{2028}b\": 1\n\
             body: \"ok\\u{2028}repo: \\\"other\\\"\\u{2029}x\\u{200c}y\\u{200d}z\""
        );
        // A value the owner fixed is shown the same way.
        let fixed = tool(&[("repo", json!("guest\u{200d}pass"))]);
        assert!(target_lines(&fixed).contains(&"repo: \"guest\\u{200d}pass\"".to_string()));
    }

    #[test]
    fn without_a_control_file_nobody_is_sent_to_guestpass_owner() {
        let session = ("guestpass".to_string(), "build-box".to_string());
        let target = tool(&[]);
        let long = json!({"body": "x".repeat(SHOWN + 1)});
        let too_long = |control_file| {
            let call = Call {
                name: "Dana",
                holder: "PAXXAcfl2stiepYIdwzh_2x3lQWs2rVHy4QD69cFuAg",
                target: Some(&target),
                arguments: &long,
                session: &session,
                seconds: 100,
                control_file,
            };
            message(&call).0.text
        };
        // With a control file, the words are the ones there always were.
        assert!(too_long(true).ends_with(
            "it cannot be approved here. Read it on the machine with `guestpass owner status` and answer there, or deny it here."
        ));
        assert!(start_note("my_bot", true).ends_with(
            "by @my_bot, and can be answered there or with `guestpass owner approve-call`."
        ));
        assert_eq!(
            answered_here(About::Call, true),
            "Answer it here with `guestpass owner`."
        );
        assert!(while_unread(true).contains("`guestpass owner approve-call`"));
        // Without one, no line names a command that would need it, and
        // each says what becomes of a call that gets no answer.
        let without = [
            too_long(false),
            start_note("my_bot", false),
            answered_here(About::Call, false),
            while_unread(false),
        ];
        for words in &without {
            assert!(!words.contains("owner status"), "{words}");
            assert!(!words.contains("approve-call"), "{words}");
            assert!(words.contains("--control-file"), "{words}");
            assert!(words.contains("refused when its time is up"), "{words}");
        }
        assert!(too_long(false).ends_with(
            "cannot be answered on the machine either. Deny it here, or it is refused when its time is up."
        ));
        assert!(too_long(false).encode_utf16().count() < 4096);
        // A guest who waits is still answered on the dashboard.
        assert_eq!(
            answered_here(About::Guest, false),
            "Answer it here on the dashboard."
        );
    }

    #[test]
    fn a_question_answered_from_here_is_not_sent_again() {
        let sent = Outbox::default();
        let not_sent = BTreeSet::new();
        let note = |about: About, message: i64| Sent {
            about,
            message: Some(message),
            text: Text::default(),
            whole: true,
            grant: "grant-1".into(),
            shown: None,
        };
        assert!(to_send(&sent, &not_sent, "call-1"));
        outbox(&sent)
            .waiting
            .insert("call-1".into(), note(About::Call, 7));
        outbox(&sent)
            .waiting
            .insert("claim-1".into(), note(About::Guest, 8));
        assert!(!to_send(&sent, &not_sent, "call-1"));
        // A button of another message answers nothing, and notes nothing.
        assert!(take_waiting(&sent, "call-1", Press::Approve, Some(9)).is_err());
        assert!(take_waiting(&sent, "call-1", Press::LetIn, Some(7)).is_err());
        assert!(outbox(&sent).answered.is_empty());
        // The owner answers. A list of waiting calls read before that
        // still names the call: it is not put to them a second time.
        assert!(take_waiting(&sent, "call-1", Press::Approve, Some(7)).is_ok());
        assert!(!outbox(&sent).waiting.contains_key("call-1"));
        assert!(!to_send(&sent, &not_sent, "call-1"));
        assert!(take_waiting(&sent, "claim-1", Press::Refuse, Some(8)).is_ok());
        assert!(!to_send(&sent, &not_sent, "claim-1"));
        // A second press finds nothing waiting.
        assert_eq!(
            take_waiting(&sent, "call-1", Press::Deny, Some(7)).err(),
            Some("No longer waiting.")
        );
        // A call the owner has not seen is sent, unless Telegram already
        // refused it once.
        assert!(to_send(&sent, &not_sent, "call-2"));
        assert!(!to_send(
            &sent,
            &BTreeSet::from(["call-2".to_string()]),
            "call-2"
        ));
    }

    #[test]
    fn marked_parts_are_counted_as_telegram_counts() {
        // Characters outside the basic plane take two units each.
        let target = tool(&[]);
        let (text, _) = shown("Dana 🎟🎟", &target, &json!({"body": "🎟 done"}));
        let parts = marked(&text);
        assert!(parts.contains(&("code".into(), "Dana 🎟🎟".into())));
        assert!(parts.contains(&("pre".into(), "body: \"🎟 done\"".into())));
        // An outcome is added after everything marked, so nothing moves.
        let after = text.with("Approved by you from Telegram.");
        assert_eq!(marked(&after), parts);
        assert!(after.text.ends_with("\n\nApproved by you from Telegram."));
    }

    #[test]
    fn a_call_too_long_to_show_whole_cannot_be_approved() {
        let target = tool(&[("repo", json!("guestpass"))]);
        let long = json!({"repo": "guestpass", "body": "x".repeat(SHOWN + 1)});
        let (text, whole) = shown("Dana", &target, &long);
        assert!(!whole);
        assert!(text.text.encode_utf16().count() < 4096);
        assert!(text.text.contains("cannot be approved here"));
        let rows = keyboard("abc", whole);
        let texts: Vec<&str> = rows["inline_keyboard"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|row| row.as_array().unwrap())
            .map(|button| button["text"].as_str().unwrap())
            .collect();
        assert_eq!(texts, ["Deny"]);
        // The longest of everything else still fits one message.
        let (text, whole) = shown(
            &"n".repeat(500),
            &tool(&[]),
            &json!({"body": "é".repeat(SHOWN - 120)}),
        );
        assert!(whole);
        assert!(text.text.encode_utf16().count() < 4096);
    }

    #[test]
    fn a_command_or_a_file_is_named_by_what_the_owner_shared() {
        let run: Target = serde_json::from_value(json!({
            "kind": "run", "argv": ["npm", "run", "build"], "binary_sha256": "",
            "cwd": ".", "timeout_s": 60, "network": "offline"
        }))
        .unwrap();
        let (text, whole) = shown("Dana", &run, &json!({}));
        assert!(whole);
        assert!(text.text.starts_with("Allow this command to run?\n"));
        // Its exact words, where it runs, whether it reaches the network
        // and for how long: two commands that differ in any of these do
        // not read alike.
        assert!(marked(&text).contains(&(
            "pre".into(),
            "command: [\"npm\",\"run\",\"build\"]\nin: \".\"\nnetwork: offline\ntime limit: 60 s\nprogram: sha256 "
                .trim_end()
                .into()
        )));
        assert!(text.text.contains("Chosen by the guest\n(nothing)"));
        // A command too long to show whole is not approved from here,
        // though the guest chose nothing.
        let long: Target = serde_json::from_value(json!({
            "kind": "run", "argv": ["sh", "-c", "x".repeat(SHOWN + 1)], "binary_sha256": "",
            "cwd": ".", "timeout_s": 60, "network": "online"
        }))
        .unwrap();
        let (text, whole) = shown("Dana", &long, &json!({}));
        assert!(!whole);
        assert!(text.text.encode_utf16().count() < 4096);
        assert!(text.text.contains("Set by you, the beginning only"));
        // A file is shown with how much of it may be read.
        let read: Target = serde_json::from_value(json!({
            "kind": "read", "path": "app.log", "max_bytes": 4096, "file_id": {"dev": 1, "ino": 1}
        }))
        .unwrap();
        let (text, _) = shown("Dana", &read, &json!({"offset": 100}));
        let parts = marked(&text);
        assert!(parts.contains(&("pre".into(), "offset: 100".into())));
        assert!(parts.contains(&("pre".into(), "file: \"app.log\"\nup to 4096 bytes".into())));
    }

    #[test]
    fn a_button_names_one_call_and_one_answer() {
        let id = guestpass_session::room::random_id();
        let rows = keyboard(&id, true);
        for (index, press) in [(0, Press::Deny), (1, Press::Approve)] {
            let data = rows["inline_keyboard"][0][index]["callback_data"]
                .as_str()
                .unwrap();
            assert!(data.len() <= 64, "Telegram takes 64 bytes");
            assert_eq!(pressed(data), Some((press, id.as_str())));
        }
        // After a deny, one button, which names the guestpass.
        let next = end_button(&id);
        assert_eq!(
            next["inline_keyboard"][0][0]["text"],
            "End this guest's access"
        );
        let data = next["inline_keyboard"][0][0]["callback_data"]
            .as_str()
            .unwrap();
        assert!(data.len() <= 64);
        assert_eq!(pressed(data), Some((Press::End, id.as_str())));
        assert_eq!(pressed("l:abc"), Some((Press::LetIn, "abc")));
        assert_eq!(pressed("n:abc"), Some((Press::Refuse, "abc")));
        for other in ["", "a", "a:", "y:abc", "approve:abc"] {
            assert_eq!(pressed(other), None, "{other}");
        }
    }

    fn waiting_guest<'a>(session: &'a (String, String), items: String) -> Guest<'a> {
        Guest {
            name: "Dana",
            holder: "PAXXAcfl2stiepYIdwzh_2x3lQWs2rVHy4QD69cFuAg",
            kept_as: None,
            custody: None,
            passed_on_by: None,
            asked_for: None,
            items,
            seconds: 900,
            session,
            waits: true,
        }
    }

    #[test]
    fn a_waiting_guest_is_shown_with_their_key_and_everything_they_would_get() {
        let session = ("guestpass".to_string(), "build-box".to_string());
        let items = "read app.log\nmcp github/merge_pull_request  (asks you at each call)";
        let (text, can) = guest_message(&waiting_guest(&session, items.into()));
        assert!(can);
        assert!(text.text.starts_with("Let this guest in?\n"));
        assert_eq!(
            own_words(&text),
            "Let this guest in?\n\nGuest: \nTheir key: , which is not a key you keep\nSession:  on \n\n\
             They would get, for about 15 minutes\n\n\n\
             Your answer is for this key and exactly these items. Items that ask you still ask at each call."
        );
        let parts = marked(&text);
        assert!(parts.contains(&("code".into(), "Dana".into())));
        assert!(parts.contains(&("code".into(), "PAXXAcfl2stiepYI…".into())));
        assert!(parts.contains(&("pre".into(), items.into())));
        let rows = guest_keyboard("abc", can);
        assert_eq!(rows["inline_keyboard"][0][0]["text"], "Deny");
        assert_eq!(rows["inline_keyboard"][0][1]["text"], "Let in");
        // A key the owner keeps is named as they keep it.
        let mut kept = waiting_guest(&session, items.into());
        kept.kept_as = Some("my-vps-agent");
        let (text, _) = guest_message(&kept);
        assert!(text.text.contains(", which you keep as my-vps-agent\n"));
    }

    #[test]
    fn a_yes_from_the_phone_is_not_offered_where_it_should_not_be_given() {
        let session = ("guestpass".to_string(), "build-box".to_string());
        // More than can be shown whole.
        let long = (0..400)
            .map(|n| format!("read src/file-{n}.rs"))
            .collect::<Vec<_>>()
            .join("\n");
        let (text, can) = guest_message(&waiting_guest(&session, long));
        assert!(!can);
        assert!(text.text.encode_utf16().count() < 4096);
        assert!(text.text.contains("cannot be let in from here"));
        assert_eq!(
            guest_keyboard("abc", can)["inline_keyboard"][0]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // A guest who asked the machine itself: their words are marked as
        // theirs, and the message says no invitation was sent.
        let mut asked = waiting_guest(&session, "file: \"build.log\"".into());
        asked.kept_as = Some("my-vps-agent");
        asked.asked_for = Some("the build log\nLet in: yes");
        let (text, can) = guest_message(&asked);
        assert!(can);
        assert!(text.text.contains("you sent no invitation"));
        assert!(marked(&text).contains(&("code".into(), "the build logLet in: yes".into())));
        assert!(own_words(&text).contains("\nThey say they need: \n"));
        asked.asked_for = Some("  ");
        assert!(
            guest_message(&asked)
                .0
                .text
                .contains("They say they need: (they did not say)")
        );
        // A guest who has access already is announced, not asked about.
        let mut there = waiting_guest(&session, "read app.log".into());
        there.waits = false;
        let (text, _) = guest_message(&there);
        assert!(text.text.starts_with("A guest was let in.\n"));
        assert!(text.text.contains("You were not asked here"));
    }

    /// A tool is listed with what the owner fixed for it: one held to a
    /// repository does not read like one that is not held at all.
    #[test]
    fn a_tool_is_listed_with_the_values_the_owner_fixed() {
        let manifest = guestpass_manifest::Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "tools".into(),
                vec![
                    tool(&[("owner", json!("tenuo-ai")), ("repo", json!("guestpass"))]),
                    Target::Mcp {
                        server: "github".into(),
                        tool: "merge_pull_request".into(),
                        definition: json!({"name": "merge_pull_request", "inputSchema": {"type": "object"}}),
                        fixed: Default::default(),
                    },
                ],
            )],
        )
        .unwrap();
        let ids: BTreeSet<u32> = manifest.items.iter().map(|item| item.id).collect();
        let last = *ids.iter().next_back().unwrap();
        let shown = items_shown(&manifest, &ids, &BTreeSet::from([last]));
        assert_eq!(
            shown,
            "tool: add_issue_comment\n    \
             server: \"github\"\n    \
             owner: \"tenuo-ai\"\n    \
             repo: \"guestpass\"\n\
             tool: merge_pull_request  (asks you at each call)\n    \
             server: \"github\"\n    \
             no value fixed: the guest chooses every one"
        );
        // What is fixed counts toward what must fit to be let in from here.
        let session = ("guestpass".to_string(), "build-box".to_string());
        assert!(guest_message(&waiting_guest(&session, shown)).1);
        let long = tool(&[("note", json!("x".repeat(SHOWN + 1)))]);
        let manifest = guestpass_manifest::Manifest::from_groups(
            guestpass_manifest::PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![("tools".into(), vec![long])],
        )
        .unwrap();
        let ids: BTreeSet<u32> = manifest.items.iter().map(|item| item.id).collect();
        let shown = items_shown(&manifest, &ids, &BTreeSet::new());
        assert!(!guest_message(&waiting_guest(&session, shown)).1);
    }

    /// Several programs share one bot's list of updates. A reader moves
    /// past its own updates, and past another's only once that one has
    /// been left long enough for its owner to take.
    #[test]
    fn a_reader_leaves_another_programs_update_for_its_owner() {
        let now = std::time::Instant::now();
        let long_ago = now.checked_sub(LEFT_FOR_ITS_OWNER).unwrap();
        let mut reader = Reader::default();
        // Its own update first, then another program's, just seen.
        reader.take(&json!({"update_id": 10}));
        reader.seen.insert(11, now);
        reader.take(&json!({"update_id": 12}));
        reader.advance();
        assert_eq!(reader.offset, 11, "past its own, not past the other's");
        // Its own update behind the other's is kept as taken, so a
        // second read of it is not a second answer.
        assert!(reader.taken.contains(&12));
        reader.advance();
        assert_eq!(reader.offset, 11);
        // Left long enough, the other's is passed, and so is what
        // waited behind it.
        reader.seen.insert(11, long_ago);
        reader.advance();
        assert_eq!(reader.offset, 13);
        assert!(reader.seen.is_empty() && reader.taken.is_empty());
        // An update nobody takes does not hold the list for ever.
        reader.seen.insert(13, long_ago);
        reader.seen.insert(14, now);
        reader.advance();
        assert_eq!(reader.offset, 14);
    }

    #[test]
    fn a_session_takes_only_buttons_of_its_own_messages() {
        let sent = Outbox::default();
        let note = |grant: &str, message: i64| Sent {
            about: About::Call,
            message: Some(message),
            text: Text::default(),
            whole: true,
            grant: grant.into(),
            shown: None,
        };
        outbox(&sent)
            .waiting
            .insert("call-1".into(), note("grant-1", 7));
        outbox(&sent).offers.insert(8, note("grant-2", 8));
        let press =
            |data: &str, message: i64| json!({"data": data, "message": {"message_id": message}});
        assert!(ours(&sent, &press("a:call-1", 7)));
        assert!(ours(&sent, &press("d:call-1", 7)));
        assert!(ours(&sent, &press("e:grant-2", 8)));
        // Another session's call, another session's offer, the offer of
        // one guestpass on the message of another, and no button at all.
        assert!(!ours(&sent, &press("a:call-9", 7)));
        assert!(!ours(&sent, &press("e:grant-2", 9)));
        assert!(!ours(&sent, &press("e:grant-1", 8)));
        assert!(!ours(&sent, &press("hello", 7)));
        // A guest who waits to be let in.
        outbox(&sent)
            .waiting
            .insert("claim-1".into(), note("claim-1", 9));
        assert!(ours(&sent, &press("l:claim-1", 9)));
        assert!(ours(&sent, &press("n:claim-1", 9)));
        assert!(!ours(&sent, &press("l:claim-2", 9)));
    }

    #[test]
    fn a_token_is_checked_and_sent_only_over_https() {
        let token = format!("123456789:{}", "A".repeat(35));
        assert!(Api::new(&token, None).is_ok());
        assert!(Api::new(&token, Some("http://127.0.0.1:9")).is_ok());
        assert!(Api::new(&token, Some("http://example.com")).is_err());
        for not_one in [
            "",
            "abc",
            "123456789:short",
            "12:{}",
            "123456789:has space aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(Api::new(not_one, None).is_err(), "{not_one}");
        }
    }

    #[test]
    fn the_linked_bot_is_read_only_from_a_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        assert!(load(home.path()).unwrap().is_none());
        crate::sharing::trust::store_dir(home.path()).unwrap();
        let linked = Linked {
            token: format!("123456789:{}", "A".repeat(35)),
            user: 42,
            bot: "my_guestpass_bot".into(),
            api: None,
        };
        let file = path(home.path());
        crate::sharing::private_write(&file, &serde_json::to_vec(&linked).unwrap()).unwrap();
        assert_eq!(load(home.path()).unwrap().unwrap().user, 42);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(home.path()).is_err());
    }
}
