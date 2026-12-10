//! The grant manifest (spec §8.2).
//!
//! A manifest is the finite list of exact items the sharer approves. Items
//! are numbered `1..=N`, grouped by selector so each selector's items form a
//! contiguous range (§8.2.1). The canonical JSON form (RFC 8785) is hashed,
//! and that hash is what warrants and receipts commit to.
//!
//! Resolving selectors into items is a separate step; this crate only
//! models the result.

pub mod params;
pub use params::{
    ParamError, ParamSpec, format_run_command, parse_command_template, resolve_run_argv,
    run_input_schema, validate_template, verify_resolved_run_argv,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Format version of the manifest document.
pub const MANIFEST_VERSION: u32 = 1;

/// Ceiling on items per manifest, including step-up additions (§8.5).
pub const MAX_ITEMS: usize = 5_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ManifestError {
    #[error("the policy resolves to more than {MAX_ITEMS} items; it is too broad to approve")]
    TooManyItems,
    #[error("selector `{0}` appears in more than one group")]
    DuplicateSelector(String),
    #[error("could not serialize the manifest canonically: {0}")]
    Canonicalization(String),
}

/// Identity of a file at share time, so a swapped file is detected (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Offline,
    Online,
}

/// Public description of owner-bound command capabilities. Secret values and
/// source paths are held only in the host's execution context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGrants {
    pub destinations: Vec<String>,
    pub secret_env: Vec<String>,
}

impl HostGrants {
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.destinations.is_empty() {
            parts.push(format!("reach {}", self.destinations.join(", ")));
        }
        if !self.secret_env.is_empty() {
            parts.push(format!("secret env {}", self.secret_env.join(", ")));
        }
        parts.join("; ")
    }
}

/// The exact thing an item grants. Paths are canonical, project-relative,
/// `/`-separated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// A pinned upstream MCP tool. Fixed arguments are part of signed authority.
    Mcp {
        server: String,
        tool: String,
        definition: serde_json::Value,
        #[serde(default)]
        fixed: BTreeMap<String, serde_json::Value>,
    },
    EnvInfo,
    List {
        path: String,
        depth: u8,
    },
    Read {
        path: String,
        max_bytes: u64,
        file_id: FileId,
    },
    Stat {
        path: String,
    },
    Run {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_grants: Option<HostGrants>,
        argv: Vec<String>,
        /// Bounded template parameters substituted into `argv` placeholders
        /// (`{name}`) at call time. Omitted when empty so exact-argv manifests
        /// keep their exact canonical JSON and hash.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        params: BTreeMap<String, ParamSpec>,
        binary_sha256: String,
        cwd: String,
        timeout_s: u32,
        network: Network,
        /// Variables the run gets besides the allowlist (§9.2), such as
        /// `NX_DAEMON=false`; see [`run_env_allowed`]. Omitted when empty,
        /// so manifests without any keep their hash.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    /// A command run on a server over the owner's own SSH (spec §12). The
    /// server is named by its host key; nothing is installed on it.
    Remote {
        /// The short name the agent sees, such as `logs` or `restart`.
        name: String,
        host: RemoteHost,
        /// Run on the server exactly as given, after bounded parameters are
        /// filled in. No shell on the server parses any of it.
        argv: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        params: BTreeMap<String, ParamSpec>,
        /// Run under `sudo -n`: the server's `sudoers` decides.
        #[serde(default, skip_serializing_if = "is_false")]
        sudo: bool,
        timeout_s: u32,
    },
    /// Sign-ins with the owner's SSH key, asked for by `ssh` or `git` on
    /// the guest's side, to the listed hosts only. The key stays in the
    /// owner's SSH agent. Each sign-in is checked against the host key the
    /// server proved it holds in that very connection.
    SignIn {
        /// The owner's public key, as `ssh-ed25519 AAAA…`.
        key: String,
        hosts: Vec<RemoteHost>,
        /// Hosts whose servers do not offer host-bound sign-in
        /// (`publickey-hostbound-v00@openssh.com`), so a plain one is
        /// accepted there. Every other host needs a host-bound sign-in,
        /// which names the server's key in what is signed.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        plain: Vec<String>,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A server a remote item runs on: the name the owner's SSH configuration
/// knows it by, and the one host key it must present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHost {
    pub alias: String,
    /// One public key as `known_hosts` writes it: `ssh-ed25519 AAAA…`.
    pub host_key: String,
}

/// Longest remote item name.
pub const MAX_REMOTE_NAME: usize = 32;
/// Most words a server command runs with, `sudo -n --` included.
pub const MAX_REMOTE_WORDS: usize = 64;
/// Longest word of a server command.
pub const MAX_REMOTE_WORD: usize = 4096;

/// Why a remote item cannot be offered, or `None` when it can.
pub fn remote_problem(target: &Target) -> Option<String> {
    let Target::Remote {
        name,
        host,
        argv,
        params,
        sudo,
        timeout_s,
    } = target
    else {
        return Some("not a remote item".into());
    };
    // The limits a call is held to, `sudo -n --` included, and the
    // longest value a parameter can fill a word with.
    let words = argv.len() + if *sudo { 3 } else { 0 };
    if words > MAX_REMOTE_WORDS {
        return Some(format!(
            "a server command has at most {MAX_REMOTE_WORDS} words{}",
            if *sudo { ", sudo -n -- included" } else { "" }
        ));
    }
    let longest_value = params
        .values()
        .map(|p| match p {
            ParamSpec::Enum { values } => values.iter().map(String::len).max().unwrap_or(0),
            ParamSpec::Hex { max, .. } => *max,
            ParamSpec::Ident => 128,
            // An i64 in decimal; paths are refused below.
            ParamSpec::Int { .. } | ParamSpec::Path { .. } => 20,
        })
        .max()
        .unwrap_or(0);
    if argv
        .iter()
        .any(|word| word.len() + longest_value * word.matches('{').count() > MAX_REMOTE_WORD)
    {
        return Some(format!(
            "a word of a server command is at most {MAX_REMOTE_WORD} bytes, values filled in"
        ));
    }
    if name.is_empty()
        || name.len() > MAX_REMOTE_NAME
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Some(format!(
            "the name `{name}` must be 1 to {MAX_REMOTE_NAME} lowercase letters, digits or `_`"
        ));
    }
    if !remote_alias_ok(&host.alias) {
        return Some(format!(
            "the host `{}` must be a name from your SSH configuration: letters, digits, `.`, `_` or `-`, not starting with `-`",
            host.alias
        ));
    }
    if !host_key_ok(&host.host_key) {
        return Some(format!(
            "the host key for `{}` must be one key, such as `ssh-ed25519 AAAA…`",
            host.alias
        ));
    }
    if argv.is_empty() {
        return Some("the command is empty".into());
    }
    if argv.iter().any(|a| !is_one_line(a) || a.contains('\0')) {
        return Some("a command argument holds a line break or a hidden character".into());
    }
    // A value the agent picks is never read as an option.
    if params.values().any(
        |p| matches!(p, ParamSpec::Enum { values } if values.iter().any(|v| v.starts_with('-'))),
    ) {
        return Some(
            "a listed value starts with `-`, so a program could read it as an option".into(),
        );
    }
    if params.values().any(|p| matches!(p, ParamSpec::Path { .. })) {
        return Some(
            "file parameters are checked on this machine, so a server command cannot take one"
                .into(),
        );
    }
    if let Err(e) = validate_template(argv, params) {
        return Some(e.to_string());
    }
    if *timeout_s == 0 || *timeout_s > MAX_REMOTE_TIMEOUT_SECS {
        return Some(format!(
            "the time limit must be 1 to {MAX_REMOTE_TIMEOUT_SECS} seconds"
        ));
    }
    None
}

/// Most host keys one sign-in item may list.
pub const MAX_SIGN_IN_HOSTS: usize = 32;

/// Why a sign-in item cannot be offered, or `None` when it can.
pub fn sign_in_problem(target: &Target) -> Option<String> {
    let Target::SignIn { key, hosts, plain } = target else {
        return Some("not a sign-in item".into());
    };
    if plain
        .iter()
        .any(|alias| !hosts.iter().any(|h| h.alias == *alias))
    {
        return Some("a host marked for plain sign-in is not listed".into());
    }
    if !host_key_ok(key) {
        return Some("the key must be one public key, such as `ssh-ed25519 AAAA…`".into());
    }
    if hosts.is_empty() || hosts.len() > MAX_SIGN_IN_HOSTS {
        return Some(format!("list 1 to {MAX_SIGN_IN_HOSTS} host keys"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for host in hosts {
        if !remote_alias_ok(&host.alias) {
            return Some(format!(
                "the host `{}` must be a name from your SSH configuration: letters, digits, `.`, `_` or `-`, not starting with `-`",
                host.alias
            ));
        }
        if !host_key_ok(&host.host_key) {
            return Some(format!(
                "the host key for `{}` must be one key, such as `ssh-ed25519 AAAA…`",
                host.alias
            ));
        }
        // A host may be listed once for each of its keys.
        if !seen.insert((host.alias.as_str(), host.host_key.as_str())) {
            return Some(format!("the host `{}` is listed twice", host.alias));
        }
    }
    None
}

/// Longest a remote command may take, connection included.
pub const MAX_REMOTE_TIMEOUT_SECS: u32 = 120;

/// Whether `alias` can be passed to `ssh` as a host name and nothing else.
pub fn remote_alias_ok(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 253
        && !alias.starts_with(['-', '.'])
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `key` is one public key: a key type and its base64 body.
pub fn host_key_ok(key: &str) -> bool {
    let mut parts = key.split(' ');
    let (Some(kind), Some(body), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !kind.is_empty()
        && kind.len() <= 64
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'@' | b'.'))
        && (16..=8192).contains(&body.len())
        && data_encoding::BASE64.decode(body.as_bytes()).is_ok()
}

/// A host key's fingerprint as `ssh-keygen -l` prints it: `SHA256:…`.
pub fn host_key_fingerprint(key: &str) -> Option<String> {
    let body = key.split(' ').nth(1)?;
    let raw = data_encoding::BASE64.decode(body.as_bytes()).ok()?;
    Some(format!(
        "SHA256:{}",
        data_encoding::BASE64_NOPAD.encode(&Sha256::digest(&raw))
    ))
}

/// A remote item in a few words: where it runs, and the command with its
/// parameters shown as `{name}`. `None` for any other item.
pub fn remote_summary(target: &Target) -> Option<String> {
    let Target::Remote {
        host,
        argv,
        params,
        sudo,
        ..
    } = target
    else {
        return None;
    };
    Some(format!(
        "on {}{}: {}",
        host.alias,
        if *sudo { " as root" } else { "" },
        format_run_command(argv, params)
    ))
}

/// A sign-in item in a few words: the key and the hosts. `None` for any
/// other item.
pub fn sign_in_summary(target: &Target) -> Option<String> {
    let Target::SignIn { key, hosts, .. } = target else {
        return None;
    };
    let mut names: Vec<&str> = hosts.iter().map(|h| h.alias.as_str()).collect();
    names.dedup();
    Some(format!(
        "sign in with SSH key {} to {}",
        host_key_fingerprint(key).unwrap_or_default(),
        names.join(", ")
    ))
}

/// Variables a run item may set: settings that change what a tool prints
/// or whether it phones home, never what runs, where it looks or what it
/// loads. An allowlist, because the variables that inject code are too
/// many to list (`NODE_OPTIONS`, `BASH_ENV`, `GIT_SSH_COMMAND`, `PAGER`,
/// `PERL5OPT`, `PYTHONSTARTUP`, `RUBYOPT`, `LD_*`, `DYLD_*`, ...).
const ALLOWED_ENV: &[&str] = &[
    "CI",
    "NODE_ENV",
    "TZ",
    "LANG",
    "LC_ALL",
    "FORCE_COLOR",
    "NO_COLOR",
    "DEBUG_COLORS",
    "COLUMNS",
    "DO_NOT_TRACK",
    "CHECKPOINT_DISABLE",
    "NX_DAEMON",
    "NX_NO_CLOUD",
    "NX_SKIP_NX_CACHE",
    "NX_TUI",
    "BROWSERSLIST_IGNORE_OLD_DATA",
    "NODE_NO_WARNINGS",
];

/// Suffixes of the telemetry switches tools use, such as
/// `NEXT_TELEMETRY_DISABLED` or `DOTNET_CLI_TELEMETRY_OPTOUT`.
const ALLOWED_ENV_SUFFIXES: &[&str] = &[
    "_TELEMETRY_DISABLED",
    "_TELEMETRY_OPTOUT",
    "_DISABLE_TELEMETRY",
];

/// Whether `text` is safe to show as one line of a label or a name: nothing
/// [`is_hidden`], and no line break or tab, which `is_hidden` allows for
/// policy text. A label with a line break could add lines of its own to a
/// screen that lists facts one per line.
pub fn is_one_line(text: &str) -> bool {
    !text
        .chars()
        .any(|c| is_hidden(c) || matches!(c, '\n' | '\t' | '\u{2028}' | '\u{2029}'))
}

/// Characters a terminal may act on or that make text read differently
/// from what it is: controls other than newline and tab, bidirectional
/// controls, invisible spaces, fillers and operators, the soft hyphen,
/// Unicode tags and the supplementary variation selectors (both can spell
/// out text that shows as nothing). Zero-width joiners, which some scripts
/// and emoji need, are allowed. Policy text with them is refused,
/// and shown text drops them.
pub fn is_hidden(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{180e}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
        )
}

/// Whether a run item may set `key` to `value`: a name on the allowlist
/// ([`ALLOWED_ENV`], or a telemetry switch), and a short single-line value.
pub fn run_env_allowed(key: &str, value: &str) -> bool {
    let name_ok = key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && (ALLOWED_ENV.contains(&key)
            || ALLOWED_ENV_SUFFIXES
                .iter()
                .any(|s| key.len() > s.len() && key.ends_with(s)));
    name_ok && value.len() <= 256 && !value.chars().any(|c| c.is_control() || is_hidden(c))
}

/// The fixed tool vocabulary (§8.7). Each tool acts on one kind of item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tool {
    McpCall,
    EnvInfo,
    ListDir,
    ReadFile,
    Stat,
    Run,
    SshSign,
}

impl Tool {
    pub const ALL: [Tool; 7] = [
        Tool::McpCall,
        Tool::EnvInfo,
        Tool::ListDir,
        Tool::ReadFile,
        Tool::Stat,
        Tool::Run,
        Tool::SshSign,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Tool::McpCall => "mcp_call",
            Tool::EnvInfo => "env_info",
            Tool::ListDir => "list_dir",
            Tool::ReadFile => "read_file",
            Tool::Stat => "stat",
            Tool::Run => "run",
            Tool::SshSign => "ssh_sign",
        }
    }

    pub fn from_name(name: &str) -> Option<Tool> {
        Tool::ALL.into_iter().find(|t| t.name() == name)
    }
}

impl Target {
    pub fn tool(&self) -> Tool {
        match self {
            Target::Mcp { .. } => Tool::McpCall,
            Target::EnvInfo => Tool::EnvInfo,
            Target::List { .. } => Tool::ListDir,
            Target::Read { .. } => Tool::ReadFile,
            Target::Stat { .. } => Tool::Stat,
            Target::Run { .. } | Target::Remote { .. } => Tool::Run,
            Target::SignIn { .. } => Tool::SshSign,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: u32,
    pub selector: String,
    pub target: Target,
}

/// Where the selectors came from (§10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRef {
    /// `owner/repo`, or `guestpass-default` for Flow B.
    pub source: String,
    pub commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub policy: PolicyRef,
    pub items: Vec<Item>,
}

impl Manifest {
    /// Builds a manifest from selector groups, numbering items so each
    /// selector's items are contiguous, in the order the groups are given.
    pub fn from_groups(
        policy: PolicyRef,
        groups: Vec<(String, Vec<Target>)>,
    ) -> Result<Manifest, ManifestError> {
        let total: usize = groups.iter().map(|(_, targets)| targets.len()).sum();
        if total > MAX_ITEMS {
            return Err(ManifestError::TooManyItems);
        }
        let mut seen = BTreeSet::new();
        let mut items = Vec::with_capacity(total);
        let mut next_id: u32 = 1;
        for (selector, targets) in groups {
            if !seen.insert(selector.clone()) {
                return Err(ManifestError::DuplicateSelector(selector));
            }
            for target in targets {
                items.push(Item {
                    id: next_id,
                    selector: selector.clone(),
                    target,
                });
                next_id += 1;
            }
        }
        Ok(Manifest {
            version: MANIFEST_VERSION,
            policy,
            items,
        })
    }

    pub fn get(&self, id: u32) -> Option<&Item> {
        // IDs are dense and start at 1.
        let index = usize::try_from(id).ok()?.checked_sub(1)?;
        self.items
            .get(index)
            .filter(|item| item.id == id)
            .or_else(|| self.items.iter().find(|item| item.id == id))
    }

    /// Adds one item approved through a step-up (§8.4) and returns its ID.
    pub fn append(&mut self, selector: &str, target: Target) -> Result<u32, ManifestError> {
        if self.items.len() >= MAX_ITEMS {
            return Err(ManifestError::TooManyItems);
        }
        let id = u32::try_from(self.items.len() + 1).map_err(|_| ManifestError::TooManyItems)?;
        self.items.push(Item {
            id,
            selector: selector.to_string(),
            target,
        });
        Ok(id)
    }

    /// IDs usable with `tool`, among those the sharer approved.
    pub fn ids_for_tool(&self, tool: Tool, approved: &BTreeSet<u32>) -> Vec<u32> {
        self.items
            .iter()
            .filter(|item| item.target.tool() == tool && approved.contains(&item.id))
            .map(|item| item.id)
            .collect()
    }

    /// IDs of every item produced by the named selectors (a skill's scope).
    pub fn ids_for_selectors(&self, selectors: &[&str]) -> BTreeSet<u32> {
        self.items
            .iter()
            .filter(|item| selectors.contains(&item.selector.as_str()))
            .map(|item| item.id)
            .collect()
    }

    /// SHA-256 of the RFC 8785 canonical JSON form.
    pub fn hash(&self) -> Result<[u8; 32], ManifestError> {
        let bytes =
            serde_jcs::to_vec(self).map_err(|e| ManifestError::Canonicalization(e.to_string()))?;
        Ok(Sha256::digest(bytes).into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn policy() -> PolicyRef {
        PolicyRef {
            source: "vitejs/vite".into(),
            commit: "3f9c2e1".into(),
        }
    }

    fn read(path: &str, ino: u64) -> Target {
        Target::Read {
            path: path.into(),
            max_bytes: 262_144,
            file_id: FileId { dev: 1, ino },
        }
    }

    fn sample() -> Manifest {
        Manifest::from_groups(
            policy(),
            vec![
                (
                    "vite-config".into(),
                    vec![read("vite.config.ts", 10), read("package.json", 11)],
                ),
                (
                    "layout".into(),
                    vec![Target::List {
                        path: ".".into(),
                        depth: 2,
                    }],
                ),
                ("env".into(), vec![Target::EnvInfo]),
            ],
        )
        .unwrap()
    }

    #[test]
    fn ids_are_dense_and_grouped_by_selector() {
        let m = sample();
        let ids: Vec<(u32, &str)> = m
            .items
            .iter()
            .map(|i| (i.id, i.selector.as_str()))
            .collect();
        assert_eq!(
            ids,
            vec![
                (1, "vite-config"),
                (2, "vite-config"),
                (3, "layout"),
                (4, "env")
            ]
        );
        assert_eq!(m.get(2).unwrap().target, read("package.json", 11));
        assert!(m.get(0).is_none());
        assert!(m.get(5).is_none());
    }

    #[test]
    fn hash_is_stable_and_sensitive() {
        let a = sample();
        assert_eq!(a.hash().unwrap(), sample().hash().unwrap());

        let mut b = sample();
        if let Target::Read { path, .. } = &mut b.items[0].target {
            *path = "vite.config.js".into();
        }
        assert_ne!(a.hash().unwrap(), b.hash().unwrap());
    }

    #[test]
    fn canonical_form_ignores_field_order_in_input() {
        let json = serde_json::to_string(&sample()).unwrap();
        let reordered: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(reordered.hash().unwrap(), sample().hash().unwrap());
    }

    #[test]
    fn filters_by_tool_and_approval() {
        let m = sample();
        let approved: BTreeSet<u32> = [1, 3, 4].into();
        assert_eq!(m.ids_for_tool(Tool::ReadFile, &approved), vec![1]);
        assert_eq!(m.ids_for_tool(Tool::ListDir, &approved), vec![3]);
        assert_eq!(m.ids_for_tool(Tool::Run, &approved), Vec::<u32>::new());
        assert_eq!(m.ids_for_selectors(&["vite-config"]), [1, 2].into());
    }

    #[test]
    fn rejects_too_broad_and_duplicate_selectors() {
        let many = (0..=MAX_ITEMS as u64)
            .map(|i| read(&format!("f{i}"), i))
            .collect();
        assert_eq!(
            Manifest::from_groups(policy(), vec![("all".into(), many)]).unwrap_err(),
            ManifestError::TooManyItems
        );
        assert_eq!(
            Manifest::from_groups(policy(), vec![("a".into(), vec![]), ("a".into(), vec![])])
                .unwrap_err(),
            ManifestError::DuplicateSelector("a".into())
        );
    }

    #[test]
    fn step_up_appends_next_id() {
        let mut m = sample();
        let id = m
            .append("package-sources", read("packages/ui/src/index.ts", 20))
            .unwrap();
        assert_eq!(id, 5);
        assert_eq!(m.get(5).unwrap().selector, "package-sources");
    }

    #[test]
    fn tool_names_round_trip() {
        for tool in Tool::ALL {
            assert_eq!(Tool::from_name(tool.name()), Some(tool));
        }
        assert_eq!(Tool::from_name("shell"), None);
    }
}
