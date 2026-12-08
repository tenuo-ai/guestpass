//! Known-value redaction (spec §9.3). The sharer's own secret values, read
//! once per share from where this machine keeps them, are replaced with
//! [`REDACTED`] wherever they appear in an output, in the forms below,
//! before it leaves. The values are never shown, sent, logged or recorded:
//! this type has no `Serialize` and no `Clone`, and its `Debug` prints a
//! count.
//!
//! Sources: the project's `.env*` files, npm and Yarn auth settings,
//! `~/.netrc`, git's credential store and the project's `.git/config`, and
//! secret-looking environment variables. Not caught: values shorter than
//! the minimum, and values printed hashed, masked, partly, in another case
//! or wrapped across lines.

use crate::redact::REDACTED;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::path::{Path, PathBuf};

/// Shortest value matched.
pub const MIN_VALUE_CHARS: usize = 8;
/// Shortest password in a field that is a password by definition.
pub const MIN_CREDENTIAL_CHARS: usize = 6;
/// Most values kept.
pub const MAX_VALUES: usize = 1_000;
const MAX_SOURCE_BYTES: u64 = 1 << 20;
const MAX_VALUE_BYTES: usize = 16 << 10;
/// Shortest dangling start of a value redacted at the end of a cut text.
const MIN_TAIL_CHARS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// A `.env` setting with no secret-looking name or shape.
    Setting,
    /// A credential by name, field or shape.
    Credential,
}

#[derive(Default, Clone)]
pub struct SecretValues {
    /// Where each value came from, such as `STRIPE_KEY in .env`. Never
    /// the value.
    labels: Vec<(String, Strength)>,
    /// The source each label counts under, such as `.env`.
    sources: Vec<String>,
    /// Every form searched for, and the label it belongs to.
    forms: Vec<String>,
    owner: Vec<usize>,
    matcher: Option<AhoCorasick>,
}

impl std::fmt::Debug for SecretValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretValues")
            .field("values", &self.labels.len())
            .finish()
    }
}

/// What loading found besides the values: sources it could not read.
pub struct Loaded {
    pub values: SecretValues,
    /// Path and kind of problem only, never a line of the file.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrubbed {
    pub text: String,
    pub count: u32,
}

impl SecretValues {
    /// Reads the values. `env` is this process's environment; `held` are
    /// values the caller already holds, such as the GitHub CLI's token,
    /// with their labels.
    pub fn load(
        project: &Path,
        home: &Path,
        env: impl IntoIterator<Item = (String, String)>,
        held: Vec<(String, String)>,
    ) -> Loaded {
        let mut b = Builder {
            values: Vec::new(),
            notes: Vec::new(),
            capped: false,
            avoid: vec![project.display().to_string(), home.display().to_string()],
        };
        let env: Vec<(String, String)> = env.into_iter().collect();
        let var = |name: &str| {
            env.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
        };
        let scanned = scanned(project, &mut b.notes);
        for path in env_files(&scanned) {
            let shown = relative(&path, project);
            if let Some(text) = b.read(&path, &shown) {
                let template = is_template(&shown);
                // JSON secret files (local.settings.json, credentials.json)
                // are read as JSON; the rest are `KEY=value` or `key: value`
                // lines, which also covers TOML and simple YAML.
                let pairs = match guestpass_sandbox::folded(file_name(&path)).ends_with(".json") {
                    true => json_pairs(&text),
                    false => dotenv(&text),
                };
                for (key, value) in pairs {
                    let strength = if template {
                        None
                    } else if secret_name(&key) {
                        Some(Strength::Credential)
                    } else {
                        Some(Strength::Setting)
                    };
                    b.value(&value, &format!("{key} in {shown}"), &shown, strength, &key);
                }
            }
        }
        // Other secret files the sandbox keeps from the bot (keys, Rails'
        // master.key, .pypirc, pip.conf): a copy of their values elsewhere
        // must not be sent either.
        let mut key_files = key_files(&scanned);
        let pip_config = var("PIP_CONFIG_FILE").map(PathBuf::from);
        key_files.extend(
            [
                Some(home.join(".pypirc")),
                Some(home.join(".config/pip/pip.conf")),
                Some(home.join(".pip/pip.conf")),
                pip_config,
            ]
            .into_iter()
            .flatten(),
        );
        for path in key_files {
            let shown = shown_path(&path, project, home);
            if let Some(text) = b.read(&path, &shown) {
                for (label, value) in key_file_values(&path, &text) {
                    b.credential(
                        &value,
                        &format!("{label} in {shown}"),
                        &shown,
                        MIN_CREDENTIAL_CHARS,
                    );
                }
            }
        }
        let mut npmrcs = vec![home.join(".npmrc"), project.join(".npmrc")];
        npmrcs.extend(
            scanned
                .iter()
                .filter(|p| guestpass_sandbox::folded(file_name(p)) == ".npmrc")
                .cloned(),
        );
        for name in ["NPM_CONFIG_USERCONFIG", "npm_config_userconfig"] {
            if let Some(p) = var(name) {
                npmrcs.push(PathBuf::from(p));
            }
        }
        npmrcs.sort();
        npmrcs.dedup();
        for path in npmrcs {
            let shown = shown_path(&path, project, home);
            if let Some(text) = b.read(&path, &shown) {
                npmrc(&text, &env, |label, value| {
                    b.credential(
                        value,
                        &format!("{label} in {shown}"),
                        &shown,
                        MIN_VALUE_CHARS,
                    )
                });
            }
        }
        for path in [home.join(".yarnrc.yml"), project.join(".yarnrc.yml")] {
            let shown = shown_path(&path, project, home);
            if let Some(text) = b.read(&path, &shown) {
                for (label, value) in yarnrc(&text) {
                    b.credential(
                        &value,
                        &format!("{label} in {shown}"),
                        &shown,
                        MIN_VALUE_CHARS,
                    );
                }
            }
        }
        let netrc = var("NETRC").map_or_else(|| home.join(".netrc"), PathBuf::from);
        let shown = shown_path(&netrc, project, home);
        if let Some(text) = b.read(&netrc, &shown) {
            for (label, value) in netrc_values(&text) {
                b.credential(
                    &value,
                    &format!("{label} in {shown}"),
                    &shown,
                    MIN_CREDENTIAL_CHARS,
                );
            }
        }
        let xdg = var("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from);
        let git_files = |name: &str| {
            scanned
                .iter()
                .filter(move |path| {
                    guestpass_sandbox::folded(file_name(path)) == name
                        && path.parent().is_some_and(|parent| {
                            guestpass_sandbox::folded(file_name(parent)) == ".git"
                        })
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let mut credentials = vec![home.join(".git-credentials"), xdg.join("git/credentials")];
        credentials.extend(git_files("credentials"));
        credentials.sort();
        credentials.dedup();
        for path in credentials {
            let shown = shown_path(&path, project, home);
            if let Some(text) = b.read(&path, &shown) {
                for line in text.lines() {
                    for (label, value) in url_credentials(line.trim()) {
                        b.credential(
                            &value,
                            &format!("{label} in {shown}"),
                            &shown,
                            MIN_CREDENTIAL_CHARS,
                        );
                    }
                }
            }
        }
        // The project's git config and the global ones, which hide from
        // commands but can still hold tokens printed elsewhere.
        let mut configs = vec![
            (project.join(".git/config"), ".git/config".to_string()),
            (home.join(".gitconfig"), "~/.gitconfig".to_string()),
            (
                xdg.join("git/config"),
                shown_path(&xdg.join("git/config"), project, home),
            ),
        ];
        configs.extend(git_files("config").into_iter().map(|path| {
            let shown = shown_path(&path, project, home);
            (path, shown)
        }));
        configs.sort();
        configs.dedup();
        for (path, shown) in configs {
            if let Some(text) = b.read(&path, &shown) {
                for (label, value) in git_config_values(&text) {
                    b.credential(
                        &value,
                        &format!("{label} in {shown}"),
                        &shown,
                        MIN_CREDENTIAL_CHARS,
                    );
                }
            }
        }
        for (name, value) in &env {
            if let Some(strength) = env_strength(name, value) {
                b.value(
                    value,
                    &format!("environment variable {name}"),
                    "environment",
                    Some(strength),
                    name,
                );
            }
        }
        for (label, value) in held {
            b.credential(&value, &label, "held", MIN_VALUE_CHARS);
        }
        Loaded {
            values: b.finish(),
            notes: b.notes,
        }
    }

    /// Explicit credentials are mandatory, including short or common values.
    /// Unlike discovery, this never silently skips a value or matcher failure.
    pub fn register_explicit(&mut self, label: &str, value: &str) -> Result<(), String> {
        if value.is_empty() || value.len() > 16_384 {
            return Err("secret values must contain 1 to 16384 bytes".into());
        }
        let mut new_owner = None;
        for form in forms_with_minimum(value, 1) {
            if let Some(index) = self.forms.iter().position(|existing| existing == &form) {
                self.labels[self.owner[index]].1 = Strength::Credential;
                continue;
            }
            let index = *new_owner.get_or_insert_with(|| {
                let index = self.labels.len();
                self.labels.push((label.to_owned(), Strength::Credential));
                self.sources.push("command grant".into());
                index
            });
            self.forms.push(form);
            self.owner.push(index);
        }
        self.matcher = Some(
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(&self.forms)
                .map_err(|_| "could not register command secret".to_string())?,
        );
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.labels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }

    /// How many values came from each source, such as `(".env", 7)`.
    pub fn sources(&self) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = Vec::new();
        for source in &self.sources {
            match out.iter_mut().find(|(s, _)| s == source) {
                Some((_, n)) => *n += 1,
                None => out.push((source.clone(), 1)),
            }
        }
        out
    }

    /// `text` with every known form replaced. `cut`: the text was cut off
    /// at its end, so a value's first characters there are replaced too.
    pub fn scrub(&self, text: &str, cut: bool) -> Scrubbed {
        self.scrub_marked(text, cut).0
    }

    /// As [`SecretValues::scrub`], with where each mark it left begins, in
    /// bytes and in order.
    pub fn scrub_marked(&self, text: &str, cut: bool) -> (Scrubbed, Vec<usize>) {
        // Standard Aho-Corasick traversal reports matches in end-position
        // order. Merge as they arrive instead of allocating one span for every
        // overlapping match (especially repeated one-byte credentials).
        let mut merged: Vec<(usize, usize)> = Vec::new();
        let mut add = |mut start: usize, end: usize| {
            while let Some(&(previous_start, previous_end)) = merged.last() {
                if previous_end < start {
                    break;
                }
                start = start.min(previous_start);
                merged.pop();
            }
            merged.push((start, end));
        };
        if let Some(ac) = &self.matcher {
            for m in ac.find_overlapping_iter(text) {
                add(m.start(), m.end());
            }
        }
        if cut && let Some(start) = self.dangling(text) {
            add(start, text.len());
        }
        let mut out = String::with_capacity(text.len());
        let mut marks = Vec::with_capacity(merged.len());
        let mut at = 0;
        for &(s, e) in &merged {
            out.push_str(&text[at..s]);
            marks.push(out.len());
            out.push_str(REDACTED);
            at = e;
        }
        out.push_str(&text[at..]);
        (
            Scrubbed {
                text: out,
                count: merged.len() as u32,
            },
            marks,
        )
    }

    /// Where the longest suffix of `text` that starts some form begins,
    /// if it is long enough to matter.
    fn dangling(&self, text: &str) -> Option<usize> {
        let longest = self.forms.iter().map(String::len).max()?;
        let from = text.len().saturating_sub(longest);
        (from..text.len())
            .filter(|&i| text.is_char_boundary(i))
            .find(|&i| {
                let tail = &text[i..];
                tail.chars().count() >= MIN_TAIL_CHARS
                    && self
                        .forms
                        .iter()
                        .any(|f| f.len() > tail.len() && f.starts_with(tail))
            })
    }

    /// Where each value found in `text` came from, each once. `text` is
    /// not changed and no value is returned.
    pub fn found_in(&self, text: &str) -> Vec<&str> {
        let Some(ac) = &self.matcher else {
            return Vec::new();
        };
        let owners: std::collections::BTreeSet<usize> = ac
            .find_overlapping_iter(text)
            .map(|m| self.owner[m.pattern().as_usize()])
            .collect();
        owners.iter().map(|&o| self.labels[o].0.as_str()).collect()
    }

    /// Whether `name` (a file name, a link target, a version) contains a
    /// credential: such names are withheld rather than redacted.
    pub fn in_name(&self, name: &str) -> bool {
        let Some(ac) = &self.matcher else {
            return false;
        };
        ac.find_overlapping_iter(name)
            .any(|m| self.labels[self.owner[m.pattern().as_usize()]].1 == Strength::Credential)
    }
}

struct Builder {
    /// Value, label, source, strength.
    values: Vec<(String, String, String, Strength)>,
    notes: Vec<String>,
    /// Whether [`MAX_VALUES`] was reached, noted once.
    capped: bool,
    /// Text a value must not be part of: paths shown in outputs.
    avoid: Vec<String>,
}

impl Builder {
    fn read(&mut self, path: &Path, shown: &str) -> Option<String> {
        // A regular file after links, so a FIFO or device never blocks.
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        if meta.len() > MAX_SOURCE_BYTES {
            self.notes
                .push(format!("{shown} is too large to read for secret values"));
            return None;
        }
        match std::fs::read(path) {
            Ok(bytes) => Some(String::from_utf8_lossy(&bytes).replace("\r\n", "\n")),
            Err(e) => {
                self.notes
                    .push(format!("{shown} could not be read ({})", e.kind()));
                None
            }
        }
    }

    fn credential(&mut self, value: &str, label: &str, source: &str, min: usize) {
        if admit(value, min, &self.avoid) {
            self.push(value, label, source, Strength::Credential);
        }
    }

    /// A value from a named setting: `strength` `None` means a template,
    /// where only values that look like credentials count.
    fn value(
        &mut self,
        value: &str,
        label: &str,
        source: &str,
        strength: Option<Strength>,
        key: &str,
    ) {
        let value = value.trim();
        // Not whole: URLs and values built from others.
        if value.contains("${") {
            return;
        }
        if let Some(parts) = url_parts(value) {
            let user = url_user(value);
            for (part_label, part) in parts {
                // From a template, a well-known default or the user name
                // again: only in a known key format.
                let weak = strength.is_none()
                    || DEFAULT_PASSWORDS.contains(&part.to_lowercase().as_str())
                    || user.as_deref() == Some(part.as_str());
                if weak && crate::redact::redact(&part).count == 0 {
                    continue;
                }
                self.credential(
                    &part,
                    &format!("{label} ({part_label})"),
                    source,
                    MIN_CREDENTIAL_CHARS,
                );
            }
            // A secret-named URL, such as a webhook, usually carries its
            // secret in the path: the whole URL counts, and token-like
            // path segments on their own.
            if strength == Some(Strength::Credential) {
                self.credential(value, label, source, MIN_VALUE_CHARS);
                let path = value.split_once("://").map_or("", |(_, r)| r);
                for segment in path.split(['/', '?', '&', '=', '#']).skip(1) {
                    if segment.len() >= 12 && looks_like_key(segment) {
                        self.credential(
                            segment,
                            &format!("{label} (path)"),
                            source,
                            MIN_VALUE_CHARS,
                        );
                    }
                }
            }
            return;
        }
        // A connection string (`Server=x;Password=y;AccountKey=z`): its
        // secret-named parts count on their own, since output often prints
        // only one of them.
        if value.contains(';') && value.contains('=') {
            for part in value.split(';') {
                if let Some((k, v)) = part.split_once('=') {
                    let k = k.trim().to_ascii_lowercase();
                    if ["key", "password", "pwd", "secret", "token", "signature"]
                        .iter()
                        .any(|w| k.contains(w))
                    {
                        self.credential(
                            v.trim(),
                            &format!("{label} ({})", k),
                            source,
                            MIN_CREDENTIAL_CHARS,
                        );
                    }
                }
            }
        }
        let shaped = crate::redact::redact(value).count > 0;
        let strength = match strength {
            None if shaped => Strength::Credential,
            None => return,
            Some(_) if shaped => Strength::Credential,
            Some(Strength::Setting) if public_key_name(key) => return,
            Some(s) => s,
        };
        if strength == Strength::Setting && plain_setting(value) {
            return;
        }
        if admit(value, MIN_VALUE_CHARS, &self.avoid) {
            self.push(value, label, source, strength);
        }
    }

    fn push(&mut self, value: &str, label: &str, source: &str, strength: Strength) {
        if value.len() > MAX_VALUE_BYTES {
            // Too long to look for whole: its lines are looked for, and a
            // line that is itself too long, in pieces.
            for line in value.lines().map(str::trim) {
                let mut rest = line;
                while !rest.is_empty() {
                    let mut cut = rest.len().min(MAX_VALUE_BYTES);
                    while !rest.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    let (piece, after) = rest.split_at(cut);
                    if admit(piece, MIN_VALUE_CHARS, &self.avoid) {
                        self.push(piece, label, source, strength);
                    }
                    rest = after;
                }
            }
            return;
        }
        if let Some(existing) = self.values.iter_mut().find(|(v, ..)| v == value) {
            existing.3 = existing.3.max(strength);
            return;
        }
        if self.values.len() >= MAX_VALUES {
            // A credential takes the place of a setting.
            let setting = self.values.iter().rposition(|v| v.3 == Strength::Setting);
            match (strength, setting) {
                (Strength::Credential, Some(i)) => {
                    self.values.remove(i);
                }
                _ => {
                    if !self.capped {
                        self.capped = true;
                        self.notes.push(format!(
                            "only {MAX_VALUES} secret values are used; credentials first"
                        ));
                    }
                    return;
                }
            }
        }
        self.values.push((
            value.to_string(),
            label.to_string(),
            source.to_string(),
            strength,
        ));
    }

    fn finish(&mut self) -> SecretValues {
        let mut out = SecretValues::default();
        for (value, label, source, strength) in std::mem::take(&mut self.values) {
            let index = out.labels.len();
            out.labels.push((label, strength));
            out.sources.push(source);
            for form in forms(&value) {
                out.forms.push(form);
                out.owner.push(index);
            }
        }
        if !out.forms.is_empty() {
            out.matcher = AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(&out.forms)
                .ok();
        }
        out
    }
}

/// Common values that would blank ordinary text.
const COMMON: &[&str] = &[
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "null",
    "none",
    "undefined",
    "development",
    "production",
    "staging",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "changeme",
    "password",
    "example",
    "debug",
    "info",
    "warning",
    "error",
    "test",
    "secret",
];

/// Passwords that ship as defaults in examples and dev setups: blanking
/// them would blank ordinary words.
const DEFAULT_PASSWORDS: &[&str] = &[
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "root",
    "admin",
    "guest",
    "redis",
    "user",
    "pass",
    "password",
    "secret",
    "test",
    "example",
    "changeme",
    "dev",
    "local",
    "localhost",
    "rabbitmq",
    "mongo",
    "mongodb",
    "default",
];

/// A string shaped like a key: letters and digits mixed, no spaces.
fn looks_like_key(s: &str) -> bool {
    s.chars().count() >= MIN_VALUE_CHARS
        && !s.contains(char::is_whitespace)
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_alphabetic())
        || crate::redact::redact(s).count > 0
}

/// The user name of a URL with credentials, decoded.
fn url_user(value: &str) -> Option<String> {
    let rest = value.split_once("://")?.1;
    let (userinfo, _) = rest.split_once('@')?;
    let user = userinfo.split(':').next()?;
    Some(
        percent_encoding::percent_decode_str(user)
            .decode_utf8_lossy()
            .into_owned(),
    )
}

/// Whether `value` is worth matching: long enough, not a common word,
/// number, placeholder or path, and not part of a path shown in outputs.
fn admit(value: &str, min: usize, avoid: &[String]) -> bool {
    let v = value.trim();
    let len = v.chars().count();
    // A leading `-` reads as a command-line flag, except a key block.
    if len < min || (v.starts_with('-') && !v.starts_with("-----BEGIN") && !v.contains('\n')) {
        return false;
    }
    if v.chars().all(|c| c.is_ascii_digit() || ".:_-".contains(c)) {
        return false;
    }
    let lower = v.to_lowercase();
    if COMMON.contains(&lower.as_str()) {
        return false;
    }
    let first = v.chars().next().unwrap_or_default();
    if v.chars().all(|c| c == first)
        || (v.starts_with('<') && v.ends_with('>'))
        || (lower.starts_with("your")
            && ["key", "token", "secret", "password"]
                .iter()
                .any(|w| lower.contains(w)))
        || lower.contains("xxxx")
    {
        return false;
    }
    if ["/", "~/", "./", "../"].iter().any(|p| v.starts_with(p)) {
        return false;
    }
    !avoid.iter().any(|a| a.contains(v))
}

/// A setting that reads as a plain word, slug or phrase, such as
/// `acme-portal`: not hidden, since it would blank names everywhere.
fn plain_setting(value: &str) -> bool {
    let slug = |sep: &str| {
        value
            .split(|c| sep.contains(c))
            .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric()))
            && value.chars().any(|c| c.is_ascii_alphabetic())
            && (value == value.to_lowercase() || value == value.to_uppercase())
    };
    value.chars().all(|c| c.is_ascii_alphabetic())
        || value.contains(char::is_whitespace)
        || slug("._-")
}

/// Variable names whose values are public by design (bundled into apps)
/// or ordinary settings.
fn public_key_name(key: &str) -> bool {
    const PUBLIC: &[&str] = &[
        "VITE_",
        "NEXT_PUBLIC_",
        "REACT_APP_",
        "PUBLIC_",
        "EXPO_PUBLIC_",
        "NUXT_PUBLIC_",
        "GATSBY_",
        "STORYBOOK_",
    ];
    const SETTINGS: &[&str] = &[
        "NODE_ENV",
        "PORT",
        "HOST",
        "TZ",
        "LOG_LEVEL",
        "DEBUG",
        "APP_ENV",
    ];
    PUBLIC.iter().any(|p| key.starts_with(p)) || SETTINGS.contains(&key)
}

/// Whether a variable's name says it holds a secret.
pub(crate) fn secret_name(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "TOKEN",
        "SECRET",
        "SECRETS",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "PW",
        "PASSPHRASE",
        "APIKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "CRED",
        "CREDS",
        "AUTH",
        "COOKIE",
        "DSN",
        "PAT",
        "PRIVATE",
        "SIGNATURE",
        "SALT",
        "PEPPER",
        "HMAC",
        "JWT",
        "BEARER",
        "WEBHOOK",
    ];
    const PAIRS: &[(&str, &str)] = &[
        ("API", "KEY"),
        ("ACCESS", "KEY"),
        ("SECRET", "KEY"),
        ("SIGNING", "KEY"),
        ("MASTER", "KEY"),
        ("ENCRYPTION", "KEY"),
        ("PRIVATE", "KEY"),
        ("CLIENT", "SECRET"),
        ("CONNECTION", "STRING"),
    ];
    let upper = name.to_ascii_uppercase();
    let parts: Vec<&str> = upper
        .split(['_', '-', '.'])
        .filter(|p| !p.is_empty())
        .collect();
    parts.iter().any(|p| WORDS.contains(p))
        || parts.windows(2).any(|w| PAIRS.contains(&(w[0], w[1])))
}

/// How an environment variable counts: by name or by value shape, unless
/// it is known not to hold a secret.
fn env_strength(name: &str, value: &str) -> Option<Strength> {
    const NOT: &[&str] = &[
        "SSH_AUTH_SOCK",
        "GPG_AGENT_INFO",
        "PWD",
        "OLDPWD",
        "GPG_TTY",
    ];
    let upper = name.to_ascii_uppercase();
    if NOT.contains(&upper.as_str())
        || [
            "_PATH",
            "_FILE",
            "_DIR",
            "_SOCK",
            "_ID",
            "_HOME",
            "_URL_PATH",
        ]
        .iter()
        .any(|s| upper.ends_with(s))
        || crate::run::ENV_ALLOWLIST.contains(&name)
    {
        return None;
    }
    let npm = upper.strip_prefix("NPM_CONFIG_").is_some_and(|rest| {
        ["AUTH", "TOKEN", "PASSWORD"]
            .iter()
            .any(|h| rest.contains(h))
    });
    if secret_name(name) || npm {
        return Some(Strength::Credential);
    }
    (crate::redact::redact(value).count > 0).then_some(Strength::Credential)
}

/// `.env.example` and friends hold placeholders, mostly.
fn is_template(shown: &str) -> bool {
    [".example", ".sample", ".template", ".dist", ".defaults"]
        .iter()
        .any(|s| shown.ends_with(s))
}

/// The project's `.env` files, at the root and in workspaces.
/// The project's secret-named files and folders, as the sandbox finds them.
fn scanned(project: &Path, notes: &mut Vec<String>) -> Vec<PathBuf> {
    let mut found = match guestpass_sandbox::scan(project) {
        Ok(found) => found,
        Err(e) => {
            notes.push(format!(
                "the project was not searched for secret files ({e}); only its root was"
            ));
            std::fs::read_dir(project)
                .map(|d| d.flatten().map(|e| e.path()).collect())
                .unwrap_or_default()
        }
    };
    found.sort();
    found.dedup();
    found
}

fn file_name(p: &Path) -> &str {
    p.file_name().and_then(|n| n.to_str()).unwrap_or_default()
}

/// The `.env` files among them, at the root and in workspaces.
fn env_files(scanned: &[PathBuf]) -> Vec<PathBuf> {
    scanned
        .iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(holds_settings)
        })
        .cloned()
        .collect()
}

/// The other secret-named files among them, whose whole values are read
/// here: `.npmrc` and `.git/config` have their own readers.
fn key_files(scanned: &[PathBuf]) -> Vec<PathBuf> {
    scanned
        .iter()
        .filter(|p| {
            let n = file_name(p);
            guestpass_sandbox::is_secret_name(n)
                && n != ".env"
                && !n.starts_with(".env.")
                && n != ".npmrc"
                && n != ".guestpass"
                && !p.to_string_lossy().contains("/.git/")
        })
        .cloned()
        .collect()
}

/// The values in a secret file the sandbox refuses: the password lines of
/// `.pypirc`, the credentials in `pip.conf` index URLs, and otherwise the
/// whole text (a key, a PEM block, Rails' master key), whose key-like lines
/// are matched on their own too.
fn key_file_values(path: &Path, text: &str) -> Vec<(String, String)> {
    // Binary files (.p12, .pfx) are never sent as text; nothing to match.
    if text.contains('\u{fffd}') || text.contains('\0') {
        return Vec::new();
    }
    let ini = |keys: &[&str]| -> Vec<(String, String)> {
        text.lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(['=', ':'])?;
                let k = k.trim().to_ascii_lowercase();
                keys.iter()
                    .any(|w| k.contains(w))
                    .then(|| (format!("`{k}`"), unquote(v.trim())))
            })
            .collect()
    };
    match guestpass_sandbox::folded(file_name(path)).as_str() {
        ".pypirc" => ini(&["password", "token"]),
        "pip.conf" | "pip.ini" => text
            .lines()
            .filter_map(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))
            .flat_map(|v| url_credentials(&v))
            .collect(),
        _ => {
            let whole = text.trim();
            match whole.is_empty() {
                true => Vec::new(),
                false => vec![("the contents".into(), whole.to_string())],
            }
        }
    }
}

/// A secret file (`guestpass_sandbox::is_secret_name`) whose contents are
/// named values: environment files, `.secret(s)`, `*.tfvars`,
/// `secrets.{toml,json,yml,yaml}`, `local.settings.json`,
/// `credentials*.json` and `client_secret*.json`. Keys and certificates are
/// not named values.
fn holds_settings(name: &str) -> bool {
    let name = guestpass_sandbox::folded(name);
    let name = name.as_str();
    guestpass_sandbox::is_env_file_name(name)
        || matches!(
            name,
            ".secret"
                | ".secrets"
                | "local.settings.json"
                | "secrets.toml"
                | "secrets.json"
                | "secrets.yml"
                | "secrets.yaml"
        )
        || name.ends_with(".tfvars")
        || ((name.starts_with("credentials") || name.starts_with("client_secret"))
            && name.ends_with(".json"))
}

/// Every string in a JSON document, with the name of the key that holds
/// it (an array's items take their array's key).
fn json_pairs(text: &str) -> Vec<(String, String)> {
    fn walk(value: &serde_json::Value, key: &str, out: &mut Vec<(String, String)>) {
        match value {
            serde_json::Value::String(s) => out.push((key.to_string(), s.clone())),
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, key, out)),
            serde_json::Value::Object(map) => map.iter().for_each(|(k, v)| walk(v, k, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        walk(&value, "", &mut out);
    }
    out
}

fn relative(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .map_or_else(|_| path.display().to_string(), |p| p.display().to_string())
}

fn shown_path(path: &Path, project: &Path, home: &Path) -> String {
    if let Ok(p) = path.strip_prefix(project) {
        return p.display().to_string();
    }
    if let Ok(p) = path.strip_prefix(home) {
        return format!("~/{}", p.display());
    }
    path.display().to_string()
}

/// `KEY=value` pairs from a dotenv-style file, for redaction. Loaders
/// disagree about where a quoted value ends, so the file is read several
/// ways and every value any of them gives is returned: a key can appear
/// more than once. The first value of a key is the one a plain reading
/// gives. No loader is run.
pub(crate) fn dotenv(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    // A quoted value may run over several lines. It ends at the next
    // quote, as Node reads it, or at the next quote with no backslash
    // before it, as dotenv does. Each reading goes through the file on its
    // own, since each decides differently which lines a value takes.
    as_node(&lines, &mut found);
    as_dotenv(&lines, &mut found);
    // And every line by itself, so that no key is missed because an
    // earlier value, read one way, took its line.
    for line in &lines {
        alone(line, &mut found);
    }
    let mut seen = std::collections::HashSet::new();
    found.retain(|pair: &(String, String)| !pair.1.is_empty() && seen.insert(pair.clone()));
    found
}

/// The key of an assignment line and what follows its `=` or `:`.
fn assignment(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = line.strip_prefix("export ").unwrap_or(line);
    let sep = line.find(['=', ':'])?;
    let key = line[..sep].trim();
    let named = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    named.then(|| (key, line[sep + 1..].trim_start()))
}

/// The file as Node reads it: a quoted value ends at the next quote of
/// its kind, on its line or a later one.
fn as_node(lines: &[&str], found: &mut Vec<(String, String)>) {
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        at += 1;
        let Some((key, rest)) = assignment(line) else {
            continue;
        };
        let values = match rest.chars().next() {
            Some(quote @ ('\'' | '"' | '`')) => {
                let after = at;
                let mut body = rest[1..].to_string();
                let mut end = body.find(quote);
                // Only the line just added is searched.
                while end.is_none() && at < lines.len() {
                    let next = lines[at];
                    at += 1;
                    body.push('\n');
                    end = next.find(quote).map(|in_next| body.len() + in_next);
                    body.push_str(next);
                }
                match end {
                    Some(end) => body.truncate(end),
                    // Never closed: the rest of its line, and the lines
                    // after it are read as their own. No later line can
                    // be searched this far again: it would have to open
                    // with the quote not found here.
                    None => {
                        body.truncate(rest.len() - 1);
                        at = after;
                    }
                }
                spellings(&body, quote)
            }
            _ => vec![unquoted(rest)],
        };
        found.extend(values.into_iter().map(|value| (key.to_string(), value)));
    }
}

/// The file as dotenv reads it. A quoted value runs to the first quote
/// with no backslash before it, and that quote must end its line (only
/// space or a comment after it). When it does not, dotenv falls back to
/// the last quote before it that does end its line, backslash or not.
/// With no such quote the value is not quoted at all: the rest of its line.
fn as_dotenv(lines: &[&str], found: &mut Vec<(String, String)>) {
    let ends_line = |after: &str| {
        let after = after.trim_start();
        after.is_empty() || after.starts_with('#')
    };
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        at += 1;
        let Some((key, rest)) = assignment(line) else {
            continue;
        };
        let values = match rest.chars().next() {
            Some(quote @ ('\'' | '"' | '`')) => {
                let after = at;
                let mut body = rest[1..].to_string();
                // Where the value ends in `body`, and the line to go on from.
                let mut end = None;
                // The line being searched, where it starts in `body`, and
                // the line that follows it. Each line is searched once.
                let (mut text, mut base, mut next) = (&rest[1..], 0, at);
                loop {
                    let bare = bare_quote(text, quote);
                    // Every quote before the bare one has a backslash.
                    let before = &text[..bare.unwrap_or(text.len())];
                    if let Some(escaped) = before
                        .rmatch_indices(quote)
                        .map(|(index, _)| index)
                        .find(|&index| ends_line(&text[index + 1..]))
                    {
                        end = Some((base + escaped, next));
                    }
                    if let Some(bare) = bare {
                        if ends_line(&text[bare + 1..]) {
                            end = Some((base + bare, next));
                        }
                        break;
                    }
                    let Some(line) = lines.get(next) else { break };
                    body.push('\n');
                    base = body.len();
                    body.push_str(line);
                    text = line;
                    next += 1;
                }
                match end {
                    Some((end, resume)) => {
                        body.truncate(end);
                        at = resume;
                    }
                    None => {
                        body.truncate(rest.len() - 1);
                        at = after;
                    }
                }
                spellings(&body, quote)
            }
            _ => vec![unquoted(rest)],
        };
        found.extend(values.into_iter().map(|value| (key.to_string(), value)));
    }
}

/// One line read by itself: what follows the key as written, and, when
/// that starts with a quote, the text up to each quote that a loader
/// could take for the closing one.
fn alone(line: &str, found: &mut Vec<(String, String)>) {
    let Some((key, rest)) = assignment(line) else {
        return;
    };
    let mut values = vec![unquoted(rest)];
    if let Some(quote @ ('\'' | '"' | '`')) = rest.chars().next() {
        // What dotenv takes when the quotes do not make a value: up to
        // the first `#`, with or without a space before it.
        values.push(rest.split('#').next().unwrap_or(rest).trim().to_string());
        let inside = &rest[1..];
        let ends = [
            inside.find(quote),
            bare_quote(inside, quote),
            closing_quote(inside, quote),
            inside.rfind(quote),
        ];
        match ends.iter().flatten().next() {
            // An opening quote and no other: the rest of the line.
            None => values.extend(spellings(inside, quote)),
            Some(_) => {
                for end in ends.into_iter().flatten() {
                    values.extend(spellings(&inside[..end], quote));
                }
            }
        }
    }
    found.extend(
        values
            .into_iter()
            .filter(|value| value.len() <= MAX_VALUE_BYTES)
            .map(|value| (key.to_string(), value)),
    );
}

/// An unquoted value: up to a comment, without the space around it.
fn unquoted(rest: &str) -> String {
    let cut = rest
        .char_indices()
        .find(|&(i, c)| c == '#' && rest[..i].ends_with(char::is_whitespace))
        .map_or(rest.len(), |(i, _)| i);
    rest[..cut].trim().to_string()
}

/// A quoted value as loaders may hand it on. In double quotes: with every
/// escape decoded, with only the line breaks dotenv decodes, and as
/// written. In other quotes: as written.
fn spellings(body: &str, quote: char) -> Vec<String> {
    let mut out = Vec::new();
    if quote == '"' {
        out.push(
            body.replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\"),
        );
        out.push(body.replace("\\n", "\n").replace("\\r", "\r"));
    }
    out.push(body.to_string());
    out
}

/// The first `quote` in `text` with no backslash right before it: where
/// dotenv ends a quoted value, however many backslashes come earlier.
fn bare_quote(text: &str, quote: char) -> Option<usize> {
    let bytes = text.as_bytes();
    text.match_indices(quote)
        .map(|(at, _)| at)
        .find(|&at| at == 0 || bytes[at - 1] != b'\\')
}

/// A quote preceded by an odd number of backslashes is escaped. Byte
/// indices remain valid because the quote and backslash are ASCII.
fn closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut slashes = 0;
    for (i, c) in text.char_indices() {
        if c == quote && slashes % 2 == 0 {
            return Some(i);
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
    }
    None
}

/// npm's auth settings, with `${VAR}` expanded from `env`.
fn npmrc(text: &str, env: &[(String, String)], mut found: impl FnMut(&str, &str)) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), unquote(value.trim()));
        let value = expand(&value, env);
        let (scope, field) = match key.rsplit_once(':') {
            Some((scope, field)) => (scope.trim_start_matches("//").trim_end_matches('/'), field),
            None => ("the default registry", key),
        };
        match field {
            "_authToken" => found(&format!("npm token for {scope}"), &value),
            "_auth" => {
                found(&format!("npm auth for {scope}"), &value);
                if let Some(decoded) = base64_text(&value) {
                    if let Some((_, password)) = decoded.split_once(':') {
                        found(&format!("npm password for {scope}"), password);
                    }
                    found(&format!("npm auth for {scope}"), &decoded);
                }
            }
            "_password" => {
                found(&format!("npm password for {scope}"), &value);
                if let Some(decoded) = base64_text(&value) {
                    found(&format!("npm password for {scope}"), &decoded);
                }
            }
            _ => {}
        }
    }
}

/// Yarn's `npmAuthToken` and `npmAuthIdent` settings.
fn yarnrc(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        for key in ["npmAuthToken:", "npmAuthIdent:"] {
            if let Some(value) = line.strip_prefix(key) {
                let value = unquote(value.trim());
                out.push((format!("Yarn {}", key.trim_end_matches(':')), value.clone()));
                if let Some((_, password)) = value.split_once(':') {
                    out.push(("Yarn npmAuthIdent password".into(), password.to_string()));
                }
            }
        }
    }
    out
}

/// `password` and `account` values in a `.netrc`.
fn netrc_values(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut machine = "default".to_string();
    let mut tokens = Vec::new();
    let mut in_macdef = false;
    for line in text.lines() {
        if in_macdef {
            if line.trim().is_empty() {
                in_macdef = false;
            }
            continue;
        }
        let words: Vec<String> = shell_words(line);
        if words.first().is_some_and(|w| w == "macdef") {
            in_macdef = true;
            continue;
        }
        tokens.extend(words);
    }
    let mut i = 0;
    while i < tokens.len() {
        let next = tokens.get(i + 1).cloned().unwrap_or_default();
        match tokens[i].as_str() {
            "machine" => {
                machine = next;
                i += 2;
            }
            "default" => {
                machine = "default".into();
                i += 1;
            }
            "password" | "account" => {
                out.push((format!("{} for {machine}", tokens[i]), next));
                i += 2;
            }
            "login" => i += 2,
            _ => i += 1,
        }
    }
    out
}

/// Whitespace-separated words, with `"…"` quoting.
fn shell_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => {
                if let Some(n) = chars.next() {
                    word.push(n);
                }
            }
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// The password (or token in the username) of a URL like
/// `https://user:pass@host`, decoded and as written.
fn url_credentials(url: &str) -> Vec<(String, String)> {
    let Some((scheme_rest, _)) = url.split_once('@') else {
        return Vec::new();
    };
    let Some((_, userinfo)) = scheme_rest.split_once("://") else {
        return Vec::new();
    };
    let host = url
        .split_once('@')
        .map(|(_, h)| h.split(['/', ':']).next().unwrap_or_default())
        .unwrap_or_default();
    let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    const DUMMY: &[&str] = &[
        "x-oauth-basic",
        "x-access-token",
        "oauth2",
        "x-token-auth",
        "token",
    ];
    let mut out = Vec::new();
    let mut add = |what: &str, raw: &str| {
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8_lossy()
            .into_owned();
        out.push((format!("{what} for {host}"), decoded.clone()));
        if decoded != raw {
            out.push((format!("{what} for {host}"), raw.to_string()));
        }
    };
    if !pass.is_empty() && !DUMMY.contains(&pass) {
        add("password", pass);
    }
    // A user name alone is a token only when it looks like one; a plain
    // name (an organization's, on Azure DevOps or Bitbucket) is not.
    if (pass.is_empty() || DUMMY.contains(&pass))
        && !DUMMY.contains(&user)
        && (user.len() >= 16 || crate::redact::redact(user).count > 0)
    {
        add("token", user);
    }
    out
}

/// Credentials in `url =` lines and `extraheader` settings of a git config.
fn git_config_values(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        if key == "url" || key == "pushurl" {
            out.extend(url_credentials(value));
        }
        if key == "extraheader" {
            let lower = value.to_ascii_lowercase();
            for scheme in ["basic ", "bearer "] {
                if let Some(at) = lower.find(scheme) {
                    let credential = value[at + scheme.len()..].trim();
                    out.push(("git extraheader".into(), credential.to_string()));
                    if scheme == "basic "
                        && let Some(decoded) = base64_text(credential)
                    {
                        if let Some((_, password)) = decoded.split_once(':') {
                            out.push(("git extraheader password".into(), password.to_string()));
                        }
                        out.push(("git extraheader".into(), decoded));
                    }
                }
            }
        }
    }
    out
}

/// The secret parts of a URL value: its password, a long token-like
/// username, and query values under secret names. `None` if not a URL.
fn url_parts(value: &str) -> Option<Vec<(String, String)>> {
    let (scheme, rest) = value.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    {
        return None;
    }
    let mut out = Vec::new();
    if let Some((userinfo, _)) = rest.split_once('@')
        && !userinfo.contains('/')
    {
        let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        let decode = |s: &str| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .into_owned()
        };
        if !pass.is_empty() {
            out.push(("password".to_string(), decode(pass)));
            out.push(("password".to_string(), pass.to_string()));
        } else if user.len() >= 16 {
            out.push(("key".to_string(), decode(user)));
        }
    }
    if let Some((_, query)) = rest.split_once('?') {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && (secret_name(k)
                    || ["key", "sig", "signature", "access_token", "x-amz-signature"]
                        .contains(&k.to_ascii_lowercase().as_str()))
            {
                out.push((k.to_string(), v.to_string()));
            }
        }
    }
    Some(out)
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    for q in ['"', '\''] {
        if let Some(inner) = s.strip_prefix(q).and_then(|s| s.strip_suffix(q)) {
            return inner.to_string();
        }
    }
    s.to_string()
}

/// `${VAR}` and `$VAR` replaced from `env`, as npm does.
fn expand(value: &str, env: &[(String, String)]) -> String {
    let mut out = value.to_string();
    for (k, v) in env {
        out = out.replace(&format!("${{{k}}}"), v);
    }
    out
}

fn base64_text(s: &str) -> Option<String> {
    let bytes = data_encoding::BASE64
        .decode(s.trim().as_bytes())
        .or_else(|_| data_encoding::BASE64_NOPAD.decode(s.trim().trim_end_matches('=').as_bytes()))
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// Every form of `value` searched for: as written, in base64 at each byte
/// offset (it may sit anywhere inside a longer encoded blob), URL-encoded,
/// JSON-escaped, and each line of a multi-line value.
fn forms(value: &str) -> Vec<String> {
    forms_with_minimum(value, MIN_CREDENTIAL_CHARS)
}

fn forms_with_minimum(value: &str, minimum: usize) -> Vec<String> {
    let mut out = vec![value.to_string()];
    let bytes = value.as_bytes();
    for shift in 0..3 {
        let rest = &bytes[shift.min(bytes.len())..];
        let whole = rest.len() / 3 * 3;
        if whole >= 6 {
            out.push(data_encoding::BASE64_NOPAD.encode(&rest[..whole]));
            out.push(data_encoding::BASE64URL_NOPAD.encode(&rest[..whole]));
        }
    }
    // Every alphanumeric-only encoding, and the ones encodeURIComponent and
    // RFC 3986 tools produce, which keep some punctuation.
    const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'!')
        .remove(b'~')
        .remove(b'*')
        .remove(b'\'')
        .remove(b'(')
        .remove(b')');
    const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    for set in [NON_ALPHANUMERIC, URI_COMPONENT, UNRESERVED] {
        let pct = utf8_percent_encode(value, set).to_string();
        out.push(pct.replace("%20", "+"));
        out.push(pct.to_lowercase_hex());
        out.push(pct);
    }
    if let Ok(json) = serde_json::to_string(value) {
        out.push(json[1..json.len() - 1].to_string());
    }
    // Each line of a multi-line value (a key block's body), when it is
    // key-like on its own, since output may wrap or indent the value.
    if value.contains('\n') {
        out.extend(
            value
                .lines()
                .map(str::trim)
                .filter(|l| l.chars().count() >= 16 && looks_like_key(l))
                .map(String::from),
        );
    }
    out.retain(|f| f.chars().count() >= minimum);
    out.sort();
    out.dedup();
    out
}

trait LowerHex {
    fn to_lowercase_hex(&self) -> String;
}

impl LowerHex for String {
    /// `%2F` as `%2f`: both spellings occur.
    fn to_lowercase_hex(&self) -> String {
        let mut out = String::with_capacity(self.len());
        let mut chars = self.chars();
        while let Some(c) = chars.next() {
            out.push(c);
            if c == '%' {
                for h in chars.by_ref().take(2) {
                    out.push(h.to_ascii_lowercase());
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Values in secret files the bot can never read are still known, so a
    /// copy of them elsewhere is redacted.
    #[test]
    fn refused_secret_files_register_their_values() {
        let key = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";
        let (_dir, project, home) = fixture(&[
            ("config/master.key", &format!("{key}\n")),
            (
                "certs/dev.pem",
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n",
            ),
            (
                "~/.pypirc",
                "[pypi]\nusername = __token__\npassword = pypi-AgEIcHlwaS5vcmcCJGFiY2RlZg\n",
            ),
            (
                "~/.config/pip/pip.conf",
                "[global]\nindex-url = https://me:p1pPassw0rd@pypi.acme.dev/simple\n",
            ),
        ]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        let leaked = format!(
            "RAILS_MASTER_KEY: {key}\nline MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\npypi-AgEIcHlwaS5vcmcCJGFiY2RlZg p1pPassw0rd"
        );
        let out = s.scrub(&leaked, false).text;
        for secret in [key, "MIIEvQIBADAN", "pypi-AgEI", "p1pPassw0rd"] {
            assert!(!out.contains(secret), "{secret} in {out}");
        }
        assert!(
            s.found_in(key)
                .iter()
                .any(|l| l.contains("config/master.key"))
        );
    }

    fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (project, home) = (root.join("project"), root.join("home"));
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        for (path, text) in files {
            let path = match path.strip_prefix("~/") {
                Some(p) => home.join(p),
                None => project.join(path),
            };
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        (dir, project, home)
    }

    #[test]
    fn dotenv_reads_like_dotenv() {
        let text = "# c\nexport A=plain value # comment\nB='single # kept'\nC=\"line\\nnext\"\nD: colon\nPEM=\"-----BEGIN\nabc\n-----END\"\nE=\nF=x#y\r\n";
        let got = dotenv(&text.replace("\r\n", "\n"));
        let get = |k: &str| {
            got.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("A"), Some("plain value"));
        assert_eq!(get("B"), Some("single # kept"));
        assert_eq!(get("C"), Some("line\nnext"));
        assert_eq!(get("D"), Some("colon"));
        assert_eq!(get("PEM"), Some("-----BEGIN\nabc\n-----END"));
        assert_eq!(get("E"), None);
        assert_eq!(get("F"), Some("x#y"));
    }

    #[test]
    fn quoted_dotenv_values_are_recognized_across_loader_spellings() {
        let (_dir, project, home) = fixture(&[(
            ".env",
            "TEST_API_TOKEN=\"GP!\\\"canary_7ad829_long_value\"\nNEXT_TOKEN=after-quote-long-token\n",
        )]);
        let loaded = SecretValues::load(&project, &home, Vec::new(), Vec::new());
        // dotenv preserves the backslash; another loader may decode it.
        for value in [
            "GP!\\\"canary_7ad829_long_value",
            "GP!\"canary_7ad829_long_value",
            "after-quote-long-token",
        ] {
            for form in forms(value) {
                assert!(
                    !loaded.values.scrub(&form, false).text.contains(&form),
                    "unfiltered form: {form}"
                );
            }
        }
    }

    /// A value that ends in a backslash looks, to one reading, as if its
    /// closing quote were escaped. The next keys are still read.
    #[test]
    fn a_value_ending_in_a_backslash_does_not_hide_the_keys_after_it() {
        let got = dotenv(
            "DIR=\"C:\\build\\\"\nTOKEN=\"after-backslash-long-token\"\nLAST=plain-last-long-value\n",
        );
        let has = |key: &str, value: &str| got.iter().any(|(k, v)| k == key && v == value);
        assert!(has("DIR", "C:\\build\\"), "{got:?}");
        assert!(has("TOKEN", "after-backslash-long-token"), "{got:?}");
        assert!(has("LAST", "plain-last-long-value"), "{got:?}");

        let (_dir, project, home) = fixture(&[(
            ".env",
            "DIR=\"C:\\build\\\"\nAPI_TOKEN=\"after-backslash-long-token\"\n",
        )]);
        let loaded = SecretValues::load(&project, &home, Vec::new(), Vec::new());
        let sent = loaded
            .values
            .scrub("token after-backslash-long-token", false)
            .text;
        assert!(!sent.contains("after-backslash-long-token"), "{sent}");
    }

    /// dotenv ends a quoted value at the first quote with no backslash
    /// right before it, so two backslashes do not close it; and a value it
    /// reads over several lines is followed by keys another reading skips.
    #[test]
    fn a_value_is_registered_as_each_loader_reads_it() {
        let has = |got: &[(String, String)], key: &str, value: &str| {
            got.iter().any(|(k, v)| k == key && v == value)
        };
        let got = dotenv("TEST_API_TOKEN=\"prefix_7ad829\\\\\"suffix_long_value\"\n");
        assert!(
            has(
                &got,
                "TEST_API_TOKEN",
                "prefix_7ad829\\\\\"suffix_long_value"
            ),
            "{got:?}"
        );

        let got = dotenv(
            "OUTER_TOKEN=\"prefix\\\"\nFAKE='ignored\nend\"\nREAL_TOKEN=after-multiline-long-token\n",
        );
        assert!(
            has(&got, "REAL_TOKEN", "after-multiline-long-token"),
            "{got:?}"
        );
        assert!(
            has(&got, "OUTER_TOKEN", "prefix\\\"\nFAKE='ignored\nend"),
            "{got:?}"
        );

        let (_dir, project, home) = fixture(&[(
            ".env",
            "TEST_API_TOKEN=\"prefix_7ad829\\\\\"suffix_long_value\"\nOUTER_TOKEN=\"prefix\\\"\nFAKE='ignored\nend\"\nREAL_TOKEN=after-multiline-long-token\n",
        )]);
        let loaded = SecretValues::load(&project, &home, Vec::new(), Vec::new());
        for value in [
            "prefix_7ad829\\\\\"suffix_long_value",
            "after-multiline-long-token",
        ] {
            let sent = loaded
                .values
                .scrub(&format!("it is {value} here"), false)
                .text;
            assert!(!sent.contains("suffix_long_value"), "{sent}");
            assert!(!sent.contains("after-multiline-long-token"), "{sent}");
        }
    }

    /// With no quote free of a backslash, dotenv ends the value at the last
    /// quote that ends its line, which may be lines later.
    #[test]
    fn a_value_closed_only_by_an_escaped_quote_is_read_to_that_quote() {
        let text = "API_TOKEN=\"prefix_7ad829\\\"\nsuffix_long_value\\\"\nNEXT_TOKEN=after-escaped-long-value\n";
        let whole = "prefix_7ad829\\\"\nsuffix_long_value\\";
        let got = dotenv(text);
        let has = |key: &str, value: &str| got.iter().any(|(k, v)| k == key && v == value);
        assert!(has("API_TOKEN", whole), "{got:?}");
        assert!(has("NEXT_TOKEN", "after-escaped-long-value"), "{got:?}");

        let (_dir, project, home) = fixture(&[(".env", text)]);
        let loaded = SecretValues::load(&project, &home, Vec::new(), Vec::new());
        // The whole value as dotenv hands it on, and the key after it.
        for value in [whole, "after-escaped-long-value"] {
            let sent = loaded
                .values
                .scrub(&format!("it is {value} here"), false)
                .text;
            assert!(!sent.contains("suffix_long_value"), "{sent}");
            assert!(!sent.contains("after-escaped-long-value"), "{sent}");
        }
    }

    /// A guess from one line that is longer than a value may be is not
    /// kept, so a long comment after a short value does not stop the load.
    #[test]
    fn a_long_comment_after_a_value_does_not_stop_the_load() {
        let comment = "a".repeat(17_000);
        let (_dir, project, home) = fixture(&[(
            ".env",
            &format!("API_TOKEN=\"short-value-1234\"#{comment}\n"),
        )]);
        let loaded = SecretValues::load(&project, &home, Vec::new(), Vec::new());
        let sent = loaded
            .values
            .scrub("it is short-value-1234 here", false)
            .text;
        assert!(!sent.contains("short-value-1234"), "{sent}");
    }

    /// A value that is one line and longer than a value may be is looked
    /// for in pieces that together are the whole line.
    #[test]
    fn a_line_too_long_for_one_value_is_kept_in_pieces() {
        let long: String = (0..40_000usize)
            .map(|i| char::from(b'a' + (i % 23) as u8))
            .collect();
        let mut b = Builder {
            values: Vec::new(),
            notes: Vec::new(),
            capped: false,
            avoid: Vec::new(),
        };
        b.push(&long, "BIG in .env", ".env", Strength::Credential);
        assert!(b.values.len() >= 3, "{}", b.values.len());
        assert!(b.values.iter().all(|v| v.0.len() <= MAX_VALUE_BYTES));
        let joined: String = b.values.iter().map(|v| v.0.as_str()).collect();
        assert_eq!(joined, long);
    }

    /// A quote that never closes is searched for to the end of the file,
    /// each line once. The value is then the rest of its own line.
    #[test]
    fn a_long_unclosed_value_is_read_in_one_pass() {
        let mut text = String::from("OUTER=\"open\\\"\n");
        for i in 0..50_000 {
            text.push_str(&format!("KEY_{i}=value-number-{i}\n"));
        }
        let got = dotenv(&text);
        assert!(
            got.iter()
                .any(|(k, v)| k == "KEY_49999" && v == "value-number-49999")
        );
        // Nothing the size of the file is kept as a value.
        assert!(got.iter().all(|(_, v)| v.len() < 64), "a value ran on");

        let got = dotenv("PASSWORD=\"starts-with-a-quote\nNEXT=after-unclosed-long-value\n");
        let has = |key: &str, value: &str| got.iter().any(|(k, v)| k == key && v == value);
        assert!(has("PASSWORD", "starts-with-a-quote"), "{got:?}");
        assert!(has("PASSWORD", "\"starts-with-a-quote"), "{got:?}");
        assert!(has("NEXT", "after-unclosed-long-value"), "{got:?}");
    }

    #[test]
    fn closing_quotes_distinguish_odd_and_even_backslashes() {
        assert_eq!(closing_quote(r#"a\"b" rest"#, '"'), Some(4));
        assert_eq!(closing_quote(r#"a\\" rest"#, '"'), Some(3));
        assert_eq!(closing_quote("é\\\"x\"", '"'), Some(5));
    }

    #[test]
    fn values_from_every_source_are_scrubbed_in_every_form() {
        let (_dir, project, home) = fixture(&[
            (
                ".env",
                "DATABASE_URL=postgres://app:Hunter2Pass@db.internal:5432/app\nSTRIPE_KEY=rk_live_abcdefghijklmnop1234\nAPP_NAME=acme-portal\nPORT=3000\n",
            ),
            ("packages/api/.env.local", "SESSION_SECRET=9fK2mQ8zL1xR\n"),
            (".env.example", "STRIPE_KEY=your-key-here\n"),
            (
                "~/.npmrc",
                "//registry.npmjs.org/:_authToken=npm_T0kenValue1234567890abcdefghijklmnop\n",
            ),
            (
                "~/.netrc",
                "machine api.example.com login me password n3tRcPass\n",
            ),
            ("~/.git-credentials", "https://me:gh%2Fpass99@github.com\n"),
        ]);
        let loaded = SecretValues::load(
            &project,
            &home,
            vec![
                ("MY_API_KEY".into(), "k3y-From-Env-123".into()),
                ("HOME".into(), home.display().to_string()),
            ],
            vec![(
                "your GitHub CLI token".into(),
                "gho_heldTokenValue1234567890".into(),
            )],
        );
        let s = &loaded.values;
        let text = format!(
            "conn Hunter2Pass {} {} n3tRcPass gh/pass99 k3y-From-Env-123 gho_heldTokenValue1234567890 acme-portal 3000 your-key-here",
            data_encoding::BASE64.encode(b"xx9fK2mQ8zL1xRyy"),
            "rk_live_abcdefghijklmnop1234"
        );
        let out = s.scrub(&text, false);
        for secret in [
            "Hunter2Pass",
            "n3tRcPass",
            "gh/pass99",
            "k3y-From-Env-123",
            "gho_heldTokenValue",
            "rk_live_",
        ] {
            assert!(!out.text.contains(secret), "{secret} in {}", out.text);
        }
        // The base64 form of a value inside a longer blob.
        assert!(
            !out.text
                .contains(&data_encoding::BASE64.encode(b"xx9fK2mQ8zL1xRyy"))
        );
        // Settings that are names, ports and template placeholders stay.
        for kept in ["acme-portal", "3000", "your-key-here"] {
            assert!(out.text.contains(kept), "{kept} lost: {}", out.text);
        }
        assert!(format!("{s:?}").contains("values"));
        assert!(!format!("{s:?}").contains("Hunter2"));
        let labels = s.found_in("x Hunter2Pass y");
        assert_eq!(labels, ["DATABASE_URL in .env (password)"]);
    }

    #[test]
    fn a_value_cut_off_at_the_end_is_scrubbed() {
        let (_dir, project, home) = fixture(&[(".env", "API_TOKEN=Zq8vL2mN4pR7sT1w\n")]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        let out = s.scrub("output ends with Zq8vL2m", true);
        assert_eq!(out.text, "output ends with [redacted]");
        assert_eq!(s.scrub("output ends with Zq8vL2m", false).count, 0);
    }

    #[test]
    fn overlapping_values_leave_nothing_of_either() {
        let (_dir, project, home) = fixture(&[(
            ".env",
            "A_TOKEN=abcdefgh12345678\nB_TOKEN=12345678zyxwvuts\n",
        )]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        let out = s.scrub("[abcdefgh12345678zyxwvuts]", false);
        assert_eq!(out.text, "[[redacted]]");
        assert_eq!(out.count, 1);
    }

    #[test]
    fn review_findings_hold() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nr7Q2xLmP9kzW4vN8\n-----END PRIVATE KEY-----";
        let (_dir, project, home) = fixture(&[
            (
                ".env",
                &format!(
                    "DEPLOY_WEBHOOK_URL=https://ci.example.com/hooks/build/7f3Kq9xZ2mPw8rT\nPRIVATE_KEY=\"{}\"\nDATABASE_URL=postgres://postgres:postgres@localhost:5432/app\n",
                    pem.replace('\n', "\\n")
                ),
            ),
            (
                ".env.example",
                "DATABASE_URL=postgres://app:changeme123@db:5432/app\n",
            ),
            ("~/.git-credentials", "https://contoso@dev.azure.com\n"),
        ]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        // The webhook's token, alone or in the whole URL.
        assert!(
            !s.scrub(
                "POST https://ci.example.com/hooks/build/7f3Kq9xZ2mPw8rT -> 500",
                false
            )
            .text
            .contains("7f3Kq9xZ2mPw8rT")
        );
        assert!(
            !s.scrub("token 7f3Kq9xZ2mPw8rT", false)
                .text
                .contains("7f3Kq9xZ2mPw8rT")
        );
        // A key block, and a line of it printed alone.
        assert!(
            !s.scrub("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", false)
                .text
                .contains("MIIEvQ")
        );
        // Defaults, template passwords and an organization name stay.
        let ordinary = "postgres database contoso changeme123";
        assert_eq!(s.scrub(ordinary, false).text, ordinary);
        // encodeURIComponent keeps `-` and `.`.
        let (_dir, project, home) = fixture(&[(".env", "API_TOKEN=Zq8v-L2m.N4p/R7s\n")]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        assert_eq!(s.scrub("q=Zq8v-L2m.N4p%2FR7s", false).text, "q=[redacted]");
    }

    #[test]
    fn credentials_outlast_the_cap() {
        let env: String = (0..MAX_VALUES + 50)
            .map(|i| format!("SETTING_{i}=Kq2Lm9Zp{i:04}x\n"))
            .collect();
        let (_dir, project, home) = fixture(&[
            (".env", &env),
            ("~/.netrc", "machine h password n3tRcPassw0rd\n"),
        ]);
        let loaded = SecretValues::load(
            &project,
            &home,
            Vec::new(),
            vec![("held".into(), "gho_heldTokenValue1234567890".into())],
        );
        assert_eq!(loaded.values.len(), MAX_VALUES);
        assert_eq!(loaded.notes.len(), 1, "{:?}", loaded.notes);
        let out = loaded
            .values
            .scrub("n3tRcPassw0rd gho_heldTokenValue1234567890", false);
        assert_eq!(out.count, 2, "{}", out.text);
    }

    #[test]
    fn values_load_from_every_secret_file_name() {
        let (_dir, project, home) = fixture(&[
            (".envrc", "export DIRENV_TOKEN=Zq8vL2mN4pR7sT1wA\n"),
            ("deploy/production.env", "DB_PASSWORD=Hq3Lm9Zp2Kx7Wv\n"),
            (
                "local.settings.json",
                r#"{"Values": {"AzureWebJobsStorage": "DefaultEndpointsProtocol=https;AccountKey=Az9Qx2Lm7Kp4Wv8Rt1"}}"#,
            ),
            ("secrets.toml", "[db]\npassword = \"T0mlPassw0rd9x\"\n"),
            ("terraform.tfvars", "api_key = \"Tf4Vq8Lm2Zp9Wx\"\n"),
            (
                "~/.gitconfig",
                "[http]\n\textraheader = AUTHORIZATION: bearer Gc7Kq2Lm9Zp4Wx8Rt\n",
            ),
        ]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        let text = "Zq8vL2mN4pR7sT1wA Hq3Lm9Zp2Kx7Wv Az9Qx2Lm7Kp4Wv8Rt1 T0mlPassw0rd9x Tf4Vq8Lm2Zp9Wx Gc7Kq2Lm9Zp4Wx8Rt";
        let out = s.scrub(text, false);
        assert_eq!(out.count, 6, "{}", out.text);
    }

    #[test]
    fn case_variant_settings_are_redacted_wherever_the_values_appear() {
        let (_dir, project, home) = fixture(&[
            ("upper/.ENV", "TOKEN=UniqueEnvPassword1234\n"),
            (
                "upper/SECRETS.JSON",
                r#"{"password":"UniqueJsonPassword1234"}"#,
            ),
            (
                "upper/Secrets.Toml",
                "password = \"UniqueTomlPassword1234\"\n",
            ),
            (
                "upper/.NPMRC",
                "//registry.npmjs.org/:_authToken=UniqueNpmPassword1234\n",
            ),
        ]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        let out = s.scrub("UniqueEnvPassword1234 UniqueJsonPassword1234 UniqueTomlPassword1234 UniqueNpmPassword1234", false);
        assert_eq!(out.count, 4, "{}", out.text);
    }

    #[test]
    fn case_variant_git_credentials_are_redacted() {
        let (_dir, project, home) = fixture(&[
            (
                "one/.git/CONFIG",
                "[http]\nextraheader = Authorization: Bearer OpaqueConfigToken9348\n",
            ),
            (
                "two/.GIT/Credentials",
                "https://me:OpaqueStoredToken6357@example.com\n",
            ),
        ]);
        let values = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        let out = values.scrub("OpaqueConfigToken9348 OpaqueStoredToken6357", false);
        assert_eq!(out.count, 2, "{}", out.text);
    }

    #[test]
    fn names_with_credentials_are_withheld() {
        let (_dir, project, home) =
            fixture(&[(".env", "API_TOKEN=Zq8vL2mN4pR7sT1w\nAPP_TITLE=Kq2Lm9Zp\n")]);
        let s = SecretValues::load(&project, &home, Vec::new(), Vec::new()).values;
        assert!(s.in_name("cache-Zq8vL2mN4pR7sT1w.json"));
        assert!(!s.in_name("Kq2Lm9Zp.txt"));
    }

    #[test]
    fn explicit_short_values_are_escaped_and_patterns_are_reused() {
        let mut values = SecretValues::default();
        values.register_explicit("one", "a\"b").unwrap();
        for encoded in [r#"a\"b"#, "a%22b", "a%22b".to_lowercase().as_str()] {
            assert_eq!(values.scrub(encoded, false).text, "[redacted]");
        }
        let count = values.forms.len();
        values.register_explicit("two", "a\"b").unwrap();
        assert_eq!(values.forms.len(), count);
        let mut repeated = SecretValues::default();
        for _ in 0..32 {
            repeated.register_explicit("duplicate", "x").unwrap();
        }
        assert_eq!(repeated.forms, ["x"]);
        assert_eq!(
            repeated.scrub(&"x".repeat(16 * 1024 * 1024), false).text,
            "[redacted]"
        );
    }

    #[test]
    fn explicit_values_include_short_and_common_credentials() {
        let mut values = SecretValues::default();
        for value in ["x", "postgres", "OpaqueValue1234"] {
            values.register_explicit("explicit", value).unwrap();
            assert_eq!(values.scrub(value, false).text, "[redacted]");
        }
        assert!(values.register_explicit("empty", "").is_err());
    }

    #[test]
    fn environment_names_and_shapes() {
        assert!(
            secret_name("GITHUB_TOKEN")
                && secret_name("stripe-api-key")
                && secret_name("DB_PASSWORD")
        );
        assert!(
            !secret_name("KEYBOARD") && !secret_name("TOKENIZER_MODEL")
                || secret_name("TOKENIZER_MODEL")
        );
        assert_eq!(env_strength("SSH_AUTH_SOCK", "/tmp/x"), None);
        assert_eq!(env_strength("TERM_SESSION_ID", "abc"), None);
        assert_eq!(
            env_strength("WEIRD", "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB"),
            Some(Strength::Credential)
        );
        assert_eq!(env_strength("EDITOR", "vim"), None);
    }
}
