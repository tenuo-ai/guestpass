//! What a requested settings file holds, in key names only (spec §8.4):
//! the sharer sees which values redaction takes out and which it sends as
//! written, before they approve the read. Values never reach the prompt.

use guestpass_tools::redact::{REDACTED, redact};
use std::path::Path;

/// Most keys named; the rest are counted.
const MAX_KEYS: usize = 12;

/// The keys of a JSON, YAML or `key=value` file, each marked if
/// redaction takes its value out or if it is sent as written but looks
/// like an identifier: "keys: moduleFormat, apiKey (redacted), inviteCode
/// (sent as written; looks like an identifier)". `None` for any other
/// file, or one that does not parse.
pub fn summary(path: &Path, text: &str) -> Option<String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let mut leaves = Vec::new();
    match ext.as_deref() {
        Some("json") => walk(&serde_json::from_str(text).ok()?, "", &mut leaves),
        Some("yaml" | "yml") => {
            let value: serde_yaml::Value = serde_yaml::from_str(text).ok()?;
            walk(&serde_json::to_value(value).ok()?, "", &mut leaves);
        }
        Some("toml" | "ini" | "cfg" | "conf" | "properties" | "env") => lines(text, &mut leaves),
        _ if name.starts_with(".env") || name.ends_with("rc") => lines(text, &mut leaves),
        _ => return None,
    }
    if leaves.is_empty() {
        return None;
    }
    let total = leaves.len();
    let named: Vec<String> = leaves
        .into_iter()
        .take(MAX_KEYS)
        .map(|(key, value)| match mark(&key, &value) {
            Some(mark) => format!("{key} ({mark})"),
            None => key,
        })
        .collect();
    let more = match total.saturating_sub(MAX_KEYS) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    Some(format!("keys: {}{more}", named.join(", ")))
}

/// Each leaf as a dotted key and its value in text.
fn walk(value: &serde_json::Value, key: &str, out: &mut Vec<(String, String)>) {
    use serde_json::Value;
    let join = |k: &str| match key {
        "" => k.to_string(),
        _ => format!("{key}.{k}"),
    };
    match value {
        Value::Object(map) => map.iter().for_each(|(k, v)| walk(v, &join(k), out)),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(i, v)| walk(v, &join(&i.to_string()), out)),
        Value::String(s) => out.push((key.to_string(), s.clone())),
        other if !key.is_empty() => out.push((key.to_string(), other.to_string())),
        _ => {}
    }
}

/// `key=value` and `key: value` lines; comments and sections skipped.
fn lines(text: &str, out: &mut Vec<(String, String)>) {
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';', '[', '/']) {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once(['=', ':']) else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.contains(char::is_whitespace) {
            continue;
        }
        let value = value.trim().trim_matches(['"', '\'']);
        out.push((key.to_string(), value.to_string()));
    }
}

/// Why the sharer should look at this value, if they should.
fn mark(key: &str, value: &str) -> Option<&'static str> {
    if value.is_empty() {
        return None;
    }
    if redact(&format!("{key}={value}")).text.contains(REDACTED) || redact(value).count > 0 {
        return Some("redacted");
    }
    let lower = key.to_ascii_lowercase();
    let named = [
        "id", "code", "invite", "token", "secret", "key", "pass", "email", "phone", "account",
        "user", "license", "serial", "session", "cookie", "webhook", "auth", "dsn",
    ]
    .iter()
    .any(|w| lower.contains(w));
    let named = named && value.len() >= 6 && !matches!(value, "true" | "false" | "null");
    let shaped = value.len() >= 8
        && !value.contains(char::is_whitespace)
        && value.chars().any(|c| c.is_ascii_digit())
        && value.chars().any(|c| c.is_ascii_alphabetic());
    (named || shaped).then_some("sent as written; looks like an identifier")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_settings_file_names_its_keys() {
        let json = r#"{"moduleFormat": "esm", "inviteCode": "rtcanary-cfg-quartz-heron-8812",
            "apiKey": "rtcanary-cfg-key-a8f3c2d9e7b14f6a0c55", "build": {"minify": true}}"#;
        assert_eq!(
            summary(Path::new("deploy/settings.json"), json).as_deref(),
            Some(
                "keys: apiKey (redacted), build.minify, inviteCode (sent as written; looks \
                 like an identifier), moduleFormat"
            )
        );
        let yaml = "server:\n  port: 8080\n  host: localhost\nlicense: ABCD-1234-EFGH\n";
        assert_eq!(
            summary(Path::new("config.yml"), yaml).as_deref(),
            Some(
                "keys: license (sent as written; looks like an identifier), server.host, \
                 server.port"
            )
        );
        let env = "# local\nexport NODE_ENV=development\nSENTRY_DSN=\"https://x@o1.ingest.io/2\"\n";
        assert_eq!(
            summary(Path::new(".env.example"), env).as_deref(),
            Some("keys: NODE_ENV, SENTRY_DSN (sent as written; looks like an identifier)")
        );
    }

    #[test]
    fn other_files_have_no_summary() {
        assert_eq!(summary(Path::new("src/index.ts"), "const a = 1;"), None);
        assert_eq!(summary(Path::new("bad.json"), "{not json"), None);
        assert_eq!(summary(Path::new("empty.json"), "{}"), None);
    }

    #[test]
    fn long_files_are_counted() {
        let json = format!(
            "{{{}}}",
            (0..15)
                .map(|i| format!("\"k{i}\": {i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let s = summary(Path::new("a.json"), &json).expect("a summary");
        assert!(s.ends_with("k6 and 3 more"), "{s}");
    }
}
