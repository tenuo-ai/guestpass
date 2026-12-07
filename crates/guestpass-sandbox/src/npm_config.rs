//! npm settings for a run, without npm's credentials.
//!
//! `.npmrc` files are secrets (`deny.rs`): they often hold registry tokens.
//! But their other settings (`proxy`, `registry`, `node-linker`,
//! `legacy-peer-deps`, ...) decide how npm and pnpm behave, so a run that
//! cannot see them can pass where the sharer's command fails. Each run gets
//! a copy of the user and project settings with every credential removed,
//! and npm and pnpm are pointed at it with `npm_config_userconfig`. Only
//! they read it: a plain `node` process sees no new variables, as on the
//! sharer's machine.

use std::path::{Path, PathBuf};

/// Parts of setting names that indicate credentials. Matches `run.rs`'s
/// filter for `npm_config_*` variables.
const CREDENTIAL_HINTS: &[&str] = &[
    "auth", "token", "password", "username", "email", "cert", "key",
];

/// The variable npm and pnpm read their user-level config path from.
pub(crate) const USERCONFIG_VAR: &str = "npm_config_userconfig";

/// Writes the merged, credential-free settings of `~/.npmrc` and the
/// project's `.npmrc` (which wins) into `dir`, and returns the file, or
/// `None` when neither has any.
pub(crate) fn write(project: &Path, home: &Path, dir: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut lines = Vec::new();
    for file in [home.join(".npmrc"), project.join(".npmrc")] {
        if let Ok(text) = std::fs::read_to_string(&file) {
            lines.extend(settings(&text));
        }
    }
    if lines.is_empty() {
        return Ok(None);
    }
    let path = dir.join("npmrc");
    std::fs::write(&path, lines.join("\n") + "\n")?;
    Ok(Some(path))
}

/// The `key=value` settings of an `.npmrc` that carry no credentials.
/// Registry-scoped lines (`//host/:...`) are dropped whole, as are names
/// that look like credentials; credentials inside a URL are removed.
fn settings(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';', '[']) || line.starts_with("//") {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            let lower = key.to_ascii_lowercase();
            if key.is_empty() || CREDENTIAL_HINTS.iter().any(|h| lower.contains(h)) {
                return None;
            }
            Some(format!("{key}={}", without_userinfo(value.trim())))
        })
        .collect()
}

/// `scheme://user:pass@host/...` without `user:pass@`.
fn without_userinfo(value: &str) -> String {
    let Some(start) = value.find("://").map(|i| i + 3) else {
        return value.to_string();
    };
    let authority_end = value[start..]
        .find(['/', '?', '#'])
        .map_or(value.len(), |i| start + i);
    match value[start..authority_end].rfind('@') {
        Some(at) => format!("{}{}", &value[..start], &value[start + at + 1..]),
        None => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{settings, write};

    #[test]
    fn settings_keep_behavior_and_drop_credentials() {
        let npmrc = "\
# corporate network
proxy=http://alice:s3cret@proxy.corp:8080
https-proxy = http://proxy.corp:8080/
noproxy=127.0.0.1,localhost
registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=npm_abcdefghijklmnopqrstuvwxyz0123456789
_auth=dXNlcjpwYXNz
email=alice@example.com
always-auth=true
cafile=/etc/ssl/corp.pem
keyfile=/home/alice/key.pem
node-linker=hoisted
[section]
";
        assert_eq!(
            settings(npmrc),
            [
                "proxy=http://proxy.corp:8080",
                "https-proxy=http://proxy.corp:8080/",
                "noproxy=127.0.0.1,localhost",
                "registry=https://registry.npmjs.org/",
                "cafile=/etc/ssl/corp.pem",
                "node-linker=hoisted",
            ]
        );
    }

    #[test]
    fn the_project_follows_the_user_config_so_it_wins() {
        let dir = tempfile::tempdir().unwrap();
        let (home, project) = (dir.path().join("home"), dir.path().join("app"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(home.join(".npmrc"), "registry=https://user.example/\n").unwrap();
        std::fs::write(
            project.join(".npmrc"),
            "registry=https://project.example/\n",
        )
        .unwrap();
        let file = write(&project, &home, dir.path()).unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(file).unwrap(),
            "registry=https://user.example/\nregistry=https://project.example/\n"
        );

        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            write(empty.path(), empty.path(), empty.path()).unwrap(),
            None
        );
    }
}
