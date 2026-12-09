//! A view of the project's `.git` for one run under Seatbelt.
//!
//! The sandbox keeps `.git/config` and `.git/credentials` from a command:
//! the config can hold tokens (`http.*.extraheader` written by CI checkouts,
//! remote URLs with credentials). Linux covers the file with an empty one,
//! which git reads as no settings. Seatbelt can only refuse the read, and
//! git stops at a config it cannot open.
//!
//! So a run on macOS gets its own git folder in a temporary directory:
//! a config holding only settings that carry no secret, and links to every
//! other entry of the real `.git`, as `git-new-workdir` does. `GIT_DIR`
//! points git at it. The real `.git` stays read-only to the command, the
//! links resolve to it, and the folder is removed when the run ends.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Entries of `.git` the view never links: they stay out of reach.
const NOT_LINKED: &[&str] = &["config", "credentials"];

/// Settings a run's git may see: how the repository is stored and which
/// remote branch a local one follows. Not remote URLs, HTTP headers,
/// credential helpers, includes or anything else.
fn kept(key: &str) -> bool {
    const CORE: &[&str] = &[
        "core.repositoryformatversion",
        "core.bare",
        "core.filemode",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.symlinks",
        "core.logallrefupdates",
        "core.autocrlf",
        "core.eol",
        "core.quotepath",
    ];
    if CORE.contains(&key) || key.starts_with("extensions.") {
        return true;
    }
    // `branch.<name>.remote|merge` and `remote.<name>.fetch`: what lets
    // `git status` say how far a branch is from the one it follows.
    let Some((section, rest)) = key.split_once('.') else {
        return false;
    };
    match section {
        "branch" => rest.ends_with(".remote") || rest.ends_with(".merge"),
        "remote" => rest.ends_with(".fetch"),
        _ => false,
    }
}

/// One run's git folder; removed when dropped.
#[derive(Debug)]
pub(crate) struct GitView {
    dir: PathBuf,
}

impl GitView {
    /// The view for `project`, when it has a `.git` folder holding a
    /// config. `git` reads the real config, outside the sandbox and without
    /// following includes; `None` when there is nothing to do or it fails,
    /// and the run goes on as before.
    pub(crate) fn prepare(project: &Path, git: Option<&Path>) -> Option<Self> {
        let real = project.join(".git");
        let meta = real.symlink_metadata().ok()?;
        if !meta.is_dir() || !real.join("config").is_file() {
            return None;
        }
        let dir = unique_dir()?;
        let view = GitView { dir };
        let settings = git.and_then(|git| read_settings(git, &real.join("config")));
        let config = render(
            &settings.unwrap_or_else(|| vec![("core.repositoryformatversion".into(), "0".into())]),
        );
        std::fs::write(view.dir.join("config"), config).ok()?;
        for entry in std::fs::read_dir(&real).ok()?.flatten() {
            let name = entry.file_name();
            let text = name.to_string_lossy();
            if NOT_LINKED.contains(&text.as_ref()) {
                continue;
            }
            // Git reads a `HEAD` that is a link as the name of a ref, so
            // `HEAD`, `ORIG_HEAD` and the like are copied; the rest is linked.
            let file = entry.file_type().is_ok_and(|t| t.is_file());
            if file && text.ends_with("HEAD") {
                std::fs::copy(entry.path(), view.dir.join(&name)).ok()?;
            } else {
                std::os::unix::fs::symlink(entry.path(), view.dir.join(&name)).ok()?;
            }
        }
        Some(view)
    }

    /// What the run's git is given: this folder, and the project as its
    /// work tree.
    pub(crate) fn env(&self, project: &Path) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("GIT_DIR".into(), self.dir.to_string_lossy().into_owned()),
            (
                "GIT_WORK_TREE".into(),
                project.to_string_lossy().into_owned(),
            ),
        ])
    }
}

impl Drop for GitView {
    fn drop(&mut self) {
        // Removes the links, never what they point to.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A new folder only this user can open. Its name need not be secret: it
/// is created, not reused, and creation fails if the name exists.
fn unique_dir() -> Option<PathBuf> {
    use std::hash::{BuildHasher, Hasher};
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir();
    for attempt in 0..16u32 {
        let mut noise = std::collections::hash_map::RandomState::new().build_hasher();
        noise.write_u32(attempt);
        let name = format!(
            "guestpass-git-{}-{:016x}",
            std::process::id(),
            noise.finish()
        );
        let dir = base.join(name);
        if std::fs::DirBuilder::new().mode(0o700).create(&dir).is_ok() {
            return Some(dir);
        }
    }
    None
}

/// The real config's kept settings, as git itself reads them: no includes,
/// no global or system files.
fn read_settings(git: &Path, config: &Path) -> Option<Vec<(String, String)>> {
    let out = std::process::Command::new(git)
        .args(["config", "--no-includes", "--null", "--list", "--file"])
        .arg(config)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    Some(
        text.split('\0')
            .filter_map(|entry| {
                let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
                (!key.is_empty() && kept(key)).then(|| (key.to_string(), value.to_string()))
            })
            .collect(),
    )
}

/// Writes settings back in config syntax: `section.sub.name` becomes
/// `[section "sub"]` with `name = "value"`, quoted and escaped.
fn render(settings: &[(String, String)]) -> String {
    let quote = |s: &str| {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    };
    let mut out = String::new();
    let mut current: Option<String> = None;
    for (key, value) in settings {
        let (head, name) = key.rsplit_once('.').unwrap_or(("core", key.as_str()));
        let header = match head.split_once('.') {
            Some((section, sub)) => format!("[{section} {}]", quote(sub)),
            None => format!("[{head}]"),
        };
        if current.as_deref() != Some(header.as_str()) {
            out.push_str(&header);
            out.push('\n');
            current = Some(header);
        }
        out.push_str(&format!("\t{name} = {}\n", quote(value)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_settings_without_secrets_are_kept() {
        for key in [
            "core.repositoryformatversion",
            "core.ignorecase",
            "extensions.objectformat",
            "branch.main.remote",
            "branch.feature/x.merge",
            "remote.origin.fetch",
        ] {
            assert!(kept(key), "{key}");
        }
        for key in [
            "remote.origin.url",
            "remote.origin.pushurl",
            "http.https://github.com/.extraheader",
            "http.extraheader",
            "credential.helper",
            "credential.https://github.com.username",
            "url.https://x:token@github.com/.insteadof",
            "include.path",
            "includeif.gitdir:~/work/.path",
            "core.sshcommand",
            "core.hookspath",
            "core.fsmonitor",
            "user.email",
        ] {
            assert!(!kept(key), "{key}");
        }
    }

    #[test]
    fn render_quotes_sections_and_values() {
        let out = render(&[
            ("core.repositoryformatversion".into(), "0".into()),
            (
                "branch.feat/x \"y\".merge".into(),
                "refs/heads/feat/x".into(),
            ),
            (
                "remote.origin.fetch".into(),
                "+refs/heads/*:refs/remotes/origin/*".into(),
            ),
        ]);
        assert_eq!(
            out,
            "[core]\n\trepositoryformatversion = \"0\"\n\
             [branch \"feat/x \\\"y\\\"\"]\n\tmerge = \"refs/heads/feat/x\"\n\
             [remote \"origin\"]\n\tfetch = \"+refs/heads/*:refs/remotes/origin/*\"\n"
        );
    }
}
