//! Local-only project browser, command suggestions, and command-line parser
//! for the owner dashboard. Never reachable by guests.
use anyhow::{Result, bail, ensure};
use guestpass_manifest::Target;
use guestpass_tools::{MAX_READ_BYTES, RunContext, ToolError};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Component, Path};

const MAX_BROWSE_ENTRIES: usize = 200;
const MAX_DIR_DEPTH: usize = 6;
pub(super) const MAX_DIR_FILES: usize = 50;
const MAX_DIR_VISITED: usize = 5_000;
const MAX_SUGGESTIONS: usize = 12;

/// Directories never shown in the project browser or walked by "Add folder".
const HIDDEN_DIRS: &[&str] = &[".git", ".guestpass"];

/// Dependency and build-output directories skipped when adding a folder's files.
const SKIP_WALK_DIRS: &[&str] = &[
    ".git",
    ".guestpass",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    "dist",
    "build",
];

const RISKY_SCRIPT_WORDS: &[&str] = &[
    "deploy", "publish", "release", "push", "upload", "migrate", "seed", "reset", "drop", "destroy",
];
const SKIP_SCRIPT_NAMES: &[&str] = &["dev", "start", "serve", "watch", "preview"];
const PRIORITY_SCRIPTS: &[&str] = &["build", "test", "typecheck", "lint", "check"];
const SAFE_MAKE_TARGETS: &[&str] = &["build", "test", "check", "lint", "fmt"];

#[derive(Debug, Serialize)]
pub(super) struct BrowseEntry {
    pub name: String,
    pub path: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<&'static str>,
    /// This file, as it is on disk now, is already offered.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub offered: bool,
    /// A file of this path is offered, but an earlier one: it has been
    /// replaced on disk since, and reads of the offered one are refused.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub replaced: bool,
    /// A dependency or build folder. It is left out when a folder above
    /// it is added, so its files are picked from inside it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
}

/// The files a session offers for reading, by path and identity.
pub(super) type Offered = BTreeSet<(String, u64, u64)>;

#[derive(Debug, Serialize)]
pub(super) struct BrowseListing {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub entries: Vec<BrowseEntry>,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct SuggestedCommand {
    pub label: String,
    pub argv: Vec<String>,
}

fn normalize_rel_dir(raw: &str) -> Result<String> {
    if raw.is_empty() || raw == "." {
        return Ok(String::new());
    }
    let path = Path::new(raw);
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("path must be valid UTF-8"))?;
                parts.push(s);
            }
            Component::CurDir => {}
            _ => bail!("directory path must stay inside the project"),
        }
    }
    Ok(parts.join("/"))
}

fn is_hidden_dir_path(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(c, Component::Normal(part) if part
            .to_str()
            .is_some_and(|s| HIDDEN_DIRS.iter().any(|h| s.eq_ignore_ascii_case(h))))
    })
}

fn resolve_dir(tools: &RunContext, rel_dir: &str) -> Result<(String, std::path::PathBuf)> {
    let clean = normalize_rel_dir(rel_dir)?;
    ensure!(
        !is_hidden_dir_path(Path::new(&clean))
            && !guestpass_tools::is_secret_path(Path::new(&clean)),
        "directory cannot be browsed"
    );
    let full = if clean.is_empty() {
        tools.project_root.clone()
    } else {
        tools.project_root.join(&clean)
    };
    let canon = full
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("directory was not found"))?;
    ensure!(
        canon.starts_with(&tools.project_root),
        "directory is outside the project"
    );
    ensure!(canon.is_dir(), "not a directory");
    let spelled = guestpass_tools::spelled(&tools.project_root, &canon)
        .ok_or_else(|| anyhow::anyhow!("directory is outside the project"))?;
    ensure!(
        !is_hidden_dir_path(&spelled) && !guestpass_tools::is_secret_path(&spelled),
        "directory cannot be browsed"
    );
    let normalized = spelled
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    Ok((normalized, canon))
}

/// Read items whose recorded file identity no longer matches disk.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct StaleReadItems {
    /// Stale entries that share a path with another entry matching disk now.
    pub replaced: Vec<u64>,
    /// Stale entries with no current matching entry, while a different file exists at that path.
    pub changed: Vec<u64>,
    /// Stale entries whose file is no longer present on disk.
    pub missing: Vec<u64>,
}

/// Classifies read items whose `(dev, ino)` no longer matches the file on disk.
pub(super) fn stale_read_items(root: &Path, items: &serde_json::Value) -> StaleReadItems {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    let mut by_path: BTreeMap<&str, Vec<(u64, u64, u64)>> = BTreeMap::new();
    for item in items.as_array().into_iter().flatten() {
        let target = &item["target"];
        if let (Some("read"), Some(path), Some(id), Some(dev), Some(ino)) = (
            target["kind"].as_str(),
            target["path"].as_str(),
            item["id"].as_u64(),
            target["file_id"]["dev"].as_u64(),
            target["file_id"]["ino"].as_u64(),
        ) {
            by_path.entry(path).or_default().push((id, dev, ino));
        }
    }
    let mut out = StaleReadItems::default();
    for (path, entries) in by_path {
        let now = std::fs::metadata(root.join(path))
            .ok()
            .filter(|meta| meta.is_file())
            .map(|meta| (meta.dev(), meta.ino()));
        let has_current = now.is_some()
            && entries
                .iter()
                .any(|(_, dev, ino)| Some((*dev, *ino)) == now);
        for (id, dev, ino) in entries {
            if Some((dev, ino)) == now {
                continue;
            }
            if has_current {
                out.replaced.push(id);
            } else if now.is_some() {
                out.changed.push(id);
            } else {
                out.missing.push(id);
            }
        }
    }
    out
}

/// Lists one directory inside the project for the owner dashboard.
/// Bounds directory enumeration before running per-file checks.
pub(super) fn browse(
    tools: &RunContext,
    rel_dir: &str,
    offered: &Offered,
) -> Result<BrowseListing> {
    use std::os::unix::fs::MetadataExt;

    let (clean, dir) = resolve_dir(tools, rel_dir)?;
    let parent = if clean.is_empty() {
        None
    } else {
        match clean.rsplit_once('/') {
            Some((head, _)) => Some(head.to_string()),
            None => Some(String::new()),
        }
    };
    let mut raw_entries = Vec::new();
    let mut truncated = false;
    for entry in std::fs::read_dir(&dir)? {
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() && HIDDEN_DIRS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            continue;
        }
        if raw_entries.len() >= MAX_BROWSE_ENTRIES {
            truncated = true;
            break;
        }
        raw_entries.push((name, file_type));
    }

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for (name, file_type) in raw_entries {
        let rel = if clean.is_empty() {
            name.clone()
        } else {
            format!("{clean}/{name}")
        };
        if file_type.is_dir() {
            let blocked = if guestpass_tools::is_secret_path(Path::new(&rel)) {
                Some("secret")
            } else if tools
                .never
                .as_ref()
                .is_some_and(|never| never.covers_path(&rel))
            {
                Some("never-shared")
            } else {
                None
            };
            let skipped = SKIP_WALK_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d));
            dirs.push(BrowseEntry {
                name,
                path: rel,
                kind: "dir",
                size: None,
                blocked,
                offered: false,
                replaced: false,
                skipped,
            });
            continue;
        }
        // Check regular files and symlinks that point to files inside the project.
        let mut state = (false, false);
        let (size, blocked) = if guestpass_tools::is_secret_path(Path::new(&rel)) {
            (None, Some("secret"))
        } else {
            match guestpass_tools::offered(tools, &rel) {
                Ok(canonical_rel) => {
                    match std::fs::metadata(tools.project_root.join(&canonical_rel)) {
                        Ok(meta) if meta.is_file() => {
                            if meta.nlink() != 1
                                && guestpass_tools::is_secret_file(&tools.project_root, &meta)
                            {
                                (Some(meta.len()), Some("secret"))
                            } else if meta.len() > guestpass_tools::MAX_FILE_BYTES {
                                (Some(meta.len()), Some("over 16 MiB"))
                            } else {
                                let same = offered.contains(&(
                                    canonical_rel.clone(),
                                    meta.dev(),
                                    meta.ino(),
                                ));
                                let named = offered.iter().any(|(path, ..)| *path == canonical_rel);
                                state = (same, named && !same);
                                (Some(meta.len()), None)
                            }
                        }
                        Ok(meta) if meta.is_dir() => {
                            // Symlinked directory inside the project: skip in file list.
                            continue;
                        }
                        _ => continue,
                    }
                }
                Err(ToolError::Secret(_)) => (None, Some("secret")),
                Err(ToolError::NeverShared(_)) => (None, Some("never-shared")),
                Err(ToolError::OutsideProject(_)) => (None, Some("outside project")),
                Err(_) => continue,
            }
        };
        files.push(BrowseEntry {
            name,
            path: rel,
            kind: "file",
            size,
            blocked,
            offered: state.0,
            replaced: state.1,
            skipped: false,
        });
    }
    dirs.sort_by(|a, b| a.name.cmp(&b.name));
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let mut entries = dirs;
    entries.extend(files);
    Ok(BrowseListing {
        path: clean,
        parent,
        entries,
        truncated,
    })
}

/// Walks one directory inside the project and collects bounded, safe `Target::Read`
/// items. Skips secrets, hard-linked secrets, never-shared files, oversized files,
/// symlinks, and dependency/build directories.
pub(super) fn collect_directory_files(
    tools: &RunContext,
    rel_dir: &str,
) -> Result<(Vec<Target>, usize)> {
    use std::os::unix::fs::MetadataExt;

    let (clean, root_dir) = resolve_dir(tools, rel_dir)?;
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut skipped = 0usize;
    let mut visited = 0usize;
    let mut stack = vec![(root_dir, clean, 0usize)];

    while let Some((dir, rel_prefix, depth)) = stack.pop() {
        let remaining = MAX_DIR_VISITED.saturating_sub(visited);
        if remaining == 0 {
            skipped += 1;
            return Ok((targets, skipped));
        }
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            skipped += 1;
            continue;
        };
        // Bound enumeration to the remaining visit budget plus one overflow
        // sentinel before allocating or sorting.
        let mut children: Vec<_> = read_dir
            .take(remaining.saturating_add(1))
            .filter_map(Result::ok)
            .collect();
        let overflowed = children.len() > remaining;
        if overflowed {
            children.truncate(remaining);
        }
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            visited += 1;
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                skipped += 1;
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                skipped += 1;
                continue;
            };
            if ft.is_symlink() {
                skipped += 1;
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if ft.is_dir() {
                if depth < MAX_DIR_DEPTH
                    && !SKIP_WALK_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d))
                    && !guestpass_tools::is_secret_path(Path::new(&rel))
                {
                    stack.push((entry.path(), rel, depth + 1));
                } else {
                    skipped += 1;
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if targets.len() >= MAX_DIR_FILES {
                skipped += 1;
                continue;
            }
            if guestpass_tools::is_secret_path(Path::new(&rel)) {
                skipped += 1;
                continue;
            }
            let Ok(canonical_rel) = guestpass_tools::offered(tools, &rel) else {
                skipped += 1;
                continue;
            };
            if !seen.insert(canonical_rel.clone()) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(tools.project_root.join(&canonical_rel)) else {
                skipped += 1;
                continue;
            };
            if !meta.is_file()
                || meta.len() > MAX_READ_BYTES
                || (meta.nlink() != 1
                    && guestpass_tools::is_secret_file(&tools.project_root, &meta))
            {
                skipped += 1;
                continue;
            }
            targets.push(Target::Read {
                path: canonical_rel,
                max_bytes: MAX_READ_BYTES,
                file_id: guestpass_manifest::FileId {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            });
        }
        if overflowed {
            skipped += 1;
            return Ok((targets, skipped));
        }
    }
    Ok((targets, skipped))
}

/// Parses a single command line into an argv vector without invoking a shell.
/// Supports single quotes, double quotes, and backslash escapes. Refuses
/// unquoted shell operators (`|`, `;`, `&`, `<`, `>`, `` ` ``, `$`).
pub(super) fn parse_command_line(input: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut single = false;
    let mut double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if single {
            if c == '\'' {
                single = false;
            } else {
                current.push(c);
            }
            continue;
        }
        if double {
            match c {
                '"' => double = false,
                // As a shell reads it: inside double quotes a backslash
                // escapes only these four, and is kept before anything else.
                '\\' => {
                    let next = chars
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("trailing backslash in command"))?;
                    if !matches!(next, '"' | '\\' | '$' | '`') {
                        current.push('\\');
                    }
                    current.push(next);
                }
                _ => current.push(c),
            }
            continue;
        }
        match c {
            c if c.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                single = true;
                in_token = true;
            }
            '"' => {
                double = true;
                in_token = true;
            }
            '\\' => {
                let next = chars
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("trailing backslash in command"))?;
                current.push(next);
                in_token = true;
            }
            '|' | ';' | '&' | '<' | '>' | '`' | '$' => {
                bail!(
                    "commands run directly without a shell; remove shell operator `{c}` (or quote it if it is a literal argument)"
                );
            }
            _ => {
                current.push(c);
                in_token = true;
            }
        }
    }
    ensure!(!single && !double, "unclosed quote in command");
    if in_token {
        args.push(current);
    }
    ensure!(!args.is_empty(), "enter a command to run");
    Ok(args)
}

fn can_pin(tools: &RunContext, argv: &[String]) -> bool {
    guestpass_tools::pin_run(
        argv.to_vec(),
        &tools.project_root,
        tools.env.get("PATH"),
        60,
        guestpass_manifest::Network::Offline,
        std::collections::BTreeMap::new(),
    )
    .is_ok()
}

fn detect_js_pm(root: &Path) -> &'static str {
    if root.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if root.join("yarn.lock").is_file() {
        "yarn"
    } else if root.join("bun.lock").is_file() || root.join("bun.lockb").is_file() {
        "bun"
    } else {
        "npm"
    }
}

/// Reads a regular project file up to `max_bytes`, rejecting symlinks that
/// escape the project, non-regular files (such as FIFOs or device nodes), and
/// oversized files before reading.
fn read_project_file_bounded(tools: &RunContext, rel: &str, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read;

    let canonical_rel = guestpass_tools::offered(tools, rel).ok()?;
    let full = tools.project_root.join(canonical_rel);
    let meta = std::fs::metadata(&full).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(&full).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::with_capacity(opened.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= max_bytes).then_some(bytes)
}

/// Suggests safe, runnable diagnostic commands detected from project files.
/// Only includes commands whose executable resolves on this machine.
pub(super) fn suggest_commands(tools: &RunContext) -> Vec<SuggestedCommand> {
    let root = &tools.project_root;
    let mut out = Vec::new();
    let mut seen: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut push = |argv: Vec<String>| {
        if out.len() >= MAX_SUGGESTIONS || !seen.insert(argv.clone()) {
            return;
        }
        if can_pin(tools, &argv) {
            out.push(SuggestedCommand {
                label: argv.join(" "),
                argv,
            });
        }
    };

    // Node / JS / TS
    if let Some(bytes) = read_project_file_bounded(tools, "package.json", MAX_READ_BYTES)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(scripts) = val.get("scripts").and_then(|s| s.as_object())
    {
        let pm = detect_js_pm(root);
        let safe_script = |name: &str, body: &str| {
            let lower = name.to_ascii_lowercase();
            let body_lower = body.to_ascii_lowercase();
            !SKIP_SCRIPT_NAMES.contains(&lower.as_str())
                && !RISKY_SCRIPT_WORDS.iter().any(|w| lower.contains(w))
                && !body_lower.contains("--watch")
                && !body_lower.contains(" -w ")
                && !body_lower.ends_with(" -w")
        };
        for &preferred in PRIORITY_SCRIPTS {
            if let Some(body) = scripts.get(preferred).and_then(|v| v.as_str())
                && safe_script(preferred, body)
            {
                push(vec![pm.into(), "run".into(), preferred.into()]);
            }
        }
        for (name, body) in scripts {
            if let Some(body) = body.as_str()
                && !PRIORITY_SCRIPTS.contains(&name.as_str())
                && safe_script(name, body)
            {
                push(vec![pm.into(), "run".into(), name.clone()]);
            }
        }
        push(vec!["node".into(), "--version".into()]);
    }

    // Python
    if root.join("pyproject.toml").is_file()
        || root.join("pytest.ini").is_file()
        || root.join("requirements.txt").is_file()
    {
        if root.join("uv.lock").is_file() {
            push(vec![
                "uv".into(),
                "run".into(),
                "--frozen".into(),
                "--offline".into(),
                "pytest".into(),
            ]);
        }
        if root.join(".venv/bin/pytest").is_file() {
            push(vec![".venv/bin/pytest".into()]);
        } else {
            push(vec!["pytest".into()]);
        }
        push(vec!["python3".into(), "--version".into()]);
    }

    // Rust
    if root.join("Cargo.toml").is_file() {
        push(vec!["cargo".into(), "check".into()]);
        push(vec!["cargo".into(), "test".into()]);
        push(vec!["rustc".into(), "--version".into()]);
    }

    // Go
    if root.join("go.mod").is_file() {
        push(vec!["go".into(), "test".into(), "./...".into()]);
        push(vec!["go".into(), "vet".into(), "./...".into()]);
        push(vec!["go".into(), "version".into()]);
    }

    // Makefile
    if let Some(bytes) = read_project_file_bounded(tools, "Makefile", MAX_READ_BYTES)
        && let Ok(text) = String::from_utf8(bytes)
    {
        for line in text.lines() {
            if let Some(target) = line.split(':').next()
                && !line.starts_with(char::is_whitespace)
                && !line.contains(":=")
                && SAFE_MAKE_TARGETS.contains(&target.trim())
            {
                push(vec!["make".into(), target.trim().into()]);
            }
        }
    }

    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_tools(root: &Path) -> RunContext {
        RunContext {
            project_root: root.canonicalize().unwrap(),
            home: root.to_path_buf(),
            isolation: guestpass_sandbox::Isolation::Seatbelt,
            launcher: guestpass_sandbox::Launcher {
                program: "unused".into(),
                prefix: vec![],
            },
            env: std::env::vars().filter(|(k, _)| k == "PATH").collect(),
            max_output: 1000,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }
    }

    /// The listing says whether a file is offered as it is now. One that
    /// was replaced on disk since it was added is not, and can be added again.
    #[test]
    fn a_listed_file_is_marked_offered_only_while_it_is_the_same_file() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let tools = test_tools(dir.path());
        let root = tools.project_root.clone();
        std::fs::write(root.join("notes.txt"), "first").unwrap();
        std::fs::write(root.join("other.txt"), "other").unwrap();
        let meta = root.join("notes.txt").metadata().unwrap();
        let offered: Offered = [("notes.txt".to_string(), meta.dev(), meta.ino())].into();
        let entry = |listing: &BrowseListing, name: &str| {
            let e = listing.entries.iter().find(|e| e.name == name).unwrap();
            (e.offered, e.replaced)
        };
        let listing = browse(&tools, "", &offered).unwrap();
        assert_eq!(entry(&listing, "notes.txt"), (true, false));
        assert_eq!(entry(&listing, "other.txt"), (false, false));

        // An editor's save: a new file moved over the old name.
        std::fs::write(root.join("notes.new"), "second").unwrap();
        std::fs::rename(root.join("notes.new"), root.join("notes.txt")).unwrap();
        let listing = browse(&tools, "", &offered).unwrap();
        assert_eq!(entry(&listing, "notes.txt"), (false, true));
    }

    /// Which of two entries for one path is the stale one is told by the
    /// file on disk now, not by which was added last.
    #[test]
    fn the_entry_for_a_replaced_file_is_told_by_the_file_on_disk() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let id_of = |name: &str| {
            let meta = root.join(name).metadata().unwrap();
            serde_json::json!({"dev": meta.dev(), "ino": meta.ino()})
        };
        std::fs::write(root.join("notes.txt"), "first").unwrap();
        std::fs::write(root.join("single.txt"), "one").unwrap();
        let first = id_of("notes.txt");
        // Kept aside, replaced, and added again.
        std::fs::rename(root.join("notes.txt"), root.join("notes.first")).unwrap();
        std::fs::write(root.join("notes.txt"), "second").unwrap();
        let second = id_of("notes.txt");
        let items = serde_json::json!([
            {"id": 1, "target": {"kind": "read", "path": "notes.txt", "file_id": first}},
            {"id": 2, "target": {"kind": "read", "path": "single.txt", "file_id": id_of("single.txt")}},
            {"id": 3, "target": {"kind": "read", "path": "notes.txt", "file_id": second}},
            {"id": 4, "target": {"kind": "run", "argv": ["true"]}},
        ]);
        assert_eq!(
            stale_read_items(&root, &items),
            StaleReadItems {
                replaced: vec![1],
                changed: vec![],
                missing: vec![],
            }
        );
        // The first file is put back: now the later entry is the stale one.
        std::fs::rename(root.join("notes.first"), root.join("notes.txt")).unwrap();
        assert_eq!(
            stale_read_items(&root, &items),
            StaleReadItems {
                replaced: vec![3],
                changed: vec![],
                missing: vec![],
            }
        );
        // A single-entry file replaced atomically is flagged as changed immediately.
        std::fs::write(root.join("single.new"), "two").unwrap();
        std::fs::rename(root.join("single.new"), root.join("single.txt")).unwrap();
        assert_eq!(
            stale_read_items(&root, &items),
            StaleReadItems {
                replaced: vec![3],
                changed: vec![2],
                missing: vec![],
            }
        );
        // Neither entry matches once the file is removed from disk.
        std::fs::remove_file(root.join("notes.txt")).unwrap();
        assert_eq!(
            stale_read_items(&root, &items),
            StaleReadItems {
                replaced: vec![],
                changed: vec![2],
                missing: vec![1, 3],
            }
        );
    }

    #[test]
    fn parse_command_line_handles_quotes_and_rejects_shell_operators() {
        assert_eq!(
            parse_command_line("npm run build").unwrap(),
            vec!["npm", "run", "build"]
        );
        assert_eq!(
            parse_command_line(r#"pytest -k "auth test" 'tests/a b.py'"#).unwrap(),
            vec!["pytest", "-k", "auth test", "tests/a b.py"]
        );
        assert_eq!(
            parse_command_line(r"echo hello\ world").unwrap(),
            vec!["echo", "hello world"]
        );
        // Inside double quotes a backslash stays, except before a quote,
        // a backslash, a dollar sign or a backtick.
        assert_eq!(
            parse_command_line(r#"python3 -c "print('\n')""#).unwrap(),
            vec!["python3", "-c", r"print('\n')"]
        );
        assert_eq!(
            parse_command_line(r#"grep -E "\d+\.\d+" notes.txt"#).unwrap(),
            vec!["grep", "-E", r"\d+\.\d+", "notes.txt"]
        );
        assert_eq!(
            parse_command_line(r#"echo "a\"b" "c\\d" "e\$f""#).unwrap(),
            vec!["echo", r#"a"b"#, r"c\d", "e$f"]
        );
        for bad in [
            "",
            "   ",
            "npm test && rm -rf /",
            "cat a | grep b",
            "echo $(whoami)",
            "echo `id`",
            "npm run 'unclosed",
            r#"npm run "unclosed"#,
        ] {
            assert!(parse_command_line(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn browse_lists_entries_marks_secrets_and_blocks_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        std::fs::write(root.join(".env"), "SECRET=abc").unwrap();
        std::fs::write(
            root.join("big.bin"),
            vec![b'x'; (guestpass_tools::MAX_FILE_BYTES + 1) as usize],
        )
        .unwrap();
        // More than one read returns: offered, and read a part at a time.
        std::fs::write(
            root.join("build.log"),
            vec![b'x'; (MAX_READ_BYTES + 1) as usize],
        )
        .unwrap();
        std::fs::write(root.join("src/index.ts"), "export {}").unwrap();

        let tools = test_tools(root);
        let listing = browse(&tools, "", &Offered::new()).unwrap();
        assert_eq!(listing.path, "");
        assert_eq!(listing.parent, None);
        assert!(!listing.entries.iter().any(|e| e.name == ".git"));
        assert!(
            listing
                .entries
                .iter()
                .any(|e| e.name == "src" && e.kind == "dir" && e.blocked.is_none())
        );
        // A dependency folder can be opened, and is marked as one whose
        // files are picked from inside it.
        assert!(listing.entries.iter().any(|e| {
            e.name == "node_modules" && e.kind == "dir" && e.blocked.is_none() && e.skipped
        }));
        assert!(
            listing
                .entries
                .iter()
                .any(|e| e.name == "src" && !e.skipped)
        );
        let inside = browse(&tools, "node_modules", &Offered::new()).unwrap();
        assert!(inside.entries.iter().any(|e| e.name == "pkg"));
        assert!(
            listing
                .entries
                .iter()
                .any(|e| e.name == ".env" && e.blocked == Some("secret"))
        );
        assert!(
            listing
                .entries
                .iter()
                .any(|e| e.name == "big.bin" && e.blocked == Some("over 16 MiB"))
        );
        assert!(
            listing
                .entries
                .iter()
                .any(|e| e.name == "build.log" && e.blocked.is_none())
        );

        let sub = browse(&tools, "src", &Offered::new()).unwrap();
        assert_eq!(sub.path, "src");
        assert_eq!(sub.parent.as_deref(), Some(""));
        assert_eq!(sub.entries.len(), 1);
        assert_eq!(sub.entries[0].path, "src/index.ts");

        assert!(browse(&tools, "../outside", &Offered::new()).is_err());
        assert!(browse(&tools, "/etc", &Offered::new()).is_err());
    }

    #[test]
    fn collect_directory_files_skips_secrets_hardlinks_and_dependency_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/node_modules/pkg")).unwrap();
        std::fs::write(root.join("src/a.ts"), "a").unwrap();
        std::fs::write(root.join("src/.env"), "KEY=secret").unwrap();
        std::fs::hard_link(root.join("src/.env"), root.join("src/sneaky.ts")).unwrap();
        std::fs::write(root.join("src/node_modules/pkg/index.js"), "x").unwrap();

        let tools = test_tools(root);
        let (targets, skipped) = collect_directory_files(&tools, "src").unwrap();
        let paths: Vec<String> = targets
            .into_iter()
            .filter_map(|t| match t {
                Target::Read { path, .. } => Some(path),
                _ => None,
            })
            .collect();
        assert_eq!(paths, vec!["src/a.ts"]);
        assert!(skipped >= 3, "expected skipped >= 3, got {skipped}");
    }

    #[test]
    fn suggest_commands_filters_risky_and_watch_scripts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"scripts":{"build":"tsc","test":"vitest run","dev":"vite","deploy":"s3 sync","migrate":"prisma migrate deploy","seed":"node seed.js","watch-test":"vitest --watch"}}"#,
        )
        .unwrap();
        let tools = test_tools(root);
        let suggested = suggest_commands(&tools);
        let labels: Vec<&str> = suggested.iter().map(|s| s.label.as_str()).collect();
        for forbidden in ["dev", "deploy", "migrate", "seed", "watch-test"] {
            assert!(
                !labels.iter().any(|l| l.contains(forbidden)),
                "unexpected suggestion for {forbidden}: {labels:?}"
            );
        }
    }

    #[test]
    fn normalize_rel_dir_preserves_whitespace_and_rejects_absolute() {
        assert_eq!(normalize_rel_dir("").unwrap(), "");
        assert_eq!(normalize_rel_dir(".").unwrap(), "");
        assert_eq!(normalize_rel_dir("src ").unwrap(), "src ");
        assert_eq!(normalize_rel_dir("   ").unwrap(), "   ");
        assert!(normalize_rel_dir("/etc").is_err());
        assert!(normalize_rel_dir("../outside").is_err());
    }

    #[test]
    fn read_project_file_bounded_rejects_oversized_and_escaping_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("big.json"),
            vec![b' '; (MAX_READ_BYTES + 1) as usize],
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/dev/zero", root.join("package.json")).unwrap();

        let tools = test_tools(root);
        assert!(read_project_file_bounded(&tools, "big.json", MAX_READ_BYTES).is_none());
        #[cfg(unix)]
        assert!(read_project_file_bounded(&tools, "package.json", MAX_READ_BYTES).is_none());
    }
}
