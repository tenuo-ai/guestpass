//! What a sandboxed run may not read or modify (spec §8.5, §9.4).

use std::path::{Path, PathBuf};

/// Home-relative paths that are never readable: the always-deny list's
/// home entries, plus other well-known credential stores.
pub const HOME_SECRETS: &[&str] = &[
    ".ssh",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".config/pip",
    ".pip",
    ".docker/config.json",
    ".kube",
    ".gnupg",
    ".git-credentials",
    ".cache/huggingface/token",
    // Inside folders a run may read ([`HOME_RUNTIMES`]): the registry
    // tokens of Cargo and uv.
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".local/share/uv/credentials",
    ".kaggle/kaggle.json",
    ".condarc",
    ".npmrc",
    ".pypirc",
    ".netrc",
    // Global git settings can hold tokens (`http.extraheader`, `url.insteadOf`).
    ".gitconfig",
    ".config/git",
    // Shell and REPL history: where credentials typed on a command line
    // end up. macOS's Terminal keeps one history per session.
    ".zsh_history",
    ".zhistory",
    ".zsh_sessions",
    ".bash_history",
    ".bash_sessions",
    ".sh_history",
    ".history",
    ".local/share/fish",
    ".node_repl_history",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    ".sqlite_history",
    ".rediscli_history",
    ".irb_history",
    ".lesshst",
    ".viminfo",
    "Library/Keychains",
];

/// File and directory names that are never readable anywhere under the
/// project or the home directory: environment files in their common
/// spellings, files named for secrets or credentials, keys and package
/// manager credentials. `id_*` is narrowed to SSH key names, so that
/// ordinary files such as `id_map.js` stay readable. The Seatbelt profile
/// spells the same list as a regex (`macos.rs`, tested to agree).
pub fn is_secret_name(name: &str) -> bool {
    let name = folded(name);
    let name = name.as_str();
    matches!(
        name,
        ".env"
            | ".envrc"
            | ".dev.vars"
            | ".secret"
            | ".secrets"
            | "local.settings.json"
            | "secrets.toml"
            | "secrets.json"
            | "secrets.yml"
            | "secrets.yaml"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
            | "pip.conf"
            | ".vercel"
            | ".wrangler"
            | ".guestpass"
    ) || is_env_file_name(name)
        || name.ends_with(".tfvars")
        || (name.starts_with("credentials") && name.ends_with(".json"))
        || (name.starts_with("client_secret") && name.ends_with(".json"))
        || [".pem", ".key", ".p12", ".pfx"]
            .iter()
            .any(|ext| name.ends_with(ext))
        || is_ssh_key_name(name)
}

/// An environment file: `.env`, `.env.local`, `.env-prod`, `.env_test`,
/// `production.env`, `.envrc`, `.dev.vars`. Their values are also loaded,
/// so they never reach an output (guestpass-tools `secrets`).
pub fn is_env_file_name(name: &str) -> bool {
    let name = folded(name);
    let name = name.as_str();
    name == ".env"
        || name == ".envrc"
        || name == ".dev.vars"
        || [".env.", ".env-", ".env_"]
            .iter()
            .any(|p| name.starts_with(p))
        || (name.len() > ".env".len() && name.ends_with(".env"))
}

fn is_ssh_key_name(name: &str) -> bool {
    let name = name.strip_suffix(".pub").unwrap_or(name);
    let name = name.strip_suffix("_sk").unwrap_or(name);
    matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519")
}

/// Fold names consistently across direct file reads and command sandboxes.
pub fn folded(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars().flat_map(char::to_lowercase) {
        match c {
            '\u{17f}' => out.push('s'),
            '\u{df}' => out.push_str("ss"),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            c => out.push(c),
        }
    }
    out
}

/// Paths relative to a `.git` directory that are never readable.
pub const GIT_SECRETS: &[&str] = &["config", "config.worktree", "credentials"];

/// Project entries a run may read but not modify or create: what acts
/// later, outside the sandbox, without the owner choosing to run the
/// project's own code. Git hooks, direnv, mise and editor tasks; the
/// settings, servers and instructions that coding agents take from a
/// project; pipelines; a guestpass that `npx @tenuo/guestpass` would
/// prefer over the published one; and guestpass's own records. A build
/// has no reason to write any of them.
pub const PROJECT_READ_ONLY: &[&str] = &[
    ".git",
    ".envrc",
    ".vscode",
    ".idea",
    ".husky",
    ".guestpass",
    // Coding agents and editors: hooks, MCP servers and standing
    // instructions they take from the project.
    ".claude",
    ".cursor",
    ".cursorrules",
    ".mcp.json",
    ".zed",
    ".windsurf",
    ".codex",
    ".gemini",
    ".continue",
    ".roo",
    ".aider.conf.yml",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".devcontainer",
    ".devcontainer.json",
    // Hooks and pipelines.
    ".github",
    ".gitlab-ci.yml",
    ".circleci",
    ".pre-commit-config.yaml",
    "lefthook.yml",
    ".lefthook.yml",
    // Read when a shell enters the folder, as `.envrc` is.
    ".mise.toml",
    "mise.toml",
    "node_modules/@tenuo/guestpass",
    "node_modules/@tenuo/guestpass-darwin-arm64",
    "node_modules/@tenuo/guestpass-darwin-x64",
    "node_modules/@tenuo/guestpass-linux-arm64",
    "node_modules/@tenuo/guestpass-linux-x64",
    "node_modules/.bin/guestpass",
];

/// Where npx installs packages, guestpass included, relative to the home
/// directory. A run that changed it could make the next `npx @tenuo/guestpass`
/// run its code, outside any sandbox.
pub const NPX_INSTALLS: &str = ".npm/_npx";

/// The entries of an installed guestpass in a `node_modules` directory.
/// The launcher and the four platform packages, by name: other packages
/// under the same scope are not guestpass's to protect.
const GUESTPASS_PACKAGES: &[&str] = &[
    "@tenuo/guestpass",
    "@tenuo/guestpass-darwin-arm64",
    "@tenuo/guestpass-darwin-x64",
    "@tenuo/guestpass-linux-arm64",
    "@tenuo/guestpass-linux-x64",
    ".bin/guestpass",
];

/// guestpass's own installation, which runs may not change: npx's install
/// directory, the guestpass packages in every `node_modules` above this
/// binary, and the binary's directory (or the binary alone, when that
/// directory holds the project).
pub fn install_read_only(home: &Path, project: &Path) -> Vec<PathBuf> {
    let mut out = vec![home.join(NPX_INSTALLS)];
    if let Ok(exe) = std::env::current_exe().and_then(|e| e.canonicalize()) {
        for dir in exe.ancestors().skip(1) {
            if dir.file_name().is_some_and(|n| n == "node_modules") {
                out.extend(GUESTPASS_PACKAGES.iter().map(|p| dir.join(p)));
            }
        }
        match exe.parent() {
            Some(parent) if !project.starts_with(parent) => out.push(parent.to_path_buf()),
            _ => out.push(exe.clone()),
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every folder above `entry` that is a link, outermost first: the entry
/// is then reached through them, wherever they lead. A link that leads
/// nowhere is found too.
fn links_above(project: &Path, entry: &str) -> Vec<PathBuf> {
    let mut links = Vec::new();
    let mut current = project.to_path_buf();
    let mut parts = Path::new(entry).components().peekable();
    while let Some(part) = parts.next() {
        current.push(part);
        let Ok(meta) = current.symlink_metadata() else {
            break;
        };
        if parts.peek().is_some() && meta.file_type().is_symlink() {
            links.push(current.clone());
        }
    }
    links
}

/// Which [`PROJECT_READ_ONLY`] entries exist before a run, to find any it
/// created: on Linux a read-only mount covers only entries that exist.
///
/// A project that already has a link above one of them gets no commands
/// run at all ([`ProtectedEntries::behind_link`]): what a run does behind
/// a link, or to the link, cannot be told apart afterwards from what was
/// there. So cleanup has one kind of link to deal with, a new one.
#[derive(Debug, Clone)]
pub struct ProtectedEntries {
    project: PathBuf,
    /// The entries that existed.
    existed: Vec<&'static str>,
    /// Links above an entry that were there before the run.
    links: Vec<PathBuf>,
    /// The entries that were links themselves, and where each pointed. A
    /// read-only mount is on what a link leads to, not on the link.
    pointed: Vec<(&'static str, PathBuf)>,
}

/// Something a run added, and how to take it away.
enum Added {
    /// A protected entry with real folders all the way down to it:
    /// removed.
    Entry(PathBuf),
    /// A link the run put above a protected entry: unlinked, and what it
    /// leads to is left alone.
    Link(PathBuf),
    /// A protected entry behind a link that was there before the run:
    /// named, never removed.
    Behind(PathBuf),
    /// A protected entry that was a link, and no longer is that link: put
    /// back as it was.
    Repointed(PathBuf, PathBuf),
}

impl Added {
    fn path(&self) -> &PathBuf {
        match self {
            Added::Entry(path)
            | Added::Link(path)
            | Added::Behind(path)
            | Added::Repointed(path, _) => path,
        }
    }
}

impl ProtectedEntries {
    pub fn snapshot(project: &Path) -> ProtectedEntries {
        let (mut existed, mut links, mut pointed) = (Vec::new(), Vec::new(), Vec::new());
        for entry in PROJECT_READ_ONLY {
            if project.join(entry).symlink_metadata().is_ok() {
                existed.push(*entry);
            }
            if let Ok(target) = std::fs::read_link(project.join(entry)) {
                pointed.push((*entry, target));
            }
            for link in links_above(project, entry) {
                if !links.contains(&link) {
                    links.push(link);
                }
            }
        }
        ProtectedEntries {
            project: project.to_path_buf(),
            existed,
            links,
            pointed,
        }
    }

    /// A link above a protected entry that was there at the snapshot, if
    /// any. A caller runs no command in such a project.
    pub fn behind_link(&self) -> Option<&Path> {
        self.links.first().map(PathBuf::as_path)
    }

    fn added(&self) -> Vec<Added> {
        let mut added: Vec<Added> = Vec::new();
        for (entry, target) in &self.pointed {
            let path = self.project.join(entry);
            // Only where real folders lead to it. A link the run put above
            // it is dealt with below, and nothing is done behind it.
            if links_above(&self.project, entry).is_empty()
                && std::fs::read_link(&path).ok().as_ref() != Some(target)
            {
                added.push(Added::Repointed(path, target.clone()));
            }
        }
        for entry in PROJECT_READ_ONLY {
            let path = self.project.join(entry);
            let links = links_above(&self.project, entry);
            // A link the run put there is found whether or not it leads
            // to the entry yet.
            let found = match links.iter().find(|link| !self.links.contains(link)) {
                Some(link) => Added::Link(link.clone()),
                None if path.symlink_metadata().is_err() || self.existed.contains(entry) => {
                    continue;
                }
                None if links.is_empty() => Added::Entry(path),
                None => Added::Behind(path),
            };
            if !added.iter().any(|a| a.path() == found.path()) {
                added.push(found);
            }
        }
        added
    }

    /// What a run added: entries that did not exist at the snapshot and do
    /// now, and any link it put above an entry, named in place of the
    /// entries it leads to.
    pub fn created(&self) -> Vec<PathBuf> {
        self.added().iter().map(|a| a.path().clone()).collect()
    }

    /// Removes what a run created among them and returns what it found,
    /// removed or not. Nothing is followed: a link the run added is
    /// unlinked, never what it points to, and nothing behind a link is
    /// removed.
    pub fn remove_created(&self) -> Vec<PathBuf> {
        let added = self.added();
        for item in &added {
            let _ = match item {
                Added::Entry(path) => match path.symlink_metadata() {
                    Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
                    _ => std::fs::remove_file(path),
                },
                Added::Link(path) => std::fs::remove_file(path),
                Added::Behind(_) => Ok(()),
                Added::Repointed(path, target) => {
                    let _ = match path.symlink_metadata() {
                        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
                        _ => std::fs::remove_file(path),
                    };
                    std::os::unix::fs::symlink(target, path)
                }
            };
        }
        added.iter().map(|a| a.path().clone()).collect()
    }
}

/// What reaches the protected entries of a project besides their own
/// paths. See [`protected_reach`].
#[derive(Debug, Default)]
pub struct ProtectedReach {
    /// Where links at or inside a protected entry lead, when that is
    /// outside every protected entry: in the project, a place a run could
    /// otherwise write under its own path. To be made read-only.
    pub linked: Vec<PathBuf>,
    /// The folders such a link passes through inside the project, and
    /// those above where it leads, outermost first. To be kept where they
    /// are: a run that moved one aside could put its own in its place.
    pub pinned: Vec<PathBuf>,
    /// A link at or inside a protected entry that cannot be protected: it
    /// leads nowhere, so a run could put something there; it passes
    /// through another link in the project, which a run could point
    /// elsewhere; or it leaves the project for a place runs may write. A
    /// caller runs no command in such a project.
    pub unprotected: Option<PathBuf>,
    /// A protected file with a second name (a hard link) that is not
    /// protected. A caller runs no command in such a project.
    pub second_name: Option<PathBuf>,
}

/// A link, followed one step at a time.
struct Followed {
    /// Where it leads: the real path, as the system resolves it.
    real: PathBuf,
    /// Every further link passed on the way, each by its own real
    /// location.
    hops: Vec<PathBuf>,
    /// Every folder entered on the way, those a `..` left again included.
    through: Vec<PathBuf>,
}

/// Follows `link`. `None` when it leads nowhere.
fn follow(link: &Path) -> Option<Followed> {
    use std::path::Component;
    let mut at = link.parent()?.canonicalize().ok()?;
    let (mut hops, mut through) = (Vec::new(), Vec::new());
    let mut pending: Vec<std::ffi::OsString> = Vec::new();
    let push = |pending: &mut Vec<std::ffi::OsString>, target: &Path| {
        let parts = target.components().map(|c| c.as_os_str().to_os_string());
        pending.extend(parts.collect::<Vec<_>>().into_iter().rev());
    };
    push(&mut pending, &std::fs::read_link(link).ok()?);
    // Whether `at` is a folder: a path goes on only through folders.
    let mut folder = true;
    while let Some(part) = pending.pop() {
        let part = Path::new(&part).components().next()?;
        if !folder && !matches!(part, Component::RootDir | Component::Prefix(_)) {
            return None;
        }
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                at.pop();
            }
            Component::RootDir | Component::Prefix(_) => {
                at = PathBuf::from("/");
                folder = true;
            }
            Component::Normal(name) => {
                let next = at.join(name);
                let meta = next.symlink_metadata().ok()?;
                if !meta.file_type().is_symlink() {
                    // By the name the disk has for it, whatever the
                    // spelling in the link.
                    at = next.canonicalize().ok()?;
                    folder = meta.is_dir();
                    if folder {
                        through.push(at.clone());
                    }
                } else if hops.len() < 40 {
                    push(&mut pending, &std::fs::read_link(&next).ok()?);
                    hops.push(next);
                } else {
                    return None;
                }
            }
        }
    }
    // As the system names it.
    let real = link.canonicalize().ok()?;
    Some(Followed {
        real,
        hops,
        through,
    })
}

/// The places outside a project that a run may write, by their real
/// paths: temporary folders, and the caches in the home folder.
fn writable_outside(home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = ["/tmp", "/var/tmp", "/private/var/folders", "/dev/shm"]
        .iter()
        .map(PathBuf::from)
        .chain(HOME_CACHES.iter().map(|cache| home.join(cache)))
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Follows the [`PROJECT_READ_ONLY`] entries of `project` to what else
/// they reach: sandboxes protect them by path, and a link or a second
/// name leads to the same file by another one.
///
/// A link has to stay out of a run's reach all the way. Inside the
/// project, where it leads is made read-only and the folders on the way
/// are kept in place; a further link on the way has to be protected
/// itself. Outside the project, nothing on the way may be where runs
/// write (temporary folders and the caches under `home`). What a link
/// leads to is searched in turn, as part of what is protected.
///
/// Of `.git`, only the hooks are searched (clones share history through
/// hard links), and guestpass's own packages are not searched; a link at
/// one of them is followed like any other. Dependency folders inside an
/// entry are left out, as package managers build them from hard links.
/// Fails when there
/// are more than [`MAX_SCAN_ENTRIES`] entries to look at.
pub fn protected_reach(project: &Path, home: &Path) -> Result<ProtectedReach, String> {
    reach_given(project, &writable_outside(home))
}

/// [`protected_reach`], given the places outside the project that a run
/// may write.
fn reach_given(project: &Path, writable: &[PathBuf]) -> Result<ProtectedReach, String> {
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::MetadataExt;
    let root = project
        .canonicalize()
        .unwrap_or_else(|_| project.to_path_buf());
    // Protected already: inside an entry, or inside what a link led to.
    let covered = |real: &Path, linked: &[PathBuf]| {
        PROJECT_READ_ONLY
            .iter()
            .any(|entry| real.starts_with(root.join(entry)))
            || linked.iter().any(|target| real.starts_with(target))
    };
    let inside = |path: &Path| path != root && path.starts_with(&root);
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    let mut reach = ProtectedReach::default();
    // The links found, and those that cannot be protected.
    let mut links: Vec<(PathBuf, Followed)> = Vec::new();
    let mut unprotected: Vec<PathBuf> = Vec::new();
    // By file: the names found for it, of how many.
    let mut names: HashMap<(u64, u64), (HashSet<PathBuf>, u64)> = HashMap::new();
    let mut visited: HashSet<(u64, u64)> = HashSet::new();
    let mut budget = MAX_SCAN_ENTRIES;
    // Where a link leads: not the project or what holds it, and outside
    // the project, nowhere a run writes.
    let leads = |link: &Path| {
        follow(link).filter(|to| {
            !root.starts_with(&to.real)
                && (inside(&to.real)
                    || !writable
                        .iter()
                        .any(|w| to.real.starts_with(w) || w.starts_with(&to.real)))
        })
    };
    let mut stack: Vec<PathBuf> = Vec::new();
    for entry in PROJECT_READ_ONLY {
        let mut path = root.join(entry);
        // `.git` and guestpass's packages are not searched, being built
        // from hard links; a link at one of them is followed all the same.
        let unsearched = *entry == ".git" || entry.starts_with("node_modules");
        let link = path
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink());
        if unsearched && link {
            let Some(to) = leads(&path) else {
                unprotected.push(path);
                continue;
            };
            let real = to.real.clone();
            if !covered(&real, &reach.linked) {
                reach.linked.push(real.clone());
            }
            links.push((path, to));
            path = real;
        }
        match *entry {
            ".git" => stack.push(path.join("hooks")),
            _ if unsearched => {}
            _ => stack.push(path),
        }
    }
    while let Some(path) = stack.pop() {
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            // Not there, or under a `.git` that is a file, as in a
            // worktree: its hooks are kept elsewhere.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(error) => return Err(failed(&path, error)),
        };
        if meta.file_type().is_symlink() {
            match leads(&path) {
                Some(to) => {
                    if !covered(&to.real, &reach.linked) {
                        reach.linked.push(to.real.clone());
                    }
                    // Searched even where it is protected already: a part
                    // of `.git` is, and has not been looked at.
                    stack.push(to.real.clone());
                    links.push((path, to));
                }
                None => unprotected.push(path),
            }
        } else if meta.is_file() {
            if meta.nlink() > 1 {
                // By one spelling, however the file was reached.
                let name = match (path.parent(), path.file_name()) {
                    (Some(parent), Some(name)) => parent
                        .canonicalize()
                        .map_or_else(|_| path.clone(), |real| real.join(name)),
                    _ => path,
                };
                let seen = names
                    .entry((meta.dev(), meta.ino()))
                    .or_insert((HashSet::new(), meta.nlink()));
                seen.0.insert(name);
            }
        } else if meta.is_dir() && visited.insert((meta.dev(), meta.ino())) {
            for entry in std::fs::read_dir(&path).map_err(|e| failed(&path, e))? {
                let entry = entry.map_err(|e| failed(&path, e))?;
                if budget == 0 {
                    return Err(format!(
                        "{} has more than {MAX_SCAN_ENTRIES} entries",
                        path.display()
                    ));
                }
                budget -= 1;
                // A dependency folder is left out; a link of that name
                // is a link.
                let dependencies = DEPENDENCY_DIRS
                    .contains(&entry.file_name().to_string_lossy().as_ref())
                    && !entry.file_type().is_ok_and(|kind| kind.is_symlink());
                if !dependencies {
                    stack.push(entry.path());
                }
            }
        }
    }
    reach.linked.sort();
    reach.linked.dedup();
    // The way each link takes, now that all that is protected is known.
    for (link, to) in links {
        // A further link: protected in the project, out of reach outside.
        let hops = to.hops.iter().all(|hop| match hop.starts_with(&root) {
            true => covered(hop, &reach.linked),
            false => !writable.iter().any(|w| hop.starts_with(w)),
        });
        // A folder outside the project: not one a run could replace.
        let through = to
            .through
            .iter()
            .all(|dir| inside(dir) || !writable.iter().any(|w| dir != w && dir.starts_with(w)));
        if !hops || !through {
            unprotected.push(link);
            continue;
        }
        let above = to.real.ancestors().skip(1).map(Path::to_path_buf);
        for dir in to.through.into_iter().chain(above) {
            if inside(&dir) && !covered(&dir, &reach.linked) && !reach.pinned.contains(&dir) {
                reach.pinned.push(dir);
            }
        }
    }
    reach.pinned.sort();
    // Reported by the names the caller knows the project under.
    let shown = |path: PathBuf| match path.strip_prefix(&root) {
        Ok(inside) => project.join(inside),
        Err(_) => path,
    };
    reach.unprotected = unprotected.into_iter().min().map(shown);
    // Names not accounted for. Of a file in the project, any is one too
    // many. A file outside it may have others where no run writes (a
    // package store keeps such names), so the project is searched for one.
    let mut elsewhere: HashSet<(u64, u64)> = HashSet::new();
    let mut known: HashSet<PathBuf> = HashSet::new();
    let mut second: Vec<PathBuf> = Vec::new();
    for (file, (found, of)) in names {
        if (found.len() as u64) < of {
            match found.iter().filter(|name| inside(name)).min() {
                Some(name) => second.push(name.clone()),
                None => {
                    elsewhere.insert(file);
                }
            }
        }
        known.extend(found);
    }
    if !elsewhere.is_empty() {
        second.extend(name_in_project(&root, &elsewhere, &known)?);
    }
    reach.second_name = second.into_iter().min().map(shown);
    Ok(reach)
}

/// A name under `root` for one of `files`, other than the `known` ones.
/// Links are not followed, and dependency folders and `.git` are left
/// out. Fails when there are more than [`MAX_SCAN_ENTRIES`] entries.
fn name_in_project(
    root: &Path,
    files: &std::collections::HashSet<(u64, u64)>,
    known: &std::collections::HashSet<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::{DirEntryExt, MetadataExt};
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    let mut budget = MAX_SCAN_ENTRIES;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| failed(&dir, e))? {
            let entry = entry.map_err(|e| failed(&dir, e))?;
            if budget == 0 {
                return Err(format!(
                    "{} has more than {MAX_SCAN_ENTRIES} entries",
                    root.display()
                ));
            }
            budget -= 1;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let kind = entry.file_type().map_err(|e| failed(&entry.path(), e))?;
            if kind.is_dir() {
                if name != ".git" && !DEPENDENCY_DIRS.contains(&name.as_ref()) {
                    stack.push(entry.path());
                }
            } else if kind.is_file() && files.iter().any(|(_, ino)| *ino == entry.ino()) {
                let path = entry.path();
                let meta = entry.metadata().map_err(|e| failed(&path, e))?;
                if files.contains(&(meta.dev(), meta.ino())) && !known.contains(&path) {
                    return Ok(Some(path));
                }
            }
        }
    }
    Ok(None)
}

/// What a caller says when [`protected_reach`] finds a second name.
pub fn protected_second_name_refusal(root: &Path, path: &Path) -> String {
    format!(
        "{} has a second name on this disk (a hard link), and a command could change it under that name. Remove one of the two names, or share files without commands",
        path.strip_prefix(root).unwrap_or(path).display()
    )
}

/// Home-relative directories a run may write: package-manager and build
/// caches. Everything else in the home directory is unreadable, except
/// [`HOME_RUNTIMES`].
pub const HOME_CACHES: &[&str] = &[
    // npm's cache and logs, not all of ~/.npm: its `_npx` directory holds
    // guestpass itself ([`NPX_INSTALLS`]).
    ".npm/_cacache",
    ".npm/_logs",
    ".cache",
    ".pnpm-store",
    // Yarn's cache folder, not all of ~/.yarn: its `bin` directory is on
    // the owner's PATH.
    ".yarn/berry",
    ".bun/install/cache",
    ".node-gyp",
    "Library/Caches",
];

/// Folders inside [`HOME_CACHES`] that hold programs the owner runs later,
/// outside the sandbox: the package managers Corepack fetched, the
/// browsers of test tools, the environments of pre-commit, Homebrew's
/// downloads. A run may read them and not change them.
pub const HOME_CACHE_PROGRAMS: &[&str] = &[
    ".cache/node/corepack",
    "Library/Caches/node/corepack",
    ".cache/ms-playwright",
    "Library/Caches/ms-playwright",
    ".cache/puppeteer",
    ".cache/Cypress",
    "Library/Caches/Cypress",
    ".cache/pre-commit",
    ".cache/Homebrew",
    "Library/Caches/Homebrew",
];

/// The folders between a cache and a program folder kept in it
/// ([`HOME_CACHE_PROGRAMS`]), under `home`. To be kept where they are: a
/// run that moved one aside could put its own in its place.
pub fn cache_program_pins(home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for program in HOME_CACHE_PROGRAMS {
        let cache = HOME_CACHES.iter().map(Path::new);
        let Some(cache) = cache.filter(|c| Path::new(program).starts_with(c)).max() else {
            continue;
        };
        let between = Path::new(program).ancestors().skip(1);
        out.extend(
            between
                .take_while(|dir| *dir != cache)
                .map(|dir| home.join(dir)),
        );
    }
    out.sort();
    out.dedup();
    out
}

/// Home-relative directories a run may read, the home directory being
/// otherwise unreadable: language runtimes, and the caches above. Only
/// the runtime parts of `~/.local`: the rest holds shell history (fish)
/// and application data. macOS's own locations are listed too; on Linux
/// they do not exist.
pub const HOME_RUNTIMES: &[&str] = &[
    ".nvm",
    ".yarn",
    ".nodenv",
    "Library/pnpm",
    "Library/Application Support/fnm",
    ".volta",
    ".fnm",
    ".bun",
    ".deno",
    ".local/bin",
    ".local/lib",
    ".local/share/fnm",
    ".local/share/mise",
    ".local/share/pnpm",
    ".local/share/uv",
    ".local/state/fnm_multishells",
    ".cargo",
    ".rustup",
    ".pyenv",
    ".asdf",
];

/// The most entries searched in one of the home folders a run may read
/// ([`home_roots`]). A larger one is not searched: it is kept from the run.
pub const MAX_HOME_ROOT_ENTRIES: usize = 1_000_000;

/// The home folders a run may read ([`HOME_RUNTIMES`] and
/// [`HOME_CACHES`]) that exist, where they really are, without those
/// inside another of them.
pub fn home_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = HOME_RUNTIMES
        .iter()
        .chain(HOME_CACHES)
        .filter_map(|entry| home.join(entry).canonicalize().ok())
        .filter(|path| path.is_dir())
        .collect();
    roots.sort();
    roots.dedup();
    let all = roots.clone();
    roots.retain(|root| {
        !all.iter()
            .any(|other| other != root && root.starts_with(other))
    });
    roots
}

/// Secret files and folders inside `root`, one of the home folders a run
/// may read: by name ([`is_secret_name`]), and the secrets of a `.git`,
/// which is searched no deeper than what is directly in it.
/// A sandbox that hides files one at a time (Linux) hides these; one that
/// hides a name wherever it is under the home folder (macOS) has no use
/// for the list.
///
/// Links are not followed. A run reads a linked file where it really is:
/// there it is found under its own name, or it is outside what a run may
/// read. A secret folder is returned, not what is in it.
///
/// A folder this user may not list is returned like a secret folder: a
/// file in it could still be opened by name.
///
/// `None` when `root` could not be searched whole: it has more than
/// `limit` entries, or a folder in it failed to list. A caller keeps
/// such a folder from the run rather than share it half searched.
pub fn home_root_secrets(root: &Path, limit: usize) -> Option<Vec<PathBuf>> {
    use std::io::ErrorKind;
    let mut found = Vec::new();
    // (folder, whether it is a `.git`: only its own secrets are looked for)
    let is_git = |path: &Path| {
        path.file_name()
            .is_some_and(|name| folded(&name.to_string_lossy()) == ".git")
    };
    let mut stack = vec![(root.to_path_buf(), is_git(root))];
    let mut seen = 0usize;
    while let Some((dir, git)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            // A folder gone since it was listed holds nothing.
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            // One that cannot be listed may still let a file in it be
            // opened by name: it is kept from the run like a secret folder.
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                found.push(dir);
                continue;
            }
            Err(_) => return None,
        };
        for entry in entries {
            let entry = entry.ok()?;
            seen += 1;
            if seen > limit {
                return None;
            }
            let kind = entry.file_type().ok()?;
            if kind.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name = folded(&name.to_string_lossy());
            if is_secret_name(&name) || (git && GIT_SECRETS.contains(&name.as_str())) {
                found.push(entry.path());
            } else if kind.is_dir() && !git {
                stack.push((entry.path(), name == ".git"));
            }
        }
    }
    Some(found)
}

/// The folders to keep where they are so that what is hidden stays
/// hidden. Secret files and folders are hidden by name and path: a run
/// that could move a folder above one could put it where nothing hides
/// it. A sandbox keeps these folders in place; what is in them stays as
/// writable as before.
///
/// For each of `hidden`, every folder above it that a run could move:
/// one whose own parent a run may write in, which `may_write` says of a
/// real path. Each is followed to where it really is, since a cover or a
/// rule acts there: the folders above the path as given, above the entry
/// where its folder really is, and above what it leads to if it is a
/// link. Sorted, a folder before what is in it.
pub fn folders_to_keep(hidden: &[PathBuf], may_write: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    for path in hidden {
        let beside = path
            .parent()
            .and_then(|above| above.canonicalize().ok())
            .zip(path.file_name())
            .map(|(above, name)| above.join(name));
        for path in [Some(path.clone()), beside, path.canonicalize().ok()]
            .into_iter()
            .flatten()
        {
            let mut above = path.parent();
            while let Some((dir, parent)) = above.and_then(|dir| dir.parent().map(|p| (dir, p))) {
                if may_write(parent) {
                    out.insert(dir.to_path_buf());
                }
                above = Some(parent);
            }
        }
    }
    out.into_iter().collect()
}

/// Of what a scan of `root` found, what is not inside a dependency
/// folder. Those are left movable, as for [`second_name`]: package
/// managers move and rebuild them, and what they hold was published.
pub fn outside_dependencies(root: &Path, found: &[PathBuf]) -> Vec<PathBuf> {
    found
        .iter()
        .filter(|path| {
            !path
                .strip_prefix(root)
                .unwrap_or(path)
                .components()
                .any(|c| DEPENDENCY_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref()))
        })
        .cloned()
        .collect()
}

/// Where a run may write besides the project, by real paths: the
/// temporary folders and the caches under `home`.
pub fn writable_outside_project(home: &Path) -> Vec<PathBuf> {
    writable_outside(home)
}

/// Whether `path` is inside one of `places`: what [`folders_to_keep`]
/// asks where a sandbox confines a run's writes to them.
pub fn inside_any(places: &[PathBuf]) -> impl Fn(&Path) -> bool + '_ {
    |path| places.iter().any(|place| path.starts_with(place))
}

/// Dependency and build directories: large, and not the sharer's own
/// files, so they are searched by name with their own budget
/// ([`MAX_DEPENDENCY_ENTRIES`]), and links inside them are not followed
/// (pnpm's trees are made of links).
const DEPENDENCY_DIRS: &[&str] = &["node_modules", "target", ".venv", "venv", "__pycache__"];

/// The scan refuses projects with more entries than this outside
/// dependency directories, rather than run partially protected.
pub const MAX_SCAN_ENTRIES: usize = 200_000;

/// The same, inside dependency directories.
pub const MAX_DEPENDENCY_ENTRIES: usize = 1_000_000;

/// Finds secret files and directories under `root` by name, plus `.git`
/// secrets. Links to directories are followed (once each), so a secret
/// file behind a linked folder is found under the linked path; inside
/// dependency directories, links are not followed. Fails, rather than
/// return a partial list, when the project is too large to search.
pub fn scan(root: &Path) -> Result<Vec<PathBuf>, String> {
    scan_by(root, &|name, rel| {
        is_secret_name(name)
            || rel
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|parent| {
                    folded(&parent.to_string_lossy()) == ".git"
                        && GIT_SECRETS.contains(&folded(name).as_str())
                })
    })
}

/// [`scan`], with the caller's own rule for what is secret: an entry's
/// name and its path relative to `root`.
pub fn scan_by(root: &Path, secret: &dyn Fn(&str, &Path) -> bool) -> Result<Vec<PathBuf>, String> {
    scan_by_until(root, secret, None)
}

/// A bounded scan with an optional deadline, checked while traversing entries.
pub fn scan_by_until(
    root: &Path,
    secret: &dyn Fn(&str, &Path) -> bool,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<PathBuf>, String> {
    let mut found: Vec<PathBuf> = GIT_SECRETS
        .iter()
        .map(|name| root.join(".git").join(name))
        .filter(|path| path.symlink_metadata().is_ok())
        .collect();
    found.extend(walk(root, secret, true, deadline)?);
    Ok(found)
}

/// What the sharer's never-share list covers under `root`, found the way
/// [`scan`] finds secrets: through linked folders, with the same limits.
/// A covered folder is returned, not what is in it.
pub fn covered(root: &Path, never: &crate::NeverShare) -> Result<Vec<PathBuf>, String> {
    walk(root, &|_, rel| never.covers(rel), false, None)
}

/// Entries under `root` that `hit` matches by name or by path relative to
/// `root`; a match is not searched further. `.git` is never searched: with
/// `git`, what is directly inside it is matched too.
fn walk(
    root: &Path,
    hit: &dyn Fn(&str, &Path) -> bool,
    git: bool,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<PathBuf>, String> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    let mut found = Vec::new();
    // (directory, inside a dependency directory)
    let mut stack = vec![(root.to_path_buf(), false)];
    let mut visited: HashSet<(u64, u64)> = HashSet::new();
    if let Ok(m) = std::fs::metadata(root) {
        visited.insert((m.dev(), m.ino()));
    }
    let (mut seen, mut seen_deps) = (0usize, 0usize);
    // Every entry looked at counts, wherever it is.
    let mut count = |in_deps: bool| {
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Err("secret scan preparation deadline exceeded".into());
        }
        match in_deps {
            false => seen += 1,
            true => seen_deps += 1,
        }
        if seen > MAX_SCAN_ENTRIES {
            return Err(format!(
                "{} has more than {MAX_SCAN_ENTRIES} files outside dependency folders",
                root.display()
            ));
        }
        if seen_deps > MAX_DEPENDENCY_ENTRIES {
            return Err(format!(
                "{} has more than {MAX_DEPENDENCY_ENTRIES} files in dependency folders",
                root.display()
            ));
        }
        Ok(())
    };
    while let Some((dir, in_deps)) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            count(in_deps)?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // `.git` holds history, not settings; the root's own secrets
            // are listed by the caller.
            if (name == ".git" || (git && folded(&name) == ".git"))
                && (!git || !entry.file_type().is_ok_and(|kind| kind.is_symlink()))
            {
                let dir = entry.path();
                if git && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    let inside =
                        std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    for child in inside {
                        let child = child.map_err(|e| format!("{}: {e}", dir.display()))?.path();
                        count(in_deps)?;
                        let name = child.file_name().unwrap_or_default().to_string_lossy();
                        if hit(&name, child.strip_prefix(root).unwrap_or(&child)) {
                            found.push(child);
                        }
                    }
                }
                continue;
            }
            let path = entry.path();
            if hit(&name, path.strip_prefix(root).unwrap_or(&path)) {
                found.push(path);
                continue;
            }
            let file_type = entry.file_type().map_err(|e| e.to_string())?;
            let is_dir = if file_type.is_dir() {
                true
            } else if file_type.is_symlink() && !in_deps {
                // A linked directory: followed once, wherever it points.
                std::fs::metadata(&path).is_ok_and(|m| m.is_dir())
            } else {
                false
            };
            if !is_dir {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if !visited.insert((meta.dev(), meta.ino())) {
                continue;
            }
            let deps = in_deps || DEPENDENCY_DIRS.contains(&name.as_ref());
            stack.push((path, deps));
        }
    }
    Ok(found)
}

/// The secret files among `found` (what a scan returned for `root`), with
/// those inside secret folders, until `stop` says so. Links are followed:
/// what a secret name leads to is as secret as the name. `own` leaves out
/// what is in dependency directories. Returns the file it stopped at.
/// Fails, rather than look at some of them, when a secret folder cannot
/// be read or secret folders hold more than [`MAX_SCAN_ENTRIES`] entries.
fn secret_files(
    root: &Path,
    found: &[PathBuf],
    own: bool,
    stop: &dyn Fn(&std::fs::Metadata) -> bool,
) -> Result<Option<PathBuf>, String> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    let in_deps = |path: &Path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .components()
            .any(|c| DEPENDENCY_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref()))
    };
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    let mut budget = MAX_SCAN_ENTRIES;
    let mut visited: HashSet<(u64, u64)> = HashSet::new();
    let mut stack: Vec<PathBuf> = found.to_vec();
    while let Some(path) = stack.pop() {
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            // A link that leads nowhere, or an entry gone since the scan.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(failed(&path, error)),
        };
        // By where it really is: a link may lead into a dependency directory.
        if own && (in_deps(&path) || path.canonicalize().is_ok_and(|real| in_deps(&real))) {
            continue;
        }
        if meta.is_file() {
            if stop(&meta) {
                return Ok(Some(path));
            }
        } else if meta.is_dir() && visited.insert((meta.dev(), meta.ino())) {
            for entry in std::fs::read_dir(&path).map_err(|e| failed(&path, e))? {
                let entry = entry.map_err(|e| failed(&path, e))?;
                if budget == 0 {
                    return Err(format!(
                        "{} has more than {MAX_SCAN_ENTRIES} entries",
                        path.display()
                    ));
                }
                budget -= 1;
                stack.push(entry.path());
            }
        }
    }
    Ok(None)
}

/// A secret file of the sharer's own, among `found`, that has a second
/// name: a hard link. Secret files are hidden by name and path, so a
/// command could read one under its other name, wherever that is. A
/// caller runs no command in such a project. Dependency directories are
/// left out: package managers build them from hard links, and what they
/// hold was published.
pub fn second_name(root: &Path, found: &[PathBuf]) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::MetadataExt;
    secret_files(root, found, true, &|meta| meta.nlink() > 1)
}

/// What a caller says when [`second_name`] finds `path`.
pub fn second_name_refusal(root: &Path, path: &Path) -> String {
    format!(
        "{} has a second name on this disk (a hard link), and a command could read it under that name. Remove one of the two names, or share files without commands",
        path.strip_prefix(root).unwrap_or(path).display()
    )
}

/// Whether `file` is one of the secret files under `root`, whatever name
/// it was reached by. `secret` says what is secret, as for [`scan_by`].
/// A project that cannot be searched counts as yes.
pub fn is_secret_file(
    root: &Path,
    file: &std::fs::Metadata,
    secret: &dyn Fn(&str, &Path) -> bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(found) = scan_by(root, secret) else {
        return true;
    };
    !matches!(
        secret_files(root, &found, false, &|meta| {
            meta.dev() == file.dev() && meta.ino() == file.ino()
        }),
        Ok(None)
    )
}

/// A link among `found` (entries with a secret's name) that leads to an
/// entry in the project whose own name is not a secret's, with where it
/// leads. Secrets are hidden by name, so what such a link leads to could
/// be read by its own path, and a run could rename the link. A caller runs
/// no command in such a project. A link to another secret name, or out of
/// the project, is left to the rules for those.
pub fn secret_link(root: &Path, found: &[PathBuf]) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    let real_root = root.canonicalize().map_err(|e| failed(root, e))?;
    // Where secrets really are hidden: the entries found by name that are
    // not links, reached with no link on the way. Rules by path hide them
    // where they are; one reached through a linked folder is hidden only
    // under that path, not where it really is.
    let mut links = Vec::new();
    let mut hidden = std::collections::HashSet::new();
    let mut folders = Vec::new();
    for path in found {
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            links.push(path.clone());
            continue;
        }
        let real = path.canonicalize().map_err(|e| failed(path, e))?;
        let direct = path
            .strip_prefix(root)
            .is_ok_and(|rel| real == real_root.join(rel));
        if direct {
            hidden.insert(real);
        }
        if meta.is_dir() {
            folders.push(path.clone());
        }
    }
    // The links inside a folder hidden by its name: the folder is hidden,
    // but what one of them leads to may not be. Links are not followed
    // here, so the walk ends; a folder that cannot be read refuses.
    let mut budget = MAX_SCAN_ENTRIES;
    while let Some(dir) = folders.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| failed(&dir, e))? {
            let entry = entry.map_err(|e| failed(&dir, e))?;
            budget = budget.checked_sub(1).ok_or_else(|| {
                format!("{} has more than {MAX_SCAN_ENTRIES} entries", dir.display())
            })?;
            let kind = entry.file_type().map_err(|e| failed(&entry.path(), e))?;
            if kind.is_symlink() {
                links.push(entry.path());
            } else if kind.is_dir() {
                folders.push(entry.path());
            }
        }
    }
    for link in links {
        // A link that leads nowhere has nothing behind it to read.
        let Ok(real) = link.canonicalize() else {
            continue;
        };
        if !real.starts_with(&real_root) {
            continue;
        }
        let named = real != real_root
            && real
                .file_name()
                .is_some_and(|name| is_secret_name(&name.to_string_lossy()));
        // Its own place, or a folder it is in, hidden: one lookup each.
        let covered = real
            .ancestors()
            .take_while(|place| place.starts_with(&real_root))
            .any(|place| hidden.contains(place));
        if !named && !covered {
            return Ok(Some((link, real)));
        }
    }
    Ok(None)
}

/// What a caller says when [`secret_link`] finds `link` leading to `real`.
pub fn secret_link_refusal(root: &Path, link: &Path, real: &Path) -> String {
    let real_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    format!(
        "{} has a secret's name but is a link to {}, which a command could read by that name. Give that file a secret's name, or put the file itself in place of the link",
        link.strip_prefix(root).unwrap_or(link).display(),
        real.strip_prefix(&real_root).unwrap_or(real).display()
    )
}

/// The real locations of secret files the scan finds through links that
/// lead outside `roots`: rules written for paths under the roots do not
/// reach them, so they are denied by their real paths.
pub fn linked_secret_targets(found: &[PathBuf], roots: &[&Path]) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = roots.iter().filter_map(|r| r.canonicalize().ok()).collect();
    let mut out: Vec<PathBuf> = found
        .iter()
        .filter_map(|p| p.canonicalize().ok())
        .filter(|real| !roots.iter().any(|r| real.starts_with(r)))
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn secrets_in_a_home_folder_a_run_may_read_are_found_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let touch = |rel: &str| {
            let path = home.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "x").unwrap();
            path
        };
        let mut secret = vec![
            touch(".cache/tool/.env"),
            touch(".cache/tool/deep/er/Credentials.JSON"),
            touch(".cache/tool/TLS.KEY"),
            touch(".cache/checkout/.git/config"),
            touch(".cache/other/.GIT/Credentials"),
            touch(".cache/checkout/.git/client.key"),
        ];
        // A secret folder is returned, not what is in it.
        touch(".cache/app/.vercel/project.json");
        secret.push(home.join(".cache/app/.vercel"));
        for ordinary in [
            ".cache/tool/data",
            ".cache/tool/config",
            ".cache/checkout/.git/HEAD",
            ".cache/checkout/.git/objects/config",
            "Documents/.env",
        ] {
            touch(ordinary);
        }
        // A link is not followed, nor taken for what its name says.
        std::os::unix::fs::symlink(home.join("Documents"), home.join(".cache/docs")).unwrap();
        std::os::unix::fs::symlink(
            home.join(".cache/tool/data"),
            home.join(".cache/tool/ca.pem"),
        )
        .unwrap();

        // `.yarn/berry` is inside `.yarn`: searched once, as part of it.
        touch(".yarn/berry/cache/.npmrc");
        secret.push(home.join(".yarn/berry/cache/.npmrc"));
        assert_eq!(home_roots(&home), [home.join(".cache"), home.join(".yarn")]);

        let mut found: Vec<PathBuf> = home_roots(&home)
            .iter()
            .flat_map(|root| home_root_secrets(root, MAX_HOME_ROOT_ENTRIES).unwrap())
            .collect();
        found.sort();
        secret.sort();
        assert_eq!(found, secret);

        // A folder with more entries than the limit is not half searched.
        assert_eq!(home_root_secrets(&home.join(".cache"), 5), None);

        // A folder that cannot be listed is kept whole: a file in it could
        // be opened by name. (A user who may list anything finds the file.)
        use std::os::unix::fs::PermissionsExt;
        let locked = home.join(".cache/locked");
        touch(".cache/locked/.env");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o111)).unwrap();
        let found = home_root_secrets(&home.join(".cache"), MAX_HOME_ROOT_ENTRIES).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            found.contains(&locked) || found.contains(&locked.join(".env")),
            "{found:?}"
        );
        // One that is not there holds nothing.
        assert_eq!(
            home_root_secrets(&home.join(".cargo"), MAX_HOME_ROOT_ENTRIES),
            Some(Vec::new())
        );
    }

    #[test]
    fn the_folders_a_run_could_move_above_what_is_hidden_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (home, project, tmp) = (base.join("home"), base.join("home/app"), base.join("tmp"));
        let touch = |path: PathBuf| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "x").unwrap();
            path
        };
        let writable = [project.clone(), tmp.clone(), home.join(".cache")];
        let kept = |hidden: &[PathBuf]| folders_to_keep(hidden, &inside_any(&writable));

        // Up to the project's own folder, whose parent a run cannot write.
        let own = [
            touch(project.join(".env")),
            touch(project.join("services/api/.env.local")),
            touch(project.join("services/api/certs/server.pem")),
        ];
        assert_eq!(
            kept(&own),
            [
                project.join("services"),
                project.join("services/api"),
                project.join("services/api/certs"),
            ]
        );
        // In the home folder: only where a run may write.
        assert_eq!(
            kept(&[
                touch(home.join(".cache/huggingface/token")),
                touch(home.join(".config/gh/hosts.yml")),
            ]),
            [home.join(".cache/huggingface")]
        );

        // A secret name that is a link: the folders above what it leads to.
        touch(project.join("storage/deep/payload"));
        std::os::unix::fs::symlink("storage/deep/payload", project.join("prod.env")).unwrap();
        assert_eq!(
            kept(&[project.join("prod.env")]),
            [project.join("storage"), project.join("storage/deep")]
        );
        // Found through a linked folder that leads to a temporary folder:
        // the link, and the real folders a run could move there.
        touch(tmp.join("shared/inner/.env"));
        std::os::unix::fs::symlink(tmp.join("shared/inner"), project.join("config")).unwrap();
        assert_eq!(
            kept(&[project.join("config/.env")]),
            [
                project.join("config"),
                tmp.join("shared"),
                tmp.join("shared/inner"),
            ]
        );

        // A project in a temporary folder can be moved itself: it is
        // kept, with what is above it there.
        let loose = tmp.join("work/project");
        assert_eq!(
            folders_to_keep(
                &[loose.join("anything")],
                &inside_any(std::slice::from_ref(&tmp))
            ),
            [tmp.join("work"), loose.clone()]
        );

        // Dependency folders are left out by the caller, for what a scan
        // found; what the owner listed is not.
        let found = [
            project.join("services/api/.env.local"),
            project.join("node_modules/pkg/test/key.pem"),
            project.join("services/api/node_modules/pkg/.npmrc"),
        ];
        assert_eq!(outside_dependencies(&project, &found), found[..1]);
        assert_eq!(
            kept(&[project.join("node_modules/private/customers.csv")]),
            [
                project.join("node_modules"),
                project.join("node_modules/private"),
            ]
        );
        assert!(kept(&[]).is_empty());
    }

    #[test]
    fn a_home_folder_that_is_a_git_folder_has_its_secrets_found() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().canonicalize().unwrap().join("checkout/.Git");
        std::fs::create_dir_all(&git).unwrap();
        for name in ["config", "HEAD"] {
            std::fs::write(git.join(name), "x").unwrap();
        }
        assert_eq!(
            home_root_secrets(&git, MAX_HOME_ROOT_ENTRIES),
            Some(vec![git.join("config")])
        );
    }

    #[test]
    fn the_folders_above_cache_programs_are_found() {
        let home = Path::new("/home/u");
        assert_eq!(
            cache_program_pins(home),
            [home.join(".cache/node"), home.join("Library/Caches/node")]
        );
    }

    #[test]
    fn guestpass_install_is_protected_but_not_the_project() {
        let home = Path::new("/home/u");
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        let elsewhere = install_read_only(home, Path::new("/nonexistent/project"));
        assert!(elsewhere.contains(&home.join(".npm/_npx")));
        assert!(elsewhere.contains(&exe.parent().unwrap().to_path_buf()));
        // A binary inside the project protects only itself.
        let inside = install_read_only(home, exe.parent().unwrap());
        assert!(inside.contains(&exe));
        assert!(!inside.contains(&exe.parent().unwrap().to_path_buf()));
    }

    #[test]
    fn what_protected_entries_reach_by_link_or_second_name_is_found() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap().join("p");
        let fresh = || {
            let _ = std::fs::remove_dir_all(&project);
            for folder in [
                ".claude",
                ".git/hooks",
                ".git/objects",
                "tools/shared",
                "docs",
            ] {
                std::fs::create_dir_all(project.join(folder)).unwrap();
            }
            for file in ["tools/shared/settings.json", "docs/agents.md", "AGENTS.md"] {
                std::fs::write(project.join(file), "x").unwrap();
            }
        };
        // Links that stay inside protected entries, and names that are all
        // protected, reach nothing new.
        fresh();
        symlink("AGENTS.md", project.join("GEMINI.md")).unwrap();
        std::fs::hard_link(project.join("AGENTS.md"), project.join("CLAUDE.md")).unwrap();
        // History shared with another clone is not a second name.
        std::fs::write(project.join(".git/objects/ab"), "x").unwrap();
        std::fs::hard_link(project.join(".git/objects/ab"), project.join("ab")).unwrap();
        let reach = reach_given(&project, &[]).unwrap();
        assert!(
            reach.linked.is_empty() && reach.pinned.is_empty(),
            "{reach:?}"
        );
        assert!(reach.unprotected.is_none() && reach.second_name.is_none());

        // A link at an entry, and one inside an entry, lead out: to a
        // file, and to a folder that is searched in turn.
        fresh();
        symlink("docs/agents.md", project.join("GEMINI.md")).unwrap();
        symlink("../../tools/shared", project.join(".git/hooks/shared")).unwrap();
        std::fs::write(project.join("payload.json"), "x").unwrap();
        symlink("../../payload.json", project.join("tools/shared/more.json")).unwrap();
        let reach = reach_given(&project, &[]).unwrap();
        assert_eq!(
            reach.linked,
            [
                project.join("docs/agents.md"),
                project.join("payload.json"),
                project.join("tools/shared")
            ]
        );
        assert_eq!(reach.pinned, [project.join("docs"), project.join("tools")]);
        assert!(reach.unprotected.is_none() && reach.second_name.is_none());

        // A second name of a file a link leads to, outside all of that.
        std::fs::hard_link(
            project.join("tools/shared/settings.json"),
            project.join("copy.json"),
        )
        .unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().second_name,
            Some(project.join("tools/shared/settings.json"))
        );

        // A link that leads nowhere.
        fresh();
        symlink("../missing.json", project.join(".claude/later.json")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().unprotected,
            Some(project.join(".claude/later.json"))
        );

        // A link that passes through another link in the project, as a
        // file or as a folder on the way.
        for (first, second) in [
            (
                "../tools/current.json",
                ("tools/current.json", "shared/settings.json"),
            ),
            ("../tools/now/settings.json", ("tools/now", "shared")),
        ] {
            fresh();
            symlink(first, project.join(".claude/settings.json")).unwrap();
            symlink(second.1, project.join(second.0)).unwrap();
            assert_eq!(
                reach_given(&project, &[]).unwrap().unprotected,
                Some(project.join(".claude/settings.json")),
                "{first}"
            );
        }

        // A second name outside the entries.
        fresh();
        std::fs::hard_link(project.join("AGENTS.md"), project.join("notes.md")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().second_name,
            Some(project.join("AGENTS.md"))
        );

        // A way that goes into a folder and back out with `..`: the
        // folder is kept in place too.
        fresh();
        std::fs::create_dir(project.join("transit")).unwrap();
        std::fs::write(project.join("settings.json"), "x").unwrap();
        symlink(
            "../transit/../settings.json",
            project.join(".claude/settings.json"),
        )
        .unwrap();
        let found = reach_given(&project, &[]).unwrap();
        assert_eq!(found.linked, [project.join("settings.json")]);
        assert_eq!(found.pinned, [project.join("transit")]);
        assert!(found.unprotected.is_none());

        // The same, spelled in another case where the disk ignores case.
        if project.join("TRANSIT").exists() {
            std::fs::remove_file(project.join(".claude/settings.json")).unwrap();
            symlink(
                "../TRANSIT/../settings.json",
                project.join(".claude/settings.json"),
            )
            .unwrap();
            assert_eq!(
                reach_given(&project, &[]).unwrap().pinned,
                [project.join("transit")]
            );
        }

        // A way that goes on through a file leads nowhere.
        fresh();
        std::fs::write(project.join("plain"), "x").unwrap();
        std::fs::write(project.join("rules.md"), "x").unwrap();
        symlink("plain/../rules.md", project.join("GEMINI.md")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().unprotected,
            Some(project.join("GEMINI.md"))
        );

        // Two links to the same file count its name once.
        fresh();
        std::fs::create_dir(project.join(".github")).unwrap();
        symlink(
            "../tools/shared/settings.json",
            project.join(".github/settings.json"),
        )
        .unwrap();
        symlink("tools/shared", project.join(".cursor")).unwrap();
        std::fs::hard_link(
            project.join("tools/shared/settings.json"),
            project.join("notes.json"),
        )
        .unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().second_name,
            Some(project.join("tools/shared/settings.json"))
        );

        // A folder inside what a link leads to is read-only with it, and
        // not kept in place on its own.
        fresh();
        std::fs::create_dir_all(project.join("tools/shared/sub")).unwrap();
        std::fs::write(project.join("tools/shared/sub/config.json"), "x").unwrap();
        std::fs::create_dir(project.join(".cursor")).unwrap();
        symlink(
            "../tools/shared/sub/config.json",
            project.join(".cursor/mcp.json"),
        )
        .unwrap();
        symlink("tools/shared", project.join(".zed")).unwrap();
        let found = reach_given(&project, &[]).unwrap();
        assert!(found.linked.contains(&project.join("tools/shared")));
        assert_eq!(found.pinned, [project.join("tools")]);

        // A link that takes in the project itself.
        fresh();
        symlink("..", project.join(".claude/project")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().unprotected,
            Some(project.join(".claude/project"))
        );

        // A link named like a dependency folder is a link.
        fresh();
        symlink("../tools", project.join(".claude/node_modules")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().linked,
            [project.join("tools")]
        );

        // What a link leads to is searched where it is protected already
        // and not searched otherwise, as inside `.git`.
        fresh();
        std::fs::create_dir(project.join(".git/agent")).unwrap();
        std::fs::write(project.join("payload.json"), "x").unwrap();
        symlink(
            "../../payload.json",
            project.join(".git/agent/settings.json"),
        )
        .unwrap();
        symlink(".git/agent", project.join(".cursor")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().linked,
            [project.join("payload.json")]
        );

        // `.git` as a link: where it leads is protected, its hooks are
        // searched, and a name reached by two spellings counts once.
        fresh();
        std::fs::create_dir(project.join("state")).unwrap();
        std::fs::rename(project.join(".git"), project.join("state/git")).unwrap();
        symlink("state/git", project.join(".git")).unwrap();
        std::fs::write(project.join("state/git/hooks/settings.json"), "x").unwrap();
        symlink("state/git/hooks/settings.json", project.join(".mcp.json")).unwrap();
        let found = reach_given(&project, &[]).unwrap();
        assert_eq!(found.linked, [project.join("state/git")]);
        assert_eq!(found.pinned, [project.join("state")]);
        assert!(found.unprotected.is_none() && found.second_name.is_none());
        std::fs::hard_link(
            project.join("state/git/hooks/settings.json"),
            project.join("notes.json"),
        )
        .unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().second_name,
            Some(project.join("state/git/hooks/settings.json"))
        );
        // One that leads nowhere.
        fresh();
        std::fs::remove_dir_all(project.join(".git")).unwrap();
        symlink("state/git", project.join(".git")).unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().unprotected,
            Some(project.join(".git"))
        );

        // guestpass's own package as a link, as some package managers
        // install it: followed, and not searched.
        fresh();
        std::fs::create_dir_all(project.join("node_modules/@tenuo")).unwrap();
        std::fs::create_dir_all(project.join("vendor/guestpass/bin")).unwrap();
        std::fs::write(project.join("vendor/guestpass/bin/guestpass.js"), "x").unwrap();
        std::fs::hard_link(
            project.join("vendor/guestpass/bin/guestpass.js"),
            project.join("vendor/store-copy.js"),
        )
        .unwrap();
        symlink(
            "../../vendor/guestpass",
            project.join("node_modules/@tenuo/guestpass"),
        )
        .unwrap();
        let found = reach_given(&project, &[]).unwrap();
        assert_eq!(found.linked, [project.join("vendor/guestpass")]);
        assert_eq!(found.pinned, [project.join("vendor")]);
        assert!(found.unprotected.is_none() && found.second_name.is_none());

        // A worktree's `.git` is a file; nothing to follow, nothing wrong.
        fresh();
        std::fs::remove_dir_all(project.join(".git")).unwrap();
        std::fs::write(project.join(".git"), "gitdir: /elsewhere\n").unwrap();
        let reach = reach_given(&project, &[]).unwrap();
        assert!(reach.linked.is_empty() && reach.unprotected.is_none());
    }

    /// Outside the project, a link has to stay clear of where runs write.
    #[test]
    fn a_link_that_leaves_the_project_stays_out_of_a_runs_reach() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let (project, out) = (base.join("p"), base.join("out"));
        let fresh = || {
            for folder in [&project, &out] {
                let _ = std::fs::remove_dir_all(folder);
            }
            std::fs::create_dir_all(project.join(".claude")).unwrap();
            std::fs::create_dir_all(out.join("state")).unwrap();
            std::fs::create_dir_all(base.join("kept")).unwrap();
            std::fs::write(out.join("state/settings.json"), "x").unwrap();
            std::fs::write(base.join("kept/settings.json"), "x").unwrap();
        };
        let link = project.join(".claude/settings.json");
        let scratch = [out.clone()];

        // To a place no run writes: read-only like the rest, nothing more.
        fresh();
        symlink("../../out/state/settings.json", &link).unwrap();
        let found = reach_given(&project, &[]).unwrap();
        assert_eq!(found.linked, [out.join("state/settings.json")]);
        assert!(found.pinned.is_empty() && found.unprotected.is_none());
        // To a place runs write: its folders could be swapped.
        assert_eq!(
            reach_given(&project, &scratch).unwrap().unprotected,
            Some(link.clone())
        );

        // Through such a place, to end outside it.
        fresh();
        symlink("../../out/state/../../kept/settings.json", &link).unwrap();
        assert!(reach_given(&project, &[]).unwrap().unprotected.is_none());
        assert_eq!(
            reach_given(&project, &scratch).unwrap().unprotected,
            Some(link.clone())
        );

        // By way of another link kept in such a place.
        fresh();
        symlink("../kept/settings.json", out.join("current.json")).unwrap();
        symlink("../../out/current.json", &link).unwrap();
        let found = reach_given(&project, &[]).unwrap();
        assert_eq!(found.linked, [base.join("kept/settings.json")]);
        assert!(found.unprotected.is_none());
        assert_eq!(
            reach_given(&project, &scratch).unwrap().unprotected,
            Some(link.clone())
        );

        // A second name: one elsewhere outside the project is not a
        // run's to write, one in the project is.
        fresh();
        symlink("../../kept/settings.json", &link).unwrap();
        std::fs::hard_link(base.join("kept/settings.json"), base.join("kept/same.json")).unwrap();
        assert!(reach_given(&project, &[]).unwrap().second_name.is_none());
        std::fs::create_dir(project.join("src")).unwrap();
        std::fs::hard_link(
            base.join("kept/settings.json"),
            project.join("src/notes.json"),
        )
        .unwrap();
        assert_eq!(
            reach_given(&project, &[]).unwrap().second_name,
            Some(project.join("src/notes.json"))
        );
    }

    /// A link the run put above a protected entry is unlinked; the entry
    /// is not put back through it.
    #[test]
    fn a_replaced_link_is_not_put_back_through_a_planted_link() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(project.join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(
            "../@tenuo/guestpass/bin.js",
            project.join("node_modules/.bin/guestpass"),
        )
        .unwrap();
        let before = ProtectedEntries::snapshot(&project);
        std::fs::write(outside.join("guestpass"), "theirs").unwrap();
        std::fs::rename(
            project.join("node_modules/.bin"),
            project.join("node_modules/.bin-aside"),
        )
        .unwrap();
        symlink(&outside, project.join("node_modules/.bin")).unwrap();
        assert_eq!(before.remove_created(), [project.join("node_modules/.bin")]);
        assert!(
            project
                .join("node_modules/.bin")
                .symlink_metadata()
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("guestpass")).unwrap(),
            "theirs"
        );
    }

    /// A protected entry that is a link is put back if a run replaced it.
    #[test]
    fn a_replaced_link_is_put_back() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::write(project.join("AGENTS.md"), "rules").unwrap();
        symlink("AGENTS.md", project.join("CLAUDE.md")).unwrap();
        let before = ProtectedEntries::snapshot(project);
        assert!(before.created().is_empty());
        std::fs::remove_file(project.join("CLAUDE.md")).unwrap();
        std::fs::write(project.join("CLAUDE.md"), "other rules").unwrap();
        assert_eq!(before.remove_created(), [project.join("CLAUDE.md")]);
        assert_eq!(
            std::fs::read_link(project.join("CLAUDE.md")).unwrap(),
            Path::new("AGENTS.md")
        );
        std::fs::remove_file(project.join("CLAUDE.md")).unwrap();
        symlink("notes.md", project.join("CLAUDE.md")).unwrap();
        assert_eq!(before.remove_created(), [project.join("CLAUDE.md")]);
        assert_eq!(
            std::fs::read_to_string(project.join("CLAUDE.md")).unwrap(),
            "rules"
        );
        assert!(before.created().is_empty());
    }

    #[test]
    fn created_protected_entries_are_found_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::create_dir_all(project.join(".husky")).unwrap();
        let before = ProtectedEntries::snapshot(project);
        std::fs::create_dir_all(project.join("node_modules/@tenuo/guestpass-linux-x64/bin"))
            .unwrap();
        // Another package under the same scope is the project's own.
        std::fs::create_dir_all(project.join("node_modules/@tenuo/core")).unwrap();
        std::fs::write(project.join(".envrc"), "evil").unwrap();
        std::fs::write(project.join(".husky/pre-commit"), "existing dir").unwrap();
        let mut removed = before.remove_created();
        removed.sort();
        assert_eq!(
            removed,
            [
                project.join(".envrc"),
                project.join("node_modules/@tenuo/guestpass-linux-x64")
            ]
        );
        assert!(
            !project
                .join("node_modules/@tenuo/guestpass-linux-x64")
                .exists()
        );
        assert!(project.join("node_modules/@tenuo/core").exists());
        assert!(project.join(".husky/pre-commit").exists());
    }

    /// A run may plant a link above a protected entry instead of the entry.
    /// Cleanup removes that link and nothing it leads to.
    #[test]
    fn a_planted_link_is_unlinked_and_what_it_leads_to_survives() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        // Another installation, outside the project.
        let outside = dir.path().join("elsewhere/node_modules");
        for kept in [
            "@tenuo/guestpass/bin/guestpass.js",
            "@tenuo/guestpass-linux-x64/bin/guestpass",
            "@tenuo/core/index.js",
            ".bin/guestpass",
        ] {
            std::fs::create_dir_all(outside.join(kept).parent().unwrap()).unwrap();
            std::fs::write(outside.join(kept), "installed").unwrap();
        }
        let survives = || {
            outside.join("@tenuo/guestpass/bin/guestpass.js").exists()
                && outside
                    .join("@tenuo/guestpass-linux-x64/bin/guestpass")
                    .exists()
                && outside.join("@tenuo/core/index.js").exists()
                && outside.join(".bin/guestpass").exists()
        };

        // The scope folder as a link, in a project that has node_modules.
        let project = dir.path().join("a");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        let before = ProtectedEntries::snapshot(&project);
        symlink(outside.join("@tenuo"), project.join("node_modules/@tenuo")).unwrap();
        assert_eq!(
            before.remove_created(),
            [project.join("node_modules/@tenuo")]
        );
        assert!(
            project
                .join("node_modules/@tenuo")
                .symlink_metadata()
                .is_err()
        );
        assert!(survives());

        // node_modules itself as a link, in a project that has none.
        let project = dir.path().join("b");
        std::fs::create_dir_all(&project).unwrap();
        let before = ProtectedEntries::snapshot(&project);
        symlink(&outside, project.join("node_modules")).unwrap();
        assert_eq!(before.remove_created(), [project.join("node_modules")]);
        assert!(project.join("node_modules").symlink_metadata().is_err());
        assert!(survives());

        // A link that was there before the run is the project's own.
        let project = dir.path().join("c");
        std::fs::create_dir_all(&project).unwrap();
        symlink(&outside, project.join("node_modules")).unwrap();
        let before = ProtectedEntries::snapshot(&project);
        assert!(before.remove_created().is_empty());
        assert!(project.join("node_modules").symlink_metadata().is_ok());
        assert!(survives());
    }

    /// A project that has a link above a protected entry says so, for the
    /// caller to run no command there. Cleanup never removes anything
    /// behind such a link, and never touches the link.
    #[test]
    fn a_link_of_the_projects_own_is_reported_and_nothing_behind_it_removed() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("a");
        std::fs::create_dir_all(project.join("deps/lodash")).unwrap();
        std::fs::create_dir_all(project.join("saved/@tenuo/guestpass/bin")).unwrap();
        assert!(ProtectedEntries::snapshot(&project).behind_link().is_none());
        symlink(project.join("deps"), project.join("node_modules")).unwrap();
        let before = ProtectedEntries::snapshot(&project);
        assert_eq!(
            before.behind_link(),
            Some(project.join("node_modules").as_path())
        );
        // Whatever happens behind or to that link, nothing is deleted.
        std::fs::create_dir_all(project.join("deps/@tenuo/guestpass/bin")).unwrap();
        assert_eq!(
            before.remove_created(),
            [project.join("node_modules/@tenuo/guestpass")]
        );
        assert!(project.join("deps/@tenuo/guestpass/bin").exists());
        std::fs::remove_file(project.join("node_modules")).unwrap();
        symlink(project.join("saved"), project.join("node_modules")).unwrap();
        before.remove_created();
        assert!(project.join("saved/@tenuo/guestpass/bin").exists());
        assert!(project.join("node_modules").symlink_metadata().is_ok());

        // A link deeper down, and one that leads nowhere, count too.
        let project = dir.path().join("b");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        symlink(
            dir.path().join("missing"),
            project.join("node_modules/@tenuo"),
        )
        .unwrap();
        assert_eq!(
            ProtectedEntries::snapshot(&project).behind_link(),
            Some(project.join("node_modules/@tenuo").as_path())
        );
    }

    /// A link a run plants is unlinked even when it leads nowhere yet, or
    /// to an empty folder: something could be put there later.
    #[test]
    fn a_planted_link_that_leads_to_nothing_yet_is_unlinked() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        for (name, target) in [("a", empty.clone()), ("b", dir.path().join("missing"))] {
            let project = dir.path().join(name);
            std::fs::create_dir_all(&project).unwrap();
            let before = ProtectedEntries::snapshot(&project);
            symlink(&target, project.join("node_modules")).unwrap();
            assert_eq!(before.remove_created(), [project.join("node_modules")]);
            assert!(project.join("node_modules").symlink_metadata().is_err());
            assert!(before.created().is_empty());
        }
        assert!(empty.exists());
    }

    /// A secret's name that links to an ordinary name in the project is
    /// found, through every hop; one that links to another secret name,
    /// or is a file, is not.
    #[test]
    fn a_secret_name_that_links_to_an_ordinary_one_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = |rel: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "x").unwrap();
        };
        let link = |rel: &str, to: &str| std::os::unix::fs::symlink(to, root.join(rel)).unwrap();
        let found = |root: &Path| secret_link(root, &scan(root).unwrap()).unwrap();

        file(".env");
        file("config/.env.local");
        link(".env.production", "config/.env.local");
        assert_eq!(found(&root), None, "a link between secret names is fine");

        file("storage/deep/payload");
        link("prod.env", "storage/deep/payload");
        let (l, r) = found(&root).unwrap();
        assert_eq!(
            (l, r),
            (root.join("prod.env"), root.join("storage/deep/payload"))
        );
        let said = secret_link_refusal(
            &root,
            &root.join("prod.env"),
            &root.join("storage/deep/payload"),
        );
        assert!(
            said.starts_with("prod.env has a secret's name but is a link to storage/deep/payload"),
            "{said}"
        );

        std::fs::remove_file(root.join("prod.env")).unwrap();
        std::fs::create_dir_all(root.join("links")).unwrap();
        link("links/hop", "../storage/deep/payload");
        link("prod.env", "links/hop");
        assert_eq!(found(&root).unwrap().1, root.join("storage/deep/payload"));
        std::fs::remove_file(root.join("prod.env")).unwrap();

        // A secret's name for the whole project.
        link("prod.env", ".");
        assert_eq!(found(&root).unwrap().1, root);
        std::fs::remove_file(root.join("prod.env")).unwrap();

        // Inside a folder hidden by its name: a link out of it is found,
        // one that stays inside it is not.
        file(".secrets/v2/key");
        link(".secrets/current", "v2/key");
        assert_eq!(found(&root), None);
        link(".secrets/prod.env", "../storage/deep/payload");
        assert_eq!(
            found(&root),
            Some((
                root.join(".secrets/prod.env"),
                root.join("storage/deep/payload")
            ))
        );
    }

    /// A secret found through a linked folder is hidden only under that
    /// path. A link to where it really is leads to a readable file.
    #[test]
    fn a_secret_reached_through_a_linked_folder_does_not_cover_its_real_place() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("state/git")).unwrap();
        std::fs::write(root.join("state/git/config"), "[remote]").unwrap();
        std::os::unix::fs::symlink("state/git", root.join(".git")).unwrap();
        let found = scan(&root).unwrap();
        assert!(found.contains(&root.join(".git/config")), "{found:?}");
        assert_eq!(secret_link(&root, &found).unwrap(), None);
        std::os::unix::fs::symlink("state/git/config", root.join("prod.env")).unwrap();
        let found = scan(&root).unwrap();
        assert_eq!(
            secret_link(&root, &found).unwrap(),
            Some((root.join("prod.env"), root.join("state/git/config")))
        );
    }

    #[test]
    fn a_secret_file_with_a_second_name_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join(".env"), "A=1").unwrap();
        std::fs::write(root.join("notes.txt"), "x").unwrap();
        let meta = |name: &str| root.join(name).metadata().unwrap();
        let second = |root: &Path| second_name(root, &scan(root).unwrap()).unwrap();
        assert_eq!(second(&root), None);
        let secret =
            |name: &str| is_secret_file(&root, &meta(name), &|name, _| is_secret_name(name));
        assert!(!secret("notes.txt"));

        std::fs::hard_link(root.join(".env"), root.join("innocent.txt")).unwrap();
        assert_eq!(second(&root), Some(root.join(".env")));
        assert!(secret("innocent.txt"));
        assert!(!secret("notes.txt"));
        assert!(
            second_name_refusal(&root, &root.join(".env")).starts_with(".env has a second name")
        );
    }

    #[test]
    fn a_second_name_counts_inside_a_secret_folder_and_not_in_dependencies() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let store = tempfile::tempdir().unwrap();
        // A package manager's hard links: not the sharer's own secrets.
        let package = root.join("node_modules/pkg");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(store.path().join("stored"), "A=1").unwrap();
        std::fs::hard_link(store.path().join("stored"), package.join(".env")).unwrap();
        let second = |root: &Path| second_name(root, &scan(root).unwrap()).unwrap();
        assert_eq!(second(&root), None);

        std::fs::create_dir(root.join(".secrets")).unwrap();
        std::fs::write(root.join(".secrets/token"), "key").unwrap();
        assert_eq!(second(&root), None);
        std::fs::hard_link(root.join(".secrets/token"), root.join("copy.txt")).unwrap();
        assert_eq!(second(&root), Some(root.join(".secrets/token")));
        assert!(is_secret_file(
            &root,
            &root.join("copy.txt").metadata().unwrap(),
            &|name, _| is_secret_name(name)
        ));
    }

    #[test]
    fn what_a_link_in_a_secret_folder_leads_to_counts_too() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".secrets")).unwrap();
        std::fs::write(root.join("payload.txt"), "key").unwrap();
        std::os::unix::fs::symlink("../payload.txt", root.join(".secrets/token")).unwrap();
        std::os::unix::fs::symlink("../missing.txt", root.join(".secrets/gone")).unwrap();
        // A folder that links back to the project is looked through once.
        std::os::unix::fs::symlink("..", root.join(".secrets/loop")).unwrap();
        let second = |root: &Path| second_name(root, &scan(root).unwrap()).unwrap();
        assert_eq!(second(&root), None);
        let payload = root.join("payload.txt").metadata().unwrap();
        assert!(is_secret_file(&root, &payload, &|name, _| is_secret_name(
            name
        )));

        std::fs::hard_link(root.join("payload.txt"), root.join("notes.txt")).unwrap();
        assert!(second(&root).is_some());
        let notes = root.join("notes.txt").metadata().unwrap();
        assert!(is_secret_file(&root, &notes, &|name, _| is_secret_name(
            name
        )));
    }

    #[test]
    fn the_never_share_search_is_not_cut_short_by_a_folder_spelled_like_git() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        // Another spelling is its own folder where case matters, and is
        // `.git` itself where it does not: either way, searched as before.
        std::fs::create_dir_all(root.join("tools/.GIT/docs")).unwrap();
        std::fs::write(root.join("tools/.GIT/docs/private.md"), "x").unwrap();
        std::fs::create_dir_all(root.join(".git/docs")).unwrap();
        std::fs::write(root.join(".git/docs/private.md"), "x").unwrap();
        let never = crate::NeverShare::parse("*.md\n", root.join("never-share")).unwrap();
        let found = covered(&root, &never).unwrap();
        assert!(found.contains(&root.join("tools/.GIT/docs/private.md")));
        // `.git` itself was never searched for the never-share list.
        assert!(!found.iter().any(|p| p.starts_with(root.join(".git"))));
    }

    #[test]
    fn a_secret_folder_that_cannot_be_read_is_not_passed_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let folder = root.join(".secrets");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("token"), "key").unwrap();
        std::fs::hard_link(folder.join("token"), root.join("notes.txt")).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads any folder: nothing to check there.
        if std::fs::read_dir(&folder).is_err() {
            assert!(second_name(&root, &scan(&root).unwrap()).is_err());
            let notes = root.join("notes.txt").metadata().unwrap();
            assert!(is_secret_file(&root, &notes, &|name, _| is_secret_name(
                name
            )));
        }
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn secret_names_ignore_case_and_filesystem_folds() {
        for name in [
            ".ENV",
            "Secrets.Toml",
            "TLS.KEY",
            ".Env.Local",
            "ſecrets.json",
            "tls.Key",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in ["ENV.TS", "Secrets.ts", "id_map.js", "package.json"] {
            assert!(!is_secret_name(name), "{name}");
        }
        assert!(is_env_file_name("Production.ENV"));
    }

    #[test]
    fn secret_names() {
        for name in [
            ".env",
            ".env.local",
            ".env.example",
            "server.pem",
            "tls.key",
            "cert.p12",
            "cert.pfx",
            "id_ed25519",
            "id_rsa.pub",
            "id_ecdsa_sk",
            ".npmrc",
            ".vercel",
            ".envrc",
            ".env-production",
            ".env_test",
            "production.env",
            ".dev.vars",
            ".secrets",
            "secrets.toml",
            "local.settings.json",
            "prod.tfvars",
            "credentials.json",
            "client_secret_123.json",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            "env.ts",
            "environment.ts",
            "secrets.ts",
            "credentials.ts",
            "id_map.js",
            "keyboard.ts",
            "package.json",
            "pem.js",
            ".environment",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }
}
