//! Runs a policy's selectors once on the sharer's project (spec §8.2,
//! §8.3): every grant-tier selector becomes exact items, after the ceiling
//! (§8.5) removes anything outside the project or on the always-deny list.

use crate::glob::Pattern;
use crate::{Access, Kind, PACKAGE_MANAGERS, Policy, Selector, Tier};
use guestpass_manifest::{FileId, MAX_ITEMS, Network, Target};
use guestpass_tools::{MAX_READ_BYTES, RunError, is_secret_path, on_disk, pin_run, spelled};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Deepest directory the walker enters (§8.3.1).
const MAX_WALK_DEPTH: usize = 16;
/// Most directory entries visited per share (§8.3.1).
const MAX_WALK_ENTRIES: usize = 200_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResolveError {
    #[error("selector `{selector}` matches more than its max_matches of {max}")]
    TooManyMatches { selector: String, max: u32 },
    #[error("selector `{0}` walks too much of the project (depth 16 or 200,000 entries)")]
    WalkTooLarge(String),
    #[error("the policy resolves to more than {MAX_ITEMS} items; it is too broad to approve")]
    TooManyItems,
    #[error("cannot read the project: {0}")]
    Io(String),
}

/// What a policy resolves to on one project.
#[derive(Debug, Default)]
pub struct Resolution {
    /// Grant-tier selectors and their items, in policy order. Selectors
    /// that found nothing are left out.
    pub groups: Vec<(String, Vec<Target>)>,
    /// Ask-tier selectors: requested one item at a time, not offered now.
    pub ask: Vec<String>,
    /// Paths a selector matched that the ceiling keeps out (§8.3.1: "found
    /// here and never shared").
    pub never_shared: Vec<String>,
    /// Items a selector describes that this project cannot provide, and
    /// commands that may not behave in the sandbox, for the share screen
    /// and `guestpass policy check`.
    pub notes: Vec<String>,
}

/// Resolves `policy` on the project at `root` (canonical). `path` is the
/// `PATH` runs use, for finding package managers.
pub fn resolve(
    policy: &Policy,
    root: &Path,
    path: Option<&String>,
) -> Result<Resolution, ResolveError> {
    let mut out = Resolution::default();
    let mut walked = 0usize;
    let project = ProjectFacts::read(root);
    for (name, selector) in &policy.selectors {
        if selector.tier == Tier::Ask {
            out.ask.push(name.clone());
            continue;
        }
        let targets = match selector.kind() {
            Some(Kind::EnvInfo) => vec![Target::EnvInfo],
            Some(Kind::Files) => files(name, selector, root, &mut walked, &mut out)?,
            Some(Kind::Dirs) => dirs(selector, root, &mut out),
            Some(Kind::Command) => commands(name, selector, root, path, &project, &mut out),
            None => Vec::new(),
        };
        if !targets.is_empty() {
            out.groups.push((name.clone(), targets));
        }
    }
    if out.groups.iter().map(|(_, t)| t.len()).sum::<usize>() > MAX_ITEMS {
        return Err(ResolveError::TooManyItems);
    }
    out.never_shared.sort();
    out.never_shared.dedup();
    Ok(out)
}

fn files(
    name: &str,
    s: &Selector,
    root: &Path,
    walked: &mut usize,
    out: &mut Resolution,
) -> Result<Vec<Target>, ResolveError> {
    let access = s.access.unwrap_or_default();
    let max = s.max_matches.unwrap_or(0);
    let mut patterns = Vec::new();
    let mut matched: Vec<String> = Vec::new();
    for entry in s.files.iter().flatten() {
        match entry.strip_prefix("literal:") {
            // As the disk spells it, so the ceiling sees `literal:.ENV` as
            // the `.env` it is on a case-insensitive file system.
            Some(path) if std::fs::symlink_metadata(root.join(path)).is_ok() => {
                match on_disk(root, Path::new(path)) {
                    Some(real) => matched.push(real.to_string_lossy().into_owned()),
                    None => out.never_shared.push(path.to_string()),
                }
            }
            Some(_) => {}
            // Checked when the policy was parsed.
            None => patterns.extend(Pattern::parse(entry).ok()),
        }
    }
    if !patterns.is_empty() {
        let starts: Vec<Vec<usize>> = patterns.iter().map(Pattern::start).collect();
        walk(
            name,
            root,
            Path::new(""),
            &patterns,
            &starts,
            0,
            walked,
            access,
            &mut matched,
        )?;
    }
    matched.sort();
    matched.dedup();

    let mut targets = Vec::new();
    for rel in matched {
        let Some(target) = item(root, &rel, access, out) else {
            continue;
        };
        if targets.len() as u32 >= max {
            return Err(ResolveError::TooManyMatches {
                selector: name.to_string(),
                max,
            });
        }
        targets.push(target);
    }
    Ok(targets)
}

/// Depth-first walk that only enters directories some pattern can still
/// match below, and never follows directory symlinks.
#[allow(clippy::too_many_arguments)]
fn walk(
    name: &str,
    root: &Path,
    dir: &Path,
    patterns: &[Pattern],
    states: &[Vec<usize>],
    depth: usize,
    walked: &mut usize,
    access: Access,
    matched: &mut Vec<String>,
) -> Result<(), ResolveError> {
    if depth > MAX_WALK_DEPTH {
        return Err(ResolveError::WalkTooLarge(name.to_string()));
    }
    let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        *walked += 1;
        if *walked > MAX_WALK_ENTRIES {
            return Err(ResolveError::WalkTooLarge(name.to_string()));
        }
        let Some(file_name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        let next: Vec<Vec<usize>> = patterns
            .iter()
            .zip(states)
            .map(|(p, s)| p.step(s, &file_name))
            .collect();
        let rel = dir.join(&file_name);
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let accepted = patterns.iter().zip(&next).any(|(p, s)| p.accepts(s));
        // `read` wants files (through a symlink is fine); `stat` takes any
        // entry, including the symlinks in node_modules.
        let wanted = match access {
            Access::Read => kind.is_file() || (kind.is_symlink() && root.join(&rel).is_file()),
            Access::Stat => true,
        };
        if accepted && wanted {
            matched.push(rel.to_string_lossy().into_owned());
        }
        if kind.is_dir() && patterns.iter().zip(&next).any(|(p, s)| p.can_continue(s)) {
            walk(
                name,
                root,
                &rel,
                patterns,
                &next,
                depth + 1,
                walked,
                access,
                matched,
            )?;
        }
    }
    Ok(())
}

/// The item for one matched path, or `None` after noting why not.
fn item(root: &Path, rel: &str, access: Access, out: &mut Resolution) -> Option<Target> {
    if is_secret_path(Path::new(rel)) {
        out.never_shared.push(rel.to_string());
        return None;
    }
    match access {
        Access::Stat => Some(Target::Stat { path: rel.into() }),
        Access::Read => {
            // Manifest paths are canonical (§8.2): resolve symlinks, and keep
            // the result only if it stays in the project and is allowed.
            let canonical = match root.join(rel).canonicalize() {
                Ok(p) => p,
                Err(_) => return None,
            };
            // Spelled as listed, as for a request. The walk's names come
            // from the listing already: only a path that went through a
            // symlink is read back, which keeps a large directory linear.
            let direct = (canonical == root.join(rel)).then(|| PathBuf::from(rel));
            let Some(inside) = direct.or_else(|| spelled(root, &canonical)) else {
                out.never_shared.push(rel.to_string());
                return None;
            };
            if is_secret_path(&inside) {
                out.never_shared.push(rel.to_string());
                return None;
            }
            let meta = std::fs::metadata(&canonical).ok()?;
            if !meta.is_file() {
                return None;
            }
            Some(Target::Read {
                path: inside.to_string_lossy().into_owned(),
                max_bytes: MAX_READ_BYTES,
                file_id: FileId {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            })
        }
    }
}

fn dirs(s: &Selector, root: &Path, out: &mut Resolution) -> Vec<Target> {
    let depth = s.depth.unwrap_or(1);
    let mut targets = Vec::new();
    for d in s.dirs.iter().flatten() {
        if d != "." && is_secret_path(Path::new(d)) {
            out.never_shared.push(d.clone());
            continue;
        }
        let full = root.join(d);
        let Some(canonical) = full
            .canonicalize()
            .ok()
            .filter(|c| c.starts_with(root) && c.is_dir())
        else {
            out.notes
                .push(format!("no directory `{d}` in this project"));
            continue;
        };
        // Also as the disk spells it and where it leads, as for a request.
        let named = match d.as_str() {
            "." => Some(PathBuf::new()),
            _ => on_disk(root, Path::new(d)),
        };
        let named = named.filter(|n| !is_secret_path(n));
        let Some(named) =
            named.filter(|_| spelled(root, &canonical).is_some_and(|c| !is_secret_path(&c)))
        else {
            out.never_shared.push(d.clone());
            continue;
        };
        // Spelled as listed, as for a request.
        targets.push(Target::List {
            path: match named.as_os_str().is_empty() {
                true => ".".to_string(),
                false => named.to_string_lossy().into_owned(),
            },
            depth,
        });
    }
    targets
}

fn commands(
    name: &str,
    s: &Selector,
    root: &Path,
    path: Option<&String>,
    project: &ProjectFacts,
    out: &mut Resolution,
) -> Vec<Target> {
    let mut targets = Vec::new();
    for argv in s.command_lines() {
        let line = argv.join(" ");
        let argv0 = argv[0].as_str();
        if PACKAGE_MANAGERS.contains(&argv0) {
            if let Some(used) = &project.package_manager
                && used != argv0
            {
                out.notes
                    .push(format!("`{line}` left out: this project uses {used}"));
                continue;
            }
            if argv.get(1).is_some_and(|a| a == "run") {
                let script = argv.get(2).map(String::as_str).unwrap_or_default();
                let Some(body) = project.scripts.get(script) else {
                    out.notes.push(format!(
                        "`{line}` left out: package.json has no `{script}` script"
                    ));
                    continue;
                };
                if let Some(why) = script_daemon(body, &argv) {
                    out.notes.push(format!(
                        "`{line}`: the `{script}` script is `{body}`; {why}"
                    ));
                }
            }
        }
        match pin_run(
            argv,
            root,
            path,
            s.timeout(),
            Network::Offline,
            s.env.clone(),
        ) {
            Ok(target) => targets.push(target),
            Err(RunError::NotFound(bin)) => {
                out.notes
                    .push(format!("`{line}` left out: `{bin}` is not installed here"));
            }
            Err(e) => out.notes.push(format!("`{line}` left out ({name}): {e}")),
        }
    }
    targets
}

/// A script that runs a watcher or a daemon-starting tool, unless the
/// command passes the flag that stops it. `argv` is the whole command
/// line, such as `npm run test -- --no-watchman`.
pub fn script_daemon(body: &str, argv: &[String]) -> Option<&'static str> {
    let passed = |flag: &str| argv.iter().any(|a| a == flag);
    let words: Vec<&str> = body.split_whitespace().collect();
    let runs = |tool: &str| {
        words
            .iter()
            .any(|w| *w == tool || w.ends_with(&format!("/{tool}")))
    };
    if runs("jest") && !body.contains("--no-watchman") && !passed("--no-watchman") {
        return Some("Jest will start Watchman, which the sandbox blocks; pass `-- --no-watchman`");
    }
    if runs("vitest") && !words.contains(&"run") && !body.contains("--run") && !passed("--run") {
        return Some("Vitest will watch and never finish; pass `-- --run`");
    }
    if runs("ng")
        && words.contains(&"test")
        && !body.contains("--watch=false")
        && !body.contains("--no-watch")
        && !passed("--watch=false")
    {
        return Some(
            "Angular's ng test watches and waits for a browser; pass `-- --watch=false --browsers=ChromeHeadless`",
        );
    }
    if runs("karma")
        && words.contains(&"start")
        && !body.contains("--single-run")
        && !passed("--single-run")
    {
        return Some(
            "Karma watches and waits for a browser; pass `-- --single-run --browsers=ChromeHeadless`",
        );
    }
    None
}

/// The project's `package.json` scripts, by name.
pub fn project_scripts(root: &Path) -> std::collections::BTreeMap<String, String> {
    ProjectFacts::read(root).scripts
}

/// What the project says about itself, read once.
pub(crate) struct ProjectFacts {
    /// From `packageManager`, else the only lockfile present.
    pub(crate) package_manager: Option<String>,
    pub(crate) scripts: std::collections::BTreeMap<String, String>,
}

impl ProjectFacts {
    pub(crate) fn read(root: &Path) -> ProjectFacts {
        let json: Option<serde_json::Value> = std::fs::read(root.join("package.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let declared = json
            .as_ref()
            .and_then(|v| v.get("packageManager")?.as_str())
            .and_then(|s| s.split('@').next())
            .map(String::from);
        let lockfiles: Vec<&str> = [
            ("package-lock.json", "npm"),
            ("npm-shrinkwrap.json", "npm"),
            ("pnpm-lock.yaml", "pnpm"),
            ("yarn.lock", "yarn"),
            ("bun.lockb", "bun"),
            ("bun.lock", "bun"),
        ]
        .iter()
        .filter(|(f, _)| PathBuf::from(root).join(f).is_file())
        .map(|(_, pm)| *pm)
        .collect();
        let from_lockfile = match lockfiles.as_slice() {
            [one] => Some(one.to_string()),
            [first, rest @ ..] if rest.iter().all(|pm| pm == first) => Some(first.to_string()),
            _ => None,
        };
        let scripts = json
            .as_ref()
            .and_then(|v| v.get("scripts")?.as_object().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.as_str()?.to_string())))
            .collect();
        ProjectFacts {
            package_manager: declared.or(from_lockfile),
            scripts,
        }
    }
}
