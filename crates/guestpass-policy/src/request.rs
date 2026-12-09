//! One item a bot asks for during a session (spec §8.4), checked against
//! the ceiling first and then the policy: a selector that describes it,
//! or the policy's `outside` setting.

use crate::glob::Pattern;
use crate::resolve::ProjectFacts;
use crate::{Access, Kind, Outside, PACKAGE_MANAGERS, Policy, Tier, check_command};
use guestpass_manifest::{FileId, Network, Target};
use guestpass_tools::{
    MAX_LIST_DEPTH, MAX_READ_BYTES, RunError, is_secret_path, on_disk, pin_run, spelled,
};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// What the bot asked for: one exact thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requested {
    Read(String),
    Stat(String),
    List { path: String, depth: u8 },
    Run(Vec<String>),
}

/// A request resolved to one exact item.
#[derive(Debug, Clone)]
pub struct Matched {
    /// The selector that describes it, ask tier first; `None` when the
    /// policy lets the bot ask for items it does not describe.
    pub selector: Option<String>,
    pub target: Target,
    /// The effect in words, for the sharer's prompt.
    pub effect: String,
}

/// Resolves `request` on the project at `root` (canonical), or says why
/// it cannot be asked for. `path` is the `PATH` runs use. Grant-tier
/// items match too, as only the share knows what the sharer removed: it
/// refuses those, the daemon answers kept ones with their numbers, and
/// one created or replaced since sharing is put to the sharer.
pub fn match_request(
    policy: &Policy,
    root: &Path,
    path: Option<&String>,
    request: &Requested,
) -> Result<Matched, String> {
    let (target, effect) = target(root, path, request)?;
    let described = selectors(policy, Tier::Ask, request, &target)
        .or_else(|| selectors(policy, Tier::Grant, request, &target));
    if let Some((name, target)) = described {
        return Ok(Matched {
            selector: Some(name),
            target,
            effect,
        });
    }
    match policy.outside {
        Outside::Ask => Ok(Matched {
            selector: None,
            target,
            effect,
        }),
        Outside::Deny => Err("it is outside the published policy".into()),
    }
}

/// The exact item, after the ceiling (§8.5). Never promptable when it fails.
fn target(
    root: &Path,
    path: Option<&String>,
    request: &Requested,
) -> Result<(Target, String), String> {
    let plain = |p: &str| -> Result<(), String> {
        let bad = p.is_empty()
            || p.starts_with('/')
            || p.split('/').any(|c| c.is_empty() || c == "." || c == "..");
        match bad {
            true => Err(format!("`{p}` is not a plain path relative to the project")),
            false => Ok(()),
        }
    };
    let never =
        |p: &str| format!("`{p}` is never shared (always-deny list or outside the project)");
    match request {
        Requested::Read(p) => {
            plain(p)?;
            if is_secret_path(Path::new(p)) {
                return Err(never(p));
            }
            let canonical = root
                .join(p)
                .canonicalize()
                .map_err(|_| format!("there is no file `{p}`"))?;
            // As the disk spells it: Linux's `realpath` leaves `.ENV` as
            // asked on a file system that folds case.
            let rel = spelled(root, &canonical).ok_or_else(|| never(p))?;
            if is_secret_path(&rel) {
                return Err(never(p));
            }
            let meta = std::fs::metadata(&canonical).map_err(|e| e.to_string())?;
            if !meta.is_file() {
                return Err(format!("`{p}` is not a file"));
            }
            // The key names, from the bytes the read would send: never
            // the values (§8.4).
            let keys = std::fs::read(&canonical)
                .ok()
                .filter(|_| meta.len() <= MAX_READ_BYTES)
                .and_then(|bytes| crate::keys::summary(&rel, &String::from_utf8_lossy(&bytes)))
                .map(|keys| format!("; {keys}"))
                .unwrap_or_default();
            let rel = rel.to_string_lossy().into_owned();
            let effect = format!(
                "read `{rel}` ({}, full contents, redacted{keys})",
                human_size(meta.len())
            );
            Ok((
                Target::Read {
                    path: rel,
                    max_bytes: MAX_READ_BYTES,
                    file_id: FileId {
                        dev: meta.dev(),
                        ino: meta.ino(),
                    },
                },
                effect,
            ))
        }
        Requested::Stat(p) => {
            plain(p)?;
            if is_secret_path(Path::new(p)) {
                return Err(never(p));
            }
            std::fs::symlink_metadata(root.join(p))
                .map_err(|_| format!("there is nothing at `{p}`"))?;
            // As the disk spells it, so the ceiling and the selectors see
            // `.ENV` as the `.env` it is on a case-insensitive file system.
            let rel = on_disk(root, Path::new(p)).ok_or_else(|| never(p))?;
            if is_secret_path(&rel) {
                return Err(never(p));
            }
            let rel = rel.to_string_lossy().into_owned();
            let effect =
                format!("see the metadata of `{rel}` (type, size, link target; not its contents)");
            Ok((Target::Stat { path: rel }, effect))
        }
        Requested::List { path: p, depth } => {
            if p != "." {
                plain(p)?;
            }
            if *depth == 0 || *depth > MAX_LIST_DEPTH {
                return Err(format!("depth is 1 to {MAX_LIST_DEPTH}"));
            }
            if p != "." && is_secret_path(Path::new(p)) {
                return Err(never(p));
            }
            let Some(canonical) = root
                .join(p)
                .canonicalize()
                .ok()
                .filter(|c| c.starts_with(root) && c.is_dir())
            else {
                return Err(format!("there is no directory `{p}` in the project"));
            };
            // Also as the disk spells it (`.VERCEL`) and where it leads (a
            // symlink into `.vercel`).
            let named = match p.as_str() {
                "." => Some(PathBuf::new()),
                _ => on_disk(root, Path::new(p)),
            };
            let Some(named) = named.filter(|n| !is_secret_path(n)) else {
                return Err(never(p));
            };
            if spelled(root, &canonical).is_none_or(|c| is_secret_path(&c)) {
                return Err(never(p));
            }
            // As the disk spells it, so `Packages` is the kept `packages`.
            let rel = match named.as_os_str().is_empty() {
                true => ".".to_string(),
                false => named.to_string_lossy().into_owned(),
            };
            let effect = format!("list the names in `{rel}`, {depth} level(s) deep (names only)");
            Ok((
                Target::List {
                    path: rel,
                    depth: *depth,
                },
                effect,
            ))
        }
        Requested::Run(argv) => {
            check_command(argv, &Default::default())?;
            let line = argv.join(" ");
            let facts = ProjectFacts::read(root);
            let argv0 = argv[0].as_str();
            if PACKAGE_MANAGERS.contains(&argv0) {
                if let Some(used) = &facts.package_manager
                    && used != argv0
                {
                    return Err(format!("this project uses {used}, not {argv0}"));
                }
                if argv.get(1).is_some_and(|a| a == "run") {
                    let script = argv.get(2).map(String::as_str).unwrap_or_default();
                    if !facts.scripts.contains_key(script) {
                        return Err(format!("package.json has no `{script}` script"));
                    }
                }
            }
            let target = match pin_run(
                argv.clone(),
                root,
                path,
                60,
                Network::Offline,
                Default::default(),
            ) {
                Ok(t) => t,
                Err(RunError::NotFound(bin)) => {
                    return Err(format!("`{bin}` is not installed here"));
                }
                Err(e) => return Err(e.to_string()),
            };
            Ok((target, format!("run `{line}` (offline, in the sandbox)")))
        }
    }
}

/// The first selector of `tier` that describes the request, with the
/// target adjusted to that selector's settings (a command's timeout and
/// variables).
fn selectors(
    policy: &Policy,
    tier: Tier,
    request: &Requested,
    target: &Target,
) -> Option<(String, Target)> {
    for (name, s) in policy.selectors.iter().filter(|(_, s)| s.tier == tier) {
        let fits = match (s.kind(), request, target) {
            (
                Some(Kind::Files),
                Requested::Read(_) | Requested::Stat(_),
                Target::Read { path, .. } | Target::Stat { path },
            ) => {
                let read = matches!(request, Requested::Read(_));
                // A read needs a read selector; a stat is allowed by either.
                (!read || s.access.unwrap_or_default() == Access::Read)
                    && s.files
                        .iter()
                        .flatten()
                        .any(|f| match f.strip_prefix("literal:") {
                            Some(lit) => lit == path,
                            None => Pattern::parse(f).is_ok_and(|p| p.matches(path)),
                        })
            }
            // As asked, or as the disk spells it (`SRC` for `src`).
            (
                Some(Kind::Dirs),
                Requested::List { path, depth },
                Target::List { path: named, .. },
            ) => {
                s.dirs.iter().flatten().any(|d| d == path || d == named)
                    && *depth <= s.depth.unwrap_or(1)
            }
            (Some(Kind::Command), Requested::Run(argv), _) => s.command_lines().contains(argv),
            _ => false,
        };
        if !fits {
            continue;
        }
        let target = match target {
            Target::Run {
                argv,
                params,
                binary_sha256,
                cwd,
                network,
                ..
            } => Target::Run {
                argv: argv.clone(),
                params: params.clone(),
                host_grants: None,
                binary_sha256: binary_sha256.clone(),
                cwd: cwd.clone(),
                timeout_s: s.timeout(),
                network: *network,
                env: s.env.clone(),
            },
            other => other.clone(),
        };
        return Some((name.clone(), target));
    }
    None
}

/// A size as people read it: `812 bytes`, `1.2 KB`, `3.4 MB`.
pub fn human_size(bytes: u64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} bytes"),
        b if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
    }
}
