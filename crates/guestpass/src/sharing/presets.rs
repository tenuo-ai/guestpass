//! Saved project presets (`~/.guestpass/presets.json`).
//!
//! Stored strictly inside the user's private `~/.guestpass` directory (never
//! inside a project repository) so cloned repositories cannot inject commands
//! or file lists.

use super::trust;
use anyhow::{Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

const PRESETS_VERSION: u32 = 1;
const MAX_STORE_BYTES: u64 = 256 * 1024;
const MAX_PRESETS: usize = 128;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub env_info: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runs: Vec<String>,
    /// Commands on servers, run with the owner's own ssh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<super::servers::ServerCommand>,
    /// Hosts the guest's ssh and git may sign in to with the owner's key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sign_in: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ssh_sign_in_without_asking: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_auto: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstreams: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_api_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_comments: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub listen: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub telegram: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
    /// The built-in recipe this preset was made from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<RecipeRef>,
}

/// Which recipe, and which version of it, wrote a preset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeRef {
    pub recipe: String,
    pub version: u32,
}

impl PresetSpec {
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.reads.is_empty() {
            parts.push(format!("read: {}", self.reads.join(", ")));
        }
        if !self.read_dirs.is_empty() {
            parts.push(format!("read-dir: {}", self.read_dirs.join(", ")));
        }
        if !self.lists.is_empty() {
            parts.push(format!("list: {}", self.lists.join(", ")));
        }
        if self.env_info {
            parts.push("env-info".into());
        }
        if !self.runs.is_empty() {
            parts.push(format!("{} run-json command(s)", self.runs.len()));
        }
        if !self.servers.is_empty() {
            let mut hosts: Vec<&str> = self.servers.iter().map(|c| c.host.as_str()).collect();
            hosts.dedup();
            parts.push(format!(
                "{} server command(s) on {}",
                self.servers.len(),
                hosts.join(", ")
            ));
        }
        if !self.ssh_sign_in.is_empty() {
            parts.push(format!(
                "SSH sign-in to {}{}",
                self.ssh_sign_in.join(", "),
                if self.ssh_sign_in_without_asking {
                    " (without asking)"
                } else {
                    ""
                }
            ));
        }
        if !self.command.is_empty() {
            parts.push(format!("command: {}", self.command.join(" ")));
        }
        if let Some(gh) = &self.github {
            let mut label = if gh == "." {
                "github (origin)".to_string()
            } else {
                format!("github: {gh}")
            };
            if let Some(pr) = self.pr {
                label.push_str(&format!(" #{pr}"));
            }
            if self.allow_comments {
                label.push_str(" +comments");
            }
            parts.push(label);
        }
        if let Some(up) = &self.upstreams {
            parts.push(format!("upstreams: {}", up.display()));
        }
        if self.listen {
            parts.push(if self.keep_listening {
                "listen (keep-listening)".into()
            } else {
                "listen".into()
            });
        }
        if let Some(dir) = &self.evidence_dir {
            parts.push(format!("evidence-dir: {}", dir.display()));
        }
        if self.telegram {
            parts.push("telegram".into());
        }
        if let Some(from) = &self.from {
            parts.push(format!("from recipe {}@{}", from.recipe, from.version));
        }
        if parts.is_empty() {
            "(empty)".into()
        } else {
            parts.join(" · ")
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PresetStore {
    version: u32,
    #[serde(default)]
    projects: BTreeMap<String, PresetSpec>,
    #[serde(default)]
    named: BTreeMap<String, PresetSpec>,
    /// The upstreams files recipes wrote. Only these are ever removed,
    /// and only once no preset uses them: a file you wrote yourself and
    /// saved a preset with is never removed, wherever it is.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    recipe_files: BTreeSet<PathBuf>,
}

impl Default for PresetStore {
    fn default() -> Self {
        Self {
            version: PRESETS_VERSION,
            projects: BTreeMap::new(),
            named: BTreeMap::new(),
            recipe_files: BTreeSet::new(),
        }
    }
}

#[derive(Args)]
pub struct PresetCmd {
    #[command(subcommand)]
    command: PresetSubcommand,
}

#[derive(Subcommand)]
enum PresetSubcommand {
    /// List saved project and named presets in ~/.guestpass/presets.json.
    List,
    /// Show the saved preset for the current project (or a named preset).
    Show {
        /// Optional preset name or project path. Defaults to the current directory.
        name: Option<String>,
    },
    /// Remove a saved preset for the current project (or a named preset).
    Remove {
        /// Optional preset name or project path. Defaults to the current directory.
        name: Option<String>,
    },
    /// Make a named preset from a built-in recipe (see `guestpass recipe list`).
    ///
    /// Asks the recipe's questions, shows what the preset will offer, and
    /// saves it. Answer questions ahead with --set, for example
    /// `--set servers=web1 --set units.web1=api.service`.
    New(super::recipes::NewArgs),
}

pub fn run(args: PresetCmd) -> Result<()> {
    let home = trust::home_dir()?;
    let cwd = std::env::current_dir()?;
    match args.command {
        PresetSubcommand::List => {
            let store = load(&home)?;
            if store.projects.is_empty() && store.named.is_empty() {
                println!(
                    "No saved presets in {}. Save one with: guestpass expose . ... --save",
                    store_path(&home).display()
                );
                return Ok(());
            }
            for (name, spec) in &store.named {
                println!("@{name}\t{}", spec.describe());
            }
            for (path, spec) in &store.projects {
                println!("{path}\t{}", spec.describe());
            }
            Ok(())
        }
        PresetSubcommand::Show { name } => {
            let (label, spec) = resolve_for_cli(&home, &cwd, name.as_deref())?;
            println!("{label}");
            println!("{}", serde_json::to_string_pretty(&spec)?);
            Ok(())
        }
        PresetSubcommand::New(args) => super::recipes::new_preset(&home, &cwd, args),
        PresetSubcommand::Remove { name } => {
            let removed = remove_for_cli(&home, &cwd, name.as_deref())?;
            ensure!(removed, "no matching saved preset found");
            println!("Removed saved preset.");
            Ok(())
        }
    }
}

pub(super) fn store_path(home: &Path) -> PathBuf {
    home.join(".guestpass").join("presets.json")
}

fn validate_preset_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    ensure!(
        !trimmed.is_empty()
            && trimmed != "."
            && trimmed != ".."
            && trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "preset name must be 1..64 ASCII letters, digits, '.', '-' or '_' (not '.' or '..')"
    );
    Ok(trimmed.to_string())
}

fn project_key(project: &Path) -> Result<String> {
    let canon = project
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("{}: {e}", project.display()))?;
    Ok(canon.to_string_lossy().into_owned())
}

fn validate_store_parent(home: &Path) -> Result<bool> {
    let dir = home.join(".guestpass");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => {
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                ".guestpass directory must not be a symlink"
            );
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn load(home: &Path) -> Result<PresetStore> {
    if !validate_store_parent(home)? {
        return Ok(PresetStore::default());
    }
    let path = store_path(home);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Ok(PresetStore::default());
    };
    use std::os::unix::fs::MetadataExt;
    ensure!(
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() <= MAX_STORE_BYTES
            && meta.mode() & 0o077 == 0,
        "{} must be a private regular file (chmod 600)",
        path.display()
    );
    let raw = std::fs::read_to_string(&path)?;
    if raw.trim().is_empty() {
        return Ok(PresetStore::default());
    }
    let store: PresetStore = serde_json::from_str(&raw)?;
    ensure!(
        store.version == PRESETS_VERSION,
        "unsupported presets version {}",
        store.version
    );
    Ok(store)
}

struct PresetLock(PathBuf);
impl PresetLock {
    fn take(path: PathBuf) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let started = std::time::Instant::now();
        loop {
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(_) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    ensure!(
                        started.elapsed() < std::time::Duration::from_secs(10),
                        "another guestpass command is changing presets. If none is running, remove {} and try again",
                        path.display()
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}
impl Drop for PresetLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn save_store(home: &Path, store: &PresetStore) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = trust::store_dir(home)?;
    let path = store_path(home);
    let mut rendered = serde_json::to_string_pretty(store)?;
    rendered.push('\n');
    ensure!(
        rendered.len() as u64 <= MAX_STORE_BYTES,
        "saved presets exceed size limit ({MAX_STORE_BYTES} bytes); remove unused presets first"
    );
    let tmp = dir.join(format!(
        "presets.{}.{}.tmp",
        std::process::id(),
        guestpass_session::room::random_id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(rendered.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Changes the store under its lock. The change may leave recipe files
/// that no preset uses any more. Those named are removed once the store is saved,
/// under the same lock, if still no preset uses them then.
fn change_store_dropping<T>(
    home: &Path,
    mutate: impl FnOnce(&mut PresetStore) -> Result<(T, bool, Vec<PathBuf>)>,
) -> Result<T> {
    let dir = trust::store_dir(home)?;
    let _lock = PresetLock::take(dir.join("presets.lock"))?;
    let mut store = load(home)?;
    let (result, changed, dropped) = mutate(&mut store)?;
    if changed {
        let gone: Vec<PathBuf> = dropped
            .into_iter()
            .filter(|path| store.recipe_files.contains(path) && !used(&store, path))
            .collect();
        for path in &gone {
            store.recipe_files.remove(path);
        }
        save_store(home, &store)?;
        for path in gone {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(result)
}

/// Whether `path` is in the folder recipes write their files to.
fn recipe_owned(home: &Path, path: &Path) -> bool {
    path.parent() == Some(home.join(".guestpass").join("upstreams").as_path())
}

/// Whether any saved preset names `path` as its upstreams.
fn used(store: &PresetStore, path: &Path) -> bool {
    store
        .named
        .values()
        .chain(store.projects.values())
        .any(|spec| spec.upstreams.as_deref() == Some(path))
}

/// The upstreams file `spec` named, as one that may be dropped: it goes
/// only if it is in the recipes' own folder and no preset uses it any
/// more, whichever preset, a recipe's or a copy of one, named it last.
fn dropped_file(spec: Option<&PresetSpec>) -> Vec<PathBuf> {
    spec.and_then(|spec| spec.upstreams.clone())
        .into_iter()
        .collect()
}

pub(super) fn save_preset(
    home: &Path,
    project: &Path,
    name: Option<&str>,
    spec: PresetSpec,
) -> Result<String> {
    save_preset_as(home, project, name, spec, true)
}

/// As [`save_preset`]; without `replace`, a named preset that exists by
/// then, saved by another process meanwhile, is kept and this one is not
/// saved. Checked under the store's lock.
pub(super) fn save_preset_as(
    home: &Path,
    project: &Path,
    name: Option<&str>,
    spec: PresetSpec,
    replace: bool,
) -> Result<String> {
    change_store_dropping(home, |store| {
        // A recipe file another command removed while this preset was
        // being made is not saved as its configuration.
        if let Some(path) = spec.upstreams.as_deref() {
            ensure!(
                !recipe_owned(home, path) || path.is_file(),
                "{} was removed while this preset was being saved: make the preset again",
                path.display()
            );
            // A preset a recipe makes names the file it just wrote.
            if spec.from.is_some() && recipe_owned(home, path) {
                store.recipe_files.insert(path.to_path_buf());
            }
        }
        let total = store.projects.len() + store.named.len();
        let label = match name.filter(|s| !s.trim().is_empty()) {
            Some(n) => {
                let key = validate_preset_name(n)?;
                ensure!(
                    replace || !store.named.contains_key(&key),
                    "a preset named \"{key}\" exists; choose another name or add --replace"
                );
                if !store.named.contains_key(&key) && total >= MAX_PRESETS {
                    bail!("too many saved presets (limit {MAX_PRESETS})");
                }
                let dropped = dropped_file(store.named.insert(key.clone(), spec).as_ref());
                (format!("@{key}"), dropped)
            }
            None => {
                let key = project_key(project)?;
                if !store.projects.contains_key(&key) && total >= MAX_PRESETS {
                    bail!("too many saved presets (limit {MAX_PRESETS})");
                }
                let dropped = dropped_file(store.projects.insert(key.clone(), spec).as_ref());
                (key, dropped)
            }
        };
        Ok((label.0, true, label.1))
    })
}

/// Whether a named preset exists, for commands that would replace it.
pub(super) fn named_exists(home: &Path, name: &str) -> Result<bool> {
    let key = validate_preset_name(name)?;
    Ok(load(home)?.named.contains_key(&key))
}

pub(super) fn load_preset(
    home: &Path,
    project: &Path,
    name: Option<&str>,
) -> Result<(String, PresetSpec)> {
    let store = load(home)?;
    match name.filter(|s| !s.trim().is_empty()) {
        Some(n) => {
            let key = validate_preset_name(n)?;
            let spec = store
                .named
                .get(&key)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no saved preset named \"{key}\""))?;
            Ok((format!("@{key}"), spec))
        }
        None => {
            let key = project_key(project)?;
            let spec = store.projects.get(&key).cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "no saved preset for {key}. Save one first with `guestpass expose . ... --save`"
                )
            })?;
            Ok((key, spec))
        }
    }
}

fn resolve_for_cli(home: &Path, cwd: &Path, arg: Option<&str>) -> Result<(String, PresetSpec)> {
    let store = load(home)?;
    if let Some(raw) = arg {
        let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
        if let Some(spec) = store.named.get(trimmed) {
            return Ok((format!("@{trimmed}"), spec.clone()));
        }
        if let Some(spec) = store.projects.get(raw) {
            return Ok((raw.to_string(), spec.clone()));
        }
        if let Ok(key) = project_key(Path::new(raw))
            && let Some(spec) = store.projects.get(&key)
        {
            return Ok((key, spec.clone()));
        }
        bail!("no saved preset matching \"{raw}\"");
    }
    load_preset(home, cwd, None)
}

fn remove_for_cli(home: &Path, cwd: &Path, arg: Option<&str>) -> Result<bool> {
    // The file a recipe wrote for a removed preset goes with it, unless
    // another preset uses it too.
    change_store_dropping(home, |store| {
        let removed = if let Some(raw) = arg {
            let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
            match store.named.remove(trimmed) {
                Some(spec) => Some(spec),
                None => match store.projects.remove(raw) {
                    Some(spec) => Some(spec),
                    None => project_key(Path::new(raw))
                        .ok()
                        .and_then(|key| store.projects.remove(&key)),
                },
            }
        } else {
            let key = project_key(cwd)?;
            store.projects.remove(&key)
        };
        let dropped = dropped_file(removed.as_ref());
        Ok((removed.is_some(), removed.is_some(), dropped))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_recipe_file_goes_when_no_preset_uses_it() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let dir = home.path().join(".guestpass").join("upstreams");
        std::fs::create_dir_all(&dir).unwrap();
        let own = dir.join("db-abc.json");
        let elsewhere = home.path().join("mine.json");
        std::fs::write(&own, "{}").unwrap();
        std::fs::write(&elsewhere, "{}").unwrap();
        let spec = |upstreams: &Path| PresetSpec {
            upstreams: Some(upstreams.to_path_buf()),
            from: Some(RecipeRef {
                recipe: "postgres-readonly".into(),
                version: 1,
            }),
            ..Default::default()
        };
        let save = |name: &str, upstreams: &Path| {
            save_preset(home.path(), project.path(), Some(name), spec(upstreams)).unwrap();
        };
        let remove = |name: &str| remove_for_cli(home.path(), project.path(), Some(name)).unwrap();
        // Two presets use it, the second a copy as `expose --save` makes,
        // with no recipe named: removing one keeps it, both drops it.
        save("db", &own);
        let copy = PresetSpec {
            upstreams: Some(own.clone()),
            ..Default::default()
        };
        save_preset(home.path(), project.path(), Some("copy"), copy).unwrap();
        assert!(remove("db"));
        assert!(own.exists());
        assert!(remove("copy"));
        assert!(!own.exists());
        // A copy that names a recipe file removed meanwhile is not saved.
        let gone = PresetSpec {
            upstreams: Some(own.clone()),
            ..Default::default()
        };
        assert!(save_preset(home.path(), project.path(), Some("late"), gone).is_err());
        // A file outside the recipes' folder is never removed.
        save("hand", &elsewhere);
        assert!(remove("hand"));
        assert!(elsewhere.exists());
        // Nor is one you wrote yourself in that folder and saved a preset
        // with: no recipe wrote it.
        let manual = dir.join("manual.json");
        std::fs::write(&manual, "{}").unwrap();
        let mine = PresetSpec {
            upstreams: Some(manual.clone()),
            ..Default::default()
        };
        save_preset(home.path(), project.path(), Some("manual"), mine).unwrap();
        assert!(remove("manual"));
        assert!(manual.exists());
    }

    #[test]
    fn deleted_project_can_be_shown_and_removed_by_stored_key() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let key = save_preset(home.path(), project.path(), None, PresetSpec::default()).unwrap();
        project.close().unwrap();
        assert_eq!(
            resolve_for_cli(home.path(), home.path(), Some(&key))
                .unwrap()
                .0,
            key
        );
        assert!(remove_for_cli(home.path(), home.path(), Some(&key)).unwrap());
        assert!(load(home.path()).unwrap().projects.is_empty());
    }

    #[test]
    fn save_load_and_remove_project_and_named_presets() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();

        let spec = PresetSpec {
            reads: vec!["Cargo.toml".into()],
            lists: vec![".".into()],
            env_info: true,
            github: Some("tenuo-ai/guestpass".into()),
            listen: true,
            ..Default::default()
        };

        let label = save_preset(&home, &project, None, spec.clone()).unwrap();
        assert_eq!(label, project.canonicalize().unwrap().to_string_lossy());
        let (_, loaded) = load_preset(&home, &project, None).unwrap();
        assert_eq!(loaded, spec);

        let named_label = save_preset(&home, &project, Some("ci-local"), spec.clone()).unwrap();
        // Without replacing, a name taken meanwhile is kept.
        assert!(save_preset_as(&home, &project, Some("ci-local"), spec.clone(), false).is_err());
        assert_eq!(named_label, "@ci-local");
        let (_, loaded_named) = load_preset(&home, &project, Some("ci-local")).unwrap();
        assert_eq!(loaded_named, spec);

        assert!(remove_for_cli(&home, &project, Some("ci-local")).unwrap());
        assert!(load_preset(&home, &project, Some("ci-local")).is_err());
        assert!(remove_for_cli(&home, &project, None).unwrap());
        assert!(load_preset(&home, &project, None).is_err());
    }
}
