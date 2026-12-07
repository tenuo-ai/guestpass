//! Local trusted guest/agent public key store (`~/.guestpass/known-guests`).
//!
//! Lets an owner pin the Ed25519 public key of a recurring VPS agent or teammate once
//! so the owner dashboard recognizes future requests automatically without manual
//! base64 key comparison on every session.

use anyhow::{Result, bail, ensure};
use clap::{Args, Subcommand};
use guestpass_session::messages::B64;
use guestpass_session::room::parse_key;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

const MAX_STORE_BYTES: u64 = 64 * 1024;
const MAX_ENTRIES: usize = 256;

#[derive(Args)]
pub struct Trust {
    #[command(subcommand)]
    command: TrustCommand,
}

#[derive(Subcommand)]
enum TrustCommand {
    /// Save a named guest or VPS agent public key as trusted on this machine.
    Add {
        /// Human-readable label shown in the owner dashboard (e.g. my-vps-bot).
        name: String,
        /// Base64url Ed25519 public key printed by `guestpass identity`.
        #[arg(allow_hyphen_values = true)]
        key: String,
    },
    /// List trusted guest and agent public keys.
    List,
    /// Remove a trusted key by its label or public key.
    Remove {
        /// Label or public key to remove.
        #[arg(allow_hyphen_values = true)]
        target: String,
    },
}

pub fn run(args: Trust) -> Result<()> {
    let home = home_dir()?;
    match args.command {
        TrustCommand::Add { name, key } => {
            add(&home, &name, &key)?;
            println!("Trusted {name} ({key}) in {}", store_path(&home).display());
            Ok(())
        }
        TrustCommand::List => {
            let map = load(&home)?;
            if map.is_empty() {
                println!(
                    "No trusted keys in {}. Add one with: guestpass trust add <name> <pubkey>",
                    store_path(&home).display()
                );
            } else {
                for (key, label) in map {
                    println!("{label}\t{key}");
                }
            }
            Ok(())
        }
        TrustCommand::Remove { target } => {
            let removed = remove(&home, &target)?;
            ensure!(removed > 0, "no trusted key matched \"{target}\"");
            println!("Removed {removed} trusted key(s).");
            Ok(())
        }
    }
}

pub(super) fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("HOME environment variable is not set"))
}

pub(super) fn store_path(home: &Path) -> PathBuf {
    home.join(".guestpass").join("known-guests")
}

fn validate_label(name: &str) -> Result<String> {
    let trimmed = name.trim();
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 64
            && guestpass_manifest::is_one_line(trimmed)
            && !trimmed.contains('\t'),
        "label must be a single line (1..64 bytes)"
    );
    Ok(trimmed.to_string())
}

fn validate_key(key: &str) -> Result<String> {
    let trimmed = key.trim();
    let parsed = parse_key(&B64(trimmed.to_string()))?;
    Ok(guestpass_session::room::public(&parsed).0)
}

/// Loads `pubkey -> label` from `<home>/.guestpass/known-guests`. Missing file
/// returns an empty map; malformed or insecure files return an error.
pub(super) fn load(home: &Path) -> Result<BTreeMap<String, String>> {
    let path = store_path(home);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Ok(BTreeMap::new());
    };
    use std::os::unix::fs::MetadataExt;
    ensure!(
        meta.is_file() && meta.len() <= MAX_STORE_BYTES && meta.mode() & 0o077 == 0,
        "known-guests file must be a private regular file (chmod 600)"
    );
    let content = std::fs::read_to_string(&path)?;
    let mut map = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c.is_whitespace());
        let raw_key = parts.next().unwrap_or("");
        let raw_label = parts.next().unwrap_or("").trim();
        let key = validate_key(raw_key).map_err(|e| {
            anyhow::anyhow!("invalid key on line {} of {}: {e}", idx + 1, path.display())
        })?;
        let label = validate_label(raw_label).map_err(|e| {
            anyhow::anyhow!(
                "invalid label on line {} of {}: {e}",
                idx + 1,
                path.display()
            )
        })?;
        map.insert(key, label);
    }
    Ok(map)
}

/// Best-effort lookup map for dashboard annotations (never breaks `/state`).
pub(super) fn load_best_effort(home: &Path) -> BTreeMap<String, String> {
    load(home).unwrap_or_default()
}

pub(super) fn add(home: &Path, name: &str, key: &str) -> Result<()> {
    let label = validate_label(name)?;
    let canonical_key = validate_key(key)?;
    change(home, |map| {
        if !map.contains_key(&canonical_key) && map.len() >= MAX_ENTRIES {
            bail!("too many trusted keys (limit {MAX_ENTRIES})");
        }
        map.insert(canonical_key, label);
        Ok(())
    })
}

pub(super) fn remove(home: &Path, target: &str) -> Result<usize> {
    let target = target.trim();
    change(home, |map| {
        let before = map.len();
        map.retain(|k, label| k != target && label != target);
        Ok(before - map.len())
    })
}

/// The directory the store is in, made private if it is not there yet.
pub(super) fn store_dir(home: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = home.join(".guestpass");
    if !dir.exists() {
        // Another command may make it at the same moment.
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(error.into());
            }
            _ => {}
        }
    }
    ensure!(
        std::fs::symlink_metadata(&dir)?.is_dir(),
        ".guestpass directory must not be a symlink"
    );
    Ok(dir)
}

/// The store's lock: a file that exists while one command changes the
/// store, and is removed when it is done.
struct Held(PathBuf);
impl Held {
    /// Waits its turn, for as long as a change could take many times
    /// over. A lock that is still there after that was left by a command
    /// that was killed: nothing takes it over by itself, since two
    /// commands doing so at once would both go ahead. It is named, for
    /// its owner to remove.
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
                        "another guestpass command is changing the trusted keys. If none is running, remove {} and try again",
                        path.display()
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Reads the store, changes it and writes it as one step, behind a lock
/// other guestpass commands wait for: two changes at the same moment
/// would otherwise each write what it read, and one would undo the other.
fn change<T>(
    home: &Path,
    change: impl FnOnce(&mut BTreeMap<String, String>) -> Result<T>,
) -> Result<T> {
    let dir = store_dir(home)?;
    let _held = Held::take(dir.join("known-guests.lock"))?;
    let mut map = load(home)?;
    let before = map.clone();
    let done = change(&mut map)?;
    if map != before {
        save(home, &map)?;
    }
    Ok(done)
}

fn save(home: &Path, map: &BTreeMap<String, String>) -> Result<()> {
    let dir = store_dir(home)?;
    let mut out = String::from("# Guestpass trusted guest/agent public keys (pubkey label)\n");
    for (key, label) in map {
        out.push_str(key);
        out.push(' ');
        out.push_str(label);
        out.push('\n');
    }
    let path = store_path(home);
    let temp = dir.join(format!(
        "known-guests.{}.tmp",
        guestpass_session::room::random_id()
    ));
    super::private_write(&temp, out.as_bytes())?;
    std::fs::rename(&temp, &path)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tenuo::SigningKey;

    #[test]
    fn trust_store_round_trips_and_rejects_invalid_keys() {
        let dir = tempfile::tempdir().unwrap();
        let key = guestpass_session::room::public(&SigningKey::generate().public_key()).0;
        add(dir.path(), "my-vps-bot", &key).unwrap();
        let loaded = load(dir.path()).unwrap();
        assert_eq!(loaded.get(&key).map(String::as_str), Some("my-vps-bot"));

        assert!(add(dir.path(), "bad", "not-a-valid-key").is_err());
        assert!(add(dir.path(), "bad\nline", &key).is_err());

        assert_eq!(remove(dir.path(), "my-vps-bot").unwrap(), 1);
        assert!(load(dir.path()).unwrap().is_empty());
    }

    /// Changes made at the same moment all land: none writes over another.
    #[test]
    fn changes_at_the_same_moment_do_not_undo_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<String> = (0..24)
            .map(|_| guestpass_session::room::public(&SigningKey::generate().public_key()).0)
            .collect();
        std::thread::scope(|scope| {
            for (i, key) in keys.iter().enumerate() {
                let home = dir.path();
                scope.spawn(move || add(home, &format!("guest-{i}"), key).unwrap());
            }
        });
        let kept = load(dir.path()).unwrap();
        assert_eq!(kept.len(), keys.len());
        std::thread::scope(|scope| {
            for key in &keys[..12] {
                let home = dir.path();
                scope.spawn(move || assert_eq!(remove(home, key).unwrap(), 1));
            }
            for (i, key) in keys[12..].iter().enumerate() {
                let home = dir.path();
                scope.spawn(move || add(home, &format!("again-{i}"), key).unwrap());
            }
        });
        let kept = load(dir.path()).unwrap();
        assert_eq!(kept.len(), 12);
        assert!(keys[..12].iter().all(|key| !kept.contains_key(key)));
        assert!(kept.values().all(|name| name.starts_with("again-")));
    }

    /// A lock left behind is named, not taken over.
    #[test]
    fn a_lock_left_behind_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let lock = store_dir(dir.path()).unwrap().join("known-guests.lock");
        let held = Held::take(lock.clone()).unwrap();
        drop(held);
        assert!(!lock.exists(), "the lock goes when the change is done");
        let key = guestpass_session::room::public(&SigningKey::generate().public_key()).0;
        add(dir.path(), "laptop", &key).unwrap();
        assert!(!lock.exists());
    }
}
