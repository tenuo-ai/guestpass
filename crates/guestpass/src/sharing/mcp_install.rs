//! Safe atomic installation of the `guestpass` MCP server entry into
//! Claude Code (`~/.claude.json`), Cursor (`~/.cursor/mcp.json`), or a
//! project-local `.mcp.json`.

use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Where to install an MCP server configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpTarget {
    /// Claude Code user-scope config (`~/.claude.json`).
    Claude,
    /// Cursor user-scope config (`~/.cursor/mcp.json`).
    Cursor,
    /// Project-local MCP config (`./.mcp.json`).
    ProjectMcpJson,
}

impl McpTarget {
    pub fn label(self) -> &'static str {
        match self {
            McpTarget::Claude => "Claude Code",
            McpTarget::Cursor => "Cursor",
            McpTarget::ProjectMcpJson => "project .mcp.json",
        }
    }

    pub fn reload_hint(self) -> &'static str {
        match self {
            McpTarget::Claude => "restart Claude Code to load it",
            McpTarget::Cursor => "restart Cursor to load it",
            McpTarget::ProjectMcpJson => "reload your MCP client in this project to load it",
        }
    }

    pub fn config_path(self, home: &Path, cwd: &Path) -> PathBuf {
        match self {
            McpTarget::Claude => home.join(".claude.json"),
            McpTarget::Cursor => home.join(".cursor").join("mcp.json"),
            McpTarget::ProjectMcpJson => cwd.join(".mcp.json"),
        }
    }
}

/// Builds the `mcpServers.guestpass` entry for `guestpass standby`.
pub(super) fn standby_server_entry(
    command: &str,
    name: &str,
    identity: &Path,
    gateway: Option<&str>,
    to: Option<&str>,
    timeout: u64,
    usual_wait: u64,
) -> Value {
    let mut args = vec![
        "standby".to_string(),
        "--name".into(),
        name.to_string(),
        "--identity".into(),
        identity.to_string_lossy().into_owned(),
    ];
    if let Some(gateway) = gateway {
        args.push("--via".into());
        args.push(gateway.to_string());
    }
    if let Some(to) = to {
        args.push("--to".into());
        args.push(to.to_string());
    }
    if timeout != usual_wait {
        args.push("--timeout".into());
        args.push(timeout.to_string());
    }
    json!({
        "type": "stdio",
        "command": command,
        "args": args,
    })
}

/// A standby entry that also serves the SSH sign-in socket at `socket`.
pub(super) fn with_ssh_agent_socket(mut entry: Value, socket: Option<&Path>) -> Value {
    if let (Some(socket), Some(args)) = (socket, entry["args"].as_array_mut()) {
        args.push(json!("--ssh-agent-socket"));
        args.push(json!(socket.to_string_lossy()));
    }
    entry
}

/// File identity snapshot used to detect concurrent external edits between
/// reading an MCP config and atomically replacing it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

fn file_stamp(path: &Path) -> Result<Option<FileStamp>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "{} must be a regular file (refusing symlink)",
                path.display()
            );
            Ok(Some(FileStamp {
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) struct LockGuard(PathBuf);
impl LockGuard {
    pub(super) fn acquire(path: PathBuf) -> Result<Self> {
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
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    ensure!(
                        started.elapsed() < std::time::Duration::from_secs(10),
                        "another guestpass command is updating this file. If none is running, remove {} and try again",
                        path.display()
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Atomically merges `mcpServers[server_name] = entry` into `path`, preserving
/// all existing top-level keys and other configured MCP servers. Refuses
/// symlinks and non-object JSON files, serializes concurrent guestpass writers
/// with a lockfile. The caller must require external clients to be stopped:
/// stamp checks detect some edits but cannot close the check/rename race.
pub(super) fn install_mcp_server(path: &Path, server_name: &str, entry: Value) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "{} must be a regular directory",
                parent.display()
            );
        } else {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp.json");
    let _lock = LockGuard::acquire(parent.join(format!(".{file_name}.guestpass.lock")))?;

    const MAX_ATTEMPTS: usize = 5;
    for attempt in 0..MAX_ATTEMPTS {
        let before = file_stamp(path)?;
        let mut root: Map<String, Value> = match before {
            Some(_) => {
                let raw = std::fs::read_to_string(path)?;
                if raw.trim().is_empty() {
                    Map::new()
                } else {
                    match serde_json::from_str::<Value>(&raw)? {
                        Value::Object(map) => map,
                        _ => {
                            anyhow::bail!(
                                "{} must contain a JSON object at top level",
                                path.display()
                            )
                        }
                    }
                }
            }
            None => Map::new(),
        };

        let servers = match root.entry("mcpServers".to_string()) {
            serde_json::map::Entry::Occupied(existing) => {
                existing.into_mut().as_object_mut().ok_or_else(|| {
                    anyhow::anyhow!("`mcpServers` in {} is not a JSON object", path.display())
                })?
            }
            serde_json::map::Entry::Vacant(slot) => slot
                .insert(Value::Object(Map::new()))
                .as_object_mut()
                .expect("inserted object"),
        };
        servers.insert(server_name.to_string(), entry.clone());

        let mut rendered = serde_json::to_string_pretty(&Value::Object(root))?;
        rendered.push('\n');

        let tmp = parent.join(format!(
            ".{file_name}.{}.{}.tmp",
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

        // Best-effort detection only: external clients must remain stopped
        // throughout installation because they do not share our lock.
        if file_stamp(path)? != before {
            let _ = std::fs::remove_file(&tmp);
            ensure!(
                attempt + 1 < MAX_ATTEMPTS,
                "{} was modified concurrently; retry the command",
                path.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
            continue;
        }

        std::fs::rename(&tmp, path)?;
        return Ok(path.to_path_buf());
    }
    unreachable!()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_standby_entry_can_serve_the_sign_in_socket() {
        let entry = standby_server_entry(
            "guestpass",
            "my-box",
            Path::new("/home/dev/.guestpass/agent.key"),
            None,
            None,
            900,
            900,
        );
        assert_eq!(with_ssh_agent_socket(entry.clone(), None), entry);
        let served = with_ssh_agent_socket(
            entry,
            Some(Path::new("/home/dev/.guestpass/ssh-agent.sock")),
        );
        let args: Vec<&str> = served["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a.as_str())
            .collect();
        assert_eq!(
            args[args.len() - 2..],
            ["--ssh-agent-socket", "/home/dev/.guestpass/ssh-agent.sock"]
        );
    }

    #[test]
    fn install_creates_and_merges_without_clobbering_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join(".claude.json");
        std::fs::write(
            &claude,
            r#"{"numStartups": 5, "mcpServers": {"other": {"command": "other-bin"}}}"#,
        )
        .unwrap();

        let entry = standby_server_entry(
            "guestpass",
            "my-box",
            Path::new("/home/dev/.guestpass/agent.key"),
            None,
            Some("a".repeat(64).as_str()),
            900,
            900,
        );
        install_mcp_server(&claude, "guestpass", entry).unwrap();

        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&claude).unwrap()).unwrap();
        assert_eq!(parsed["numStartups"], 5);
        assert_eq!(parsed["mcpServers"]["other"]["command"], "other-bin");
        assert_eq!(parsed["mcpServers"]["guestpass"]["command"], "guestpass");
        assert_eq!(parsed["mcpServers"]["guestpass"]["type"], "stdio");
        assert_eq!(parsed["mcpServers"]["guestpass"]["args"][0], "standby");
    }

    #[test]
    fn install_creates_missing_cursor_directory_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let cursor = dir.path().join(".cursor/mcp.json");
        let entry = json!({"command": "guestpass", "args": ["standby"]});
        install_mcp_server(&cursor, "guestpass", entry.clone()).unwrap();
        assert!(cursor.is_file());

        let target = dir.path().join("real.json");
        std::fs::write(&target, "{}").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(install_mcp_server(&link, "guestpass", entry).is_err());
    }
}
