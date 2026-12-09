//! File operands opened relative to directory handles, never by a checked pathname.
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// Opens an existing regular file beneath `root`, refusing symlinks in every
/// component, hard links and special files. The returned handle remains bound
/// to that inode even if a concurrent command renames any component afterwards.
/// Secret/never-share policy is enforced separately by the caller/sandbox.
pub fn open_command_input(root: &Path, relative: &Path) -> Result<File, String> {
    let parts: Vec<_> = relative
        .components()
        .filter(|p| *p != Component::CurDir)
        .collect();
    if parts.is_empty() || parts.iter().any(|p| !matches!(p, Component::Normal(_))) {
        return Err("command input must be a non-empty relative file path".into());
    }
    let dir_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    // The session root is the trusted anchor. Opening its ancestors for
    // listing would require permissions outside that root in the sandbox.
    let mut dir = open(root, dir_flags, Mode::empty()).map_err(|e| e.to_string())?;
    for part in &parts[..parts.len() - 1] {
        dir = openat(&dir, Path::new(part.as_os_str()), dir_flags, Mode::empty())
            .map_err(|e| e.to_string())?;
    }
    let file = File::from(
        openat(
            &dir,
            Path::new(parts[parts.len() - 1].as_os_str()),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| e.to_string())?,
    );
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("command inputs must be regular files with exactly one hard link".into());
    }
    Ok(file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Read;
    #[test]
    fn handles_survive_parent_and_leaf_swaps_and_refuse_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.as_path().join("dir")).unwrap();
        std::fs::write(root.as_path().join("dir/file"), "approved").unwrap();
        let mut file = open_command_input(root.as_path(), Path::new("dir/file")).unwrap();
        std::fs::rename(root.as_path().join("dir"), root.as_path().join("old")).unwrap();
        std::os::unix::fs::symlink("/etc", root.as_path().join("dir")).unwrap();
        std::fs::remove_file(root.as_path().join("old/file")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", root.as_path().join("old/file")).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "approved");
        assert!(open_command_input(root.as_path(), Path::new("dir/hosts")).is_err());
        assert!(open_command_input(root.as_path(), Path::new("old/file")).is_err());
        std::fs::write(root.as_path().join("one"), "data").unwrap();
        std::fs::hard_link(root.as_path().join("one"), root.as_path().join("two")).unwrap();
        assert!(open_command_input(root.as_path(), Path::new("two")).is_err());
        assert!(open_command_input(root.as_path(), Path::new("old")).is_err());
        nix::unistd::mkfifo(&root.as_path().join("fifo"), Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        assert!(open_command_input(root.as_path(), Path::new("fifo")).is_err());
    }
}
