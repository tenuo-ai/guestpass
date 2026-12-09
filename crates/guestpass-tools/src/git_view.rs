//! A view of the project's `.git` for one run under Seatbelt.
//!
//! The sandbox keeps `.git/config` and `.git/credentials` from a command:
//! the config can hold tokens (`http.*.extraheader` written by CI checkouts,
//! remote URLs with credentials). Linux covers the file with an empty one,
//! which git reads as no settings. Seatbelt can only refuse the read, and
//! git stops at a config it cannot open.
//!
//! So a run on macOS gets its own git folder in a temporary directory:
//! a config holding only settings that carry no secret, bounded copies of
//! supported pseudo-refs, and links to supported metadata in the real `.git`. `GIT_DIR`
//! points git at it. The real `.git` stays read-only to the command, the
//! links resolve to it, and the folder is removed when the run ends.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const COPIED_REFS: &[&str] = &[
    "HEAD",
    "ORIG_HEAD",
    "FETCH_HEAD",
    "MERGE_HEAD",
    "REBASE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "AUTO_MERGE",
    "BISECT_HEAD",
];
const LINKED_ENTRIES: &[&str] = &[
    "objects",
    "refs",
    "logs",
    "index",
    "packed-refs",
    "shallow",
    "info",
    "reftable",
    "MERGE_MSG",
    "MERGE_MODE",
    "SQUASH_MSG",
    "BISECT_LOG",
    "BISECT_NAMES",
    "BISECT_EXPECTED_REV",
    "rebase-merge",
    "rebase-apply",
    "sequencer",
];
const MAX_VIEW_BYTES: usize = 2 * 1024 * 1024;
const PREPARATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Settings a run's git may see: how the repository is stored and which
/// remote branch a local one follows. Not remote URLs, HTTP headers,
/// credential helpers, includes or anything else.
fn kept(key: &str, value: &str) -> bool {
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
    if CORE.contains(&key) {
        return match key {
            "core.repositoryformatversion" => matches!(value, "0" | "1"),
            "core.eol" => matches!(value, "lf" | "crlf" | "native"),
            "core.autocrlf" => matches!(value, "true" | "false" | "input"),
            "core.logallrefupdates" => matches!(value, "true" | "false" | "always"),
            _ => matches!(
                value,
                "true" | "false" | "yes" | "no" | "on" | "off" | "0" | "1"
            ),
        };
    }
    if key == "extensions.objectformat" {
        return matches!(value, "sha1" | "sha256");
    }
    if key == "extensions.refstorage" {
        return matches!(value, "files" | "reftable");
    }
    // `branch.<name>.remote|merge` and `remote.<name>.fetch`: what lets
    // `git status` say how far a branch is from the one it follows.
    let Some((section, rest)) = key.split_once('.') else {
        return false;
    };
    let Some((name, field)) = rest.rsplit_once('.') else {
        return false;
    };
    if !safe_name(name) {
        return false;
    }
    match (section, field) {
        ("branch", "remote") => value == "." || safe_name(value),
        ("branch", "merge") => value.starts_with("refs/") && safe_name(value),
        ("remote", "fetch") => {
            let value = value.strip_prefix('+').unwrap_or(value);
            value.split_once(':').is_some_and(|(src, dst)| {
                [src, dst]
                    .iter()
                    .all(|v| v.starts_with("refs/") && safe_name(&v.replace('*', "x")))
            })
        }
        _ => false,
    }
}

// Deliberately excludes URL/scp syntax and control characters from names
// and tracking values; keys themselves can otherwise carry credentials.
fn safe_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
}

/// Select only direct read-oriented Git invocations. Other commands retain
/// normal repository discovery, including Git processes spawned by builds.
pub(crate) fn repository(bin: &Path, args: &[String], cwd: &Path, root: &Path) -> Option<PathBuf> {
    if bin.file_name()? != "git" {
        return None;
    }
    let mut cwd = cwd.to_path_buf();
    let mut args = args.iter();
    let command = loop {
        let arg = args.next()?;
        match arg.as_str() {
            "-C" => {
                let dir = args.next()?;
                if !dir.is_empty() {
                    cwd = cwd.join(dir);
                }
            }
            "-c" => {
                args.next()?;
            }
            "--no-pager" | "--paginate" | "--no-optional-locks" => {}
            arg if arg.starts_with('-') => return None,
            arg => break arg,
        }
    };
    if ![
        "log",
        "status",
        "show",
        "diff",
        "rev-parse",
        "describe",
        "ls-files",
        "ls-tree",
        "cat-file",
        "rev-list",
        "shortlog",
        "grep",
        "blame",
        "config",
    ]
    .contains(&command)
    {
        return None;
    }
    let mut dir = cwd.canonicalize().ok()?;
    while dir.starts_with(root) {
        if dir.join(".git").symlink_metadata().is_ok() {
            return dir.join(".git").is_dir().then_some(dir);
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

/// One run's git folder; removed when dropped.
#[derive(Debug)]
pub(crate) struct GitView {
    dir: PathBuf,
    handle: std::os::fd::OwnedFd,
}

impl GitView {
    /// The view for `project`, when it has a `.git` folder holding a
    /// config. `git` reads the real config, outside the sandbox and without
    /// following includes; `None` when there is nothing to do or it fails,
    /// and the run goes on as before.
    pub(crate) fn prepare(
        project: &Path,
        git: Option<&Path>,
        root: &Path,
        never: Option<&guestpass_sandbox::NeverShare>,
        hidden: &[crate::host_grant::SecretSource],
    ) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let deadline = std::time::Instant::now() + PREPARATION_TIMEOUT;
        let real = project.join(".git");
        let mut protected: Vec<_> = hidden.iter().map(|source| source.path.clone()).collect();
        // One deadline-bounded scan covers built-in secrets and never-share
        // aliases. Only the ordinary config's validated settings are exempt.
        protected.extend(
            guestpass_sandbox::scan_by_until(
                root,
                &|_, rel| crate::files::is_secret_path(rel) || never.is_some_and(|n| n.covers(rel)),
                Some(deadline),
            )
            .ok()?
            .into_iter()
            .filter(|path| {
                path != &real.join("config")
                    || path
                        .strip_prefix(root)
                        .ok()
                        .is_some_and(|rel| never.is_some_and(|n| n.covers(rel)))
            }),
        );
        let mut identities = Vec::new();
        let mut resolved = Vec::new();
        for path in &protected {
            if std::time::Instant::now() >= deadline {
                return None;
            }
            match path.canonicalize() {
                Ok(path) => {
                    let meta = path.metadata().ok()?;
                    identities.push((meta.dev(), meta.ino()));
                    resolved.push(path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        protected.extend(resolved);
        let protected_input = |file: &std::fs::File| {
            file.metadata()
                .map(|meta| {
                    identities.contains(&(meta.dev(), meta.ino()))
                        || hidden.iter().any(|source| source.matches(&meta))
                })
                .unwrap_or(true)
        };
        let explicitly_hidden = |path: &Path| {
            protected.iter().any(|h| path.starts_with(h))
                || path
                    .strip_prefix(root)
                    .ok()
                    .is_none_or(|rel| never.is_some_and(|n| n.covers(rel)))
        };
        let meta = real.symlink_metadata().ok()?;
        if !meta.is_dir()
            || real
                .strip_prefix(root)
                .ok()
                .is_none_or(crate::files::is_secret_path)
            || explicitly_hidden(&real)
            || !real.join("config").is_file()
        {
            return None;
        }
        let dir = unique_dir()?;
        let handle = nix::fcntl::open(
            &dir,
            nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .ok()?;
        let view = GitView { dir, handle };
        let settings = (!explicitly_hidden(&real.join("config")))
            .then(|| {
                let file = guestpass_sandbox::open_command_input(
                    root,
                    real.join("config").strip_prefix(root).ok()?,
                )
                .ok()?;
                if protected_input(&file) {
                    return None;
                }
                git.and_then(|git| read_settings(git, file, deadline))
            })
            .flatten();
        let hash_len = if settings
            .as_ref()
            .and_then(|s| s.iter().rev().find(|(k, _)| k == "extensions.objectformat"))
            .is_some_and(|(_, v)| v == "sha256")
        {
            32
        } else {
            20
        };
        let config = render(
            &settings.unwrap_or_else(|| vec![("core.repositoryformatversion".into(), "0".into())]),
        );
        let mut remaining = MAX_VIEW_BYTES.checked_sub(config.len())?;
        if std::time::Instant::now() >= deadline {
            return None;
        }
        view.write_file(Path::new("config"), config.as_bytes())?;
        // Never enumerate or copy arbitrary names supplied by a repository.
        for name in COPIED_REFS.iter().chain(LINKED_ENTRIES) {
            if std::time::Instant::now() >= deadline {
                return None;
            }
            let entry = real.join(name);
            let meta = match entry.symlink_metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            let text = *name;
            if explicitly_hidden(&entry)
                || entry
                    .as_path()
                    .strip_prefix(root)
                    .ok()
                    .is_none_or(crate::files::is_secret_path)
            {
                continue;
            }
            // Git reads a `HEAD` that is a link as the name of a ref, so
            // `HEAD`, `ORIG_HEAD` and the like are copied; the rest is linked.
            if COPIED_REFS.contains(&text) {
                if !meta.is_file() {
                    continue;
                }
                let mut source =
                    guestpass_sandbox::open_command_input(root, entry.strip_prefix(root).ok()?)
                        .ok()?;
                if protected_input(&source) {
                    continue;
                }
                use std::io::Read;
                let mut bytes = Vec::new();
                (&mut source)
                    .take((remaining.min(1024 * 1024) + 1) as u64)
                    .read_to_end(&mut bytes)
                    .ok()?;
                if bytes.len() > remaining.min(1024 * 1024) || std::time::Instant::now() >= deadline
                {
                    return None;
                }
                remaining -= bytes.len();
                view.write_file(Path::new(name), &bytes)?;
            } else {
                if text == "index" && meta.is_file() {
                    let index =
                        guestpass_sandbox::open_command_input(root, entry.strip_prefix(root).ok()?)
                            .ok()?;
                    if protected_input(&index) {
                        continue;
                    }
                    if let Some(shared_name) = shared_index(index, hash_len, deadline)? {
                        let shared = real.join(&shared_name);
                        if !explicitly_hidden(&shared)
                            && !crate::files::is_secret_path(shared.strip_prefix(root).ok()?)
                        {
                            let source = guestpass_sandbox::open_command_input(
                                root,
                                shared.strip_prefix(root).ok()?,
                            )
                            .ok()?;
                            if !protected_input(&source) {
                                nix::unistd::symlinkat(
                                    shared.as_path(),
                                    &view.handle,
                                    Path::new(&shared_name),
                                )
                                .ok()?;
                            }
                        }
                    }
                }
                nix::unistd::symlinkat(entry.as_path(), &view.handle, Path::new(name)).ok()?;
            }
        }
        (std::time::Instant::now() < deadline).then_some(view)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }

    /// Never follow or replace a pre-existing destination, even if another
    /// process plants one. All writes stay anchored to the held directory.
    fn write_file(&self, name: &Path, bytes: &[u8]) -> Option<()> {
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::Mode;
        use std::io::Write;
        let fd = openat(
            &self.handle,
            name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .ok()?;
        std::fs::File::from(fd).write_all(bytes).ok()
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
    use std::os::unix::fs::MetadataExt;
    let base = guestpass_sandbox::git_view_root();
    match std::fs::DirBuilder::new().mode(0o700).create(&base) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let meta = base.symlink_metadata().ok()?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return None;
    }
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

/// Find only the shared-index companion named by the index's link extension.
/// Format: https://git-scm.com/docs/gitformat-index (versions 2, 3 and 4).
/// Reads are streamed with bounded path lengths and the preparation deadline.
fn shared_index(
    file: std::fs::File,
    hash_len: usize,
    deadline: std::time::Instant,
) -> Option<Option<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let end = file.metadata().ok()?.len().checked_sub(hash_len as u64)?;
    let mut input = std::io::BufReader::new(file);
    let mut header = [0u8; 12];
    input.read_exact(&mut header).ok()?;
    if &header[..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes(header[4..8].try_into().ok()?);
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = u32::from_be_bytes(header[8..12].try_into().ok()?);
    for _ in 0..count {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        let start = input.stream_position().ok()?;
        input.seek(SeekFrom::Current((40 + hash_len) as i64)).ok()?;
        let mut flags = [0u8; 2];
        input.read_exact(&mut flags).ok()?;
        if u16::from_be_bytes(flags) & 0x4000 != 0 {
            input.seek(SeekFrom::Current(2)).ok()?;
        }
        if version == 4 {
            let mut terminated = false;
            for _ in 0..10 {
                let mut byte = [0u8; 1];
                input.read_exact(&mut byte).ok()?;
                if byte[0] & 0x80 == 0 {
                    terminated = true;
                    break;
                }
            }
            if !terminated {
                return None;
            }
        }
        let mut terminated = false;
        for _ in 0..4096 {
            let mut byte = [0u8; 1];
            input.read_exact(&mut byte).ok()?;
            if byte[0] == 0 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return None;
        }
        if version != 4 {
            let used = input.stream_position().ok()?.checked_sub(start)?;
            input
                .seek(SeekFrom::Current(((8 - used % 8) % 8) as i64))
                .ok()?;
        }
        if input.stream_position().ok()? > end {
            return None;
        }
    }
    while input.stream_position().ok()? < end {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        let mut extension = [0u8; 8];
        input.read_exact(&mut extension).ok()?;
        let size = u32::from_be_bytes(extension[4..].try_into().ok()?) as u64;
        let next = input.stream_position().ok()?.checked_add(size)?;
        if next > end {
            return None;
        }
        if &extension[..4] == b"link" {
            if size < hash_len as u64 {
                return None;
            }
            let mut hash = vec![0; hash_len];
            input.read_exact(&mut hash).ok()?;
            return Some(
                hash.iter()
                    .any(|b| *b != 0)
                    .then(|| format!("sharedindex.{}", data_encoding::HEXLOWER.encode(&hash))),
            );
        }
        input.seek(SeekFrom::Start(next)).ok()?;
    }
    Some(None)
}

/// The real config's kept settings, as git itself reads them: no includes,
/// no global or system files.
fn read_settings(
    git: &Path,
    config: std::fs::File,
    deadline: std::time::Instant,
) -> Option<Vec<(String, String)>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    config.take(1024 * 1024 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 1024 * 1024 {
        return None;
    }
    let text = String::from_utf8(config_output(
        git,
        &bytes,
        deadline
            .saturating_duration_since(std::time::Instant::now())
            .min(std::time::Duration::from_secs(2)),
    )?)
    .ok()?;
    Some(
        text.split('\0')
            .filter_map(|entry| {
                let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
                (!key.is_empty() && kept(key, value)).then(|| (key.to_string(), value.to_string()))
            })
            .collect(),
    )
}

/// Git can repeat long subsection names for every entry. Bound the expanded
/// output as well as the source, and keep both pipes nonblocking so neither
/// a stalled reader nor a stalled writer can escape the preparation deadline.
fn config_output(git: &Path, bytes: &[u8], timeout: std::time::Duration) -> Option<Vec<u8>> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use std::io::{ErrorKind, Read, Write};
    let deadline = std::time::Instant::now() + timeout;
    let mut child = std::process::Command::new(git)
        .args([
            "config",
            "--no-includes",
            "--null",
            "--list",
            "--file",
            "/dev/stdin",
        ])
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let result = (|| {
        let mut input = child.stdin.take();
        let mut output = child.stdout.take()?;
        fcntl(input.as_ref()?, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).ok()?;
        fcntl(&output, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).ok()?;
        let mut sent = 0;
        let mut collected = Vec::new();
        let mut eof = false;
        loop {
            if std::time::Instant::now() >= deadline {
                return None;
            }
            let mut progress = false;
            if let Some(writer) = input.as_mut() {
                match writer.write(&bytes[sent..]) {
                    Ok(n) => {
                        sent += n;
                        progress = n > 0;
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(_) => return None,
                }
                if sent == bytes.len() {
                    input.take();
                }
            }
            let mut buffer = [0; 8192];
            match output.read(&mut buffer) {
                Ok(0) => eof = true,
                Ok(n) => {
                    if collected.len() + n > 2 * 1024 * 1024 {
                        return None;
                    }
                    collected.extend_from_slice(&buffer[..n]);
                    progress = true;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => return None,
            }
            if let Some(status) = child.try_wait().ok()? {
                if !status.success() {
                    return None;
                }
                if eof {
                    return (sent == bytes.len()).then_some(collected);
                }
            }
            if !progress {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    })();
    if result.is_none() {
        let _ = child.kill();
    }
    // Always reap, including overflow, I/O failure, and deadline expiry.
    let _ = child.wait();
    result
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn system_git() -> &'static Path {
        static GIT: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(|| {
            crate::run::resolve_binary("git", Path::new("/"), Some(&"/usr/bin:/bin".to_string()))
                .unwrap()
                .canonical
        });
        GIT.as_path()
    }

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
            let value = match key {
                "core.repositoryformatversion" => "0",
                "extensions.objectformat" => "sha1",
                "branch.main.remote" => "origin",
                "branch.feature/x.merge" => "refs/heads/main",
                "remote.origin.fetch" => "+refs/heads/*:refs/remotes/origin/*",
                _ => "true",
            };
            assert!(kept(key, value), "{key}");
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
            assert!(!kept(key, "secret"), "{key}");
        }
    }

    #[test]
    fn tracking_settings_cannot_smuggle_urls_or_credentials() {
        for (key, value) in [
            ("branch.main.remote", "https://alice:password@host/repo.git"),
            ("branch.main.remote", "alice@host:repo"),
            (
                "remote.https://alice:password@host/repo.git.fetch",
                "+refs/heads/*:refs/remotes/origin/*",
            ),
            ("extensions.worktreeconfig", "true"),
            ("extensions.unknown", "private-value"),
            ("core.ignorecase", "private-value"),
        ] {
            assert!(!kept(key, value), "{key}");
        }
    }

    #[test]
    fn view_excludes_worktree_config_and_protected_sources() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let real = root.join(".git");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("config"), "[core]\nrepositoryformatversion = 1\n[extensions]\nworktreeConfig = true\n[branch \"main\"]\nremote = https://alice:password@host/repo.git\n").unwrap();
        std::fs::write(
            real.join("config.worktree"),
            "[http]\nextraheader = planted-secret\n",
        )
        .unwrap();
        std::fs::write(real.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(real.join(".env.HEAD"), "secret-head").unwrap();
        let git = system_git();
        let view = GitView::prepare(&root, Some(git), &root, None, &[]).unwrap();
        let config = std::fs::read_to_string(view.dir.join("config")).unwrap();
        assert!(
            config.contains("repositoryformatversion = \"1\""),
            "{config}"
        );
        assert!(!config.contains("password") && !config.contains("worktree"));
        assert!(!view.dir.join("config.worktree").exists());
        assert!(!view.dir.join(".env.HEAD").exists());
        assert!(view.dir.join("HEAD").exists());
        let never =
            guestpass_sandbox::NeverShare::parse(".git/HEAD\n.git/config\n", root.join("never"))
                .unwrap();
        let view = GitView::prepare(&root, Some(git), &root, Some(&never), &[]).unwrap();
        assert!(!view.dir.join("HEAD").exists());
        assert!(
            !std::fs::read_to_string(view.dir.join("config"))
                .unwrap()
                .contains("\"1\"")
        );
        let view = GitView::prepare(
            &root,
            Some(git),
            &root,
            None,
            &["HEAD", "config"].map(|name| {
                let path = real.join(name);
                crate::host_grant::SecretSource::capture(
                    path.clone(),
                    std::fs::File::open(path).unwrap(),
                )
                .unwrap()
            }),
        )
        .unwrap();
        assert!(!view.dir.join("HEAD").exists());
        assert!(
            !std::fs::read_to_string(view.dir.join("config"))
                .unwrap()
                .contains("\"1\"")
        );
    }

    #[test]
    fn protected_aliases_and_source_identities_are_not_copied() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let real = root.join(".git");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("config"), "[core]\nrepositoryformatversion = 1\n").unwrap();
        std::fs::write(real.join("HEAD"), "private-head").unwrap();
        std::os::unix::fs::symlink(".git/HEAD", root.join("private-head")).unwrap();
        std::os::unix::fs::symlink(".git/config", root.join("private-config")).unwrap();
        let never = guestpass_sandbox::NeverShare::parse(
            "private-head\nprivate-config\n",
            root.join("never"),
        )
        .unwrap();
        let view = GitView::prepare(&root, Some(system_git()), &root, Some(&never), &[]).unwrap();
        assert!(!view.dir.join("HEAD").exists());
        assert!(
            !std::fs::read_to_string(view.dir.join("config"))
                .unwrap()
                .contains("\"1\"")
        );
        let hidden = ["HEAD", "config"].map(|name| {
            // On a case-sensitive test volume the alternate spelling may
            // not resolve, but the captured source identity still protects it.
            crate::host_grant::SecretSource::capture(
                root.join(".GIT").join(name),
                std::fs::File::open(real.join(name)).unwrap(),
            )
            .unwrap()
        });
        let view = GitView::prepare(&root, Some(system_git()), &root, None, &hidden).unwrap();
        assert!(!view.dir.join("HEAD").exists());
        assert!(
            !std::fs::read_to_string(view.dir.join("config"))
                .unwrap()
                .contains("\"1\"")
        );
    }

    #[test]
    fn direct_git_discovery_follows_cwd_and_c_without_affecting_builds() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("vendor/dep/.git")).unwrap();
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            repository(
                Path::new("/bin/git"),
                &args(&["-C", "vendor", "-C", "dep", "log"]),
                &root,
                &root
            ),
            Some(root.join("vendor/dep"))
        );
        assert_eq!(
            repository(
                Path::new("/bin/git"),
                &args(&["log"]),
                &root.join("vendor/dep"),
                &root
            ),
            Some(root.join("vendor/dep"))
        );
        assert_eq!(
            repository(Path::new("/bin/make"), &args(&[]), &root, &root),
            None
        );
        assert_eq!(
            repository(
                Path::new("/bin/git"),
                &args(&["submodule", "foreach", "git log"]),
                &root,
                &root
            ),
            None
        );
    }

    #[test]
    fn destination_symlinks_never_overwrite_owner_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = unique_dir().unwrap();
        let handle = nix::fcntl::open(
            &dir,
            nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_RDONLY,
            nix::sys::stat::Mode::empty(),
        )
        .unwrap();
        let view = GitView { dir, handle };
        let owner = root.path().join("owner");
        std::fs::write(&owner, "untouched").unwrap();
        for name in ["config", "HEAD"] {
            std::os::unix::fs::symlink(&owner, view.dir.join(name)).unwrap();
            assert!(view.write_file(Path::new(name), b"truncated").is_none());
            assert_eq!(std::fs::read_to_string(&owner).unwrap(), "untouched");
        }
    }

    #[test]
    fn parser_output_expansion_is_bounded() {
        let config = format!(
            "[remote \"{}\"]\n{}",
            "x".repeat(16_384),
            "url = x\n".repeat(1024)
        );
        assert!(config.len() < 1024 * 1024);
        assert!(
            config_output(
                system_git(),
                config.as_bytes(),
                std::time::Duration::from_secs(2)
            )
            .is_none()
        );
    }

    #[test]
    fn parser_deadline_kills_and_reaps_a_stalled_process() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("parser");
        let pidfile = temp.path().join("pid");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nexec /bin/sleep 30\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let started = std::time::Instant::now();
        assert!(
            config_output(
                &script,
                &vec![b'x'; 1024 * 1024],
                std::time::Duration::from_secs(1)
            )
            .is_none()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        let pid: i32 = std::fs::read_to_string(pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // waitpid returns ECHILD only once our child has been reaped.
        assert_eq!(
            nix::sys::wait::waitpid(
                nix::unistd::Pid::from_raw(pid),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG)
            ),
            Err(nix::errno::Errno::ECHILD)
        );
    }

    #[test]
    fn arbitrary_sparse_heads_are_ignored_and_total_copy_bytes_are_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let real = root.join(".git");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("config"), "[core]\nrepositoryformatversion = 0\n").unwrap();
        std::fs::write(real.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        for i in 0..128 {
            std::fs::File::create(real.join(format!("sparse-{i}-HEAD")))
                .unwrap()
                .set_len(16 * 1024 * 1024)
                .unwrap();
        }
        let view = GitView::prepare(&root, Some(system_git()), &root, None, &[]).unwrap();
        assert!(!view.dir.join("sparse-0-HEAD").exists());
        assert_eq!(std::fs::read_dir(&view.dir).unwrap().count(), 2);
        for name in ["HEAD", "ORIG_HEAD"] {
            std::fs::File::create(real.join(name))
                .unwrap()
                .set_len(1024 * 1024)
                .unwrap();
        }
        assert!(GitView::prepare(&root, Some(system_git()), &root, None, &[]).is_none());
        assert!(
            guestpass_sandbox::scan_by_until(&root, &|_, _| false, Some(std::time::Instant::now()))
                .is_err()
        );
    }

    #[test]
    fn malformed_split_index_extensions_are_refused() {
        let parse = |bytes: &[u8], deadline| {
            use std::io::{Seek, Write};
            let mut file = tempfile::tempfile().unwrap();
            file.write_all(bytes).unwrap();
            file.rewind().unwrap();
            shared_index(file, 20, deadline)
        };
        let deadline = std::time::Instant::now() + PREPARATION_TIMEOUT;
        let mut bytes = b"DIRC\0\0\0\x02\0\0\0\0link\0\0\0\x14".to_vec();
        bytes.extend([1; 20]);
        bytes.extend([0; 20]);
        assert_eq!(
            parse(&bytes, deadline),
            Some(Some(format!("sharedindex.{}", "01".repeat(20))))
        );
        assert!(parse(&bytes, std::time::Instant::now()).is_none());
        bytes[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse(&bytes, deadline).is_none());
        assert!(parse(&bytes[..12], deadline).is_none());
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
