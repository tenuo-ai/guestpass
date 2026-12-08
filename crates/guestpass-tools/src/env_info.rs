//! `env_info` (spec §8.7): versions and project facts, never environment
//! variables. Everything is read from files: no program is run.

use crate::{EnvInfo, RunContext};
use std::collections::BTreeMap;

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "Cargo.lock",
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "go.sum",
];

/// The runtimes and package managers whose versions are reported.
const RUNTIMES: &[&str] = &[
    "node", "npm", "pnpm", "yarn", "bun", "deno", "rustc", "cargo", "python3", "go",
];

/// The most that is read of a file that states a version.
const MAX_VERSION_FILE: u64 = 1024 * 1024;
/// The most that is streamed from a rustup channel manifest before giving up.
const MAX_RUSTUP_MANIFEST: u64 = 4 * 1024 * 1024;
/// The most that is read of the project's `package.json`.
const MAX_MANIFEST: u64 = 256 * 1024;

/// The project's `package.json`, if it is a regular file of at most
/// [`MAX_MANIFEST`] bytes. A link is not followed and a pipe is not waited
/// on: the summary then says nothing about the package manager.
fn read_manifest(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_MANIFEST).then_some(bytes)
}

pub(crate) async fn env_info(ctx: &RunContext) -> EnvInfo {
    // Version readers extract fields from many project and installation files.
    // A credential can be an entire structured file, so redacting its complete
    // value cannot protect those fragments. With explicit sources, avoid all
    // filesystem-derived facts, including files outside the project.
    if ctx
        .host_grant
        .as_ref()
        .is_some_and(|grant| !grant.files.is_empty())
    {
        return EnvInfo {
            os: std::env::consts::OS.into(),
            os_version: None,
            arch: std::env::consts::ARCH.into(),
            versions: BTreeMap::new(),
            lockfiles: Vec::new(),
            package_manager: None,
        };
    }

    // No program is run for this: an environment summary is not a grant to
    // run anything. Versions are read from the files of each installation.
    let mut versions = BTreeMap::new();
    for name in RUNTIMES {
        if let Some(version) = installed_version(name, ctx) {
            versions.insert(name.to_string(), version);
        }
    }
    let lockfiles = LOCKFILES
        .iter()
        .filter(|f| ctx.project_root.join(f).is_file())
        .map(|f| f.to_string())
        .collect();
    // Read on a thread for blocking work: a disk can be slow to answer
    // even for a small file, and this runs on a request's thread.
    let manifest = ctx.project_root.join("package.json");
    let package_manager = tokio::task::spawn_blocking(move || read_manifest(&manifest))
        .await
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.get("packageManager")?.as_str().map(String::from));
    // Nothing that contains one of the sharer's credentials.
    let clean = |s: Option<String>| s.filter(|s| !ctx.secrets.in_name(s));
    versions.retain(|_, v| !ctx.secrets.in_name(v));
    let package_manager = clean(package_manager);
    EnvInfo {
        os: std::env::consts::OS.into(),
        os_version: clean(os_version()),
        arch: std::env::consts::ARCH.into(),
        versions,
        lockfiles,
        package_manager,
    }
}

/// The version of the `name` a command would find on the run's `PATH`, as
/// the files of its installation state it. The program is never run. One
/// inside the project is passed over: what the project says about itself
/// is not a fact about the machine. `None` where no file states a version;
/// the runtime may still be installed.
fn installed_version(name: &str, ctx: &RunContext) -> Option<String> {
    let project = ctx.project_root.canonicalize().ok()?;
    let program = ctx
        .env
        .get("PATH")
        .into_iter()
        .flat_map(std::env::split_paths)
        // A command runs in the project, so that is where an entry that is
        // not a full path leads.
        .map(|dir| project.join(dir).join(name))
        // As a shell looks a command up: the first that can be run.
        .filter(|path| is_program(path))
        .filter_map(|path| path.canonicalize().ok())
        .find(|real| !real.starts_with(&project))?;
    let found = from_manifest(name, &program, &project)
        .or_else(|| {
            (name == "node")
                .then(|| from_node_header(&program, &project))
                .flatten()
        })
        .or_else(|| {
            (name == "python3")
                .then(|| from_python_header(&program, &project))
                .flatten()
        })
        .or_else(|| {
            (name == "go")
                .then(|| from_go_version(&program, &project))
                .flatten()
        })
        .or_else(|| {
            matches!(name, "rustc" | "cargo")
                .then(|| from_rustup_manifest(&program, &ctx.home, &project))
                .flatten()
        })
        .or_else(|| from_path(name, &program))?;
    let found = found.trim_start_matches('v');
    // Node prints its version with a `v`; the others do not.
    Some(match name {
        "node" => format!("v{found}"),
        _ => found.to_string(),
    })
}

/// A file that can be run: a regular file with an execute bit.
fn is_program(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// A version as tools write one: digits and dots first, at most 40
/// characters, nothing but letters, digits, dots, hyphens and plus signs.
fn is_version(text: &str) -> bool {
    let text = text.strip_prefix('v').unwrap_or(text);
    let mut parts = text.split('.');
    let numbered = |part: Option<&str>| {
        part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    !text.is_empty()
        && text.len() <= 40
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        && numbered(parts.next())
        && numbered(parts.next())
        && parts.all(|part| !part.is_empty())
}

/// A small file of an installation. One that leads into the project is not
/// read: the project's files are shared only as its owner chose. No more
/// than the limit is read, whatever the file's size says.
fn read_small(path: &std::path::Path, project: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let real = path.canonicalize().ok()?;
    if real.starts_with(project) {
        return None;
    }
    // Opened without waiting, and checked once open: a pipe put where a
    // file is expected would otherwise hold the call until someone wrote
    // to it.
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&real)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_VERSION_FILE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_VERSION_FILE).then_some(bytes)
}

/// npm, pnpm and yarn are packages: the `package.json` above the program
/// names the package and gives its version.
fn from_manifest(
    name: &str,
    program: &std::path::Path,
    project: &std::path::Path,
) -> Option<String> {
    program.ancestors().skip(1).take(4).find_map(|dir| {
        let manifest: serde_json::Value =
            serde_json::from_slice(&read_small(&dir.join("package.json"), project)?).ok()?;
        let version = manifest.get("version")?.as_str()?;
        (manifest.get("name")?.as_str()? == name && is_version(version))
            .then(|| version.to_string())
    })
}

/// Node installs `include/node/node_version.h` beside `bin/node`. The
/// header of a build that is not a release gives the numbers without the
/// rest of the version, so it is passed over.
fn from_node_header(program: &std::path::Path, project: &std::path::Path) -> Option<String> {
    let prefix = program.parent()?.parent()?;
    let header = read_small(&prefix.join("include/node/node_version.h"), project)?;
    let header = String::from_utf8_lossy(&header);
    let number = |key: &str| {
        header.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("#define") && words.next() == Some(key))
                .then(|| words.next()?.parse::<u32>().ok())?
        })
    };
    if number("NODE_VERSION_IS_RELEASE") == Some(0) {
        return None;
    }
    Some(format!(
        "{}.{}.{}",
        number("NODE_MAJOR_VERSION")?,
        number("NODE_MINOR_VERSION")?,
        number("NODE_PATCH_VERSION")?
    ))
}

/// Go installs a `VERSION` file beside `bin/go` (e.g. `go1.25.6`).
fn from_go_version(program: &std::path::Path, project: &std::path::Path) -> Option<String> {
    let prefix = program.parent()?.parent()?;
    let bytes = read_small(&prefix.join("VERSION"), project)?;
    let text = String::from_utf8_lossy(&bytes);
    let first = text.lines().next()?.trim();
    let version = first.strip_prefix("go")?;
    is_version(version).then(|| version.to_string())
}

/// Python installs `include/python3.X/patchlevel.h` beside `bin/python3.X`.
/// Matches the resolved interpreter's minor ABI (e.g. `python3.12` ->
/// `include/python3.12/patchlevel.h`), or accepts a single `python3.*` header
/// directory when the binary name carries no minor version. Returns `None`
/// when multiple headers exist and cannot be matched to `program`.
fn from_python_header(program: &std::path::Path, project: &std::path::Path) -> Option<String> {
    let include = program.parent()?.parent()?.join("include");
    let fname = program.file_name()?.to_str()?;
    let candidates: Vec<std::path::PathBuf> = if fname.starts_with("python3.") {
        vec![include.join(fname), include.join(format!("{fname}m"))]
    } else {
        let dirs: Vec<_> = std::fs::read_dir(&include)
            .ok()?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("python3."))
            .map(|e| e.path())
            .collect();
        if dirs.len() != 1 {
            return None;
        }
        dirs
    };
    for dir in candidates {
        let Some(bytes) = read_small(&dir.join("patchlevel.h"), project) else {
            continue;
        };
        let header = String::from_utf8_lossy(&bytes);
        if let Some(version) = header.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next() == Some("#define") && words.next() == Some("PY_VERSION") {
                Some(words.next()?.trim_matches(['"', '\'']).to_string())
            } else {
                None
            }
        }) && is_version(&version)
        {
            return Some(version);
        }
    }
    None
}

/// Whether `program` (already canonicalized) is a rustup proxy binary: either
/// named `rustup` or `rustup-init` (Homebrew's rustup formula on macOS),
/// hardlinked to a sibling `rustup`/`rustup-init`, or an identical-size/header
/// copy/clone of a sibling `rustup` binary in the same directory (APFS clones).
fn is_rustup_proxy(program: &std::path::Path) -> bool {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    if program
        .file_name()
        .is_some_and(|n| n == "rustup" || n == "rustup-init")
    {
        return true;
    }
    let Some(dir) = program.parent() else {
        return false;
    };
    let Ok(a) = std::fs::metadata(program) else {
        return false;
    };
    for sibling_name in ["rustup", "rustup-init"] {
        let sibling = dir.join(sibling_name);
        let Ok(b) = std::fs::metadata(&sibling) else {
            continue;
        };
        if a.dev() == b.dev() && a.ino() == b.ino() {
            return true;
        }
        if a.is_file() && b.is_file() && a.len() == b.len() && a.len() > 0 {
            let mut buf_a = Vec::new();
            let mut buf_b = Vec::new();
            let read_ok = std::fs::File::open(program)
                .and_then(|f| f.take(4096).read_to_end(&mut buf_a))
                .is_ok()
                && std::fs::File::open(&sibling)
                    .and_then(|f| f.take(4096).read_to_end(&mut buf_b))
                    .is_ok();
            if read_ok && buf_a == buf_b {
                return true;
            }
        }
    }
    false
}

fn is_safe_toolchain_name(tc: &str) -> bool {
    !tc.is_empty() && !tc.contains('/') && !tc.contains('\\') && !tc.contains("..")
}

/// Default rustup host triple for this platform when `default_host_triple` is
/// not set in `~/.rustup/settings.toml`.
fn current_host_triple() -> Option<&'static str> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => Some("x86_64-unknown-linux-gnu"),
        ("aarch64", "linux") => Some("aarch64-unknown-linux-gnu"),
        ("aarch64", "macos") => Some("aarch64-apple-darwin"),
        ("x86_64", "macos") => Some("x86_64-apple-darwin"),
        _ => None,
    }
}

/// Checks one directory for `rust-toolchain` or `rust-toolchain.toml`.
/// Returns `Some(Ok(channel))` if a file was found and parsed, `Some(Err(()))`
/// if an override file exists in `dir` but could not be parsed (so farther
/// ancestors or `default_toolchain` must not be used), or `None` if neither
/// file exists in `dir`.
fn dir_rust_toolchain_channel(dir: &std::path::Path) -> Option<Result<String, ()>> {
    for filename in ["rust-toolchain", "rust-toolchain.toml"] {
        let path = dir.join(filename);
        if path.symlink_metadata().is_err() {
            continue;
        }
        let Some(bytes) = read_manifest(&path) else {
            return Some(Err(()));
        };
        let text = String::from_utf8_lossy(&bytes);
        if let Some(channel) = parse_rust_toolchain_channel(&text) {
            return Some(Ok(channel));
        }
        return Some(Err(()));
    }
    None
}

fn parse_rust_toolchain_channel(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Legacy single-line `rust-toolchain` format (no `=` and no `[section]`).
    if !trimmed.contains('=') && !trimmed.contains('[') {
        let first = trimmed.lines().next()?.trim();
        return is_safe_toolchain_name(first).then(|| first.to_string());
    }
    let table: toml::Table = toml::from_str(trimmed).ok()?;
    let channel = table
        .get("toolchain")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("channel"))
        .and_then(|v| v.as_str())?;
    is_safe_toolchain_name(channel).then(|| channel.to_string())
}

/// Resolves a rustup channel name (such as `stable` or `1.88.0`) to an exact
/// installed directory under `toolchains_dir`, appending `host_triple` when
/// needed. Does not prefix-match dated channels (e.g. `nightly` will not match
/// `nightly-2025-11-07-<host>`).
fn resolve_installed_toolchain(
    toolchains_dir: &std::path::Path,
    channel: &str,
    host_triple: Option<&str>,
) -> Option<String> {
    if !is_safe_toolchain_name(channel) {
        return None;
    }
    if toolchains_dir.join(channel).is_dir() {
        return Some(channel.to_string());
    }
    let host = host_triple.filter(|h| is_safe_toolchain_name(h))?;
    let with_host = format!("{channel}-{host}");
    toolchains_dir
        .join(&with_host)
        .is_dir()
        .then_some(with_host)
}

#[derive(Default)]
struct RustupSettings {
    default_toolchain: Option<String>,
    default_host_triple: Option<String>,
    overrides: std::collections::BTreeMap<std::path::PathBuf, String>,
}

/// Parses `default_toolchain`, `default_host_triple`, and `[overrides]` from
/// `~/.rustup/settings.toml` using TOML parsing so quoted directory keys with
/// `=` or `#` are preserved verbatim.
fn parse_rustup_settings(settings: &str) -> Option<RustupSettings> {
    let table: toml::Table = toml::from_str(settings).ok()?;
    let default_toolchain = table
        .get("default_toolchain")
        .and_then(|v| v.as_str())
        .filter(|s| is_safe_toolchain_name(s))
        .map(String::from);
    let default_host_triple = table
        .get("default_host_triple")
        .and_then(|v| v.as_str())
        .filter(|s| is_safe_toolchain_name(s))
        .map(String::from);
    let mut overrides = std::collections::BTreeMap::new();
    if let Some(map) = table.get("overrides").and_then(|v| v.as_table()) {
        for (dir, val) in map {
            let Some(tc) = val.as_str().filter(|s| is_safe_toolchain_name(s)) else {
                continue;
            };
            if dir.is_empty() {
                continue;
            }
            let raw = std::path::PathBuf::from(dir);
            if let Ok(canon) = raw.canonicalize() {
                overrides.insert(canon, tc.to_string());
            }
            overrides.insert(raw, tc.to_string());
        }
    }
    Some(RustupSettings {
        default_toolchain,
        default_host_triple,
        overrides,
    })
}

/// Rust toolchains installed by rustup record their release version in
/// `lib/rustlib/multirust-channel-manifest.toml` under `[pkg.rust]`.
fn from_rustup_manifest(
    program: &std::path::Path,
    home: &std::path::Path,
    project: &std::path::Path,
) -> Option<String> {
    // Direct toolchain binary (e.g. `~/.rustup/toolchains/<tc>/bin/rustc`).
    if let Some(prefix) = program.parent().and_then(|p| p.parent())
        && let Some(version) = read_rustup_manifest(
            &prefix.join("lib/rustlib/multirust-channel-manifest.toml"),
            project,
        )
    {
        return Some(version);
    }
    // Only consult `~/.rustup/settings.toml` when `program` is actually a
    // rustup proxy (never for Homebrew or distro `rustc`/`cargo` binaries).
    if !is_rustup_proxy(program) {
        return None;
    }
    let rustup_home = home.join(".rustup");
    let toolchains_dir = rustup_home.join("toolchains");
    let settings_path = rustup_home.join("settings.toml");
    let settings = if settings_path.symlink_metadata().is_ok() {
        let bytes = read_small(&settings_path, project)?;
        parse_rustup_settings(&String::from_utf8_lossy(&bytes))?
    } else {
        RustupSettings::default()
    };

    // Walk ancestors once: at each directory, a directory override wins over
    // a toolchain file at that same directory, while a nearer toolchain file
    // beats a farther directory override.
    let mut active_channel = None;
    for dir in project.ancestors() {
        if let Some(override_tc) = settings.overrides.get(dir) {
            active_channel = Some(override_tc.clone());
            break;
        }
        if let Some(found) = dir_rust_toolchain_channel(dir) {
            active_channel = Some(found.ok()?);
            break;
        }
    }
    let active_channel = active_channel.or(settings.default_toolchain)?;
    let host = settings
        .default_host_triple
        .as_deref()
        .or(current_host_triple());
    let tc = resolve_installed_toolchain(&toolchains_dir, &active_channel, host)?;
    read_rustup_manifest(
        &toolchains_dir
            .join(tc)
            .join("lib/rustlib/multirust-channel-manifest.toml"),
        project,
    )
}

/// Streams a rustup channel manifest up to [`MAX_RUSTUP_MANIFEST`] bytes and
/// extracts the version token under `[pkg.rust]`.
fn read_rustup_manifest(path: &std::path::Path, project: &std::path::Path) -> Option<String> {
    use std::io::{BufRead, Read};
    use std::os::unix::fs::OpenOptionsExt;
    let real = path.canonicalize().ok()?;
    if real.starts_with(project) {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&real)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let reader = std::io::BufReader::new(file.take(MAX_RUSTUP_MANIFEST));
    let mut in_pkg_rust = false;
    for line in reader.lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_pkg_rust = trimmed == "[pkg.rust]";
            continue;
        }
        if in_pkg_rust
            && let Some((key, val)) = trimmed.split_once('=')
            && key.trim() == "version"
        {
            let raw = val.trim().trim_matches(['"', '\'']);
            let version = raw.split_whitespace().next()?;
            return is_version(version).then(|| version.to_string());
        }
    }
    None
}

/// Version managers and package managers install each version in a folder
/// named after it, inside one named after the runtime, such as
/// `versions/node/v22.11.0/bin/node`. Any other folder says nothing: a
/// package manager that ships inside Node's is not Node's version.
fn from_path(name: &str, program: &std::path::Path) -> Option<String> {
    let parts: Vec<&str> = program
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .collect();
    parts.windows(2).rev().skip(1).find_map(|pair| {
        (names_runtime(pair[0], name) && is_version(pair[1]) && pair[1].matches('.').count() >= 2)
            .then(|| pair[1].to_string())
    })
}

/// Whether `folder` is where installations of `name` are kept: the name
/// itself, the name with a version (`node@20`), or a name a version
/// manager uses for it.
fn names_runtime(folder: &str, name: &str) -> bool {
    let other: &[&str] = match name {
        "node" => &["nodejs", "node-versions"],
        "rustc" | "cargo" => &["rust"],
        "python3" => &["python", "Python"],
        "go" => &["golang"],
        _ => &[],
    };
    let bases = std::iter::once(name).chain(other.iter().copied());
    let with_version = bases.clone().any(|base| {
        folder
            .strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('@'))
            .is_some_and(|version| {
                !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            })
    });
    folder == name || with_version || other.contains(&folder)
}

fn os_version() -> Option<String> {
    if cfg!(target_os = "macos") {
        // The file `sw_vers` reads.
        let plist = read_small(
            "/System/Library/CoreServices/SystemVersion.plist".as_ref(),
            "/nonexistent".as_ref(),
        )?;
        let plist = String::from_utf8_lossy(&plist);
        let after = plist.split("<key>ProductVersion</key>").nth(1)?;
        let version = after.split("<string>").nth(1)?.split("</string>").next()?;
        is_version(version).then(|| version.to_string())
    } else {
        let release = std::fs::read_to_string("/etc/os-release").ok()?;
        release
            .lines()
            .find_map(|l| l.strip_prefix("PRETTY_NAME="))
            .map(|v| v.trim_matches('"').to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_version_is_digits_and_dots_first_and_short() {
        for good in [
            "22.11.0",
            "v22.11.0",
            "10.9.2",
            "9.0.0-rc.1",
            "1.1.38+build5",
            "4.5",
        ] {
            assert!(is_version(good), "{good}");
        }
        let long = "1.".repeat(30);
        for bad in [
            "",
            "v",
            "latest",
            "22",
            "1..2",
            "1.2.3 beta",
            "1.2.3\n",
            "../1.2",
            &long,
            "1.2.",
            "1.2..3",
            "1.2.3.",
        ] {
            assert!(!is_version(bad), "{bad:?}");
        }
    }

    /// A pipe where a version file is expected is passed over at once.
    #[test]
    fn a_pipe_in_place_of_a_version_file_does_not_hold_the_call() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("package.json");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(read_small(&pipe, Path::new("/nonexistent")));
        });
        let read = answer.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(read, Ok(None));
    }

    /// The project's manifest is read only as a small regular file: a
    /// link, a pipe or an oversized file gives nothing, at once.
    #[test]
    fn the_manifest_is_a_small_regular_file_or_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("ok.json");
        std::fs::write(&ok, r#"{"packageManager":"pnpm@9.0.0"}"#).unwrap();
        assert!(read_manifest(&ok).is_some());

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        assert_eq!(read_manifest(&link), None);

        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MAX_MANIFEST as usize + 1]).unwrap();
        assert_eq!(read_manifest(&big), None);

        let pipe = dir.path().join("pipe.json");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(read_manifest(&pipe));
        });
        let read = answer.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(read, Ok(None));
    }

    #[test]
    fn a_version_folder_in_the_path_is_read() {
        for (name, path, version) in [
            (
                "node",
                "/Users/a/.nvm/versions/node/v22.11.0/bin/node",
                "v22.11.0",
            ),
            (
                "node",
                "/opt/homebrew/Cellar/node/23.9.0/bin/node",
                "23.9.0",
            ),
            (
                "node",
                "/opt/homebrew/Cellar/node@20/20.18.1/bin/node",
                "20.18.1",
            ),
            (
                "node",
                "/Users/a/.asdf/installs/nodejs/20.11.0/bin/node",
                "20.11.0",
            ),
            (
                "node",
                "/Users/a/.fnm/node-versions/v22.11.0/installation/bin/node",
                "v22.11.0",
            ),
            ("deno", "/opt/homebrew/Cellar/deno/2.1.4/bin/deno", "2.1.4"),
            (
                "rustc",
                "/opt/homebrew/Cellar/rust/1.88.0/bin/rustc",
                "1.88.0",
            ),
            (
                "cargo",
                "/opt/homebrew/Cellar/rust/1.88.0/bin/cargo",
                "1.88.0",
            ),
            (
                "python3",
                "/opt/hostedtoolcache/Python/3.12.8/x64/bin/python3",
                "3.12.8",
            ),
            (
                "python3",
                "/opt/homebrew/Cellar/python@3.13/3.13.2/Frameworks/Python.framework/Versions/3.13/bin/python3.13",
                "3.13.2",
            ),
            (
                "go",
                "/opt/homebrew/Cellar/go/1.25.6/libexec/bin/go",
                "1.25.6",
            ),
        ] {
            assert_eq!(
                from_path(name, Path::new(path)).as_deref(),
                Some(version),
                "{path}"
            );
        }
        for (name, path) in [
            ("node", "/usr/bin/node"),
            ("bun", "/Users/a/.bun/bin/bun"),
            ("node", "/srv/10.0/bin/node"),
            ("node", "/opt/node-tools/1.2.3/bin/node"),
            ("npm", "/opt/npm-helper/1.2.3/bin/npm"),
            ("node", "/opt/node@next/1.2.3/bin/node"),
            // A package manager that ships inside Node's folder.
            (
                "pnpm",
                "/opt/homebrew/Cellar/node/23.9.0/lib/node_modules/corepack/dist/pnpm.js",
            ),
            ("yarn", "/opt/homebrew/Cellar/node/23.9.0/bin/yarn"),
        ] {
            assert_eq!(from_path(name, Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn rust_python_and_go_versions_are_read_from_installation_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&project).unwrap();

        // Rust via rustup settings.toml + multirust-channel-manifest.toml
        let cargo_bin = home.join(".cargo/bin");
        std::fs::create_dir_all(&cargo_bin).unwrap();
        let rustup = cargo_bin.join("rustup");
        std::fs::write(&rustup, b"").unwrap();
        let rustup_home = home.join(".rustup");
        let tc_manifest = rustup_home
            .join("toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/multirust-channel-manifest.toml");
        std::fs::create_dir_all(tc_manifest.parent().unwrap()).unwrap();
        std::fs::write(
            rustup_home.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"stable-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();
        std::fs::write(
            &tc_manifest,
            "[pkg.cargo]\nversion = \"0.92.0 (abc)\"\n\n[pkg.rust]\nversion = \"1.91.1 (ed61e7d7e 2025-11-07)\"\n",
        )
        .unwrap();
        assert_eq!(
            from_rustup_manifest(&rustup, &home, &project).as_deref(),
            Some("1.91.1")
        );

        // Python via include/python3.13/patchlevel.h
        let py_prefix = dir.path().join("py");
        std::fs::create_dir_all(py_prefix.join("bin")).unwrap();
        std::fs::create_dir_all(py_prefix.join("include/python3.13")).unwrap();
        let py_bin = py_prefix.join("bin/python3");
        std::fs::write(&py_bin, b"").unwrap();
        std::fs::write(
            py_prefix.join("include/python3.13/patchlevel.h"),
            "#define PY_VERSION \"3.13.7\"\n",
        )
        .unwrap();
        assert_eq!(
            from_python_header(&py_bin, &project).as_deref(),
            Some("3.13.7")
        );

        // Go via VERSION file
        let go_prefix = dir.path().join("goroot");
        std::fs::create_dir_all(go_prefix.join("bin")).unwrap();
        let go_bin = go_prefix.join("bin/go");
        std::fs::write(&go_bin, b"").unwrap();
        std::fs::write(go_prefix.join("VERSION"), "go1.25.6\ntime 2026-01-08\n").unwrap();
        assert_eq!(
            from_go_version(&go_bin, &project).as_deref(),
            Some("1.25.6")
        );
    }

    #[test]
    fn python_header_matches_resolved_abi_and_refuses_ambiguous_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let prefix = dir.path().join("usr");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        std::fs::create_dir_all(prefix.join("include/python3.12")).unwrap();
        std::fs::create_dir_all(prefix.join("include/python3.9")).unwrap();
        std::fs::write(
            prefix.join("include/python3.12/patchlevel.h"),
            "#define PY_VERSION \"3.12.8\"\n",
        )
        .unwrap();
        std::fs::write(
            prefix.join("include/python3.9/patchlevel.h"),
            "#define PY_VERSION \"3.9.20\"\n",
        )
        .unwrap();

        let py312 = prefix.join("bin/python3.12");
        let py3 = prefix.join("bin/python3");
        std::fs::write(&py312, b"").unwrap();
        std::fs::write(&py3, b"").unwrap();

        // Resolved interpreter `python3.12` selects `include/python3.12`, not `python3.9`.
        assert_eq!(
            from_python_header(&py312, &project).as_deref(),
            Some("3.12.8")
        );
        // Unversioned `python3` beside multiple header dirs refuses to guess.
        assert_eq!(from_python_header(&py3, &project), None);
    }

    #[test]
    fn rustup_settings_apply_only_to_rustup_proxies_and_respect_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        let rustup_home = home.join(".rustup");
        let cargo_bin = home.join(".cargo/bin");
        let brew_bin = dir.path().join("Cellar/rust/1.88.0/bin");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&cargo_bin).unwrap();
        std::fs::create_dir_all(&brew_bin).unwrap();

        let rustup = cargo_bin.join("rustup");
        let hardlinked_cargo = cargo_bin.join("cargo");
        let brew_rustc = brew_bin.join("rustc");
        std::fs::write(&rustup, b"proxy").unwrap();
        std::fs::hard_link(&rustup, &hardlinked_cargo).unwrap();
        std::fs::write(&brew_rustc, b"brew").unwrap();

        for (tc, ver) in [
            ("stable-x86_64-unknown-linux-gnu", "1.91.1"),
            ("1.88.0-x86_64-unknown-linux-gnu", "1.88.0"),
            (
                "nightly-2025-11-07-x86_64-unknown-linux-gnu",
                "1.93.0-nightly",
            ),
        ] {
            let manifest = rustup_home
                .join("toolchains")
                .join(tc)
                .join("lib/rustlib/multirust-channel-manifest.toml");
            std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
            std::fs::write(
                &manifest,
                format!("[pkg.rust]\nversion = \"{ver} (abc)\"\n"),
            )
            .unwrap();
        }
        std::fs::write(
            rustup_home.join("settings.toml"),
            "version = \"12\"\ndefault_host_triple = \"x86_64-unknown-linux-gnu\"\ndefault_toolchain = \"stable-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();

        // Non-rustup Homebrew rustc ignores ~/.rustup/settings.toml so from_path wins.
        assert_eq!(from_rustup_manifest(&brew_rustc, &home, &project), None);
        // Hardlinked cargo proxy uses rustup settings.
        assert_eq!(
            from_rustup_manifest(&hardlinked_cargo, &home, &project).as_deref(),
            Some("1.91.1")
        );
        // Homebrew `rustup-init` binary and APFS-cloned sibling proxies are also recognized.
        let brew_rustup_init = dir
            .path()
            .join("homebrew/Cellar/rustup/1.28.2/bin/rustup-init");
        std::fs::create_dir_all(brew_rustup_init.parent().unwrap()).unwrap();
        std::fs::write(&brew_rustup_init, b"rustup-proxy-binary").unwrap();
        assert_eq!(
            from_rustup_manifest(&brew_rustup_init, &home, &project).as_deref(),
            Some("1.91.1")
        );
        let cloned_rustc = home.join(".cargo/bin/rustc");
        std::fs::write(&cloned_rustc, std::fs::read(&rustup).unwrap()).unwrap();
        assert_eq!(
            from_rustup_manifest(&cloned_rustc, &home, &project).as_deref(),
            Some("1.91.1")
        );
        // An unrelated binary of the same length beside `rustup` is not mistaken for a proxy.
        let unrelated = home.join(".cargo/bin/not-rustup");
        let rustup_len = std::fs::read(&rustup).unwrap().len();
        std::fs::write(&unrelated, vec![b'x'; rustup_len]).unwrap();
        assert_eq!(from_rustup_manifest(&unrelated, &home, &project), None);

        // Project `rust-toolchain.toml` overrides default_toolchain via exact `<channel>-<host>`.
        std::fs::write(
            project.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.88.0\"\n",
        )
        .unwrap();
        assert_eq!(
            from_rustup_manifest(&rustup, &home, &project).as_deref(),
            Some("1.88.0")
        );

        // Undated `nightly` must not match dated `nightly-2025-11-07-<host>`.
        std::fs::write(
            project.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"nightly\"\n",
        )
        .unwrap();
        assert_eq!(from_rustup_manifest(&rustup, &home, &project), None);

        // Exact dated `nightly-2025-11-07` matches `nightly-2025-11-07-<host>`.
        std::fs::write(
            project.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"nightly-2025-11-07\"\n",
        )
        .unwrap();
        assert_eq!(
            from_rustup_manifest(&rustup, &home, &project).as_deref(),
            Some("1.93.0-nightly")
        );

        // Proximity rule: a nearer `rust-toolchain.toml` beats an ancestor directory override,
        // while an override at the same directory (including paths with `=` and `#`) wins.
        let special = dir.path().join("work/project=demo#1");
        let nested = special.join("app");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            nested.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.88.0\"\n",
        )
        .unwrap();
        let canon_special = special.canonicalize().unwrap();
        let canon_nested = nested.canonicalize().unwrap();
        std::fs::write(
            rustup_home.join("settings.toml"),
            format!(
                "version = \"12\"\ndefault_host_triple = \"x86_64-unknown-linux-gnu\"\ndefault_toolchain = \"stable-x86_64-unknown-linux-gnu\"\n\n[overrides]\n\"{}\" = \"nightly-2025-11-07-x86_64-unknown-linux-gnu\"\n",
                canon_special.display()
            ),
        )
        .unwrap();
        // Override matches the `=`/`#` directory itself.
        assert_eq!(
            from_rustup_manifest(&rustup, &home, &canon_special).as_deref(),
            Some("1.93.0-nightly")
        );
        // Nearer `rust-toolchain.toml` in `nested` beats the ancestor override on `special`.
        assert_eq!(
            from_rustup_manifest(&rustup, &home, &canon_nested).as_deref(),
            Some("1.88.0")
        );
        // Same-directory override on `nested` beats `nested/rust-toolchain.toml`.
        std::fs::write(
            rustup_home.join("settings.toml"),
            format!(
                "version = \"12\"\ndefault_host_triple = \"x86_64-unknown-linux-gnu\"\ndefault_toolchain = \"stable-x86_64-unknown-linux-gnu\"\n\n[overrides]\n\"{}\" = \"nightly-2025-11-07-x86_64-unknown-linux-gnu\"\n",
                canon_nested.display()
            ),
        )
        .unwrap();
        assert_eq!(
            from_rustup_manifest(&rustup, &home, &canon_nested).as_deref(),
            Some("1.93.0-nightly")
        );
    }
}
