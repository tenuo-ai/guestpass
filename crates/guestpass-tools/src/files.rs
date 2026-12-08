//! `read_file`, `stat` and `list_dir` (spec §8.7, §9.1). Paths are
//! project-relative and resolved through `path_jail`; secret names are
//! refused here as well as removed from manifests by the ceiling.

use crate::{EntryKind, ListEntry, RunContext, StatInfo, ToolError, ToolOutput};
use guestpass_manifest::FileId;
use guestpass_sandbox::{GIT_SECRETS, is_secret_name};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Largest read, whatever the item says (§8.5).
pub const MAX_READ_BYTES: u64 = 256 * 1024;

/// Largest file a sharing session offers. Its text is read a part at a
/// time ([`read_part`]), and all of it is redacted on each call, so the
/// size is kept to what that takes well under a second. A file that
/// grows past it afterwards can no longer be read.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Most entries one `list_dir` returns.
pub const MAX_LIST_ENTRIES: usize = 5_000;

/// Deepest `list_dir` (§8.3).
pub const MAX_LIST_DEPTH: u8 = 3;

/// Whether a project-relative path is on the always-deny list (§8.5).
/// Names are also checked case-folded, whatever the file system, as a
/// backstop to reading them back as listed ([`spelled`]): one that folds
/// case opens `.env` for `.ENV`.
pub fn is_secret_path(rel: &Path) -> bool {
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.iter().any(|p| is_secret_component(p))
        || parts
            .windows(2)
            .any(|w| is_git_dir(&w[0]) && is_git_secret(&w[1]))
}

/// Whether `file` is one of the project's secret files, reached by
/// another name: a hard link. What is secret is what [`is_secret_path`]
/// says of each path, Git's files included. A project that cannot be
/// searched counts as yes.
pub fn is_secret_file(project: &Path, file: &std::fs::Metadata) -> bool {
    guestpass_sandbox::is_secret_file(project, file, &|_, rel| is_secret_path(rel))
}

fn is_secret_component(name: &str) -> bool {
    is_secret_name(name) || is_secret_name(&folded(name))
}

fn is_git_dir(name: &str) -> bool {
    folded(name) == ".git"
}

fn is_git_secret(name: &str) -> bool {
    GIT_SECRETS.contains(&folded(name).as_str())
}

/// `name` as a case-insensitive file system may compare it: lowercased,
/// with the long s, sharp s and Latin ligatures in ASCII (the Kelvin sign
/// already lowercases to `k`).
use guestpass_sandbox::folded;

/// `rel` as the disk spells it, relative to `root` (canonical): its parent
/// resolved through symlinks, and every name as its directory lists it,
/// the last one not followed. On a case- or normalization-insensitive file
/// system `.ENV` is `.env`. `None` when nothing is there or it is outside
/// `root`.
pub fn on_disk(root: &Path, rel: &Path) -> Option<PathBuf> {
    let parent = spelled(root, &root.join(rel.parent()?).canonicalize().ok()?)?;
    let name = listed_name(&root.join(&parent), rel.file_name()?)?;
    Some(parent.join(name))
}

/// `path` (canonical) relative to `root`, each name as its directory lists
/// it. Linux's `realpath` keeps the spelling it was given, so on a file
/// system that folds case (a bind mount from macOS, WSL's `/mnt/c`, ext4
/// casefold) `.GIT/config` would stay `.GIT/config`. `None` when it is
/// outside `root` or a name cannot be read back.
pub fn spelled(root: &Path, path: &Path) -> Option<PathBuf> {
    let mut dir = root.to_path_buf();
    for name in path.strip_prefix(root).ok()? {
        let listed = listed_name(&dir, name)?;
        dir.push(listed);
    }
    Some(dir.strip_prefix(root).ok()?.to_path_buf())
}

/// The name `dir` lists for its entry `name`. `None` when there is none,
/// or when hard links give it several names and none is `name` exactly.
fn listed_name(dir: &Path, name: &OsStr) -> Option<OsString> {
    let entry = dir.join(name).symlink_metadata().ok()?;
    // Usually listed as asked: stop there, without reading the rest.
    let mut listed = Vec::new();
    for l in std::fs::read_dir(dir).ok()?.flatten() {
        if l.file_name() == name {
            return Some(name.to_owned());
        }
        listed.push(l);
    }
    // lstat's inode, not the directory's: FUSE and virtiofs mounts can
    // report a different one in `readdir`.
    let same: Vec<OsString> = listed
        .iter()
        .filter(|l| {
            l.metadata()
                .is_ok_and(|m| (m.dev(), m.ino()) == (entry.dev(), entry.ino()))
        })
        .map(|l| l.file_name())
        .collect();
    match <[OsString; 1]>::try_from(same) {
        Ok([one]) => Some(one),
        Err(_) => None,
    }
}

/// Rejects absolute paths and `..` before anything touches the disk.
fn relative(path: &str) -> Result<&Path, ToolError> {
    let rel = Path::new(path);
    if rel
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(ToolError::OutsideProject(path.into()));
    }
    if is_secret_path(rel) {
        return Err(ToolError::Secret(path.into()));
    }
    Ok(rel)
}

pub(crate) fn resolve(ctx: &RunContext, path: &str) -> Result<PathBuf, ToolError> {
    let rel = relative(path)?;
    if rel.as_os_str().is_empty() || rel == Path::new(".") {
        return Ok(ctx.project_root.clone());
    }
    let outside = || ToolError::OutsideProject(path.into());
    let jail = path_jail::Jail::new(&ctx.project_root).map_err(|_| outside())?;
    let full = jail.join(rel).map_err(|_| outside())?;
    // The deny list holds for the path the disk resolves too, spelled as
    // listed: `.ENV` opens `.env` on a case-insensitive file system, and a
    // symlink can lead into `.vercel`.
    let real = match full.symlink_metadata() {
        Ok(_) => spelled(jail.root(), &full),
        // Nothing there to open.
        Err(_) => full.strip_prefix(jail.root()).ok().map(Path::to_path_buf),
    };
    match real {
        Some(real) if is_secret_path(&real) => Err(ToolError::Secret(path.into())),
        // The never-share list holds for the path given and where it leads.
        Some(real) if never_covers(ctx, rel) || never_covers(ctx, &real) => {
            Err(ToolError::NeverShared(path.into()))
        }
        Some(real) => Ok(jail.root().join(real)),
        None => Err(ToolError::Secret(path.into())),
    }
}

/// A file the sharer names to offer for reading, relative to the project.
/// `path` is theirs, so it may be absolute or pass through `..` and links,
/// as long as it leads to something in the project. What comes back is
/// checked as [`read`] checks it on every call.
pub fn offered(ctx: &RunContext, path: &str) -> Result<String, ToolError> {
    let outside = || ToolError::OutsideProject(path.into());
    let jail = path_jail::Jail::new(&ctx.project_root).map_err(|_| outside())?;
    let relative = jail
        .relative(ctx.project_root.join(path))
        .map_err(|error| match error {
            path_jail::JailError::Io(error) => ToolError::Io(error),
            path_jail::JailError::BrokenSymlink(_) => ToolError::NotFound(path.into()),
            _ => outside(),
        })?;
    // Kept exactly, or not offered: a name rewritten to fit could be
    // another file's name.
    let relative = relative
        .to_str()
        .filter(|text| !text.contains('\\'))
        .ok_or_else(|| {
            ToolError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "its path holds a backslash or text that is not UTF-8, which guestpass does not offer",
            ))
        })?
        .to_string();
    resolve(ctx, &relative).map_err(|error| match error {
        ToolError::Secret(_) => ToolError::Secret(path.into()),
        ToolError::NeverShared(_) => ToolError::NeverShared(path.into()),
        other => other,
    })?;
    Ok(relative)
}

fn never_covers(ctx: &RunContext, rel: &Path) -> bool {
    ctx.never.as_ref().is_some_and(|never| never.covers(rel))
        || ctx.host_grant.as_ref().is_some_and(|grant| {
            let full = ctx.project_root.join(rel);
            grant.files.iter().any(|source| {
                if full == *source {
                    return true;
                }
                match (full.metadata(), source.metadata()) {
                    (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
                    _ => false,
                }
            })
        })
}

/// Opens an offered file after the checks every read makes, and reads up
/// to `cap` bytes of it: its text (`None` for a binary file), its size on
/// disk, and whether the cap cut the text short.
fn contents(
    ctx: &RunContext,
    path: &str,
    file_id: FileId,
    cap: u64,
) -> Result<(Option<String>, u64, bool), ToolError> {
    let full = resolve(ctx, path)?;
    // The item was bound to a canonical path; a symlink there now means
    // the path refers to something else.
    if ctx
        .project_root
        .join(path)
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(ToolError::Changed(path.into()));
    }
    let file = std::fs::File::open(&full).map_err(|_| ToolError::NotFound(path.into()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ToolError::NotAFile(path.into()));
    }
    // Device and inode identify the file. A file deleted and recreated can
    // get the same inode back; that case is not distinguishable here.
    if (FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }) != file_id
    {
        return Err(ToolError::Changed(path.into()));
    }
    // On every read, not only when the item was approved: a secret file
    // may since have been made another name for this one.
    if meta.nlink() > 1 && is_secret_file(&ctx.project_root, &meta) {
        return Err(ToolError::Secret(path.into()));
    }
    let mut buf = Vec::new();
    file.take(cap + 1).read_to_end(&mut buf)?;
    let truncated = buf.len() as u64 > cap;
    buf.truncate(usize::try_from(cap).unwrap_or(usize::MAX));
    // The cap may split a character; that is text cut short, not binary.
    if truncated
        && let Err(e) = std::str::from_utf8(&buf)
        && e.error_len().is_none()
    {
        buf.truncate(e.valid_up_to());
    }
    // Binary files are described, not sent.
    Ok((String::from_utf8(buf).ok(), meta.len(), truncated))
}

pub(crate) fn read(
    ctx: &RunContext,
    path: &str,
    max_bytes: u64,
    file_id: FileId,
) -> Result<ToolOutput, ToolError> {
    let (text, size, mut truncated) = contents(ctx, path, file_id, max_bytes.min(MAX_READ_BYTES))?;
    let (text, redactions) = match text {
        Some(s) => {
            let r = crate::sendable(&s, ctx, truncated, (crate::MAX_READ_CHARS, 0));
            truncated |= r.cut;
            (Some(r.text), r.count)
        }
        None => (None, 0),
    };
    Ok(ToolOutput::Read {
        text,
        size,
        truncated,
        redactions,
    })
}

/// Where a part of a file's text lies in the whole, counted in the text
/// as it is sent: after redaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ReadPart {
    /// The character the part starts at, from 0.
    pub offset: u64,
    /// Where the next part starts. `None` when this one reaches the end.
    pub next_offset: Option<u64>,
    /// Characters in the whole text.
    pub chars: u64,
    /// The line the part starts in, from 1.
    pub line: u64,
    /// Lines in the whole text.
    pub lines: u64,
}

/// Reads one part of an offered file: at most [`crate::MAX_READ_CHARS`]
/// characters from `offset`, or from that many before the end when it is
/// negative. Secrets are taken out of the whole text before a part is cut
/// from it, so none is split between two parts.
pub(crate) fn read_part(
    ctx: &RunContext,
    path: &str,
    max_bytes: u64,
    file_id: FileId,
    offset: i64,
) -> Result<(ToolOutput, ReadPart), ToolError> {
    let (text, size, cut) = contents(ctx, path, file_id, max_bytes.min(MAX_FILE_BYTES))?;
    // A file that has outgrown its limit is refused, not read as far as
    // the limit: a secret cut off there would not be seen for what it is,
    // and any part of the text can be asked for.
    if cut {
        return Err(ToolError::TooLarge(path.into()));
    }
    let Some(text) = text else {
        let none = ReadPart {
            offset: 0,
            next_offset: None,
            chars: 0,
            line: 1,
            lines: 0,
        };
        return Ok((
            ToolOutput::Read {
                text: None,
                size,
                truncated: false,
                redactions: 0,
            },
            none,
        ));
    };
    let (known, marks) = ctx.secrets.scrub_marked(&text, false);
    let whole = crate::redact::redact_marked(&known.text, marks);
    let (range, part) = part_of(&whole.text, offset, crate::MAX_READ_CHARS);
    let sent = &whole.text[range.clone()];
    let within = whole
        .marks
        .iter()
        .filter(|&&at| at >= range.start && at + crate::redact::REDACTED.len() <= range.end)
        .count();
    Ok((
        ToolOutput::Read {
            text: Some(sent.to_string()),
            size,
            truncated: part.next_offset.is_some(),
            // What was taken out of this part, not of the whole file. A
            // mark the file held as words of its own is not counted.
            redactions: u32::try_from(within).unwrap_or(u32::MAX),
        },
        part,
    ))
}

/// The part of `text` that starts `offset` characters in, or that many
/// from the end when negative, and holds at most `most` characters. A
/// part that is not the last ends with a whole line when it holds one,
/// and a part counted from the end starts with one.
fn part_of(text: &str, offset: i64, most: usize) -> (std::ops::Range<usize>, ReadPart) {
    let count = |s: &str| u64::try_from(s.chars().count()).unwrap_or(u64::MAX);
    let byte_at = |s: &str, n: u64| {
        usize::try_from(n)
            .ok()
            .and_then(|n| s.char_indices().nth(n))
            .map_or(s.len(), |(at, _)| at)
    };
    let chars = count(text);
    let mut start = match u64::try_from(offset) {
        Ok(from_start) => from_start.min(chars),
        Err(_) => chars.saturating_sub(offset.unsigned_abs()),
    };
    let mut from = byte_at(text, start);
    if offset < 0
        && from > 0
        && !text[..from].ends_with('\n')
        && let Some(line_end) = text[from..].find('\n')
        && from + line_end + 1 < text.len()
    {
        start += count(&text[from..=from + line_end]);
        from += line_end + 1;
    }
    let rest = &text[from..];
    let mut to = byte_at(rest, u64::try_from(most).unwrap_or(u64::MAX));
    if to < rest.len() {
        if let Some(line_end) = rest[..to].rfind('\n') {
            to = line_end + 1;
        } else {
            // One long line. Where it is cut must not fall inside the mark
            // a redaction left, or neither part would show it whole.
            let mark = crate::redact::REDACTED;
            let mut reach = (to + mark.len() - 1).min(rest.len());
            while !rest.is_char_boundary(reach) {
                reach -= 1;
            }
            if let Some(at) = rest[..reach].rfind(mark)
                && at > 0
                && at < to
                && to < at + mark.len()
            {
                to = at;
            }
        }
    }
    let sent = &rest[..to];
    let end = start + count(sent);
    let lines = |s: &str| u64::try_from(s.lines().count()).unwrap_or(u64::MAX);
    let part = ReadPart {
        offset: start,
        next_offset: (end < chars).then_some(end),
        chars,
        line: 1 + u64::try_from(text[..from].matches('\n').count()).unwrap_or(u64::MAX),
        lines: lines(text),
    };
    (from..from + to, part)
}

fn kind(file_type: std::fs::FileType) -> EntryKind {
    if file_type.is_symlink() {
        EntryKind::Symlink
    } else if file_type.is_dir() {
        EntryKind::Dir
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

/// Shows the home directory as `~`.
fn display_target(target: &Path, home: &Path) -> String {
    match target.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => target.display().to_string(),
    }
}

pub(crate) fn stat(ctx: &RunContext, path: &str) -> Result<ToolOutput, ToolError> {
    let rel = relative(path)?;
    // Resolve the parent through the jail, but not the entry itself, so a
    // symlink is reported rather than followed.
    let (parent, name) = match (rel.parent(), rel.file_name()) {
        (Some(parent), Some(name)) => (parent, name),
        _ => return Err(ToolError::NotFound(path.into())),
    };
    let parent = resolve(ctx, &parent.to_string_lossy())?;
    let full = parent.join(name);
    let meta = full
        .symlink_metadata()
        .map_err(|_| ToolError::NotFound(path.into()))?;
    // And for the entry's own name, which `.ENV` may not spell.
    match on_disk(&ctx.project_root.canonicalize()?, rel) {
        Some(real) if is_secret_path(&real) => return Err(ToolError::Secret(path.into())),
        Some(real) if never_covers(ctx, rel) || never_covers(ctx, &real) => {
            return Err(ToolError::NeverShared(path.into()));
        }
        Some(_) => {}
        None => return Err(ToolError::NotFound(path.into())),
    }
    let (target, target_in_project) = if meta.file_type().is_symlink() {
        let target = std::fs::read_link(&full)?;
        let inside = full
            .canonicalize()
            .ok()
            .map(|real| real.starts_with(&ctx.project_root));
        // A target naming one of the sharer's credentials is withheld.
        let shown = display_target(&target, &ctx.home);
        match ctx.secrets.in_name(&shown) {
            true => (None, inside),
            false => (Some(shown), inside),
        }
    } else {
        (None, None)
    };
    Ok(ToolOutput::Stat(StatInfo {
        kind: kind(meta.file_type()),
        size: meta.len(),
        target,
        target_in_project,
    }))
}

/// Subdirectories inside `.git/` that hold internal VCS plumbing rather than
/// useful project entries when listing a parent directory.
const GIT_SKIP_SUBDIRS: &[&str] = &[
    "hooks",
    "info",
    "logs",
    "modules",
    "objects",
    "refs",
    "worktrees",
];

/// Heavy dependency or build output directories listed as entries without
/// recursing into their contents during a parent `list_dir` walk.
const LIST_SKIP_SUBDIRS: &[&str] = &["node_modules", "target", ".venv", "__pycache__"];

fn skip_list_descent(name: &str, in_git: bool) -> bool {
    let lower = folded(name);
    if in_git {
        GIT_SKIP_SUBDIRS.contains(&lower.as_str())
    } else {
        LIST_SKIP_SUBDIRS.contains(&lower.as_str())
    }
}

pub(crate) fn list(ctx: &RunContext, path: &str, depth: u8) -> Result<ToolOutput, ToolError> {
    let root = resolve(ctx, path)?;
    if !root.is_dir() {
        return Err(ToolError::NotADirectory(path.into()));
    }
    let depth = depth.clamp(1, MAX_LIST_DEPTH);
    // Where the listed folder is in the project, for the never-share list.
    let base = root
        .strip_prefix(&ctx.project_root)
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let mut entries = Vec::new();
    let mut hidden = 0u32;
    let mut truncated = false;
    // (directory, its path relative to the listed root, its level)
    let mut stack = vec![(root.clone(), PathBuf::new(), 1u8)];
    'walk: while let Some((dir, rel_dir, level)) = stack.pop() {
        let mut children: Vec<_> = std::fs::read_dir(&dir)?.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let name = child.file_name().to_string_lossy().into_owned();
            let in_git = match rel_dir.file_name() {
                Some(n) => is_git_dir(&n.to_string_lossy()),
                None => root
                    .file_name()
                    .is_some_and(|n| is_git_dir(&n.to_string_lossy())),
            };
            if is_secret_component(&name)
                || (in_git && is_git_secret(&name))
                || ctx.secrets.in_name(&name)
                || never_covers(ctx, &base.join(&rel_dir).join(&name))
            {
                hidden += 1;
                continue;
            }
            if entries.len() >= MAX_LIST_ENTRIES {
                truncated = true;
                break 'walk;
            }
            let file_type = child.file_type()?;
            let rel = rel_dir.join(&name);
            entries.push(ListEntry {
                path: rel.to_string_lossy().into_owned(),
                kind: kind(file_type),
            });
            // Directory symlinks and noisy VCS/build directories are listed, not entered.
            if file_type.is_dir() && level < depth && !skip_list_descent(&name, in_git) {
                stack.push((child.path(), rel, level + 1));
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ToolOutput::List {
        entries,
        hidden,
        truncated,
    })
}
