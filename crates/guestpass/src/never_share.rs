//! The sharer's own never-share list (spec §8.5): paths they never share
//! with any repository, in `~/.config/guestpass/never-share`. It narrows
//! every share before anything is granted: items it covers start removed
//! and cannot be restored on the share screen, and the bot's requests for
//! them are refused without asking. The sandbox hides what it covers from
//! commands, and listings leave it out. The patterns and their matching
//! are `guestpass_sandbox::NeverShare`'s.

use anyhow::Context;
use guestpass_manifest::Target;
pub use guestpass_sandbox::NeverShare;
use std::path::{Path, PathBuf};

/// Where the list is: `$XDG_CONFIG_HOME/guestpass/never-share`, or under
/// `~/.config`.
pub fn location(home: &Path) -> PathBuf {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    config.join("guestpass").join("never-share")
}

/// The list, if the sharer has one with at least one pattern. A pattern
/// that cannot be read stops guestpass: a rule meant to keep something out
/// must not be skipped.
pub fn load(home: &Path) -> anyhow::Result<Option<NeverShare>> {
    read(home).map(|(list, _)| list)
}

/// The list and its patterns as written, from one read of the file, so
/// what is shown is what is applied.
pub fn read(home: &Path) -> anyhow::Result<(Option<NeverShare>, Vec<String>)> {
    let file = location(home);
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, Vec::new())),
        Err(e) => {
            return Err(e).with_context(|| format!("cannot read {}", file.display()));
        }
    };
    let list = NeverShare::parse(&text, file.clone())
        .map_err(|e| anyhow::anyhow!("in your never-share list {}: {e}", file.display()))?;
    Ok(((!list.is_empty()).then_some(list), patterns(&text)))
}

/// The patterns in a list's text, as written: comments and blank lines
/// left out.
pub fn patterns(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect()
}

/// The pattern that covers exactly `path`, a path relative to a project:
/// anchored at the project's root, with what a pattern would read as a
/// wildcard taken literally. Spaces that end a name would be trimmed off
/// the line, so each is written as a class of its own.
pub fn pattern_for(path: &str) -> String {
    let path = path.trim_matches('/');
    let kept = path.trim_end().len();
    let mut out = String::from("/");
    for (at, c) in path.char_indices() {
        if at >= kept {
            out.extend(['[', c, ']']);
            continue;
        }
        if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Adds one pattern to the list in `file`, creating it if need be, and
/// returns the list as it then is. The whole list is checked with the new
/// pattern before anything is written, and written in one step, so a
/// pattern that cannot be used leaves the file as it was.
pub fn add(file: &Path, pattern: &str) -> anyhow::Result<(NeverShare, Vec<String>)> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let pattern = pattern.trim();
    // One line of text a person can read back: no line breaks of any
    // kind, and nothing a terminal or an editor would act on.
    anyhow::ensure!(
        !pattern.is_empty()
            && pattern.chars().count() <= 300
            && !pattern
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "a pattern is one line of text, at most 300 characters"
    );
    anyhow::ensure!(
        !pattern.starts_with('#'),
        "a line starting with # is a comment, not a pattern"
    );
    anyhow::ensure!(
        !pattern.starts_with('!'),
        "the list has no exceptions: a pattern only adds to what is never shared"
    );
    // The pattern alone first, so what is wrong with it is said without a
    // line number the sharer never typed.
    NeverShare::parse(pattern, file.to_path_buf())
        .map_err(|e| anyhow::anyhow!("{}", e.trim_start_matches("line 1: ")))?;
    // A list kept elsewhere and linked here stays where it is kept. A link
    // to a file that is not there yet is left for the sharer to settle:
    // writing here would replace the link with a file.
    let linked = std::fs::canonicalize(file).ok();
    anyhow::ensure!(
        linked.is_some() || !file.is_symlink(),
        "{} is a link to a file that does not exist. Create that file, or remove the link, \
         then add the pattern again.",
        file.display()
    );
    let file = linked.as_deref().unwrap_or(file);
    let before = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", file.display())),
    };
    if patterns(&before).iter().any(|p| p == pattern) {
        let list = NeverShare::parse(&before, file.to_path_buf()).map_err(anyhow::Error::msg)?;
        return Ok((list, patterns(&before)));
    }
    let mut text = before;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(pattern);
    text.push('\n');
    let list = NeverShare::parse(&text, file.to_path_buf()).map_err(anyhow::Error::msg)?;
    let folder = file
        .parent()
        .ok_or_else(|| anyhow::anyhow!("the never-share list has no folder"))?;
    std::fs::create_dir_all(folder)
        .with_context(|| format!("cannot create {}", folder.display()))?;
    let staged = folder.join(format!(".never-share.{}", std::process::id()));
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staged)
        .with_context(|| format!("cannot write in {}", folder.display()))?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    std::fs::rename(&staged, file).with_context(|| format!("cannot write {}", file.display()))?;
    Ok((list, patterns(&text)))
}

/// Whether an item reads, lists or looks up a covered path. Commands and
/// the environment are not paths: the sandbox hides covered paths from
/// commands instead.
pub fn covers(never: &NeverShare, target: &Target) -> bool {
    match target {
        Target::Read { path, .. } | Target::Stat { path } | Target::List { path, .. } => {
            never.covers_path(path)
        }
        // Upstream MCP tools have their own authority boundary; this list
        // applies only to local filesystem access.
        Target::Run { .. }
        | Target::EnvInfo
        | Target::Mcp { .. }
        | Target::Remote { .. }
        | Target::SignIn { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_added_whole_or_not_at_all() {
        let dir = tempfile::tempdir().expect("a folder");
        let file = dir.path().join("config/guestpass/never-share");
        let (list, shown) = add(&file, "customers/").expect("a first pattern");
        assert!(list.covers_path("customers/2024.csv"));
        assert_eq!(shown, ["customers/"]);
        // A pattern that cannot be used changes nothing.
        let before = std::fs::read_to_string(&file).expect("the list");
        assert!(add(&file, "../outside").is_err());
        assert!(add(&file, "# not a pattern").is_err());
        assert!(add(&file, "two\nlines").is_err());
        assert!(add(&file, "!customers/").is_err());
        let refusal = add(&file, "[").expect_err("no pattern").to_string();
        assert!(refusal.starts_with("`[`"), "{refusal}");
        assert_eq!(std::fs::read_to_string(&file).expect("the list"), before);
        // One line of text: nothing a terminal or an editor would act on,
        // and the limit counts characters.
        for bad in ["a\0b", "a\tb", "a\u{1b}[2Jb", "a\u{2028}b"] {
            assert!(add(&file, bad).is_err(), "{bad:?}");
        }
        assert!(add(&file, &"\u{e9}".repeat(301)).is_err());
        assert_eq!(std::fs::read_to_string(&file).expect("the list"), before);
        // The same pattern again is not written twice.
        let (_, shown) = add(&file, "customers/").expect("the same again");
        assert_eq!(shown, ["customers/"]);
        // A path is taken literally, wildcards and all.
        let (list, _) = add(&file, &pattern_for("data/report[1].csv")).expect("a path");
        assert!(list.covers_path("data/report[1].csv"));
        assert!(!list.covers_path("data/report1.csv"));
        assert!(!list.covers_path("other/data/report[1].csv"));
        // A name that ends in a space keeps it, on the line and in the match.
        let (list, shown) = add(&file, &pattern_for("notes.txt ")).expect("a path");
        assert_eq!(shown.last().map(String::as_str), Some("/notes.txt[ ]"));
        assert!(list.covers_path("notes.txt "));
        assert!(!list.covers_path("notes.txt"));
        assert!(add(&file, &"\u{e9}".repeat(300)).is_ok());
    }

    #[test]
    fn a_linked_list_stays_where_it_is_kept() {
        let dir = tempfile::tempdir().expect("a folder");
        let kept = dir.path().join("dotfiles/never-share");
        std::fs::create_dir_all(dir.path().join("dotfiles")).expect("a folder");
        std::fs::create_dir_all(dir.path().join("config")).expect("a folder");
        std::fs::write(&kept, "# mine\n*.pem\n").expect("the list");
        let link = dir.path().join("config/never-share");
        std::os::unix::fs::symlink(&kept, &link).expect("a link");
        let (list, shown) = add(&link, "customers/").expect("a pattern");
        assert!(list.covers_path("deploy/key.pem") && list.covers_path("customers/a.csv"));
        assert_eq!(shown, ["*.pem", "customers/"]);
        assert!(
            std::fs::symlink_metadata(&link)
                .expect("the link")
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(&kept).expect("the list"),
            "# mine\n*.pem\ncustomers/\n"
        );
        // A link to a file that is not there is refused, and stays a link.
        let nowhere = dir.path().join("config/elsewhere");
        std::os::unix::fs::symlink(dir.path().join("dotfiles/missing"), &nowhere).expect("a link");
        let refusal = add(&nowhere, "customers/")
            .expect_err("no file")
            .to_string();
        assert!(
            refusal.contains("a link to a file that does not exist"),
            "{refusal}"
        );
        assert!(nowhere.is_symlink() && !dir.path().join("dotfiles/missing").exists());
    }

    #[test]
    fn only_paths_are_items_it_covers() {
        let never = NeverShare::parse("package.json\n", PathBuf::from("never-share"))
            .expect("a valid list");
        assert!(covers(
            &never,
            &Target::Stat {
                path: "package.json".into()
            }
        ));
        assert!(!covers(
            &never,
            &Target::Run {
                argv: vec!["cat".into(), "package.json".into()],
                params: Default::default(),
                host_grants: None,
                binary_sha256: String::new(),
                cwd: ".".into(),
                timeout_s: 60,
                network: guestpass_manifest::Network::Offline,
                env: Default::default(),
            }
        ));
        assert!(!covers(&never, &Target::EnvInfo));
    }
}
