//! The Seatbelt profile for macOS (spec §9.4).

use crate::deny::{
    HOME_CACHE_PROGRAMS, HOME_CACHES, HOME_RUNTIMES, HOME_SECRETS, PROJECT_READ_ONLY,
    install_read_only,
};
use crate::{Network, Policy, SandboxError};
use std::path::{Path, PathBuf};

/// Only this copy is trusted, never one found on `PATH`.
pub(crate) const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

const BASE: &str = include_str!("seatbelt_base.sbpl");
const ONLINE: &str = include_str!("seatbelt_online.sbpl");

/// Secret names (`deny::is_secret_name`) and `.git` secrets as a regex
/// over the path below a root. Keep in sync with `deny.rs`.
const SECRET_NAMES_RE: &str = r"(\.env([._-][^/]*)?|[^/]+\.env|\.envrc|\.dev\.vars|\.secrets?|local\.settings\.json|secrets\.(toml|json|yml|yaml)|[^/]*\.tfvars|credentials[^/]*\.json|client_secret[^/]*\.json|[^/]*\.(pem|key|p12|pfx)|id_(rsa|dsa|ecdsa|ed25519)(_sk)?(\.pub)?|\.npmrc|\.pypirc|\.netrc|pip\.conf|\.vercel|\.wrangler|\.guestpass|\.git/(config(\.worktree)?|credentials))";

// Seatbelt has no portable case-insensitive flag. Expand literal words,
// including every multi-character/Unicode fold used by deny::folded.
// These name rules keep applying after a parent directory is renamed.
fn folded_word(word: &str) -> String {
    let Some(c) = word.chars().next() else {
        return String::new();
    };
    let letter = match c {
        's' => "[sSſ]".into(),
        'k' => "[kKK]".into(),
        _ => format!("[{c}{}]", c.to_ascii_uppercase()),
    };
    let mut alternatives = vec![format!("{letter}{}", folded_word(&word[1..]))];
    for (plain, folded) in [
        ("ss", "[ßẞ]"),
        ("ffi", "ﬃ"),
        ("ffl", "ﬄ"),
        ("ff", "ﬀ"),
        ("fi", "ﬁ"),
        ("fl", "ﬂ"),
        ("st", "[ﬅﬆ]"),
    ] {
        if let Some(rest) = word.strip_prefix(plain) {
            alternatives.push(format!("{folded}{}", folded_word(rest)));
        }
    }
    if alternatives.len() == 1 {
        alternatives.remove(0)
    } else {
        format!("({})", alternatives.join("|"))
    }
}

fn secret_names_regex() -> String {
    let mut expanded = String::new();
    let mut word = String::new();
    for c in SECRET_NAMES_RE.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_lowercase() {
            word.push(c);
        } else {
            expanded.push_str(&folded_word(&word));
            word.clear();
            expanded.push(c);
        }
    }
    expanded.pop();
    expanded
}

/// The most text the rules that keep folders in place may add to the
/// profile, in bytes. The profile travels as one argument, and macOS
/// allows about a megabyte of arguments and environment together.
const MAX_KEPT_FOLDER_RULES: usize = 400_000;

fn quote(path: &Path) -> Result<String, SandboxError> {
    let s = path
        .to_str()
        .ok_or_else(|| SandboxError::BadPolicy(format!("non-UTF-8 path {}", path.display())))?;
    if s.contains(['"', '\\', '\n']) {
        return Err(SandboxError::BadPolicy(format!("unsupported path {s}")));
    }
    Ok(format!("\"{s}\""))
}

/// Shared host-only namespace, independent of a command's TMPDIR and project.
pub(crate) fn git_view_root() -> PathBuf {
    PathBuf::from(format!(
        "/private/tmp/guestpass-git-views-{}",
        nix::unistd::geteuid()
    ))
}

/// Only this invocation may read its host-prepared Git view. Write denial
/// remains in force, including for the owning invocation.
pub(crate) fn allow_git_view(profile: &str, view: &Path) -> Result<String, SandboxError> {
    let view = view.canonicalize()?;
    if view.parent() != Some(git_view_root().as_path()) || !view.is_dir() {
        return Err(SandboxError::BadPolicy("not a Git view directory".into()));
    }
    Ok(format!(
        "{profile}\n(allow file-read* (subpath {}) (literal {}))\n",
        quote(&view)?,
        quote(&view)?
    ))
}

/// A rule for one path, whatever characters are in it. A path a quoted
/// string cannot hold is matched as a pattern, with any character where
/// one of those stands: the rule then covers a little more, never less.
fn exactly(path: &Path) -> String {
    match quote(path) {
        Ok(quoted) => format!("(literal {quoted})"),
        Err(_) => {
            let pattern: String = regex_escape(&path.to_string_lossy())
                .replace("\\\\", ".")
                .replace(['"', '\n', char::REPLACEMENT_CHARACTER], ".");
            format!("(regex #\"^{pattern}$\")")
        }
    }
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if r".^$|()[]{}*+?\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// What already answers on this machine: each TCP port something listens
/// on and each UDP port something holds, at any of this machine's
/// addresses, since Seatbelt's `localhost` covers them all. `None` if the
/// system's table could not be read.
fn local_services() -> Option<Vec<(&'static str, u16)>> {
    let mut found = std::collections::BTreeSet::new();
    for protocol in ["tcp", "udp"] {
        let table = std::process::Command::new("/usr/sbin/netstat")
            .args(["-an", "-p", protocol])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if !table.status.success() {
            return None;
        }
        found.extend(answering(&String::from_utf8_lossy(&table.stdout)));
    }
    Some(found.into_iter().collect())
}

/// The ports in a `netstat -an` table that something already holds: a TCP
/// socket that listens, or any UDP socket with a port. A UDP socket tied
/// to one peer counts too: a run could take that peer's port.
fn answering(table: &str) -> Vec<(&'static str, u16)> {
    table
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let protocol = words.next()?;
            let local = words.nth(2)?;
            words.next()?;
            let protocol = match protocol {
                p if p.starts_with("tcp") && words.next() == Some("LISTEN") => "tcp",
                p if p.starts_with("udp") => "udp",
                _ => return None,
            };
            let (_, port) = local.rsplit_once('.')?;
            Some((protocol, port.parse().ok()?))
        })
        .collect()
}

/// Builds the profile. `run_dir` is the run's private directory, holding
/// its `TMPDIR` and the launcher's status file; `launcher` is the binary
/// `sandbox-exec` starts, already under the profile.
pub(crate) fn profile(
    policy: &Policy,
    run_dir: &Path,
    launcher: &Path,
    hidden: &[PathBuf],
) -> Result<String, SandboxError> {
    let project = &policy.project_root;
    let home = &policy.home;
    let mut p = String::from(BASE);
    let sub = |path: &Path| quote(path).map(|q| format!("(subpath {q})"));
    let lit = |path: &Path| quote(path).map(|q| format!("(literal {q})"));

    p.push_str("\n; ---- guestpass ----\n");
    p.push_str("(allow file-read*)\n");
    // The home directory, as on Linux: unreadable except the project,
    // language runtimes and caches. Paths still resolve (metadata stays
    // readable), but no file's contents or directory's listing does.
    let mut home_readable = vec![sub(project)?, sub(run_dir)?];
    for entry in HOME_RUNTIMES.iter().chain(HOME_CACHES) {
        home_readable.push(sub(&home.join(entry))?);
    }
    home_readable.push(lit(launcher)?);
    if let Ok(real) = launcher.canonicalize() {
        home_readable.push(lit(&real)?);
    }
    p.push_str(&format!(
        "(deny file-read-data file-read-xattr {})\n(allow file-read-data file-read-xattr {})\n",
        sub(home)?,
        home_readable.join(" ")
    ));

    // Writes: temporary directories first, then explicitly deny `home` so a
    // `$HOME` located under `/private/tmp` or `/private/var/folders` stays
    // read-only, and finally re-allow the project, the run's own directory,
    // and package caches.
    p.push_str(
        "(allow file-write* (subpath \"/private/tmp\") (subpath \"/private/var/folders\"))\n",
    );
    p.push_str(&format!("(deny file-write* {})\n", sub(home)?));
    let mut writable = vec![sub(project)?, sub(run_dir)?];
    for cache in HOME_CACHES {
        writable.push(sub(&home.join(cache))?);
    }
    p.push_str(&format!("(allow file-write* {})\n", writable.join(" ")));
    p.push_str(
        "(allow file-write* file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (regex #\"^/dev/fd/\"))\n",
    );
    let mut read_only = PROJECT_READ_ONLY
        .iter()
        .map(|entry| sub(&project.join(entry)))
        .collect::<Result<Vec<_>, _>>()?;
    // Seatbelt checks real paths, so what a link at or inside an entry
    // leads to is protected under its own path as well.
    let reach = crate::deny::protected_reach(project, home).map_err(SandboxError::Setup)?;
    for real in &reach.linked {
        read_only.push(sub(real)?);
    }
    // The folders on the way to them stay where they are; what is in them
    // is as writable as before.
    for dir in &reach.pinned {
        read_only.push(lit(dir)?);
    }
    p.push_str(&format!("(deny file-write* {})\n", read_only.join(" ")));
    // guestpass's own installation, so no run can replace what the next
    // session executes outside the sandbox.
    let mut install = Vec::new();
    for path in install_read_only(home, project) {
        install.push(sub(&path)?);
        install.push(lit(&path)?);
    }
    p.push_str(&format!("(deny file-write* {})\n", install.join(" ")));
    // Programs kept in a cache: the owner runs them later.
    let mut programs = Vec::new();
    for entry in HOME_CACHE_PROGRAMS {
        let path = home.join(entry);
        programs.push(sub(&path)?);
        // By its real path too, where a cache folder is a link.
        if let Ok(real) = path.canonicalize()
            && real != path
        {
            programs.push(sub(&real)?);
        }
    }
    // The folders between a cache and such a program stay where they are.
    for dir in crate::deny::cache_program_pins(home) {
        programs.push(lit(&dir)?);
        if let Ok(real) = dir.canonicalize()
            && real != dir
        {
            programs.push(lit(&real)?);
        }
    }
    p.push_str(&format!("(deny file-write* {})\n", programs.join(" ")));

    // Secrets: neither readable nor writable. Later rules take precedence.
    let mut secrets = Vec::new();
    for entry in HOME_SECRETS {
        let path = home.join(entry);
        secrets.push(sub(&path)?);
        secrets.push(lit(&path)?);
    }
    let roots = format!(
        "({}|{})",
        regex_escape(&home.to_string_lossy()),
        regex_escape(&project.to_string_lossy())
    );
    // Seatbelt limits each regex string's size. Split only top-level
    // alternatives after removing the outer group, retaining inner groups.
    let expanded = secret_names_regex();
    let inner = &expanded[1..expanded.len() - 1];
    let mut depth = 0;
    let mut start = 0;
    for (i, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => {
                let part = &inner[start..i];
                secrets.push(format!("(regex #\"^{roots}/(.*/)?({part})(/.*)?$\")"));
                start = i + 1;
            }
            _ => {}
        }
    }
    let part = &inner[start..];
    secrets.push(format!("(regex #\"^{roots}/(.*/)?({part})(/.*)?$\")"));
    // Secret files behind a linked folder that leads outside both roots:
    // Seatbelt checks real paths, which the rule above does not reach.
    let found = crate::deny::scan(project).map_err(SandboxError::Setup)?;
    for real in crate::deny::linked_secret_targets(&found, &[project, home]) {
        secrets.push(sub(&real)?);
        secrets.push(lit(&real)?);
    }
    // What the sharer's never-share list covers, by the path found and by
    // where it leads, since Seatbelt checks real paths.
    for path in hidden {
        secrets.push(sub(path)?);
        secrets.push(lit(path)?);
        if let Ok(real) = path.canonicalize()
            && &real != path
        {
            secrets.push(sub(&real)?);
            secrets.push(lit(&real)?);
        }
    }
    p.push_str(&format!(
        "(deny file-read* file-read-data file-read-xattr file-write* {})\n",
        secrets.join(" ")
    ));
    // The folders above what is hidden stay where they are: a run that
    // moved one to a temporary folder could read its secrets there, where
    // no rule above names them. What is in such a folder is as writable
    // as before. Secret names inside a cache are not searched for here,
    // so of the home folder this covers the credentials listed above.
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let elsewhere = crate::deny::writable_outside_project(home);
    let mut writable = elsewhere.clone();
    writable.push(real(project));
    // All but what the scan found inside dependency folders.
    let mut anchored = crate::deny::outside_dependencies(project, &found);
    anchored.extend(hidden.iter().cloned());
    anchored.extend(
        HOME_SECRETS
            .iter()
            .map(|entry| home.join(entry))
            .filter(|path| path.symlink_metadata().is_ok()),
    );
    let mut above = crate::deny::folders_to_keep(&anchored, &crate::deny::inside_any(&writable));
    // A project that is itself in a temporary folder or a cache could be
    // moved whole: it is kept, with what is above it there.
    above.extend(crate::deny::folders_to_keep(
        &[real(project).join("it")],
        &crate::deny::inside_any(&elsewhere),
    ));
    above.sort();
    above.dedup();
    let kept: Vec<String> = above.iter().map(|dir| exactly(dir)).collect();
    // The profile is one argument to `sandbox-exec`, and arguments have a
    // size limit: a project past it gets no command run, rather than one
    // whose secrets can be moved into reach.
    let size: usize = kept.iter().map(String::len).sum();
    if size > MAX_KEPT_FOLDER_RULES {
        return Err(SandboxError::Setup(format!(
            "{} folders in this project hold secret files, more than the sandbox can keep in place",
            above.len()
        )));
    }
    if !kept.is_empty() {
        p.push_str(&format!("(deny file-write* {})\n", kept.join(" ")));
    }

    match policy.network {
        Network::Offline if !policy.reach.is_empty() => {
            // A destination grant replaces loopback discovery. No DNS, UDP,
            // other host services, or run-created listeners are opened.
            for destination in &policy.reach {
                match destination {
                    crate::Destination::Tcp(address) => {
                        if !address.ip().is_loopback() || address.port() == 0 {
                            return Err(SandboxError::BadPolicy(
                                "Seatbelt destination must be a local TCP port".into(),
                            ));
                        }
                        p.push_str(&format!(
                            "(allow network-outbound (remote tcp \"localhost:{}\"))\n",
                            address.port()
                        ));
                    }
                    crate::Destination::Unix(path) => {
                        p.push_str(&format!(
                            "(allow network-outbound (remote unix-socket {}))\n",
                            lit(path)?
                        ));
                    }
                }
            }
        }
        Network::Offline => {
            // Servers may bind any port but only accept local connections;
            // outbound connections reach only loopback and Unix sockets the
            // run itself created.
            let run = sub(run_dir)?;
            p.push_str("(allow network-bind (local ip \"*:*\"))\n");
            p.push_str("(allow network-inbound (local ip \"localhost:*\"))\n");
            // Loopback is for what the run starts itself, such as a
            // test's own server. On macOS it is also where the machine's
            // other services answer: a proxy, a database, the owner's
            // dashboard. So what was already answering when the run began
            // is out of reach, and where that cannot be told, the run gets
            // no outbound connection at all.
            //
            // The order of these rules matters. Seatbelt applies a rule
            // for one port over the rule for every local port only when
            // both follow a general allow that is then narrowed; the
            // conformance suite checks each step of it.
            if let Some(services) = local_services() {
                p.push_str("(allow network-outbound)\n");
                p.push_str("(deny network-outbound (remote unix-socket))\n");
                p.push_str("(deny network-outbound (remote ip \"*:*\"))\n");
                p.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
                if !services.is_empty() {
                    let taken: Vec<String> = services
                        .iter()
                        .map(|(protocol, port)| format!("(remote {protocol} \"localhost:{port}\")"))
                        .collect();
                    p.push_str(&format!("(deny network-outbound {})\n", taken.join(" ")));
                }
            }
            p.push_str(&format!("(allow network-bind (local unix-socket {run}))\n"));
            p.push_str(&format!(
                "(allow network-outbound (remote unix-socket {run}))\n"
            ));
        }
        Network::Online => {
            p.push_str(ONLINE);
            p.push_str(
                "\n(allow network-outbound)\n(allow network-inbound)\n(allow network-bind)\n",
            );
            p.push_str("(allow mach-lookup (global-name \"com.apple.mDNSResponder\"))\n");
        }
    }
    // Views are prepared by the unsandboxed host and shared read-only with
    // commands. Protect their names even before creation, across all runs.
    let views = git_view_root();
    p.push_str(&format!(
        "(deny file-read* file-write* {} {})\n",
        sub(&views)?,
        lit(&views)?
    ));
    Ok(p)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::secret_names_regex;
    use crate::deny::is_secret_name;

    #[test]
    fn every_git_secret_has_a_seatbelt_rule() {
        let re = regex::Regex::new(&format!("^(?:{})$", secret_names_regex())).unwrap();
        for name in crate::GIT_SECRETS {
            assert!(re.is_match(&format!(".git/{name}")), "{name}");
            assert!(
                re.is_match(&format!(".GIT/{}", name.to_uppercase())),
                "{name}"
            );
        }
    }

    #[test]
    fn the_ports_that_answer_over_loopback_are_read_from_the_table() {
        let table = "Active Internet connections (including servers)\n\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n\
tcp4       0      0  127.0.0.1.8791         *.*                    LISTEN\n\
tcp46      0      0  *.5000                 *.*                    LISTEN\n\
tcp6       0      0  ::1.631                *.*                    LISTEN\n\
tcp4       0      0  192.168.1.20.7000      *.*                    LISTEN\n\
tcp4       0      0  127.0.0.1.50001        127.0.0.1.8791         ESTABLISHED\n\
udp4       0      0  127.0.0.1.53           *.*\n\
udp46      0      0  *.5353                 *.*\n\
udp4       0      0  *.*                    *.*\n\
udp6       0      0  2607:f8b0::1.60000     2607:f8b0::2.443\n";
        let mut ports = super::answering(table);
        ports.sort_unstable();
        assert_eq!(
            ports,
            [
                ("tcp", 631),
                ("tcp", 5000),
                ("tcp", 7000),
                ("tcp", 8791),
                ("udp", 53),
                ("udp", 5353),
                ("udp", 60000)
            ]
        );
    }

    /// The Seatbelt regex and `is_secret_name` name the same files, so
    /// macOS and Linux keep the same things out of reach.
    #[test]
    fn the_seatbelt_regex_matches_the_secret_names() {
        let re = regex::Regex::new(&format!("^(?:{})$", secret_names_regex())).unwrap();
        for name in [
            "ſecrets.json",
            "tls.Key",
            ".gueﬆpaß",
            ".ENV",
            "Secrets.Toml",
            "TLS.KEY",
            ".env",
            ".env.local",
            ".env-prod",
            ".env_test",
            "production.env",
            ".envrc",
            ".dev.vars",
            ".secret",
            ".secrets",
            "local.settings.json",
            "secrets.toml",
            "secrets.json",
            "secrets.yml",
            "secrets.yaml",
            "prod.tfvars",
            "credentials.json",
            "credentials-dev.json",
            "client_secret_1.json",
            "server.pem",
            "tls.key",
            "a.p12",
            "a.pfx",
            "id_rsa",
            "id_ed25519.pub",
            "id_ecdsa_sk",
            ".npmrc",
            ".pypirc",
            ".netrc",
            "pip.conf",
            ".vercel",
            ".wrangler",
            ".guestpass",
            "env.ts",
            ".environment",
            "secrets.ts",
            "credentials.ts",
            "id_map.js",
            "keyboard.ts",
            "package.json",
            "pem.js",
            ".envoy",
        ] {
            assert_eq!(re.is_match(name), is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn seatbelt_profile_denies_home_writes_even_under_tmp() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        let policy = super::Policy {
            reach: Vec::new(),
            hidden: Vec::new(),
            network: super::Network::Offline,
            project_root: project.clone(),
            home: home.clone(),
            never: None,
        };
        let prof = super::profile(
            &policy,
            &run_dir,
            std::path::Path::new("/usr/bin/true"),
            &[],
        )
        .unwrap();
        let tmp_allow = prof
            .find(
                "(allow file-write* (subpath \"/private/tmp\") (subpath \"/private/var/folders\"))",
            )
            .expect("tmp write allow rule missing");
        let home_deny_rule = format!("(deny file-write* (subpath \"{}\"))", home.display());
        let home_deny = prof
            .find(&home_deny_rule)
            .expect("explicit home write deny rule missing");
        let proj_allow_rule = format!("(allow file-write* (subpath \"{}\")", project.display());
        let proj_allow = prof
            .find(&proj_allow_rule)
            .expect("project write allow rule missing");
        assert!(tmp_allow < home_deny && home_deny < proj_allow);
    }
}
