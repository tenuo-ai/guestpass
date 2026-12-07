//! The sharer's own never-share list (spec §8.5), as patterns over
//! project-relative paths. guestpass reads it from the sharer's config;
//! this crate hides what it covers from every run, as it hides secrets.
//!
//! One pattern per line, as in `.gitignore`: a pattern without a `/`
//! matches that name at any depth, one with a `/` matches from the
//! project's root, `*` stays within a folder and `**` crosses folders. A
//! pattern naming a folder covers what is inside it. Matching ignores case,
//! so a case-insensitive file system cannot slip a file past it. `#` starts
//! a comment.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::path::{Path, PathBuf};

pub struct NeverShare {
    set: GlobSet,
    /// Where the list was read from, to name to the sharer.
    pub file: PathBuf,
}

impl std::fmt::Debug for NeverShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NeverShare")
            .field("patterns", &self.set.len())
            .field("file", &self.file)
            .finish()
    }
}

impl NeverShare {
    /// Fails on any pattern it cannot use: a rule meant to keep something
    /// out must never be skipped.
    pub fn parse(text: &str, file: PathBuf) -> Result<NeverShare, String> {
        let mut builder = GlobSetBuilder::new();
        for (line, n) in text.lines().zip(1..) {
            let pattern = line.trim();
            if pattern.is_empty() || pattern.starts_with('#') {
                continue;
            }
            let trimmed = pattern.trim_end_matches('/');
            if trimmed.trim_start_matches('/').is_empty() {
                return Err(format!("line {n}: `{pattern}` names no path"));
            }
            let glob = match trimmed.strip_prefix('/') {
                Some(anchored) => anchored.to_string(),
                None if trimmed.contains('/') => trimmed.to_string(),
                None => format!("**/{trimmed}"),
            };
            if glob.split('/').any(|part| part == "..") {
                return Err(format!(
                    "line {n}: `{pattern}` is not a path inside a project"
                ));
            }
            builder.add(
                GlobBuilder::new(&glob)
                    .literal_separator(true)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| format!("line {n}: `{pattern}`: {}", e.kind()))?,
            );
        }
        Ok(NeverShare {
            set: builder.build().map_err(|e| e.to_string())?,
            file,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Whether a project-relative path, or a folder it is in, matches.
    pub fn covers_path(&self, path: &str) -> bool {
        let path = path.trim_start_matches("./").trim_matches('/');
        if path.is_empty() || path == "." {
            return false;
        }
        let mut prefix = String::new();
        for part in path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if self.set.is_match(&prefix) {
                return true;
            }
        }
        false
    }

    /// The same for a path relative to the project.
    pub fn covers(&self, rel: &Path) -> bool {
        self.covers_path(&rel.to_string_lossy())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn list(text: &str) -> NeverShare {
        NeverShare::parse(text, PathBuf::from("never-share")).unwrap()
    }

    #[test]
    fn patterns_match_as_in_gitignore() {
        let never = list("# mine\n\n*.pem\nconfig/production.*\n/customers/\nsecrets\n");
        assert!(never.covers_path("key.pem"));
        assert!(never.covers_path("deploy/certs/key.pem"));
        assert!(never.covers_path("config/production.yml"));
        assert!(!never.covers_path("app/config/production.yml"));
        assert!(!never.covers_path("config/staging.yml"));
        // A folder covers what is inside it.
        assert!(never.covers_path("customers"));
        assert!(never.covers_path("customers/2026/list.csv"));
        assert!(!never.covers_path("src/customers.ts"));
        assert!(never.covers_path("src/secrets/token.txt"));
        assert!(never.covers_path("./Secrets"));
        assert!(!never.covers_path("."));
    }

    #[test]
    fn a_bad_pattern_is_an_error() {
        for bad in ["../outside\n", "/\n", "a/[b\n"] {
            assert!(
                NeverShare::parse(bad, PathBuf::from("never-share")).is_err(),
                "{bad}"
            );
        }
    }
}
