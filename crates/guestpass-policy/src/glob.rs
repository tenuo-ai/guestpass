//! The selector glob subset (spec §8.3.1).
//!
//! A pattern is a `/`-separated path relative to the project root. Each
//! component is matched with `globset` on its own, so `*` and `?` never
//! cross `/`; `**` is handled here as zero or more whole directories. A
//! component starting with `.` is matched only by a pattern component that
//! starts with a literal `.`, and `**` never crosses one, so the walker
//! stays out of dot-directories unless a pattern names them.

use globset::{GlobBuilder, GlobMatcher};

#[derive(Debug, Clone)]
pub struct Pattern {
    source: String,
    comps: Vec<Comp>,
}

#[derive(Debug, Clone)]
enum Comp {
    /// `**`: zero or more whole, non-dot directories.
    AnyDirs,
    Name {
        matcher: GlobMatcher,
        /// The pattern component starts with a literal `.`.
        dot: bool,
    },
}

impl Pattern {
    /// Parses a pattern in the subset, or says why it is not one.
    pub fn parse(source: &str) -> Result<Pattern, String> {
        let bad = |why: &str| Err(format!("`{source}`: {why}"));
        if source.is_empty() {
            return bad("empty pattern");
        }
        if source.starts_with('/') {
            return bad("absolute paths are not allowed");
        }
        if source.starts_with("./") {
            return bad("a leading `./` is not allowed");
        }
        for c in ['[', ']', '!', '\\'] {
            if source.contains(c) {
                return bad("character classes, negation and escapes are not allowed");
            }
        }
        let mut comps = Vec::new();
        for part in source.split('/') {
            match part {
                "" => return bad("empty path component"),
                ".." | "." => return bad("`.` and `..` components are not allowed"),
                "**" => comps.push(Comp::AnyDirs),
                _ if part.contains("**") => {
                    return bad("`**` must be a whole path component");
                }
                _ => {
                    check_braces(part).map_err(|why| format!("`{source}`: {why}"))?;
                    let glob = GlobBuilder::new(part)
                        .literal_separator(true)
                        .backslash_escape(false)
                        .empty_alternates(false)
                        .build()
                        .map_err(|e| format!("`{source}`: {e}"))?;
                    comps.push(Comp::Name {
                        matcher: glob.compile_matcher(),
                        dot: part.starts_with('.'),
                    });
                }
            }
        }
        Ok(Pattern {
            source: source.to_string(),
            comps,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// States before any component: position 0 and anything `**` skips.
    pub fn start(&self) -> Vec<usize> {
        self.close(vec![0])
    }

    /// The states after one more path component named `name`.
    pub fn step(&self, states: &[usize], name: &str) -> Vec<usize> {
        let dot = name.starts_with('.');
        let mut next = Vec::new();
        for &i in states {
            match self.comps.get(i) {
                Some(Comp::AnyDirs) if !dot => next.push(i),
                Some(Comp::Name {
                    matcher,
                    dot: dot_ok,
                }) if (!dot || *dot_ok) && matcher.is_match(name) => {
                    next.push(i + 1);
                }
                _ => {}
            }
        }
        self.close(next)
    }

    /// Whether the states include a complete match.
    pub fn accepts(&self, states: &[usize]) -> bool {
        states.contains(&self.comps.len())
    }

    /// Whether a directory with these states could still lead to a match.
    pub fn can_continue(&self, states: &[usize]) -> bool {
        states.iter().any(|&i| i < self.comps.len())
    }

    /// Whether `path` (relative, `/`-separated) matches the whole pattern.
    pub fn matches(&self, path: &str) -> bool {
        let mut states = self.start();
        for part in path.split('/') {
            states = self.step(&states, part);
            if states.is_empty() {
                return false;
            }
        }
        self.accepts(&states)
    }

    /// Adds the states reachable by letting `**` match nothing.
    fn close(&self, mut states: Vec<usize>) -> Vec<usize> {
        let mut i = 0;
        while i < states.len() {
            let s = states[i];
            if matches!(self.comps.get(s), Some(Comp::AnyDirs)) && !states.contains(&(s + 1)) {
                states.push(s + 1);
            }
            i += 1;
        }
        states.sort_unstable();
        states.dedup();
        states
    }
}

/// `{a,b}` groups: not nested, no empty alternatives, no `/` (checked by
/// the caller) or `**` inside.
fn check_braces(part: &str) -> Result<(), String> {
    let mut depth = 0;
    let mut alternative = String::new();
    for c in part.chars() {
        match c {
            '{' if depth == 0 => {
                depth = 1;
                alternative.clear();
            }
            '{' => return Err("nested `{}` groups are not allowed".into()),
            ',' | '}' if depth == 1 => {
                if alternative.is_empty() {
                    return Err("empty `{}` alternatives are not allowed".into());
                }
                alternative.clear();
                if c == '}' {
                    depth = 0;
                }
            }
            '}' => return Err("unbalanced `}`".into()),
            _ if depth == 1 => alternative.push(c),
            _ => {}
        }
    }
    match depth {
        0 => Ok(()),
        _ => Err("unclosed `{` group".into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::Pattern;

    /// The conformance table for the subset (§8.3.1): pattern, path, match.
    const TABLE: &[(&str, &str, bool)] = &[
        ("package.json", "package.json", true),
        ("package.json", "a/package.json", false),
        ("*.json", "package.json", true),
        ("*.json", "a/b.json", false),
        ("vite.config.{ts,js,mjs}", "vite.config.mjs", true),
        ("vite.config.{ts,js,mjs}", "vite.config.cjs", false),
        ("tsconfig*.json", "tsconfig.base.json", true),
        ("**/package.json", "package.json", true),
        ("**/package.json", "packages/a/package.json", true),
        ("packages/**", "packages/a/b.ts", true),
        ("packages/**", "packages", true),
        ("a/**/b", "a/b", true),
        ("a/**/b", "a/x/y/b", true),
        ("?.ts", "a.ts", true),
        ("?.ts", "ab.ts", false),
        // Dot components need a pattern component starting with a literal `.`.
        ("*", ".env", false),
        ("*rc", ".eslintrc", false),
        (".eslintrc*", ".eslintrc.json", true),
        ("**/*.js", ".cache/x.js", false),
        ("**/*.js", "a/.cache/x.js", false),
        (".yarn/**", ".yarn/releases/yarn.cjs", true),
        (
            "node_modules/.pnpm/*/node_modules/*",
            "node_modules/.pnpm/a@1/node_modules/a",
            true,
        ),
        (
            "node_modules/*/package.json",
            "node_modules/.bin/package.json",
            false,
        ),
        // Case-sensitive everywhere.
        ("README.md", "readme.md", false),
    ];

    #[test]
    fn conformance_table() {
        for (pattern, path, expected) in TABLE {
            let p = Pattern::parse(pattern).unwrap();
            assert_eq!(p.matches(path), *expected, "{pattern} vs {path}");
        }
    }

    #[test]
    fn outside_the_subset_is_rejected() {
        for bad in [
            "",
            "/etc/passwd",
            "./a",
            "a//b",
            "../a",
            "a/../b",
            "[ab].ts",
            "!a",
            "a\\*",
            "a**",
            "**b/c",
            "{a,{b,c}}",
            "{a,}",
            "a{b",
            "a}b",
            ".",
            "a/./b",
        ] {
            assert!(Pattern::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
