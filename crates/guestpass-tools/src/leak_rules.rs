//! Provider secret formats from Betterleaks (MIT, vendored and pinned in
//! `rules/`, see `rules/PROVENANCE`), applied by [`crate::redact`].
//!
//! Each rule runs only when one of its keywords is in the text, and is
//! compiled the first time that happens. Go's regex syntax is rewritten
//! for Rust's: Go's `\w`, `\d`, `\s` and `\b` are ASCII-only, Rust's are
//! Unicode. Of each rule's filter (an Expr program that dismisses a match)
//! only the clauses that fully parse are kept: entropy bounds and matches
//! or substrings of the secret. An ignored clause can only dismiss less,
//! so it means more redaction, never less.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Captures, Regex};
use serde::Deserialize;
use std::sync::OnceLock;

const RULES_TOML: &str = include_str!("../rules/betterleaks.toml");

/// Rules left out: guestpass's own rules cover them more broadly, or they
/// depend on Expr programs not run here (and redact ordinary text without
/// them), or their span is unbounded.
const SKIPPED: &[&str] = &[
    "generic-api-key",
    "generic-password",
    "generic-credential-uri",
    "generic-username",
    "curl-auth-header",
    "curl-auth-user",
    "private-key",
];

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    filter: String,
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRule {
    id: String,
    #[serde(default)]
    regex: String,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    filter: String,
    #[serde(default, alias = "secretGroup")]
    value_group: usize,
    #[serde(default)]
    skip_report: bool,
}

/// One condition under which a match is not a secret.
#[derive(Debug)]
enum Clause {
    EntropyBelow(f64),
    EntropyAtMost(f64),
    Matches(Vec<Regex>),
    NotMatches(Vec<Regex>),
    Contains(Vec<String>),
}

impl Clause {
    fn holds(&self, secret: &str) -> bool {
        match self {
            Clause::EntropyBelow(n) => crate::redact::shannon_entropy(secret) < *n,
            Clause::EntropyAtMost(n) => crate::redact::shannon_entropy(secret) <= *n,
            Clause::Matches(res) => res.iter().any(|r| r.is_match(secret)),
            Clause::NotMatches(res) => !res.iter().any(|r| r.is_match(secret)),
            Clause::Contains(subs) => {
                let lower = secret.to_lowercase();
                subs.iter().any(|s| lower.contains(s))
            }
        }
    }
}

pub(crate) struct Rule {
    /// For tests and failures to compile.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) id: String,
    pattern: String,
    regex: OnceLock<Option<Regex>>,
    value_group: usize,
    dismiss: Vec<Clause>,
}

impl Rule {
    /// The compiled regex, or `None` if it does not compile in Rust.
    pub(crate) fn regex(&self) -> Option<&Regex> {
        self.regex
            .get_or_init(|| {
                regex::RegexBuilder::new(&self.pattern)
                    .size_limit(32 << 20)
                    .build()
                    .ok()
            })
            .as_ref()
    }

    /// The secret in a match: the value group, else the first non-empty
    /// group, else the whole match.
    pub(crate) fn secret<'t>(&self, c: &Captures<'t>) -> Option<regex::Match<'t>> {
        if self.value_group > 0 {
            return c.get(self.value_group);
        }
        (1..c.len())
            .filter_map(|i| c.get(i))
            .find(|m| !m.as_str().is_empty())
            .or_else(|| c.get(0))
    }

    /// Whether this rule's filter, or the global one, dismisses `secret`.
    pub(crate) fn dismissed(&self, secret: &str) -> bool {
        self.dismiss.iter().any(|c| c.holds(secret))
            || rules().global.iter().any(|c| c.holds(secret))
    }
}

pub(crate) struct Rules {
    pub(crate) rules: Vec<Rule>,
    keywords: AhoCorasick,
    /// Keyword pattern index to the rules it opens.
    keyword_rules: Vec<Vec<usize>>,
    global: Vec<Clause>,
    /// Filter terms not understood, for the pinning test.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) ignored_terms: usize,
}

impl Rules {
    /// The rules whose keywords appear in `text`, in file order.
    pub(crate) fn candidates(&self, text: &str) -> Vec<&Rule> {
        let mut hit = vec![false; self.rules.len()];
        for m in self.keywords.find_overlapping_iter(text) {
            for &i in &self.keyword_rules[m.pattern().as_usize()] {
                hit[i] = true;
            }
        }
        self.rules
            .iter()
            .zip(hit)
            .filter_map(|(r, h)| h.then_some(r))
            .collect()
    }
}

pub(crate) fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(load)
}

fn load() -> Rules {
    let file: RuleFile =
        toml::from_str(RULES_TOML).unwrap_or_else(|e| panic!("vendored rules: {e}"));
    let mut ignored_terms = 0;
    // The global filter applies to every rule's matches, so only its
    // placeholder patterns are kept: an entropy bound (or anything else)
    // there would switch every rule off at once.
    let global: Vec<Clause> = parse_filter(&file.filter, &mut ignored_terms)
        .into_iter()
        .filter(|c| matches!(c, Clause::Matches(_) | Clause::Contains(_)))
        .collect();
    let mut rules = Vec::new();
    let mut keywords: Vec<String> = Vec::new();
    let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
    for raw in file.rules {
        if raw.regex.is_empty() || raw.skip_report || SKIPPED.contains(&raw.id.as_str()) {
            continue;
        }
        let index = rules.len();
        for keyword in raw.keywords {
            let keyword = keyword.to_ascii_lowercase();
            match keywords.iter().position(|k| *k == keyword) {
                Some(p) => keyword_rules[p].push(index),
                None => {
                    keywords.push(keyword);
                    keyword_rules.push(vec![index]);
                }
            }
        }
        rules.push(Rule {
            id: raw.id,
            pattern: go_to_rust(&raw.regex),
            regex: OnceLock::new(),
            value_group: raw.value_group,
            dismiss: parse_filter(&raw.filter, &mut ignored_terms),
        });
    }
    let keywords = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(&keywords)
        .unwrap_or_else(|e| panic!("vendored rule keywords: {e}"));
    Rules {
        rules,
        keywords,
        keyword_rules,
        global,
        ignored_terms,
    }
}

/// The clauses of an Expr filter that fully parse; anything else (`let`
/// programs, token ratios, paths, `&&` terms) is left out and counted.
fn parse_filter(expr: &str, ignored: &mut usize) -> Vec<Clause> {
    let expr = expr.trim();
    if expr.is_empty() {
        return Vec::new();
    }
    if expr.starts_with("let ") {
        *ignored += 1;
        return Vec::new();
    }
    let mut out = Vec::new();
    terms(expr, &mut out, ignored);
    out
}

/// The `||` terms of `expr`, through parenthesized disjunctions.
fn terms(expr: &str, out: &mut Vec<Clause>, ignored: &mut usize) {
    let parts = split_top(strip_parens(expr), "||");
    if parts.len() == 1 {
        match parse_term(strip_parens(parts[0].trim())) {
            Some(clause) => out.push(clause),
            None => *ignored += 1,
        }
        return;
    }
    for part in parts {
        terms(part, out, ignored);
    }
}

/// `(x)` without the outer parentheses, when they enclose all of it.
fn strip_parens(s: &str) -> &str {
    let s = s.trim();
    if !(s.starts_with('(') && s.ends_with(')')) {
        return s;
    }
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '`' | '"') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => {
                depth -= 1;
                if depth == 0 && i != s.len() - 1 {
                    return s;
                }
            }
            _ => {}
        }
    }
    strip_parens(&s[1..s.len() - 1])
}

/// `s` split on `sep` outside quotes, brackets and parentheses.
fn split_top<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    let mut quote: Option<char> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < s.len() {
        let c = bytes[i] as char;
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '`' | '"' => quote = Some(c),
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                _ if depth == 0 && s[i..].starts_with(sep) => {
                    parts.push(&s[start..i]);
                    i += sep.len();
                    start = i;
                    continue;
                }
                _ => {}
            },
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

const SECRET: &str = "finding[\"secret\"]";

fn parse_term(term: &str) -> Option<Clause> {
    if term.contains("&&") {
        return None;
    }
    if let Some(rest) = term.strip_prefix(&format!("entropy({SECRET})")) {
        let rest = rest.trim();
        return if let Some(n) = rest.strip_prefix("<=") {
            n.trim().parse().ok().map(Clause::EntropyAtMost)
        } else if let Some(n) = rest.strip_prefix('<') {
            n.trim().parse().ok().map(Clause::EntropyBelow)
        } else {
            None
        };
    }
    let (negated, term) = match term.strip_prefix('!') {
        Some(t) => (true, t.trim()),
        None => (false, term),
    };
    let list = |name: &str| -> Option<Vec<String>> {
        let inner = term
            .strip_prefix(&format!("{name}({SECRET},"))?
            .trim()
            .strip_suffix(')')?
            .trim()
            .strip_prefix('[')?
            .strip_suffix(']')?;
        split_top(inner, ",")
            .into_iter()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.strip_prefix('`')
                    .and_then(|s| s.strip_suffix('`'))
                    .or_else(|| s.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                    .map(String::from)
            })
            .collect()
    };
    if let Some(patterns) = list("matchesAny") {
        let compiled: Option<Vec<Regex>> = patterns
            .iter()
            .map(|p| Regex::new(&go_to_rust(&fix_global(p))).ok())
            .collect();
        let compiled = compiled?;
        return Some(match negated {
            true => Clause::NotMatches(compiled),
            false => Clause::Matches(compiled),
        });
    }
    if !negated && let Some(subs) = list("containsAny") {
        return Some(Clause::Contains(
            subs.into_iter().map(|s| s.to_lowercase()).collect(),
        ));
    }
    None
}

/// Upstream's global filter writes `(?i)^true|false|null$`, which dismisses
/// any value merely containing "false"; the evident meaning is kept.
fn fix_global(p: &str) -> String {
    match p {
        "(?i)^true|false|null$" => "(?i)^(?:true|false|null)$".into(),
        other => other.into(),
    }
}

/// Go regex syntax as Rust's regex crate reads it the same way: Go's perl
/// classes and word boundaries are ASCII-only, and Go reads a `{` that does
/// not start a repetition as a literal.
pub(crate) fn go_to_rust(p: &str) -> String {
    const WORD: &str = "0-9A-Za-z_";
    const DIGIT: &str = "0-9";
    const SPACE: &str = "\\t\\n\\f\\r ";
    let chars: Vec<char> = p.chars().collect();
    let mut out = String::with_capacity(p.len() + 16);
    let mut i = 0;
    let mut in_class = false;
    // Whether the next character is the first of a class (where `]` and
    // `^` are not special).
    let mut class_start = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let e = chars[i + 1];
            let mapped = match (in_class, e) {
                (false, 'w') => Some(format!("[{WORD}]")),
                (false, 'W') => Some(format!("[^{WORD}]")),
                (false, 'd') => Some(format!("[{DIGIT}]")),
                (false, 'D') => Some(format!("[^{DIGIT}]")),
                (false, 's') => Some(format!("[{SPACE}]")),
                (false, 'S') => Some(format!("[^{SPACE}]")),
                (false, 'b') => Some("(?-u:\\b)".into()),
                (false, 'B') => Some("(?-u:\\B)".into()),
                (true, 'w') => Some(WORD.into()),
                (true, 'W') => Some(format!("[^{WORD}]")),
                (true, 'd') => Some(DIGIT.into()),
                (true, 'D') => Some(format!("[^{DIGIT}]")),
                (true, 's') => Some(SPACE.into()),
                (true, 'S') => Some(format!("[^{SPACE}]")),
                _ => None,
            };
            class_start = false;
            if let Some(m) = mapped {
                out.push_str(&m);
                i += 2;
                continue;
            }
            out.push(c);
            out.push(e);
            i += 2;
            // `\x{...}`, `\p{...}`: copy the braces as they are.
            if matches!(e, 'x' | 'p' | 'P') && chars.get(i) == Some(&'{') {
                while i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                    if chars[i - 1] == '}' {
                        break;
                    }
                }
            }
            continue;
        }
        if in_class {
            if c == '[' && chars.get(i + 1) == Some(&':') {
                // `[:alnum:]`, copied whole.
                let end = chars[i..]
                    .windows(2)
                    .position(|w| w == [':', ']'])
                    .map_or(chars.len(), |p| i + p + 2);
                out.extend(&chars[i..end]);
                i = end;
                class_start = false;
                continue;
            }
            if c == ']' && !class_start {
                in_class = false;
            }
            class_start = c == '^' && class_start;
            out.push(c);
            i += 1;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                class_start = true;
                out.push(c);
            }
            '{' if !starts_repetition(&chars[i..]) => out.push_str("\\{"),
            '}' if !closes_repetition(&out) => out.push_str("\\}"),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

/// Whether `s` starts with `{n}`, `{n,}` or `{n,m}`.
fn starts_repetition(s: &[char]) -> bool {
    let Some(end) = s.iter().position(|&c| c == '}') else {
        return false;
    };
    let inner: String = s[1..end].iter().collect();
    let mut parts = inner.splitn(2, ',');
    let first = parts.next().unwrap_or_default();
    !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit())
        && parts
            .next()
            .is_none_or(|m| m.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether the `}` about to be written closes a repetition just opened.
fn closes_repetition(out: &str) -> bool {
    let Some(open) = out.rfind('{') else {
        return false;
    };
    if out[..open].ends_with('\\') {
        return false;
    }
    let inner = &out[open + 1..];
    let mut parts = inner.splitn(2, ',');
    let first = parts.next().unwrap_or_default();
    !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit())
        && parts
            .next()
            .is_none_or(|m| m.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn vendored_rules_are_the_pinned_ones() {
        let provenance = include_str!("../rules/PROVENANCE");
        let sha: String = Sha256::digest(RULES_TOML.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(
            provenance.lines().any(|l| l == format!("sha256: {sha}")),
            "rules/betterleaks.toml is not the file PROVENANCE pins ({sha})"
        );
    }

    #[test]
    fn every_imported_rule_compiles() {
        let rules = rules();
        let failed: Vec<&str> = rules
            .rules
            .iter()
            .filter(|r| r.regex().is_none())
            .map(|r| r.id.as_str())
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
        // The pinned file's shape: re-pinning reviews these numbers.
        assert_eq!(rules.rules.len(), 415, "imported rules");
        assert_eq!(rules.ignored_terms, 123, "filter terms not understood");
    }

    /// Provider tokens that only the vendored rules catch (lower-case hex or
    /// alphanumerics, which guestpass's own entropy rule leaves alone). A
    /// re-pin that drops or weakens any of these rules fails here, however
    /// the rules file and PROVENANCE were edited.
    #[test]
    fn a_re_pin_keeps_provider_coverage() {
        let hex = "9f3a6c1e7b2d4085a6f1c3e9b7d2048f5a1c6e3b9d7f2048a6c1e5b3d9f70248";
        let alnum = "q7x2k9m4p1w8z3n6v5b0c7r2t9y4u1i8o3a6s5d0f";
        let samples = [
            ("shopify-access-token", format!("shpat_{}", &hex[..32])),
            ("digitalocean-pat", format!("dop_v1_{hex} ")),
            (
                "postman-api-token",
                format!("PMAK-{}-{} ", &hex[..24], &hex[24..58]),
            ),
            ("pulumi-api-token", format!("pul-{} ", &hex[..40])),
            ("linear-api-key", format!("lin_api_{}", &alnum[..40])),
            (
                "doppler-api-token",
                format!("dp.pt.{}", &alnum[..41].repeat(2)[..43]),
            ),
            (
                "gitlab-pat",
                concat!("glpat", "-", "Xk3Lm9Pq2Rs8Tv5Wy1Za").to_string(),
            ),
            ("twilio-api-key", format!("twilio key SK{}", &hex[..32])),
        ];
        let rules = rules();
        for (id, sample) in samples {
            let rule = rules
                .rules
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("rule {id} is no longer imported"));
            assert!(
                rules.candidates(&sample).iter().any(|r| r.id == id),
                "{id}: its keyword no longer opens it"
            );
            let caught = rule.regex().unwrap().captures_iter(&sample).any(|c| {
                rule.secret(&c)
                    .is_some_and(|v| !v.as_str().is_empty() && !rule.dismissed(v.as_str()))
            });
            assert!(caught, "{id} no longer catches {sample}");
            let redacted = crate::redact::redact(&sample);
            assert!(redacted.count > 0, "{id}: {sample} is sent as is");
        }
    }

    #[test]
    fn go_syntax_reads_the_same_in_rust() {
        let re = |p: &str| Regex::new(&go_to_rust(p)).unwrap();
        // ASCII word boundary next to a non-ASCII letter, as in Go.
        assert!(re(r"\bkey").is_match("ékey"));
        assert!(!re(r"\w+").is_match("é"));
        assert!(re(r"[\w-]{3}").is_match("a-_"));
        assert!(re(r"[^\s]x").is_match("ax"));
        assert!(re(r"^\$(?:\d+|{\d+})$").is_match("${12}"));
        assert!(re(r"^\{\{[ \t]*[\w ().|]+[ \t]*}}$").is_match("{{ x }}"));
        assert!(re(r"[[:alnum:]]{2}").is_match("a1"));
        assert!(re(r"\x60(a)").is_match("`a"));
        assert_eq!(go_to_rust("ab{2,3}c"), "ab{2,3}c");
    }

    #[test]
    fn filters_dismiss_placeholders_and_low_entropy() {
        let mut ignored = 0;
        let clauses = parse_filter(
            "(matchesAny(finding[\"secret\"], [`^x+$`]) || containsAny(finding[\"secret\"], [\"example\"]))\n|| entropy(finding[\"secret\"]) < 3.5 || tokenRatio(finding[\"secret\"]) >= 0.5",
            &mut ignored,
        );
        assert_eq!(clauses.len(), 3);
        assert_eq!(ignored, 1);
        assert!(clauses.iter().any(|c| c.holds("xxxx")));
        assert!(clauses.iter().any(|c| c.holds("my-EXAMPLE-key")));
        assert!(
            !clauses
                .iter()
                .any(|c| c.holds("Zq8vL2mN4pR7sT1wX6yB9cD3fG5hJ0kA"))
        );
        // The global filter's precedence slip is not copied.
        let global = &rules().global;
        assert!(global.iter().any(|c| c.holds("false")));
        assert!(
            !global
                .iter()
                .any(|c| c.holds("Zq8vfalseL2mN4pR7sT1wX6yB9cD3fG5"))
        );
    }
}
