//! Redaction before anything leaves the machine (spec §9.3). A second line
//! of defense, not a guarantee: secret files are already out of reach.

use regex::Regex;
use std::sync::OnceLock;

pub const REDACTED: &str = "[redacted]";

/// Text after redaction, and how many matches were replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    pub text: String,
    pub count: u32,
}

struct Rules {
    /// Whole match replaced.
    tokens: Vec<Regex>,
    /// Group 1 kept, the rest of the match replaced.
    prefixed: Vec<Regex>,
    candidate: Regex,
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        let compile = |patterns: &[&str]| {
            patterns
                .iter()
                .map(|p| Regex::new(p).unwrap_or_else(|e| panic!("bad pattern {p}: {e}")))
                .collect()
        };
        Rules {
            tokens: compile(&[
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
                r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
                r"\bnpm_[A-Za-z0-9]{36}\b",
                r"\b(AKIA|ASIA)[A-Z0-9]{16}\b",
                r"\bAIza[0-9A-Za-z_\-]{35}\b",
                r"\b(sk|rk|pk)_(live|test)_[0-9A-Za-z]{16,}\b",
                r"\bwhsec_[A-Za-z0-9]{24,}\b",
                r"\bsk-(ant-|proj-)?[A-Za-z0-9_\-]{20,}",
                r"\bxox[abprs]-[A-Za-z0-9\-]{10,}",
                r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
                r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
            ]),
            prefixed: compile(&[
                r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)?\s*)\S+",
                r"([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@",
                r#"(?i)(\b[A-Z0-9_.\-]*(?:secret|token|passw(?:or)?d|api_?key|private_key|access_key|auth)[A-Z0-9_]*["']?\s*[:=]\s*["']?)[^\s"',;]{6,}"#,
            ]),
            candidate: Regex::new(r"[A-Za-z0-9+/_\-]{32,}={0,2}").unwrap_or_else(|e| panic!("{e}")),
        }
    })
}

pub fn redact(input: &str) -> Redacted {
    let marked = redact_marked(input, Vec::new());
    Redacted {
        text: marked.text,
        count: marked.count,
    }
}

/// Text after redaction, and where each mark a redaction left begins, in
/// bytes and in order. A mark the text already held as words is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marked {
    pub text: String,
    pub count: u32,
    pub marks: Vec<usize>,
}

/// Replaces each `[from, to)` of `text` with the mark and moves `marks`
/// along. The cuts are in order and do not overlap. One that is `new` is a
/// redaction; one that is not rewrites text that already began with a
/// mark, and its mark is a redaction's only if it took one in.
fn cut(text: String, cuts: &[(usize, usize, bool)], marks: &mut Vec<usize>) -> String {
    // Most rules find nothing in most text: it is passed on as it is.
    if cuts.is_empty() {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut moved = Vec::with_capacity(marks.len() + cuts.len());
    let mut old = marks.iter().copied().peekable();
    let mut at = 0;
    for &(from, to, new) in cuts {
        // Marks in the text kept before this cut move with it.
        while let Some(&mark) = old.peek().filter(|&&mark| mark < from) {
            moved.push(out.len() + mark - at);
            old.next();
        }
        out.push_str(&text[at..from]);
        // Marks inside what is cut go with it. If any was a redaction's,
        // so is the one mark left in their place.
        let mut was_redaction = false;
        while old.peek().is_some_and(|&mark| mark < to) {
            was_redaction = true;
            old.next();
        }
        if new || was_redaction {
            moved.push(out.len());
        }
        out.push_str(REDACTED);
        at = to;
    }
    moved.extend(old.map(|mark| out.len() + mark - at));
    out.push_str(&text[at..]);
    *marks = moved;
    out
}

/// As [`redact`], keeping track of where its marks are. `marks` are those
/// `input` already holds from a redaction made before, such as the
/// sharer's known values, by where each begins.
pub fn redact_marked(input: &str, mut marks: Vec<usize>) -> Marked {
    let rules = rules();
    let mut count = 0u32;
    let mut text = input.to_string();
    for re in &rules.tokens {
        let cuts: Vec<_> = re
            .find_iter(&text)
            .map(|m| (m.start(), m.end(), true))
            .collect();
        count += u32::try_from(cuts.len()).unwrap_or(u32::MAX);
        text = cut(text, &cuts, &mut marks);
    }
    for re in &rules.prefixed {
        let cuts: Vec<_> = re
            .captures_iter(&text)
            .filter_map(|c| {
                let (whole, kept) = (c.get(0)?, c.get(1)?);
                // Already replaced by a token rule: not a second secret.
                let new = !text[kept.end()..whole.end()].starts_with(REDACTED);
                Some((kept.end(), whole.end(), new))
            })
            .collect();
        count += u32::try_from(cuts.iter().filter(|c| c.2).count()).unwrap_or(u32::MAX);
        text = cut(text, &cuts, &mut marks);
    }
    let cuts: Vec<_> = rules
        .candidate
        .find_iter(&text)
        .filter(|m| looks_secret(m.as_str()) && !is_integrity_hash(&text[..m.start()], m.as_str()))
        .map(|m| (m.start(), m.end(), true))
        .collect();
    count += u32::try_from(cuts.len()).unwrap_or(u32::MAX);
    text = cut(text, &cuts, &mut marks);
    // Provider formats (Betterleaks), each only where its keyword is, last:
    // a vendored rule can only add redactions to what guestpass's own rules
    // already took out, never split a token before they see it.
    for rule in crate::leak_rules::rules().candidates(&text) {
        let Some(re) = rule.regex() else {
            continue;
        };
        let cuts: Vec<_> = re
            .captures_iter(&text)
            .filter_map(|c| {
                rule.secret(&c).filter(|v| {
                    !v.as_str().is_empty()
                        && !v.as_str().contains(REDACTED)
                        && !rule.dismissed(v.as_str())
                })
            })
            .map(|v| (v.start(), v.end(), true))
            .collect();
        count += u32::try_from(cuts.len()).unwrap_or(u32::MAX);
        text = cut(text, &cuts, &mut marks);
    }
    Marked { text, count, marks }
}

/// [`redact`], after the sharer's own known values: those first, so a
/// pattern cannot take part of a value and leave the rest.
pub fn redact_with(input: &str, secrets: &crate::secrets::SecretValues) -> Redacted {
    let known = secrets.scrub(input, false);
    let mut r = redact(&known.text);
    r.count += known.count;
    r
}

/// High-entropy, mixed-alphabet strings. Hex digests (commit IDs, hashes)
/// and identifiers are left alone.
fn looks_secret(s: &str) -> bool {
    let s = s.trim_end_matches('=');
    let has = |f: fn(&char) -> bool| s.chars().any(|c| f(&c));
    if s.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    if !(has(char::is_ascii_digit)
        && has(char::is_ascii_lowercase)
        && has(char::is_ascii_uppercase))
    {
        return false;
    }
    shannon_entropy(s) >= 4.5
}

/// Subresource-integrity values in lockfiles (`sha512-...`) are public.
/// The prefix is either part of the match or just before it.
fn is_integrity_hash(before: &str, matched: &str) -> bool {
    ["sha1-", "sha256-", "sha384-", "sha512-"]
        .iter()
        .any(|prefix| before.ends_with(prefix) || matched.starts_with(prefix))
}

pub(crate) fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use regex::Captures;

    /// `redact` as it was before it kept track of its marks: the text and
    /// the count it gave are what `redact` must still give.
    fn redact_as_before(input: &str) -> Redacted {
        let rules = rules();
        let mut count = 0u32;
        let mut text = input.to_string();
        for re in &rules.tokens {
            text = re
                .replace_all(&text, |_: &Captures| {
                    count += 1;
                    REDACTED
                })
                .into_owned();
        }
        for re in &rules.prefixed {
            text = re
                .replace_all(&text, |c: &Captures| {
                    // Already replaced by a token rule: not a second secret.
                    if !c[0][c[1].len()..].starts_with(REDACTED) {
                        count += 1;
                    }
                    format!("{}{REDACTED}", &c[1])
                })
                .into_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for m in rules.candidate.find_iter(&text) {
            let before = &text[..m.start()];
            if looks_secret(m.as_str()) && !is_integrity_hash(before, m.as_str()) {
                out.push_str(&text[last..m.start()]);
                out.push_str(REDACTED);
                last = m.end();
                count += 1;
            }
        }
        out.push_str(&text[last..]);
        let mut text = out;
        // Provider formats (Betterleaks), each only where its keyword is, last:
        // a vendored rule can only add redactions to what guestpass's own rules
        // already took out, never split a token before they see it.
        for rule in crate::leak_rules::rules().candidates(&text) {
            let Some(re) = rule.regex() else {
                continue;
            };
            text = re
                .replace_all(&text, |c: &Captures| {
                    let whole = c.get(0).map_or(0..0, |m| m.range());
                    match rule.secret(c) {
                        Some(v)
                            if !v.as_str().is_empty()
                                && !v.as_str().contains(REDACTED)
                                && !rule.dismissed(v.as_str()) =>
                        {
                            count += 1;
                            format!(
                                "{}{REDACTED}{}",
                                &c[0][..v.start() - whole.start],
                                &c[0][v.end() - whole.start..]
                            )
                        }
                        _ => c[0].to_string(),
                    }
                })
                .into_owned();
        }
        Redacted { text, count }
    }

    fn hidden(input: &str, secret: &str) {
        let r = redact(input);
        assert!(!r.text.contains(secret), "{input} -> {}", r.text);
        assert!(r.count >= 1);
    }

    #[test]
    fn redacts_known_formats() {
        let cases = [
            (
                "token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
                "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            ),
            (
                "npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
                "npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            ),
            ("key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AIzaSyD-1234567890abcdefghijklmnopqrstu",
                "AIzaSyD-1234567890abcdefghijklmnopqrstu",
            ),
            ("sk_live_51HabcdefGHIJKLmnop", "sk_live_51HabcdefGHIJKLmnop"),
            (
                "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
                "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            ),
            ("xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij"),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                "dozjgNryP4J3jVmNHl0w5N",
            ),
            ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
            (
                "git clone https://user:hunter2pass@github.com/x/y",
                "hunter2pass",
            ),
            ("DATABASE_PASSWORD=correcthorse", "correcthorse"),
            ("\"apiKey\": \"q8vZ2mKx91\"", "q8vZ2mKx91"),
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----",
                "b3BlbnNzaC1rZXk",
            ),
            (
                "blob Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A9",
                "Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A9",
            ),
        ];
        for (input, secret) in cases {
            hidden(input, secret);
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for input in [
            "\"integrity\": \"sha512-q9z7SgOH1u7n9QxKwBl0pM1rq4AqDbB0d1nbB3rHzT2xG0nXzqf7nqQwq+Q0RVHhXIjOXxDr5Gk0PjnFvHzNlg==\"",
            "commit 3f9c2e1a7b8d9c0e1f2a3b4c5d6e7f8091a2b3c4",
            "Error: Cannot find module './HmrClientBootstrapper' from src/index.ts:12",
            "vite v7.3.7 building client environment for production...",
            "TOKEN_COUNT=4",
        ] {
            let r = redact(input);
            assert_eq!(r.text, input);
            assert_eq!(r.count, 0, "{input}");
        }
    }

    /// Text made of ordinary words, secrets of each kind and marks written
    /// by hand, in an order that depends only on `seed`.
    fn generated(seed: u64) -> String {
        const PIECES: &[&str] = &[
            "build step ok",
            "[redacted]",
            "token=[redacted]",
            "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "AKIAIOSFODNN7EXAMPLE",
            "sk_live_51HabcdefGHIJKLmnop",
            "password: hunter2hunter2",
            "api_key=\"Zx9Qw8Er7Ty6Ui5Op4\"",
            "Authorization: Bearer abc.def.ghi",
            "Authorization: Bearer [redacted]",
            "https://user:hunter2pass@github.com/x/y",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow [redacted] IBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "dGhpcyBpcyBhIGxvbmcgYmFzZTY0IHZhbHVlIHdpdGggbWl4ZWQgQ2FzZQ==",
            "sha512-dGhpcyBpcyBhIGxvbmcgYmFzZTY0IHZhbHVlIHdpdGggbWl4ZWQgQ2FzZQ==",
            concat!("glpat", "-", "Xk3Lm9Pq2Rs8Tv5Wy1Za"),
            "0123456789abcdef0123456789abcdef01234567",
            "caf\u{e9} \u{1f600}",
        ];
        const JOINS: &[&str] = &[" ", "\n", "=", ": ", "", "\t", ", "];
        let mut state = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let mut next = |below: usize| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            usize::try_from(state >> 33).unwrap_or(0) % below
        };
        let mut text = String::new();
        for _ in 0..(2 + next(12)) {
            text.push_str(PIECES[next(PIECES.len())]);
            text.push_str(JOINS[next(JOINS.len())]);
        }
        text
    }

    #[test]
    fn keeping_track_of_marks_changes_nothing_that_is_sent() {
        for seed in 0..4000 {
            let input = generated(seed);
            let before = redact_as_before(&input);
            let now = redact_marked(&input, Vec::new());
            assert_eq!(now.text, before.text, "{input:?}");
            assert_eq!(now.count, before.count, "{input:?}");
            assert_eq!(redact(&input), before, "{input:?}");
            // Each mark kept track of is a mark, once, in order.
            assert!(
                now.marks.windows(2).all(|pair| pair[0] < pair[1]),
                "{input:?}"
            );
            assert!(
                now.marks
                    .iter()
                    .all(|&at| now.text[at..].starts_with(REDACTED)),
                "{input:?} -> {:?} {:?}",
                now.text,
                now.marks
            );
            assert!(
                now.marks.len() <= usize::try_from(now.count).unwrap(),
                "{input:?}"
            );
            // And no redaction is lost sight of: where something was taken
            // out, a mark is kept track of.
            assert_eq!(
                now.count == 0,
                now.marks.is_empty(),
                "{input:?} -> {:?}",
                now.text
            );
        }
    }

    #[test]
    fn a_mark_written_by_hand_is_not_a_redaction() {
        let token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
        let text = format!("notes: [redacted] by hand\nfound {token} here\nand [redacted] again");
        let out = redact_marked(&text, Vec::new());
        assert_eq!(out.text.matches(REDACTED).count(), 3);
        assert_eq!(out.count, 1);
        assert_eq!(out.marks, [out.text.find("found ").unwrap() + 6]);
        // Written after a name that a rule looks for, it is still not one.
        let out = redact_marked("api_token=[redacted] and more", Vec::new());
        assert_eq!(
            (out.text.as_str(), out.count),
            ("api_token=[redacted] and more", 0)
        );
        assert!(out.marks.is_empty());
        // One an earlier redaction left there is kept, and moves with the
        // text when something before it is taken out.
        let out = redact_marked("api_token=[redacted] and more", vec![10]);
        assert_eq!(out.marks, [10]);
        let text = format!("{token} then [redacted]");
        let out = redact_marked(&text, vec![text.find('[').unwrap()]);
        assert_eq!(out.text, "[redacted] then [redacted]");
        assert_eq!(out.marks, [0, 16]);
        // A mark written by hand, then a real secret, after a name a rule
        // looks for: the rule rewrites both as one mark, which stands for
        // the secret that was taken out.
        let out = redact_marked(&format!("api_token=[redacted]{token} more"), Vec::new());
        assert_eq!(
            (out.text.as_str(), out.count),
            ("api_token=[redacted] more", 1)
        );
        assert_eq!(out.marks, [10]);
        // The same with the secret first.
        let out = redact_marked(&format!("api_token={token}[redacted] more"), Vec::new());
        assert_eq!(
            (out.text.as_str(), out.count),
            ("api_token=[redacted] more", 1)
        );
        assert_eq!(out.marks, [10]);
        // One inside what a later rule takes out whole goes with it.
        let key =
            "-----BEGIN RSA PRIVATE KEY-----\nabc [redacted] def\n-----END RSA PRIVATE KEY-----";
        let out = redact_marked(key, vec![key.find('[').unwrap()]);
        assert_eq!(
            (out.text.as_str(), out.marks.as_slice()),
            ("[redacted]", [0].as_slice())
        );
    }
}
