//! Checks a draft's evidence against the session (spec §10.7): the
//! reporter's machine holds every output the bot saw, so before the review
//! it checks what the draft's Evidence section says. Each evidence item's
//! first code span should name a file or command the bot used, a stated
//! exit code should be one that command gave, and excerpts in code spans
//! should appear in its output. Results are shown with the passages and
//! signed with the approval.

use crate::review::Passage;
use guestpass_manifest::Target;
use guestpass_tools::ToolOutput;
use serde::{Deserialize, Serialize};

/// One check of one passage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// 1-based passage ID.
    pub passage: u32,
    pub ok: bool,
    pub note: String,
}

/// An item the bot called, with its output if it produced one.
#[derive(Debug, Clone)]
pub struct Used {
    pub target: Target,
    pub output: Option<ToolOutput>,
}

/// Shortest code span checked as an excerpt, unless it has a space.
const MIN_EXCERPT_CHARS: usize = 20;
const MAX_NOTE_CHARS: usize = 80;

/// Checks the Evidence section of `passages` against what the bot used.
/// `offered` is every item in the manifest, to tell an unused item from a
/// name that is not an item at all.
pub fn check(passages: &[Passage], used: &[Used], offered: &[Target]) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut in_evidence = false;
    let mut named: Vec<&Used> = Vec::new();
    for (passage, id) in passages.iter().zip(1u32..) {
        let text = passage.text.trim();
        if passage.prefix.is_empty() && text.starts_with("**") {
            in_evidence = text.starts_with("**Evidence");
            continue;
        }
        if !in_evidence {
            continue;
        }
        let mut add = |ok: bool, note: String| {
            checks.push(Check {
                passage: id,
                ok,
                note,
            })
        };
        if let Some(fenced) = text.strip_prefix("```") {
            // An output block under the last named item.
            let body = fenced.split_once('\n').map_or("", |(_, b)| b);
            let body = body.trim_end().trim_end_matches("```");
            for line in body.lines().filter(|l| l.trim().chars().count() >= 8) {
                add_excerpt(&mut add, line, &named, used);
            }
            continue;
        }
        if passage.prefix.is_empty() {
            continue;
        }
        let spans = code_spans(text);
        let Some(first) = spans.first() else {
            continue;
        };
        named = used.iter().filter(|u| refers(first, &u.target)).collect();
        if named.is_empty() {
            if offered.iter().any(|t| refers(first, t)) {
                add(
                    false,
                    format!("`{}` was not used in this session", short(first)),
                );
            }
        } else {
            let runs = named
                .iter()
                .filter(|u| matches!(u.target, Target::Run { .. }))
                .count();
            let times = match runs {
                0 | 1 => String::new(),
                n => format!(" ({n} times)"),
            };
            let verb = match named[0].target {
                Target::Run { .. } => "was run",
                Target::Read { .. } => "was read",
                Target::List { .. } => "was listed",
                _ => "was used",
            };
            add(true, format!("`{}` {verb}{times}", short(first)));
            for stated in exit_codes(text) {
                let codes: Vec<i32> = named
                    .iter()
                    .filter_map(|u| match &u.output {
                        Some(ToolOutput::Run { exit_code, .. }) => *exit_code,
                        _ => None,
                    })
                    .collect();
                if codes.is_empty() {
                    continue;
                }
                match codes.contains(&stated) {
                    true => add(true, format!("exit code {stated} matches")),
                    false => add(
                        false,
                        format!(
                            "exit code {stated} is stated, but it exited {}",
                            codes
                                .iter()
                                .map(i32::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
                }
            }
        }
        for span in spans.iter().skip(1) {
            let excerpt = span.contains(' ') || span.chars().count() >= MIN_EXCERPT_CHARS;
            if excerpt && !used.iter().any(|u| refers(span, &u.target)) {
                add_excerpt(&mut add, span, &named, used);
            }
        }
    }
    checks
}

fn add_excerpt(add: &mut impl FnMut(bool, String), excerpt: &str, named: &[&Used], used: &[Used]) {
    let corpus: Vec<String> = match named.is_empty() {
        true => used
            .iter()
            .filter_map(|u| u.output.as_ref())
            .map(text_of)
            .collect(),
        false => named
            .iter()
            .filter_map(|u| u.output.as_ref())
            .map(text_of)
            .collect(),
    };
    let found = corpus.iter().any(|text| contains_excerpt(text, excerpt));
    let place = match named.first() {
        Some(u) => format!("the output of `{}`", short(&name(&u.target))),
        None => "any output".into(),
    };
    match found {
        true => add(true, format!("`{}` is in {place}", short(excerpt))),
        false => add(false, format!("`{}` is not in {place}", short(excerpt))),
    }
}

/// Whether `excerpt` appears in `text`, ignoring differences in
/// whitespace; an ellipsis may stand for any text in between.
fn contains_excerpt(text: &str, excerpt: &str) -> bool {
    let text = squash(text);
    let mut from = 0;
    for part in excerpt.split(['…']).flat_map(|p| p.split("...")) {
        let part = squash(part);
        if part.is_empty() {
            continue;
        }
        match text[from..].find(&part) {
            Some(at) => from += at + part.len(),
            None => return false,
        }
    }
    true
}

fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every string and number in an output, one per line.
fn text_of(output: &ToolOutput) -> String {
    fn walk(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            serde_json::Value::Number(n) => {
                out.push_str(&n.to_string());
                out.push('\n');
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            serde_json::Value::Object(fields) => fields.values().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = String::new();
    if let Ok(value) = serde_json::to_value(output) {
        walk(&value, &mut out);
    }
    out
}

/// The name a draft would use for a target.
fn name(target: &Target) -> String {
    match target {
        Target::Mcp { server, tool, .. } => format!("{server}/{tool}"),
        Target::EnvInfo => "env_info".into(),
        Target::List { path, .. } | Target::Read { path, .. } | Target::Stat { path } => {
            path.clone()
        }
        Target::Run { argv, .. } => argv.join(" "),
        Target::Remote { argv, host, .. } => format!("{} on {}", argv.join(" "), host.alias),
        Target::SignIn { hosts, .. } => format!(
            "sign-in to {}",
            hosts
                .iter()
                .map(|h| h.alias.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Whether a code span names `target`: its path, or its command line with
/// or without the directory of the program.
fn refers(span: &str, target: &Target) -> bool {
    let span = squash(span);
    let span = span.strip_prefix("./").unwrap_or(&span);
    match target {
        Target::Mcp { .. } | Target::Remote { .. } | Target::SignIn { .. } => false,
        Target::EnvInfo => span == "env_info",
        Target::List { path, .. } => span == path || (path == "." && span.is_empty()),
        Target::Read { path, .. } | Target::Stat { path } => span == path,
        Target::Run { argv, .. } => {
            let full = argv.join(" ");
            let program = argv[0].rsplit('/').next().unwrap_or(&argv[0]);
            let short = std::iter::once(program)
                .chain(argv[1..].iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join(" ");
            span == full || span == short
        }
    }
}

/// Inline code spans, outside fenced blocks.
fn code_spans(text: &str) -> Vec<String> {
    let mut spans = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let ticks = rest[start..].chars().take_while(|c| *c == '`').count();
        let open = &rest[start..start + ticks];
        let after = &rest[start + ticks..];
        match after.find(open) {
            Some(end) => {
                let span = after[..end].trim();
                if !span.is_empty() {
                    spans.push(span.to_string());
                }
                rest = &after[end + ticks..];
            }
            None => break,
        }
    }
    spans
}

/// Exit codes stated outside code spans: "exit 1", "exit code 1", "exited
/// 1", "exited with 1", "exit status 1".
fn exit_codes(text: &str) -> Vec<i32> {
    let mut plain = String::new();
    for (i, part) in text.split('`').enumerate() {
        if i % 2 == 0 {
            plain.push_str(part);
            plain.push(' ');
        }
    }
    let lower = plain.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| !w.is_empty())
        .collect();
    let mut codes = Vec::new();
    for (i, word) in words.iter().enumerate() {
        if *word != "exit" && *word != "exited" {
            continue;
        }
        let mut j = i + 1;
        while words
            .get(j)
            .is_some_and(|w| matches!(*w, "code" | "status" | "with"))
        {
            j += 1;
        }
        if let Some(code) = words.get(j).and_then(|w| w.parse::<i32>().ok()) {
            codes.push(code);
        }
    }
    codes.dedup();
    codes
}

fn short(text: &str) -> String {
    let text = squash(text);
    match text.chars().count() > MAX_NOTE_CHARS {
        true => format!("{}…", text.chars().take(MAX_NOTE_CHARS).collect::<String>()),
        false => text,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::review::split_passages;
    use guestpass_manifest::{FileId, Network};

    fn run(argv: &[&str], exit: i32, stderr: &str) -> Used {
        Used {
            target: Target::Run {
                argv: argv.iter().map(|s| s.to_string()).collect(),
                params: Default::default(),
                host_grants: None,
                binary_sha256: "00".into(),
                cwd: ".".into(),
                timeout_s: 60,
                network: Network::Offline,
                env: Default::default(),
            },
            output: Some(ToolOutput::Run {
                exit_code: Some(exit),
                stdout: String::new(),
                stderr: stderr.into(),
                redactions: 0,
                isolation: String::new(),
                stopped: None,
            }),
        }
    }

    fn read(path: &str, text: &str) -> Used {
        Used {
            target: Target::Read {
                path: path.into(),
                max_bytes: 1,
                file_id: FileId { dev: 0, ino: 0 },
            },
            output: Some(ToolOutput::Read {
                text: Some(text.into()),
                size: text.len() as u64,
                truncated: false,
                redactions: 0,
            }),
        }
    }

    fn notes(draft: &str, used: &[Used], offered: &[Target]) -> Vec<(u32, bool, String)> {
        check(&split_passages(draft), used, offered)
            .into_iter()
            .map(|c| (c.passage, c.ok, c.note))
            .collect()
    }

    #[test]
    fn named_items_exit_codes_and_excerpts_are_checked() {
        let used = [
            run(
                &["npm", "run", "start"],
                1,
                "Error: DATABASE_URL is not set (see .env)\n    at connect (src/db.mjs:3)",
            ),
            read("package.json", r#"{"scripts":{"start":"node app.mjs"}}"#),
        ];
        let draft = "**Environment:** Node 22\n\n**Evidence**\n\
            - `npm run start`: exit code 1, `Error: DATABASE_URL is not set (see .env)`\n\
            - `package.json`: the start script is `node app.mjs`, not `node --env-file=.env app.mjs`\n\
            - `npm run start` exited 0 the second time\n\n\
            **Finding:** reproduced, `this is not checked at all`";
        assert_eq!(
            notes(draft, &used, &[]),
            [
                (3, true, "`npm run start` was run".into()),
                (3, true, "exit code 1 matches".into()),
                (
                    3,
                    true,
                    "`Error: DATABASE_URL is not set (see .env)` is in the output of `npm run start`"
                        .into()
                ),
                (4, true, "`package.json` was read".into()),
                (4, true, "`node app.mjs` is in the output of `package.json`".into()),
                (
                    4,
                    false,
                    "`node --env-file=.env app.mjs` is not in the output of `package.json`".into()
                ),
                (5, true, "`npm run start` was run".into()),
                (5, false, "exit code 0 is stated, but it exited 1".into()),
            ]
        );
    }

    #[test]
    fn unused_items_ellipses_and_short_names() {
        let used = [run(
            &["node_modules/.bin/jest", "--ci"],
            1,
            "FAIL a.test.js\n  ● renders\n\n  TypeError: x is not a function",
        )];
        let offered = [used[0].target.clone(), read("jest.config.js", "").target];
        let draft = "**Evidence**\n\
            - `jest --ci` (exit 1): `FAIL a.test.js … TypeError: x is not a function`\n\
            - `jest.config.js`: unset\n\
            - `.env`: not read";
        assert_eq!(
            notes(draft, &used, &offered),
            [
                (2, true, "`jest --ci` was run".into()),
                (2, true, "exit code 1 matches".into()),
                (
                    2,
                    true,
                    "`FAIL a.test.js … TypeError: x is not a function` is in the output of `node_modules/.bin/jest --ci`"
                        .into()
                ),
                (3, false, "`jest.config.js` was not used in this session".into()),
            ]
        );
    }

    #[test]
    fn exit_code_phrasing() {
        assert_eq!(
            exit_codes("exit code 1, then exited with 2 and exit status -1"),
            [1, 2, -1]
        );
        assert_eq!(
            exit_codes("`exit 3` is a command; the exit was clean"),
            Vec::<i32>::new()
        );
    }
}
