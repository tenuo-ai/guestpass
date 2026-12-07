//! The comment sanitizer (spec §10.5), on approved diagnosis text.
//!
//! Invariants, checked by parsing the output again rather than trusting the
//! sanitizer's own check: outside code there is no HTML, no image, no
//! mention, and no link or bare URL except to this repository; its HTML
//! rendering passes the post job's check; and the code-block form shows the
//! (redacted) text exactly as written.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

#[allow(dead_code)]
#[path = "../../crates/guestpass/src/sanitize.rs"]
mod sanitize;

const REPO: &str = "acme/app";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let out = sanitize::sanitize(text, REPO);
    assert_inert(&out);
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, Parser::new_ext(&out, options()));
    assert!(
        sanitize::rendered_is_inert(&html, REPO),
        "{out:?} renders as {html:?}"
    );

    let code = sanitize::sanitize_as_code(text);
    let shown =
        guestpass_tools::redact::redact(&guestpass_session::review::without_hidden(text)).text;
    let shown = shown.trim_end();
    let (code, truncated) = match code.strip_suffix("\n\n*(truncated)*") {
        Some(code) => (code, true),
        None => (code.as_str(), false),
    };
    let mut blocks = Vec::new();
    let mut inside = None;
    for event in Parser::new_ext(code, options()) {
        match event {
            Event::Start(Tag::CodeBlock(_)) => inside = Some(String::new()),
            Event::End(TagEnd::CodeBlock) => blocks.extend(inside.take()),
            Event::Text(t) => match &mut inside {
                Some(block) => block.push_str(&t),
                None => panic!("text outside the code block: {code:?}"),
            },
            Event::Start(_) | Event::End(_) => {}
            other => panic!("{other:?} in {code:?}"),
        }
    }
    assert_eq!(blocks.len(), 1, "{code:?}");
    let block = blocks[0].strip_suffix('\n').unwrap_or(&blocks[0]);
    match truncated {
        false => assert_eq!(block, shown),
        true => assert!(
            shown.starts_with(block),
            "{block:?} is not a prefix of {shown:?}"
        ),
    }
});

fn options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES
}

/// A link target this repository's bot may post.
fn repo_link(dest: &str) -> bool {
    let dest = dest.trim().to_ascii_lowercase();
    let prefix = format!("https://github.com/{REPO}");
    dest.strip_prefix(&prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with('#'))
}

/// A bare URL at the start of `from`, as an autolinker reads it (trailing
/// punctuation is not part of it), must be this repository's. `host` is
/// where its domain starts.
fn assert_repo_url(from: &str, host: usize, markdown: &str) {
    // Linked only with a valid domain after `://` or `www.` (GFM): labels of
    // letters, digits, `_` and `-`, no `_` in the last two.
    let rest = &from[host..];
    let domain = &rest[..rest
        .find(|c: char| !(c.is_alphanumeric() || "_-.".contains(c)))
        .unwrap_or(rest.len())];
    let labels: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    let valid = domain.chars().any(|c| c.is_alphanumeric())
        && labels.iter().rev().take(2).all(|l| !l.contains('_'));
    if !valid {
        return;
    }
    let url = from
        .split(|c: char| c.is_whitespace() || c == '<' || c == '`')
        .next()
        .unwrap_or_default()
        .trim_end_matches(|c| ".,:;!?'\")]*_~".contains(c));
    assert!(
        repo_link(url),
        "a bare URL outside code in {markdown:?}: {url:?}"
    );
}

fn assert_inert(markdown: &str) {
    let mut text = String::new();
    let mut code_block = false;
    let check = |text: &str| {
        // A mention: `@` then a login character, as GitHub links it.
        for (i, _) in text.match_indices('@') {
            let next = text[i + 1..].chars().next();
            assert!(
                !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-'),
                "a mention outside code in {markdown:?}"
            );
        }
        // A bare URL GitHub would link (GFM's autolinks): `http://`,
        // `https://`, `ftp://` or `www.` at the start of a word.
        let lower = text.to_ascii_lowercase();
        for (i, _) in lower.match_indices("://") {
            for scheme in ["http", "https", "ftp"] {
                let Some(start) = i.checked_sub(scheme.len()) else {
                    continue;
                };
                if lower.get(start..i) == Some(scheme)
                    && !lower[..start].ends_with(|c: char| c.is_ascii_alphanumeric())
                {
                    assert_repo_url(&lower[start..], i + 3 - start, markdown);
                }
            }
        }
        for (i, _) in lower.match_indices("www.") {
            if !lower[..i].ends_with(|c: char| c.is_ascii_alphanumeric()) {
                assert_repo_url(&lower[i..], 4, markdown);
            }
        }
    };
    for event in Parser::new_ext(markdown, options()) {
        match event {
            Event::Html(h) | Event::InlineHtml(h) => panic!("HTML {h:?} in {markdown:?}"),
            Event::Start(Tag::Image { dest_url, .. }) => {
                panic!("an image {dest_url:?} in {markdown:?}")
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                assert!(
                    repo_link(&dest_url),
                    "a link to {dest_url:?} in {markdown:?}"
                )
            }
            Event::Start(Tag::CodeBlock(_)) => code_block = true,
            Event::End(TagEnd::CodeBlock) => code_block = false,
            Event::Text(t) if !code_block => {
                text.push_str(&t);
                continue;
            }
            _ => {}
        }
        check(&text);
        text.clear();
    }
    check(&text);
}
