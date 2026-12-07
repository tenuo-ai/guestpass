//! Makes approved diagnosis text safe to post as the repository's bot
//! (spec §10.5): secrets redacted, and outside code no HTML, no mentions
//! that would notify anyone, no images that would load from elsewhere, and
//! no links except to this repository on GitHub: any other link, inline,
//! by reference, in angle brackets or bare, is shown as code, so a
//! reporter cannot have the bot post a lure under the repository's name.
//!
//! Code is found with a CommonMark parser, not by counting backticks, and
//! the escaped text is parsed again: if anything outside code could still
//! mention, embed or inject HTML, the whole diagnosis is posted as one code
//! block instead. The post job also checks GitHub's own rendering
//! ([`rendered_is_inert`]).

use guestpass_session::review::without_hidden;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

/// GitHub's comment limit is 65,536 characters; leave room for the frame.
const MAX_CHARS: usize = 60_000;

/// `repo`, as `owner/name`, is the only link target kept.
pub fn sanitize(text: &str, repo: &str) -> String {
    render(text, false, Some(repo))
}

/// [`sanitize`] as guestpass 0.1.3 and earlier did it, with links as
/// written: only for checking comments posted then.
pub fn sanitize_links_kept(text: &str) -> String {
    render(text, false, None)
}

/// Like [`sanitize`], but always as one code block.
pub fn sanitize_as_code(text: &str) -> String {
    render(text, true, None)
}

fn render(text: &str, as_code: bool, repo: Option<&str>) -> String {
    let text = guestpass_tools::redact::redact(&without_hidden(text)).text;
    let (text, truncated) = truncate(text.trim_end(), MAX_CHARS);
    let escaped = (!as_code).then(|| escape_outside_code(text, repo));
    let out = match escaped {
        Some(escaped) if escaped.chars().count() <= MAX_CHARS && is_inert(&escaped, repo) => {
            escaped
        }
        _ => code_block(text),
    };
    match truncated {
        true => format!("{out}\n\n*(truncated)*"),
        false => out,
    }
}

/// The text as one fenced code block, which GitHub renders as written: the
/// fence is longer than any run of backticks inside it.
fn code_block(text: &str) -> String {
    let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}text\n{text}\n{fence}")
}

/// Whether GitHub's HTML for a comment has no mentions, no images other
/// than its own emoji, and no links except within the page, to `repo`'s
/// issues, pull requests and discussions, and to its workflow runs (which
/// the bot links itself).
pub fn rendered_is_inert(html: &str, repo: &str) -> bool {
    !html.contains("user-mention")
        && !html.contains("team-mention")
        && html.match_indices("<img").all(|(i, _)| {
            html[i..]
                .split('>')
                .next()
                .is_some_and(|tag| tag.contains("class=\"emoji\""))
        })
        && html.match_indices("<a ").all(|(i, _)| {
            let tag = html[i..].split('>').next().unwrap_or_default();
            match tag.split_once("href=\"") {
                None => true,
                Some((_, rest)) => {
                    let href = rest
                        .split('"')
                        .next()
                        .unwrap_or_default()
                        .replace("&amp;", "&");
                    href.starts_with('#') || allowed(&href, repo) || is_run_link(&href, repo)
                }
            }
        })
}

/// Whether `dest` is one of this repository's own pages that a diagnosis
/// may link: the repository, an issue, a pull request or a discussion,
/// optionally with an anchor. Nothing else is: not relative links (they
/// resolve against the comment's page), not paths with dot segments in any
/// spelling (a browser resolves them out of the repository), and not file,
/// commit or download pages, which can serve content pushed to a fork.
fn allowed(dest: &str, repo: &str) -> bool {
    match repo_path(dest, repo) {
        Some(rest) => match rest.as_slice() {
            [] => true,
            [kind, number] => {
                matches!(kind.as_str(), "issues" | "pull" | "discussions")
                    && !number.is_empty()
                    && number.bytes().all(|b| b.is_ascii_digit())
            }
            _ => false,
        },
        None => false,
    }
}

/// A link to one of `repo`'s workflow runs, as the bot writes it.
fn is_run_link(dest: &str, repo: &str) -> bool {
    repo_path(dest, repo).is_some_and(|rest| {
        matches!(rest.as_slice(), [actions, runs, id]
            if actions == "actions" && runs == "runs" && !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// The path segments of `dest` after `https://github.com/<repo>`, lower
/// case, when `dest` is a plain https URL on github.com under `repo` with no
/// query, user, port or dot segment. A trailing anchor is allowed.
fn repo_path(dest: &str, repo: &str) -> Option<Vec<String>> {
    let dest = dest.trim();
    let rest = dest
        .get(..19)
        .filter(|p| p.eq_ignore_ascii_case("https://github.com/"))
        .map(|_| &dest[19..])?;
    let (path, _anchor) = rest.split_once('#').unwrap_or((rest, ""));
    // Anything a browser or URL parser could read as another host, a query
    // or another separator.
    if path.contains(['?', '\\', '@', ':', ';']) {
        return None;
    }
    let segments: Vec<String> = path
        .split('/')
        .map(|s| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .to_ascii_lowercase()
        })
        .collect();
    if segments.iter().any(|s| {
        s == "."
            || s == ".."
            || s.contains(['/', '\\', '?', '#', '@', ':'])
            || s.chars().any(char::is_whitespace)
    }) {
        return None;
    }
    let mut segments = segments.into_iter();
    let want: Vec<String> = repo.split('/').map(str::to_ascii_lowercase).collect();
    let (owner, name) = (segments.next()?, segments.next()?);
    if [owner, name] != [want.first()?.clone(), want.get(1)?.clone()] {
        return None;
    }
    let rest: Vec<String> = segments.collect();
    // A trailing slash is the same page.
    let rest = match rest.as_slice() {
        [head @ .., last] if last.is_empty() => head.to_vec(),
        _ => rest,
    };
    rest.iter().all(|s| !s.is_empty()).then_some(rest)
}

/// `text` as an inline code span, whatever backticks it holds.
pub(crate) fn code_span(text: &str) -> String {
    let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let pad = if text.starts_with('`') || text.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// Bare URLs as GitHub links them (`https://…`, `www.…`), each shown as
/// code unless it is `repo`'s, and the rest escaped as [`plain`] text.
fn plain_with_urls(text: &str, repo: Option<&str>) -> String {
    let Some(repo) = repo else {
        return plain(text);
    };
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in bare_urls(text) {
        out.push_str(&plain(&text[at..m.start()]));
        match allowed(m.as_str(), repo) {
            true => out.push_str(&plain(m.as_str())),
            false => out.push_str(&code_span(m.as_str())),
        }
        at = m.end();
    }
    out.push_str(&plain(&text[at..]));
    out
}

/// Bare URLs as GitHub links them, without trailing punctuation. GitHub
/// links one after `_` too, which `\b` would not see, so a URL starts
/// anywhere not after a letter or digit; and it reads `&gt;` as part of
/// the URL, so `>` does not end one.
fn bare_urls(text: &str) -> impl Iterator<Item = regex::Match<'_>> {
    static URL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    URL.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)(?:^|[^a-z0-9])((?:[a-z][a-z0-9+.\-]*://|www\.)[^\s<`]*[^\s<`.,:;!?'")\]*_~])"#,
        )
        .unwrap_or_else(|e| panic!("{e}"))
    })
    .captures_iter(text)
    .filter_map(|c| c.get(1))
}

/// A link whose target is not `repo`'s, as its text and its target in
/// code: `text (`https://…`)`. `source` is the link as written.
fn neutralized_link(source: &str, dest: &str, repo: Option<&str>) -> String {
    let inner = match source.strip_prefix('[') {
        // The text up to the matching `]`, nested brackets included.
        Some(rest) => {
            let mut depth = 1;
            let mut escaped = false;
            let end = rest.char_indices().find_map(|(i, c)| {
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '[') => depth += 1,
                    (false, ']') => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => {}
                }
                None
            });
            end.map_or("", |e| &rest[..e])
        }
        // An autolink, `<https://…>`: its text is its target.
        None => "",
    };
    match inner.trim().is_empty() {
        true => code_span(dest),
        false => format!(
            "{} ({})",
            plain_with_urls(inner, repo)
                .replace('[', "\\[")
                .replace(']', "\\]"),
            code_span(dest)
        ),
    }
}

fn options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES
}

fn truncate(text: &str, max: usize) -> (&str, bool) {
    match text.char_indices().nth(max) {
        Some((cut, _)) => (&text[..cut], true),
        None => (text, false),
    }
}

/// Escapes the text outside code spans and code blocks. With `repo`,
/// links to anywhere else are shown as code.
fn escape_outside_code(text: &str, repo: Option<&str>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (event, range) in Parser::new_ext(text, options()).into_offset_iter() {
        if range.start < at {
            continue;
        }
        match &event {
            Event::Code(_) | Event::Start(Tag::CodeBlock(_)) => {
                out.push_str(&plain_with_urls(&text[at..range.start], repo));
                out.push_str(&text[range.clone()]);
                at = range.end;
            }
            Event::Start(Tag::Link { dest_url, .. })
                if repo.is_some_and(|r| !allowed(dest_url, r)) =>
            {
                out.push_str(&plain_with_urls(&text[at..range.start], repo));
                out.push_str(&neutralized_link(&text[range.clone()], dest_url, repo));
                at = range.end;
            }
            _ => {}
        }
    }
    out.push_str(&plain_with_urls(&text[at..], repo));
    out
}

/// Text outside code. `&` is escaped too, so no character reference can
/// spell out what the others remove.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            // A zero-width space keeps the text but not the notification.
            '@' => out.push_str("@\u{200b}"),
            '!' if chars.peek() == Some(&'[') => out.push_str("!\\"),
            _ => out.push(c),
        }
    }
    out
}

/// Whether nothing outside code, as a CommonMark parser reads the text, is
/// HTML, an image, a mention, or (with `repo`) a link or bare URL to
/// anywhere else. Links are made safe by [`escape_outside_code`], but the
/// code spans it adds can pair with a stray backtick and leave another URL
/// outside code; GitHub's rendering is checked too.
fn is_inert(markdown: &str, repo: Option<&str>) -> bool {
    let mut text = String::new();
    let mut in_code_block = false;
    for event in Parser::new_ext(markdown, options()) {
        match event {
            Event::Start(Tag::Link { ref dest_url, .. })
                if repo.is_some_and(|r| !allowed(dest_url, r)) =>
            {
                return false;
            }
            Event::Start(Tag::CodeBlock(_)) => in_code_block = true,
            Event::End(TagEnd::CodeBlock) => in_code_block = false,
            Event::Text(_) if in_code_block => {}
            // Adjacent text events are read together, as GitHub reads them.
            Event::Text(t) => {
                text.push_str(&t);
                continue;
            }
            Event::Html(_) | Event::InlineHtml(_) | Event::Start(Tag::Image { .. }) => {
                return false;
            }
            _ => {}
        }
        if has_mention(&text) || has_foreign_url(&text, repo) {
            return false;
        }
        text.clear();
    }
    !has_mention(&text) && !has_foreign_url(&text, repo)
}

fn has_foreign_url(text: &str, repo: Option<&str>) -> bool {
    repo.is_some_and(|repo| bare_urls(text).any(|m| !allowed(m.as_str(), repo)))
}

fn has_mention(text: &str) -> bool {
    text.match_indices('@').any(|(i, _)| {
        text[i + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{allowed, rendered_is_inert, sanitize as sanitize_for};

    const REPO: &str = "acme/app";

    fn sanitize(text: &str) -> String {
        sanitize_for(text, REPO)
    }

    #[test]
    fn text_outside_code_cannot_notify_embed_or_hide() {
        let out = sanitize("cc @octocat <!-- hidden --> ![x](https://t.example/p.png) & more");
        assert_eq!(
            out,
            "cc @\u{200b}octocat &lt;!-- hidden --&gt; !\\[x](`https://t.example/p.png`) &amp; more"
        );
    }

    #[test]
    fn code_is_left_as_written() {
        let text = "Run `npm i @acme/ui<2`:\n```\n<div>@scope/pkg</div>\n```";
        assert_eq!(sanitize(text), text);
    }

    #[test]
    fn an_unclosed_span_does_not_shield_html() {
        assert_eq!(sanitize("`<img src=x>"), "`&lt;img src=x&gt;");
    }

    /// Each of these once made the backtick count disagree with GitHub,
    /// which rendered a live mention or image.
    #[test]
    fn markdown_that_only_looks_like_code_is_escaped() {
        for text in [
            "escaped: \\` @octocat <b>bold</b> \\` end",
            "    ```\n@octocat ![x](https://example.com/p.png)",
            "~~~\nin a tilde fence\n~~~\nafter @octocat",
            "&#64;octocat and @&#111;ctocat",
        ] {
            let out = sanitize(text);
            assert!(!out.contains("@octocat"), "{text:?} -> {out:?}");
            assert!(
                !out.contains("<b>") && !out.contains("!["),
                "{text:?} -> {out:?}"
            );
            assert!(!out.contains("&#"), "{text:?} -> {out:?}");
        }
    }

    #[test]
    fn the_code_form_fences_past_any_backticks() {
        let out = super::sanitize_as_code("a ```` b @octocat <b>");
        assert_eq!(out, "`````text\na ```` b @octocat <b>\n`````");
    }

    #[test]
    fn hidden_characters_are_removed() {
        assert_eq!(sanitize("a\u{202e}b\u{1b}[8mc"), "ab[8mc");
    }

    #[test]
    fn secrets_are_redacted_even_in_code() {
        let out = sanitize("`token = ghp_0123456789abcdefghijABCDEFGHIJ0123456789`");
        assert!(!out.contains("ghp_0123"), "{out}");
    }

    #[test]
    fn github_rendering_is_checked_for_mentions_and_images() {
        assert!(rendered_is_inert(
            r#"<p>ok <img class="emoji" alt=":+1:" src="x"> <code>@a</code></p>"#,
            REPO
        ));
        assert!(!rendered_is_inert(
            r#"<a class="user-mention notranslate" href="https://github.com/octocat">@octocat</a>"#,
            REPO
        ));
        assert!(!rendered_is_inert(
            r#"<img src="https://camo.githubusercontent.com/x">"#,
            REPO
        ));
    }

    /// Every link a CommonMark parser finds in `out`, and every bare URL
    /// GitHub would link outside code, must be this repository's.
    fn only_repo_links(out: &str) -> Result<(), String> {
        use pulldown_cmark::{Event, Parser, Tag, TagEnd};
        let url =
            regex::Regex::new(r"(?i)(?:^|[^a-z0-9])((?:[a-z][a-z0-9+.\-]*://|www\.)\S+)").unwrap();
        let mut in_code = false;
        for event in Parser::new_ext(out, super::options()) {
            match event {
                Event::Start(Tag::CodeBlock(_)) => in_code = true,
                Event::End(TagEnd::CodeBlock) => in_code = false,
                Event::Start(Tag::Link { dest_url, .. }) if !super::allowed(&dest_url, REPO) => {
                    return Err(format!("link to {dest_url}"));
                }
                Event::Text(t) if !in_code => {
                    if let Some(m) = url.captures(&t).and_then(|c| c.get(1))
                        && !super::allowed(m.as_str(), REPO)
                    {
                        return Err(format!("bare {}", m.as_str()));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[test]
    fn links_elsewhere_are_shown_as_code() {
        for text in [
            "[click here](https://evil.example/login)",
            "[click][r]\n\n[r]: https://evil.example/login",
            "[r]\n\n[r]: https://evil.example/login",
            "<https://evil.example/login>",
            "see https://evil.example/login.",
            "see www.evil.example/login now",
            "SEE HTTPS://EVIL.EXAMPLE/LOGIN",
            "[x](https&#58;//evil.example)",
            "[a [b] c](https://evil.example)",
            "[x](/evil-org/repo) and [y](../../evil-org/repo)",
            "[x](javascript:alert(1))",
            "[x](https://github.com/acme/app.evil.example/)",
            "[x](https://github.com/acme/other/issues/1)",
            "[x]( https://evil.example )",
            "[`code`](https://evil.example)",
            "<mailto:someone@evil.example>",
            // Found by fuzzing: the spans around the first URL paired with
            // the stray backtick and left the second outside code.
            "[x](https://evil.example/a `b(https://evil.example/c)",
            // Found by fuzzing: GitHub links a URL after `_`.
            "see snake_https://evil.example/login and x__www.evil.example now",
            // Found by fuzzing: `>` is escaped, and GitHub links past it.
            "see https://github.com/acme/app***>x now",
        ] {
            let out = sanitize(text);
            assert_eq!(only_repo_links(&out), Ok(()), "{text:?} -> {out:?}");
        }
        let out = sanitize("[click here](https://evil.example/login)");
        assert_eq!(out, "click here (`https://evil.example/login`)");
        let out = sanitize("see https://evil.example/login.");
        assert_eq!(out, "see `https://evil.example/login`.");
    }

    #[test]
    fn links_to_this_repository_stay_links() {
        let text = "See [#12](https://github.com/acme/app/issues/12), https://github.com/Acme/App/pull/3 and [the repo](https://github.com/acme/app#readme)";
        assert_eq!(sanitize(text), text);
    }

    /// Paths a browser resolves out of the repository, and pages that can
    /// serve content from a fork, are not this repository's.
    #[test]
    fn only_plain_repository_pages_are_allowed() {
        for dest in [
            "https://github.com/acme/app/../../evil-org/tool/releases/download/v1/fix.sh",
            "https://github.com/acme/app/%2e%2e/%2E%2E/login/oauth/authorize?client_id=x",
            "https://github.com/acme/app/./issues/1",
            "https://github.com/acme/app/issues/1/..",
            "https://github.com/acme/app/raw/0123abc/fix.sh",
            "https://github.com/acme/app/blob/main/x.ts",
            "https://github.com/acme/app/tree/main",
            "https://github.com/acme/app/commit/0123abc",
            "https://github.com/acme/app/compare/a...b",
            "https://github.com/acme/app/releases/download/v1/x",
            "https://github.com/acme/app?x=1",
            "https://github.com/acme/app/issues/1?x=1",
            "https://github.com/acme/app/issues/abc",
            "https://github.com/acme/app\\..\\..\\evil",
            "https://github.com/acme/app/issues/1%2f..%2f..%2fevil",
            "https://github.com:443/acme/app",
            "https://user@github.com/acme/app",
            "https://github.com/login/oauth/authorize",
            "http://github.com/acme/app",
        ] {
            assert!(!allowed(dest, REPO), "{dest}");
            // GitHub's autolinks drop trailing dots, as the sanitizer does,
            // so a bare URL ending in `..` links the page before them.
            let bare = match dest.ends_with('.') {
                true => String::new(),
                false => format!(" and {dest}"),
            };
            let out = sanitize(&format!("[x]({dest}){bare}"));
            assert_eq!(only_repo_links(&out), Ok(()), "{dest} -> {out}");
        }
        for dest in [
            "https://github.com/acme/app",
            "https://github.com/acme/app/",
            "https://github.com/ACME/App/issues/12",
            "https://github.com/acme/app/pull/3#discussion_r1",
            "https://github.com/acme/app/discussions/7",
        ] {
            assert!(allowed(dest, REPO), "{dest}");
        }
    }

    #[test]
    fn github_rendering_is_checked_for_links() {
        assert!(rendered_is_inert(
            r##"<h2><a id="x" class="anchor" href="#x"></a>T</h2><a href="https://github.com/acme/app/issues/3">#3</a>"##,
            REPO
        ));
        assert!(rendered_is_inert(
            r#"<a href="https://github.com/acme/app/actions/runs/123">workflow run</a>"#,
            REPO
        ));
        for html in [
            r#"<a href="https://evil.example">x</a>"#,
            r#"<a href="https://github.com/acme/other/issues/1">x</a>"#,
            r#"<a rel="nofollow" href="HTTPS://EVIL.EXAMPLE">x</a>"#,
            r#"<a href="https://github.com/acme/app/../../evil-org/x">x</a>"#,
            r#"<a href="https://github.com/acme/app/raw/abc/fix.sh">x</a>"#,
        ] {
            assert!(!rendered_is_inert(html, REPO), "{html}");
        }
    }
}
