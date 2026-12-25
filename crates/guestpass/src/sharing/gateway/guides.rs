//! The repository's guides, shown on the gateway's own site. Each page is
//! the Markdown file in the repository, rendered as it is: the site and the
//! repository cannot say different things.
use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, TagEnd, html};

struct Guide {
    slug: &'static str,
    title: &'static str,
    about: &'static str,
    /// Where the file is in the repository.
    path: &'static str,
    source: &'static str,
}

const GUIDES: &[Guide] = &[
    Guide {
        slug: "throwaway-box",
        title: "Run your agent unattended in a container, with your laptop's tools",
        about: "Keep your host files, gh login, Kubernetes cluster, staging database and local MCP servers on your machine while an agent runs in Docker or on a VPS.",
        path: "docs/throwaway-agent-box.md",
        source: include_str!("../../../../../docs/throwaway-agent-box.md"),
    },
    Guide {
        slug: "ci-debugging",
        title: "Debug a failing GitHub Actions job with Claude Code",
        about: "Keep a failed Linux or macOS runner for your own agent, with the files and commands you list, a job summary and a signed record.",
        path: "docs/ci-debugging.md",
        source: include_str!("../../../../../docs/ci-debugging.md"),
    },
    Guide {
        slug: "remote-host",
        title: "Expose a container or remote VM as a scoped MCP server",
        about: "Inspect logs, files and exact diagnostic commands inside a running container, staging VM or headless server without SSH or a shell.",
        path: "docs/remote-host.md",
        source: include_str!("../../../../../docs/remote-host.md"),
    },
    Guide {
        slug: "sharing",
        title: "Send and receive a guestpass",
        about: "Share files, commands or MCP tools with a guest, on a laptop or a server.",
        path: "docs/multi-user-sharing.md",
        source: include_str!("../../../../../docs/multi-user-sharing.md"),
    },
    Guide {
        slug: "github",
        title: "Guestpass for a GitHub repository",
        about: "Let your repository's bot ask a reporter for a guestpass and post a diagnosis they reviewed.",
        path: "docs/github-triage.md",
        source: include_str!("../../../../../docs/github-triage.md"),
    },
    Guide {
        slug: "kubernetes",
        title: "Guestpass for a Kubernetes application",
        about: "Give an agent read-only access to one deployment in one namespace.",
        path: "docs/kubernetes-support.md",
        source: include_str!("../../../../../docs/kubernetes-support.md"),
    },
    Guide {
        slug: "bridge",
        title: "Run the bridge yourself",
        about: "Deploy the bridge and its sign-in service, and offer a public demo.",
        path: "deploy/gateway/README.md",
        source: include_str!("../../../../../deploy/gateway/README.md"),
    },
    Guide {
        slug: "trust",
        title: "Keys, sign-in and what is checked where",
        about: "What the host, the relay, the bridge and an agent each hold and see.",
        path: "docs/gateway-architecture.md",
        source: include_str!("../../../../../docs/gateway-architecture.md"),
    },
];

const REPOSITORY: &str = "https://github.com/tenuo-ai/guestpass/blob/main/";
const SHELL: &str = include_str!("guide.html");

pub(super) fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A page in the guides' frame. `origin` is this bridge's public address,
/// which the link-preview image needs in full.
fn shell(origin: &str, title: &str, description: &str, body: &str) -> String {
    SHELL
        .replace("{{version}}", env!("CARGO_PKG_VERSION"))
        .replace("{{origin}}", &escape(origin))
        .replace("{{title}}", &escape(title))
        .replace("{{description}}", &escape(description))
        .replace("{{body}}", body)
}

/// The anchor GitHub gives a heading: lower case, spaces as hyphens,
/// punctuation dropped.
fn anchor(heading: &str) -> String {
    heading
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .collect()
}

/// A link written in the file `from`, as a link on this site: another guide
/// becomes its page here, any other file its page in the repository.
fn link(from: &str, target: &str) -> String {
    if target.starts_with('#') || target.contains("://") || target.starts_with("mailto:") {
        return target.into();
    }
    let (file, fragment) = match target.split_once('#') {
        Some((file, fragment)) => (file, format!("#{fragment}")),
        None => (target, String::new()),
    };
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for part in file.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let path = parts.join("/");
    match GUIDES.iter().find(|g| g.path == path) {
        Some(guide) => format!("/guides/{}{fragment}", guide.slug),
        None => format!("{REPOSITORY}{path}{fragment}"),
    }
}

fn render(guide: &Guide) -> (String, Vec<(String, String)>) {
    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH;
    let source: Vec<Event> = Parser::new_ext(guide.source, options).collect();
    let mut out = Vec::with_capacity(source.len() + 32);
    let mut toc = Vec::new();
    let mut active_heading: Option<(pulldown_cmark::HeadingLevel, String, String)> = None;
    let mut i = 0;
    while i < source.len() {
        match &source[i] {
            // Headings get the anchors links to them use.
            Event::Start(Tag::Heading {
                level,
                classes,
                attrs,
                ..
            }) => {
                let text: String = source[i + 1..]
                    .iter()
                    .take_while(|e| !matches!(e, Event::End(TagEnd::Heading(_))))
                    .filter_map(|e| match e {
                        Event::Text(t) | Event::Code(t) => Some(t.as_ref()),
                        _ => None,
                    })
                    .collect();
                let id = anchor(&text);
                if matches!(level, pulldown_cmark::HeadingLevel::H2) && !id.is_empty() {
                    toc.push((id.clone(), text.clone()));
                }
                if matches!(
                    level,
                    pulldown_cmark::HeadingLevel::H2 | pulldown_cmark::HeadingLevel::H3
                ) && !id.is_empty()
                {
                    active_heading = Some((*level, id.clone(), text));
                }
                out.push(Event::Start(Tag::Heading {
                    level: *level,
                    id: Some(CowStr::from(id)),
                    classes: classes.clone(),
                    attrs: attrs.clone(),
                }));
            }
            Event::End(TagEnd::Heading(level)) => {
                if let Some((active_level, id, text)) = active_heading.take()
                    && active_level == *level
                {
                    out.push(Event::Html(CowStr::from(format!(
                        " <a class=\"heading-anchor\" href=\"#{id}\" aria-label=\"Link to {}\">#</a>",
                        escape(&text)
                    ))));
                }
                out.push(source[i].clone());
            }
            Event::Start(Tag::Table(_)) => {
                out.push(Event::Html(CowStr::Borrowed("<div class=\"table-wrap\">")));
                out.push(source[i].clone());
            }
            Event::End(TagEnd::Table) => {
                out.push(source[i].clone());
                out.push(Event::Html(CowStr::Borrowed("</div>")));
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => out.push(Event::Start(Tag::Link {
                link_type: *link_type,
                dest_url: CowStr::from(link(guide.path, dest_url)),
                title: title.clone(),
                id: id.clone(),
            })),
            // The files are ours, but nothing in one is ever markup here.
            Event::Html(raw) | Event::InlineHtml(raw) => out.push(Event::Text(raw.clone())),
            other => out.push(other.clone()),
        }
        i += 1;
    }
    let mut body = String::new();
    html::push_html(&mut body, out.into_iter());
    (body, toc)
}

/// The list of guides.
pub(super) fn index(origin: &str) -> String {
    let mut body = String::from(
        "<p class=\"eyebrow\">GUIDES</p><h1>Guides</h1><p class=\"guide-lede\">Turn any machine into a scoped MCP server, with only the files, exact commands and local tools you list. Start with pairing a container or VPS agent to your laptop, or debugging a failing CI runner. The others cover headless hosts, sharing with a teammate, GitHub issue triage, Kubernetes and running your own bridge.</p><div class=\"scope-table\">",
    );
    for guide in GUIDES {
        body.push_str(&format!(
            "<article><h3><a href=\"/guides/{}\">{}</a></h3><div><p>{}</p></div></article>",
            guide.slug,
            escape(guide.title),
            escape(guide.about)
        ));
    }
    body.push_str("</div>");
    shell(
        origin,
        "Guides",
        "Guides for debugging a failing CI job, running an agent unattended in a container with your laptop's tools, sharing with a person helping you, GitHub issue triage, Kubernetes and running your own bridge.",
        &body,
    )
}

/// One guide, or `None` for a name that is not one.
pub(super) fn page(origin: &str, slug: &str) -> Option<String> {
    let canonical = if slug == "gateway" { "bridge" } else { slug };
    let pos = GUIDES.iter().position(|g| g.slug == canonical)?;
    let guide = &GUIDES[pos];
    let (rendered, toc) = render(guide);
    let toc_html = if toc.len() >= 2 {
        let mut nav = String::from(
            "<nav class=\"guide-toc\" aria-label=\"On this page\"><span class=\"guide-toc-label\">ON THIS PAGE</span><ul>",
        );
        for (id, text) in &toc {
            nav.push_str(&format!("<li><a href=\"#{id}\">{}</a></li>", escape(text)));
        }
        nav.push_str("</ul></nav>");
        nav
    } else {
        String::new()
    };
    let mut pager = String::from("<nav class=\"guide-pager\" aria-label=\"Other guides\">");
    if pos > 0 {
        let prev = &GUIDES[pos - 1];
        pager.push_str(&format!(
            "<a class=\"pager-prev\" href=\"/guides/{}\"><span>PREVIOUS</span>{}</a>",
            prev.slug,
            escape(prev.title)
        ));
    } else {
        pager.push_str("<span></span>");
    }
    if pos + 1 < GUIDES.len() {
        let next = &GUIDES[pos + 1];
        pager.push_str(&format!(
            "<a class=\"pager-next\" href=\"/guides/{}\"><span>NEXT</span>{}</a>",
            next.slug,
            escape(next.title)
        ));
    }
    pager.push_str("</nav>");
    let body = format!(
        "<p class=\"eyebrow\"><a href=\"/guides\">GUIDES</a></p>{toc_html}<article class=\"guide\">{rendered}</article>{pager}<p class=\"fine-print\">This page is <a href=\"{REPOSITORY}{}\">{}</a> in the repository.</p>",
        guide.path, guide.path
    );
    Some(shell(origin, guide.title, guide.about, &body))
}

/// Styled 404 page for browser requests to unknown routes.
pub(super) fn not_found(origin: &str) -> String {
    let body = "<section class=\"not-found\"><span class=\"step\">404</span><h1>Page not found</h1><p class=\"guide-lede\">This address does not exist on this Guestpass bridge. If you followed an invitation or request link, check that the full link was copied.</p><div class=\"hero-actions\"><a class=\"button\" href=\"/\">Back to home <span aria-hidden=\"true\">→</span></a><a class=\"text-link\" href=\"/guides\">Browse guides</a><a class=\"text-link\" href=\"/send\">Send a guestpass</a></div></section>";
    shell(
        origin,
        "Page not found",
        "The requested page was not found on this Guestpass bridge.",
        body,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The public address of the bridge these pages are drawn for.
    const AT: &str = "https://share.example";

    #[test]
    fn links_between_guides_stay_on_the_site() {
        assert_eq!(
            link("docs/multi-user-sharing.md", "gateway-architecture.md"),
            "/guides/trust"
        );
        assert_eq!(
            link(
                "docs/multi-user-sharing.md",
                "../deploy/gateway/README.md#operate-it"
            ),
            "/guides/bridge#operate-it"
        );
        assert!(page(AT, "gateway").is_some());
        assert_eq!(
            link("deploy/gateway/README.md", "../demo/project"),
            format!("{REPOSITORY}deploy/demo/project")
        );
        assert_eq!(
            link("docs/github-triage.md", "spec.md#14-threat-model"),
            format!("{REPOSITORY}docs/spec.md#14-threat-model")
        );
        assert_eq!(link("docs/a.md", "#here"), "#here");
        assert_eq!(
            link("docs/a.md", "https://example.com/x"),
            "https://example.com/x"
        );
    }

    #[test]
    fn every_guide_renders_with_anchors_and_no_markup_of_its_own() {
        for guide in GUIDES {
            let page = page(AT, guide.slug).unwrap();
            assert!(page.contains("<h1 id="), "{}", guide.slug);
            assert!(page.contains("</footer>"), "{}", guide.slug);
            // A link to the guide is shown with the site's picture, at this
            // bridge's own address.
            assert!(
                page.contains(
                    "<meta property=\"og:image\" content=\"https://share.example/social-card.jpg\">"
                ),
                "{}",
                guide.slug
            );
            assert!(!page.contains("{{origin}}"), "{}", guide.slug);
            // No link is left pointing at a file beside the page.
            for href in page.split("href=\"").skip(1) {
                let href = href.split('"').next().unwrap();
                assert!(
                    ["/", "#", "https://", "http://", "mailto:"]
                        .iter()
                        .any(|start| href.starts_with(start)),
                    "{}: {href}",
                    guide.slug
                );
            }
        }
        assert_eq!(
            anchor("Share tools from an MCP server"),
            "share-tools-from-an-mcp-server"
        );
        assert!(
            page(AT, "sharing")
                .unwrap()
                .contains("id=\"share-tools-from-an-mcp-server\"")
        );
        assert!(page(AT, "no-such-guide").is_none());
        assert!(index(AT).contains("/guides/github"));
        // Raw HTML in a file is shown as text.
        let raw = Guide {
            slug: "x",
            title: "x",
            about: "x",
            path: "docs/x.md",
            source: "# T\n\n<script>alert(1)</script>\n",
        };
        assert!(!render(&raw).0.contains("<script>"));
        let sharing = page(AT, "sharing").unwrap();
        assert!(sharing.contains("class=\"guide-toc\""));
        assert!(sharing.contains("class=\"heading-anchor\""));
        assert!(sharing.contains("class=\"guide-pager\""));
        assert!(not_found(AT).contains("Page not found"));
    }

    /// The guide pages and the main page share one header and footer.
    #[test]
    fn the_guide_shell_matches_the_main_page() {
        let main = include_str!("guest.html");
        let between = |text: &'static str, open: &str, close: &str| -> &'static str {
            let start = text.find(open).unwrap();
            let end = text[start..].find(close).unwrap() + start + close.len();
            &text[start..end]
        };
        assert_eq!(
            between(main, "<header>", "</header>"),
            between(SHELL, "<header>", "</header>")
        );
        assert_eq!(
            between(main, "<footer>", "</footer>"),
            between(SHELL, "<footer>", "</footer>")
        );
    }
}
