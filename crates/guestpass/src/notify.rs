//! Desktop notifications when the session needs the sharer (spec §4.1):
//! the bot connected, it asks for one more item, its diagnosis awaits
//! review. Best effort: never blocks, never fails a session, and shows only
//! guestpass's own words with the repository's name.

use std::io::IsTerminal;
use std::process::{Command, Stdio};

/// Set (to anything) to turn notifications off.
pub const OPT_OUT: &str = "GUESTPASS_NO_NOTIFY";

#[derive(Debug, Clone, Copy)]
pub enum Event {
    Connected,
    Ask,
    Review,
}

impl Event {
    fn body(self) -> &'static str {
        match self {
            Event::Connected => {
                "The bot connected. Its calls appear in your terminal; Ctrl-C ends the session."
            }
            Event::Ask => "The bot asks for one more item. Answer y or n in your terminal.",
            Event::Review => {
                "The bot's diagnosis is ready for your review in the terminal. It is posted only \
                 if you approve it."
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Notifier {
    title: String,
}

impl Notifier {
    /// `None` when turned off: `--no-notify`, [`OPT_OUT`], or in CI.
    pub fn new(enabled: bool, repo: &str, issue: Option<u64>) -> Option<Notifier> {
        let opted_out = std::env::var_os(OPT_OUT).is_some_and(|v| !v.is_empty());
        let ci = std::env::var_os("CI").is_some();
        (enabled && !opted_out && !ci).then(|| Notifier {
            title: match (safe_repo(repo), issue) {
                (Some(r), Some(n)) => format!("guestpass: {r}#{n}"),
                (Some(r), None) => format!("guestpass: {r}"),
                (None, _) => "guestpass".into(),
            },
        })
    }

    pub fn send(&self, event: Event) {
        if std::io::stderr().is_terminal() {
            // The terminal's bell, for a sharer who is in another tab.
            eprint!("\x07");
        }
        let Some(mut command) = command(&self.title, event.body()) else {
            return;
        };
        // stdin null: the child must never read the sharer's answers.
        if let Ok(mut child) = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            // Reaped off this thread, so a slow notification server never
            // holds up the session.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

/// The title and body are separate arguments, never part of a script or a
/// shell line.
fn command(title: &str, body: &str) -> Option<Command> {
    if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            title,
            body,
        ]);
        Some(c)
    } else if cfg!(target_os = "linux") {
        // Missing on many machines: then the spawn fails, silently.
        let mut c = Command::new("notify-send");
        c.args(["--", title, body]);
        Some(c)
    } else {
        None
    }
}

/// A repository name as GitHub allows it, or nothing. That also keeps out
/// `<`, `>` and `&`, which notification servers may render as markup.
fn safe_repo(name: &str) -> Option<&str> {
    let ok = name.len() <= 100
        && name.split('/').count() == 2
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    ok.then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_repository_names_reach_the_title() {
        assert_eq!(safe_repo("vitejs/vite"), Some("vitejs/vite"));
        for bad in ["a/b/c", "a<b>/c", "a/b\"; do shell", "x/&amp;", "nested"] {
            assert_eq!(safe_repo(bad), None, "{bad}");
        }
    }

    #[test]
    fn arguments_are_never_script_text() {
        let Some(c) = command("t; rm -rf", "b\" & quit") else {
            return;
        };
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"t; rm -rf".to_string()));
        assert!(args.contains(&"b\" & quit".to_string()));
        assert!(
            !args
                .iter()
                .any(|a| a.contains("display") && a.contains("rm"))
        );
    }
}
