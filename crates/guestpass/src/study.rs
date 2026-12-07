//! `GUESTPASS_STUDY_LOG`, for usability studies: `guestpass share` appends
//! one JSON line per question it asks the sharer, saying which question,
//! when it was shown and answered, and the kind of answer. Never what was
//! typed, shown or sent: a line is built only from the fixed names below
//! and the clock. The file stays on this machine; guestpass never reads it
//! back or sends it.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// The variable naming the log file.
pub const VAR: &str = "GUESTPASS_STUDY_LOG";

/// The questions `guestpass share` asks the sharer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Prompt {
    /// Share the listed items, or remove some first.
    ShareScreen,
    /// Post the ticket on the issue with the GitHub CLI's token.
    TicketPost,
    /// The bot asks for one more item.
    StepUp,
    /// The bot's diagnosis, before it is posted.
    Review,
}

impl Prompt {
    fn name(self) -> &'static str {
        match self {
            Prompt::ShareScreen => "share_screen",
            Prompt::TicketPost => "ticket_post",
            Prompt::StepUp => "step_up",
            Prompt::Review => "review",
        }
    }
}

/// An answer by its kind, never by what was typed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Answer {
    /// An empty line.
    Enter,
    /// Item or passage numbers and ranges, all understood.
    Numbers,
    /// Words the share screen understood, at least one a selector name.
    Selectors,
    /// `v` and an item number at the share screen: a preview of that item.
    View,
    Y,
    N,
    D,
    S,
    /// `q` at the share screen.
    Quit,
    /// Anything else, such as `yes` where only `y` is taken, or a word the
    /// question did not understand.
    Other,
    /// No answer before the question's time ran out.
    Timeout,
    /// The input ended (Ctrl-D, or stdin closed).
    Closed,
    /// The question went away unanswered: the session stopped (Ctrl-C, the
    /// terminal closing) or the bot left.
    Ended,
}

impl Answer {
    fn name(self) -> &'static str {
        match self {
            Answer::Enter => "enter",
            Answer::Numbers => "numbers",
            Answer::Selectors => "selectors",
            Answer::View => "view",
            Answer::Y => "y",
            Answer::N => "n",
            Answer::D => "d",
            Answer::S => "s",
            Answer::Quit => "quit",
            Answer::Other => "other",
            Answer::Timeout => "timeout",
            Answer::Closed => "closed",
            Answer::Ended => "ended",
        }
    }

    /// A line typed at a question answered with y or n.
    pub fn yes_no(line: &str) -> Answer {
        match line.trim() {
            "" => Answer::Enter,
            "y" | "Y" => Answer::Y,
            "n" | "N" => Answer::N,
            _ => Answer::Other,
        }
    }

    /// Words that remove or restore items or passages, `ignored` of them
    /// not understood.
    pub fn words(line: &str, ignored: usize) -> Answer {
        let number = |word: &str| {
            word.splitn(2, '-')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        match ignored {
            0 if line.split([' ', ',']).filter(|w| !w.is_empty()).all(number) => Answer::Numbers,
            0 => Answer::Selectors,
            _ => Answer::Other,
        }
    }
}

#[derive(Clone)]
struct Log {
    path: PathBuf,
    /// When this run of guestpass started, to tell runs apart in one file.
    run: String,
}

static LOG: OnceLock<Log> = OnceLock::new();

/// Turns the log on when [`VAR`] names a file outside `project`, and says
/// so, so the sharer knows it is on and where it is.
pub fn start(project: &Path) {
    let Some(value) = std::env::var_os(VAR).filter(|v| !v.is_empty()) else {
        return;
    };
    match place(Path::new(&value), project) {
        Ok(path) => {
            eprintln!(
                "{}",
                crate::share::wrap(
                    &format!(
                        "Study log on ({VAR}): guestpass notes when each question is shown and \
                         answered, and the kind of answer, in {}. Not what you type, see or \
                         share. It stays on this machine and is never sent.",
                        path.display()
                    ),
                    "",
                    ""
                )
            );
            let _ = LOG.set(Log {
                path,
                run: utc(SystemTime::now()),
            });
        }
        Err(why) => eprintln!("! {VAR} is set, but {why}, so nothing is logged."),
    }
}

/// Where the log named `value` goes, created if need be: outside the
/// project, where no item can read or list it.
fn place(value: &Path, project: &Path) -> Result<PathBuf, String> {
    let path = match value.is_absolute() {
        true => value.to_path_buf(),
        false => std::env::current_dir()
            .map_err(|e| format!("the current directory cannot be read ({e})"))?
            .join(value),
    };
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{} is not a file name", path.display()));
    };
    // Where it is really written, links followed.
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("its folder {} cannot be used ({e})", dir.display()))?;
    // A link here could lead anywhere, even into the project once its
    // target is made: name the file itself.
    let path = dir.join(name);
    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "{} is a link; name the file itself",
            path.display()
        ));
    }
    let project = project
        .canonicalize()
        .unwrap_or_else(|_| project.to_path_buf());
    if path.starts_with(&project) {
        return Err(format!(
            "{} is inside the project, where the bot's items could reach it; name a file \
             outside it",
            path.display()
        ));
    }
    append(&path, b"").map_err(|e| format!("{} cannot be written ({e})", path.display()))?;
    Ok(path)
}

/// A question on the screen: logged once answered, or as
/// [`Answer::Ended`] if it goes away unanswered.
pub struct Asked {
    prompt: Prompt,
    shown_at: SystemTime,
    shown: Instant,
    log: Option<Log>,
}

impl Asked {
    /// `prompt` is on the screen now.
    pub fn now(prompt: Prompt) -> Asked {
        Asked {
            prompt,
            shown_at: SystemTime::now(),
            shown: Instant::now(),
            log: current(),
        }
    }

    pub fn answered(mut self, answer: Answer) {
        self.write(answer);
    }

    fn write(&mut self, answer: Answer) {
        let Some(log) = self.log.take() else {
            return;
        };
        let line = Line {
            run: &log.run,
            prompt: self.prompt.name(),
            shown_at: utc(self.shown_at),
            answered_at: utc(SystemTime::now()),
            seconds: self.shown.elapsed().as_millis() as f64 / 1000.0,
            answer: answer.name(),
        };
        if let Ok(mut bytes) = serde_json::to_vec(&line) {
            bytes.push(b'\n');
            let _ = append(&log.path, &bytes);
        }
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.write(Answer::Ended);
    }
}

/// One line of the log: every field but the times is a fixed name.
#[derive(serde::Serialize)]
struct Line<'a> {
    run: &'a str,
    prompt: &'static str,
    shown_at: String,
    answered_at: String,
    seconds: f64,
    answer: &'static str,
}

/// One write per line, appended, so lines from a step-up and a review
/// never interleave. Readable by its owner only.
fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        // A link put there after the check is not followed.
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .write_all(bytes)
}

/// `t` as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
fn utc(t: SystemTime) -> String {
    let ms = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis()) as i64;
    let secs = ms.div_euclid(1000);
    let (y, m, d) = crate::share::civil(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60,
        ms.rem_euclid(1000)
    )
}

fn current() -> Option<Log> {
    #[cfg(test)]
    if let Some(log) = TEST_LOG.with(|l| l.borrow().clone()) {
        return Some(log);
    }
    LOG.get().cloned()
}

#[cfg(test)]
thread_local! {
    /// A test's own log, since tests run side by side in one process.
    static TEST_LOG: std::cell::RefCell<Option<Log>> = const { std::cell::RefCell::new(None) };
}

/// Logs this thread's questions to `path` until it is dropped.
#[cfg(test)]
pub struct LogTo;

#[cfg(test)]
pub fn log_to(path: &Path) -> LogTo {
    TEST_LOG.with(|l| {
        *l.borrow_mut() = Some(Log {
            path: path.to_path_buf(),
            run: utc(SystemTime::now()),
        })
    });
    LogTo
}

#[cfg(test)]
impl Drop for LogTo {
    fn drop(&mut self) {
        TEST_LOG.with(|l| *l.borrow_mut() = None);
    }
}

/// Each line of the log at `path`, checked to hold only the fields and
/// names above, so no line can carry what was typed, shown or sent.
#[cfg(test)]
pub fn read(path: &Path) -> Vec<(String, String)> {
    #![allow(clippy::unwrap_used)]
    let text = std::fs::read_to_string(path).unwrap();
    let prompts = ["share_screen", "ticket_post", "step_up", "review"];
    let answers = [
        "enter",
        "numbers",
        "selectors",
        "view",
        "y",
        "n",
        "d",
        "s",
        "quit",
        "other",
        "timeout",
        "closed",
        "ended",
    ];
    let time = |v: &serde_json::Value| {
        let t = v.as_str().unwrap();
        assert_eq!(t.len(), 24, "{t}");
        assert!(t.ends_with('Z') && t.as_bytes()[10] == b'T', "{t}");
        assert!(
            t.bytes()
                .all(|b| b.is_ascii_digit() || b"-T:.Z".contains(&b))
        );
        t.to_string()
    };
    text.lines()
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let fields = v.as_object().unwrap();
            let keys: Vec<&str> = fields.keys().map(String::as_str).collect();
            assert_eq!(keys.len(), 6, "unexpected fields in {line}: {keys:?}");
            time(&v["run"]);
            let shown = time(&v["shown_at"]);
            let answered = time(&v["answered_at"]);
            assert!(shown <= answered, "{line}");
            assert!(v["seconds"].as_f64().unwrap() >= 0.0);
            let prompt = v["prompt"].as_str().unwrap();
            let answer = v["answer"].as_str().unwrap();
            assert!(prompts.contains(&prompt), "{line}");
            assert!(answers.contains(&answer), "{line}");
            (prompt.to_string(), answer.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{Answer, Asked, Prompt, log_to, place, read};

    /// Text a sharer might type, see or share, none of which may reach
    /// the log.
    const CONTENT: [&str; 6] = [
        "src/secret-db.mjs",
        "/Users/someone/project",
        "DATABASE_URL=postgres://study:hunter2@db",
        "sk-ant-api03-not-a-key",
        "yes please",
        "sources",
    ];

    fn assert_no_content(path: &std::path::Path) {
        let text = std::fs::read_to_string(path).unwrap();
        for content in CONTENT {
            assert!(!text.contains(content), "{content} in the log: {text}");
        }
        for word in ["secret", "Users", "hunter2", "please", "sources"] {
            assert!(!text.contains(word), "{word} in the log: {text}");
        }
    }

    #[test]
    fn typed_answers_are_logged_by_kind_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("study.jsonl");
        let _log = log_to(&path);
        let typed = [
            (Prompt::TicketPost, Answer::yes_no("")),
            (Prompt::TicketPost, Answer::yes_no(" N ")),
            (Prompt::StepUp, Answer::yes_no("Y")),
            (Prompt::StepUp, Answer::yes_no("yes please")),
            (Prompt::StepUp, Answer::yes_no("src/secret-db.mjs")),
            (Prompt::ShareScreen, Answer::words("3 7-9,12", 0)),
            (Prompt::ShareScreen, Answer::words("sources 3", 0)),
            (Prompt::ShareScreen, Answer::words("src/secret-db.mjs 3", 1)),
            (Prompt::ShareScreen, Answer::words("3-", 1)),
            (Prompt::Review, Answer::words("2, 4", 0)),
            (
                Prompt::Review,
                Answer::words("DATABASE_URL=postgres://study:hunter2@db", 1),
            ),
        ];
        for (prompt, answer) in typed {
            Asked::now(prompt).answered(answer);
        }
        let lines = read(&path);
        let answers: Vec<&str> = lines.iter().map(|(_, a)| a.as_str()).collect();
        assert_eq!(
            answers,
            [
                "enter",
                "n",
                "y",
                "other",
                "other",
                "numbers",
                "selectors",
                "other",
                "other",
                "numbers",
                "other"
            ]
        );
        assert_no_content(&path);
    }

    #[test]
    fn every_question_and_answer_is_a_fixed_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("study.jsonl");
        let _log = log_to(&path);
        let prompts = [
            Prompt::ShareScreen,
            Prompt::TicketPost,
            Prompt::StepUp,
            Prompt::Review,
        ];
        let answers = [
            Answer::Enter,
            Answer::Numbers,
            Answer::Selectors,
            Answer::View,
            Answer::Y,
            Answer::N,
            Answer::D,
            Answer::S,
            Answer::Quit,
            Answer::Other,
            Answer::Timeout,
            Answer::Closed,
            Answer::Ended,
        ];
        for prompt in prompts {
            for answer in answers {
                Asked::now(prompt).answered(answer);
            }
        }
        assert_eq!(read(&path).len(), prompts.len() * answers.len());
    }

    #[test]
    fn a_question_left_unanswered_is_logged_as_ended() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("study.jsonl");
        let _log = log_to(&path);
        drop(Asked::now(Prompt::Review));
        Asked::now(Prompt::StepUp).answered(Answer::Timeout);
        assert_eq!(
            read(&path),
            [
                ("review".to_string(), "ended".to_string()),
                ("step_up".to_string(), "timeout".to_string())
            ]
        );
    }

    #[test]
    fn nothing_is_logged_unless_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        Asked::now(Prompt::ShareScreen).answered(Answer::Enter);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_log_is_appended_and_its_owners_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let path = place(&dir.path().join("study.jsonl"), project.path()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Two runs of guestpass, one file.
        for answer in [Answer::Enter, Answer::D] {
            let _log = log_to(&path);
            Asked::now(Prompt::Review).answered(answer);
        }
        assert_eq!(
            read(&path),
            [
                ("review".to_string(), "enter".to_string()),
                ("review".to_string(), "d".to_string())
            ]
        );
    }

    #[test]
    fn a_log_inside_the_project_is_refused() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("logs")).unwrap();
        let inside = place(&project.path().join("logs/study.jsonl"), project.path());
        assert!(inside.unwrap_err().contains("inside the project"));
        // Nor through a link from outside.
        let link = outside.path().join("link");
        std::os::unix::fs::symlink(project.path().join("logs"), &link).unwrap();
        assert!(place(&link.join("study.jsonl"), project.path()).is_err());
        assert!(!project.path().join("logs/study.jsonl").exists());
        // Nor through a link to a file not made yet.
        let dangling = outside.path().join("dangling.jsonl");
        std::os::unix::fs::symlink(project.path().join("study.jsonl"), &dangling).unwrap();
        assert!(
            place(&dangling, project.path())
                .unwrap_err()
                .contains("is a link")
        );
        assert!(!project.path().join("study.jsonl").exists());
        // A folder that does not exist is said, not created.
        assert!(place(&outside.path().join("none/study.jsonl"), project.path()).is_err());
        assert!(place(&outside.path().join("study.jsonl"), project.path()).is_ok());
    }
}
