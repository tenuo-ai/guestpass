//! The evidence checker (spec §10.7): a draft's Evidence section against
//! the items the bot used and their outputs.
//!
//! Invariants: a check names a passage that exists and sits under an
//! Evidence heading; with nothing used, no check passes; when every output
//! holds the whole draft, no excerpt check fails; and notes, which are
//! shown on the review screen and signed, are one bounded line.
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use guestpass_manifest::{FileId, Network, Target};
use guestpass_session::evidence::{Used, check};
use guestpass_session::review::{split_passages, without_hidden};
use guestpass_tools::ToolOutput;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    draft: String,
    used: Vec<Item>,
}

#[derive(Arbitrary, Debug)]
enum Item {
    Run {
        program: String,
        args: Vec<String>,
        exit_code: Option<i32>,
        stdout: String,
    },
    Read {
        path: String,
        text: Option<String>,
    },
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = Input::arbitrary_take_rest(Unstructured::new(data)) else {
        return;
    };
    let draft = without_hidden(&input.draft);
    let passages = split_passages(&draft);
    let targets: Vec<Target> = input.used.iter().take(8).map(target).collect();

    // Nothing used: nothing can check out.
    for c in check(&passages, &[], &targets) {
        assert!(!c.ok, "{c:?} passed with nothing used");
    }

    let used: Vec<Used> = input
        .used
        .iter()
        .take(8)
        .zip(&targets)
        .map(|(item, target)| Used {
            target: target.clone(),
            output: Some(output(item, None)),
        })
        .collect();
    let checks = check(&passages, &used, &targets);
    let mut evidence = vec![false; passages.len() + 1];
    let mut in_evidence = false;
    for (p, id) in passages.iter().zip(1..) {
        let text = p.text.trim();
        if p.prefix.is_empty() && text.starts_with("**") {
            in_evidence = text.starts_with("**Evidence");
        } else {
            evidence[id] = in_evidence;
        }
    }
    for c in &checks {
        let id = c.passage as usize;
        assert!(id >= 1 && id <= passages.len(), "{c:?}");
        assert!(evidence[id], "{c:?} is outside the Evidence section");
        assert!(!c.note.contains('\n'), "{c:?}");
        assert!(c.note.chars().count() <= 220, "{c:?}");
    }

    // Every output holds the whole draft: every excerpt is in it.
    if used.is_empty() {
        return;
    }
    let full: Vec<Used> = input
        .used
        .iter()
        .take(8)
        .zip(&targets)
        .map(|(item, target)| Used {
            target: target.clone(),
            output: Some(output(item, Some(&draft))),
        })
        .collect();
    for c in check(&passages, &full, &targets) {
        assert!(c.ok || !c.note.contains(" is not in "), "{c:?}");
    }
});

fn target(item: &Item) -> Target {
    match item {
        Item::Run { program, args, .. } => Target::Run {
            argv: std::iter::once(program.clone())
                .chain(args.iter().cloned())
                .collect(),
            binary_sha256: "00".into(),
            cwd: ".".into(),
            timeout_s: 60,
            network: Network::Offline,
            env: Default::default(),
        },
        Item::Read { path, .. } => Target::Read {
            path: path.clone(),
            max_bytes: 262_144,
            file_id: FileId { dev: 1, ino: 2 },
        },
    }
}

fn output(item: &Item, all: Option<&str>) -> ToolOutput {
    match item {
        Item::Run {
            exit_code, stdout, ..
        } => ToolOutput::Run {
            exit_code: *exit_code,
            stdout: all.map_or_else(|| stdout.clone(), str::to_string),
            stderr: String::new(),
            redactions: 0,
            isolation: "test".into(),
            stopped: None,
        },
        Item::Read { text, .. } => ToolOutput::Read {
            text: all.map(str::to_string).or_else(|| text.clone()),
            size: 0,
            truncated: false,
            redactions: 0,
        },
    }
}
