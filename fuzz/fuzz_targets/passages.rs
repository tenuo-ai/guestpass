//! The bot's draft, split into passages for the reporter's review
//! (spec §10.7).
//!
//! Invariants: every passage the shim makes from a draft is one the
//! reporter's daemon accepts for review (layout and characters), so an
//! honest draft is never refused; and the passages hold every non-blank
//! line of the draft, in order, once.
#![no_main]

use guestpass_session::messages::B64;
use guestpass_session::review::{
    MAX_DRAFT_BYTES, MAX_PASSAGES, SaltedPassage, check_for_review, is_hidden, split_passages,
    without_hidden,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(draft) = std::str::from_utf8(data) else {
        return;
    };
    let draft = without_hidden(draft);
    let passages = split_passages(&draft);

    let rendered: String = passages
        .iter()
        .map(|p| format!("{}{}{}", p.sep, p.prefix, p.text))
        .collect();
    let non_blank = |s: &str| -> Vec<String> {
        s.lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect()
    };
    assert_eq!(non_blank(&rendered), non_blank(&draft));
    assert!(passages.iter().all(|p| !p.text.chars().any(is_hidden)));

    let size: usize = passages.iter().map(|p| p.text.len()).sum();
    if passages.is_empty() || passages.len() > MAX_PASSAGES || size > MAX_DRAFT_BYTES {
        return;
    }
    let salted: Vec<SaltedPassage> = passages
        .into_iter()
        .map(|passage| SaltedPassage {
            passage,
            salt: B64::encode(&[7u8; 16]),
        })
        .collect();
    if let Err(e) = check_for_review(&salted) {
        let bad: Vec<_> = salted
            .iter()
            .map(|p| (&p.passage.sep, &p.passage.prefix))
            .collect();
        panic!("the daemon refuses the shim's passages: {e}: {bad:?}");
    }
});
