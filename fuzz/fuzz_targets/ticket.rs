//! Tickets, as parsed from an issue comment or a command line.
//!
//! Invariants: a ticket parses only from its one canonical spelling (so the
//! text a workflow matches, `gp1.`, is the text the CLI accepts); it prints
//! back to that spelling; a ticket found in free text is written there; and
//! its debug form never shows the claim secret.
#![no_main]

use data_encoding::BASE32_NOPAD;
use guestpass_proto::Ticket;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(ticket) = text.parse::<Ticket>() {
        let printed = ticket.to_string();
        assert_eq!(printed, text.trim(), "parsed from a non-canonical spelling");
        assert_eq!(printed.parse::<Ticket>().as_ref(), Ok(&ticket));
        assert!(printed.starts_with("gp1."));
        if let Some(secret) = ticket.claim_secret {
            let encode = |b: &[u8]| BASE32_NOPAD.encode(b).to_ascii_lowercase();
            // Without the endpoint, whose encoding can contain the secret's.
            let debug = format!("{ticket:?}").replace(&encode(&ticket.endpoint_id), "");
            assert!(!debug.contains(&encode(&secret)), "{debug}");
            assert!(debug.contains("<redacted>"), "{debug}");
        }
    }
    if let Some(found) = Ticket::find_in(text) {
        assert!(
            text.contains(&found.to_string()),
            "found a ticket the text does not hold"
        );
    }
});
