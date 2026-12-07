//! A peer's byte stream, read frame by frame as `read_msg` reads it, each
//! body decoded both as a message to the daemon and as one to the shim.
//!
//! Invariants: a length over the limit is refused before anything is
//! allocated; whatever decodes re-encodes into a frame that decodes to the
//! same message; and what a signature covers (the record's digest, the
//! checks' digest, the review's commitment) is the same before and after
//! the round trip, so two releases agree on what was signed.
#![no_main]

use guestpass_session::MAX_FRAME_BYTES;
use guestpass_session::messages::{ToDaemon, ToShim, decode_body, encode_frame, frame_len};
use guestpass_session::review::{check_for_review, checks_digest};
use libfuzzer_sys::fuzz_target;
use serde::Serialize;
use serde::de::DeserializeOwned;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Some((prefix, after)) = rest.split_first_chunk::<4>() {
        let Ok(len) = frame_len(*prefix) else {
            assert!(u32::from_be_bytes(*prefix) as usize > MAX_FRAME_BYTES);
            return;
        };
        let Some((body, after)) = after.split_at_checked(len) else {
            return;
        };
        if let Ok(msg) = decode_body::<ToDaemon>(body) {
            let again: ToDaemon = round_trip(&msg);
            if let (ToDaemon::Review { passages: a }, ToDaemon::Review { passages: b }) =
                (&msg, &again)
            {
                assert_eq!(check_for_review(a), check_for_review(b));
            }
        }
        if let Ok(msg) = decode_body::<ToShim>(body) {
            let again: ToShim = round_trip(&msg);
            if let (
                ToShim::Reviewed {
                    record: a,
                    checks: ca,
                    ..
                },
                ToShim::Reviewed {
                    record: b,
                    checks: cb,
                    ..
                },
            ) = (&msg, &again)
            {
                let digest = a.digest();
                assert!(digest.is_ok(), "a decoded record has no digest: {digest:?}");
                assert_eq!(digest, b.digest());
                assert_eq!(checks_digest(ca), checks_digest(cb));
            }
        }
        rest = after;
    }
});

/// Encodes `msg` as a frame and reads it back; the two must be the same
/// message.
fn round_trip<T: Serialize + DeserializeOwned>(msg: &T) -> T {
    let frame = encode_frame(msg).expect("a decoded message encodes");
    let (prefix, body) = frame
        .split_first_chunk::<4>()
        .expect("a frame has a prefix");
    assert_eq!(frame_len(*prefix).ok(), Some(body.len()));
    let again: T = decode_body(body).expect("an encoded message decodes");
    assert_eq!(
        serde_json::to_value(msg).ok(),
        serde_json::to_value(&again).ok(),
        "the message changed in a round trip"
    );
    again
}
