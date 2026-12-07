//! The session protocol between the sharer's daemon and a helper's shim
//! (spec §6, §7.1, §8.1), carried over one iroh bidirectional stream.
//!
//! Flow A, after the QUIC handshake has authenticated both endpoint keys:
//!
//! 1. shim → `Hello` with its protocol and Guestpass release versions.
//! 2. daemon → `Challenge`: a fresh nonce, the daemon's endpoint ID and its
//!    Guestpass release version. Pre-release peers require an exact release
//!    match in both directions.
//! 3. shim → `BotClaim`: a GitHub OIDC token whose audience binds both
//!    endpoint IDs and the nonce, the shim's warrant-holder key, and a
//!    signature binding that key to this connection (§7.3).
//! 4. daemon → `Granted` (warrant and manifest) or `Refused`.
//! 5. shim → `Call`s; daemon → `CallResult`s, until the stream closes.
//!    An authorized call is executed and its (redacted) output returned.
//!    Calls run one at a time; while one runs, the shim may send `Cancel`.
//! 6. shim → `Review` with the diagnosis; daemon → `Reviewed`, the
//!    sharer's signed decision (§10.7). The session then ends.

pub mod daemon;
pub mod evidence;
pub mod messages;
pub mod never_ask;
pub mod record;
pub mod review;
pub mod shim;

pub use daemon::{
    BotVerifier, CallRecord, Daemon, DaemonConfig, Executor, JwksVerifier, MAX_DECLINES_IN_A_ROW,
    MAX_STEP_UP_PROMPTS, MAX_UNASKED_REFUSALS, Outcome, Proposal, Reviewer, StepUpAsk, StepUps,
};
#[cfg(feature = "test-support")]
pub use shim::claim_as_bot_with_clock;
pub use shim::{Called, ShimSession, TokenSource, claim_as_bot};

/// A boxed future, so the verifier and token traits stay object-safe.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// ALPN for protocol version 1.
pub const ALPN: &[u8] = b"guestpass/1";

pub(crate) fn version_mismatch(peer: &str, found: Option<&str>) -> String {
    // The peer chose this text: only a plausible release name is repeated.
    let found = found.filter(|v| {
        !v.is_empty()
            && v.len() <= 32
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
    });
    match found {
        Some(found) => format!(
            "this side runs guestpass {}, the {peer} runs guestpass {found}, and the two cannot work together. Use guestpass {found} on this side.",
            guestpass_proto::GUESTPASS_VERSION
        ),
        None => format!(
            "this side runs guestpass {}, the {peer} runs an older release that did not say which; the two cannot work together.",
            guestpass_proto::GUESTPASS_VERSION
        ),
    }
}

/// Largest frame either side accepts. A result carries at most 256 KiB of
/// file contents or of each output stream, which JSON escaping can grow.
pub const MAX_FRAME_BYTES: usize = 4 << 20;

/// The error a call reports when the helper cancelled it.
pub const CANCELLED: &str = "cancelled by the helper";

const BINDING_CONTEXT: &[u8] = b"guestpass-bind-v1\0";

/// What the holder key signs to bind itself to this connection.
pub fn binding_message(bot_endpoint: &[u8; 32], nonce: &[u8; 16], holder: &[u8; 32]) -> Vec<u8> {
    [BINDING_CONTEXT, bot_endpoint, nonce, holder].concat()
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("connection failed: {0}")]
    Connection(String),
    #[error("the other side sent an invalid message: {0}")]
    Protocol(String),
    #[error("the other side took too long to respond")]
    Timeout,
    #[error("refused: {0}")]
    Refused(String),
    /// A connection refused before it proved it is the bot. Tickets are
    /// public, so this can be anyone: the message is fixed, and what the
    /// peer sent stays in the field for debug logs only.
    #[error("an unverified connection was refused")]
    Unverified(String),
    #[error("the endpoint you connected to is not the one in the ticket; it may be an impostor")]
    Impostor,
    #[error("could not get an identity token: {0}")]
    Token(String),
    #[error(transparent)]
    Authz(#[from] guestpass_authz::AuthzError),
    #[error("warrant error: {0}")]
    Warrant(#[from] tenuo::Error),
    #[error("guestpass failed: {0}")]
    Internal(String),
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Versioned multi-user sharing, separate from the terminal bot protocol.
pub mod room;
