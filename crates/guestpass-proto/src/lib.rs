//! Tickets and protocol versioning (spec §11.2).
//!
//! A ticket is what the sharer posts: `gp1.<endpoint>.<relay>[.<secret>]`.
//! The endpoint is the sharer's 32-byte iroh endpoint ID in unpadded
//! lowercase base32. The relay hint is a short region label. Flow B tickets
//! carry a 16-byte claim secret; Flow A tickets never do, because bot claims
//! are authenticated by OIDC instead.

use data_encoding::BASE32_NOPAD;
use std::fmt;
use std::str::FromStr;

/// The protocol version this build speaks.
pub const PROTOCOL_VERSION: u8 = 1;

/// The Guestpass release version this build speaks.
pub const GUESTPASS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the two sides of a session must agree on, apart from the release:
/// raised whenever a session message, the session record, the approval or
/// the bundle changes in a way a peer of another release would misread.
/// Releases with the same wire version work together. Each release tag
/// publishes it in `actions/triage/WIRE`, so a reporter's CLI can check
/// the bot's release before posting a ticket.
///
/// This is not [`PROTOCOL_VERSION`], which is the ticket's `gp1.` prefix
/// that workflows match on.
pub const WIRE_VERSION: u32 = 2;

/// Whether a peer that reported `version` and `wire` can hold a session
/// with this build. Releases before wire versions (up to 0.0.8) must match
/// the release exactly.
pub fn compatible(version: Option<&str>, wire: Option<u32>) -> bool {
    match wire {
        Some(wire) => wire == WIRE_VERSION,
        None => version == Some(GUESTPASS_VERSION),
    }
}

const MAX_RELAY_HINT_LEN: usize = 32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("not a guestpass ticket (expected it to start with \"gp\")")]
    NotATicket,
    #[error(
        "this ticket uses protocol version {found}; this guestpass speaks version {PROTOCOL_VERSION}. Share again with the guestpass release the bot's offer names (`npx @tenuo/guestpass@<version>`)."
    )]
    UnsupportedVersion { found: u8 },
    #[error("malformed ticket: {0}")]
    Malformed(&'static str),
}

/// A parsed ticket.
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket {
    pub endpoint_id: [u8; 32],
    pub relay_hint: String,
    pub claim_secret: Option<[u8; 16]>,
}

// The claim secret must never end up in logs.
impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("endpoint_id", &encode_lower(&self.endpoint_id))
            .field("relay_hint", &self.relay_hint)
            .field("claim_secret", &self.claim_secret.map(|_| "<redacted>"))
            .finish()
    }
}

fn encode_lower(bytes: &[u8]) -> String {
    BASE32_NOPAD.encode(bytes).to_ascii_lowercase()
}

fn decode_lower<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N], TicketError> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(TicketError::Malformed(what));
    }
    let bytes = BASE32_NOPAD
        .decode(s.to_ascii_uppercase().as_bytes())
        .map_err(|_| TicketError::Malformed(what))?;
    bytes.try_into().map_err(|_| TicketError::Malformed(what))
}

impl fmt::Display for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gp{PROTOCOL_VERSION}.{}.{}",
            encode_lower(&self.endpoint_id),
            self.relay_hint
        )?;
        if let Some(secret) = &self.claim_secret {
            write!(f, ".{}", encode_lower(secret))?;
        }
        Ok(())
    }
}

impl FromStr for Ticket {
    type Err = TicketError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.trim().split('.');
        let head = parts.next().ok_or(TicketError::NotATicket)?;
        let version = head.strip_prefix("gp").ok_or(TicketError::NotATicket)?;
        // Digits as written, so a ticket has one spelling: not `gp01` or
        // `gp+1`, which a workflow matching `gp1.` would not see.
        let canonical = !version.is_empty()
            && version.bytes().all(|b| b.is_ascii_digit())
            && (version == "0" || !version.starts_with('0'));
        let version: u8 = version
            .parse()
            .ok()
            .filter(|_| canonical)
            .ok_or(TicketError::Malformed("version"))?;
        if version != PROTOCOL_VERSION {
            return Err(TicketError::UnsupportedVersion { found: version });
        }

        let endpoint_id = decode_lower(
            parts.next().ok_or(TicketError::Malformed("endpoint"))?,
            "endpoint",
        )?;

        let relay_hint = parts.next().ok_or(TicketError::Malformed("relay hint"))?;
        let relay_ok = !relay_hint.is_empty()
            && relay_hint.len() <= MAX_RELAY_HINT_LEN
            && relay_hint
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !relay_ok {
            return Err(TicketError::Malformed("relay hint"));
        }

        let claim_secret = match parts.next() {
            Some(secret) => Some(decode_lower(secret, "claim secret")?),
            None => None,
        };
        if parts.next().is_some() {
            return Err(TicketError::Malformed("trailing fields"));
        }

        Ok(Ticket {
            endpoint_id,
            relay_hint: relay_hint.to_string(),
            claim_secret,
        })
    }
}

impl Ticket {
    /// Finds the first ticket in free text, such as an issue comment body.
    pub fn find_in(text: &str) -> Option<Ticket> {
        text.split(|c: char| c.is_whitespace() || c == '`')
            .find_map(|word| word.parse().ok())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn each_release_publishes_its_wire_version() {
        let published = include_str!("../../../actions/triage/WIRE");
        assert_eq!(published.trim(), super::WIRE_VERSION.to_string());
    }

    use super::*;

    fn bot_ticket() -> Ticket {
        Ticket {
            endpoint_id: [7; 32],
            relay_hint: "use1".into(),
            claim_secret: None,
        }
    }

    #[test]
    fn round_trips_without_secret() {
        let t = bot_ticket();
        let s = t.to_string();
        assert!(s.starts_with("gp1."));
        assert_eq!(s.parse::<Ticket>().unwrap(), t);
    }

    #[test]
    fn round_trips_with_secret() {
        let t = Ticket {
            claim_secret: Some([9; 16]),
            ..bot_ticket()
        };
        assert_eq!(t.to_string().parse::<Ticket>().unwrap(), t);
    }

    #[test]
    fn rejects_other_versions_with_upgrade_hint() {
        let s = bot_ticket().to_string().replacen("gp1", "gp2", 1);
        let err = s.parse::<Ticket>().unwrap_err();
        assert_eq!(err, TicketError::UnsupportedVersion { found: 2 });
        // Never an unpinned release.
        assert!(err.to_string().contains("the bot's offer names"));
        assert!(!err.to_string().contains("@latest"));
    }

    #[test]
    fn rejects_malformed_tickets() {
        let good = bot_ticket().to_string();
        for bad in [
            "hello",
            "gp1",
            "gp1.abc.use1",
            &good.to_ascii_uppercase(),
            &format!("{good}.x.y"),
            &good.replace("use1", "US EAST"),
            // Found by fuzzing: other spellings of version 1.
            &good.replacen("gp1", "gp01", 1),
            &good.replacen("gp1", "gp+1", 1),
        ] {
            assert!(bad.parse::<Ticket>().is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn finds_ticket_in_comment_text() {
        let t = bot_ticket();
        let body = format!("Here you go: `{t}` thanks!");
        assert_eq!(Ticket::find_in(&body), Some(t));
        assert_eq!(Ticket::find_in("no ticket here"), None);
    }

    #[test]
    fn debug_redacts_claim_secret() {
        let t = Ticket {
            claim_secret: Some([9; 16]),
            ..bot_ticket()
        };
        let dbg = format!("{t:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&encode_lower(&[9; 16])));
    }
}
