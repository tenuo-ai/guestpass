//! Wire messages and length-prefixed JSON framing.

use crate::evidence::Check;
use crate::record::Record;
use crate::review::{Decision, SaltedPassage};
use crate::{MAX_FRAME_BYTES, SessionError};
use data_encoding::BASE64URL_NOPAD;
use guestpass_manifest::{Item, Manifest};
use guestpass_tools::ToolOutput;
use iroh::endpoint::{RecvStream, SendStream};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tenuo::{ConstraintValue, Warrant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Fixed-size byte fields travel as unpadded base64url strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct B64(pub String);

impl B64 {
    pub fn encode(bytes: &[u8]) -> B64 {
        B64(BASE64URL_NOPAD.encode(bytes))
    }

    pub fn decode<const N: usize>(&self) -> Result<[u8; N], SessionError> {
        BASE64URL_NOPAD
            .decode(self.0.as_bytes())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| SessionError::Protocol("bad byte field".into()))
    }

    pub fn decode_vec(&self) -> Result<Vec<u8>, SessionError> {
        BASE64URL_NOPAD
            .decode(self.0.as_bytes())
            .map_err(|_| SessionError::Protocol("bad byte field".into()))
    }
}

pub fn encode_warrant(w: &Warrant) -> Result<B64, SessionError> {
    Ok(B64::encode(&tenuo::wire::encode(w)?))
}

pub fn decode_warrant(b: &B64) -> Result<Warrant, SessionError> {
    Ok(tenuo::wire::decode(&b.decode_vec()?)?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToDaemon {
    Hello {
        protocol: u8,
        /// Missing when an older pre-release sends the message.
        #[serde(default)]
        version: Option<String>,
        /// Missing up to 0.0.8 (`guestpass_proto::WIRE_VERSION`).
        #[serde(default)]
        wire: Option<u32>,
    },
    BotClaim {
        oidc_token: String,
        holder: B64,
        binding: B64,
    },
    Call {
        /// Chosen by the helper, increasing; echoed in the result.
        id: u64,
        /// The warrant chain, root first; the last warrant's holder signed `pop`.
        chain: Vec<B64>,
        tool: String,
        args: HashMap<String, ConstraintValue>,
        pop: B64,
    },
    /// Stop call `id` if it is still running (a run's process group is
    /// killed). A cancel for a call that already finished is ignored.
    Cancel { id: u64 },
    /// The bot's diagnosis, for the sharer to post, trim or decline
    /// (§10.7). Ends the call phase; the daemon answers with `Reviewed`.
    Review { passages: Vec<SaltedPassage> },
    /// One more item, for the sharer to approve (§8.4). Answered with
    /// `ItemAdded` or `ItemNotAdded`.
    RequestItem {
        request: ItemRequest,
        /// The bot's reason, shown to the sharer as the bot's words.
        reason: String,
    },
}

/// What a bot asks to add: one exact thing, never a pattern (§8.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum ItemRequest {
    ReadFile { path: String },
    Stat { path: String },
    ListDir { path: String, depth: u8 },
    Run { argv: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToShim {
    Challenge {
        nonce: B64,
        sharer: B64,
        /// Missing when an older pre-release sends the message.
        #[serde(default)]
        version: Option<String>,
        /// Missing up to 0.0.8 (`guestpass_proto::WIRE_VERSION`).
        #[serde(default)]
        wire: Option<u32>,
    },
    Granted {
        warrant: B64,
        manifest: Manifest,
        /// The sharer's endpoint key over the warrant issuer's key, so a
        /// later approval by that key can be tied to the ticket (§7.3).
        root_binding: B64,
    },
    Refused {
        reason: String,
    },
    CallResult {
        id: u64,
        item: Option<u32>,
        /// Set when authorization refused the call; nothing ran.
        denied: Option<String>,
        /// The tool's output, when the call was authorized and succeeded.
        output: Option<ToolOutput>,
        /// Set when the call was authorized but the tool failed (for
        /// example the file was replaced, or the command timed out).
        error: Option<String>,
    },
    /// The sharer approved a requested item; `warrant` grants exactly it.
    ItemAdded {
        item: Item,
        warrant: B64,
    },
    /// The request was refused (outside the policy, on the deny list,
    /// limits reached) or the sharer declined it.
    ItemNotAdded {
        reason: String,
    },
    Reviewed {
        decision: Decision,
        /// 1-based passage IDs the sharer removed.
        removed: Vec<u32>,
        /// The session root key over `review::approval_message`.
        approval: B64,
        /// The session record and the kept passages' evidence checks, both
        /// covered by `approval`.
        record: Box<Record>,
        checks: Vec<Check>,
    },
}

/// Messages read from a stream by a background task. Unlike [`read_msg`],
/// [`Incoming::next`] is cancel-safe, so it can wait alongside a running
/// call without losing a partly read frame.
pub struct Incoming<T> {
    rx: mpsc::Receiver<Result<T, SessionError>>,
    task: JoinHandle<()>,
}

impl<T: DeserializeOwned + Send + 'static> Incoming<T> {
    pub fn spawn(mut recv: RecvStream) -> Incoming<T> {
        let (tx, rx) = mpsc::channel(4);
        let task = tokio::spawn(async move {
            loop {
                let msg = read_msg(&mut recv).await.transpose();
                let last = !matches!(msg, Some(Ok(_)));
                if let Some(msg) = msg
                    && tx.send(msg).await.is_err()
                {
                    return;
                }
                if last {
                    return;
                }
            }
        });
        Incoming { rx, task }
    }

    /// The next message; `None` once the other side finished the stream.
    pub async fn next(&mut self) -> Option<Result<T, SessionError>> {
        self.rx.recv().await
    }
}

impl<T> Drop for Incoming<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn write_msg<T: Serialize>(send: &mut SendStream, msg: &T) -> Result<(), SessionError> {
    let frame = encode_frame(msg)?;
    send.write_all(&frame)
        .await
        .map_err(|e| SessionError::Connection(e.to_string()))
}

/// `msg` as one frame: a big-endian `u32` length, then the JSON body.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, SessionError> {
    let body = serde_json::to_vec(msg).map_err(|e| SessionError::Protocol(e.to_string()))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(SessionError::Protocol("message too large".into()));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| SessionError::Protocol("message too large".into()))?;
    Ok([&len.to_be_bytes()[..], &body].concat())
}

/// The body length a frame's prefix announces, refused above
/// [`MAX_FRAME_BYTES`] before anything is allocated.
pub fn frame_len(prefix: [u8; 4]) -> Result<usize, SessionError> {
    let len = usize::try_from(u32::from_be_bytes(prefix))
        .map_err(|_| SessionError::Protocol("bad length".into()))?;
    if len > MAX_FRAME_BYTES {
        return Err(SessionError::Protocol("message too large".into()));
    }
    Ok(len)
}

/// Decodes a frame's body.
pub fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, SessionError> {
    // serde's message can quote what the peer sent: not repeated.
    serde_json::from_slice(body).map_err(|e| {
        SessionError::Protocol(format!("malformed message ({:?} error)", e.classify()))
    })
}

/// Reads one message. `Ok(None)` means the other side finished the stream.
pub async fn read_msg<T: DeserializeOwned>(
    recv: &mut RecvStream,
) -> Result<Option<T>, SessionError> {
    let mut len = [0u8; 4];
    match recv.read_exact(&mut len).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(SessionError::Connection(e.to_string())),
    }
    let mut body = vec![0u8; frame_len(len)?];
    recv.read_exact(&mut body)
        .await
        .map_err(|e| SessionError::Connection(e.to_string()))?;
    decode_body(&body).map(Some)
}
