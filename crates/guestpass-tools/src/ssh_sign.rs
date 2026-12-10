//! Sign-ins with the owner's SSH key for listed hosts.
//!
//! On the guest's side, `ssh` and `git` talk to a socket that guestpass
//! serves as `SSH_AUTH_SOCK`. OpenSSH 8.9 and later tells that socket which
//! server it is connected to (`session-bind@openssh.com`): the server's host
//! key, the session identifier, and the server's signature over it. The
//! guest's guestpass sends that, with the bytes to sign, to the owner's
//! machine as a call of a sign-in item.
//!
//! Here, on the owner's machine, the call is signed only when:
//! - the host key is one pinned for a listed host,
//! - the server's signature over the session identifier is valid for it,
//! - the bytes are an SSH sign-in request for that same session, with the
//!   item's key, and nothing else.
//!
//! Then the owner's own SSH agent signs: the key never leaves it. The
//! signature is good for that one connection to that one server.

use guestpass_manifest::{RemoteHost, Target};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Agent protocol message numbers (RFC 9987 / PROTOCOL.agent).
pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const EXTENSION: u8 = 27;
pub const SESSION_BIND: &str = "session-bind@openssh.com";

/// `SSH2_MSG_USERAUTH_REQUEST`.
const USERAUTH_REQUEST: u8 = 50;
/// Signature flags a request may carry: none, or an RSA hash.
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
/// Longest agent message read, as OpenSSH's own agent allows.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// How long the owner's SSH agent may take, a touch or a prompt included.
const AGENT_WAIT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    #[error("not a sign-in item")]
    NotSignIn,
    #[error("the sign-in request is malformed: {0}")]
    Malformed(&'static str),
    #[error("the server is not one of the listed hosts")]
    UnlistedHost,
    #[error("the server's proof of its host key does not verify")]
    BadHostProof,
    #[error("the request is not a sign-in for this connection: {0}")]
    NotThisSignIn(&'static str),
    #[error("no SSH agent on this machine (SSH_AUTH_SOCK is not set)")]
    NoAgent,
    #[error("your SSH agent could not be reached: {0}")]
    AgentUnreachable(String),
    #[error("your SSH agent did not sign (it may have asked you, or no longer holds the key)")]
    AgentRefused,
}

/// What the guest's side sends, as the call's arguments. Every value is
/// standard base64 of the bytes `ssh` gave its agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInRequest {
    /// The server's host key, from `session-bind`.
    pub host_key: String,
    /// The session identifier, from `session-bind`.
    pub session_id: String,
    /// The server's signature over the session identifier.
    pub host_signature: String,
    /// The bytes `ssh` asked to have signed.
    pub data: String,
    /// The sign request's flags.
    pub flags: u32,
}

/// A request that passed every check: what the owner is shown, and what is
/// recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The listed host whose key the server proved.
    pub host: String,
    /// The account the sign-in is for.
    pub user: String,
    /// The owner's key, as `SHA256:…`.
    pub key: String,
    /// The server's host key, as `SHA256:…`.
    pub host_key: String,
}

fn decode(value: &str, what: &'static str) -> Result<Vec<u8>, SignInError> {
    data_encoding::BASE64
        .decode(value.as_bytes())
        .map_err(|_| SignInError::Malformed(what))
}

/// The key bytes of a public key written as `type base64`.
fn blob(key: &str) -> Option<Vec<u8>> {
    let body = key.split(' ').nth(1)?;
    data_encoding::BASE64.decode(body.as_bytes()).ok()
}

fn fingerprint(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "SHA256:{}",
        data_encoding::BASE64_NOPAD.encode(&Sha256::digest(blob))
    )
}

/// Reads SSH wire values: `uint32`, `byte`, `boolean`, `string`.
pub struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader(bytes)
    }
    pub fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }
    pub fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }
    pub fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > self.0.len() {
            return None;
        }
        let (value, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(value)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Appends an SSH `string`.
pub fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(value);
}

/// Reads one agent message: its type and body. `None` at the end of the
/// stream.
pub async fn read_message<R: AsyncReadExt + Unpin>(
    stream: &mut R,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "agent message of a bad length",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    let kind = body.remove(0);
    Ok(Some((kind, body)))
}

/// Writes one agent message.
pub async fn write_message<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    kind: u8,
    body: &[u8],
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.extend_from_slice(
        &u32::try_from(body.len() + 1)
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.push(kind);
    out.extend_from_slice(body);
    stream.write_all(&out).await?;
    stream.flush().await
}

/// A `session-bind@openssh.com` extension's contents, after its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub signature: Vec<u8>,
    pub forwarding: bool,
}
impl SessionBind {
    /// Parses the body of an extension message that names `session-bind`.
    /// `None` for another extension or a malformed one.
    pub fn parse(body: &[u8]) -> Option<SessionBind> {
        let mut r = Reader::new(body);
        if r.string()? != SESSION_BIND.as_bytes() {
            return None;
        }
        let bind = SessionBind {
            host_key: r.string()?.to_vec(),
            session_id: r.string()?.to_vec(),
            signature: r.string()?.to_vec(),
            forwarding: r.byte()? != 0,
        };
        r.is_empty().then_some(bind)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![];
        put_string(&mut out, SESSION_BIND.as_bytes());
        put_string(&mut out, &self.host_key);
        put_string(&mut out, &self.session_id);
        put_string(&mut out, &self.signature);
        out.push(u8::from(self.forwarding));
        out
    }
}

/// Checks a sign-in request against the item. Nothing is signed here.
pub fn check(target: &Target, request: &SignInRequest) -> Result<Checked, SignInError> {
    let Target::SignIn { key, hosts, plain } = target else {
        return Err(SignInError::NotSignIn);
    };
    let host_key = decode(&request.host_key, "host key")?;
    let session_id = decode(&request.session_id, "session identifier")?;
    let host_signature = decode(&request.host_signature, "host signature")?;
    let data = decode(&request.data, "data")?;
    if !matches!(request.flags, 0 | RSA_SHA2_256 | RSA_SHA2_512) {
        return Err(SignInError::Malformed("flags"));
    }
    if session_id.is_empty() || session_id.len() > 64 {
        return Err(SignInError::Malformed("session identifier"));
    }

    // 1. The server is a listed host: its key is the one pinned for it.
    let host: &RemoteHost = hosts
        .iter()
        .find(|h| blob(&h.host_key).is_some_and(|pinned| pinned == host_key))
        .ok_or(SignInError::UnlistedHost)?;

    // 2. The server proved, in this connection, that it holds that key.
    let parsed_key = ssh_key::PublicKey::from_bytes(&host_key)?;
    let signature = ssh_key::Signature::try_from(host_signature.as_slice())
        .map_err(|_| SignInError::BadHostProof)?;
    use signature::Verifier;
    Verifier::verify(&parsed_key, &session_id, &signature)
        .map_err(|_| SignInError::BadHostProof)?;

    // 3. The bytes are a public-key sign-in for that session, with the
    //    item's key, and nothing more.
    let own_key = blob(key).ok_or(SignInError::NotSignIn)?;
    let mut r = Reader::new(&data);
    let malformed = SignInError::NotThisSignIn;
    if r.string().ok_or(malformed("no session"))? != session_id.as_slice() {
        return Err(malformed("another session"));
    }
    if r.byte() != Some(USERAUTH_REQUEST) {
        return Err(malformed("not a sign-in request"));
    }
    let user = r.string().ok_or(malformed("no user"))?;
    let user = std::str::from_utf8(user)
        .ok()
        .filter(|u| !u.is_empty() && u.len() <= 256 && !u.chars().any(char::is_control))
        .ok_or(malformed("user name"))?
        .to_string();
    if r.string() != Some(b"ssh-connection".as_slice()) {
        return Err(malformed("another service"));
    }
    let method = r.string().ok_or(malformed("no method"))?;
    let hostbound = match method {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return Err(malformed("another method")),
    };
    if r.byte() != Some(1) {
        return Err(malformed("not a signature"));
    }
    let _algorithm = r.string().ok_or(malformed("no algorithm"))?;
    if r.string() != Some(own_key.as_slice()) {
        return Err(malformed("another key"));
    }
    if hostbound && r.string() != Some(host_key.as_slice()) {
        return Err(malformed("bound to another host"));
    }
    // A server that offers host-bound sign-in gets nothing else: a plain
    // sign-in names no server, so it could be used on another one by
    // someone who holds this server's host key.
    if !hostbound && !plain.contains(&host.alias) {
        return Err(malformed(
            "a plain sign-in, where the server offers host-bound sign-in",
        ));
    }
    if !r.is_empty() {
        return Err(malformed("trailing bytes"));
    }
    Ok(Checked {
        host: host.alias.clone(),
        user,
        key: fingerprint(&own_key),
        host_key: fingerprint(&host_key),
    })
}

impl From<ssh_key::Error> for SignInError {
    fn from(_: ssh_key::Error) -> Self {
        SignInError::BadHostProof
    }
}

/// Reads a call's arguments as a sign-in request.
pub fn request(arguments: &Value) -> Result<SignInRequest, SignInError> {
    serde_json::from_value(arguments.clone()).map_err(|_| SignInError::Malformed("arguments"))
}

/// What a waiting sign-in is, one line to a fact, for the owner. `None`
/// when the request does not pass its checks (it would be refused).
pub fn describe(target: &Target, arguments: &Value) -> Option<Vec<String>> {
    let checked = check(target, &request(arguments).ok()?).ok()?;
    Some(vec![
        format!("sign in to: {}", checked.host),
        format!("as: {}", checked.user),
        format!("server key: {}", checked.host_key),
    ])
}

/// Checks the request, then has the owner's SSH agent at `agent` sign it.
/// The result holds the signature, as `ssh` wants it back, and the facts
/// that were checked.
pub async fn sign_in(
    target: &Target,
    arguments: &Value,
    agent: Option<&Path>,
) -> Result<Value, SignInError> {
    let request = request(arguments)?;
    let checked = check(target, &request)?;
    let agent = agent.ok_or(SignInError::NoAgent)?;
    let bind = SessionBind {
        host_key: decode(&request.host_key, "host key")?,
        session_id: decode(&request.session_id, "session identifier")?,
        signature: decode(&request.host_signature, "host signature")?,
        forwarding: false,
    };
    let Target::SignIn { key, .. } = target else {
        return Err(SignInError::NotSignIn);
    };
    let key_blob = blob(key).ok_or(SignInError::NotSignIn)?;
    let data = decode(&request.data, "data")?;
    let signature = tokio::time::timeout(
        AGENT_WAIT,
        agent_sign(agent, &bind, &key_blob, &data, request.flags),
    )
    .await
    .map_err(|_| SignInError::AgentRefused)??;
    Ok(serde_json::json!({
        "signature": data_encoding::BASE64.encode(&signature),
        "host": checked.host,
        "user": checked.user,
        "key": checked.key,
        "host_key": checked.host_key,
    }))
}

/// The keys the SSH agent at `socket` holds: each as `type base64`, with
/// its comment.
pub async fn agent_keys(socket: &Path) -> Result<Vec<(String, String)>, SignInError> {
    let unreachable = |e: std::io::Error| SignInError::AgentUnreachable(e.to_string());
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::UnixStream::connect(socket),
    )
    .await
    .map_err(|_| SignInError::AgentUnreachable("timed out".into()))?
    .map_err(unreachable)?;
    write_message(&mut stream, REQUEST_IDENTITIES, &[])
        .await
        .map_err(unreachable)?;
    let answer = tokio::time::timeout(Duration::from_secs(10), read_message(&mut stream))
        .await
        .map_err(|_| SignInError::AgentUnreachable("timed out".into()))?
        .map_err(unreachable)?;
    let Some((IDENTITIES_ANSWER, body)) = answer else {
        return Err(SignInError::AgentRefused);
    };
    let mut r = Reader::new(&body);
    let count = r.u32().ok_or(SignInError::Malformed("key list"))?;
    let mut keys = vec![];
    for _ in 0..count.min(1024) {
        let blob = r.string().ok_or(SignInError::Malformed("key list"))?;
        let comment = r.string().ok_or(SignInError::Malformed("key list"))?;
        let mut kind = Reader::new(blob);
        let Some(kind) = kind.string().and_then(|k| std::str::from_utf8(k).ok()) else {
            continue;
        };
        keys.push((
            format!("{kind} {}", data_encoding::BASE64.encode(blob)),
            String::from_utf8_lossy(comment).into_owned(),
        ));
    }
    Ok(keys)
}

/// Asks the SSH agent at `socket` to sign, after telling it the session,
/// so that an agent that limits a key to some hosts (`ssh-add -h`) checks
/// too. An agent that does not know `session-bind` signs all the same.
async fn agent_sign(
    socket: &Path,
    bind: &SessionBind,
    key: &[u8],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, SignInError> {
    let unreachable = |e: std::io::Error| SignInError::AgentUnreachable(e.to_string());
    let mut stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(unreachable)?;
    write_message(&mut stream, EXTENSION, &bind.encode())
        .await
        .map_err(unreachable)?;
    match read_message(&mut stream).await.map_err(unreachable)? {
        Some((SUCCESS | FAILURE, _)) => {}
        // Some agents answer an unknown extension with their own code.
        Some((28, _)) | Some((29, _)) | Some((30, _)) => {}
        _ => return Err(SignInError::AgentRefused),
    }
    let mut body = vec![];
    put_string(&mut body, key);
    put_string(&mut body, data);
    body.extend_from_slice(&flags.to_be_bytes());
    write_message(&mut stream, SIGN_REQUEST, &body)
        .await
        .map_err(unreachable)?;
    match read_message(&mut stream).await.map_err(unreachable)? {
        Some((SIGN_RESPONSE, body)) => {
            let mut r = Reader::new(&body);
            let signature = r.string().ok_or(SignInError::AgentRefused)?;
            Ok(signature.to_vec())
        }
        _ => Err(SignInError::AgentRefused),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ssh_key::PrivateKey;
    use std::sync::atomic::{AtomicU8, Ordering};

    /// A new Ed25519 key each time, from a counted seed.
    fn key() -> PrivateKey {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let seed = [NEXT.fetch_add(1, Ordering::Relaxed); 32];
        PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&seed))
    }
    fn openssh(key: &PrivateKey) -> String {
        let text = key.public_key().to_openssh().unwrap();
        text.split(' ').take(2).collect::<Vec<_>>().join(" ")
    }
    fn b64(bytes: &[u8]) -> String {
        data_encoding::BASE64.encode(bytes)
    }
    fn userauth(session: &[u8], user: &str, key: &[u8], hostbound: Option<&[u8]>) -> Vec<u8> {
        let mut out = vec![];
        put_string(&mut out, session);
        out.push(USERAUTH_REQUEST);
        put_string(&mut out, user.as_bytes());
        put_string(&mut out, b"ssh-connection");
        match hostbound {
            Some(_) => put_string(&mut out, b"publickey-hostbound-v00@openssh.com"),
            None => put_string(&mut out, b"publickey"),
        }
        out.push(1);
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, key);
        if let Some(host) = hostbound {
            put_string(&mut out, host);
        }
        out
    }
    struct Case {
        target: Target,
        host: PrivateKey,
        owner: PrivateKey,
        session: Vec<u8>,
    }
    fn case() -> Case {
        let (host, owner) = (key(), key());
        let target = Target::SignIn {
            key: openssh(&owner),
            hosts: vec![RemoteHost {
                alias: "git.example".into(),
                host_key: openssh(&host),
            }],
            // Most tests send plain sign-ins; one below does not allow them.
            plain: vec!["git.example".into()],
        };
        Case {
            target,
            host,
            owner,
            session: vec![7; 32],
        }
    }
    fn signed(host: &PrivateKey, session: &[u8]) -> Vec<u8> {
        use signature::Signer;
        let sig: ssh_key::Signature = host.try_sign(session).unwrap();
        sig.encode_vec().unwrap()
    }
    use ssh_key::encoding::Encode;
    fn host_blob(k: &PrivateKey) -> Vec<u8> {
        k.public_key().key_data().encode_vec().unwrap()
    }
    fn request_for(c: &Case, data: Vec<u8>) -> SignInRequest {
        SignInRequest {
            host_key: b64(&host_blob(&c.host)),
            session_id: b64(&c.session),
            host_signature: b64(&signed(&c.host, &c.session)),
            data: b64(&data),
            flags: 0,
        }
    }

    #[test]
    fn a_sign_in_to_a_listed_host_passes() {
        let c = case();
        let own = host_blob(&c.owner);
        let checked = check(
            &c.target,
            &request_for(&c, userauth(&c.session, "git", &own, None)),
        )
        .unwrap();
        assert_eq!(checked.host, "git.example");
        assert_eq!(checked.user, "git");
        let hb = host_blob(&c.host);
        check(
            &c.target,
            &request_for(&c, userauth(&c.session, "git", &own, Some(&hb))),
        )
        .unwrap();
    }

    #[test]
    fn where_the_server_offers_host_bound_sign_in_a_plain_one_is_refused() {
        let mut c = case();
        if let Target::SignIn { plain, .. } = &mut c.target {
            plain.clear();
        }
        let own = host_blob(&c.owner);
        // Someone holding the listed server's host key proves it for a
        // session with another server, and asks for a plain sign-in there.
        assert!(matches!(
            check(
                &c.target,
                &request_for(&c, userauth(&c.session, "git", &own, None))
            ),
            Err(SignInError::NotThisSignIn(_))
        ));
        let hb = host_blob(&c.host);
        check(
            &c.target,
            &request_for(&c, userauth(&c.session, "git", &own, Some(&hb))),
        )
        .unwrap();
    }

    #[test]
    fn an_unlisted_host_is_refused_even_with_a_valid_proof() {
        let c = case();
        let other = key();
        let own = host_blob(&c.owner);
        let mut request = request_for(&c, userauth(&c.session, "git", &own, None));
        request.host_key = b64(&host_blob(&other));
        request.host_signature = b64(&signed(&other, &c.session));
        assert!(matches!(
            check(&c.target, &request),
            Err(SignInError::UnlistedHost)
        ));
    }

    #[test]
    fn a_listed_key_without_the_servers_proof_is_refused() {
        let c = case();
        let own = host_blob(&c.owner);
        let mut request = request_for(&c, userauth(&c.session, "git", &own, None));
        // Signed by another key, or over another session.
        request.host_signature = b64(&signed(&key(), &c.session));
        assert!(matches!(
            check(&c.target, &request),
            Err(SignInError::BadHostProof)
        ));
        request.host_signature = b64(&signed(&c.host, &[9; 32]));
        assert!(matches!(
            check(&c.target, &request),
            Err(SignInError::BadHostProof)
        ));
    }

    #[test]
    fn only_a_sign_in_for_the_same_session_and_key_is_signed() {
        let c = case();
        let own = host_blob(&c.owner);
        let refused = |data: Vec<u8>| {
            matches!(
                check(&c.target, &request_for(&c, data)),
                Err(SignInError::NotThisSignIn(_))
            )
        };
        // Another session.
        assert!(refused(userauth(&[8; 32], "git", &own, None)));
        // Another key.
        assert!(refused(userauth(
            &c.session,
            "git",
            &host_blob(&key()),
            None
        )));
        // Bound to another host.
        assert!(refused(userauth(
            &c.session,
            "git",
            &own,
            Some(&host_blob(&key()))
        )));
        // Anything else to sign: a git commit signature, trailing bytes.
        assert!(refused(b"SSHSIG\0\0\0\x01".to_vec()));
        let mut long = userauth(&c.session, "git", &own, None);
        long.push(0);
        assert!(refused(long));
    }

    #[test]
    fn describe_names_host_user_and_server_key() {
        let c = case();
        let own = host_blob(&c.owner);
        let args =
            serde_json::to_value(request_for(&c, userauth(&c.session, "deploy", &own, None)))
                .unwrap();
        let lines = describe(&c.target, &args).unwrap();
        assert_eq!(lines[0], "sign in to: git.example");
        assert_eq!(lines[1], "as: deploy");
        assert!(lines[2].starts_with("server key: SHA256:"));
    }

    #[test]
    fn session_bind_round_trips() {
        let bind = SessionBind {
            host_key: vec![1, 2],
            session_id: vec![3],
            signature: vec![4, 5, 6],
            forwarding: true,
        };
        assert_eq!(SessionBind::parse(&bind.encode()), Some(bind));
        let mut other = vec![];
        put_string(&mut other, b"query");
        assert_eq!(SessionBind::parse(&other), None);
    }
}
