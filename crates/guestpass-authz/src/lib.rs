//! Warrants over item IDs (spec §8.2.1).
//!
//! Warrants constrain an `item` argument to approved item IDs; they never
//! carry paths. The manifest that gives IDs their meaning is committed by
//! hash in a signed extension. On every call the sharer's daemon checks the
//! chain and proof of possession with `tenuo`, then checks that the call's
//! target equals the item exactly.

use guestpass_manifest::{Item, Manifest, ManifestError, Target, Tool};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;
use tenuo::approval::ApprovalPayload;
pub use tenuo::approval::SignedApproval;
use tenuo::approval_gate::{
    APPROVAL_GATE_EXTENSION_KEY, ApprovalGateMap, ArgApprovalGate, ToolApprovalGate,
};
use tenuo::{
    Authorizer, ConstraintSet, ConstraintValue, OneOf, PublicKey, Signature, SigningKey, Warrant,
    Wildcard,
};

/// Warrant extension holding the SHA-256 of the canonical manifest.
pub const MANIFEST_EXTENSION: &str = "guestpass.manifest";

/// The call argument naming the item.
pub const ITEM_ARG: &str = "item";
/// The call argument repeating a file item's path.
pub const PATH_ARG: &str = "path";
/// The call argument repeating a run item's argv.
pub const ARGV_ARG: &str = "argv";

#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("no approved items")]
    NothingApproved,
    #[error("the warrant does not limit every tool to listed item IDs")]
    UnlistedItems,
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error("warrant error: {0}")]
    Warrant(#[from] tenuo::Error),
}

/// Why a call was refused. Shown in the live view and recorded in receipts.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Denial {
    #[error("unknown tool `{0}`")]
    UnknownTool(String),
    #[error("the call is not authorized: {0}")]
    Unauthorized(String),
    #[error("the warrant was issued for a different manifest")]
    WrongManifest,
    #[error("item {0} is not in the manifest")]
    UnknownItem(u32),
    #[error("item {0} cannot be used with this tool")]
    WrongKind(u32),
    #[error("the call's target does not match item {0} exactly")]
    TargetMismatch(u32),
    #[error("the call has no valid `item` argument")]
    MissingItem,
    /// The owner asked to approve each call of this item: this one waits
    /// for their word. With it, the hash their approval must be signed over.
    #[error("the owner's approval is needed for this call")]
    ApprovalNeeded([u8; 32]),
}

impl Denial {
    /// Why a call was refused, in words that quote nothing the bot sent:
    /// what a session record keeps for a refused call.
    pub fn kind(&self) -> String {
        match self {
            Denial::UnknownTool(_) => "unknown tool".into(),
            Denial::Unauthorized(_) => "not authorized".into(),
            other => other.to_string(),
        }
    }

    /// Whether `reason` is a [`Denial::kind`], so a record that gives it
    /// for a refused call carries no text of the sharer's machine's own.
    pub fn is_kind(reason: &str) -> bool {
        let id = reason
            .split(' ')
            .find_map(|word| word.parse::<u32>().ok())
            .unwrap_or_default();
        [
            Denial::UnknownTool(String::new()),
            Denial::Unauthorized(String::new()),
            Denial::WrongManifest,
            Denial::UnknownItem(id),
            Denial::WrongKind(id),
            Denial::TargetMismatch(id),
            Denial::MissingItem,
        ]
        .iter()
        .any(|denial| denial.kind() == reason)
    }
}

fn constraints_for(tool: Tool, ids: &[u32]) -> ConstraintSet {
    let mut set = ConstraintSet::new();
    set.insert(
        ITEM_ARG,
        OneOf::from_values(ids.iter().map(|&id| i64::from(id))),
    );
    // The target argument is checked against the manifest by the daemon;
    // the warrant only declares that the field exists.
    match tool {
        Tool::McpCall | Tool::SshSign => set.insert("arguments", Wildcard::new()),
        Tool::EnvInfo => {}
        Tool::ListDir | Tool::ReadFile | Tool::Stat => set.insert(PATH_ARG, Wildcard::new()),
        Tool::Run => set.insert(ARGV_ARG, Wildcard::new()),
    }
    set
}

fn capabilities(manifest: &Manifest, ids: &BTreeSet<u32>) -> Vec<(Tool, ConstraintSet)> {
    Tool::ALL
        .into_iter()
        .filter_map(|tool| {
            let tool_ids = manifest.ids_for_tool(tool, ids);
            (!tool_ids.is_empty()).then(|| (tool, constraints_for(tool, &tool_ids)))
        })
        .collect()
}

/// Mints the claimant's warrant from the session root (§8.1). It is
/// terminal: nothing is minted below it yet, so a chain that delegates it
/// to another key is refused, live and in the record.
pub fn mint_claimant(
    root: &SigningKey,
    holder: PublicKey,
    manifest: &Manifest,
    approved: &BTreeSet<u32>,
    ttl: Duration,
) -> Result<Warrant, AuthzError> {
    mint_guest(root, holder, manifest, approved, ttl, 0)
}

/// Mint authority for an explicitly admitted sharing guest. Existing bot
/// claimants remain terminal; only the multi-user admission path opts in.
pub fn mint_guest(
    root: &SigningKey,
    holder: PublicKey,
    manifest: &Manifest,
    approved: &BTreeSet<u32>,
    ttl: Duration,
    delegation_depth: u32,
) -> Result<Warrant, AuthzError> {
    mint_guest_asking(
        root,
        holder,
        manifest,
        approved,
        &BTreeSet::new(),
        ttl,
        delegation_depth,
    )
}

/// As [`mint_guest`], with items whose every call waits for the owner's
/// approval. The warrant itself says so: it carries an approval gate for
/// those items and names the session's key as the one that may approve.
/// The authorizer then refuses such a call until it comes with an
/// approval that key signed over that exact call.
pub fn mint_guest_asking(
    root: &SigningKey,
    holder: PublicKey,
    manifest: &Manifest,
    approved: &BTreeSet<u32>,
    ask: &BTreeSet<u32>,
    ttl: Duration,
    delegation_depth: u32,
) -> Result<Warrant, AuthzError> {
    let caps = capabilities(manifest, approved);
    if caps.is_empty() {
        return Err(AuthzError::NothingApproved);
    }
    let mut builder = Warrant::builder();
    let mut gates = ApprovalGateMap::new();
    for (tool, set) in caps {
        let asked = manifest.ids_for_tool(tool, &approved.intersection(ask).copied().collect());
        if !asked.is_empty() {
            gates.insert(
                tool.name().to_string(),
                ToolApprovalGate::with_args(BTreeMap::from([(
                    ITEM_ARG.to_string(),
                    ArgApprovalGate::Constraint(
                        OneOf::from_values(asked.iter().map(|&id| i64::from(id))).into(),
                    ),
                )])),
            );
        }
        builder = builder.capability(tool.name(), set);
    }
    if !gates.is_empty() {
        builder = builder
            .required_approvers(vec![root.public_key()])
            .min_approvals(1)
            .extension(
                APPROVAL_GATE_EXTENSION_KEY,
                tenuo::approval_gate::encode_approval_gate_map(&gates)?,
            );
    }
    Ok(builder
        .holder(holder)
        .ttl(ttl)
        .max_depth(delegation_depth)
        .extension(MANIFEST_EXTENSION, manifest.hash()?.to_vec())
        .build(root)?)
}

/// Where an approval carries the digest of the call's own arguments.
pub const CALL_EXTENSION: &str = "guestpass.call";

/// The digest of a call's arguments as the guest sent them. The hash the
/// authorizer gives covers what the guest's proof covers, which for a
/// file leaves out the part asked for; this covers all of it.
pub fn call_digest(arguments: &serde_json::Value) -> Result<[u8; 32], Denial> {
    use sha2::{Digest, Sha256};
    let canonical = serde_jcs::to_vec(arguments)
        .map_err(|_| Denial::Unauthorized("arguments cannot be written canonically".into()))?;
    Ok(Sha256::digest(canonical).into())
}

/// The owner's approval of one call: signed by the session's key over the
/// hash the authorizer gave for that call and over the call's own
/// arguments, good for a short while.
pub fn approve(
    root: &SigningKey,
    request_hash: [u8; 32],
    now: u64,
    arguments: &serde_json::Value,
) -> Result<SignedApproval, Denial> {
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&SigningKey::generate().public_key().to_bytes()[..16]);
    Ok(SignedApproval::create(
        ApprovalPayload {
            version: 1,
            request_hash,
            nonce,
            external_id: "owner".into(),
            approved_at: now,
            expires_at: now + APPROVAL_SECONDS,
            extensions: Some(HashMap::from([(
                CALL_EXTENSION.to_string(),
                call_digest(arguments)?.to_vec(),
            )])),
        },
        root,
    ))
}

/// Whether an approval was signed for a call with exactly these
/// arguments.
pub fn approval_is_for(approval: &SignedApproval, arguments: &serde_json::Value) -> bool {
    let (Ok(payload), Ok(digest)) = (approval.verify(), call_digest(arguments)) else {
        return false;
    };
    payload
        .extensions
        .as_ref()
        .and_then(|extensions| extensions.get(CALL_EXTENSION))
        .is_some_and(|signed| signed.as_slice() == digest.as_slice())
}

/// How long an approval is good for after the owner gives it.
pub const APPROVAL_SECONDS: u64 = 120;

/// Mints a single-item warrant for an approved step-up (§8.4). `manifest`
/// must already contain the appended item.
pub fn mint_step_up(
    root: &SigningKey,
    holder: PublicKey,
    manifest: &Manifest,
    item_id: u32,
    ttl: Duration,
) -> Result<Warrant, AuthzError> {
    mint_claimant(root, holder, manifest, &BTreeSet::from([item_id]), ttl)
}

/// Narrows `parent` to `ids`, for a skill or a forwarded pass. Signed by the
/// parent's holder; `tenuo` rejects any child wider than its parent, and
/// any child of a terminal warrant, which every warrant minted here is.
pub fn narrow(
    parent: &Warrant,
    parent_holder: &SigningKey,
    new_holder: PublicKey,
    manifest: &Manifest,
    ids: &BTreeSet<u32>,
    ttl: Duration,
) -> Result<Warrant, AuthzError> {
    let caps = capabilities(manifest, ids);
    if caps.is_empty() {
        return Err(AuthzError::NothingApproved);
    }
    let mut builder = parent.attenuate();
    for (tool, set) in caps {
        builder = builder.capability(tool.name(), set);
    }
    Ok(builder.holder(new_holder).ttl(ttl).build(parent_holder)?)
}

/// The item IDs `warrant` grants, across all its tools. The helper uses
/// this to show its agent what it may call; the daemon never relies on it.
pub fn granted_ids(warrant: &Warrant) -> BTreeSet<u32> {
    let Some(caps) = warrant.capabilities() else {
        return BTreeSet::new();
    };
    caps.values()
        .filter_map(|set| match set.get(ITEM_ARG) {
            Some(tenuo::Constraint::OneOf(one_of)) => Some(&one_of.values),
            _ => None,
        })
        .flatten()
        .filter_map(|value| match value {
            ConstraintValue::Integer(id) => u32::try_from(*id).ok(),
            _ => None,
        })
        .collect()
}

/// The item IDs `warrant` grants, read strictly. Every tool it names must
/// limit `item` to a set of IDs or to one ID; any other shape is an error.
/// Use this wherever a grant's items are shown, compared or recorded, so
/// the list is never shorter than what the warrant allows.
pub fn item_ids(warrant: &Warrant) -> Result<BTreeSet<u32>, AuthzError> {
    fn id(value: &ConstraintValue) -> Result<u32, AuthzError> {
        match value {
            ConstraintValue::Integer(id) => {
                u32::try_from(*id).map_err(|_| AuthzError::UnlistedItems)
            }
            _ => Err(AuthzError::UnlistedItems),
        }
    }
    let caps = warrant.capabilities().ok_or(AuthzError::UnlistedItems)?;
    let mut ids = BTreeSet::new();
    for set in caps.values() {
        match set.get(ITEM_ARG) {
            Some(tenuo::Constraint::OneOf(one_of)) => {
                for value in &one_of.values {
                    ids.insert(id(value)?);
                }
            }
            Some(tenuo::Constraint::Exact(exact)) => {
                ids.insert(id(&exact.value)?);
            }
            _ => return Err(AuthzError::UnlistedItems),
        }
    }
    Ok(ids)
}

/// The arguments a helper sends to use `item`.
pub fn call_args(item: &Item) -> HashMap<String, ConstraintValue> {
    let mut args = HashMap::from([(
        ITEM_ARG.to_string(),
        ConstraintValue::Integer(item.id.into()),
    )]);
    match &item.target {
        Target::Mcp { .. } | Target::SignIn { .. } => {
            args.insert("arguments".into(), ConstraintValue::String("{}".into()));
        }
        Target::EnvInfo => {}
        Target::List { path, .. } | Target::Read { path, .. } | Target::Stat { path } => {
            args.insert(PATH_ARG.into(), ConstraintValue::String(path.clone()));
        }
        Target::Run { argv, .. } | Target::Remote { argv, .. } => {
            args.insert(
                ARGV_ARG.into(),
                ConstraintValue::List(argv.iter().cloned().map(ConstraintValue::String).collect()),
            );
        }
    }
    args
}

/// A command template whose call arguments fill in bounded parameters: its
/// argv, its parameters, and whether it also holds command grants (which
/// cannot be combined with parameters). `None` for any other item,
/// including commands without parameters.
fn template(
    target: &Target,
) -> Option<(
    &[String],
    &std::collections::BTreeMap<String, guestpass_manifest::ParamSpec>,
    bool,
)> {
    match target {
        Target::Run {
            argv,
            params,
            host_grants,
            ..
        } if !params.is_empty() => Some((argv, params, host_grants.is_some())),
        Target::Remote { argv, params, .. } if !params.is_empty() => Some((argv, params, false)),
        _ => None,
    }
}

/// The one argument a read takes: where in the file's text to start.
pub const OFFSET_ARG: &str = "offset";

/// Where a read starts, from its arguments: 0 when none is given, and
/// `None` when they hold anything but a whole-number [`OFFSET_ARG`].
/// Which part of an approved file is read is not authority, so it is not
/// among the arguments a warrant constrains or a proof signs; the
/// holder's signature over the whole request covers it.
pub fn read_offset(arguments: &serde_json::Value) -> Option<i64> {
    let given = arguments.as_object()?;
    match given.len() {
        0 => Some(0),
        1 => given.get(OFFSET_ARG)?.as_i64(),
        _ => None,
    }
}

/// Bind every MCP argument to the PoP and enforce owner-pinned fields.
/// The manifest commitment binds the upstream identity, schema and fixed fields.
pub fn call_args_with(
    item: &Item,
    arguments: &serde_json::Value,
) -> Result<HashMap<String, ConstraintValue>, Denial> {
    let mut args = call_args(item);
    if let Target::Mcp { fixed, .. } = &item.target {
        let supplied = arguments
            .as_object()
            .ok_or(Denial::TargetMismatch(item.id))?;
        if fixed
            .iter()
            .any(|(key, value)| supplied.get(key) != Some(value))
        {
            return Err(Denial::TargetMismatch(item.id));
        }
        let canonical =
            serde_jcs::to_string(arguments).map_err(|_| Denial::TargetMismatch(item.id))?;
        args.insert("arguments".into(), ConstraintValue::String(canonical));
    } else if matches!(item.target, Target::SignIn { .. }) {
        // The whole sign-in request is bound: the host's proof, the
        // session and the bytes to sign. What they hold is checked where
        // the sign-in runs.
        if !arguments.is_object() {
            return Err(Denial::TargetMismatch(item.id));
        }
        let canonical =
            serde_jcs::to_string(arguments).map_err(|_| Denial::TargetMismatch(item.id))?;
        args.insert("arguments".into(), ConstraintValue::String(canonical));
    } else if let Some((argv, params, granted)) = template(&item.target) {
        if granted {
            return Err(Denial::TargetMismatch(item.id));
        }
        let resolved = guestpass_manifest::resolve_run_argv(argv, params, arguments)
            .map_err(|_| Denial::TargetMismatch(item.id))?;
        args.insert(
            ARGV_ARG.into(),
            ConstraintValue::List(resolved.into_iter().map(ConstraintValue::String).collect()),
        );
    } else if matches!(item.target, Target::Read { .. }) {
        read_offset(arguments).ok_or(Denial::TargetMismatch(item.id))?;
    } else if arguments.as_object().is_none_or(|args| !args.is_empty()) {
        return Err(Denial::TargetMismatch(item.id));
    }
    Ok(args)
}

/// The sharer's side of a pass: the session root, the manifest, and every
/// manifest hash this session has issued warrants for (step-ups append
/// items, which changes the hash; earlier warrants stay valid).
pub struct Session {
    authorizer: Authorizer,
    manifest: Manifest,
    issued_hashes: Vec<[u8; 32]>,
}

impl Session {
    pub fn new(root: PublicKey, manifest: Manifest) -> Result<Session, AuthzError> {
        let hash = manifest.hash()?;
        Ok(Session {
            authorizer: Authorizer::new().with_trusted_root(root),
            manifest,
            issued_hashes: vec![hash],
        })
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Appends a step-up item and records the new manifest hash.
    pub fn append(&mut self, selector: &str, target: Target) -> Result<u32, AuthzError> {
        let id = self.manifest.append(selector, target)?;
        self.issued_hashes.push(self.manifest.hash()?);
        Ok(id)
    }

    /// Authorizes one call by `holder`, the key that claimed the pass.
    /// Returns the item it acts on.
    pub fn authorize(
        &self,
        chain: &[Warrant],
        holder: &PublicKey,
        tool_name: &str,
        args: &HashMap<String, ConstraintValue>,
        pop: &Signature,
    ) -> Result<&Item, Denial> {
        self.authorize_approved(chain, holder, tool_name, args, pop, &[])
    }

    /// As [`Session::authorize`], with the owner's approvals for this
    /// call. A call of an item the owner asked to approve is refused with
    /// [`Denial::ApprovalNeeded`] until it comes with one.
    pub fn authorize_approved(
        &self,
        chain: &[Warrant],
        holder: &PublicKey,
        tool_name: &str,
        args: &HashMap<String, ConstraintValue>,
        pop: &Signature,
        approvals: &[SignedApproval],
    ) -> Result<&Item, Denial> {
        self.authorize_approved_at(chain, holder, tool_name, args, pop, approvals, None)
    }

    /// As [`Session::authorize_approved`], judged at the time `at` (seconds)
    /// when one is given. A record's entry carries a time and is checked
    /// again at it: a call judged at that same time cannot pass now and
    /// fail then.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_approved_at(
        &self,
        chain: &[Warrant],
        holder: &PublicKey,
        tool_name: &str,
        args: &HashMap<String, ConstraintValue>,
        pop: &Signature,
        approvals: &[SignedApproval],
        at: Option<u64>,
    ) -> Result<&Item, Denial> {
        let tool =
            Tool::from_name(tool_name).ok_or_else(|| Denial::UnknownTool(tool_name.to_string()))?;

        // Cryptographic checks first, so unauthenticated callers learn nothing
        // about the manifest.
        let checked = match at {
            Some(at) => self.authorizer.check_chain_with_pop_args_as_of(
                chain,
                tool_name,
                args,
                args,
                Some(pop),
                approvals,
                i64::try_from(at).map_err(|e| Denial::Unauthorized(e.to_string()))?,
            ),
            None => self
                .authorizer
                .check_chain(chain, tool_name, args, Some(pop), approvals),
        };
        checked.map_err(|e| match e {
            tenuo::Error::ApprovalRequired { request, .. } => {
                Denial::ApprovalNeeded(request.request_hash)
            }
            e => Denial::Unauthorized(e.to_string()),
        })?;
        // The record's check (§13): a call signed by any other key, even
        // one the claimant delegated to, is not the claimant's call.
        if chain.last().map(Warrant::authorized_holder) != Some(holder) {
            return Err(Denial::Unauthorized(
                "the warrant is held by another key than the claimant's".into(),
            ));
        }

        let root_hash = chain
            .first()
            .and_then(|w| w.extension(MANIFEST_EXTENSION))
            .ok_or(Denial::WrongManifest)?;
        if !self
            .issued_hashes
            .iter()
            .any(|h| h.as_slice() == root_hash.as_slice())
        {
            return Err(Denial::WrongManifest);
        }

        let id = match args.get(ITEM_ARG) {
            Some(ConstraintValue::Integer(n)) => {
                u32::try_from(*n).map_err(|_| Denial::MissingItem)?
            }
            _ => return Err(Denial::MissingItem),
        };
        let item = self.manifest.get(id).ok_or(Denial::UnknownItem(id))?;
        if item.target.tool() != tool {
            return Err(Denial::WrongKind(id));
        }
        let expected = if matches!(item.target, Target::Mcp { .. } | Target::SignIn { .. }) {
            let Some(ConstraintValue::String(encoded)) = args.get("arguments") else {
                return Err(Denial::TargetMismatch(id));
            };
            let arguments =
                serde_json::from_str(encoded).map_err(|_| Denial::TargetMismatch(id))?;
            call_args_with(item, &arguments)?
        } else if let Some((argv, params, granted)) = template(&item.target) {
            if granted {
                return Err(Denial::TargetMismatch(id));
            }
            let Some(ConstraintValue::List(values)) = args.get(ARGV_ARG) else {
                return Err(Denial::TargetMismatch(id));
            };
            let resolved: Vec<String> = values
                .iter()
                .map(|v| match v {
                    ConstraintValue::String(s) => Ok(s.clone()),
                    _ => Err(Denial::TargetMismatch(id)),
                })
                .collect::<Result<_, _>>()?;
            guestpass_manifest::verify_resolved_run_argv(argv, params, &resolved)
                .map_err(|_| Denial::TargetMismatch(id))?;
            HashMap::from([
                (
                    ITEM_ARG.to_string(),
                    ConstraintValue::Integer(item.id.into()),
                ),
                (
                    ARGV_ARG.to_string(),
                    ConstraintValue::List(
                        resolved.into_iter().map(ConstraintValue::String).collect(),
                    ),
                ),
            ])
        } else {
            call_args(item)
        };
        if expected != *args {
            return Err(Denial::TargetMismatch(id));
        }
        Ok(item)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guestpass_manifest::{FileId, Network, PolicyRef};

    const TTL: Duration = Duration::from_secs(600);

    fn read(path: &str, ino: u64) -> Target {
        Target::Read {
            path: path.into(),
            max_bytes: 262_144,
            file_id: FileId { dev: 1, ino },
        }
    }

    fn manifest() -> Manifest {
        Manifest::from_groups(
            PolicyRef {
                source: "vitejs/vite".into(),
                commit: "3f9c2e1".into(),
            },
            vec![
                (
                    "vite-config".into(),
                    vec![read("vite.config.ts", 10), read("package.json", 11)],
                ),
                (
                    "layout".into(),
                    vec![Target::List {
                        path: ".".into(),
                        depth: 2,
                    }],
                ),
                (
                    "vite-debug".into(),
                    vec![Target::Run {
                        argv: vec![
                            "node_modules/.bin/vite".into(),
                            "--debug".into(),
                            "hmr".into(),
                        ],
                        params: BTreeMap::new(),
                        host_grants: None,
                        binary_sha256: "9f2c".into(),
                        cwd: ".".into(),
                        timeout_s: 10,
                        network: Network::Offline,
                        env: Default::default(),
                    }],
                ),
            ],
        )
        .unwrap()
    }

    /// A call is judged at the time it is given, which is the time its
    /// record entry will carry: the same proof passes at one time and is
    /// too old at another, whatever the clock says now.
    #[test]
    fn a_call_is_judged_at_the_time_its_entry_carries() {
        let root = SigningKey::generate();
        let guest = SigningKey::generate();
        let m = manifest();
        let session = Session::new(root.public_key(), m.clone()).unwrap();
        let warrant =
            mint_claimant(&root, guest.public_key(), &m, &BTreeSet::from([1]), TTL).unwrap();
        let chain = [warrant.clone()];
        let item = m.get(1).unwrap();
        let tool = item.target.tool().name();
        let args = call_args(item);
        let pop = warrant.sign(&guest, tool, &args).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let at = |time: u64| {
            session.authorize_approved_at(
                &chain,
                &guest.public_key(),
                tool,
                &args,
                &pop,
                &[],
                Some(time),
            )
        };
        assert!(at(now).is_ok());
        // Well inside the warrant's ten minutes, so only the proof's age
        // can be what refuses it.
        assert!(TTL.as_secs() > 300);
        assert!(at(now + 300).is_err(), "the proof is old by then");
    }

    /// The owner asks to approve each call of one item. The warrant says
    /// so, and the authorizer holds that call until the owner's key has
    /// signed an approval over exactly it.
    #[test]
    fn a_call_of_an_item_the_owner_asked_about_waits_for_their_approval() {
        let root = SigningKey::generate();
        let guest = SigningKey::generate();
        let m = manifest();
        let session = Session::new(root.public_key(), m.clone()).unwrap();
        let warrant = mint_guest_asking(
            &root,
            guest.public_key(),
            &m,
            &BTreeSet::from([1, 2, 4]),
            &BTreeSet::from([2, 4]),
            TTL,
            0,
        )
        .unwrap();
        let chain = [warrant.clone()];
        let call = |id: u32, approvals: &[SignedApproval]| {
            let item = m.get(id).unwrap();
            let tool = item.target.tool().name();
            let args = call_args(item);
            let pop = warrant.sign(&guest, tool, &args).unwrap();
            session
                .authorize_approved(&chain, &guest.public_key(), tool, &args, &pop, approvals)
                .map(|item| item.id)
        };
        // An item the owner did not ask about is called as before.
        assert_eq!(call(1, &[]), Ok(1));
        // One they did ask about waits, and says what must be approved.
        let Err(Denial::ApprovalNeeded(read_hash)) = call(2, &[]) else {
            panic!("the call did not wait for approval");
        };
        let Err(Denial::ApprovalNeeded(run_hash)) = call(4, &[]) else {
            panic!("the call did not wait for approval");
        };
        assert_ne!(read_hash, run_hash);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // With the owner's approval of that call, it goes through.
        let approved = approve(&root, read_hash, now, &serde_json::json!({})).unwrap();
        // It names the arguments it was given for, and no others.
        assert!(approval_is_for(&approved, &serde_json::json!({})));
        assert!(!approval_is_for(
            &approved,
            &serde_json::json!({"offset": 4096})
        ));
        assert_eq!(call(2, std::slice::from_ref(&approved)), Ok(2));
        // The approval is for that call alone, and only the owner's key gives one.
        assert!(call(4, std::slice::from_ref(&approved)).is_err());
        let stranger = approve(
            &SigningKey::generate(),
            run_hash,
            now,
            &serde_json::json!({}),
        )
        .unwrap();
        assert!(call(4, &[stranger]).is_err());
        let late = approve(
            &root,
            run_hash,
            now - 2 * APPROVAL_SECONDS,
            &serde_json::json!({}),
        )
        .unwrap();
        assert!(call(4, &[late]).is_err());
        assert_eq!(
            call(
                4,
                &[approve(&root, run_hash, now, &serde_json::json!({})).unwrap()]
            ),
            Ok(4)
        );
        // A warrant with nothing asked about has no gate at all.
        let plain =
            mint_guest(&root, guest.public_key(), &m, &BTreeSet::from([2]), TTL, 0).unwrap();
        assert!(plain.approval_gate_map().unwrap().is_none());
        assert!(warrant.approval_gate_map().unwrap().is_some());
    }

    struct Fixture {
        root: SigningKey,
        bot: SigningKey,
        session: Session,
        claimant: Warrant,
    }

    fn fixture(approved: &[u32]) -> Fixture {
        let root = SigningKey::generate();
        let bot = SigningKey::generate();
        let m = manifest();
        let claimant = mint_claimant(
            &root,
            bot.public_key(),
            &m,
            &approved.iter().copied().collect(),
            TTL,
        )
        .unwrap();
        let session = Session::new(root.public_key(), m).unwrap();
        Fixture {
            root,
            bot,
            session,
            claimant,
        }
    }

    /// A call under `chain`, signed by `signer`, from the pass's claimant.
    fn call(
        f: &Fixture,
        chain: &[Warrant],
        signer: &SigningKey,
        tool: &str,
        args: HashMap<String, ConstraintValue>,
    ) -> Result<u32, Denial> {
        call_as(f, &f.bot.public_key(), chain, signer, tool, args)
    }

    /// The same, as if `holder` had claimed the pass.
    fn call_as(
        f: &Fixture,
        holder: &PublicKey,
        chain: &[Warrant],
        signer: &SigningKey,
        tool: &str,
        args: HashMap<String, ConstraintValue>,
    ) -> Result<u32, Denial> {
        let leaf = chain.last().unwrap();
        let pop = leaf.sign(signer, tool, &args).unwrap();
        f.session
            .authorize(chain, holder, tool, &args, &pop)
            .map(|item| item.id)
    }

    /// A claimant warrant as guestpass 0.1.5 and earlier minted it, which
    /// could be delegated.
    fn delegable_claimant(f: &Fixture, ids: &[u32]) -> Warrant {
        let mut builder = Warrant::builder();
        for (tool, set) in capabilities(f.session.manifest(), &ids.iter().copied().collect()) {
            builder = builder.capability(tool.name(), set);
        }
        builder
            .holder(f.bot.public_key())
            .ttl(TTL)
            .extension(
                MANIFEST_EXTENSION,
                f.session.manifest().hash().unwrap().to_vec(),
            )
            .build(&f.root)
            .unwrap()
    }

    /// `child` relinked under `parent` and signed again by `parent`'s
    /// holder, which only a forger would do: tenuo's builders refuse to
    /// delegate a terminal warrant.
    fn relinked(mut child: Warrant, parent: &Warrant, holder: &SigningKey) -> Warrant {
        use sha2::Digest;
        let p = &mut child.payload;
        p.parent_hash = Some(sha2::Sha256::digest(&parent.payload_bytes).into());
        p.depth = parent.depth() + 1;
        p.issued_at = parent.payload.issued_at;
        p.expires_at = parent.payload.expires_at;
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&child.payload, &mut bytes).unwrap();
        child.signature = holder.sign(&[&[child.envelope_version][..], &bytes].concat());
        child.payload_bytes = bytes;
        // Through the wire, as a call carries it.
        tenuo::wire::decode(&tenuo::wire::encode(&child).unwrap()).unwrap()
    }

    #[test]
    fn granted_ids_lists_the_items_of_every_tool() {
        let f = fixture(&[1, 3, 4]);
        assert_eq!(granted_ids(&f.claimant), BTreeSet::from([1, 3, 4]));
    }

    /// A root warrant whose `read_file` items are written as `item`.
    fn hand_minted(item: impl Into<tenuo::Constraint>) -> Warrant {
        let mut set = ConstraintSet::new();
        set.insert(ITEM_ARG, item);
        set.insert(PATH_ARG, Wildcard::new());
        Warrant::builder()
            .capability(Tool::ReadFile.name(), set)
            .holder(SigningKey::generate().public_key())
            .ttl(TTL)
            .build(&SigningKey::generate())
            .unwrap()
    }

    #[test]
    fn item_ids_counts_sets_and_single_ids() {
        let f = fixture(&[1, 3, 4]);
        assert_eq!(item_ids(&f.claimant).unwrap(), BTreeSet::from([1, 3, 4]));
        assert_eq!(
            item_ids(&hand_minted(tenuo::Exact::new(2i64))).unwrap(),
            BTreeSet::from([2])
        );
        // The lenient reader leaves a single ID out; nothing that shows or
        // records a grant may use it.
        assert!(granted_ids(&hand_minted(tenuo::Exact::new(2i64))).is_empty());
    }

    #[test]
    fn item_ids_refuses_what_it_cannot_list() {
        for unlisted in [
            hand_minted(Wildcard::new()),
            hand_minted(tenuo::Range::new(Some(1.0), Some(4.0)).unwrap()),
            hand_minted(tenuo::Exact::new("2")),
            hand_minted(OneOf::from_values([-1i64])),
        ] {
            assert!(matches!(
                item_ids(&unlisted),
                Err(AuthzError::UnlistedItems)
            ));
        }
        // A tool with no `item` limit at all.
        let mut set = ConstraintSet::new();
        set.insert(PATH_ARG, Wildcard::new());
        let open = Warrant::builder()
            .capability(Tool::ReadFile.name(), set)
            .holder(SigningKey::generate().public_key())
            .ttl(TTL)
            .build(&SigningKey::generate())
            .unwrap();
        assert!(matches!(item_ids(&open), Err(AuthzError::UnlistedItems)));
    }

    #[test]
    fn allows_an_approved_item_with_proof_of_possession() {
        let f = fixture(&[1, 2, 3]);
        let args = call_args(f.session.manifest().get(1).unwrap());
        let chain = [f.claimant.clone()];
        assert_eq!(call(&f, &chain, &f.bot, "read_file", args), Ok(1));
    }

    #[test]
    fn refuses_a_stolen_warrant_without_the_holder_key() {
        let f = fixture(&[1]);
        let args = call_args(f.session.manifest().get(1).unwrap());
        let thief = SigningKey::generate();
        let chain = [f.claimant.clone()];
        assert!(matches!(
            call(&f, &chain, &thief, "read_file", args),
            Err(Denial::Unauthorized(_))
        ));
    }

    #[test]
    fn refuses_items_the_sharer_removed() {
        let f = fixture(&[1, 3]);
        let args = call_args(f.session.manifest().get(2).unwrap());
        let chain = [f.claimant.clone()];
        assert!(matches!(
            call(&f, &chain, &f.bot, "read_file", args),
            Err(Denial::Unauthorized(_))
        ));
    }

    #[test]
    fn refuses_a_different_path_under_an_approved_id() {
        let f = fixture(&[1]);
        let mut args = call_args(f.session.manifest().get(1).unwrap());
        args.insert("path".into(), ConstraintValue::String(".env".into()));
        let chain = [f.claimant.clone()];
        assert_eq!(
            call(&f, &chain, &f.bot, "read_file", args),
            Err(Denial::TargetMismatch(1))
        );
    }

    #[test]
    fn refuses_using_an_item_with_the_wrong_tool() {
        let f = fixture(&[1, 3]);
        // Item 3 is a directory listing; claim it is a file read.
        let mut args = call_args(f.session.manifest().get(1).unwrap());
        args.insert("item".into(), ConstraintValue::Integer(3));
        let chain = [f.claimant.clone()];
        assert!(call(&f, &chain, &f.bot, "read_file", args).is_err());
    }

    #[test]
    fn refuses_a_warrant_for_another_manifest() {
        let f = fixture(&[1]);
        let mut other = manifest();
        other.policy.commit = "deadbeef".into();
        let foreign = mint_claimant(
            &f.root,
            f.bot.public_key(),
            &other,
            &BTreeSet::from([1]),
            TTL,
        )
        .unwrap();
        let args = call_args(f.session.manifest().get(1).unwrap());
        assert_eq!(
            call(&f, &[foreign], &f.bot, "read_file", args),
            Err(Denial::WrongManifest)
        );
    }

    #[test]
    fn narrowing_cannot_widen() {
        let f = fixture(&[1, 2, 3, 4]);
        let parent = delegable_claimant(&f, &[1, 2, 3, 4]);
        let skill_key = SigningKey::generate();
        let skill = narrow(
            &parent,
            &f.bot,
            skill_key.public_key(),
            f.session.manifest(),
            &BTreeSet::from([1, 4]),
            Duration::from_secs(300),
        )
        .unwrap();
        assert_eq!(granted_ids(&skill), BTreeSet::from([1, 4]));

        // A child asking for more than the parent is rejected.
        let small = delegable_claimant(&f, &[1]);
        let widened = narrow(
            &small,
            &f.bot,
            skill_key.public_key(),
            f.session.manifest(),
            &BTreeSet::from([1, 2]),
            TTL,
        );
        assert!(
            widened.is_err(),
            "a widening child must be refused at mint time"
        );
    }

    /// The claimant and step-up warrants cannot be passed on: tenuo
    /// refuses to mint a child of either, and refuses a forged one.
    #[test]
    fn claimant_and_step_up_warrants_are_terminal() {
        let mut f = fixture(&[1, 2]);
        let id = f
            .session
            .append("package-sources", read("packages/ui/src/index.ts", 20))
            .unwrap();
        let step_up =
            mint_step_up(&f.root, f.bot.public_key(), f.session.manifest(), id, TTL).unwrap();
        let delegate = SigningKey::generate();
        for warrant in [&f.claimant, &step_up] {
            assert!(warrant.is_terminal());
            let ids = granted_ids(warrant);
            let child = narrow(
                warrant,
                &f.bot,
                delegate.public_key(),
                f.session.manifest(),
                &ids,
                TTL,
            );
            assert!(
                matches!(
                    child,
                    Err(AuthzError::Warrant(tenuo::Error::DepthExceeded(..)))
                ),
                "{child:?}"
            );
        }

        // A child made under a delegable twin of the claimant and relinked
        // to it, presented by its own holder.
        let twin = delegable_claimant(&f, &[1, 2]);
        let child = narrow(
            &twin,
            &f.bot,
            delegate.public_key(),
            f.session.manifest(),
            &BTreeSet::from([1]),
            TTL,
        )
        .unwrap();
        let forged = relinked(child, &f.claimant, &f.bot);
        let args = call_args(f.session.manifest().get(1).unwrap());
        assert!(matches!(
            call_as(
                &f,
                &delegate.public_key(),
                &[f.claimant.clone(), forged],
                &delegate,
                "read_file",
                args
            ),
            Err(Denial::Unauthorized(ref why)) if why.contains("max_depth")
        ));
    }

    /// Like the record's offline check (§13): a chain the claimant
    /// delegated to another key is refused, though tenuo accepts it.
    #[test]
    fn refuses_a_chain_held_by_another_key_than_the_claimant() {
        let f = fixture(&[1]);
        // Warrants from guestpass 0.1.5 and earlier could be delegated.
        let parent = delegable_claimant(&f, &[1]);
        let delegate = SigningKey::generate();
        let child = narrow(
            &parent,
            &f.bot,
            delegate.public_key(),
            f.session.manifest(),
            &BTreeSet::from([1]),
            TTL,
        )
        .unwrap();
        let chain = [parent, child];
        let args = call_args(f.session.manifest().get(1).unwrap());
        assert!(matches!(
            call(&f, &chain, &delegate, "read_file", args.clone()),
            Err(Denial::Unauthorized(ref why)) if why.contains("another key")
        ));
        // Only the holder is wrong: had the delegate claimed the pass, it
        // would pass.
        assert_eq!(
            call_as(
                &f,
                &delegate.public_key(),
                &chain,
                &delegate,
                "read_file",
                args
            ),
            Ok(1)
        );
    }

    #[test]
    fn a_read_takes_where_to_start_and_nothing_else() {
        use serde_json::json;
        let m = manifest();
        let read = m.get(1).unwrap();
        // The offset is not among what the warrant constrains or the
        // proof signs: with it or without, the signed arguments are the same.
        for ok in [json!({}), json!({"offset": 32000}), json!({"offset": -500})] {
            assert_eq!(call_args_with(read, &ok).unwrap(), call_args(read), "{ok}");
        }
        assert_eq!(read_offset(&json!({})), Some(0));
        assert_eq!(read_offset(&json!({"offset": -500})), Some(-500));
        for bad in [
            json!({"offset": "5"}),
            json!({"offset": 1.5}),
            json!({"offset": 1, "path": ".env"}),
            json!({"path": ".env"}),
            json!([]),
        ] {
            assert_eq!(
                call_args_with(read, &bad),
                Err(Denial::TargetMismatch(1)),
                "{bad}"
            );
        }
        // Only a read: any other item still takes no argument.
        let other = m
            .items
            .iter()
            .find(|i| !matches!(i.target, Target::Read { .. } | Target::Mcp { .. }))
            .unwrap();
        assert!(call_args_with(other, &json!({"offset": 0})).is_err());
        assert!(call_args_with(other, &json!({})).is_ok());
    }

    #[test]
    fn step_up_items_use_a_sibling_warrant() {
        let mut f = fixture(&[1]);
        let id = f
            .session
            .append("package-sources", read("packages/ui/src/index.ts", 20))
            .unwrap();
        let sibling =
            mint_step_up(&f.root, f.bot.public_key(), f.session.manifest(), id, TTL).unwrap();
        let args = call_args(f.session.manifest().get(id).unwrap());
        assert_eq!(
            call(&f, &[sibling], &f.bot, "read_file", args.clone()),
            Ok(id)
        );
        // The original warrant still does not cover it.
        assert!(call(&f, &[f.claimant.clone()], &f.bot, "read_file", args).is_err());
    }

    #[test]
    fn a_full_manifest_fits_in_one_warrant() {
        let targets = (0..guestpass_manifest::MAX_ITEMS as u64)
            .map(|i| Target::Stat {
                path: format!("node_modules/.pnpm/pkg-{i}/node_modules/pkg-{i}"),
            })
            .collect();
        let m = Manifest::from_groups(
            PolicyRef {
                source: "vitejs/vite".into(),
                commit: "3f9c2e1".into(),
            },
            vec![("pnpm-links".into(), targets)],
        )
        .unwrap();
        let all: BTreeSet<u32> = m.items.iter().map(|i| i.id).collect();
        let root = SigningKey::generate();
        let w = mint_claimant(&root, SigningKey::generate().public_key(), &m, &all, TTL).unwrap();
        let encoded = tenuo::wire::encode(&w).unwrap();
        assert!(
            encoded.len() < tenuo::MAX_WARRANT_SIZE,
            "warrant is {} bytes",
            encoded.len()
        );
    }

    #[test]
    fn refusal_kinds_quote_nothing_the_bot_sent() {
        for denial in [
            Denial::UnknownTool("read_file; see https://example.com".into()),
            Denial::Unauthorized("signature expired at 12:00".into()),
            Denial::WrongManifest,
            Denial::UnknownItem(41),
            Denial::WrongKind(7),
            Denial::TargetMismatch(3),
            Denial::MissingItem,
        ] {
            assert!(Denial::is_kind(&denial.kind()), "{denial:?}");
        }
        for reason in [
            "unknown tool `x`",
            "the call is not authorized: anything",
            "item 05 is not in the manifest",
            "item 5 is not in the manifest. Visit example.com",
            "see the logs",
            "",
        ] {
            assert!(!Denial::is_kind(reason), "{reason}");
        }
    }

    #[test]
    fn parameterized_run_binds_resolved_argv_to_pop_and_enforces_constraints() {
        let (argv, params) = guestpass_manifest::parse_command_template(&[
            "pytest".into(),
            "{file:path:tests/**}".into(),
            "-n".into(),
            "{n:int:1..4}".into(),
        ])
        .unwrap();
        let m = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![(
                "tests".into(),
                vec![Target::Run {
                    host_grants: None,
                    argv,
                    params,
                    binary_sha256: "9f2c".into(),
                    cwd: ".".into(),
                    timeout_s: 30,
                    network: Network::Offline,
                    env: Default::default(),
                }],
            )],
        )
        .unwrap();
        let item = m.get(1).unwrap();
        let root = SigningKey::generate();
        let holder = SigningKey::generate();
        let session = Session::new(root.public_key(), m.clone()).unwrap();
        let approved = BTreeSet::from([1]);
        let warrant = mint_guest(&root, holder.public_key(), &m, &approved, TTL, 0).unwrap();

        // Valid parameters succeed.
        let valid_args = serde_json::json!({"file": "tests/auth.py", "n": 2});
        let call = call_args_with(item, &valid_args).unwrap();
        assert_eq!(
            call[ARGV_ARG],
            ConstraintValue::List(vec![
                ConstraintValue::String("pytest".into()),
                ConstraintValue::String("tests/auth.py".into()),
                ConstraintValue::String("-n".into()),
                ConstraintValue::String("2".into()),
            ])
        );
        let pop = warrant.sign(&holder, Tool::Run.name(), &call).unwrap();
        assert_eq!(
            session
                .authorize(
                    std::slice::from_ref(&warrant),
                    &holder.public_key(),
                    Tool::Run.name(),
                    &call,
                    &pop,
                )
                .unwrap()
                .id,
            1
        );

        // Out-of-bounds parameter rejected at call_args_with.
        assert_eq!(
            call_args_with(item, &serde_json::json!({"file": "tests/auth.py", "n": 99})),
            Err(Denial::TargetMismatch(1))
        );
        assert_eq!(
            call_args_with(item, &serde_json::json!({"file": "src/main.py", "n": 2})),
            Err(Denial::TargetMismatch(1))
        );

        // Forged PoP signed directly over out-of-policy argv is rejected by Session::authorize.
        let forged = HashMap::from([
            (ITEM_ARG.to_string(), ConstraintValue::Integer(1)),
            (
                ARGV_ARG.to_string(),
                ConstraintValue::List(vec![
                    ConstraintValue::String("pytest".into()),
                    ConstraintValue::String("src/secret.py".into()),
                    ConstraintValue::String("-n".into()),
                    ConstraintValue::String("2".into()),
                ]),
            ),
        ]);
        let forged_pop = warrant.sign(&holder, Tool::Run.name(), &forged).unwrap();
        assert_eq!(
            session.authorize(
                std::slice::from_ref(&warrant),
                &holder.public_key(),
                Tool::Run.name(),
                &forged,
                &forged_pop,
            ),
            Err(Denial::TargetMismatch(1))
        );

        // Per-call owner approval is bound to the exact parameter arguments.
        let ask_warrant =
            mint_guest_asking(&root, holder.public_key(), &m, &approved, &approved, TTL, 0)
                .unwrap();
        let pop_a = ask_warrant.sign(&holder, Tool::Run.name(), &call).unwrap();
        let Denial::ApprovalNeeded(hash_a) = session
            .authorize_approved(
                std::slice::from_ref(&ask_warrant),
                &holder.public_key(),
                Tool::Run.name(),
                &call,
                &pop_a,
                &[],
            )
            .unwrap_err()
        else {
            panic!("expected ApprovalNeeded");
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let approval_a = approve(&root, hash_a, now, &valid_args).unwrap();
        assert!(approval_is_for(&approval_a, &valid_args));
        assert!(
            session
                .authorize_approved(
                    std::slice::from_ref(&ask_warrant),
                    &holder.public_key(),
                    Tool::Run.name(),
                    &call,
                    &pop_a,
                    std::slice::from_ref(&approval_a),
                )
                .is_ok()
        );
        // Replaying approval_a for different arguments fails both approval_is_for and authorize_approved.
        let other_args = serde_json::json!({"file": "tests/other.py", "n": 2});
        assert!(!approval_is_for(&approval_a, &other_args));
        let call_b = call_args_with(item, &other_args).unwrap();
        let pop_b = ask_warrant
            .sign(&holder, Tool::Run.name(), &call_b)
            .unwrap();
        assert!(
            session
                .authorize_approved(
                    std::slice::from_ref(&ask_warrant),
                    &holder.public_key(),
                    Tool::Run.name(),
                    &call_b,
                    &pop_b,
                    std::slice::from_ref(&approval_a),
                )
                .is_err()
        );
    }
    #[test]
    fn sign_in_binds_every_request_field_to_proof_and_approval() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEr/1jivRd3VWwmIZz+CrvCvuWaQUY1Esk+7y8qOP5S2";
        let m = Manifest::from_groups(
            PolicyRef {
                source: "owner-selected".into(),
                commit: "sharing-v2".into(),
            },
            vec![(
                "sign in".into(),
                vec![Target::SignIn {
                    key: key.into(),
                    hosts: vec![guestpass_manifest::RemoteHost {
                        alias: "host".into(),
                        host_key: key.into(),
                    }],
                    plain: vec![],
                }],
            )],
        )
        .unwrap();
        let item = m.get(1).unwrap();
        let root = SigningKey::generate();
        let holder = SigningKey::generate();
        let session = Session::new(root.public_key(), m.clone()).unwrap();
        let items = BTreeSet::from([1]);
        let warrant =
            mint_guest_asking(&root, holder.public_key(), &m, &items, &items, TTL, 0).unwrap();
        let chain = std::slice::from_ref(&warrant);
        let tool = item.target.tool().name();
        // Cryptographic SSH validity is checked by the tools crate. Here the
        // authorization layer must bind every byte of the request it receives.
        let request = serde_json::json!({
            "host_key": "aG9zdA==", "session_id": "c2Vzc2lvbg==",
            "host_signature": "cHJvb2Y=", "data": "c2lnbiBpbg==", "flags": 0
        });
        let call = call_args_with(item, &request).unwrap();
        let pop = warrant.sign(&holder, tool, &call).unwrap();
        let ungated = mint_guest(&root, holder.public_key(), &m, &items, TTL, 0).unwrap();
        let ungated_chain = std::slice::from_ref(&ungated);
        let ungated_pop = ungated.sign(&holder, tool, &call).unwrap();
        assert!(
            session
                .authorize(
                    ungated_chain,
                    &holder.public_key(),
                    tool,
                    &call,
                    &ungated_pop
                )
                .is_ok()
        );
        let Denial::ApprovalNeeded(hash) = session
            .authorize_approved(chain, &holder.public_key(), tool, &call, &pop, &[])
            .unwrap_err()
        else {
            panic!("expected approval gate")
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let approval = approve(&root, hash, now, &request).unwrap();
        let approvals = std::slice::from_ref(&approval);
        assert!(
            session
                .authorize_approved(chain, &holder.public_key(), tool, &call, &pop, approvals)
                .is_ok()
        );
        for field in ["host_key", "session_id", "host_signature", "data", "flags"] {
            let mut changed = request.clone();
            changed[field] = if field == "flags" {
                serde_json::json!(2)
            } else {
                serde_json::json!("Y2hhbmdlZA==")
            };
            let other = call_args_with(item, &changed).unwrap();
            // Isolate proof binding from the approval gate: a stale proof fails,
            // while a fresh proof for these same arguments succeeds.
            assert!(
                session
                    .authorize(
                        ungated_chain,
                        &holder.public_key(),
                        tool,
                        &other,
                        &ungated_pop
                    )
                    .is_err(),
                "proof did not bind {field}"
            );
            let fresh_ungated_pop = ungated.sign(&holder, tool, &other).unwrap();
            assert!(
                session
                    .authorize(
                        ungated_chain,
                        &holder.public_key(),
                        tool,
                        &other,
                        &fresh_ungated_pop
                    )
                    .is_ok(),
                "fresh proof failed for {field}"
            );
            assert!(!approval_is_for(&approval, &changed), "{field}");
            assert!(
                session
                    .authorize_approved(chain, &holder.public_key(), tool, &other, &pop, approvals)
                    .is_err(),
                "old proof accepted changed {field}"
            );
            let fresh_pop = warrant.sign(&holder, tool, &other).unwrap();
            assert!(
                session
                    .authorize_approved(
                        chain,
                        &holder.public_key(),
                        tool,
                        &other,
                        &fresh_pop,
                        approvals
                    )
                    .is_err(),
                "old approval accepted changed {field}"
            );
        }
    }
}
