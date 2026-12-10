//! The session record (spec §13): who connected, and every call, refusal
//! and request, with the bot's own signature on each call and a hash of
//! each output. The reporter's approval covers the record's digest, so a
//! posted diagnosis is tied to exactly the session that produced it.
//!
//! The record holds no file contents or command output, only their
//! hashes, and only the items the bot used: it is meant to be published
//! with the diagnosis. The full manifest stays in the reporter's receipt.

use crate::messages::{B64, ItemRequest, decode_warrant};
use guestpass_claims::WorkflowCheck;
use guestpass_manifest::{Network, Target};
use guestpass_tools::ToolOutput;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use tenuo::{Authorizer, ConstraintValue, PublicKey, Signature};

pub const RECORD_VERSION: u8 = 1;
const RECORD_CONTEXT: &[u8] = b"guestpass-record-v1\0";

/// Who connected, under which policy and manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Start {
    /// The manifest's hash when the bot claimed the pass.
    pub manifest: B64,
    pub policy_source: String,
    pub policy_commit: String,
    pub repository: String,
    pub workflow: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_sha: Option<String>,
    pub run_id: String,
    /// The GitHub user whose comment started the run.
    pub actor_id: String,
    /// The bot's key, which signs every call.
    pub holder: B64,
    pub at: i64,
    /// `github-hosted` or `self-hosted`, as GitHub signed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// What the workflow file at `workflow_sha` runs, as the sharer's
    /// machine read it (§7.1.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_check: Option<WorkflowCheck>,
    /// How the sharer's machine isolated commands (§9.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<Sandbox>,
    /// GitHub's ID for `repository`, which survives renames and transfers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    /// What ties `holder` to a real run of `repository`'s workflow, so
    /// anyone can check later which run made the calls (§13). Missing in
    /// records from guestpass 0.1.3 and earlier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<ClaimProof>,
}

/// The bot's claim as the sharer's machine verified it (§7.1). GitHub's
/// token names the run and an audience that covers both endpoints and the
/// nonce; the holder's binding signature covers the bot's endpoint, the
/// nonce and the holder key. Together they tie the key that signed every
/// call to that run.
///
/// The token is published with the record. By then it has expired (GitHub
/// issues them for minutes), and its audience names this one connection,
/// so no other service accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimProof {
    /// GitHub Actions' OIDC token for the run.
    pub token: String,
    /// The bot's endpoint ID, which the token's audience names.
    pub bot_endpoint: B64,
    pub nonce: B64,
    /// The holder key's signature over `binding_message`.
    pub binding: B64,
}

/// How `run` items were isolated. A run whose sandbox the launcher did not
/// confirm returns no output, so every answered run ran under this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sandbox {
    /// Such as "Seatbelt" or "network namespace and Landlock".
    pub mechanism: String,
    /// Whether commands could use localhost.
    pub loopback: bool,
    /// Whether home-directory credentials (`~/.ssh`, ...) were unreadable.
    pub home_secrets: bool,
    /// Whether secret files inside the project were unreadable.
    pub project_secrets: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    Call {
        tool: String,
        args: BTreeMap<String, ConstraintValue>,
        /// Indexes into [`Record::warrants`], root first.
        chain: Vec<u32>,
        /// The bot's proof of possession over `tool` and `args`.
        pop: B64,
        /// When the sharer received it, unix seconds.
        at: i64,
        outcome: CallOutcome,
    },
    Request {
        request: ItemRequest,
        /// The bot's reason, as shown to the sharer.
        reason: String,
        /// The item it became, if the sharer approved it.
        added: Option<u32>,
        /// Why not, otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refused: Option<String>,
        at: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum CallOutcome {
    /// The item ran; `output` is the SHA-256 of the output as sent to the
    /// bot (JSON).
    Answered {
        item: u32,
        target: String,
        output: B64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stopped: Option<String>,
        /// For a run, whether it could reach the network.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<RunNetwork>,
    },
    /// The tool failed. Its error is not kept: it may name paths outside
    /// the project.
    Failed {
        item: u32,
        target: String,
    },
    Cancelled {
        item: u32,
        target: String,
    },
    Refused {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunNetwork {
    /// Loopback only, or nothing under seccomp.
    Offline,
    Online,
}

impl RunNetwork {
    pub fn of(target: &Target) -> Option<RunNetwork> {
        match target {
            Target::Run { network, .. } => Some(match network {
                Network::Offline => RunNetwork::Offline,
                Network::Online => RunNetwork::Online,
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub version: u8,
    /// Mixed into each output hash, so a reader cannot confirm a guess
    /// about a short output by hashing it. Missing in records from
    /// guestpass 0.1.3 and earlier, whose hashes are unsalted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<B64>,
    pub start: Start,
    /// Every warrant a call presented, each once.
    pub warrants: Vec<B64>,
    pub entries: Vec<Entry>,
}

/// What one call sent the bot, kept only in the sharer's receipt (§13).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sent {
    /// The call's entry in [`Record::entries`], numbered from 1.
    pub entry: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<ToolOutput>,
    /// A failed call's error, which the record leaves out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One target in words, as the record names it.
pub fn describe(target: &Target) -> String {
    match target {
        Target::Mcp { server, tool, .. } => format!("mcp {server}/{tool}"),
        Target::EnvInfo => "env_info".into(),
        Target::List { path, depth } => format!("list {path} (depth {depth})"),
        Target::Read { path, .. } => format!("read {path}"),
        Target::Stat { path } => format!("stat {path}"),
        Target::Run { argv, .. } => format!("run {}", argv.join(" ")),
        Target::Remote {
            host, argv, sudo, ..
        } => format!(
            "run on {}{}: {}",
            host.alias,
            if *sudo { " as root" } else { "" },
            argv.join(" ")
        ),
        Target::SignIn { .. } => guestpass_manifest::sign_in_summary(target).unwrap_or_default(),
    }
}

/// Whether a call's item and target, as a record names them, are the ones
/// in its arguments, which the bot signed. A posted record shows the
/// names; the signature covers only the tool and arguments. Every daemon
/// has required the arguments to be exactly the item's.
fn labelled_as_signed(
    tool: &str,
    args: &BTreeMap<String, ConstraintValue>,
    item: u32,
    target: &str,
) -> bool {
    use guestpass_authz::{ARGV_ARG, ITEM_ARG, PATH_ARG};
    let signed_item =
        matches!(args.get(ITEM_ARG), Some(ConstraintValue::Integer(n)) if *n == i64::from(item));
    let path = match args.get(PATH_ARG) {
        Some(ConstraintValue::String(path)) => Some(path.as_str()),
        _ => None,
    };
    let argv = match args.get(ARGV_ARG) {
        Some(ConstraintValue::List(argv)) => argv
            .iter()
            .map(|arg| match arg {
                ConstraintValue::String(arg) => Some(arg.as_str()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    signed_item
        && match (tool, path, argv) {
            ("read_file", Some(path), None) => target == format!("read {path}"),
            ("stat", Some(path), None) => target == format!("stat {path}"),
            // The depth is the item's; the call does not repeat it.
            ("list_dir", Some(path), None) => target
                .strip_prefix(&format!("list {path} (depth "))
                .and_then(|rest| rest.strip_suffix(')'))
                .is_some_and(|depth| depth.parse::<u8>().is_ok()),
            ("env_info", None, None) => target == "env_info",
            ("run", None, Some(argv)) => target == format!("run {}", argv.join(" ")),
            _ => false,
        }
}

/// A request as the record keeps it when it was not added: its kind, with
/// no path or command line.
pub fn unrecorded(request: &ItemRequest) -> ItemRequest {
    match request {
        ItemRequest::ReadFile { .. } => ItemRequest::ReadFile {
            path: String::new(),
        },
        ItemRequest::Stat { .. } => ItemRequest::Stat {
            path: String::new(),
        },
        ItemRequest::ListDir { depth, .. } => ItemRequest::ListDir {
            path: String::new(),
            depth: *depth,
        },
        ItemRequest::Run { .. } => ItemRequest::Run { argv: Vec::new() },
    }
}

/// SHA-256 of an output as it was sent, after the record's salt, if any.
pub fn output_hash(salt: Option<&[u8; 16]>, output: &ToolOutput) -> [u8; 32] {
    let mut h = Sha256::new();
    if let Some(salt) = salt {
        h.update(OUTPUT_CONTEXT);
        h.update(salt);
    }
    h.update(serde_json::to_vec(output).unwrap_or_default());
    h.finalize().into()
}

const OUTPUT_CONTEXT: &[u8] = b"guestpass-output-v1\0";

impl Record {
    pub fn new(start: Start) -> Record {
        use rand::RngCore;
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        Record {
            version: RECORD_VERSION,
            salt: Some(B64::encode(&salt)),
            start,
            warrants: Vec::new(),
            entries: Vec::new(),
        }
    }

    /// Records a call; `chain` is stored once per distinct warrant.
    pub fn call(
        &mut self,
        tool: &str,
        args: &HashMap<String, ConstraintValue>,
        chain: &[B64],
        pop: &B64,
        at: i64,
        outcome: CallOutcome,
    ) {
        let chain = chain
            .iter()
            .map(
                |w| match self.warrants.iter().position(|known| known == w) {
                    Some(i) => i as u32,
                    None => {
                        self.warrants.push(w.clone());
                        (self.warrants.len() - 1) as u32
                    }
                },
            )
            .collect();
        self.entries.push(Entry::Call {
            tool: tool.to_string(),
            args: args.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            chain,
            pop: pop.clone(),
            at,
            outcome,
        });
    }

    /// The hash of `output` as this record names it.
    pub fn output_hash(&self, output: &ToolOutput) -> [u8; 32] {
        let salt = self.salt.as_ref().and_then(|s| s.decode::<16>().ok());
        output_hash(salt.as_ref(), output)
    }

    /// The SHA-256 the reporter's approval covers: over the record in
    /// canonical JSON (RFC 8785).
    pub fn digest(&self) -> Result<[u8; 32], String> {
        let json = serde_jcs::to_vec(self).map_err(|e| e.to_string())?;
        Ok(Sha256::new()
            .chain_update(RECORD_CONTEXT)
            .chain_update(json)
            .finalize()
            .into())
    }

    /// Checks that `sent` holds exactly the outputs the record fingerprints:
    /// one for every answered call, each matching its hash. Returns how
    /// many.
    pub fn check_sent(&self, sent: &[Sent]) -> Result<usize, String> {
        let mut matched = 0;
        for (entry, n) in self.entries.iter().zip(1u32..) {
            let Entry::Call {
                tool,
                outcome: CallOutcome::Answered { output, .. },
                ..
            } = entry
            else {
                continue;
            };
            let copy = sent
                .iter()
                .find(|s| s.entry == n)
                .and_then(|s| s.output.as_ref())
                .ok_or_else(|| format!("call {n} ({tool}): its output is missing"))?;
            if B64::encode(&self.output_hash(copy)) != *output {
                return Err(format!(
                    "call {n} ({tool}): the output kept does not match the record"
                ));
            }
            matched += 1;
        }
        if let Some(extra) = sent.iter().find(|s| {
            s.output.is_some()
                && !matches!(
                    self.entries.get((s.entry as usize).wrapping_sub(1)),
                    Some(Entry::Call {
                        outcome: CallOutcome::Answered { .. },
                        ..
                    })
                )
        }) {
            return Err(format!(
                "an output is kept for entry {}, which answered nothing",
                extra.entry
            ));
        }
        Ok(matched)
    }

    /// Checks every call the sharer answered: its warrant chain leads to
    /// `root` (the session key), the bot's key holds it, the bot signed
    /// the call, all as of the time the sharer received it, and the item
    /// and target the record names are the ones the bot signed for.
    /// Refused calls are not checked: the sharer refused them.
    pub fn verify_calls(&self, root: &PublicKey) -> Result<usize, String> {
        if self.version != RECORD_VERSION {
            return Err(format!("unsupported record version {}", self.version));
        }
        let holder = PublicKey::from_bytes(
            &self
                .start
                .holder
                .decode::<32>()
                .map_err(|_| "the record's bot key is malformed")?,
        )
        .map_err(|_| "the record's bot key is malformed")?;
        let authorizer = Authorizer::new().with_trusted_root(root.clone());
        let mut checked = 0;
        for (entry, n) in self.entries.iter().zip(1..) {
            let Entry::Call {
                tool,
                args,
                chain,
                pop,
                at,
                outcome,
            } = entry
            else {
                continue;
            };
            let (item, target) = match outcome {
                CallOutcome::Answered { item, target, .. }
                | CallOutcome::Failed { item, target }
                | CallOutcome::Cancelled { item, target } => (*item, target),
                CallOutcome::Refused { .. } => continue,
            };
            let bad = |why: &str| format!("call {n} ({tool}): {why}");
            if !labelled_as_signed(tool, args, item, target) {
                return Err(bad(
                    "the record names another item or target than the bot signed for",
                ));
            }
            let chain = chain
                .iter()
                .map(|&i| {
                    self.warrants
                        .get(i as usize)
                        .ok_or_else(|| bad("names a warrant the record lacks"))
                        .and_then(|w| decode_warrant(w).map_err(|_| bad("malformed warrant")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let leaf = chain.last().ok_or_else(|| bad("no warrant chain"))?;
            if leaf.authorized_holder() != &holder {
                return Err(bad("the warrant is held by another key than the bot's"));
            }
            let pop = pop
                .decode::<64>()
                .ok()
                .and_then(|b| Signature::from_bytes(&b).ok())
                .ok_or_else(|| bad("malformed signature"))?;
            let args: HashMap<String, ConstraintValue> =
                args.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            authorizer
                .check_chain_with_pop_args_as_of(&chain, tool, &args, &args, Some(&pop), &[], *at)
                .map_err(|e| bad(&e.to_string()))?;
            checked += 1;
        }
        Ok(checked)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn start() -> Start {
        Start {
            manifest: B64::encode(&[0u8; 32]),
            policy_source: "o/r".into(),
            policy_commit: "c".into(),
            repository: "o/r".into(),
            workflow: "w.yml".into(),
            workflow_sha: None,
            run_id: "1".into(),
            actor_id: "1".into(),
            holder: B64::encode(&[0u8; 32]),
            at: 0,
            runner: None,
            workflow_check: None,
            sandbox: None,
            repository_id: None,
            claim: None,
        }
    }

    fn answered(record: &Record, output: &ToolOutput) -> Entry {
        Entry::Call {
            tool: "read_file".into(),
            args: BTreeMap::new(),
            chain: vec![],
            pop: B64::encode(&[0u8; 64]),
            at: 0,
            outcome: CallOutcome::Answered {
                item: 1,
                target: "read a".into(),
                output: B64::encode(&record.output_hash(output)),
                exit_code: None,
                stopped: None,
                network: None,
            },
        }
    }

    /// Each session salts its output hashes, so a reader of the public
    /// record cannot confirm a guess about a short output; the reporter's
    /// kept outputs still match.
    #[test]
    fn output_hashes_are_salted_per_session() {
        let output = ToolOutput::Read {
            text: Some("yes".into()),
            size: 3,
            truncated: false,
            redactions: 0,
        };
        let (a, b) = (Record::new(start()), Record::new(start()));
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.output_hash(&output), b.output_hash(&output));
        assert_ne!(a.output_hash(&output), output_hash(None, &output));

        let mut record = a;
        record.entries.push(answered(&record, &output));
        let sent = [Sent {
            entry: 1,
            output: Some(output.clone()),
            error: None,
        }];
        assert_eq!(record.check_sent(&sent), Ok(1));

        // A record from before salting hashes outputs plainly.
        let mut legacy = Record::new(start());
        legacy.salt = None;
        legacy.entries.push(answered(&legacy, &output));
        assert_eq!(legacy.check_sent(&sent), Ok(1));
        assert!(!serde_json::to_string(&legacy).unwrap().contains("salt"));
    }

    /// Records from guestpass 0.1.5 and earlier, whose warrants could be
    /// delegated, verify as terminal ones do.
    #[test]
    fn calls_verify_under_terminal_and_older_warrants() {
        use guestpass_manifest::{FileId, Manifest, PolicyRef};
        use std::collections::BTreeSet;
        use tenuo::{ConstraintSet, OneOf, SigningKey, Warrant, Wildcard};
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "o/r".into(),
                commit: "c".into(),
            },
            vec![(
                "files".into(),
                vec![Target::Read {
                    path: "a.txt".into(),
                    max_bytes: 10,
                    file_id: FileId { dev: 1, ino: 1 },
                }],
            )],
        )
        .unwrap();
        let (root, bot) = (SigningKey::generate(), SigningKey::generate());
        let ttl = std::time::Duration::from_secs(600);
        let terminal = guestpass_authz::mint_claimant(
            &root,
            bot.public_key(),
            &manifest,
            &BTreeSet::from([1]),
            ttl,
        )
        .unwrap();
        // As guestpass 0.1.5 minted it, with tenuo's default depth.
        let mut caps = ConstraintSet::new();
        caps.insert(guestpass_authz::ITEM_ARG, OneOf::from_values([1i64]));
        caps.insert(guestpass_authz::PATH_ARG, Wildcard::new());
        let older = Warrant::builder()
            .capability("read_file", caps)
            .holder(bot.public_key())
            .ttl(ttl)
            .extension(
                guestpass_authz::MANIFEST_EXTENSION,
                manifest.hash().unwrap().to_vec(),
            )
            .build(&root)
            .unwrap();
        assert!(terminal.is_terminal() && !older.is_terminal());

        let args = guestpass_authz::call_args(manifest.get(1).unwrap());
        for warrant in [terminal, older] {
            let mut record = Record::new(Start {
                holder: B64::encode(&bot.public_key().to_bytes()),
                ..start()
            });
            let pop = warrant.sign(&bot, "read_file", &args).unwrap();
            record.call(
                "read_file",
                &args,
                &[crate::messages::encode_warrant(&warrant).unwrap()],
                &B64::encode(&pop.to_bytes()),
                crate::now_unix(),
                CallOutcome::Failed {
                    item: 1,
                    target: "read a.txt".into(),
                },
            );
            assert_eq!(record.verify_calls(&root.public_key()), Ok(1));
            // Named as another item or target than the bot signed for.
            for (item, target) in [(2, "read a.txt"), (1, "read .env")] {
                let mut relabelled = record.clone();
                if let Some(Entry::Call { outcome, .. }) = relabelled.entries.last_mut() {
                    *outcome = CallOutcome::Failed {
                        item,
                        target: target.into(),
                    };
                }
                let err = relabelled.verify_calls(&root.public_key()).unwrap_err();
                assert!(err.contains("another item or target"), "{err}");
            }
        }
    }

    /// A record names each call by its item and target. Only what the bot
    /// signed for passes: another item's number or target does not.
    #[test]
    fn a_call_is_named_only_as_the_bot_signed_it() {
        use guestpass_manifest::{FileId, Manifest, PolicyRef};
        let targets = vec![
            Target::EnvInfo,
            Target::List {
                path: "src".into(),
                depth: 2,
            },
            Target::Read {
                path: "a.txt".into(),
                max_bytes: 10,
                file_id: FileId { dev: 1, ino: 1 },
            },
            Target::Stat {
                path: "a.txt".into(),
            },
            Target::Run {
                argv: vec!["npm".into(), "test".into()],
                params: Default::default(),
                host_grants: None,
                binary_sha256: "9f2c".into(),
                cwd: ".".into(),
                timeout_s: 10,
                network: Network::Offline,
                env: Default::default(),
            },
        ];
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "o/r".into(),
                commit: "c".into(),
            },
            vec![("all".into(), targets)],
        )
        .unwrap();
        for item in &manifest.items {
            let args: BTreeMap<_, _> = guestpass_authz::call_args(item).into_iter().collect();
            let tool = item.target.tool().name();
            let named = describe(&item.target);
            assert!(labelled_as_signed(tool, &args, item.id, &named), "{named}");
            assert!(
                !labelled_as_signed(tool, &args, item.id + 1, &named),
                "{named}"
            );
            for other in manifest.items.iter().filter(|other| other.id != item.id) {
                let renamed = describe(&other.target);
                assert!(
                    !labelled_as_signed(tool, &args, item.id, &renamed),
                    "{named} as {renamed}"
                );
            }
        }
    }
}
