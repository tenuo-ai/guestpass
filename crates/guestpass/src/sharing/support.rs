//! Data-only support profiles. No executable, credential or arbitrary URL fields.
use super::*;
use anyhow::ensure;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Args)]
pub struct Support {
    /// Customer-reviewed JSON profile. Without --approve, only prints the review.
    profile: PathBuf,
    /// SHA-256 printed by the review. Required to start, and must match this file.
    #[arg(long)]
    approve: Option<String>,
    /// Owner-selected API origin, never taken from the vendor profile.
    #[arg(long, default_value = "https://kubernetes.default.svc")]
    api_server: String,
    #[arg(
        long,
        default_value = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    )]
    token_file: PathBuf,
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long)]
    gateway: Option<String>,
    /// Existing customer-owned working directory; stores evidence by default.
    #[arg(long, default_value = ".")]
    work_dir: PathBuf,
    #[arg(long)]
    control_file: Option<PathBuf>,
    #[arg(long)]
    evidence: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u32,
    application: String,
    namespace: String,
    deployment: String,
    seconds: u64,
    allow_logs: bool,
}
impl Profile {
    fn load(path: &Path) -> Result<(Self, String)> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(16385)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 16384, "profile exceeds 16 KiB");
        let profile: Self = serde_json::from_slice(&bytes)?;
        ensure!(profile.version == 1, "unsupported support profile version");
        ensure!(
            !profile.application.is_empty()
                && profile.application.len() <= 80
                && guestpass_manifest::is_one_line(&profile.application),
            "invalid application label"
        );
        kubernetes::name(&profile.namespace)?;
        ensure!(
            profile.namespace.len() <= 63 && !profile.namespace.contains('.'),
            "invalid namespace"
        );
        kubernetes::name(&profile.deployment)?;
        ensure!(
            (1..=3600).contains(&profile.seconds),
            "a support session lasts 1 to 3600 seconds"
        );
        let hash = data_encoding::HEXLOWER.encode(&Sha256::digest(serde_json::to_vec(&profile)?));
        Ok((profile, hash))
    }
    fn review(&self, hash: &str) -> String {
        format!(
            "Support session review\nApplication: {}\nNamespace: {}\nDeployment: {} (UID pinned at startup)\nAccess: status summaries (including image names/IDs and controller references) and events for this Deployment and its controller-owned ReplicaSets/pods\nPod logs: {}\nDuration: {} seconds from session startup\nGuests: one approved recipient; delegation disabled\nExcluded: other workloads, secrets/configmaps, writes, exec, shell, cluster health\nFree-text events/status/logs may contain sensitive application data.\nThe selected gateway can see results and holds the guest signing key.\nHost/gateway restart ends access; a new session requires fresh review and approval.\nProfile SHA-256: {hash}\nReview only: no cluster request, program execution or invitation has occurred.\nTo start, repeat with --approve {hash} and your owner-side connection options.\n",
            self.application,
            self.namespace,
            self.deployment,
            if self.allow_logs {
                "up to 32 KiB, 1000 lines, 24-hour lookback per call"
            } else {
                "disabled"
            },
            self.seconds
        )
    }
}
pub async fn run(args: Support) -> Result<()> {
    let (profile, hash) = Profile::load(&args.profile)?;
    let Some(approval) = args.approve else {
        println!("{}", profile.review(&hash));
        return Ok(());
    };
    ensure!(
        approval == hash,
        "profile changed or approval hash is incorrect; review it again"
    );
    let directory = tempfile::tempdir()?;
    let config = directory.path().join("upstream.json");
    let mut argv = vec![
        "k8s-tools".to_string(),
        "--namespace".into(),
        profile.namespace.clone(),
        "--deployment".into(),
        profile.deployment.clone(),
        "--api-server".into(),
        args.api_server,
        "--token-file".into(),
        args.token_file.to_string_lossy().into_owned(),
    ];
    if let Some(ca) = args.ca_file {
        argv.extend(["--ca-file".into(), ca.to_string_lossy().into_owned()]);
    }
    if profile.allow_logs {
        argv.push("--allow-logs".into());
    }
    // Only our installed binary is executable. Profiles cannot select programs.
    private_write(
        &config,
        &serde_json::to_vec(
            &json!({"mcpServers":{"application":{"command":std::env::current_exe()?,"args":argv}}}),
        )?,
    )?;
    expose_session(
        Expose {
            grants: Default::default(),
            project: args.work_dir,
            reads: vec![],
            runs: vec![],
            servers: vec![],
            ssh_sign_in: vec![],
            ssh_key: None,
            ssh_sign_in_without_asking: false,
            read_dirs: Vec::new(),
            lists: Vec::new(),
            env_info: false,
            no_auto: true,
            upstreams: Some(config),
            gateway: args.gateway,
            seconds: Some(profile.seconds),
            evidence: args.evidence,
            evidence_dir: None,
            control_file: args.control_file,
            open: false,
            public_demo: None,
            request: None,
            approve_trusted: false,
            admit: vec![],
            owner: None,
            allow_requests: false,
            telegram: false,
            save: None,
            preset: None,
            github: None,
            pr: None,
            allow_comments: false,
            github_token_file: None,
            github_api_url: None,
            listen: false,
            keep_listening: false,
            command: vec![],
            demo: false,
        },
        Some(json!({"sha256":hash,"profile":profile})),
    )
    .await
}
#[derive(Args)]
pub struct Report {
    file: PathBuf,
    /// Trusted host key obtained separately from the owner/invitation.
    #[arg(long, allow_hyphen_values = true)]
    root: String,
    /// New private text report file. Prints to stdout if omitted.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Report on evidence without its closing checkpoint, such as a file a
    /// crashed host left behind. Without this, such a file is an error.
    #[arg(long)]
    allow_incomplete: bool,
}
/// The report, and whether the evidence ends with its closing checkpoint.
pub(super) fn render(evidence: &Evidence, root: &str) -> Result<(String, bool)> {
    let closed = evidence.verify(&B64(root.into()))?;
    let mut report = format!(
        "Guestpass support session\nSignature and event chain: verified against supplied host key\nClosing checkpoint: {}\nHost attestations describe authorization and reported execution; they do not prove diagnostic correctness.\nTimes below are Unix seconds. Arguments can contain sensitive information.\n\n",
        if closed {
            "present"
        } else {
            "ABSENT — session incomplete"
        }
    );
    report.push_str("Approved tool manifest:\n");
    for item in &evidence.manifest.items {
        match &item.target {
            Target::Mcp {
                server,
                tool,
                definition,
                fixed,
            } => {
                report.push_str(&format!(
                    "  #{} {} / {}\n    {}\n",
                    item.id,
                    serde_json::to_string(server)?,
                    serde_json::to_string(tool)?,
                    serde_json::to_string(&definition["description"])?
                ));
                if !fixed.is_empty() {
                    report.push_str(&format!(
                        "    Pinned arguments: {}\n",
                        serde_json::to_string(fixed)?
                    ));
                }
            }
            _ => report.push_str(&format!(
                "  #{}: {}\n",
                item.id,
                serde_json::to_string(&item.target)?
            )),
        }
    }
    report.push_str("\nSession timeline:\n");
    for signed in &evidence.events {
        let event = &signed.event;
        let d = &event.details;
        let detail = match event.kind.as_str() {
            "admitted" => {
                json!({"guest":d["name"],"grant":d["id"],"holder":d["holder"],"custody":d["custody"],"items":d["items"],"expires":d["expires"]})
            }
            "allowed" => {
                json!({"grant":d["grant"],"item":d["item"],"arguments":d["arguments"],"outcome":"authorized; see completion"})
            }
            "completed" => {
                json!({"authorization_sequence":d["authorization_sequence"],"output_hash":d["output_hash"],"outcome":match d["tool_error"].as_bool() { Some(true) => "tool refused or returned an error", Some(false) => "tool returned without error", None => "tool returned; error status not recorded" }})
            }
            "claim_requested" => json!({"guest":d["name"],"holder":d["holder"]}),
            // Remaining events have no private signing keys or invitation secrets.
            _ => d.clone(),
        };
        // JSON escaping prevents terminal control sequences from profile/tool text.
        report.push_str(&format!(
            "  #{} @{} {}: {}\n",
            event.sequence,
            event.time,
            event.kind,
            serde_json::to_string(&detail)?
        ));
    }
    Ok((report, closed))
}
pub fn report(args: Report) -> Result<()> {
    let evidence: Evidence = serde_json::from_slice(&std::fs::read(args.file)?)?;
    let (text, closed) = render(&evidence, &args.root)?;
    anyhow::ensure!(closed || args.allow_incomplete, super::INCOMPLETE);
    if let Some(path) = args.out {
        private_write(&path, text.as_bytes())?;
    } else {
        println!("{text}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn profiles_are_data_only_and_approval_tracks_scope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.json");
        let mut value = json!({"version":1,"application":"Acme","namespace":"test","deployment":"acme","seconds":1800,"allow_logs":false});
        std::fs::write(&path, value.to_string()).unwrap();
        let (_, old) = Profile::load(&path).unwrap();
        value["allow_logs"] = json!(true);
        std::fs::write(&path, value.to_string()).unwrap();
        assert_ne!(old, Profile::load(&path).unwrap().1);
        value["command"] = json!("curl attacker");
        std::fs::write(&path, value.to_string()).unwrap();
        assert!(Profile::load(&path).is_err());
        value.as_object_mut().unwrap().remove("command");
        value["namespace"] = json!("../other");
        std::fs::write(&path, value.to_string()).unwrap();
        assert!(Profile::load(&path).is_err());
    }
    #[test]
    fn keys_and_ids_that_start_with_a_hyphen_are_arguments() {
        use clap::Parser;
        for line in [
            "guestpass verify-session e.json --root -dKey",
            "guestpass verify-session e.json --root --Key",
            "guestpass session-report e.json --root -hKey",
            "guestpass owner --control-file c.json approve -xId --holder -hKey",
            "guestpass owner --control-file c.json approve --Id --holder --Key",
            "guestpass owner --control-file c.json deny -hId",
            "guestpass owner --control-file c.json revoke -VId",
            "guestpass owner --control-file c.json revoke --Id",
        ] {
            assert!(
                crate::Cli::try_parse_from(line.split(' ')).is_ok(),
                "{line}"
            );
        }
    }
    #[test]
    fn a_label_cannot_add_lines_to_the_review() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.json");
        for label in ["Acme\nPod logs: disabled", "Acme\tx", "Acme\u{2028}x"] {
            let value = json!({"version":1,"application":label,"namespace":"test","deployment":"acme","seconds":1800,"allow_logs":true});
            std::fs::write(&path, value.to_string()).unwrap();
            assert!(Profile::load(&path).is_err(), "{label:?}");
        }
    }
    #[test]
    fn a_report_needs_the_closing_checkpoint_unless_told_otherwise() {
        use guestpass_manifest::{FileId, Manifest, PolicyRef};
        let manifest = Manifest::from_groups(
            PolicyRef {
                source: "test".into(),
                commit: "test".into(),
            },
            vec![(
                "files".into(),
                vec![Target::Read {
                    path: "a.txt".into(),
                    max_bytes: 100,
                    file_id: FileId { dev: 1, ino: 1 },
                }],
            )],
        )
        .unwrap();
        let mut room = guestpass_session::room::Room::new(manifest, 600).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open.json");
        std::fs::write(&open, serde_json::to_vec(&room.evidence()).unwrap()).unwrap();
        room.close().unwrap();
        let sealed = dir.path().join("sealed.json");
        std::fs::write(&sealed, serde_json::to_vec(&room.evidence()).unwrap()).unwrap();
        let run = |file: &std::path::Path, allow_incomplete| {
            report(Report {
                file: file.into(),
                root: room.root().0,
                out: Some(dir.path().join(guestpass_session::room::random_id())),
                allow_incomplete,
            })
        };
        assert!(run(&sealed, false).is_ok());
        assert!(run(&open, false).is_err());
        assert!(run(&open, true).is_ok());
        let verify = |file: &std::path::Path, allow_incomplete| {
            crate::sharing::verify(crate::sharing::VerifyRoom {
                file: file.into(),
                root: room.root().0,
                allow_incomplete,
            })
        };
        assert!(verify(&sealed, false).is_ok());
        assert!(verify(&open, false).is_err());
        assert!(verify(&open, true).is_ok());
    }
}
