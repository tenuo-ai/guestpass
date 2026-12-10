//! Private, loopback-only owner control for servers without a desktop session.
use anyhow::{Result, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};

#[derive(Args)]
pub struct Control {
    /// Private descriptor written by `expose --control-file`.
    #[arg(long, required_unless_present = "remote", conflicts_with = "remote")]
    control_file: Option<PathBuf>,
    /// Own a session on another machine: the line that a session started
    /// with `--owner` printed, or its ticket. Answers a guest's requests
    /// for one more file, folder listing or command. Without a command it
    /// watches, and asks you about each request as it comes.
    #[arg(long, value_name = "TICKET", requires = "identity")]
    remote: Option<String>,
    /// With --remote: the private file of the owner key, whose public half
    /// the session was given with `--owner`.
    #[arg(long, value_name = "FILE", requires = "remote")]
    identity: Option<PathBuf>,
    #[command(subcommand)]
    action: Option<Action>,
}
/// What `--control-file` names: a session on this machine.
struct Local {
    control_file: PathBuf,
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Print manifest item IDs, pending public keys, grants and expiry as JSON.
    Status,
    /// Create an invitation; the claimant still needs explicit approval.
    Invite {
        #[arg(long)]
        name: String,
        #[arg(
            long,
            value_delimiter = ',',
            required_unless_present = "all",
            conflicts_with = "all"
        )]
        items: Vec<u32>,
        /// Invite to every tool in the reviewed session manifest.
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 900)]
        seconds: u64,
        #[arg(long, default_value_t = 0)]
        depth: u32,
        /// Items whose every call waits for your approval: `owner status`
        /// lists a waiting call, and `approve-call` or `deny-call` answers it.
        #[arg(long, value_delimiter = ',')]
        ask: Vec<u32>,
        /// Also show the invitation link as a QR code, to open it on another
        /// device. Needs a host started with a gateway.
        #[arg(long)]
        qr: bool,
    },
    /// Approve a pending request after comparing its public key with the guest.
    // Ids and keys are base64url text: one in 64 starts with a hyphen.
    Approve {
        #[arg(allow_hyphen_values = true)]
        id: String,
        #[arg(long, allow_hyphen_values = true)]
        holder: String,
    },
    /// Refuse a pending admission request.
    Deny {
        #[arg(allow_hyphen_values = true)]
        id: String,
    },
    /// Approve one waiting call, by the id `status` lists under `asking`.
    ApproveCall {
        #[arg(allow_hyphen_values = true)]
        id: String,
    },
    /// Refuse one waiting call.
    DenyCall {
        #[arg(allow_hyphen_values = true)]
        id: String,
    },
    /// Approve the request this session was started for with --for.
    Answer {
        #[arg(
            long,
            value_delimiter = ',',
            required_unless_present = "all",
            conflicts_with = "all"
        )]
        items: Vec<u32>,
        /// Grant every tool in the reviewed session manifest.
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 900)]
        seconds: u64,
    },
    /// End one guest's access (and anything they passed on).
    Revoke {
        #[arg(allow_hyphen_values = true)]
        id: String,
    },
    /// End all access and print verified closing evidence. Owner control stays
    /// available for export retries; run `stop` after saving the output.
    Close,
    /// Stop the host process. Use `close` first to export evidence remotely.
    Stop,
    /// With --remote: the requests for one more item that wait for you.
    Requests,
    /// With --remote: approve one waiting request, by its id.
    ApproveItem {
        #[arg(allow_hyphen_values = true)]
        id: String,
    },
    /// With --remote: refuse one waiting request.
    DenyItem {
        #[arg(allow_hyphen_values = true)]
        id: String,
    },
    /// With --remote: wait for requests and answer each at the terminal.
    Watch,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Descriptor {
    pub url: String,
    pub token: String,
}

/// The owner's side of a session on another machine, under the owner key.
async fn remote(ticket: &str, identity: &std::path::Path, action: Option<Action>) -> Result<()> {
    use super::network::{self, Request};
    let ticket = super::Ticket::parse(super::Ticket::extract(ticket)?)?;
    let key = super::load_private_identity(identity)?;
    let endpoint = network::endpoint().await?;
    let ask = |action: &'static str, id: Option<String>| {
        let (endpoint, ticket, key) = (&endpoint, &ticket, &key);
        async move {
            let answer = network::rpc(
                endpoint,
                ticket,
                key,
                Request::Owner {
                    action: action.into(),
                    id,
                },
            )
            .await
            .map_err(|error| match error.downcast_ref::<network::Refused>() {
                Some(_) => anyhow::anyhow!(
                    "the session refused this key: it answers the key named with --owner, while it runs"
                ),
                None => error,
            })?;
            ensure!(
                answer["ok"] != false,
                "{}",
                answer["failed"].as_str().unwrap_or("the session refused")
            );
            Ok(answer)
        }
    };
    let line = |want: &Value| {
        format!(
            "{}  {} asks: {}\n    reason: {}",
            want["id"].as_str().unwrap_or(""),
            want["guest"].as_str().unwrap_or("a guest"),
            want["what"].as_str().unwrap_or(""),
            want["reason"].as_str().unwrap_or("")
        )
    };
    let outcome: Result<()> = async {
        match action.unwrap_or(Action::Watch) {
            Action::Requests => {
                let status = ask("status", None).await?;
                let wants = status["wants"].as_array().cloned().unwrap_or_default();
                if wants.is_empty() {
                    println!("No request waits for you.");
                }
                for want in &wants {
                    println!("{}", line(want));
                }
            }
            Action::ApproveItem { id } => {
                let done = ask("approve", Some(id)).await?;
                println!(
                    "Approved: {} (item {}).",
                    done["what"].as_str().unwrap_or(""),
                    done["item"]
                );
            }
            Action::DenyItem { id } => {
                let done = ask("deny", Some(id)).await?;
                println!("Refused: {}.", done["what"].as_str().unwrap_or(""));
            }
            Action::Watch => {
                eprintln!(
                    "Watching for requests. Each is shown with its reason: y approves, anything else refuses. Ctrl-C stops watching, and the session goes on."
                );
                'watch: loop {
                    let status = match ask("status", None).await {
                        Ok(status) => status,
                        Err(error) => {
                            eprintln!("The session no longer answers ({error}).");
                            break;
                        }
                    };
                    if status["closed"] == true {
                        eprintln!("The session has ended.");
                        break;
                    }
                    for want in status["wants"].as_array().cloned().unwrap_or_default() {
                        println!("\n{}", line(&want));
                        eprint!("    Allow? [y/N] ");
                        let _ = std::io::Write::flush(&mut std::io::stderr());
                        let (read, typed) = tokio::task::spawn_blocking(|| {
                            let mut typed = String::new();
                            std::io::stdin().read_line(&mut typed).map(|n| (n, typed))
                        })
                        .await??;
                        if read == 0 {
                            eprintln!("\nStopped watching; the session goes on.");
                            break 'watch;
                        }
                        let id = want["id"].as_str().unwrap_or_default().to_string();
                        let yes = matches!(typed.trim(), "y" | "Y" | "yes");
                        match ask(if yes { "approve" } else { "deny" }, Some(id)).await {
                            Ok(done) if yes => {
                                println!("    Approved (item {}).", done["item"]);
                            }
                            Ok(_) => println!("    Refused."),
                            Err(error) => println!("    Not answered: {error}"),
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
            _ => anyhow::bail!(
                "with --remote: requests, approve-item ID, deny-item ID, or watch (the default)"
            ),
        }
        Ok(())
    }
    .await;
    endpoint.close().await;
    outcome
}

pub async fn run(args: Control) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if let (Some(ticket), Some(identity)) = (&args.remote, &args.identity) {
        return remote(ticket, identity, args.action).await;
    }
    let control_file = args
        .control_file
        .ok_or_else(|| anyhow::anyhow!("--control-file is required"))?;
    let action = args.action.ok_or_else(|| {
        anyhow::anyhow!("name what to do: status, invite, approve, deny, revoke, close or stop")
    })?;
    let args = Local {
        control_file,
        action,
    };
    let meta = std::fs::symlink_metadata(&args.control_file)?;
    ensure!(
        meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() <= 4096,
        "control file must be a private regular file"
    );
    let descriptor: Descriptor = serde_json::from_slice(&std::fs::read(&args.control_file)?)?;
    let origin = reqwest::Url::parse(&descriptor.url)?;
    ensure!(
        origin.scheme() == "http"
            && origin.host_str() == Some("127.0.0.1")
            && origin.port().is_some()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none()
            && origin.username().is_empty()
            && origin.password().is_none(),
        "owner control must use a literal loopback origin"
    );
    ensure!(descriptor.token.len() == 43, "invalid control token");
    let http = super::http_client_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(135))
        .build()?;
    let closing = matches!(args.action, Action::Close);
    let is_status = matches!(args.action, Action::Status);
    let mut show_qr = false;
    let action = match args.action {
        Action::Status => None,
        Action::Invite {
            name,
            items,
            all,
            seconds,
            depth,
            ask,
            qr,
        } => {
            show_qr = qr;
            // The host checks that it has a link to show before it invites
            // anyone, so a refusal leaves no invitation behind.
            Some(
                json!({"op":"invite","name":name,"items":items,"all":all,"seconds":seconds,"depth":depth,"ask":ask,"qr":qr}),
            )
        }
        Action::Approve { id, holder } => Some(json!({"op":"approve","id":id,"holder":holder})),
        Action::Deny { id } => Some(json!({"op":"deny","id":id})),
        Action::ApproveCall { id } => Some(json!({"op":"approve_call","id":id})),
        Action::DenyCall { id } => Some(json!({"op":"deny_call","id":id})),
        Action::Answer {
            items,
            all,
            seconds,
        } => Some(json!({"op":"fulfil","items":items,"all":all,"seconds":seconds})),
        Action::Revoke { id } => Some(json!({"op":"revoke","id":id})),
        Action::Close => Some(json!({"op":"close"})),
        Action::Stop => Some(json!({"op":"stop"})),
        Action::Requests | Action::ApproveItem { .. } | Action::DenyItem { .. } | Action::Watch => {
            anyhow::bail!(
                "this answers a session on another machine: use it with --remote TICKET --identity FILE"
            )
        }
    };
    let request = match action {
        Some(action) => http.post(origin.join("action")?).json(&action),
        None => http.get(origin.join("state")?),
    };
    let response = request.bearer_auth(descriptor.token).send().await?;
    let status = response.status();
    let value: Value = response.json().await?;
    ensure!(
        status.is_success(),
        "owner request refused: {}",
        value["error"].as_str().unwrap_or("session unavailable")
    );
    if closing {
        let evidence: guestpass_session::room::Evidence = serde_json::from_value(value.clone())?;
        ensure!(
            evidence.verify(&evidence.root)?,
            "closing checkpoint missing"
        );
        eprintln!(
            "Access ended. Closing evidence verified. Save this output, then run owner stop to exit the host. Verify independently against the session root captured at setup."
        );
    }
    match is_status {
        true => println!("{}", status_text(&with_sign_ins(value.clone()))?),
        false => println!("{}", serde_json::to_string_pretty(&value)?),
    }
    if show_qr {
        // On stderr, so the JSON on stdout stays whole for scripts.
        let link = value["link"].as_str().ok_or_else(|| {
            anyhow::anyhow!("no link to show: start the host with --gateway to get one")
        })?;
        let qr = super::qr::encode(link)?;
        let columns = rustix::termios::tcgetwinsize(std::io::stderr())
            .ok()
            .map(|size| usize::from(size.ws_col))
            .filter(|columns| *columns > 0);
        if qr.fits(columns) {
            eprint!("\n{}", qr.terminal());
            eprintln!("Scan to open this guestpass. It must be used within 15 minutes.");
        } else {
            eprintln!(
                "\nThe QR code needs a terminal {} columns wide, and this one has {}. Widen it and ask again, or send the link above.",
                qr.columns(),
                columns.unwrap_or(0)
            );
        }
    }
    Ok(())
}

/// The session's state as `status` prints it. A waiting call's arguments
/// are its guest's words, and they are listed here to be read before an
/// answer. Every character the Telegram message writes as its number is
/// written here as a JSON escape, so the terminal shows the call that
/// will run and a script still reads the same values.
/// A waiting SSH sign-in is bytes from `ssh`: each gets `sign_in`, what
/// those bytes say once checked, beside them.
fn with_sign_ins(mut state: Value) -> Value {
    let manifest: Option<guestpass_manifest::Manifest> =
        serde_json::from_value(state["manifest"].clone()).ok();
    let Some(manifest) = manifest else {
        return state;
    };
    if let Some(asking) = state["asking"].as_array_mut() {
        for call in asking {
            let item = call["item"]
                .as_u64()
                .and_then(|id| u32::try_from(id).ok())
                .and_then(|id| manifest.get(id));
            if let Some(item) = item
                && matches!(item.target, guestpass_manifest::Target::SignIn { .. })
            {
                call["sign_in"] =
                    match guestpass_tools::ssh_sign::describe(&item.target, &call["arguments"]) {
                        Some(lines) => json!(lines),
                        None => json!(["does not pass its checks: it will be refused"]),
                    };
            }
        }
    }
    state
}

fn status_text(state: &Value) -> Result<String> {
    let text = serde_json::to_string_pretty(state)?;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // Such a character is only ever inside a string: JSON's own marks
        // are plain ASCII.
        match super::telegram::written_as_number(c) {
            true => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            false => out.push(c),
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn status_shows_a_waiting_call_as_it_will_run() {
        // A right-to-left override, a zero-width space, a line separator,
        // a joiner and a Unicode tag, in a value and in a name.
        let state = json!({
            "session": "s",
            "asking": [{
                "id": "call-1",
                "name": "Dana",
                "arguments": {
                    "path": "notes\u{202e}txt.exe",
                    "body": "one\u{2028}two\u{200b}\u{200d}\u{e0041}",
                    "a\u{200b}b": [1, "x\u{2029}y"],
                },
            }],
            "events": [{"details": {"arguments": {"path": "notes\u{202e}txt.exe"}}}],
        });
        let text = status_text(&state).unwrap();
        assert!(
            !text.chars().any(super::super::telegram::written_as_number),
            "{text}"
        );
        assert!(text.contains(r#""path": "notes\u202etxt.exe""#), "{text}");
        assert!(
            text.contains(r#""body": "one\u2028two\u200b\u200d\udb40\udc41""#),
            "{text}"
        );
        assert!(text.contains(r#""a\u200bb": ["#), "{text}");
        // A script reads the values the guest sent, not the escapes.
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), state);
        // Nothing else is printed differently.
        let plain = json!({
            "session": "s",
            "asking": [{"id": "call-1", "arguments": {"body": "line\nbreak \\u202e \"é\" 🎟"}}],
            "grants": [],
        });
        assert_eq!(
            status_text(&plain).unwrap(),
            serde_json::to_string_pretty(&plain).unwrap()
        );
    }

    #[test]
    fn answering_a_request_takes_all_or_items() {
        for (line, parses) in [
            ("guestpass owner --control-file c.json answer --all", true),
            (
                "guestpass owner --control-file c.json answer --items 1,2 --seconds 300",
                true,
            ),
            ("guestpass owner --control-file c.json answer", false),
            (
                "guestpass owner --control-file c.json answer --all --items 1",
                false,
            ),
        ] {
            assert_eq!(
                crate::Cli::try_parse_from(line.split(' ')).is_ok(),
                parses,
                "{line}"
            );
        }
    }
}
