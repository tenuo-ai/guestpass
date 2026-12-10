//! The `guestpass` command. Pre-release: `share` for reporters, `policy`
//! for maintainers, and hidden commands for the triage Action and tests.

// Messages go to stderr. Once the terminal has closed, or the pipe they
// were sent to has, writing fails, and std's `eprintln!` panics on that,
// which would end `guestpass share` before it saves the reporter's
// receipt. These drop what cannot be written instead, and note that it
// was not, so a question the reporter may not have seen is not answered
// (`stderr_failed`, from the question's `stderr_reset`). Every module below uses them, tests too, so test
// output printed through them is not captured; clippy.toml keeps std's
// out of this crate.
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if writeln!(std::io::stderr(), $($arg)*).is_err() {
            $crate::STDERR_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }};
}

macro_rules! eprint {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if write!(std::io::stderr(), $($arg)*).is_err() {
            $crate::STDERR_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }};
}

static STDERR_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Starts a question: what was printed before it does not count.
fn stderr_reset() {
    STDERR_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Whether something guestpass printed since [`stderr_reset`] could not
/// be written, so the reporter may not have seen it.
fn stderr_failed() -> bool {
    STDERR_FAILED.load(std::sync::atomic::Ordering::Relaxed)
}

mod approval;
mod bot;
mod check;
mod command_grants;
mod dev;
mod init;
mod isolate;
mod model_auth;
mod model_proxy;
mod narrow;
mod never_share;
mod notify;
mod policy;
mod proof;
mod receipt;
mod report;
mod sanitize;
mod share;
mod sharing;
mod study;

use clap::{Parser, Subcommand};
use std::process::ExitCode;

const NEVER_ASK: &str = "Guestpass will never ask you to: enter a password, token or one-time code; \
sign in or authorize an app; install an extension or download a file; paste from your clipboard; \
run `curl … | sh`, `sudo`, or any command other than the `guestpass share`, `report` or \
`local` command the repository's bot posts; turn off a security feature; or continue a conversation in private \
messages.";

/// What `guestpass` with no command prints: one way in for each use case.
const START: &str = "Your agent can use another machine: listed files, exact offline commands and \
local MCP tools.

See what your agents can use from this machine and how to share each one cleanly:
    guestpass audit

Try both sides of a session on a sample project. Nothing is sent anywhere:
    guestpass demo

Debug a failing GitHub Actions job on the runner itself. Make your key, then follow
the line it prints:
    guestpass identity
    https://guest.tenuo.ai/guides/ci-debugging

Let an agent in a container or VPS use this machine's files, commands and tools.
Pair once here, then run `guestpass join` in the box:
    guestpass pair
    https://guest.tenuo.ai/guides/throwaway-box

Every command: guestpass --help";

#[derive(Parser)]
#[command(
    name = "guestpass",
    disable_version_flag = true,
    about = "Your agent can use another machine: listed files, exact offline commands and local MCP tools.\nCredentials stay on that machine, and every session produces a signed record.",
    after_help = "More commands, each with its own --help:\n  With a repository's triage bot:  share, report, local, receipt, verify, init, check, policy\n  On servers and Kubernetes:       owner, bridge, support, session-report, k8s-tools, postgres-tools\n  Keys and phone approvals:        trust, telegram\n  Asking with a key of your own:   request, standby\n\nGuides: https://guest.tenuo.ai/guides"
)]
struct Cli {
    /// Print the version and protocol.
    #[arg(short = 'V', long)]
    version: bool,
    /// Print the licenses of third-party data built into guestpass.
    #[arg(long)]
    licenses: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Share files and commands from a project with guests you approve.
    ///
    /// Starts a session and a private dashboard on this machine. There you
    /// pick what each guest may use, approve them, watch every call and end
    /// the session. Files, commands and tools from an MCP server can be
    /// shared.
    Expose(Box<sharing::Expose>),
    /// Connect your agent to a guestpass you were sent.
    ///
    /// Serves the shared tools to an agent over stdio MCP. The owner
    /// approves your key before anything is shared.
    Connect(sharing::Connect),
    /// Let ssh and git sign in with the owner's SSH key, to the hosts they
    /// listed, through a guestpass you were sent.
    ///
    /// Serves an SSH agent socket that holds no key: each sign-in is
    /// checked and signed on the owner's machine. Run a command with it
    /// (`-- git push`), or print the line that sets SSH_AUTH_SOCK.
    SshAgent(sharing::ssh_agent::SshAgent),
    /// Pair this machine with an agent box using a 6-digit code.
    ///
    /// Prints a short-lived 6-digit code (or a direct token with --direct)
    /// so your agent can run `guestpass join <code> --claude` without
    /// manually copying keys or host addresses.
    Pair(sharing::pair::Pair),
    /// Join a host machine using its 6-digit pairing code and optionally
    /// configure Claude Code, Cursor, or `./.mcp.json`.
    Join(sharing::pair::Join),
    /// Manage saved sharing presets in `~/.guestpass/presets.json`.
    Preset(sharing::presets::PresetCmd),
    /// List built-in recipes: starting points for a preset, such as
    /// checking and fixing your servers. Make one with `guestpass preset new NAME --from ID`.
    Recipe(sharing::recipes::RecipeCmd),
    /// See what your agents can use from this machine and how to share each one cleanly.
    ///
    /// Static and offline by default (starts no servers). Inspects Claude Code,
    /// Claude Desktop, Codex CLI, Gemini CLI, Cursor, Windsurf, VS Code, project
    /// configs, and local host tools/credentials without printing secret values.
    /// Pass `--probe` to inspect stdio MCP server tool lists.
    Audit(sharing::audit::Audit),
    /// Watch live MCP tool calls and generate a least-privilege config.
    ///
    /// Use `guestpass tap --claude` to launch Claude Code with every stdio MCP
    /// server wrapped via a temporary config (leaving `~/.claude.json` untouched),
    /// or `guestpass tap -- <server-cmd>` to wrap one server directly.
    Tap(sharing::tap::Tap),
    /// Try both sides of a session on a sample project. Nothing is sent.
    ///
    /// Makes a small project whose build fails and opens the dashboard.
    /// You create a guestpass, approve the agent that asks for it and watch
    /// its calls, then end the session and keep the record. The agent is a
    /// script on this machine, not an AI model. `--bot` runs the walk-through for a
    /// repository's triage bot instead.
    Demo(dev::demo::DemoArgs),
    /// Let a repository's triage bot check your project for an issue you
    /// opened: `guestpass share owner/repo#123`. You approve every file
    /// and command first.
    #[command(hide = true)]
    Share(share::ShareArgs),
    /// Run the command that fails once, offline, and show its output and
    /// your tool versions as a comment you can post on the issue. Nothing
    /// connects to this machine: `guestpass report owner/repo#123 -- npm
    /// run build`.
    #[command(hide = true)]
    Report(report::ReportArgs),
    /// Investigate an issue with your own agent (Claude Code by default)
    /// instead of the repository's bot: the same share screen, sandbox and
    /// review, your own model account, and nothing posted unless you post
    /// it: `guestpass local owner/repo#123`.
    #[command(hide = true)]
    Local(dev::local::LocalArgs),
    /// Show a session's receipt in plain words: everything the bot was
    /// sent, exactly as sent, and how the session ended. The project's
    /// latest by default; `--list` lists them all.
    #[command(hide = true)]
    Receipt(receipt::ReceiptArgs),
    /// Check a posted diagnosis (its comment link) or a session receipt:
    /// who ran it, every call and the reporter's approval.
    #[command(hide = true)]
    Verify(proof::VerifyArgs),
    /// Set up a repository: write a starter `.github/guestpass.yml` for its
    /// stack and the triage workflow, then list what is left to do.
    #[command(hide = true)]
    Init(init::InitArgs),
    /// Check a repository's guestpass setup against the Good Guest setup
    /// rules: `guestpass check owner/repo`, or `--dir .` for a checkout.
    /// Exit code 0: all met; 1: some not met; 2: could not check.
    #[command(hide = true)]
    Check(check::CheckArgs),
    /// Check a published policy (`.github/guestpass.yml`) and show what it
    /// gives a bot on a project.
    #[command(subcommand, hide = true)]
    Policy(policy::PolicyCommand),
    /// Make the key your agent connects with, for a CI job's `admit`.
    ///
    /// Keeps it in `~/.guestpass/ci.key` (or `--out`), prints its public
    /// half, and the `gh variable set` line that names it in a repository.
    Identity(sharing::Identity),
    /// Ask for a guestpass from a command line, with a key of your own.
    ///
    /// Prints a link to send to the owner, waits for their answer, then
    /// connects. The bridge passes the request and the answer; it does
    /// not hold your key and sees none of your calls.
    #[command(hide = true)]
    Request(sharing::RequestPass),
    /// Stand by in an agent, with no access, and ask owners for a
    /// guestpass when the agent needs one.
    ///
    /// An MCP server the agent keeps configured. It asks through a
    /// bridge or directly at a host's address under a key of its own,
    /// the owner answers on their machine or phone, and the tools of
    /// that guestpass appear in the agent.
    #[command(hide = true)]
    Standby(sharing::standby::Standby),
    /// Keep the keys of guests you know, so a request says when it comes
    /// from one of them.
    #[command(hide = true)]
    Trust(sharing::trust::Trust),
    /// Answer from your Telegram, through a bot of your own: guests who
    /// wait to be let in and calls that wait for your approval.
    #[command(hide = true)]
    Telegram(sharing::telegram::Telegram),
    /// Check a session's record against the session's key.
    ///
    /// The record lists what the owner approved and every call, signed by
    /// the machine that shared. The dashboard shows the exact command.
    VerifySession(sharing::VerifyRoom),
    /// Print an unverified summary of a session record (counts and closing
    /// checkpoint status) without checking signatures.
    #[command(hide = true)]
    SessionSummary(sharing::SummaryRoom),
    /// Run a sharing session on a server without a browser.
    #[command(hide = true)]
    Owner(sharing::control::Control),
    /// Run the bridge that gives guests a browser page and a remote MCP
    /// address, behind HTTPS. `gateway` is the earlier name, and still
    /// works.
    #[command(hide = true, alias = "gateway")]
    Bridge(sharing::gateway::Gateway),
    /// Review or start a support session for one application and one vendor.
    #[command(hide = true)]
    Support(sharing::support::Support),
    /// Check a support session's record and show it as a readable report.
    #[command(hide = true)]
    SessionReport(sharing::support::Report),
    /// Read-only Kubernetes tools for one namespace, over stdio MCP.
    #[command(hide = true)]
    K8sTools(sharing::kubernetes::Kubernetes),
    /// Bounded read-only Postgres tools with host-held credentials, over stdio MCP.
    #[command(hide = true)]
    PostgresTools(sharing::postgres::Postgres),
    /// Print the AppArmor profile that lets this guestpass build the
    /// sandbox for shared commands, where AppArmor keeps user namespaces
    /// from programs without a profile (Ubuntu 23.10 and later). An
    /// administrator installs it: see "Commands on Ubuntu" in the guide.
    #[command(hide = true)]
    ApparmorProfile,
    /// Print a systemd service unit for running an always-on headless host
    /// (`guestpass expose --listen --keep-listening`).
    #[command(hide = true)]
    SystemdUnit(sharing::systemd::SystemdUnit),
    /// Inside GitHub Actions: claim the pass in the triggering comment, run
    /// the agent, and have the reporter review its diagnosis.
    #[command(hide = true)]
    Diagnose(bot::DiagnoseArgs),
    /// Check federated model access through the proxy without a reporter session.
    #[command(hide = true)]
    ModelAuthCheck {
        #[arg(long)]
        model: String,
    },
    /// Inside GitHub Actions: when a maintainer applies a guestpass label,
    /// tell the issue's author how to share.
    #[command(hide = true)]
    Offer(bot::OfferArgs),
    /// Inside GitHub Actions: check the reporter's approval in a bundle and
    /// post the diagnosis.
    #[command(hide = true)]
    Post(bot::PostArgs),
    /// Test commands for guestpass's own development; they skip share's
    /// checks and approval screen, so they run only with GUESTPASS_DEV=1.
    #[command(hide = true, subcommand)]
    Dev(dev::DevCommand),
}

/// The variable that unlocks `guestpass dev`.
const DEV_ENV: &str = "GUESTPASS_DEV";

/// Why `guestpass dev` is refused without [`DEV_ENV`]: a social engineer
/// could otherwise talk a reporter into sharing with no checks at all.
const DEV_REFUSED: &str = "`guestpass dev` holds test commands for guestpass's own \
developers. They skip the checks `guestpass share` makes and its approval screen. If someone \
asked you to run this, stop: to let a repository's bot look at your project, guestpass only \
ever needs `guestpass share owner/repo#123`, run by you. Developers: set GUESTPASS_DEV=1.";

/// The hidden argument that makes this binary the sandbox launcher.
pub const SANDBOX_EXEC: &str = "__sandbox-exec";

fn main() -> ExitCode {
    // The launcher must stay single-threaded (entering a user namespace
    // requires it), so it is dispatched before any runtime starts.
    let mut args = std::env::args_os();
    let first = args.nth(1);
    if first.as_ref().is_some_and(|a| a == SANDBOX_EXEC) {
        return guestpass_sandbox::launcher_main(args.collect());
    }
    // Run as the agent's user inside its namespaces; no runtime needed.
    if first
        .as_ref()
        .is_some_and(|a| a == guestpass_mcp::agent::AGENT_NET)
    {
        return isolate::agent_net(args.collect());
    }
    if first.as_ref().is_some_and(|a| a == isolate::PROBE) {
        return isolate::probe(args.collect());
    }
    // The agent's MCP server: bytes only, so nothing is logged.
    let relay = match first {
        Some(a) if a == bot::MCP_RELAY => match args.next() {
            Some(socket) => Some(std::path::PathBuf::from(socket)),
            None => return ExitCode::from(2),
        },
        _ => None,
    };
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) if relay.is_some() => {
            let socket = relay.unwrap_or_default();
            let code = match runtime.block_on(guestpass_mcp::agent::relay(&socket)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("guestpass: cannot reach the guestpass server: {e}");
                    ExitCode::FAILURE
                }
            };
            shut_down(runtime);
            code
        }
        Ok(runtime) => {
            let code = runtime.block_on(cli_main());
            shut_down(runtime);
            code
        }
        Err(e) => {
            eprintln!("guestpass: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Stops the runtime without waiting on a stdin read that may never
/// return, such as a review prompt nobody answered.
fn shut_down(runtime: tokio::runtime::Runtime) {
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
}

/// Logs to stderr at the level in `GUESTPASS_LOG` (default: nothing),
/// never including tool results (§10.4).
fn init_logging() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::filter::{EnvFilter, filter_fn};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let level = EnvFilter::try_from_env("GUESTPASS_LOG").unwrap_or_else(|_| EnvFilter::new("off"));
    // Its own errors would go through std's `eprintln!`, which panics
    // once stderr is gone.
    let layer = tracing_subscriber::fmt::layer()
        .log_internal_errors(false)
        .with_writer(std::io::stderr)
        .with_filter(level)
        .with_filter(filter_fn(guestpass_mcp::payload_free));
    let _ = tracing_subscriber::registry().with(layer).try_init();
}

async fn cli_main() -> ExitCode {
    let cli = Cli::parse();
    init_logging();
    let version = env!("CARGO_PKG_VERSION");
    if cli.licenses {
        println!(
            "guestpass includes the Betterleaks secret-detection rules \
             (https://github.com/betterleaks/betterleaks, v2.0.0-rc.4):\n\n{}",
            guestpass_tools::BETTERLEAKS_LICENSE
        );
        return ExitCode::SUCCESS;
    }
    if cli.version {
        println!(
            "guestpass {version} (protocol {})",
            guestpass_proto::PROTOCOL_VERSION
        );
        return ExitCode::SUCCESS;
    }
    let result = match cli.command {
        Some(Command::Support(args)) => sharing::support::run(args).await,
        Some(Command::SessionReport(args)) => sharing::support::report(args),
        Some(Command::K8sTools(args)) => sharing::kubernetes::run(args).await,
        Some(Command::PostgresTools(args)) => sharing::postgres::run(args).await,
        Some(Command::ApparmorProfile) => sharing::apparmor::run(),
        Some(Command::SystemdUnit(args)) => sharing::systemd::run(args),
        Some(Command::Owner(args)) => sharing::control::run(args).await,
        Some(Command::Bridge(args)) => sharing::gateway::run(args).await,
        Some(Command::Expose(args)) => sharing::expose(*args).await,
        Some(Command::Connect(args)) => sharing::connect(args).await,
        Some(Command::SshAgent(args)) => sharing::ssh_agent::run(args).await,
        Some(Command::Pair(args)) => sharing::pair::run_pair(args).await,
        Some(Command::Join(args)) => sharing::pair::run_join(args).await,
        Some(Command::Preset(args)) => sharing::presets::run(args),
        Some(Command::Recipe(args)) => sharing::recipes::run(args),
        Some(Command::Audit(args)) => sharing::audit::run(args).await,
        Some(Command::Tap(args)) => sharing::tap::run(args).await,
        Some(Command::Identity(args)) => sharing::identity(args),
        Some(Command::Request(args)) => sharing::request(args).await,
        Some(Command::Standby(args)) => sharing::standby::run(args).await,
        Some(Command::Trust(args)) => sharing::trust::run(args),
        Some(Command::Telegram(args)) => sharing::telegram::run(args).await,
        Some(Command::VerifySession(args)) => sharing::verify(args),
        Some(Command::SessionSummary(args)) => sharing::summarize(args),
        Some(Command::Share(args)) => share::run(args).await,
        Some(Command::Report(args)) => report::run(args).await,
        Some(Command::Local(args)) => dev::local::run(args).await,
        Some(Command::Demo(args)) if args.bot() => dev::demo::run(args).await,
        Some(Command::Demo(args)) => sharing::demo::run(args.open()).await,
        Some(Command::Receipt(args)) => receipt::run(args),
        Some(Command::Verify(args)) => proof::verify(args).await,
        Some(Command::Diagnose(args)) => bot::diagnose(args).await,
        Some(Command::ModelAuthCheck { model }) => model_auth::check(&model).await,
        Some(Command::Post(args)) => bot::post(args).await,
        Some(Command::Offer(args)) => bot::offer(args).await,
        Some(Command::Init(args)) => init::run(args).await,
        Some(Command::Check(args)) => return check::run(args).await,
        Some(Command::Policy(command)) => policy::run(command),
        Some(Command::Dev(command)) => {
            if std::env::var_os(DEV_ENV).is_none_or(|v| v != "1") {
                eprintln!("guestpass: {DEV_REFUSED}");
                return ExitCode::from(2);
            }
            eprintln!(
                "guestpass: development command: it skips `guestpass share`'s checks and \
                 approval screen."
            );
            dev::run(command).await
        }
        None => {
            eprintln!("guestpass {version}\n\n{START}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("guestpass: {e:#}");
            ExitCode::FAILURE
        }
    }
}
