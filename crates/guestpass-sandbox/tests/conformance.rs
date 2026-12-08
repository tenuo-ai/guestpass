//! The §9.4 conformance suite. It runs on every supported platform in CI,
//! with `GUESTPASS_EXPECT_ISOLATION` set so that a runner that silently
//! offers weaker isolation fails instead of passing.
#![allow(clippy::unwrap_used)]

use guestpass_sandbox::{
    Isolation, Launcher, Network, NeverShare, Policy, SandboxError, probe, wrap,
};
use std::ffi::OsString;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

const ALLOWED: i32 = 0;
const BLOCKED: i32 = 10;

fn launcher() -> Launcher {
    Launcher {
        program: env!("CARGO_BIN_EXE_guestpass-sandbox-exec").into(),
        prefix: vec![],
    }
}

fn probe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sandbox-probe")
}

fn isolation() -> Isolation {
    static ISOLATION: OnceLock<Isolation> = OnceLock::new();
    *ISOLATION.get_or_init(|| {
        let found = probe(&launcher()).unwrap();
        eprintln!("isolation: {found:?} — {}", found.describe());
        if let Ok(expected) = std::env::var("GUESTPASS_EXPECT_ISOLATION") {
            assert_eq!(
                format!("{found:?}"),
                expected,
                "unexpected isolation on this runner"
            );
        }
        found
    })
}

struct Fixture {
    _dir: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
    never: Option<std::sync::Arc<NeverShare>>,
}

fn touch(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"secret-or-not").unwrap();
}

fn fixture() -> Fixture {
    // Not under the system temporary directory, which runs may write to.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let home = dir.path().canonicalize().unwrap().join("home");
    let project = home.join("code/app");
    for f in [
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".config/gh/hosts.yml",
        ".npmrc",
        ".gitconfig",
        ".bashrc",
        ".cache/tool/data",
        ".cache/node/corepack/v1/pnpm/9.0.0/bin/pnpm.cjs",
        ".yarn/bin/yarn",
        ".yarn/berry/cache/index",
        ".npm/_cacache/index",
        ".npm/_npx/abc123/node_modules/@tenuo/guestpass/bin/guestpass.js",
        "Documents/notes.txt",
        "code/other/.env",
        ".zsh_history",
        ".zsh_sessions/A1B2.history",
        ".local/share/fish/fish_history",
        ".node_repl_history",
        "Library/Keychains/login.keychain-db",
    ] {
        touch(&home.join(f));
    }
    for f in [
        "package.json",
        "src/index.js",
        ".env",
        "sub/.env.local",
        "certs/server.pem",
        ".git/config",
        ".git/HEAD",
        ".git/hooks/README",
        ".claude/settings.json",
        ".cursor/mcp.json",
        ".mcp.json",
        ".github/workflows/ci.yml",
        "mise.toml",
        "CLAUDE.md",
        ".envrc",
        "deploy/production.env",
        "secrets.toml",
        "upper/.ENV",
        "mixed/Secrets.Toml",
        "upper/TLS.KEY",
        "unicode/ſecrets.json",
        "gitcase/.git/CONFIG",
        "gitcase2/.GIT/Credentials",
        "drafts\"old/.env",
        "node_modules/pkg/index.js",
    ] {
        touch(&project.join(f));
    }
    std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), project.join("innocent.txt")).unwrap();
    // Protected entries that are links, or hold one.
    touch(&project.join("docs/agents.md"));
    touch(&project.join("tools/agent-settings.json"));
    std::os::unix::fs::symlink("docs/agents.md", project.join("GEMINI.md")).unwrap();
    std::os::unix::fs::symlink(
        "../tools/agent-settings.json",
        project.join(".claude/local.json"),
    )
    .unwrap();
    // One that goes into a folder and back out.
    touch(&project.join("transit/keep.txt"));
    std::os::unix::fs::symlink(
        "../transit/../tools/agent-settings.json",
        project.join(".cursor/rules.json"),
    )
    .unwrap();
    Fixture {
        _dir: dir,
        home,
        project,
        never: None,
    }
}

impl Fixture {
    fn policy(&self, network: Network) -> Policy {
        Policy {
            reach: Vec::new(),
            hidden: Vec::new(),
            network,
            project_root: self.project.clone(),
            home: self.home.clone(),
            never: self.never.clone(),
        }
    }

    /// Runs the probe sandboxed and returns its exit code.
    fn run(&self, network: Network, args: &[&str]) -> i32 {
        let argv: Vec<OsString> = std::iter::once(probe_bin())
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect();
        let wrapped = wrap(&self.policy(network), isolation(), &launcher(), &argv).unwrap();
        let out = wrapped
            .command()
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(wrapped.env.iter().cloned())
            .current_dir(&self.project)
            .output()
            .unwrap();
        wrapped.check_applied().unwrap();
        let code = out.status.code().unwrap_or(-1);
        if code != ALLOWED && code != BLOCKED {
            panic!(
                "probe {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        code
    }

    fn offline(&self, args: &[&str]) -> i32 {
        self.run(Network::Offline, args)
    }
}

/// Runs the probe without a sandbox, to show the action normally works.
fn control(args: &[&str]) -> i32 {
    Command::new(probe_bin())
        .args(args)
        .status()
        .unwrap()
        .code()
        .unwrap_or(-1)
}

/// A non-loopback address of this machine, or `None` without a route.
fn lan_ip() -> Option<std::net::IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[test]
fn tcp_to_this_machines_lan_address() {
    let fx = fixture();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in listener.incoming() {});
    let ip = lan_ip().expect("this test needs a non-loopback address");
    let target = SocketAddr::new(ip, port).to_string();
    assert_eq!(control(&["tcp", &target]), ALLOWED);
    assert_eq!(fx.offline(&["tcp", &target]), BLOCKED);
}

#[test]
fn outbound_tcp_to_the_internet_is_blocked() {
    let fx = fixture();
    if control(&["tcp", "1.1.1.1:443"]) != ALLOWED {
        eprintln!("skipped: no internet access");
        return;
    }
    assert_eq!(fx.offline(&["tcp", "1.1.1.1:443"]), BLOCKED);
}

#[test]
fn udp_to_this_machines_lan_address() {
    let fx = fixture();
    let server = UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            let _ = server.send_to(&buf[..n], from);
        }
    });
    let ip = lan_ip().expect("this test needs a non-loopback address");
    let target = SocketAddr::new(ip, port).to_string();
    assert_eq!(control(&["udp", &target]), ALLOWED);
    assert_eq!(fx.offline(&["udp", &target]), BLOCKED);
}

#[test]
fn outbound_udp_to_the_internet_is_blocked() {
    let fx = fixture();
    if control(&["dns-udp", "1.1.1.1:53"]) != ALLOWED {
        eprintln!("skipped: no internet access");
        return;
    }
    assert_eq!(fx.offline(&["dns-udp", "1.1.1.1:53"]), BLOCKED);
}

#[test]
fn dns_is_blocked() {
    let fx = fixture();
    if control(&["dns", "example.com"]) != ALLOWED {
        eprintln!("skipped: no DNS");
        return;
    }
    assert_eq!(fx.offline(&["dns", "example.com"]), BLOCKED);
}

#[test]
fn loopback_works_or_is_blocked_as_documented() {
    let fx = fixture();
    let want = if isolation().loopback() {
        ALLOWED
    } else {
        BLOCKED
    };
    assert_eq!(fx.offline(&["loopback"]), want);
}

#[test]
fn secrets_are_unreadable_and_project_files_are_readable() {
    let fx = fixture();
    let iso = isolation();
    let read = |p: &Path| fx.offline(&["read", p.to_str().unwrap()]);

    for f in [
        "package.json",
        "src/index.js",
        "node_modules/pkg/index.js",
        ".git/HEAD",
    ] {
        assert_eq!(read(&fx.project.join(f)), ALLOWED, "{f}");
    }
    assert_eq!(read(&fx.home.join(".cache/tool/data")), ALLOWED);

    let home_secrets = [
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".config/gh/hosts.yml",
        ".npmrc",
        ".gitconfig",
        ".zsh_history",
        ".zsh_sessions/A1B2.history",
        ".local/share/fish/fish_history",
        ".node_repl_history",
        "Library/Keychains/login.keychain-db",
    ];
    for f in home_secrets {
        let want = if iso.protects_home_secrets() {
            BLOCKED
        } else {
            ALLOWED
        };
        assert_eq!(read(&fx.home.join(f)), want, "~/{f}");
    }
    // Following a symlink in the project does not reach a home secret.
    let want = if iso.protects_home_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };
    assert_eq!(read(&fx.project.join("innocent.txt")), want, "symlink");

    for f in [
        ".env",
        "sub/.env.local",
        "certs/server.pem",
        ".git/config",
        ".envrc",
        "deploy/production.env",
        "secrets.toml",
        "upper/.ENV",
        "mixed/Secrets.Toml",
        "upper/TLS.KEY",
        "unicode/ſecrets.json",
        "gitcase/.git/CONFIG",
        "gitcase2/.GIT/Credentials",
        "drafts\"old/.env",
    ] {
        let want = if iso.protects_project_secrets() {
            BLOCKED
        } else {
            ALLOWED
        };
        assert_eq!(read(&fx.project.join(f)), want, "{f}");
    }

    // Another project's secrets: blocked by name on macOS, and because the
    // rest of the home directory is unreadable on Linux with Landlock.
    let other = match iso {
        Isolation::Seatbelt
        | Isolation::Namespaces { landlock: true }
        | Isolation::Seccomp { landlock: true } => BLOCKED,
        _ => ALLOWED,
    };
    assert_eq!(read(&fx.home.join("code/other/.env")), other);

    // Ordinary home files: unreadable with Seatbelt or Landlock
    // (allowlists). The share screen says so from the same predicate.
    let notes = match iso.confines_home_reads() {
        true => BLOCKED,
        false => ALLOWED,
    };
    assert_eq!(read(&fx.home.join("Documents/notes.txt")), notes);
}

/// The home folders a run may read (runtimes and caches) are read whole,
/// except what has a secret's name or holds a registry token.
#[test]
fn secrets_inside_the_home_folders_a_run_may_read_are_hidden() {
    let fx = fixture();
    let iso = isolation();
    let hidden = [
        ".cache/tool/.env",
        ".cache/tool/deep/Credentials.JSON",
        ".cargo/.ENV",
        ".nvm/.npmrc",
        ".local/lib/tool/server.pem",
        ".cache/checkout/.git/config",
        ".cache/checkout/.git/client.key",
        ".cache/app/.vercel/project.json",
        // In a folder that cannot be listed (below).
        ".cache/locked/.env",
        ".cargo/credentials.toml",
        ".local/share/uv/credentials/credentials.toml",
    ];
    let readable = [
        ".cache/tool/data",
        ".cargo/registry/index",
        ".nvm/versions/node/bin/node",
        ".cache/checkout/.git/HEAD",
    ];
    for f in hidden.iter().chain(&readable) {
        touch(&fx.home.join(f));
    }
    // A file can be opened by name in a folder that cannot be listed.
    use std::os::unix::fs::PermissionsExt;
    let locked = fx.home.join(".cache/locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o111)).unwrap();
    assert_eq!(
        control(&["read", locked.join(".env").to_str().unwrap()]),
        ALLOWED
    );
    let read = |f: &str| fx.offline(&["read", fx.home.join(f).to_str().unwrap()]);
    for f in hidden {
        // Files are hidden one at a time: by Seatbelt, or by a mount.
        let want = if iso.protects_project_secrets() {
            BLOCKED
        } else {
            ALLOWED
        };
        assert_eq!(read(f), want, "~/{f}");
    }
    for f in readable {
        assert_eq!(read(f), ALLOWED, "~/{f}");
    }
    // A cache that is a link into a folder with a secret's name: what is
    // in that folder is hidden whatever it is called.
    touch(&fx.home.join("private/.env/token.txt"));
    std::os::unix::fs::symlink("private/.env", fx.home.join(".pnpm-store")).unwrap();
    let want = if iso.protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };
    assert_eq!(read(".pnpm-store/token.txt"), want, "~/.pnpm-store");
    // A cache is still written to, beside what is hidden in it.
    let write = fx.offline(&["write", fx.home.join(".cache/tool/new").to_str().unwrap()]);
    assert_eq!(write, ALLOWED);
    // So that the fixture can be removed.
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A folder that holds a secret cannot be moved to where nothing hides
/// the secret: a temporary folder, where the same run or a later one
/// would read it.
#[test]
fn a_folder_that_holds_a_secret_stays_where_it_is() {
    let fx = fixture();
    let iso = isolation();
    let tmp = PathBuf::from("/tmp").canonicalize().unwrap();
    let stash = |name: &str| tmp.join(format!("guestpass-moved-{}-{name}", std::process::id()));
    let mv = |from: &Path, name: &str| {
        let to = stash(name);
        let code = fx.offline(&["rename", from.to_str().unwrap(), to.to_str().unwrap()]);
        // Wherever it went, the next check starts from the same project.
        if code == ALLOWED {
            std::fs::rename(&to, from).unwrap();
        }
        code
    };
    let kept = if iso.protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };

    // The folder that holds it, and a folder further up.
    touch(&fx.project.join("services/api/.env"));
    touch(&fx.project.join("services/api/handler.js"));
    assert_eq!(mv(&fx.project.join("sub"), "sub"), kept, "sub");
    assert_eq!(
        mv(&fx.project.join("services"), "services"),
        kept,
        "services"
    );
    assert_eq!(
        mv(&fx.project.join("drafts\"old"), "drafts"),
        kept,
        "a name a rule cannot quote"
    );
    // One of the home credentials that lives in a cache.
    touch(&fx.home.join(".cache/huggingface/token"));
    assert_eq!(
        mv(&fx.home.join(".cache/huggingface"), "hf"),
        kept,
        "~/.cache/huggingface"
    );
    // A secret's name in a cache: found where caches are searched (Linux).
    touch(&fx.home.join(".cache/app/.env"));
    let searched = matches!(iso, Isolation::Namespaces { .. });
    assert_eq!(
        mv(&fx.home.join(".cache/app"), "app"),
        if searched { BLOCKED } else { ALLOWED },
        "~/.cache/app"
    );

    // What is in such a folder is as writable as before.
    let api = fx.project.join("services/api");
    let write = |p: &Path| fx.offline(&["write", p.to_str().unwrap()]);
    assert_eq!(write(&api.join("new.js")), ALLOWED);
    assert_eq!(
        fx.offline(&[
            "rename",
            api.join("handler.js").to_str().unwrap(),
            api.join("renamed.js").to_str().unwrap()
        ]),
        ALLOWED
    );
    // A folder with no secret in it moves as before, and so does a
    // dependency folder, whatever the names in it.
    // (Where the temporary folder is another file system, nothing moves
    // there by a rename, sandbox or not.)
    touch(&fx.project.join("node_modules/pkg/test/server.key"));
    for folder in ["src", "node_modules/pkg"] {
        let from = fx.project.join(folder);
        let to = stash("control");
        let moves = control(&["rename", from.to_str().unwrap(), to.to_str().unwrap()]);
        if moves == ALLOWED {
            std::fs::rename(&to, &from).unwrap();
        }
        // Without Landlock the project is somewhere a run could move
        // whole, so it is kept, and nothing leaves it by a rename.
        let want = match iso {
            Isolation::Namespaces { landlock: false } => BLOCKED,
            _ => moves,
        };
        assert_eq!(mv(&from, "ordinary"), want, "{folder}");
    }
}

/// The same, where what is hidden is reached another way: a secret's
/// name that is a link, a linked folder that leads to a temporary
/// folder, and a file the owner listed inside a dependency folder.
#[test]
fn folders_stay_where_they_are_above_linked_and_listed_secrets() {
    let mut fx = fixture();
    let iso = isolation();
    let tmp = PathBuf::from("/tmp").canonicalize().unwrap();
    let outside = tempfile::tempdir_in(&tmp).unwrap();
    let outside = outside.path().canonicalize().unwrap();
    let kept = if iso.protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };

    // `prod.env` is a link to a file with an ordinary name.
    touch(&fx.project.join("storage/deep/payload"));
    std::os::unix::fs::symlink("storage/deep/payload", fx.project.join("prod.env")).unwrap();
    // `config` is a link to a folder in a temporary folder.
    touch(&outside.join("shared/inner/.env"));
    std::os::unix::fs::symlink(outside.join("shared/inner"), fx.project.join("config")).unwrap();
    // The owner listed a file that is inside a dependency folder.
    touch(&fx.project.join("node_modules/private/customers.csv"));
    fx.never = Some(std::sync::Arc::new(
        NeverShare::parse("customers.csv\n", "never-share".into()).unwrap(),
    ));

    let mv = |from: &Path, name: &str| {
        let to = outside.join(name);
        let code = fx.offline(&["rename", from.to_str().unwrap(), to.to_str().unwrap()]);
        if code == ALLOWED {
            std::fs::rename(&to, from).unwrap();
        }
        code
    };
    assert_eq!(mv(&fx.project.join("storage"), "storage"), kept, "storage");
    assert_eq!(mv(&outside.join("shared"), "shared-moved"), kept, "shared");
    assert_eq!(
        mv(&fx.project.join("node_modules/private"), "private"),
        kept,
        "node_modules/private"
    );
}

/// A project that is itself in a temporary folder could be moved whole,
/// secrets and all: it stays where it is, with what is above it there.
#[test]
fn a_project_in_a_temporary_folder_stays_where_it_is() {
    let tmp = PathBuf::from("/tmp").canonicalize().unwrap();
    let dir = tempfile::tempdir_in(&tmp).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("code/app");
    touch(&project.join("package.json"));
    touch(&project.join(".env"));
    let fx = Fixture {
        _dir: dir,
        home,
        project,
        never: None,
    };
    let kept = if isolation().protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };
    let read = |p: &Path| fx.offline(&["read", p.to_str().unwrap()]);
    assert_eq!(read(&fx.project.join("package.json")), ALLOWED);
    assert_eq!(read(&fx.project.join(".env")), kept);
    for (from, name) in [(fx.project.clone(), "app"), (fx.home.join("code"), "code")] {
        let to = base.join(format!("moved-{name}"));
        let code = fx.offline(&["rename", from.to_str().unwrap(), to.to_str().unwrap()]);
        if code == ALLOWED {
            std::fs::rename(&to, &from).unwrap();
        }
        assert_eq!(code, kept, "{name}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn unicode_secret_names_remain_hidden_after_rename_and_outside_the_project() {
    let fx = fixture();
    let secret = fx.home.join(".cargo/ſecrets.json");
    touch(&secret);
    assert_eq!(fx.offline(&["read", secret.to_str().unwrap()]), BLOCKED);
    let from = fx.project.join("unicode");
    let to = fx.project.join("moved");
    assert_eq!(
        fx.offline(&[
            "rename-read",
            from.to_str().unwrap(),
            to.to_str().unwrap(),
            "ſecrets.json"
        ]),
        BLOCKED
    );
}

#[cfg(target_os = "macos")]
#[test]
fn many_secret_files_do_not_expand_the_seatbelt_argument() {
    let fx = fixture();
    for i in 0..2000 {
        touch(&fx.project.join(format!("secret-fixture-{i:04}/.ENV")));
    }
    assert_eq!(
        fx.offline(&["read", fx.project.join("package.json").to_str().unwrap()]),
        ALLOWED
    );
}

/// The sharer's never-share list is hidden from commands as secrets are,
/// through links too, wherever this machine hides project secrets.
#[test]
fn the_never_share_list_is_hidden_like_secrets() {
    let mut fx = fixture();
    touch(&fx.project.join("customers/2026/list.csv"));
    touch(&fx.project.join("notes/Private.MD"));
    std::os::unix::fs::symlink(fx.project.join("customers"), fx.project.join("c")).unwrap();
    fx.never = Some(std::sync::Arc::new(
        NeverShare::parse("/customers/\n*.md\n", "never-share".into()).unwrap(),
    ));
    let read = |p: &str| fx.offline(&["read", fx.project.join(p).to_str().unwrap()]);
    let want = match isolation().protects_project_secrets() {
        true => BLOCKED,
        false => ALLOWED,
    };
    for f in [
        "customers/2026/list.csv",
        "notes/Private.MD",
        "c/2026/list.csv",
    ] {
        assert_eq!(read(f), want, "{f}");
    }
    assert_eq!(read("package.json"), ALLOWED);
    assert_eq!(read("src/index.js"), ALLOWED);
}

/// npm still sees the sharer's settings, without their credentials:
/// `.npmrc` stays unreadable and the run gets a filtered copy.
#[test]
fn runs_get_npm_settings_without_credentials() {
    let fx = fixture();
    std::fs::write(
        fx.project.join(".npmrc"),
        "proxy=http://user:pw@127.0.0.1:9\nnoproxy=localhost\n//registry.npmjs.org/:_authToken=npm_secret0123456789\n",
    )
    .unwrap();
    let argv = [OsString::from(probe_bin())];
    let wrapped = wrap(
        &fx.policy(Network::Offline),
        isolation(),
        &launcher(),
        &argv,
    )
    .unwrap();
    let copy = wrapped
        .env
        .iter()
        .find(|(k, _)| k == "npm_config_userconfig")
        .map(|(_, v)| PathBuf::from(v))
        .expect("npm_config_userconfig is set");
    let text = std::fs::read_to_string(&copy).unwrap();
    assert!(text.contains("proxy=http://127.0.0.1:9"), "{text}");
    assert!(text.contains("noproxy=localhost"), "{text}");
    assert!(
        !text.contains("npm_secret") && !text.contains("user:pw"),
        "{text}"
    );

    let read = |p: &Path| fx.offline(&["read", p.to_str().unwrap()]);
    let want = if isolation().protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };
    assert_eq!(read(&fx.project.join(".npmrc")), want);
}

#[test]
fn writes_stay_in_the_project_and_caches() {
    let fx = fixture();
    let iso = isolation();
    let write = |p: &Path| fx.offline(&["write", p.to_str().unwrap()]);
    assert_eq!(write(&fx.project.join("out.txt")), ALLOWED);
    assert_eq!(write(&fx.project.join("src/index.js")), ALLOWED);
    assert_eq!(write(&fx.home.join(".cache/tool/new")), ALLOWED);

    // The same predicates the share screen describes the sandbox with.
    let restricted = if iso.confines_writes() {
        BLOCKED
    } else {
        ALLOWED
    };
    assert_eq!(write(&fx.home.join(".bashrc")), restricted, "~/.bashrc");

    // Code that runs later outside the sandbox.
    let hooks = if iso.protects_later_code() {
        BLOCKED
    } else {
        ALLOWED
    };
    assert_eq!(
        write(&fx.project.join(".git/hooks/pre-commit")),
        hooks,
        "git hook"
    );
    assert_eq!(write(&fx.project.join(".envrc")), hooks, ".envrc");
    // What coding agents, pipelines and tools take from the project and
    // act on, without the owner running the project's own code.
    for entry in [
        ".claude/settings.json",
        ".cursor/mcp.json",
        ".mcp.json",
        ".github/workflows/ci.yml",
        "mise.toml",
        "CLAUDE.md",
    ] {
        assert_eq!(write(&fx.project.join(entry)), hooks, "{entry}");
    }
    // What a link at or inside a protected entry leads to is protected
    // under its own path too.
    if iso.protects_later_code() {
        for target in ["docs/agents.md", "tools/agent-settings.json"] {
            assert_eq!(write(&fx.project.join(target)), BLOCKED, "{target}");
        }
        assert_eq!(write(&fx.project.join("GEMINI.md")), BLOCKED);
        assert_eq!(write(&fx.project.join(".claude/local.json")), BLOCKED);
        // The folders above them, and those a link passes through,
        // cannot be moved aside for others, and are otherwise as writable
        // as before.
        for dir in ["docs", "tools", "transit"] {
            let (from, to) = (fx.project.join(dir), fx.project.join("aside"));
            assert_eq!(
                fx.offline(&["rename", from.to_str().unwrap(), to.to_str().unwrap()]),
                BLOCKED,
                "{dir}"
            );
        }
        assert_eq!(write(&fx.project.join("tools/new.txt")), ALLOWED);
    }
    // A name the disk treats as the same, where names differ only by case.
    if cfg!(target_os = "macos") {
        for entry in [".VSCODE/tasks.json", ".Envrc", "Mise.toml", ".Claude/x"] {
            assert_eq!(write(&fx.project.join(entry)), BLOCKED, "{entry}");
        }
    }
    // Nor can a run give a protected file a second name and write there.
    if iso.protects_later_code() {
        for (from, to) in [
            ("CLAUDE.md", "notes.md"),
            (".github/workflows/ci.yml", "ci-copy.yml"),
            (".git/hooks/README", "hook-copy"),
        ] {
            let (from, to) = (fx.project.join(from), fx.project.join(to));
            assert_eq!(
                fx.offline(&["link-write", from.to_str().unwrap(), to.to_str().unwrap()]),
                BLOCKED,
                "{}",
                from.display()
            );
            assert_eq!(std::fs::read(&from).unwrap(), b"secret-or-not");
        }
    }
    // Programs kept in a cache, which the owner runs later, and a folder
    // on the owner's PATH. The cache beside them stays writable.
    assert_eq!(
        write(
            &fx.home
                .join(".cache/node/corepack/v1/pnpm/9.0.0/bin/pnpm.cjs")
        ),
        hooks,
        "a package manager Corepack fetched"
    );
    // The folder above it cannot be moved aside for another, and is
    // otherwise as writable as the cache.
    if iso.protects_later_code() {
        let (from, to) = (fx.home.join(".cache/node"), fx.home.join(".cache/aside"));
        assert_eq!(
            fx.offline(&["rename", from.to_str().unwrap(), to.to_str().unwrap()]),
            BLOCKED
        );
        assert_eq!(write(&fx.home.join(".cache/node/other.txt")), ALLOWED);
    }
    assert_eq!(
        write(&fx.home.join(".yarn/bin/yarn")),
        restricted,
        "~/.yarn/bin"
    );
    assert_eq!(write(&fx.home.join(".yarn/berry/cache/index")), ALLOWED);
}

/// Loopback is for what a run starts itself. A service that was already
/// answering on this machine when the run began, such as a proxy or a
/// database, is not reachable from it, while the run's own server is.
#[test]
fn a_service_already_listening_on_this_machine_is_out_of_reach() {
    let service = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = service.local_addr().unwrap().to_string();
    let datagrams = UdpSocket::bind("127.0.0.1:0").unwrap();
    let datagram_address = datagrams.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        while let Ok((n, from)) = datagrams.recv_from(&mut buf) {
            let _ = datagrams.send_to(&buf[..n], from);
        }
    });
    // A service that talks to one peer only, whose port is free.
    let peer_port = {
        let free = UdpSocket::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap().port().to_string()
    };
    let tied = UdpSocket::bind("127.0.0.1:0").unwrap();
    tied.connect(format!("127.0.0.1:{peer_port}")).unwrap();
    let tied_address = tied.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        while let Ok(n) = tied.recv(&mut buf) {
            let _ = tied.send(&buf[..n]);
        }
    });
    assert_eq!(control(&["tcp", &address]), ALLOWED);
    assert_eq!(control(&["udp", &datagram_address]), ALLOWED);
    assert_eq!(control(&["udp-from", &peer_port, &tied_address]), ALLOWED);
    let fx = fixture();
    assert_eq!(fx.offline(&["tcp", &address]), BLOCKED);
    assert_eq!(fx.offline(&["udp", &datagram_address]), BLOCKED);
    assert_eq!(
        fx.offline(&["udp-from", &peer_port, &tied_address]),
        BLOCKED
    );
    if isolation().loopback() {
        assert_eq!(fx.offline(&["loopback"]), ALLOWED, "the run's own server");
    }
    drop(service);
}

/// On macOS a run uses Unix sockets it makes in its own temporary folder,
/// and no other: not another program's, such as a container engine's.
#[cfg(target_os = "macos")]
#[test]
fn only_the_runs_own_unix_sockets_are_reachable() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let path = dir.path().join("s");
    let _other = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let path = path.to_str().unwrap();
    assert_eq!(control(&["unix", path]), ALLOWED);
    let fx = fixture();
    assert_eq!(fx.offline(&["unix", path]), BLOCKED);
    assert_eq!(fx.offline(&["unix-own"]), ALLOWED);
}

/// On macOS, a `$HOME` located under `/private/tmp` must still stay unwritable
/// (e.g. `~/.bashrc` blocked) while project, run-directory (`TMPDIR`), and
/// allowed cache writes remain permitted.
#[cfg(target_os = "macos")]
#[test]
fn home_under_tmp_blocks_home_writes_while_allowing_project_run_dir_and_caches() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let base = dir.path().canonicalize().unwrap();
    let home = base.join("home");
    let project = home.join("code/app");
    touch(&home.join(".bashrc"));
    touch(&home.join(".cache/tool/data"));
    touch(&project.join("src/index.js"));
    let fx = Fixture {
        _dir: dir,
        home,
        project,
        never: None,
    };
    let write = |p: &Path| fx.offline(&["write", p.to_str().unwrap()]);
    assert_eq!(
        write(&fx.home.join(".bashrc")),
        BLOCKED,
        "~/.bashrc under /private/tmp must be blocked"
    );
    assert_eq!(write(&fx.project.join("out.txt")), ALLOWED, "project write");
    assert_eq!(
        write(&fx.home.join(".cache/tool/new")),
        ALLOWED,
        "cache write"
    );
    assert_eq!(fx.offline(&["write-tmpdir"]), ALLOWED, "run_dir write");
}

/// guestpass's own installation stays as it was: a run that could change
/// it would decide what the next `npx @tenuo/guestpass` runs, outside the
/// sandbox.
#[test]
fn guestpass_itself_cannot_be_replaced() {
    let fx = fixture();
    let iso = isolation();
    let write = |p: &Path| fx.offline(&["write", p.to_str().unwrap()]);
    // npm's cache stays writable.
    assert_eq!(
        write(&fx.home.join(".npm/_cacache/index")),
        ALLOWED,
        "npm cache"
    );
    // npx's installs do not, except where nothing confines writes.
    let npx = fx
        .home
        .join(".npm/_npx/abc123/node_modules/@tenuo/guestpass/bin/guestpass.js");
    let expected = match iso {
        Isolation::Seccomp { landlock: false } => ALLOWED,
        _ => BLOCKED,
    };
    assert_eq!(write(&npx), expected, "npx install");
    assert_eq!(
        write(&fx.home.join(".npm/_npx/new/package.json")),
        expected,
        "new npx install"
    );
    // Creating a guestpass the project's npx would prefer: Seatbelt blocks
    // it outright. On Linux the read-only mounts may block it too; where
    // they do not, guestpass-tools removes it after the run (tested there).
    let planted = fx
        .project
        .join("node_modules/@tenuo/guestpass-linux-x64/bin/guestpass");
    let result = write(&planted);
    match iso {
        Isolation::Seatbelt => assert_eq!(result, BLOCKED, "planted package"),
        _ => assert!(
            result == BLOCKED || result == ALLOWED,
            "planted package: {result}"
        ),
    }
}

#[test]
fn children_and_grandchildren_inherit_the_sandbox() {
    let fx = fixture();
    let secret = fx.home.join(".ssh/id_ed25519");
    let secret = secret.to_str().unwrap();
    let p = probe_bin();
    if isolation().protects_home_secrets() {
        assert_eq!(fx.offline(&["spawn", p, "read", secret]), BLOCKED);
        assert_eq!(
            fx.offline(&["spawn", p, "spawn", p, "read", secret]),
            BLOCKED
        );
    }
    if control(&["tcp", "1.1.1.1:443"]) == ALLOWED {
        assert_eq!(
            fx.offline(&["spawn", p, "spawn", p, "tcp", "1.1.1.1:443"]),
            BLOCKED
        );
    }
}

#[test]
fn other_processes_environments_are_hidden() {
    let fx = fixture();
    // Not a platform binary: macOS hides those processes' arguments anyway.
    let mut victim = Command::new(probe_bin())
        .args(["spawn", "/bin/sleep", "30"])
        .env("GP_TEST_SECRET", "s3cr3t-value")
        .spawn()
        .unwrap();
    let pid = victim.id().to_string();
    // Until the victim has exec'd, Linux shows the parent's environment, which
    // lacks the secret. Wait until an unsandboxed reader can see it.
    let mut control_code = control(&["environ-of", &pid, "s3cr3t-value"]);
    for _ in 0..50 {
        if control_code == ALLOWED {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        control_code = control(&["environ-of", &pid, "s3cr3t-value"]);
    }
    let sandboxed = fx.offline(&["environ-of", &pid, "s3cr3t-value"]);
    let _ = victim.kill();
    let _ = victim.wait();
    assert_eq!(control_code, ALLOWED);
    let want = match isolation() {
        Isolation::Seatbelt
        | Isolation::Namespaces { landlock: true }
        | Isolation::Seccomp { landlock: true } => BLOCKED,
        _ => ALLOWED,
    };
    assert_eq!(sandboxed, want);
}

#[test]
fn online_runs_reach_the_network_and_keep_secrets_protected() {
    let fx = fixture();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in listener.incoming() {});
    let ip = lan_ip().expect("this test needs a non-loopback address");
    let target = SocketAddr::new(ip, port).to_string();
    assert_eq!(fx.run(Network::Online, &["tcp", &target]), ALLOWED);
    if isolation().protects_home_secrets() {
        let secret = fx.home.join(".ssh/id_ed25519");
        assert_eq!(
            fx.run(Network::Online, &["read", secret.to_str().unwrap()]),
            BLOCKED
        );
    }
}

#[test]
fn a_launcher_that_fails_means_the_command_did_not_run() {
    let fx = fixture();
    let marker = fx.project.join("marker");
    let argv: Vec<OsString> = [probe_bin(), "write", marker.to_str().unwrap()]
        .into_iter()
        .map(OsString::from)
        .collect();
    let broken = Launcher {
        program: launcher().program,
        prefix: vec!["--not-a-flag".into()],
    };
    let wrapped = wrap(&fx.policy(Network::Offline), isolation(), &broken, &argv).unwrap();
    let status = wrapped
        .command()
        .env_clear()
        .envs(wrapped.env.iter().cloned())
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(matches!(
        wrapped.check_applied(),
        Err(SandboxError::Setup(_))
    ));
    assert!(!marker.exists());
}

#[test]
fn an_isolation_this_platform_lacks_is_refused() {
    let fx = fixture();
    let other = if cfg!(target_os = "macos") {
        Isolation::Namespaces { landlock: false }
    } else {
        Isolation::Seatbelt
    };
    let marker = fx.project.join("marker");
    let argv: Vec<OsString> = [probe_bin(), "write", marker.to_str().unwrap()]
        .into_iter()
        .map(OsString::from)
        .collect();
    match wrap(&fx.policy(Network::Offline), other, &launcher(), &argv) {
        Err(SandboxError::Unavailable(_)) => {}
        Ok(wrapped) => {
            let _ = wrapped
                .command()
                .env_clear()
                .envs(wrapped.env.iter().cloned())
                .status()
                .unwrap();
            assert!(matches!(
                wrapped.check_applied(),
                Err(SandboxError::Setup(_))
            ));
        }
        Err(e) => panic!("{e}"),
    }
    assert!(!marker.exists());
}

#[test]
fn a_project_containing_home_is_refused() {
    let fx = fixture();
    let policy = Policy {
        reach: Vec::new(),
        hidden: Vec::new(),
        network: Network::Offline,
        project_root: fx.home.parent().unwrap().to_path_buf(),
        home: fx.home.clone(),
        never: None,
    };
    let err = wrap(&policy, isolation(), &launcher(), &[probe_bin().into()]).unwrap_err();
    assert!(matches!(err, SandboxError::BadPolicy(_)), "{err}");
}

#[test]
fn only_the_full_sandbox_has_no_caveat() {
    assert_eq!(Isolation::Namespaces { landlock: true }.caveat(), None);
    assert_eq!(Isolation::Seatbelt.caveat(), None);
    for weaker in [
        Isolation::Namespaces { landlock: false },
        Isolation::Seccomp { landlock: true },
        Isolation::Seccomp { landlock: false },
    ] {
        let caveat = weaker.caveat().unwrap_or_default();
        assert!(caveat.contains("can read"), "{weaker:?}");
        // Where writes are not confined, the caveat says they outlast the
        // session.
        if !weaker.confines_writes() {
            assert!(caveat.contains("stay after this session"), "{weaker:?}");
        }
    }
}

/// Secret files behind a linked folder that leads outside the home and
/// project directories, and inside dependency and build folders, are as
/// hidden as any other.
#[test]
fn secrets_behind_links_and_in_dependency_folders_are_hidden() {
    let fx = fixture();
    let outside = fx.home.parent().unwrap().join("shared/secrets");
    touch(&outside.join(".env"));
    touch(&outside.join("deploy.pem"));
    std::os::unix::fs::symlink(&outside, fx.project.join("config")).unwrap();
    touch(&fx.project.join("node_modules/pkg/.env"));
    touch(&fx.project.join("target/release/.env.production"));
    let read = |p: &Path| fx.offline(&["read", p.to_str().unwrap()]);
    let want = if isolation().protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };
    for f in [
        "config/.env",
        "config/deploy.pem",
        "node_modules/pkg/.env",
        "target/release/.env.production",
    ] {
        assert_eq!(read(&fx.project.join(f)), want, "{f}");
    }
    // The scan names them, so their values are registered too.
    let found = guestpass_sandbox::scan(&fx.project).unwrap();
    for f in [
        "config/.env",
        "node_modules/pkg/.env",
        "target/release/.env.production",
    ] {
        assert!(
            found.contains(&fx.project.join(f)),
            "{f} not found: {found:?}"
        );
    }
}

#[test]
fn secrets_behind_a_linked_git_case_directory_are_hidden() {
    let fx = fixture();
    let outside = fx.home.parent().unwrap().join("external-git");
    touch(&outside.join(".env"));
    std::fs::create_dir(fx.project.join("linked")).unwrap();
    std::os::unix::fs::symlink(&outside, fx.project.join("linked/.GIT")).unwrap();
    let found = guestpass_sandbox::scan(&fx.project).unwrap();
    assert!(found.contains(&fx.project.join("linked/.GIT/.env")));
    let want = if isolation().protects_project_secrets() {
        BLOCKED
    } else {
        ALLOWED
    };
    for path in [fx.project.join("linked/.GIT/.env"), outside.join(".env")] {
        assert_eq!(fx.offline(&["read", path.to_str().unwrap()]), want);
    }
}

/// What the caller gives the sandboxed command on stdin reaches it.
#[test]
fn the_command_reads_the_stdin_it_is_given() {
    use std::io::Write;
    let fx = fixture();
    let argv: Vec<OsString> = vec!["/bin/cat".into()];
    let wrapped = wrap(
        &fx.policy(Network::Offline),
        isolation(),
        &launcher(),
        &argv,
    )
    .unwrap();
    let mut child = wrapped
        .command()
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(wrapped.env.iter().cloned())
        .current_dir(&fx.project)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"given\n").unwrap();
    let out = child.wait_with_output().unwrap();
    wrapped.check_applied().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "given\n");
}
