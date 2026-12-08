//! `read_file`, `stat`, `list_dir` and `env_info` against a real project.
#![allow(clippy::unwrap_used)]

use guestpass_manifest::{FileId, Target};
use guestpass_sandbox::{Launcher, probe};
use guestpass_tools::{
    DEFAULT_MAX_OUTPUT, EntryKind, RunContext, ToolError, ToolOutput, execute, is_secret_path,
    offered, on_disk, run_env, spelled,
};
use std::ops::Add;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

struct Fixture {
    _dir: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let home = dir.path().canonicalize().unwrap().join("home");
    let project = home.join("app");
    let write = |rel: &str, body: &[u8]| {
        let p = project.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    write(
        "package.json",
        br#"{"name":"app","packageManager":"pnpm@9.1.0"}"#,
    );
    write("pnpm-lock.yaml", b"lockfileVersion: '9.0'\n");
    write(
        "vite.config.ts",
        b"export default { server: { token: 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789' } }\n",
    );
    write("src/main.ts", b"console.log('hi')\n");
    write("src/deep/a/b/c.ts", b"x\n");
    write(".env", b"TOKEN=dotenv-secret\n");
    write("certs/dev.pem", b"pem\n");
    write(".git/config", b"[remote]\n");
    write(".git/HEAD", b"ref: refs/heads/main\n");
    write("logo.png", &[0x89, b'P', b'N', b'G', 0xff, 0xfe, 0x00]);
    write("big.log", &vec![b'a'; 1000]);
    // 99 bytes of ASCII, then a 2-byte character across a 100-byte cap.
    write("accents.txt", "a".repeat(99).add("é and more").as_bytes());
    write("minified.js", "1+".repeat(40_000).as_bytes());
    std::fs::create_dir_all(home.join("elsewhere")).unwrap();
    std::fs::write(home.join("elsewhere/secret.txt"), "outside").unwrap();
    symlink(home.join("elsewhere"), project.join("linked")).unwrap();
    symlink(
        home.join("elsewhere/secret.txt"),
        project.join("escape.txt"),
    )
    .unwrap();
    Fixture {
        _dir: dir,
        home,
        project,
    }
}

impl Fixture {
    fn ctx(&self) -> RunContext {
        let launcher = Launcher {
            program: env!("CARGO_BIN_EXE_guestpass-tools-test-launcher").into(),
            prefix: vec![],
        };
        RunContext {
            project_root: self.project.clone(),
            home: self.home.clone(),
            isolation: probe(&launcher).unwrap(),
            launcher,
            env: run_env(std::env::vars()),
            max_output: DEFAULT_MAX_OUTPUT,
            host_grant: None,
            secrets: Default::default(),
            never: None,
        }
    }

    fn id(&self, rel: &str) -> FileId {
        let m = std::fs::metadata(self.project.join(rel)).unwrap();
        FileId {
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    fn read(&self, rel: &str, max_bytes: u64) -> Target {
        Target::Read {
            path: rel.into(),
            max_bytes,
            file_id: self.id(rel),
        }
    }
}

async fn exec(fx: &Fixture, target: Target) -> Result<ToolOutput, ToolError> {
    execute(&target, &fx.ctx()).await
}

#[tokio::test]
async fn read_returns_redacted_contents() {
    let fx = fixture();
    match exec(&fx, fx.read("vite.config.ts", 4096)).await.unwrap() {
        ToolOutput::Read {
            text: Some(text),
            truncated: false,
            redactions: 1,
            ..
        } => {
            assert!(text.contains("server"), "{text}");
            assert!(!text.contains("ghp_"), "{text}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn read_caps_size_and_describes_binary_files() {
    let fx = fixture();
    match exec(&fx, fx.read("big.log", 100)).await.unwrap() {
        ToolOutput::Read {
            text: Some(text),
            size: 1000,
            truncated: true,
            ..
        } => assert_eq!(text.len(), 100),
        other => panic!("{other:?}"),
    }
    match exec(&fx, fx.read("logo.png", 4096)).await.unwrap() {
        ToolOutput::Read {
            text: None,
            size: 7,
            ..
        } => {}
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_cap_inside_a_character_is_still_text() {
    let fx = fixture();
    match exec(&fx, fx.read("accents.txt", 100)).await.unwrap() {
        ToolOutput::Read {
            text: Some(text),
            truncated: true,
            ..
        } => assert_eq!(text, "a".repeat(99)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_long_file_is_cut_to_what_an_agent_accepts() {
    let fx = fixture();
    match exec(&fx, fx.read("minified.js", 200_000)).await.unwrap() {
        ToolOutput::Read {
            text: Some(text),
            size: 80_000,
            truncated: true,
            ..
        } => {
            assert!(text.starts_with("1+1+"));
            assert!(text.ends_with("[... 48000 more characters not shown ...]"));
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn read_refuses_a_replaced_file() {
    let fx = fixture();
    let item = fx.read("src/main.ts", 4096);
    // Replace, not edit: a new inode is a different file. Written aside and
    // renamed over, as editors do, so the old inode is still in use and
    // cannot be reused for the new file.
    std::fs::write(fx.project.join("src/main.ts.new"), "swapped").unwrap();
    std::fs::rename(
        fx.project.join("src/main.ts.new"),
        fx.project.join("src/main.ts"),
    )
    .unwrap();
    let err = exec(&fx, item).await.unwrap_err();
    assert!(matches!(err, ToolError::Changed(_)), "{err}");
}

#[tokio::test]
async fn read_allows_edits_in_place() {
    let fx = fixture();
    let item = fx.read("src/main.ts", 4096);
    std::fs::write(fx.project.join("src/main.ts"), "patched").unwrap();
    match exec(&fx, item).await.unwrap() {
        ToolOutput::Read { text: Some(t), .. } => assert_eq!(t, "patched"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn read_refuses_a_path_that_became_a_symlink() {
    let fx = fixture();
    let item = fx.read("src/main.ts", 4096);
    let moved = fx.project.join("src/real.ts");
    std::fs::rename(fx.project.join("src/main.ts"), &moved).unwrap();
    symlink(&moved, fx.project.join("src/main.ts")).unwrap();
    let err = exec(&fx, item).await.unwrap_err();
    assert!(matches!(err, ToolError::Changed(_)), "{err}");
}

#[tokio::test]
async fn read_refuses_secrets_and_escapes() {
    let fx = fixture();
    let any_id = fx.id("package.json");
    for (path, secret) in [
        (".env", true),
        ("certs/dev.pem", true),
        (".git/config", true),
        ("../elsewhere/secret.txt", false),
        ("escape.txt", false),
        ("linked/secret.txt", false),
    ] {
        let target = Target::Read {
            path: path.into(),
            max_bytes: 4096,
            file_id: any_id,
        };
        let err = exec(&fx, target).await.unwrap_err();
        if secret {
            assert!(matches!(err, ToolError::Secret(_)), "{path}: {err}");
        } else {
            assert!(matches!(err, ToolError::OutsideProject(_)), "{path}: {err}");
        }
    }
}

/// The sharer may name a file by any path that leads to it. What is offered
/// is its path in the project, under the checks every read makes.
#[test]
fn an_offered_file_is_named_by_its_path_in_the_project() {
    let fx = fixture();
    let ctx = fx.ctx();
    std::fs::create_dir_all(fx.project.join("src")).unwrap();
    symlink("big.log", fx.project.join("alias.log")).unwrap();
    symlink(".env", fx.project.join("settings")).unwrap();
    let absolute = fx.project.join("big.log");
    for path in [
        "big.log",
        "./big.log",
        "src/../big.log",
        "alias.log",
        absolute.to_str().unwrap(),
    ] {
        assert_eq!(offered(&ctx, path).unwrap(), "big.log", "{path}");
    }
    let outside = |path: &str| matches!(offered(&ctx, path), Err(ToolError::OutsideProject(_)));
    assert!(outside("escape.txt"));
    assert!(outside("linked/secret.txt"));
    assert!(outside("../elsewhere/secret.txt"));
    assert!(outside(
        fx.home.join("elsewhere/secret.txt").to_str().unwrap()
    ));
    let secret = |path: &str| matches!(offered(&ctx, path), Err(ToolError::Secret(_)));
    assert!(secret("settings"));
    assert!(secret("certs/dev.pem"));
    assert!(secret("src/../.env"));
    assert!(matches!(
        offered(&ctx, "missing.txt"),
        Err(ToolError::Io(_))
    ));
    // A name that could only be offered rewritten is not offered: with its
    // backslash turned into a slash it would be another file's path.
    std::fs::create_dir_all(fx.project.join("reports")).unwrap();
    std::fs::write(fx.project.join("reports/private.txt"), "other").unwrap();
    std::fs::write(fx.project.join("reports\\private.txt"), "named").unwrap();
    symlink("reports\\private.txt", fx.project.join("pointer")).unwrap();
    for path in ["reports\\private.txt", "pointer"] {
        assert!(
            matches!(offered(&ctx, path), Err(ToolError::Io(_))),
            "{path}"
        );
    }
    assert_eq!(
        offered(&ctx, "reports/private.txt").unwrap(),
        "reports/private.txt"
    );
}

/// A hard link to a secret file is that file, however its own name is
/// spelled: `.ENV.Local` is refused by name, so it counts here too.
#[test]
fn another_name_for_a_secret_file_is_recognised_as_names_are() {
    let fx = fixture();
    let meta = |rel: &str| std::fs::metadata(fx.project.join(rel)).unwrap();
    std::fs::create_dir_all(fx.project.join("deploy")).unwrap();
    std::fs::write(fx.project.join("deploy/.ENV.Local"), "TOKEN=x\n").unwrap();
    assert!(is_secret_path(Path::new("deploy/.ENV.Local")));
    std::fs::hard_link(
        fx.project.join("deploy/.ENV.Local"),
        fx.project.join("notes.txt"),
    )
    .unwrap();
    assert!(guestpass_tools::is_secret_file(
        &fx.project,
        &meta("notes.txt")
    ));
    assert!(!guestpass_tools::is_secret_file(
        &fx.project,
        &meta("big.log")
    ));
    // Git's own files, wherever a repository sits and however its folder
    // is spelled: paths refuse them, so other names for them count too.
    for (secret, other) in [
        (".git/config", "git-notes.txt"),
        ("vendor/repo/.git/config", "vendored-notes.txt"),
        ("tools/.GIT/Config", "spelled-notes.txt"),
    ] {
        let path = fx.project.join(secret);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "[remote]\n").unwrap();
        assert!(is_secret_path(Path::new(secret)), "{secret}");
        std::fs::hard_link(&path, fx.project.join(other)).unwrap();
        assert!(
            guestpass_tools::is_secret_file(&fx.project, &meta(other)),
            "{secret}"
        );
    }
}

/// The check is made on every read: a file offered while it had one name
/// is refused once a secret file is made another name for it.
#[tokio::test]
async fn read_refuses_a_file_that_became_another_name_for_a_secret_file() {
    let fx = fixture();
    let item = fx.read("big.log", 100);
    assert!(exec(&fx, item.clone()).await.is_ok());
    std::fs::create_dir_all(fx.project.join("deploy")).unwrap();
    std::fs::hard_link(fx.project.join("big.log"), fx.project.join("deploy/.env")).unwrap();
    assert!(matches!(
        exec(&fx, item.clone()).await,
        Err(ToolError::Secret(_))
    ));
    std::fs::remove_file(fx.project.join("deploy/.env")).unwrap();
    assert!(exec(&fx, item).await.is_ok());
}

#[tokio::test]
async fn stat_reports_symlinks_without_following_them() {
    let fx = fixture();
    match exec(
        &fx,
        Target::Stat {
            path: "linked".into(),
        },
    )
    .await
    .unwrap()
    {
        ToolOutput::Stat(info) => {
            assert_eq!(info.kind, EntryKind::Symlink);
            assert_eq!(info.target.as_deref(), Some("~/elsewhere"));
            assert_eq!(info.target_in_project, Some(false));
        }
        other => panic!("{other:?}"),
    }
    match exec(
        &fx,
        Target::Stat {
            path: "package.json".into(),
        },
    )
    .await
    .unwrap()
    {
        ToolOutput::Stat(info) => assert_eq!(info.kind, EntryKind::File),
        other => panic!("{other:?}"),
    }
    let err = exec(
        &fx,
        Target::Stat {
            path: ".env".into(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ToolError::Secret(_)), "{err}");
    let err = exec(
        &fx,
        Target::Stat {
            path: "linked/secret.txt".into(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ToolError::OutsideProject(_)), "{err}");
}

#[tokio::test]
async fn the_deny_list_holds_for_names_as_the_disk_spells_them() {
    let fx = fixture();
    std::fs::create_dir_all(fx.project.join(".vercel")).unwrap();
    symlink(fx.project.join(".vercel"), fx.project.join("deploy")).unwrap();
    let list = |path: &str| Target::List {
        path: path.into(),
        depth: 1,
    };
    // A symlink into a secret directory.
    let err = exec(&fx, list("deploy")).await.unwrap_err();
    assert!(matches!(err, ToolError::Secret(_)), "{err}");
    // Other spellings of a secret, whether or not the file system folds
    // them onto it (macOS, and Linux on a bind mount from it, WSL's /mnt/c
    // or ext4 casefold, where `realpath` keeps them as asked).
    std::fs::write(fx.project.join(".vercel/project.json"), "{}").unwrap();
    let stat = |path: &str| Target::Stat { path: path.into() };
    let read = |path: &str, file_id| Target::Read {
        path: path.into(),
        max_bytes: 4096,
        file_id,
    };
    for target in [
        stat(".ENV"),
        stat(".git/CONFIG"),
        stat(".GIT/config"),
        list(".VERCEL"),
        read(".ENV", fx.id(".env")),
        read(".GIT/config", fx.id(".git/config")),
        read(".VERCEL/project.json", fx.id(".vercel/project.json")),
    ] {
        let err = exec(&fx, target.clone()).await.unwrap_err();
        assert!(matches!(err, ToolError::Secret(_)), "{target:?}: {err}");
    }
    // `.git` listed under another name still hides its secrets.
    if fx.project.join(".GIT").exists() {
        let ToolOutput::List { entries, .. } = exec(&fx, list(".GIT")).await.unwrap() else {
            panic!("not a listing");
        };
        assert!(entries.iter().all(|e| e.path != "config"), "{entries:?}");
    }
}

#[test]
fn secret_names_are_checked_case_folded() {
    for path in [
        ".ENV",
        ".GIT/config",
        ".git/CONFIG",
        "config/Credentials.json",
        "SECRETS.TOML",
        "\u{17f}ecrets.toml",
        "certs/tls.\u{212a}ey",
        ".git/con\u{fb01}g",
        ".guestpa\u{df}",
        ".VERCEL/project.json",
    ] {
        assert!(is_secret_path(Path::new(path)), "{path}");
    }
    for path in [".GIT/HEAD", "src/Env.ts", "Config/app.json", "Monkey.ts"] {
        assert!(!is_secret_path(Path::new(path)), "{path}");
    }
}

#[test]
fn names_are_read_back_as_their_directories_list_them() {
    let fx = fixture();
    let root = &fx.project;
    assert_eq!(
        spelled(root, &root.join(".git/config")),
        Some(PathBuf::from(".git/config"))
    );
    // As Linux's `realpath` leaves a path on a file system that folds case.
    // Elsewhere there is nothing there.
    let asked = root.join(".GIT/CONFIG");
    let expected = asked
        .symlink_metadata()
        .is_ok()
        .then(|| PathBuf::from(".git/config"));
    assert_eq!(spelled(root, &asked), expected);
    assert_eq!(on_disk(root, Path::new(".GIT/CONFIG")), expected);
    assert_eq!(spelled(root, &fx.home.join("elsewhere")), None);
}

#[tokio::test]
async fn list_hides_secrets_and_respects_depth() {
    let fx = fixture();
    // Hidden in any letter case, as reads of it are refused.
    std::fs::create_dir_all(fx.project.join("config")).unwrap();
    std::fs::write(fx.project.join("config/Credentials.json"), "{}").unwrap();
    let ToolOutput::List {
        entries,
        hidden,
        truncated,
    } = exec(
        &fx,
        Target::List {
            path: ".".into(),
            depth: 2,
        },
    )
    .await
    .unwrap()
    else {
        panic!()
    };
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(!truncated);
    assert!(paths.contains(&"src/main.ts"), "{paths:?}");
    assert!(paths.contains(&"src/deep"), "{paths:?}");
    assert!(!paths.contains(&"src/deep/a"), "depth 2: {paths:?}");
    assert!(paths.contains(&".git/HEAD"), "{paths:?}");
    for secret in [
        ".env",
        "certs/dev.pem",
        ".git/config",
        "config/Credentials.json",
    ] {
        assert!(!paths.contains(&secret), "{secret} listed: {paths:?}");
    }
    assert_eq!(hidden, 4);
    // Directory symlinks are listed but not entered.
    assert!(paths.contains(&"linked"));
    assert!(!paths.iter().any(|p| p.starts_with("linked/")), "{paths:?}");
}

#[tokio::test]
async fn list_skips_descending_into_git_plumbing_and_build_dirs() {
    let fx = fixture();
    let root = fx.ctx().project_root;
    std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::write(root.join(".git/hooks/pre-commit.sample"), b"#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(root.join(".git/objects/00")).unwrap();
    std::fs::write(root.join(".git/objects/00/abc"), b"").unwrap();
    std::fs::create_dir_all(root.join("target/debug")).unwrap();
    std::fs::write(root.join("target/debug/bin"), b"").unwrap();
    std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    std::fs::write(root.join("node_modules/pkg/index.js"), b"").unwrap();

    let ToolOutput::List { entries, .. } = exec(
        &fx,
        Target::List {
            path: ".".into(),
            depth: 3,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&".git/HEAD"), "{paths:?}");
    assert!(paths.contains(&".git/hooks"), "{paths:?}");
    assert!(paths.contains(&"target"), "{paths:?}");
    assert!(paths.contains(&"node_modules"), "{paths:?}");
    assert!(
        !paths.contains(&".git/hooks/pre-commit.sample"),
        "{paths:?}"
    );
    assert!(!paths.contains(&".git/objects/00"), "{paths:?}");
    assert!(!paths.contains(&"target/debug"), "{paths:?}");
    assert!(!paths.contains(&"node_modules/pkg"), "{paths:?}");
}

#[tokio::test]
async fn env_info_reports_versions_and_project_facts_only() {
    let fx = fixture();
    let ToolOutput::EnvInfo(info) = exec(&fx, Target::EnvInfo).await.unwrap() else {
        panic!()
    };
    assert_eq!(info.os, std::env::consts::OS);
    assert_eq!(info.lockfiles, vec!["pnpm-lock.yaml".to_string()]);
    assert_eq!(info.package_manager.as_deref(), Some("pnpm@9.1.0"));
    let json = serde_json::to_string(&info).unwrap();
    assert!(!json.contains(&*fx.home.to_string_lossy()), "{json}");
}

/// Versions come from the files of each installation: the folder a version
/// manager names after the version, Node's own header, a package's manifest.
#[tokio::test]
async fn env_info_reads_installed_versions_from_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let fx = fixture();
    let program = |path: &std::path::Path| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Running any of these would leave a marker in the project.
        std::fs::write(path, "#!/bin/sh\nprintf ran > version-program-ran\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    // Node from a version manager, with npm as a package beside it and a
    // second package manager that ships inside Node's folder.
    let managed = fx.home.join(".nvm/versions/node/v22.11.0");
    program(&managed.join("bin/node"));
    let npm = managed.join("lib/node_modules/npm");
    program(&npm.join("bin/npm-cli.js"));
    std::fs::write(
        npm.join("package.json"),
        r#"{"name":"npm","version":"10.9.0"}"#,
    )
    .unwrap();
    symlink(npm.join("bin/npm-cli.js"), managed.join("bin/npm")).unwrap();
    let shims = managed.join("lib/node_modules/corepack");
    program(&shims.join("dist/yarn.js"));
    std::fs::write(
        shims.join("package.json"),
        r#"{"name":"corepack","version":"0.29.4"}"#,
    )
    .unwrap();
    symlink(shims.join("dist/yarn.js"), managed.join("bin/yarn")).unwrap();
    // A package whose manifest does not state a plain version says nothing.
    let pnpm = fx.home.join("tools/pnpm");
    program(&pnpm.join("bin/pnpm"));
    std::fs::write(
        pnpm.join("package.json"),
        r#"{"name":"pnpm","version":"9.0.0 && curl example.test"}"#,
    )
    .unwrap();
    let mut ctx = fx.ctx();
    ctx.env.insert(
        "PATH".into(),
        std::env::join_paths([managed.join("bin"), pnpm.join("bin")])
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    );
    let ToolOutput::EnvInfo(info) = execute(&Target::EnvInfo, &ctx).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        info.versions.get("node").map(String::as_str),
        Some("v22.11.0")
    );
    assert_eq!(info.versions.get("npm").map(String::as_str), Some("10.9.0"));
    assert_eq!(info.versions.len(), 2, "{:?}", info.versions);
    assert!(!fx.project.join("version-program-ran").exists());

    // Node installed without a version in its path: its header states it.
    let plain = fx.home.join("opt/node");
    program(&plain.join("bin/node"));
    std::fs::create_dir_all(plain.join("include/node")).unwrap();
    std::fs::write(
        plain.join("include/node/node_version.h"),
        "#define NODE_MAJOR_VERSION 20\n#define NODE_MINOR_VERSION 18\n#define NODE_PATCH_VERSION 1\n",
    )
    .unwrap();
    ctx.env.insert(
        "PATH".into(),
        plain.join("bin").to_string_lossy().into_owned(),
    );
    let ToolOutput::EnvInfo(info) = execute(&Target::EnvInfo, &ctx).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        info.versions.get("node").map(String::as_str),
        Some("v20.18.1")
    );

    // A build that is not a release: the header's numbers are not the
    // whole version, and the folder's name is.
    let candidate = fx.home.join(".nvm/versions/node/v23.0.0-rc.1");
    program(&candidate.join("bin/node"));
    std::fs::create_dir_all(candidate.join("include/node")).unwrap();
    std::fs::write(
        candidate.join("include/node/node_version.h"),
        "#define NODE_MAJOR_VERSION 23\n#define NODE_MINOR_VERSION 0\n#define NODE_PATCH_VERSION 0\n#define NODE_VERSION_IS_RELEASE 0\n",
    )
    .unwrap();
    // A version file that leads into the project is not read: there it is
    // the folder's name that states the version.
    let linked = fx.home.join("tools/yarn");
    program(&linked.join("bin/yarn"));
    std::fs::write(
        fx.project.join("private.json"),
        r#"{"name":"yarn","version":"9.9.9"}"#,
    )
    .unwrap();
    symlink(fx.project.join("private.json"), linked.join("package.json")).unwrap();
    // A file of that name that cannot be run is not the command.
    let not_run = fx.home.join("notes");
    std::fs::create_dir_all(&not_run).unwrap();
    std::fs::write(not_run.join("node"), "notes about node\n").unwrap();
    ctx.env.insert(
        "PATH".into(),
        std::env::join_paths([not_run, candidate.join("bin"), linked.join("bin")])
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    );
    let ToolOutput::EnvInfo(info) = execute(&Target::EnvInfo, &ctx).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        info.versions.get("node").map(String::as_str),
        Some("v23.0.0-rc.1")
    );
    assert_eq!(info.versions.get("yarn"), None);
    assert!(!fx.project.join("version-program-ran").exists());
}

#[tokio::test]
async fn env_info_never_executes_path_programs() {
    use std::os::unix::fs::PermissionsExt;
    let fx = fixture();
    let bin = fx.project.join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in [
        "node", "npm", "pnpm", "yarn", "bun", "deno", "rustc", "cargo", "python3", "go",
    ] {
        let file = bin.join(name);
        std::fs::write(
            &file,
            "#!/bin/sh\nprintf executed > metadata-executed\nprintf v1\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut ctx = fx.ctx();
    ctx.env
        .insert("PATH".into(), bin.to_string_lossy().into_owned());
    let ToolOutput::EnvInfo(info) = execute(&Target::EnvInfo, &ctx).await.unwrap() else {
        panic!()
    };
    assert!(info.versions.is_empty());
    assert!(!fx.project.join("metadata-executed").exists());
    assert_eq!(info.package_manager.as_deref(), Some("pnpm@9.1.0"));
}

/// The sharer's own values leave no file, in any form, and provider
/// formats only Betterleaks knows are caught too.
#[tokio::test]
async fn reads_leave_out_the_sharers_values_and_provider_tokens() {
    let fx = fixture();
    std::fs::write(fx.project.join(".env"), "API_TOKEN=Zq8vL2mN4pR7sT1wXy\n").unwrap();
    let value = "Zq8vL2mN4pR7sT1wXy";
    let encoded = data_encoding::BASE64.encode(format!("token={value}").as_bytes());
    let gitlab = concat!("glpat", "-", "Xk3Lm9Pq2Rs8Tv5Wy1Za");
    std::fs::write(
        fx.project.join("app.json"),
        format!("{{\"token\": \"{value}\", \"b64\": \"{encoded}\", \"gitlab\": \"{gitlab}\"}}"),
    )
    .unwrap();
    // A long file: the value just inside what is sent, and again after it.
    let long = format!(
        "{}{value}{}{value}",
        "x".repeat(guestpass_tools::MAX_READ_CHARS - 30),
        "y".repeat(40_000)
    );
    std::fs::write(fx.project.join("long.txt"), long).unwrap();
    let ctx = RunContext {
        host_grant: None,
        secrets: std::sync::Arc::new(
            guestpass_tools::secrets::SecretValues::load(
                &fx.project,
                &fx.home,
                Vec::new(),
                Vec::new(),
            )
            .values,
        ),
        ..fx.ctx()
    };
    let read = |rel: &str| Target::Read {
        path: rel.into(),
        max_bytes: 1 << 20,
        file_id: fx.id(rel),
    };
    match execute(&read("app.json"), &ctx).await.unwrap() {
        ToolOutput::Read {
            text: Some(text),
            redactions,
            ..
        } => {
            for secret in [value, encoded.as_str(), gitlab] {
                assert!(!text.contains(secret), "{secret} sent: {text}");
            }
            assert_eq!(redactions, 3, "{text}");
        }
        other => panic!("{other:?}"),
    }
    match execute(&read("long.txt"), &ctx).await.unwrap() {
        ToolOutput::Read {
            text: Some(text),
            truncated: true,
            ..
        } => assert!(
            !text.contains("Zq8vL2m"),
            "a value cut at the edge was sent"
        ),
        other => panic!("{other:?}"),
    }
}

/// The sharer's never-share list: listings leave covered names out, and
/// reading or listing a covered path, by any spelling or link, is refused.
#[tokio::test]
async fn the_never_share_list_is_left_out_and_refused() {
    let fx = fixture();
    let ctx = RunContext {
        never: Some(std::sync::Arc::new(
            guestpass_sandbox::NeverShare::parse("/src/deep/\nmain.ts\n", "never-share".into())
                .unwrap(),
        )),
        ..fx.ctx()
    };
    symlink(fx.project.join("src/deep"), fx.project.join("d")).unwrap();
    let ToolOutput::List {
        entries, hidden, ..
    } = execute(
        &Target::List {
            path: "src".into(),
            depth: 3,
        },
        &ctx,
    )
    .await
    .unwrap()
    else {
        panic!()
    };
    let names: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(names.is_empty(), "{names:?}");
    assert_eq!(hidden, 2);
    for target in [
        fx.read("src/main.ts", 100),
        fx.read("src/deep/a/b/c.ts", 100),
        fx.read("d/a/b/c.ts", 100),
        Target::List {
            path: "d".into(),
            depth: 1,
        },
    ] {
        let err = execute(&target, &ctx).await.unwrap_err();
        assert!(
            matches!(err, ToolError::NeverShared(_)),
            "{target:?}: {err}"
        );
    }
    // Another spelling, where the file system opens it.
    let other_case = Target::Stat {
        path: "SRC/Main.ts".into(),
    };
    match (
        fx.project.join("SRC/Main.ts").exists(),
        execute(&other_case, &ctx).await,
    ) {
        (true, Err(ToolError::NeverShared(_))) | (false, Err(ToolError::NotFound(_))) => {}
        (exists, other) => panic!("exists: {exists}: {other:?}"),
    }
    assert!(execute(&fx.read("package.json", 100), &ctx).await.is_ok());
}

/// One part of a file, as a sharing session reads it.
fn part(
    fx: &Fixture,
    target: &Target,
    offset: i64,
) -> (String, bool, u32, guestpass_tools::ReadPart) {
    match guestpass_tools::read_part(target, &fx.ctx(), offset)
        .unwrap()
        .unwrap()
    {
        (
            ToolOutput::Read {
                text: Some(text),
                truncated,
                redactions,
                ..
            },
            part,
        ) => (text, truncated, redactions, part),
        other => panic!("{other:?}"),
    }
}

/// Every part of a file, each read from where the one before it ended.
fn parts(fx: &Fixture, target: &Target) -> Vec<String> {
    let mut all = Vec::new();
    let mut offset = 0;
    loop {
        let (text, truncated, _, at) = part(fx, target, offset);
        assert!(text.chars().count() <= guestpass_tools::MAX_READ_CHARS);
        assert_eq!(truncated, at.next_offset.is_some());
        all.push(text);
        match at.next_offset {
            Some(next) => offset = i64::try_from(next).unwrap(),
            None => return all,
        }
    }
}

#[test]
fn a_long_file_is_read_in_parts_that_join_to_the_whole() {
    let fx = fixture();
    let log: String = (1..=3000)
        .map(|n| format!("line {n:05} of the build log, with what it did\n"))
        .collect();
    std::fs::write(fx.project.join("build.log"), &log).unwrap();
    let target = fx.read("build.log", guestpass_tools::MAX_FILE_BYTES);

    let read = parts(&fx, &target);
    assert!(read.len() > 3, "{}", read.len());
    assert_eq!(read.concat(), log);
    // A part that is not the last ends with a whole line.
    assert!(read[..read.len() - 1].iter().all(|p| p.ends_with('\n')));

    // Each part says where it lies in the whole.
    let (first, _, _, at) = part(&fx, &target, 0);
    assert_eq!((at.offset, at.line, at.lines), (0, 1, 3000));
    assert_eq!(at.chars, u64::try_from(log.len()).unwrap());
    let next = at.next_offset.unwrap();
    assert_eq!(next, u64::try_from(first.len()).unwrap());
    let (_, _, _, second) = part(&fx, &target, i64::try_from(next).unwrap());
    assert_eq!(
        second.line,
        1 + u64::try_from(first.lines().count()).unwrap()
    );

    // Counted from the end, a part starts with a whole line and reaches
    // the end of the file.
    let (tail, truncated, _, at) = part(&fx, &target, -500);
    assert!(log.ends_with(&tail) && tail.starts_with("line "), "{tail}");
    assert!(tail.len() <= 500 && !truncated && at.next_offset.is_none());
    assert_eq!(at.line, 3001 - u64::try_from(tail.lines().count()).unwrap());
    // Further back than the file is long is its start; past its end is
    // nothing.
    assert_eq!(part(&fx, &target, -10_000_000).0, first);
    let (nothing, truncated, _, at) = part(&fx, &target, 10_000_000);
    assert!(nothing.is_empty() && !truncated && at.next_offset.is_none());
}

#[test]
fn a_secret_is_never_split_between_two_parts() {
    let fx = fixture();
    // One line, with a token across where the first part would end.
    let token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
    let text = format!(
        "{} {token} {}",
        "x".repeat(guestpass_tools::MAX_READ_CHARS - 12),
        "y".repeat(50_000)
    );
    std::fs::write(fx.project.join("one-line.txt"), &text).unwrap();
    let target = fx.read("one-line.txt", guestpass_tools::MAX_FILE_BYTES);
    let read = parts(&fx, &target);
    assert!(read.len() >= 2);
    for piece in ["ghp_", "aBcDeFgH", "XyZ0123456789"] {
        assert!(read.iter().all(|p| !p.contains(piece)), "{piece} was sent");
    }
    // The redaction is counted in the part that shows it, once, and the
    // cut does not fall inside its mark.
    let counts: Vec<u32> = {
        let mut counts = Vec::new();
        let mut offset = 0;
        loop {
            let (text, _, redactions, at) = part(&fx, &target, offset);
            assert!(redactions <= u32::try_from(text.matches("[redacted]").count()).unwrap());
            counts.push(redactions);
            match at.next_offset {
                Some(next) => offset = i64::try_from(next).unwrap(),
                None => break counts,
            }
        }
    };
    assert_eq!(counts.iter().sum::<u32>(), 1, "{counts:?}");
    assert_eq!(read.concat().matches("[redacted]").count(), 1);
    // A mark that would lie across the end of a part starts the next one.
    let across = format!(
        "{} {token} {}",
        "x".repeat(guestpass_tools::MAX_READ_CHARS - 5),
        "y".repeat(1000)
    );
    std::fs::write(fx.project.join("across.txt"), &across).unwrap();
    let target_across = fx.read("across.txt", guestpass_tools::MAX_FILE_BYTES);
    let (first, _, in_first, at) = part(&fx, &target_across, 0);
    assert!(
        first.ends_with("x ") && !first.contains("[red"),
        "{}",
        &first[first.len() - 20..]
    );
    let (second, _, in_second, _) = part(
        &fx,
        &target_across,
        i64::try_from(at.next_offset.unwrap()).unwrap(),
    );
    assert!(second.starts_with("[redacted] y"), "{}", &second[..20]);
    assert_eq!((in_first, in_second), (0, 1));
    // A part without a redaction says none, though the file has one.
    assert_eq!(part(&fx, &target, -100).2, 0);
    // A handwritten mark directly before a real secret, after a name a
    // rule looks for: one mark is shown, and it counts.
    std::fs::write(
        fx.project.join("glued.txt"),
        format!("api_token=[redacted]{token} end\n"),
    )
    .unwrap();
    let (glued, _, counted, _) = part(&fx, &fx.read("glued.txt", 4096), 0);
    assert_eq!((glued.as_str(), counted), ("api_token=[redacted] end\n", 1));
    // A file that only holds the mark as text has nothing redacted.
    std::fs::write(
        fx.project.join("notes.txt"),
        "the token was [redacted] by hand\n",
    )
    .unwrap();
    assert_eq!(part(&fx, &fx.read("notes.txt", 4096), 0).2, 0);
    // A line longer than one part is cut where the part ends, and nothing
    // of it is lost.
    let whole = read.concat();
    assert!(whole.starts_with("xxxx") && whole.ends_with("yyyy"));
    assert_eq!(
        parts(&fx, &fx.read("minified.js", 1 << 20)).concat().len(),
        80_000
    );
}

#[test]
fn a_part_keeps_to_what_the_item_allows() {
    let fx = fixture();
    // A file larger than the item allows, as one that has grown since it
    // was offered, is refused whole: not read as far as the limit, where
    // a secret cut short would pass for text.
    std::fs::write(
        fx.project.join("grown.log"),
        format!(
            "{}-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n",
            "line\n".repeat(20)
        ),
    )
    .unwrap();
    for offset in [0, 90, -40] {
        assert!(matches!(
            guestpass_tools::read_part(&fx.read("grown.log", 120), &fx.ctx(), offset),
            Some(Err(ToolError::TooLarge(_)))
        ));
    }
    // At its limit exactly, it is read.
    let (text, truncated, _, at) = part(&fx, &fx.read("big.log", 1000), 0);
    assert_eq!((text.len(), at.chars, at.next_offset), (1000, 1000, None));
    assert!(!truncated);
    // A binary file is described, not sent, in parts as whole.
    match guestpass_tools::read_part(&fx.read("logo.png", 4096), &fx.ctx(), 0)
        .unwrap()
        .unwrap()
    {
        (
            ToolOutput::Read {
                text: None,
                size: 7,
                ..
            },
            at,
        ) => assert_eq!(at.chars, 0),
        other => panic!("{other:?}"),
    }
    // A secret file is refused as for any read, and only a read has parts.
    assert!(matches!(
        guestpass_tools::read_part(
            &Target::Read {
                path: ".env".into(),
                max_bytes: 100,
                file_id: fx.id(".env"),
            },
            &fx.ctx(),
            0
        ),
        Some(Err(ToolError::Secret(_)))
    ));
    assert!(guestpass_tools::read_part(&Target::EnvInfo, &fx.ctx(), 0).is_none());
}

#[test]
fn a_file_read_in_parts_is_warned_about_as_a_whole() {
    let fx = fixture();
    // A token further in than one read returns.
    let text = format!(
        "{}\ntoken=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\n",
        "an ordinary line\n".repeat(3000)
    );
    std::fs::write(fx.project.join("deep.log"), text).unwrap();
    let target = fx.read("deep.log", guestpass_tools::MAX_FILE_BYTES);
    // Where only the start is ever sent, there is nothing to warn of.
    assert_eq!(guestpass_tools::secret_risk(&fx.ctx(), &target), None);
    // Where any part can be asked for, the warning covers all of it.
    let why = guestpass_tools::secret_risk_whole(&fx.ctx(), &target).unwrap();
    assert!(why.contains("1 string that looks like a key"), "{why}");
    assert_eq!(
        guestpass_tools::secret_risk_whole(&fx.ctx(), &fx.read("src/main.ts", 4096)),
        None
    );
}

#[test]
fn a_part_counts_redactions_made_not_marks_the_file_already_held() {
    let fx = fixture();
    std::fs::write(fx.project.join(".env"), "API_TOKEN=Zq8vL2mN4pR7sT1wXy\n").unwrap();
    let ctx = RunContext {
        host_grant: None,
        secrets: std::sync::Arc::new(
            guestpass_tools::secrets::SecretValues::load(
                &fx.project,
                &fx.home,
                Vec::new(),
                Vec::new(),
            )
            .values,
        ),
        ..fx.ctx()
    };
    // The mark written by hand in the first part, a pattern's secret in a
    // later one, and one of the sharer's own values in the last.
    let filler = "an ordinary line of the log\n".repeat(1500);
    let text = format!(
        "reviewed: the key was [redacted] by hand\n{filler}token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789 seen\n{filler}value Zq8vL2mN4pR7sT1wXy at the end\n"
    );
    std::fs::write(fx.project.join("mixed.log"), &text).unwrap();
    let target = fx.read("mixed.log", guestpass_tools::MAX_FILE_BYTES);
    let mut seen = Vec::new();
    let mut offset = 0;
    loop {
        let (out, at) = guestpass_tools::read_part(&target, &ctx, offset)
            .unwrap()
            .unwrap();
        let ToolOutput::Read {
            text: Some(part),
            redactions,
            ..
        } = out
        else {
            panic!("not text")
        };
        seen.push((part.matches("[redacted]").count(), redactions));
        match at.next_offset {
            Some(next) => offset = i64::try_from(next).unwrap(),
            None => break,
        }
    }
    assert!(seen.len() >= 3, "{seen:?}");
    // The first part shows a mark and counts none; three marks in all,
    // two redactions.
    assert_eq!(seen[0], (1, 0), "{seen:?}");
    assert_eq!(seen.iter().map(|s| s.0).sum::<usize>(), 3, "{seen:?}");
    assert_eq!(seen.iter().map(|s| s.1).sum::<u32>(), 2, "{seen:?}");
    assert_eq!(seen.last().unwrap().1, 1, "{seen:?}");
}

#[tokio::test]
async fn multicall_symlink_preserves_argv0_inside_sandbox() {
    let fx = fixture();
    let bin = fx.home.join(".cargo/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let alias = bin.join("cargo-alias");
    std::os::unix::fs::symlink("/bin/sh", &alias).unwrap();

    let mut ctx = fx.ctx();
    ctx.env
        .insert("PATH".into(), bin.to_string_lossy().into_owned());
    let target = guestpass_tools::pin_run(
        vec![
            "cargo-alias".into(),
            "-c".into(),
            "printf '%s' \"$0\"".into(),
        ],
        &fx.project,
        ctx.env.get("PATH"),
        10,
        guestpass_manifest::Network::Offline,
        Default::default(),
    )
    .unwrap();
    let ToolOutput::Run {
        exit_code, stdout, ..
    } = execute(&target, &ctx).await.unwrap()
    else {
        panic!("not run")
    };
    assert_eq!(exit_code, Some(0));
    assert!(
        stdout.ends_with("/cargo-alias"),
        "expected argv[0] to keep symlink name cargo-alias, got: {stdout:?}"
    );
}

#[test]
fn renamed_explicit_secret_sources_remain_unshareable() {
    use guestpass_tools::host_grant::{HostGrant, SecretSource};
    let fx = fixture();
    let source = fx.project.join("private-password");
    std::fs::write(&source, "fixture-value").unwrap();
    let captured =
        SecretSource::capture(source.clone(), std::fs::File::open(&source).unwrap()).unwrap();
    let mut ctx = fx.ctx();
    ctx.host_grant = Some(std::sync::Arc::new(HostGrant::new(
        Target::EnvInfo,
        Vec::new(),
        vec![captured],
        Default::default(),
    )));
    std::fs::rename(&source, fx.project.join("password-backup")).unwrap();
    std::fs::write(&source, "replacement").unwrap();
    assert!(guestpass_tools::offered(&ctx, "private-password").is_err());
    assert!(guestpass_tools::offered(&ctx, "password-backup").is_err());
}

#[tokio::test]
async fn env_info_does_not_extract_fragments_of_explicit_secret_sources() {
    use guestpass_tools::host_grant::{HostGrant, SecretSource};
    let fx = fixture();
    let source = fx.project.join("package.json");
    std::fs::write(&source, r#"{"packageManager":"OpaqueToken"}"#).unwrap();
    let captured =
        SecretSource::capture(source.clone(), std::fs::File::open(&source).unwrap()).unwrap();
    let mut ctx = fx.ctx();
    ctx.host_grant = Some(std::sync::Arc::new(HostGrant::new(
        Target::EnvInfo,
        Vec::new(),
        vec![captured],
        Default::default(),
    )));
    for renamed in [false, true] {
        if renamed {
            std::fs::rename(&source, fx.home.join("private-backup")).unwrap();
            std::fs::write(&source, r#"{"packageManager":"OpaqueToken"}"#).unwrap();
        }
        let ToolOutput::EnvInfo(info) = execute(&Target::EnvInfo, &ctx).await.unwrap() else {
            panic!()
        };
        assert_eq!(info.os, std::env::consts::OS);
        assert!(info.package_manager.is_none());
        assert!(info.os_version.is_none());
        assert!(info.versions.is_empty());
        assert!(info.lockfiles.is_empty());
        assert!(
            !serde_json::to_string(&info)
                .unwrap()
                .contains("OpaqueToken")
        );
    }
}
