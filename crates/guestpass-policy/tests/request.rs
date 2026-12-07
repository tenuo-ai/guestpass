//! Requests for single items during a session (spec §8.4).
#![allow(clippy::unwrap_used)]

use guestpass_manifest::Target;
use guestpass_policy::{Policy, Requested, match_request};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

fn project() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("app");
    let write = |rel: &str, body: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    write("package.json", r#"{"scripts":{"test":"jest"}}"#);
    write("package-lock.json", "{}");
    write("src/db.mjs", "export const x = 1;\n");
    write("src/keys.pem", "secret");
    write("docs/notes.md", "notes");
    write(".env", "TOKEN=x");
    write("node_modules/.bin/vite", "#!/bin/sh\n");
    std::fs::set_permissions(
        root.join("node_modules/.bin/vite"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(dir.path().join("outside.mjs"), "x").unwrap();
    symlink(dir.path().join("outside.mjs"), root.join("src/escape.mjs")).unwrap();
    (dir, root)
}

fn policy(outside: &str) -> Policy {
    Policy::parse(&format!(
        r#"version: 1
display_name: t
workflows: [t.yml]
outside: {outside}
selectors:
  config:
    tier: grant
    files: ["package.json", "package-lock.json"]
    max_matches: 5
  sources:
    tier: ask
    files: ["src/**/*.{{mjs,ts,pem}}"]
    max_matches: 100
  debug:
    tier: ask
    command: ["node_modules/.bin/vite", "--debug", {{ one_of: ["hmr", "deps"] }}]
    timeout_s: 10
    env: {{ DEBUG_COLORS: "0" }}
  layout:
    tier: ask
    dirs: ["src"]
    depth: 2
"#
    ))
    .unwrap()
}

fn ask(outside: &str, request: Requested) -> Result<guestpass_policy::Matched, String> {
    let (_dir, root) = project();
    let path = std::env::var("PATH").ok();
    match_request(&policy(outside), &root, path.as_ref(), &request)
}

#[test]
fn an_ask_tier_file_becomes_one_exact_item() {
    let m = ask("deny", Requested::Read("src/db.mjs".into())).unwrap();
    assert_eq!(m.selector.as_deref(), Some("sources"));
    assert!(matches!(&m.target, Target::Read { path, .. } if path == "src/db.mjs"));
    assert_eq!(
        m.effect,
        "read `src/db.mjs` (20 bytes, full contents, redacted)"
    );
}

#[test]
fn a_command_must_be_one_of_the_template_lines_and_takes_its_settings() {
    let m = ask(
        "deny",
        Requested::Run(vec![
            "node_modules/.bin/vite".into(),
            "--debug".into(),
            "hmr".into(),
        ]),
    )
    .unwrap();
    assert_eq!(m.selector.as_deref(), Some("debug"));
    let Target::Run { timeout_s, env, .. } = &m.target else {
        panic!("not a run");
    };
    assert_eq!(*timeout_s, 10);
    assert_eq!(env.get("DEBUG_COLORS").map(String::as_str), Some("0"));
    let err = ask(
        "deny",
        Requested::Run(vec![
            "node_modules/.bin/vite".into(),
            "--debug".into(),
            "all".into(),
        ]),
    )
    .unwrap_err();
    assert!(err.contains("outside the published policy"), "{err}");
}

#[test]
fn the_ceiling_wins_over_the_policy_and_over_outside_ask() {
    for (request, why) in [
        (Requested::Read(".env".into()), "never shared"),
        (Requested::Read("src/keys.pem".into()), "never shared"),
        (Requested::Read("src/escape.mjs".into()), "never shared"),
        (Requested::Read("../outside.mjs".into()), "not a plain path"),
        (Requested::Read("/etc/passwd".into()), "not a plain path"),
        (Requested::Read("src/missing.mjs".into()), "no file"),
        (Requested::Run(vec!["npx".into(), "vite".into()]), "not npx"),
        (
            Requested::Run(vec!["npm".into(), "install".into()]),
            "only `run`",
        ),
        (
            Requested::Run(vec!["npm".into(), "run".into(), "build".into()]),
            "no `build` script",
        ),
        (
            Requested::Run(vec!["pnpm".into(), "why".into(), "vite".into()]),
            "uses npm",
        ),
    ] {
        let err = ask("ask", request.clone()).unwrap_err();
        assert!(err.contains(why), "{request:?}: {err}");
    }
}

#[test]
fn outside_the_policy_is_refused_or_asked_as_the_policy_says() {
    let request = Requested::Read("docs/notes.md".into());
    let err = ask("deny", request.clone()).unwrap_err();
    assert!(err.contains("outside the published policy"), "{err}");
    let m = ask("ask", request).unwrap();
    assert_eq!(m.selector, None);
}

#[test]
fn grant_tier_items_match_for_the_share_to_sort_out() {
    // Only the share knows whether the sharer kept the item, removed it,
    // or it is new since (dev.rs `PolicyStepUps`).
    for outside in ["deny", "ask"] {
        let m = ask(outside, Requested::Read("package-lock.json".into())).unwrap();
        assert_eq!(m.selector.as_deref(), Some("config"), "{outside}");
    }
}

#[test]
fn the_ceiling_reads_names_as_the_disk_spells_them() {
    let (dir, root) = project();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/config"), "[core]").unwrap();
    std::fs::create_dir_all(root.join(".vercel")).unwrap();
    symlink(root.join(".vercel"), root.join("deploy")).unwrap();
    std::fs::create_dir_all(dir.path().join("elsewhere")).unwrap();
    std::fs::write(dir.path().join("elsewhere/x"), "x").unwrap();
    symlink(dir.path().join("elsewhere"), root.join("linked")).unwrap();
    let policy = policy("ask");
    let request = |r: Requested| match_request(&policy, &root, None, &r);
    // A symlink into a secret directory, or out of the project.
    for r in [
        Requested::List {
            path: "deploy".into(),
            depth: 1,
        },
        Requested::Stat("linked/x".into()),
    ] {
        let err = request(r.clone()).unwrap_err();
        assert!(err.contains("never shared"), "{r:?}: {err}");
    }
    // Other spellings of a secret, whether or not the file system folds
    // them onto it: macOS does, and so does Linux on a bind mount from it,
    // WSL's /mnt/c or ext4 casefold, where `realpath` keeps them as asked.
    for r in [
        Requested::Read(".ENV".into()),
        Requested::Stat(".ENV".into()),
        Requested::Read(".GIT/config".into()),
        Requested::Stat(".GIT/config".into()),
        Requested::Stat(".git/CONFIG".into()),
        Requested::Read("SECRETS.TOML".into()),
        Requested::Read("\u{17f}ecrets.toml".into()),
        Requested::Read("src/KEYS.PEM".into()),
        Requested::List {
            path: ".VERCEL".into(),
            depth: 1,
        },
        Requested::List {
            path: ".VERCEL/sub".into(),
            depth: 1,
        },
    ] {
        let err = request(r.clone()).unwrap_err();
        assert!(err.contains("never shared"), "{r:?}: {err}");
    }
    // And an item is named as on disk.
    if root.join("PACKAGE.JSON").exists() {
        let m = request(Requested::Stat("PACKAGE.JSON".into())).unwrap();
        assert_eq!(
            m.target,
            Target::Stat {
                path: "package.json".into()
            }
        );
        assert_eq!(m.selector.as_deref(), Some("config"));
        let m = request(Requested::List {
            path: "SRC".into(),
            depth: 1,
        })
        .unwrap();
        assert_eq!(
            m.target,
            Target::List {
                path: "src".into(),
                depth: 1
            }
        );
        assert_eq!(m.selector.as_deref(), Some("layout"));
    }
}

#[test]
fn an_item_both_tiers_describe_matches_as_asked() {
    let policy = Policy::parse(
        r#"version: 1
display_name: t
workflows: [t.yml]
selectors:
  config:
    tier: grant
    files: ["package.json"]
    max_matches: 5
  root:
    tier: ask
    files: ["*.json"]
    max_matches: 100
"#,
    )
    .unwrap();
    let (_dir, root) = project();
    let request = |p: &str| match_request(&policy, &root, None, &Requested::Read(p.into()));
    // So a kept item gets its number and a replaced one can be approved
    // again; the share refuses the ones the sharer removed.
    for path in ["package.json", "package-lock.json"] {
        let m = request(path).unwrap();
        assert_eq!(m.selector.as_deref(), Some("root"), "{path}");
    }
}

#[test]
fn directory_listings_respect_the_selector_depth() {
    assert!(
        ask(
            "deny",
            Requested::List {
                path: "src".into(),
                depth: 2
            }
        )
        .is_ok()
    );
    let err = ask(
        "deny",
        Requested::List {
            path: "src".into(),
            depth: 3,
        },
    )
    .unwrap_err();
    assert!(err.contains("outside the published policy"), "{err}");
}
