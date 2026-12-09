//! Resolving a policy on a real directory tree (spec §8.2, §8.3).
#![allow(clippy::unwrap_used)]

use guestpass_manifest::Target;
use guestpass_policy::{Policy, resolve};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

struct Project {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn project() -> Project {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("app");
    let write = |rel: &str, body: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    write(
        "package.json",
        r#"{"name":"app","scripts":{"test":"jest","build":"vite build","e2e":"vitest"}}"#,
    );
    write("package-lock.json", "{}");
    write("vite.config.ts", "export default {}");
    write("tsconfig.json", "{}");
    write("tsconfig.node.json", "{}");
    write(".env", "TOKEN=x");
    write(".eslintrc.json", "{}");
    write("src/a.ts", "a");
    write("src/deep/b.ts", "b");
    write(".cache/c.ts", "c");
    write("node_modules/.bin/jest", "#!/bin/sh\n");
    std::fs::set_permissions(
        root.join("node_modules/.bin/jest"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    write(
        "node_modules/.pnpm/vite@5/node_modules/vite/package.json",
        "{}",
    );
    symlink(
        root.join("node_modules/.pnpm/vite@5/node_modules/vite"),
        root.join("node_modules/vite"),
    )
    .unwrap();
    // A link that leaves the project is never shared.
    std::fs::write(dir.path().join("outside.json"), "{}").unwrap();
    symlink(dir.path().join("outside.json"), root.join("escape.json")).unwrap();
    Project { _dir: dir, root }
}

fn policy(selectors: &str) -> Policy {
    Policy::parse(&format!(
        "version: 1\ndisplay_name: t\nworkflows: [t.yml]\nselectors:\n{selectors}"
    ))
    .unwrap()
}

fn paths(targets: &[Target]) -> Vec<String> {
    targets
        .iter()
        .map(|t| match t {
            Target::Read { path, .. } | Target::Stat { path } | Target::List { path, .. } => {
                path.clone()
            }
            Target::Run { argv, .. } => argv.join(" "),
            Target::Mcp { .. } => panic!("legacy policies must not create upstream tools"),
            Target::Remote { .. } => panic!("policies must not create server commands"),
            Target::SignIn { .. } => panic!("policies must not create sign-ins"),
            Target::EnvInfo => "env_info".into(),
        })
        .collect()
}

fn path_env() -> Option<String> {
    std::env::var("PATH").ok()
}

#[test]
fn files_resolve_to_exact_canonical_items_after_the_ceiling() {
    let p = project();
    let policy = policy(
        r#"  config:
    tier: grant
    files: ["package.json", "package-lock.json", "vite.config.{ts,js}", "tsconfig*.json", "*.json", ".env"]
    max_matches: 10
  sources:
    tier: grant
    files: ["**/*.ts"]
    max_matches: 10
  links:
    tier: grant
    files: ["node_modules/*"]
    access: stat
    max_matches: 10
  dotfiles:
    tier: grant
    files: [".eslintrc*"]
    max_matches: 2
"#,
    );
    let r = resolve(&policy, &p.root, path_env().as_ref()).unwrap();
    let group = |name: &str| paths(&r.groups.iter().find(|(n, _)| n == name).unwrap().1);
    assert_eq!(
        group("config"),
        [
            "package-lock.json",
            "package.json",
            "tsconfig.json",
            "tsconfig.node.json",
            "vite.config.ts"
        ]
    );
    // `**` never enters dot-directories; the pattern for vite.config.ts
    // is the one that reaches the root file.
    assert_eq!(
        group("sources"),
        ["src/a.ts", "src/deep/b.ts", "vite.config.ts"]
    );
    // `*` skips `.bin` and `.pnpm`; stat keeps the symlink itself.
    assert_eq!(group("links"), ["node_modules/vite"]);
    assert_eq!(group("dotfiles"), [".eslintrc.json"]);
    assert_eq!(r.never_shared, [".env", "escape.json"]);
}

#[test]
fn max_matches_is_an_error_not_a_truncation() {
    let p = project();
    let policy =
        policy("  sources:\n    tier: grant\n    files: [\"**/*.ts\"]\n    max_matches: 2\n");
    let err = resolve(&policy, &p.root, path_env().as_ref()).unwrap_err();
    assert!(err.to_string().contains("max_matches of 2"), "{err}");
}

#[test]
fn commands_pin_binaries_and_say_what_was_left_out() {
    let p = project();
    let policy = policy(
        r#"  tests:
    tier: grant
    command: ["node_modules/.bin/jest", "--no-watchman", { one_of: ["--ci", "--listTests"] }]
    env: { NX_DAEMON: "false" }
  scripts:
    tier: grant
    command: ["npm", "run", { one_of: ["test", "build", "lint"] }]
  missing:
    tier: grant
    command: ["node_modules/.bin/vitest", "run"]
  other-pm:
    tier: grant
    command: ["pnpm", "why", "vite"]
  layout:
    tier: grant
    dirs: [".", "packages"]
    depth: 2
  sources:
    tier: ask
    files: ["src/**"]
    max_matches: 100
"#,
    );
    let r = resolve(&policy, &p.root, path_env().as_ref()).unwrap();
    let names: Vec<&str> = r.groups.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["tests", "scripts", "layout"]);
    let tests = &r.groups[0].1;
    assert_eq!(
        paths(tests),
        [
            "node_modules/.bin/jest --no-watchman --ci",
            "node_modules/.bin/jest --no-watchman --listTests"
        ]
    );
    let Target::Run {
        env, binary_sha256, ..
    } = &tests[0]
    else {
        panic!("not a run");
    };
    assert_eq!(env.get("NX_DAEMON").map(String::as_str), Some("false"));
    assert_eq!(binary_sha256.len(), 64);
    assert_eq!(paths(&r.groups[1].1), ["npm run test", "npm run build"]);
    assert_eq!(paths(&r.groups[2].1), ["."]);
    assert_eq!(r.ask, ["sources"]);

    let notes = r.notes.join("\n");
    for expected in [
        "`npm run lint` left out: package.json has no `lint` script",
        "`node_modules/.bin/vitest run` left out",
        "`pnpm why vite` left out: this project uses npm",
        "no directory `packages`",
        // `npm run test` runs plain `jest`, which would start Watchman.
        "`npm run test`: the `test` script is `jest`; Jest will start Watchman",
    ] {
        assert!(
            notes.contains(expected),
            "missing note {expected:?} in:\n{notes}"
        );
    }
}

#[test]
fn a_policy_cannot_name_a_secret_another_way() {
    let p = project();
    std::fs::create_dir_all(p.root.join(".vercel")).unwrap();
    symlink(p.root.join(".vercel"), p.root.join("deploy")).unwrap();
    let policy = policy(
        r#"  spelled:
    tier: grant
    files: ["literal:.ENV"]
    access: stat
    max_matches: 1
  layout:
    tier: grant
    dirs: ["deploy", ".VERCEL", "src"]
"#,
    );
    let r = resolve(&policy, &p.root, path_env().as_ref()).unwrap();
    let offered: Vec<Target> = r.groups.iter().flat_map(|(_, t)| t.clone()).collect();
    assert_eq!(paths(&offered), ["src"]);
    // `.VERCEL` is refused by its name on any file system, `.ENV` where
    // the file system finds `.env` by it, and the symlink everywhere.
    for d in ["deploy", ".VERCEL"] {
        assert!(r.never_shared.contains(&d.to_string()), "{d}");
    }
}

#[test]
fn a_policy_cannot_reach_outside_the_project() {
    let p = project();
    let policy = policy(
        "  up:\n    tier: grant\n    files: [\"literal:escape.json\"]\n    max_matches: 1\n",
    );
    let r = resolve(&policy, &p.root, path_env().as_ref()).unwrap();
    assert!(r.groups.is_empty());
    assert_eq!(r.never_shared, ["escape.json"]);
    assert!(Path::new(&p.root).join("escape.json").exists());
}
