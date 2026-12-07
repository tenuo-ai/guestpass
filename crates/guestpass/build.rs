use std::path::PathBuf;
use std::process::Command;

fn git_path(arg: &str) -> Option<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--git-path", arg])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let path = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

fn register_git_rerun_deps() {
    let Some(head_path) = git_path("HEAD") else {
        return;
    };
    if head_path.exists() {
        println!("cargo:rerun-if-changed={}", head_path.display());
    }
    if let Ok(head_contents) = std::fs::read_to_string(&head_path)
        && let Some(ref_name) = head_contents.trim().strip_prefix("ref:")
    {
        let ref_name = ref_name.trim();
        if let Some(ref_path) = git_path(ref_name)
            && ref_path.exists()
        {
            println!("cargo:rerun-if-changed={}", ref_path.display());
        }
        if let Some(packed) = git_path("packed-refs")
            && packed.exists()
        {
            println!("cargo:rerun-if-changed={}", packed.display());
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=GUESTPASS_GIT_COMMIT");
    register_git_rerun_deps();

    let commit = std::env::var("GUESTPASS_GIT_COMMIT")
        .ok()
        .or_else(|| std::env::var("GITHUB_SHA").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=12", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .map(|s| s.chars().take(12).collect::<String>())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=GUESTPASS_GIT_COMMIT={commit}");
}
