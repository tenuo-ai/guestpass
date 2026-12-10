//! Where AppArmor keeps user namespaces from programs that have no
//! profile, as Ubuntu does from 23.10, guestpass cannot build the sandbox
//! a shared command runs in. A profile for this one program lifts that
//! for it alone. An administrator installs it: guestpass only prints it.
use anyhow::{Result, ensure};
use std::path::Path;

const RESTRICTION: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Whether this machine keeps user namespaces from programs without a
/// profile of their own.
pub(super) fn restricted() -> bool {
    std::fs::read_to_string(RESTRICTION).is_ok_and(|value| value.trim() == "1")
}

/// The profile for the guestpass at `exe`. It may create user namespaces
/// and is otherwise as free as a program without a profile.
pub(super) fn profile(exe: &Path) -> Result<String> {
    // A profile names its program by a pattern: only a path that reads as
    // itself is written into one. A path that is not text is not one.
    let path = exe.to_str().unwrap_or("");
    ensure!(
        exe.is_absolute()
            && !path.is_empty()
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b)),
        "an AppArmor profile cannot name this path plainly: {}. Install guestpass where the path has only letters, digits and / . _ - + @",
        exe.display()
    );
    Ok(format!(
        "# Lets this guestpass create the user namespace its command sandbox is built in.\n\
         # Printed by `guestpass apparmor-profile` for the program at this path:\n\
         # print it again if guestpass moves.\n\
         abi <abi/4.0>,\n\
         include <tunables/global>\n\
         \n\
         profile guestpass {path} flags=(unconfined) {{\n  userns,\n\n  include if exists <local/guestpass>\n}}\n"
    ))
}

/// Whether `exe` is the copy the npm launcher runs: a fresh file in a new
/// directory each time (`guestpass-` and six characters, in the package's
/// `.run` or the temporary directory), removed when it exits. A profile
/// that named it would name nothing the next time.
pub(super) fn disposable_copy(exe: &Path, temp: &Path) -> bool {
    let Some(dir) = exe.parent() else {
        return false;
    };
    let made_for_one_run = dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("guestpass-"))
        .is_some_and(|rest| rest.len() == 6 && rest.bytes().all(|b| b.is_ascii_alphanumeric()));
    made_for_one_run
        && dir.parent().is_some_and(|base| {
            base.file_name() == Some(std::ffi::OsStr::new(".run")) || base == temp
        })
}

/// `guestpass apparmor-profile`: the profile for this program, on stdout.
pub fn run() -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let temp = std::env::temp_dir();
    ensure!(
        !disposable_copy(&exe, &temp.canonicalize().unwrap_or(temp)),
        "installed through npm, guestpass runs from a fresh copy at a new path each time, and a profile names its program by a path that stays. Put the binary of a release where it stays, and print the profile from there: \"Commands on Ubuntu\" in the sharing guide says how"
    );
    print!("{}", profile(&exe)?);
    Ok(())
}

/// What to add to the refusal of a shared command when AppArmor may be
/// the reason and has a remedy: guestpass had to do without user
/// namespaces, and this machine keeps them from programs without a
/// profile. The refusal itself stays as it is, because the setting does
/// not prove the cause. Guestpass does not ask anyone to run a command as
/// root: it says what may be in the way and where the guide is.
pub(super) fn remedy(without_namespaces: bool) -> Option<&'static str> {
    (without_namespaces && restricted()).then_some(
        ". If AppArmor is what keeps guestpass from user namespaces here \
         (kernel.apparmor_restrict_unprivileged_userns is 1), an administrator can give it a \
         profile: see \"Commands on Ubuntu\" in the sharing guide",
    )
}

/// What to say when commands cannot be shared inside a container: Docker's
/// default seccomp profile keeps guestpass from the namespaces its sandbox
/// is built from. Like [`remedy`], it names what may be in the way and the
/// guide, and leaves the refusal as it is.
pub(super) fn container_remedy(without_namespaces: bool) -> Option<&'static str> {
    (without_namespaces && in_container()).then_some(
        ". This looks like a container, whose default seccomp profile blocks the sandbox: \
         start it with --security-opt seccomp=unconfined (where the host uses AppArmor, \
         with a profile that allows mounts too). See \"Inside a Docker container\" in the \
         remote host guide",
    )
}

fn in_container() -> bool {
    use std::path::Path;
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::fs::read_to_string("/proc/1/cgroup").is_ok_and(|cgroups| {
            ["docker", "containerd", "kubepods", "libpod"]
                .iter()
                .any(|name| cgroups.contains(name))
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_names_one_program_and_allows_user_namespaces() {
        let text = profile(Path::new(
            "/usr/lib/node_modules/@tenuo/guestpass-linux-x64/bin/guestpass",
        ))
        .unwrap();
        assert!(text.contains(
            "profile guestpass /usr/lib/node_modules/@tenuo/guestpass-linux-x64/bin/guestpass flags=(unconfined) {\n  userns,\n"
        ));
        assert!(text.starts_with('#') && text.ends_with("}\n"));
    }

    #[test]
    fn a_path_that_is_not_text_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/opt/\xff/guestpass"));
        assert!(path.is_absolute());
        assert!(profile(path).is_err());
        assert!(profile(Path::new("")).is_err());
    }

    #[test]
    fn the_copy_npm_runs_is_known_by_where_it_is() {
        let temp = Path::new("/tmp");
        for (path, disposable) in [
            (
                "/usr/lib/node_modules/@tenuo/guestpass/.run/guestpass-Ab3dE5/guestpass",
                true,
            ),
            ("/tmp/guestpass-Ab3dE5/guestpass", true),
            ("/usr/local/bin/guestpass", false),
            ("/tmp/guestpass", false),
            ("/tmp/guestpass-toolong1/guestpass", false),
            ("/home/me/guestpass-Ab3dE5/guestpass", false),
            ("/opt/guestpass-linux/bin/guestpass", false),
        ] {
            assert_eq!(disposable_copy(Path::new(path), temp), disposable, "{path}");
        }
    }

    #[test]
    fn the_remedy_is_offered_only_without_namespaces() {
        assert!(remedy(false).is_none());
    }

    #[test]
    fn a_path_that_would_read_as_a_pattern_is_refused() {
        for path in [
            "relative/guestpass",
            "/opt/my tools/guestpass",
            "/opt/*/guestpass",
            "/opt/{a,b}/guestpass",
            "/opt/gp\n/guestpass",
            "/opt/\"gp\"/guestpass",
        ] {
            assert!(profile(Path::new(path)).is_err(), "{path}");
        }
    }
}
