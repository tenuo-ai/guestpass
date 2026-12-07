//! The sandbox launcher, for this crate's integration tests. The
//! `guestpass` binary provides the same entry point as `__sandbox-exec`.

fn main() -> std::process::ExitCode {
    guestpass_sandbox::launcher_main(std::env::args_os().skip(1).collect())
}
