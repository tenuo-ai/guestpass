//! Standalone launcher. The `guestpass` CLI embeds the same entry point as
//! a hidden subcommand.

fn main() -> std::process::ExitCode {
    guestpass_sandbox::launcher_main(std::env::args_os().skip(1).collect())
}
