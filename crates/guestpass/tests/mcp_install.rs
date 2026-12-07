//! Configuration writes require the operator to stop external config writers.
#![allow(clippy::unwrap_used)]

#[test]
fn installation_requires_stopped_clients_before_other_side_effects() {
    for subcommand in ["join", "standby"] {
        for target in ["--claude", "--cursor", "--mcp-json"] {
            let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_guestpass"));
            command.arg(subcommand);
            if subcommand == "join" {
                command.arg("482-913");
            } else {
                command.args(["--name", "agent", "--identity", "/nonexistent/agent.key"]);
            }
            let output = command.arg(target).output().unwrap();
            assert!(!output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("--clients-stopped"),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
