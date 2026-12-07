//! A repository's published policy, which the reporter's CLI parses before
//! it shows anything.
//!
//! Invariants: parsing is bounded (no input expands into unbounded work);
//! a policy that parses has selectors of exactly one kind each, command
//! templates within the line limit whose every line passes the command
//! rules, and file patterns that parse.
#![no_main]

use guestpass_policy::glob::Pattern;
use guestpass_policy::{Kind, Policy, check_command};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(policy) = Policy::parse(text) else {
        return;
    };
    assert_eq!(policy.version, 1);
    assert!(!policy.workflows.is_empty());
    for (name, selector) in &policy.selectors {
        let kind = selector.kind();
        assert!(kind.is_some(), "selector `{name}` has no single kind");
        match kind {
            Some(Kind::Command) => {
                let lines = selector.command_lines();
                assert!(
                    !lines.is_empty() && lines.len() <= 64,
                    "`{name}`: {} lines",
                    lines.len()
                );
                for line in &lines {
                    assert!(
                        check_command(line, &selector.env).is_ok(),
                        "`{name}`: {line:?}"
                    );
                }
            }
            Some(Kind::Files) => {
                for p in selector.files.iter().flatten() {
                    if !p.starts_with("literal:") {
                        assert!(Pattern::parse(p).is_ok(), "`{name}`: {p}");
                    }
                }
            }
            _ => {}
        }
    }
    assert!(
        policy
            .grants()
            .all(|(n, _)| policy.selectors.contains_key(n))
    );
});
