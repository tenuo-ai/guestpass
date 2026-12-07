//! Selector globs (spec §8.3.1): a pattern, a NUL byte, then a path.
//!
//! Invariants: `Pattern::matches` agrees with a plain backtracking matcher
//! over the same components; the walker's pruning never cuts off a match
//! (every directory on the way to a matching path can still continue);
//! `*` never crosses `/`; and a dot-component is matched only by a pattern
//! component that starts with a literal `.`.
#![no_main]

use globset::{GlobBuilder, GlobMatcher};
use guestpass_policy::glob::Pattern;
use libfuzzer_sys::fuzz_target;

enum Comp {
    AnyDirs,
    Name { matcher: GlobMatcher, dot: bool },
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some((source, path)) = text.split_once('\0') else {
        return;
    };
    if source.len() > 128 || path.len() > 256 {
        return;
    }
    let Ok(pattern) = Pattern::parse(source) else {
        return;
    };
    let comps: Vec<Comp> = source
        .split('/')
        .map(|part| match part {
            "**" => Comp::AnyDirs,
            _ => Comp::Name {
                matcher: GlobBuilder::new(part)
                    .literal_separator(true)
                    .backslash_escape(false)
                    .empty_alternates(false)
                    .build()
                    .expect("a component of a parsed pattern compiles")
                    .compile_matcher(),
                dot: part.starts_with('.'),
            },
        })
        .collect();
    if comps.len() > 10 {
        return;
    }
    let names: Vec<&str> = path.split('/').collect();
    if names.len() > 16 {
        return;
    }
    let matched = pattern.matches(path);
    assert_eq!(matched, reference(&comps, &names), "{source:?} on {path:?}");

    if matched {
        // The walker steps one component at a time and stops descending
        // where nothing can continue.
        let mut states = pattern.start();
        for name in &names[..names.len() - 1] {
            states = pattern.step(&states, name);
            assert!(
                pattern.can_continue(&states),
                "pruned {source:?} on {path:?}"
            );
        }
        if !source.split('/').any(|c| c == "**") {
            assert_eq!(comps.len(), names.len());
        }
        if !source.split('/').any(|c| c.starts_with('.')) {
            assert!(
                !names.iter().any(|n| n.starts_with('.')),
                "{source:?} on {path:?}"
            );
        }
    }
});

fn reference(comps: &[Comp], names: &[&str]) -> bool {
    match comps.first() {
        None => names.is_empty(),
        Some(Comp::AnyDirs) => {
            reference(&comps[1..], names)
                || names
                    .first()
                    .is_some_and(|n| !n.starts_with('.') && reference(comps, &names[1..]))
        }
        Some(Comp::Name { matcher, dot }) => names.first().is_some_and(|n| {
            (*dot || !n.starts_with('.'))
                && matcher.is_match(n)
                && reference(&comps[1..], &names[1..])
        }),
    }
}
