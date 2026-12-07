//! The sharer narrows what a policy offers before sharing (spec §8.2,
//! §8.5: "The sharer can always narrow"): items by number or range, and
//! whole selectors by name. Removed items are left out of the manifest
//! entirely, so the bot never learns their names.

use guestpass_manifest::Target;
use std::collections::BTreeSet;

pub struct Narrowing {
    groups: Vec<(String, Vec<Target>)>,
    /// 1-based positions across all groups, as first shown.
    removed: BTreeSet<usize>,
    /// Removed by the sharer's never-share list: never restored here.
    locked: BTreeSet<usize>,
}

impl Narrowing {
    pub fn new(groups: Vec<(String, Vec<Target>)>) -> Narrowing {
        Narrowing {
            groups,
            removed: BTreeSet::new(),
            locked: BTreeSet::new(),
        }
    }

    pub fn total(&self) -> usize {
        self.groups.iter().map(|(_, t)| t.len()).sum()
    }

    pub fn kept_count(&self) -> usize {
        self.total() - self.removed.len()
    }

    pub fn any_removed(&self) -> bool {
        !self.removed.is_empty()
    }

    /// The positions of each selector's items.
    fn ranges(&self) -> impl Iterator<Item = (&str, std::ops::RangeInclusive<usize>)> {
        let mut next = 1;
        self.groups.iter().map(move |(name, targets)| {
            let range = next..=next + targets.len() - 1;
            next += targets.len();
            (name.as_str(), range)
        })
    }

    /// Removes a whole selector; false if the policy offered no such one.
    pub fn without(&mut self, selector: &str) -> bool {
        let Some((_, range)) = self.ranges().find(|(name, _)| *name == selector) else {
            return false;
        };
        self.removed.extend(range);
        true
    }

    /// Removes every item `covered` matches, for good: the sharer's own
    /// never-share list. Returns how many.
    pub fn lock(&mut self, covered: impl Fn(&Target) -> bool) -> usize {
        let positions: Vec<usize> = self
            .groups
            .iter()
            .flat_map(|(_, targets)| targets)
            .zip(1..)
            .filter(|(t, _)| covered(t))
            .map(|(_, p)| p)
            .collect();
        self.removed.extend(&positions);
        self.locked.extend(&positions);
        positions.len()
    }

    /// The locked positions a line of input names, which it cannot restore.
    pub fn locked_in(&self, line: &str) -> Vec<usize> {
        let named: BTreeSet<usize> = line
            .split([' ', ','])
            .filter_map(|w| self.block(w))
            .flatten()
            .collect();
        named.intersection(&self.locked).copied().collect()
    }

    pub fn is_locked(&self, position: usize) -> bool {
        self.locked.contains(&position)
    }

    /// Applies one line of input: numbers, `a-b` ranges and selector names
    /// each remove what they name, or restore it if all of it is already
    /// removed. Returns the words it did not understand.
    pub fn apply(&mut self, line: &str) -> Vec<String> {
        let mut ignored = Vec::new();
        for word in line.split([' ', ',']).filter(|w| !w.is_empty()) {
            let block = match self.block(word) {
                Some(block) => block,
                None => {
                    ignored.push(word.to_string());
                    continue;
                }
            };
            if block.iter().all(|i| self.removed.contains(i)) {
                for i in block.iter().filter(|i| !self.locked.contains(i)) {
                    self.removed.remove(i);
                }
            } else {
                self.removed.extend(block);
            }
        }
        ignored
    }

    fn block(&self, word: &str) -> Option<Vec<usize>> {
        let total = self.total();
        let position = |s: &str| s.parse::<usize>().ok().filter(|n| (1..=total).contains(n));
        if let Some((a, b)) = word.split_once('-')
            && let (Some(a), Some(b)) = (position(a), position(b))
        {
            return (a <= b).then(|| (a..=b).collect());
        }
        if let Some(n) = position(word) {
            return Some(vec![n]);
        }
        self.ranges()
            .find(|(name, _)| *name == word)
            .map(|(_, range)| range.collect())
    }

    /// Whether the policy offered a selector named `name`.
    pub fn has_selector(&self, name: &str) -> bool {
        self.groups.iter().any(|(selector, _)| selector == name)
    }

    /// The item at 1-based `position`, as first shown.
    pub fn target(&self, position: usize) -> Option<&Target> {
        self.groups
            .iter()
            .flat_map(|(_, targets)| targets)
            .nth(position.checked_sub(1)?)
    }

    /// The selectors and items left, in order; empty selectors dropped.
    pub fn kept(&self) -> Vec<(String, Vec<Target>)> {
        let mut position = 0;
        let mut kept = Vec::new();
        for (name, targets) in &self.groups {
            let left: Vec<Target> = targets
                .iter()
                .filter(|_| {
                    position += 1;
                    !self.removed.contains(&position)
                })
                .cloned()
                .collect();
            if !left.is_empty() {
                kept.push((name.clone(), left));
            }
        }
        kept
    }

    /// Each selector with its items and their positions.
    pub fn groups(
        &self,
    ) -> impl Iterator<Item = (&str, &[Target], std::ops::RangeInclusive<usize>)> {
        self.groups
            .iter()
            .zip(self.ranges())
            .map(|((name, targets), (_, range))| (name.as_str(), targets.as_slice(), range))
    }

    pub fn is_removed(&self, position: usize) -> bool {
        self.removed.contains(&position)
    }

    /// The items removed, by number or with their selector, which the bot
    /// may not ask for back (§8.4). An item also kept under another
    /// selector is shared, so it is not among them.
    pub fn removed(&self) -> Vec<Target> {
        let kept: Vec<Target> = self.kept().into_iter().flat_map(|(_, t)| t).collect();
        self.groups
            .iter()
            .flat_map(|(_, targets)| targets)
            .enumerate()
            .filter(|(i, t)| self.removed.contains(&(i + 1)) && !kept.contains(t))
            .map(|(_, t)| t.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::Narrowing;
    use guestpass_manifest::Target;

    fn stat(p: &str) -> Target {
        Target::Stat { path: p.into() }
    }

    fn sample() -> Narrowing {
        Narrowing::new(vec![
            ("env".into(), vec![Target::EnvInfo]),
            ("config".into(), vec![stat("a"), stat("b"), stat("c")]),
            ("tests".into(), vec![stat("t1"), stat("t2")]),
        ])
    }

    fn kept(n: &Narrowing) -> Vec<String> {
        n.kept()
            .iter()
            .flat_map(|(s, t)| t.iter().map(move |t| format!("{s}:{t:?}")))
            .map(|s| s.replace("Stat { path: \"", "").replace("\" }", ""))
            .collect()
    }

    #[test]
    fn numbers_ranges_and_selectors_toggle() {
        let mut n = sample();
        assert!(n.apply("3").is_empty());
        assert_eq!(
            kept(&n),
            [
                "env:EnvInfo",
                "config:a",
                "config:c",
                "tests:t1",
                "tests:t2"
            ]
        );
        // A range with an item already removed removes the rest.
        n.apply("2-4");
        assert_eq!(kept(&n), ["env:EnvInfo", "tests:t1", "tests:t2"]);
        // The same range again restores it, as everything in it is removed.
        n.apply("2-4");
        assert_eq!(n.kept_count(), 6);
        n.apply("tests");
        assert_eq!(
            kept(&n),
            ["env:EnvInfo", "config:a", "config:b", "config:c"]
        );
        n.apply("tests");
        assert!(!n.any_removed());
    }

    #[test]
    fn nonsense_is_reported_and_changes_nothing() {
        let mut n = sample();
        assert_eq!(
            n.apply("0 7 4-2 nope 1-99 -1"),
            ["0", "7", "4-2", "nope", "1-99", "-1"]
        );
        assert!(!n.any_removed());
    }

    #[test]
    fn without_drops_a_selector_and_empty_selectors_disappear() {
        let mut n = sample();
        assert!(n.without("config"));
        assert!(!n.without("missing"));
        assert_eq!(kept(&n), ["env:EnvInfo", "tests:t1", "tests:t2"]);
        n.apply("6");
        assert_eq!(n.removed(), [stat("a"), stat("b"), stat("c"), stat("t2")]);
        n.apply("1 5");
        assert!(n.kept().is_empty());
    }

    #[test]
    fn locked_items_stay_removed() {
        let mut n = sample();
        assert_eq!(n.lock(|t| *t == stat("b") || *t == stat("t1")), 2);
        assert_eq!(
            kept(&n),
            ["env:EnvInfo", "config:a", "config:c", "tests:t2"]
        );
        // Removing and restoring around them leaves them out.
        n.apply("config");
        n.apply("config");
        n.apply("5");
        assert!(n.is_locked(3) && n.is_removed(3) && n.is_removed(5));
        assert_eq!(n.locked_in("2-3 tests"), [3, 5]);
        assert_eq!(n.removed(), [stat("b"), stat("t1")]);
    }

    #[test]
    fn an_item_kept_under_another_selector_is_not_removed() {
        let mut n = Narrowing::new(vec![
            ("config".into(), vec![stat("a"), stat("b")]),
            ("layout".into(), vec![stat("a")]),
        ]);
        n.apply("1");
        assert!(n.removed().is_empty());
        // Removed under both.
        n.apply("3");
        assert_eq!(n.removed(), [stat("a"), stat("a")]);
    }
}
