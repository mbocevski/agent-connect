//! The ways out of a group that this instance came back to and that nobody
//! confirmed yet (ADR-014), as the human is told of them: only those that are
//! possible in that very group.

use std::collections::BTreeSet;

/// What the ways depend on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ways {
    /// The members who are there can confirm the group without the human.
    pub others_can: bool,
    /// Those in the group whose codes, if they match, are enough by themselves.
    pub any_of: BTreeSet<String>,
    /// Else: those in the group with whom the human has to compare codes.
    pub each_of: BTreeSet<String>,
    /// And those who are missing from it, of whom the human has to hear that
    /// they left.
    pub missing: BTreeSet<String>,
    /// Who let this instance back in, if they are among `each_of`.
    pub answered: Option<String>,
    /// The human owns the group, or did when it was last confirmed: their
    /// leave can't be ended by themselves.
    pub owner: bool,
}

fn list(names: &BTreeSet<String>) -> String {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    names.join(", ")
}

impl Ways {
    /// Their names, for a program.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        let wait = self.others_can.then_some("wait");
        let last = if self.owner { "new_group" } else { "leave" };
        wait.into_iter().chain(["confirm", last]).collect()
    }

    /// How the human confirms the group themselves.
    #[must_use]
    pub fn by_hand(&self) -> String {
        let mut steps = Vec::new();
        if !self.any_of.is_empty() {
            let mut step = format!("compare short codes with {}", list(&self.any_of));
            if self.any_of.len() > 1 {
                step = format!("compare short codes with one of {}", list(&self.any_of));
            }
            return format!("confirm the group yourself: {step}");
        }
        if !self.each_of.is_empty() {
            steps.push(format!("compare short codes with {}", list(&self.each_of)));
        }
        if !self.missing.is_empty() {
            steps.push(format!(
                "ask outside the group whether they left it: {}",
                list(&self.missing)
            ));
        }
        if steps.is_empty() {
            return "look at what changed in the group and confirm it yourself".to_owned();
        }
        let mut text = format!("confirm the group yourself: {}", steps.join(", and "));
        if let Some(answered) = self.answered.as_ref().filter(|_| !self.missing.is_empty()) {
            text = format!(
                "{text} (matching codes with {answered} alone aren't enough, since they let this \
                 device back in)"
            );
        }
        text
    }

    /// Why the connection with `peer` can't be abandoned now, and what the
    /// human can do. `rules` would still connect the two elsewhere.
    #[must_use]
    pub fn held(&self, peer: &str, rules: &[String]) -> String {
        let mut ways = Vec::new();
        if self.others_can {
            ways.push("wait until other members confirm the group".to_owned());
        }
        ways.push(self.by_hand());
        if self.owner {
            ways.push(format!("start a new group without {peer}"));
        } else {
            let mut leave = format!("leave the group, in which {peer} stays for the others");
            if !rules.is_empty() {
                let rules = rules.join(", ");
                leave = format!("{leave} (these rules may still connect you elsewhere: {rules})");
            }
            ways.push(leave);
        }
        format!(
            "this device came back to the group, and nobody has confirmed yet that it is the real \
             one, so the connection with {peer} stays held. You can: {}",
            ways.join("; or ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    /// Each way is named only where it exists.
    #[test]
    fn only_possible_ways_are_named() {
        let member = Ways {
            others_can: true,
            any_of: ids(&["bob", "cat"]),
            ..Ways::default()
        };
        assert_eq!(member.names(), ["wait", "confirm", "leave"]);
        let text = member.held("eve", &["work".into()]);
        for part in [
            "wait until other members",
            "compare short codes with one of bob, cat",
            "leave the group, in which eve stays",
            "elsewhere: work",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("new group"), "{text}");

        let owner = Ways {
            each_of: ids(&["ann"]),
            missing: ids(&["bob"]),
            answered: Some("ann".into()),
            owner: true,
            ..Ways::default()
        };
        assert_eq!(owner.names(), ["confirm", "new_group"]);
        let text = owner.held("eve", &["work".into()]);
        for part in [
            "compare short codes with ann, and ask outside the group whether they left it: bob",
            "codes with ann alone aren't enough",
            "start a new group without eve",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        for part in ["wait until", "leave the group", "work"] {
            assert!(!text.contains(part), "{part}: {text}");
        }
    }

    /// The rest of what confirming by hand may take.
    #[test]
    fn confirming_by_hand_is_described() {
        let one = Ways {
            any_of: ids(&["bob"]),
            ..Ways::default()
        };
        assert_eq!(
            one.by_hand(),
            "confirm the group yourself: compare short codes with bob"
        );
        let nobody_left = Ways::default().by_hand();
        assert!(nobody_left.starts_with("look at what changed"));
        let ann = Ways {
            each_of: ids(&["ann"]),
            answered: Some("ann".into()),
            ..Ways::default()
        };
        assert_eq!(
            ann.by_hand(),
            "confirm the group yourself: compare short codes with ann"
        );
    }
}
