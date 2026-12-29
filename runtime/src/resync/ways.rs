//! The ways out of a group that this instance came back to and that nobody
//! confirmed yet (ADR-014), as the human is told of them: only those that are
//! possible in that very group.

use std::collections::BTreeSet;

/// What speaks for a group in which nobody is left whom the human could ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alone {
    /// Nothing but the human.
    Nobody,
    /// Their own other device (its instance id), which let this one back in.
    With(String),
    /// The same, but they were removing that device.
    Removing(String),
}

/// What the ways depend on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools, reason = "each is a fact of its own")]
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
    /// Those of `each_of` whose codes say nothing: every device they have here was
    /// to be removed, or let in by one that was. So the human can't confirm it.
    pub stuck: BTreeSet<String>,
    /// The human has no way to confirm it here at all: in a browser (ADR-011 §7).
    pub closed: bool,
    /// This instance is out of step with the group, and asks for another way back:
    /// nothing confirms the group until it is there.
    pub away: bool,
    /// The core has confirmed the group already, which the store lost: no other way
    /// back can be asked for, and nobody can say who is missing.
    pub settled: bool,
    /// What was kept of the return can't be read, so nobody can say what speaks for
    /// the group.
    pub unreadable: bool,
    /// Nobody has to be accounted for, and nobody is left to ask.
    pub alone: Option<Alone>,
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
        let wait = self.can_wait().then_some("wait");
        let last = if self.owner { "new_group" } else { "leave" };
        let confirm = self.can_confirm().then_some("confirm");
        let again = self.can_ask().then_some("ask_again");
        let ways = wait.into_iter().chain(confirm).chain(again);
        ways.chain([last]).collect()
    }

    /// How the human confirms the group themselves; `None` if they can't.
    #[must_use]
    pub fn by_hand(&self) -> Option<String> {
        self.can_confirm().then(|| self.steps())
    }

    fn can_confirm(&self) -> bool {
        self.stuck.is_empty() && !self.closed && !self.away && !self.unreadable
    }

    /// In a browser, what another answer led into couldn't be confirmed either.
    fn can_ask(&self) -> bool {
        !self.closed && !self.settled
    }

    fn can_wait(&self) -> bool {
        self.others_can && !self.away
    }

    /// What the human can do, after "You can": [`Self::by_hand`], or where that is
    /// closed, what is left. `None` if there is only leaving, or a new group.
    #[must_use]
    pub fn hint(&self) -> Option<String> {
        if !self.closed {
            return self.by_hand();
        }
        let leave = "leave the group and ask another member, outside the group, for a new \
                     invite. This app can't confirm the group";
        Some(if self.can_wait() {
            format!("wait until other members confirm the group; or {leave}")
        } else {
            leave.to_owned()
        })
    }

    fn steps(&self) -> String {
        if self.settled {
            return "confirm the group yourself, though nothing else speaks for it: this device \
                    had already confirmed it when you asked for another way back, and can't say \
                    any more who is missing. What waits goes to whoever is in it now, so look at \
                    who that is"
                .to_owned();
        }
        match &self.alone {
            None => {}
            Some(Alone::Nobody) => {
                return "confirm the group yourself, though nothing else speaks for it: \
                        everybody who was in it has left or is being removed. What waits goes \
                        to whoever is in it now, so look at who that is"
                    .to_owned();
            }
            Some(Alone::With(device)) => {
                return format!(
                    "confirm the group yourself, but only if you have your other device {device} \
                     at hand and it shows the same members: it let this one back in, and nobody \
                     else is left to ask"
                );
            }
            Some(Alone::Removing(device)) => {
                return format!(
                    "confirm the group yourself, though nothing else speaks for it: your device \
                     {device}, which let this one back in, is one that you were removing"
                );
            }
        }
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
    /// human can do in `group_id`. `rules` would still connect the two elsewhere.
    #[must_use]
    pub fn held(&self, group_id: &str, peer: &str, rules: &[String]) -> String {
        let mut ways = Vec::new();
        if self.can_wait() {
            ways.push("wait until other members confirm the group".to_owned());
        }
        let by_hand = self.by_hand();
        ways.extend(
            by_hand.map(|how| format!("{how} (`agentconnect resync {group_id} --confirm`)")),
        );
        if self.can_ask() {
            ways.push(format!(
                "if you think that it isn't the real one, ask for a way back again \
                 (`agentconnect resync {group_id}`)"
            ));
        }
        if self.owner {
            ways.push(format!("start a new group without {peer}"));
        } else {
            let mut leave = format!(
                "leave the group (`agentconnect leave {group_id}`), in which {peer} stays for the \
                 others; if you join it again, nothing holds {peer} there any more"
            );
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
        assert_eq!(member.names(), ["wait", "confirm", "ask_again", "leave"]);
        let text = member.held("g", "eve", &["work".into()]);
        for part in [
            "wait until other members",
            "compare short codes with one of bob, cat",
            "`agentconnect resync g --confirm`",
            "ask for a way back again (`agentconnect resync g`)",
            "leave the group (`agentconnect leave g`), in which eve stays",
            "nothing holds eve there any more",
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
        assert_eq!(owner.names(), ["confirm", "ask_again", "new_group"]);
        let text = owner.held("g", "eve", &["work".into()]);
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

    /// Whoever is left can't speak for the group: confirming isn't named.
    #[test]
    fn nobody_is_sent_to_devices_that_dont_count() {
        let bob = Ways {
            each_of: ids(&["bob"]),
            stuck: ids(&["bob"]),
            ..Ways::default()
        };
        assert_eq!(
            (bob.names(), bob.by_hand()),
            (vec!["ask_again", "leave"], None)
        );
        let text = bob.held("g", "eve", &[]);
        assert!(text.contains("You can: if you think"), "{text}");
        assert!(!text.contains("--confirm"), "{text}");
    }

    /// Until it is back once more, nothing confirms the group.
    #[test]
    fn nobody_waits_or_confirms_while_the_instance_is_away() {
        let mut ways = Ways {
            others_can: true,
            any_of: ids(&["bob"]),
            away: true,
            ..Ways::default()
        };
        assert_eq!(
            (ways.names(), ways.hint()),
            (vec!["ask_again", "leave"], None)
        );
        let text = ways.held("g", "eve", &[]);
        assert!(!text.contains("wait until") && !text.contains("--confirm"));
        ways.closed = true;
        assert_eq!(ways.names(), ["leave"]);
        assert!(ways.hint().unwrap().starts_with("leave the group"));
    }

    /// No other way back is possible, or nothing says what speaks for the group.
    #[test]
    fn a_lost_record_leaves_fewer_ways() {
        let mut ways = Ways {
            settled: true,
            ..Ways::default()
        };
        assert_eq!(ways.names(), ["confirm", "leave"]);
        assert!(ways.by_hand().unwrap().contains("nothing else speaks"));
        assert!(!ways.held("g", "eve", &[]).contains("ask for a way back"));
        ways.away = true;
        assert_eq!((ways.names(), ways.hint()), (vec!["leave"], None));
        let ways = Ways {
            unreadable: true,
            ..Ways::default()
        };
        assert_eq!(
            (ways.names(), ways.hint()),
            (vec!["ask_again", "leave"], None)
        );
        assert!(!ways.held("g", "eve", &[]).contains("--confirm"));
    }

    /// Where the human can't confirm it, nothing tells them to.
    #[test]
    fn a_closed_confirmation_isnt_named() {
        let mut ways = Ways {
            others_can: true,
            any_of: ids(&["bob"]),
            closed: true,
            ..Ways::default()
        };
        assert_eq!(
            (ways.names(), ways.by_hand()),
            (vec!["wait", "leave"], None)
        );
        assert!(ways.hint().unwrap().starts_with("wait until other members"));
        let text = ways.held("g", "eve", &[]);
        assert!(!text.contains("agentconnect resync"));
        ways.others_can = false;
        assert_eq!(ways.names(), ["leave"]);
        let hint = ways.hint().unwrap();
        assert!(
            hint.starts_with("leave the group and ask another member"),
            "{hint}"
        );
        ways.closed = false;
        assert_eq!(ways.hint(), ways.by_hand());
    }

    /// Nobody is left to ask: the human hears what, if anything, speaks for it.
    #[test]
    fn a_group_that_only_the_human_speaks_for() {
        let with = |alone| {
            let alone = Some(alone);
            let ways = Ways {
                alone,
                ..Ways::default()
            };
            ways.by_hand().unwrap()
        };
        assert!(with(Alone::Nobody).contains("look at who that is"));
        assert!(with(Alone::With("0a".into())).contains("your other device 0a at hand"));
        assert!(with(Alone::Removing("0a".into())).contains("one that you were removing"));
    }

    /// The rest of what confirming by hand may take.
    #[test]
    fn confirming_by_hand_is_described() {
        let one = Ways {
            any_of: ids(&["bob"]),
            ..Ways::default()
        };
        assert_eq!(
            one.steps(),
            "confirm the group yourself: compare short codes with bob"
        );
        let nobody_left = Ways::default().steps();
        assert!(nobody_left.starts_with("look at what changed"));
        let ann = Ways {
            each_of: ids(&["ann"]),
            answered: Some("ann".into()),
            ..Ways::default()
        };
        assert_eq!(
            ann.steps(),
            "confirm the group yourself: compare short codes with ann"
        );
    }
}
