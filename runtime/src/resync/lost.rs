//! What an instance that lost track of a group answers when somebody wants to
//! change the group from there: why it can't, and what brings the instance back
//! in that very case (ADR-014).

/// How it stands with the way back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WayBack {
    /// This version asks for none.
    Off,
    /// The connected relay takes no request.
    OldRelay,
    /// Not asked yet: it will be.
    Soon,
    /// The members have been asked for so many seconds.
    Asking(i64),
    /// Nobody answered for too long: it doesn't ask any more.
    Over,
    /// It can't ask, or nobody will answer: why, and who has to update first.
    Unable(String, Vec<String>),
}

/// For how long, in words that don't need a clock.
fn lasted(secs: i64) -> String {
    let (hours, days) = (secs / 3600, secs / (24 * 3600));
    match (days, hours) {
        (0, 0) => "less than an hour".into(),
        (0, 1) => "an hour".into(),
        (0, n) => format!("{n} hours"),
        (1, _) => "a day".into(),
        (n, _) => format!("{n} days"),
    }
}

impl WayBack {
    /// What brings the instance back into `group_id`. `owner`: this identity owns
    /// it, so nobody else can remove the instance to let it in again.
    #[must_use]
    pub fn says(&self, group_id: &str, owner: bool) -> String {
        let again = format!("`agentconnect resync {group_id}` asks again");
        let invite = if owner {
            "only another device of yours can remove this one and invite it again: without one, \
             start a new group"
        } else {
            "ask an admin you trust to remove this device and to send you a new invite"
        };
        match self {
            Self::Off => invite.to_owned(),
            Self::OldRelay => format!(
                "this relay doesn't support returning to a group yet, so ask its operator to \
                 update it. Or {invite}"
            ),
            Self::Soon => "it asks the members for a way back by itself".to_owned(),
            Self::Asking(secs) => format!(
                "it has been asking the members for a way back for {}, and goes on by itself once \
                 one of them lets it in; {again}",
                lasted(*secs)
            ),
            Self::Over => format!(
                "it asked the members for a way back for 30 days, and stopped; {again}. Or {invite}"
            ),
            Self::Unable(why, _) if why == "not_member" => {
                "the relay says that it isn't in the group any more, so ask a member you trust \
                 for a new invite"
                    .to_owned()
            }
            Self::Unable(why, who) if why == "old_member" => {
                // An owner's node doesn't tell the group by itself that it has.
                let present = if owner {
                    String::new()
                } else {
                    format!(
                        " (if one of them owns the group, they then also have to run \
                         `agentconnect group succession present {group_id}`)"
                    )
                };
                format!(
                    "it can't ask for a way back until these members have updated: \
                     {}{present}. Or {invite}",
                    who.join(", ")
                )
            }
            Self::Unable(_, who) if !who.is_empty() => format!(
                "it can't ask for a way back. If another device of yours runs an older version, \
                 update that first: it may be why. Or {invite}"
            ),
            Self::Unable(..) => format!("it can't ask for a way back: {invite}"),
        }
    }
}

/// Why there is no other way back into a group that the core has confirmed, which
/// the human doubts, and what is left: `in_step`, they can still confirm it.
#[must_use]
pub fn settled(group_id: &str, owner: bool, in_step: bool) -> String {
    let leave = if owner {
        "start a new group"
    } else {
        "leave the group and ask a member you trust for a new invite"
    };
    let confirm = if in_step {
        format!(
            ". If it is the real one, confirm it yourself (`agentconnect resync {group_id} \
             --confirm`)"
        )
    } else {
        String::new()
    };
    format!(
        "this device had already confirmed the group and dropped the keys that another way back \
         takes; nothing that waits was sent. If you don't trust the group, {leave}{confirm}"
    )
}

/// Why nothing can be changed in the group now, and what helps.
#[must_use]
pub fn refusal(group_id: &str, reason: Option<&str>, owner: bool, way: &WayBack) -> String {
    let reason = reason.unwrap_or("unknown");
    format!(
        "this device lost track of the group (out of sync: {reason}), so nothing can be changed \
         there from here: {}",
        way.says(group_id, owner)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Confirming is named only where it is possible, and leaving only to whom can.
    #[test]
    fn a_settled_group_has_no_other_way_back() {
        let member = settled("g", false, true);
        assert!(member.contains("new invite") && member.contains("`agentconnect resync g --con"));
        assert!(!settled("g", false, false).contains("agentconnect"));
        let owner = settled("g", true, true);
        assert!(owner.contains("start a new group") && !owner.contains("leave"));
    }

    /// Each answer names what helps in that case, and nothing that doesn't.
    #[test]
    fn each_answer_names_what_helps() {
        let old = WayBack::Unable("old_member".into(), vec!["bob".into()]);
        let out = WayBack::Unable("not_member".into(), Vec::new());
        let full = WayBack::Unable("no_room".into(), Vec::new());
        let own = WayBack::Unable("not_possible".into(), vec!["me".into()]);
        let again = "`agentconnect resync g` asks again";
        for (way, named, not) in [
            (WayBack::Off, "new invite", "resync"),
            (WayBack::OldRelay, "operator", "resync"),
            (WayBack::Soon, "by itself", "invite"),
            (WayBack::Asking(7300), "for 2 hours", "invite"),
            (WayBack::Asking(7300), again, "remove"),
            (WayBack::Over, again, "by itself"),
            (WayBack::Over, "new invite", "by itself"),
            (old.clone(), "have updated: bob", "resync"),
            (out, "new invite", "remove"),
            (full, "new invite", "older version"),
            (own, "another device of yours", "resync"),
        ] {
            let text = refusal("g", Some("queue_overflow"), false, &way);
            assert!(text.contains(named), "{named}");
            assert!(!text.contains(not), "{not}");
            // Nobody else can remove an owner's instance.
            let text = refusal("g", None, true, &way);
            assert!(!text.contains("admin"));
        }
        let present = "group succession present g`";
        assert!(old.says("g", false).contains(present));
        assert!(!old.says("g", true).contains(present));
        let owner = WayBack::Over.says("g", true);
        assert!(owner.contains("start a new group"));
    }

    #[test]
    fn how_long_it_has_lasted() {
        for (secs, text) in [
            (0, "less than an hour"),
            (3600, "an hour"),
            (2 * 3600, "2 hours"),
            (24 * 3600, "a day"),
            (72 * 3600, "3 days"),
        ] {
            assert_eq!(lasted(secs), text);
        }
    }
}
