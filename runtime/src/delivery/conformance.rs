//! What every adapter that keeps messages after its ack must pass
//! ([`check_withdraw`]): the node can't see inside an adapter, so the
//! [`Adapter::withdraw`] contract is checked here, once per such adapter,
//! by its own tests.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::{Adapter, Withdrawal};
use crate::after_commit;

/// What an adapter's agent could take from it now: every message it holds,
/// by id.
pub type Takeable = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Check `adapter`'s [`Adapter::withdraw`] for the end of `identity`'s
/// connection to `group` (only from its `instances`, when given, as a
/// revoke of the instances a rule connection brought asks), where `theirs`
/// are the ids of the messages the adapter holds from those instances and `takeable` says what
/// its agent could take from it now (every message it holds, by id). Run it
/// twice on adapters set up the same way, a fresh one each time: once with
/// `commit` true, once false.
///
/// Committed, the step ends as the node ends it: every one of `theirs` is
/// given back, none of them can be taken between the commit and the
/// adapter's forget (the window an agent could otherwise take from), and
/// none after; what others sent stays takeable throughout. Rolled back,
/// nothing is forgotten: every one of `theirs` can be taken again, and the
/// forget never runs.
///
/// # Panics
///
/// When the adapter breaks the contract (or refuses: an adapter that keeps
/// messages must be able to withdraw them), naming what it did.
pub fn check_withdraw(
    adapter: &dyn Adapter,
    takeable: &Takeable,
    group: &str,
    identity: &str,
    instances: Option<&BTreeSet<String>>,
    theirs: &[&str],
    commit: bool,
) {
    let others: Vec<String> = takeable()
        .into_iter()
        .filter(|id| !theirs.contains(&id.as_str()))
        .collect();
    let mine = |ids: &[String]| -> Vec<String> {
        ids.iter()
            .filter(|id| theirs.contains(&id.as_str()))
            .cloned()
            .collect()
    };
    let window: Arc<std::sync::Mutex<Option<Vec<String>>>> = Arc::default();
    let forgot = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let outcome: Result<(), ()> = after_commit::transaction(|| {
        let Withdrawal { gone, forget } = adapter
            .withdraw(group, identity, instances)
            .unwrap_or_else(|e| panic!("a keeping adapter refused to withdraw: {e}"));
        let mut given: Vec<&str> = gone.iter().map(|w| w.msg_id.as_str()).collect();
        given.sort_unstable();
        let mut want = theirs.to_vec();
        want.sort_unstable();
        assert_eq!(given, want, "it gives back exactly the sender's messages");
        // After the commit and before the forget, as the node orders them:
        // what the agent could take in that window.
        let (seen, take) = (Arc::clone(&window), Arc::clone(takeable));
        after_commit::after_commit(Box::new(move || {
            *seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(take());
        }));
        let flag = Arc::clone(&forgot);
        if let Some(forget) = forget {
            after_commit::after_commit(Box::new(move || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                forget();
            }));
        }
        if commit { Ok(()) } else { Err(()) }
    });
    let now = takeable();
    if commit {
        assert!(outcome.is_ok());
        let in_window = window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("the step committed");
        assert_eq!(
            mine(&in_window),
            Vec::<String>::new(),
            "the agent could take the sender's messages between the commit and the forget"
        );
        assert_eq!(mine(&now), Vec::<String>::new(), "they are forgotten");
        for id in &others {
            assert!(
                in_window.contains(id) && now.contains(id),
                "{id} isn't the sender's"
            );
        }
    } else {
        assert!(outcome.is_err());
        assert!(
            !forgot.load(std::sync::atomic::Ordering::SeqCst),
            "a rolled-back step forgot"
        );
        let mut back = mine(&now);
        back.sort_unstable();
        let mut want: Vec<String> = theirs.iter().map(|s| (*s).to_owned()).collect();
        want.sort_unstable();
        assert_eq!(
            back, want,
            "a rolled-back step left the sender's messages held"
        );
        for id in &others {
            assert!(now.contains(id), "{id} isn't the sender's");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::delivery::{BoxFuture, Handover, View, WithdrawRefused, Withdrawn};
    use crate::emit::Event;
    use crate::pyjson::Json;

    /// A keeper of `(sender, id)`; with `hold_back`, as the contract asks.
    struct Keep {
        kept: Arc<Mutex<Vec<(String, String)>>>,
        withheld: Arc<Mutex<Vec<String>>>,
        hold_back: bool,
    }

    impl Keep {
        fn new(hold_back: bool) -> Arc<Self> {
            let kept = vec![
                ("peer".to_owned(), "a".to_owned()),
                ("other".to_owned(), "b".to_owned()),
            ];
            Arc::new(Self {
                kept: Arc::new(Mutex::new(kept)),
                withheld: Arc::default(),
                hold_back,
            })
        }

        fn takeable(&self) -> Vec<String> {
            let withheld = self.withheld.lock().unwrap().clone();
            self.kept
                .lock()
                .unwrap()
                .iter()
                .map(|k| k.1.clone())
                .filter(|id| !withheld.contains(id))
                .collect()
        }
    }

    impl Adapter for Keep {
        fn name(&self) -> &'static str {
            "keep"
        }
        fn deliver(&self, _: &View, _: &Json) -> Handover {
            unreachable!("only withdrawn from")
        }
        fn on_event(&self, _: Option<&View>, _: &Event) -> Handover {
            unreachable!("only withdrawn from")
        }
        fn idle(&self) -> BoxFuture<()> {
            Box::pin(async {})
        }
        fn withdraw(
            &self,
            _: &str,
            identity: &str,
            _: Option<&BTreeSet<String>>,
        ) -> Result<Withdrawal, WithdrawRefused> {
            let ids: Vec<String> = self
                .kept
                .lock()
                .unwrap()
                .iter()
                .filter(|k| k.0 == identity)
                .map(|k| k.1.clone())
                .collect();
            if self.hold_back {
                self.withheld.lock().unwrap().extend(ids.iter().cloned());
                let (withheld, back) = (Arc::clone(&self.withheld), ids.clone());
                after_commit::on_rollback(Box::new(move || {
                    withheld.lock().unwrap().retain(|id| !back.contains(id));
                }));
            }
            let gone = ids
                .iter()
                .map(|id| Withdrawn {
                    msg_id: id.clone(),
                    kind: "text".into(),
                    size: 1,
                })
                .collect();
            let kept = Arc::clone(&self.kept);
            Ok(Withdrawal {
                gone,
                forget: Some(Box::new(move || {
                    kept.lock().unwrap().retain(|k| !ids.contains(&k.1));
                })),
            })
        }
    }

    fn check(keep: &Arc<Keep>, commit: bool) {
        let held = Arc::clone(keep);
        let takeable: Takeable = Arc::new(move || held.takeable());
        check_withdraw(&**keep, &takeable, "g", "peer", None, &["a"], commit);
    }

    /// An adapter that holds back meets the contract, committed or not.
    #[test]
    fn a_holding_adapter_passes() {
        check(&Keep::new(true), true);
        check(&Keep::new(true), false);
    }

    /// One that only forgets after the commit lets its agent take the
    /// sender's message in the window: the check refuses it.
    #[test]
    #[should_panic(expected = "between the commit and the forget")]
    fn an_adapter_that_doesnt_hold_back_fails() {
        check(&Keep::new(false), true);
    }
}
