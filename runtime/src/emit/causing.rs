//! The message a thread or a task is handling, whose events take their ids
//! from it ([`Causes`], `Engine._causing`), for the node.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::marker::PhantomData;
use std::pin::pin;

use super::{Causes, Scope};

thread_local! {
    /// The scope the events raised on this thread now take their ids from.
    static CAUSES: RefCell<Causes> = const { RefCell::new(Causes { current: None }) };
}

/// Run `f` with the scope this thread's events take their ids from now.
pub(crate) fn with_causes<R>(f: impl FnOnce(&mut Causes) -> R) -> R {
    CAUSES.with(|causes| f(&mut causes.borrow_mut()))
}

/// A scope this thread entered ([`causing`]): back to the one before it
/// once dropped, a panic's unwinding included. It stays on its thread.
#[must_use]
pub(crate) struct Causing {
    saved: Option<(String, u64)>,
    on_this_thread: PhantomData<*const ()>,
}

/// Events raised on this thread from now, until what it returns is dropped,
/// take their ids from `scope` (`Engine._causing`). It is the thread's, not
/// the runtime's: one shared by the threads would give the events of two
/// messages handled at once each other's ids, or ids of no message, and an
/// event raised again after a crash is known by its id.
pub(crate) fn causing(scope: &Scope) -> Causing {
    Causing {
        saved: with_causes(|causes| causes.enter(scope.as_str())),
        on_this_thread: PhantomData,
    }
}

impl Drop for Causing {
    fn drop(&mut self) {
        with_causes(|causes| causes.restore(self.saved.take()));
    }
}

/// `work`, its events' ids from `scope`, on whichever thread it goes on and
/// only while it runs: a task that runs while it waits keeps its own.
pub(crate) async fn causing_in<F: Future>(scope: &Scope, work: F) -> F::Output {
    let mut work = pin!(work);
    let mut own = Causes::default();
    own.enter(scope.as_str());
    poll_fn(move |cx| {
        let _running = Lent::new(&mut own);
        work.as_mut().poll(cx)
    })
    .await
}

/// A task's scope in the thread's place, while the task runs.
struct Lent<'a>(&'a mut Causes);

impl<'a> Lent<'a> {
    fn new(own: &'a mut Causes) -> Self {
        with_causes(|causes| std::mem::swap(causes, own));
        Self(own)
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        with_causes(|causes| std::mem::swap(causes, self.0));
    }
}

#[cfg(test)]
mod tests {
    use super::super::Step;
    use super::*;

    fn scope(msg_id: &str) -> Scope {
        Scope::new("mb", msg_id, Step::Env)
    }

    /// The next cause on this thread.
    fn next_cause() -> Option<String> {
        with_causes(Causes::next)
    }

    /// A task's scope is there each time it goes on, counting from where it
    /// was, and never while it waits: what another task raises then has its
    /// own cause, and leaves the first's alone. A scope entered in it ends
    /// where it ends, by a panic too.
    #[tokio::test]
    async fn a_tasks_scope_is_its_own() {
        let turn = tokio::sync::Notify::new();
        let scope_one = scope("one");
        let one = causing_in(&scope_one, async {
            let first = next_cause();
            turn.notified().await;
            {
                let _inner = causing(&scope("inner"));
                assert_eq!(next_cause().as_deref(), Some("mb/inner/env#0"));
            }
            let failed = std::panic::catch_unwind(|| {
                let _inner = causing(&scope("failing"));
                panic!("in a scope");
            });
            assert!(failed.is_err());
            [first, next_cause()]
        });
        let other = async {
            assert_eq!(next_cause(), None, "no scope of the waiting task's");
            let _two = causing(&scope("two"));
            turn.notify_one();
            [next_cause(), next_cause()]
        };
        let (one, two) = tokio::join!(biased; one, other);
        assert_eq!(
            one,
            ["mb/one/env#0", "mb/one/env#1"].map(|c| Some(c.to_owned()))
        );
        assert_eq!(
            two,
            ["mb/two/env#0", "mb/two/env#1"].map(|c| Some(c.to_owned()))
        );
        assert_eq!(next_cause(), None);
    }
}
