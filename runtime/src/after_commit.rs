//! Side effects that wait for a transaction to commit (`Store.after_commit`):
//! a core group deleted, an event notified, a listing withdrawn. Nothing a
//! rollback undoes may leak out of it.
//!
//! [`transaction`] wraps a database transaction: an action queued with
//! [`after_commit`] while it runs is kept, and runs once the transaction
//! has committed, in the order queued; if the transaction fails or panics,
//! it is dropped and never runs. Called outside a transaction, an action
//! runs at once.
//!
//! The queue is per thread. A transaction is a synchronous closure on one
//! thread (the database's connection is one lock, so transactions never run
//! inside one another on it), so an action queued from that closure, or
//! from the calls it makes that share its transaction, belongs to it; an
//! action another task queues on another thread is never deferred into it,
//! nor dropped with it. So queue only from the transaction's own thread: an
//! action queued from a helper thread the closure starts runs at once.
//!
//! A [`transaction`] inside one is a savepoint, as in the store: if it
//! fails or panics, the actions it queued are dropped (its savepoint rolled
//! back), and the outer one goes on; if it succeeds, they wait for the
//! outer transaction, and run, or are dropped, with its.
//!
//! Each action runs on its own: one that panics is logged (by the fact
//! only, never its data) and the actions after it still run. An action that
//! queues another runs it at once: the transaction is over by then.
//! Actions are synchronous; one with async work schedules it.
//!
//! The other way round, [`on_rollback`] undoes what lives outside the
//! database when the transaction doesn't commit: in-memory state the
//! transaction changed (a rate limiter's counts) is given back if it fails
//! or panics, newest first, and the undo is dropped once it commits. A
//! savepoint that rolls back runs the undos queued after it. Outside a
//! transaction there is nothing to roll back: the undo is dropped. Any
//! in-memory limiter a transaction counts in registers its give-back here,
//! holding its state by `Arc` (an action is `'static`).

use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// A side effect waiting for a commit.
pub type Action = Box<dyn FnOnce() + Send + 'static>;

thread_local! {
    /// The actions queued in the transaction open on this thread, if one is.
    static QUEUE: RefCell<Option<Vec<Action>>> = const { RefCell::new(None) };
    /// The undos queued in it ([`on_rollback`]).
    static UNDO: RefCell<Vec<Action>> = const { RefCell::new(Vec::new()) };
}

/// Run `undo` if the transaction open on this thread doesn't commit (it
/// fails, or panics), newest first; drop it once it commits. Outside a
/// transaction, nothing can roll back: it is dropped.
pub fn on_rollback(undo: Action) {
    let open = QUEUE.with(|queue| queue.borrow().is_some());
    if open {
        UNDO.with(|u| u.borrow_mut().push(undo));
    }
}

/// Run the undos queued from `at` on, newest first.
fn undo_from(at: usize) {
    let undos = UNDO.with(|u| u.borrow_mut().split_off(at));
    for undo in undos.into_iter().rev() {
        run(undo);
    }
}

fn undo_len() -> usize {
    UNDO.with(|u| u.borrow().len())
}

/// Run `action` once the transaction open on this thread commits, or now
/// if none is.
pub fn after_commit(action: Action) {
    let deferred = QUEUE.with(|queue| match queue.borrow_mut().as_mut() {
        Some(actions) => {
            actions.push(action);
            None
        }
        None => Some(action),
    });
    if let Some(action) = deferred {
        run(action);
    }
}

/// Run one action; a panic is logged and goes no further.
fn run(action: Action) {
    if catch_unwind(AssertUnwindSafe(action)).is_err() {
        tracing::error!("after_commit_failed");
    }
}

/// Clears this thread's queue however the transaction ends, a panic
/// included: what it queued is dropped unless it committed, and its undos
/// run unless it did.
struct Open {
    committed: bool,
}

impl Drop for Open {
    fn drop(&mut self) {
        QUEUE.with(|queue| queue.borrow_mut().take());
        if self.committed {
            UNDO.with(|u| u.borrow_mut().clear());
        } else {
            undo_from(0);
        }
    }
}

/// A savepoint in the queue: unless it is [released](Savepoint::release),
/// the actions queued after it are dropped, however the nested transaction
/// ends (an error or a panic): its savepoint rolled back.
struct Savepoint {
    at: usize,
    undo_at: usize,
    released: bool,
}

impl Savepoint {
    fn release(mut self) {
        self.released = true;
    }
}

impl Drop for Savepoint {
    fn drop(&mut self) {
        if !self.released {
            // The outer transaction's queue is open while a savepoint is.
            QUEUE.with(|queue| {
                queue
                    .borrow_mut()
                    .iter_mut()
                    .for_each(|actions| actions.truncate(self.at));
            });
            undo_from(self.undo_at);
        }
    }
}

/// Run `step`, a savepoint in the transaction open on this thread (the
/// store's [`crate::store::savepoint`]): the actions it queues are dropped,
/// and the undos it queued ([`on_rollback`]) run, if it fails or panics, as
/// its writes are rolled back; else both wait for the transaction. Outside a
/// transaction it only runs `step`.
///
/// # Errors
///
/// `step`'s.
pub fn step<R, E>(step: impl FnOnce() -> Result<R, E>) -> Result<R, E> {
    let Some(at) = QUEUE.with(|queue| queue.borrow().as_ref().map(Vec::len)) else {
        return step();
    };
    let savepoint = Savepoint {
        at,
        undo_at: undo_len(),
        released: false,
    };
    let out = step();
    if out.is_ok() {
        savepoint.release();
    }
    out
}

/// Run `commit`, a database transaction, with an after-commit queue: the
/// actions it queues run after it returns `Ok`, and are dropped if it
/// returns an error or panics. Inside a transaction already, it is a
/// savepoint of that one: its actions are dropped if it fails, else they
/// wait for the outer one.
///
/// # Errors
///
/// `commit`'s.
///
/// # Panics
///
/// If `commit` does: it rolls back, and the panic goes on.
pub fn transaction<R, E>(commit: impl FnOnce() -> Result<R, E>) -> Result<R, E> {
    let mut commit = Some(commit);
    let mut result = None;
    transact(&mut || {
        result = commit.take().map(|commit| commit());
        matches!(result, Some(Ok(_)))
    });
    result.expect("a transaction runs its body once")
}

/// [`transaction`], whatever its result's type: `commit` runs the body and
/// says whether it committed.
fn transact(commit: &mut dyn FnMut() -> bool) {
    let nested = QUEUE.with(|queue| {
        let mut queue = queue.borrow_mut();
        if let Some(actions) = queue.as_ref() {
            return Some(actions.len());
        }
        *queue = Some(Vec::new());
        None
    });
    if let Some(at) = nested {
        let savepoint = Savepoint {
            at,
            undo_at: undo_len(),
            released: false,
        };
        if commit() {
            savepoint.release();
        }
        return;
    }
    let mut open = Open { committed: false };
    let committed = commit();
    let actions = QUEUE
        .with(|queue| queue.borrow_mut().take())
        .unwrap_or_default();
    open.committed = committed;
    drop(open);
    if committed {
        for action in actions {
            run(action);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    type Log = Arc<Mutex<Vec<&'static str>>>;

    fn note(log: &Log, what: &'static str) -> Action {
        let log = Arc::clone(log);
        Box::new(move || log.lock().unwrap().push(what))
    }

    fn noted(log: &Log) -> Vec<&'static str> {
        log.lock().unwrap().clone()
    }

    #[test]
    fn an_action_waits_for_the_commit_and_runs_in_order() {
        let log = Log::default();
        let result: Result<(), ()> = transaction(|| {
            after_commit(note(&log, "first"));
            after_commit(note(&log, "second"));
            log.lock().unwrap().push("committing");
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(noted(&log), ["committing", "first", "second"]);
    }

    /// An undo runs, newest first, when the transaction fails or panics, and
    /// is dropped when it commits; a savepoint that rolls back runs only
    /// its own; outside a transaction an undo is dropped.
    #[test]
    fn an_undo_runs_only_when_its_transaction_rolls_back() {
        let log = Log::default();
        let _: Result<(), ()> = transaction(|| {
            on_rollback(note(&log, "kept"));
            Ok(())
        });
        assert_eq!(noted(&log), Vec::<&str>::new(), "committed: dropped");
        let _: Result<(), ()> = transaction(|| {
            on_rollback(note(&log, "older"));
            on_rollback(note(&log, "newer"));
            Err(())
        });
        assert_eq!(noted(&log), ["newer", "older"]);
        log.lock().unwrap().clear();
        let panicked = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _: Result<(), ()> = transaction(|| {
                on_rollback(note(&log, "panicked"));
                panic!("in the transaction")
            });
        }));
        assert!(panicked.is_err());
        assert_eq!(noted(&log), ["panicked"]);
        log.lock().unwrap().clear();
        let _: Result<(), ()> = transaction(|| {
            on_rollback(note(&log, "outer"));
            let _: Result<(), ()> = transaction(|| {
                on_rollback(note(&log, "savepoint"));
                Err(())
            });
            assert_eq!(noted(&log), ["savepoint"], "its own, at once");
            Ok(())
        });
        assert_eq!(noted(&log), ["savepoint"], "the outer committed");
        on_rollback(note(&log, "outside"));
        let _: Result<(), ()> = transaction(|| Err(()));
        assert_eq!(
            noted(&log),
            ["savepoint"],
            "nothing to roll back outside one"
        );
    }

    #[test]
    fn a_rolled_back_transaction_drops_its_actions() {
        let log = Log::default();
        let result: Result<(), &str> = transaction(|| {
            after_commit(note(&log, "never"));
            Err("rolled back")
        });
        assert_eq!(result, Err("rolled back"));
        assert_eq!(noted(&log), Vec::<&str>::new());
        // The queue is closed: the next action runs at once.
        after_commit(note(&log, "now"));
        assert_eq!(noted(&log), ["now"]);
    }

    #[test]
    fn a_panicking_transaction_drops_its_actions() {
        let log = Log::default();
        let inner = Arc::clone(&log);
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _: Result<(), ()> = transaction(|| {
                after_commit(note(&inner, "never"));
                panic!("in the transaction");
            });
        }));
        assert!(panicked.is_err());
        after_commit(note(&log, "now"));
        assert_eq!(noted(&log), ["now"]);
    }

    #[test]
    fn outside_a_transaction_an_action_runs_at_once() {
        let log = Log::default();
        after_commit(note(&log, "now"));
        assert_eq!(noted(&log), ["now"]);
    }

    #[test]
    fn a_panicking_action_doesnt_stop_the_others() {
        let log = Log::default();
        let result: Result<(), ()> = transaction(|| {
            after_commit(Box::new(|| panic!("an action")));
            after_commit(note(&log, "after it"));
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(noted(&log), ["after it"]);
    }

    #[test]
    fn an_action_that_queues_another_runs_it_at_once() {
        let log = Log::default();
        let inner = Arc::clone(&log);
        let result: Result<(), ()> = transaction(|| {
            after_commit(Box::new(move || {
                inner.lock().unwrap().push("outer");
                after_commit(note(&inner, "queued by it"));
            }));
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(noted(&log), ["outer", "queued by it"]);
    }

    /// Calls that share the caller's transaction share its queue: their
    /// actions commit, or are dropped, together.
    #[test]
    fn a_nested_transaction_shares_the_outer_ones_fate() {
        let log = Log::default();
        let result: Result<(), &str> = transaction(|| {
            let inner: Result<(), &str> = transaction(|| {
                after_commit(note(&log, "inner"));
                Ok(())
            });
            assert!(inner.is_ok());
            assert_eq!(
                noted(&log),
                Vec::<&str>::new(),
                "not before the outer commits"
            );
            Err("the outer rolls back")
        });
        assert!(result.is_err());
        assert_eq!(noted(&log), Vec::<&str>::new());
        let result: Result<(), ()> = transaction(|| {
            let _: Result<(), ()> = transaction(|| {
                after_commit(note(&log, "inner"));
                Ok(())
            });
            after_commit(note(&log, "outer"));
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(noted(&log), ["inner", "outer"]);
    }

    /// A nested transaction that fails is a savepoint rolled back: its
    /// actions are dropped, and the outer one's still run when it commits.
    #[test]
    fn a_failed_nested_transactions_actions_are_dropped() {
        let log = Log::default();
        let result: Result<(), ()> = transaction(|| {
            after_commit(note(&log, "before"));
            let inner: Result<(), &str> = transaction(|| {
                after_commit(note(&log, "rolled back"));
                Err("the savepoint rolls back")
            });
            assert!(inner.is_err());
            after_commit(note(&log, "after"));
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(noted(&log), ["before", "after"]);
    }

    /// The same for a nested transaction that panics, the panic caught.
    #[test]
    fn a_panicking_nested_transactions_actions_are_dropped() {
        let log = Log::default();
        let result: Result<(), ()> = transaction(|| {
            after_commit(note(&log, "before"));
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                let _: Result<(), ()> = transaction(|| {
                    after_commit(note(&log, "rolled back"));
                    panic!("the inner panics");
                });
            }));
            assert!(panicked.is_err());
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(noted(&log), ["before"]);
    }

    #[test]
    fn another_threads_action_isnt_deferred_into_this_transaction() {
        let log = Log::default();
        let result: Result<(), &str> = transaction(|| {
            let other = Arc::clone(&log);
            std::thread::spawn(move || after_commit(note(&other, "other thread")))
                .join()
                .unwrap();
            assert_eq!(noted(&log), ["other thread"], "ran at once there");
            Err("this one rolls back")
        });
        assert!(result.is_err());
        assert_eq!(noted(&log), ["other thread"]);
    }
}
