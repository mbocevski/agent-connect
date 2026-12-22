//! The calls a host has under way on a node (`Node.call`), so the node's
//! stop can end them.
//!
//! A call runs on the host's own thread and may wait on the relay for up to
//! 30 s. Nothing on the Python side can end it there, so a stop would leave
//! the host's thread waiting that long. Instead the stop drops every call
//! where it waits, and goes on once each has let go of the node.
//!
//! That is what a crash at that point would do to the store. What must
//! outlast the wait, a route records before it (a human's SAS mismatch, an
//! invite being registered), and the next start or connect finishes it.
//! What it records only after the answer (an invite's revocation, a
//! withdrawal still queued behind a publish) isn't done: the caller hears
//! that the call was interrupted, and asks again. What a route holds only in
//! memory, it lets go of as it is dropped. The API's server drops a request the same way, once its stop's
//! grace is over.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;

/// A node's calls under way, and whether its stop has begun.
#[derive(Debug)]
pub(super) struct Calls {
    stopping: watch::Sender<bool>,
    active: watch::Sender<usize>,
}

impl Calls {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            stopping: watch::Sender::new(false),
            active: watch::Sender::new(0),
        })
    }

    /// Count a call as under way, until what this returns is dropped.
    /// `None` once the stop has begun: the call isn't run.
    pub(super) fn begin(self: &Arc<Self>) -> Option<UnderWay> {
        self.active.send_modify(|n| *n += 1);
        let call = UnderWay(Arc::clone(self));
        // Counted first, then the stop read: a stop that began in between
        // either waits for this call or is seen here.
        (!*self.stopping.borrow()).then_some(call)
    }

    /// Begin the stop: no call begins from now on, and each under way ends
    /// where it waits.
    pub(super) fn stop(&self) {
        self.stopping.send_replace(true);
    }

    /// Resolves once no call is under way. After [`Calls::stop`] that is as
    /// soon as each has finished the step it is in.
    pub(super) async fn ended(&self) {
        // The sender is `self`'s, so the wait can't fail.
        let _ = self.active.subscribe().wait_for(|n| *n == 0).await;
    }
}

/// One call under way.
#[derive(Debug)]
pub(super) struct UnderWay(Arc<Calls>);

impl UnderWay {
    /// What `call` resolves to, or `None` if the stop began while it
    /// waited: it is dropped there. One that can finish without waiting
    /// does, stop or not.
    pub(super) async fn run<F: Future>(&self, call: F) -> Option<F::Output> {
        let mut stopping = self.0.stopping.subscribe();
        tokio::select! {
            biased;
            answer = call => Some(answer),
            _ = stopping.wait_for(|s| *s) => None,
        }
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.0.active.send_modify(|n| *n -= 1);
    }
}
