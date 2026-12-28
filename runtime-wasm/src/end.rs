//! How a module ends for good, short of its host stopping the node.
//!
//! A panic aborts the module, but only what was running: a call, or one step
//! of a task. The next call or timer would go on with whatever memory the
//! panic left. And a node whose database can't be relied on any more has ended
//! ([`Node::outcome_unknown`](agentconnect_runtime::node::Node::outcome_unknown)),
//! which nothing tells the page. So the first of either ends the module: no
//! call through a handle is answered, no task of its takes another step, and
//! the host is told once, by a fixed word. It ends the worker, and opens the
//! node again in a new one (`js/supervisor.js`).
//!
//! What stops a module without a panic (no stack or memory left) runs no hook:
//! the worker's script sees that as an error of `WebAssembly` (`js/worker.js`).

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use agentconnect_core::provider::Trouble;
use agentconnect_runtime::identity::IdentityError;
use agentconnect_runtime::node::NodeError;
use agentconnect_runtime::platform::StorageError;
use wasm_bindgen::JsValue;

use crate::host::HostError;

/// Why a module ended, or opened no node. The page's script has what helps for
/// each (`HELP` in `js/supervisor.js`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A panic.
    Panicked,
    /// The storage has no room.
    Full,
    /// Reading or writing the storage fails.
    Storage,
    /// A database's file is damaged, or isn't one under this key.
    Damaged,
    /// Another worker or tab has the storage, or one that is going away.
    Held,
    /// Part of what was stored is gone.
    Lost,
    /// The member that was asked for isn't stored.
    Gone,
    /// Another member than the one that was asked for is stored.
    Another,
    /// The databases are of another version of the runtime.
    Version,
    /// The settings are refused.
    Settings,
    /// Anything else.
    Other,
}

impl Why {
    /// Every one, for the test that the page's script knows them.
    pub const ALL: [Self; 11] = [
        Self::Panicked,
        Self::Full,
        Self::Storage,
        Self::Damaged,
        Self::Held,
        Self::Lost,
        Self::Gone,
        Self::Another,
        Self::Version,
        Self::Settings,
        Self::Other,
    ];

    /// Its word for the host.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Panicked => "panicked",
            Self::Full => "full",
            Self::Storage => "storage",
            Self::Damaged => "damaged",
            Self::Held => "held",
            Self::Lost => "lost",
            Self::Gone => "gone",
            Self::Another => "another",
            Self::Version => "version",
            Self::Settings => "settings",
            Self::Other => "other",
        }
    }
}

impl From<Trouble> for Why {
    fn from(trouble: Trouble) -> Self {
        match trouble {
            Trouble::Full => Self::Full,
            Trouble::Damaged => Self::Damaged,
            Trouble::Io | Trouble::Refused | Trouble::Busy | Trouble::Moved | Trouble::Other => {
                Self::Storage
            }
        }
    }
}

impl From<&StorageError> for Why {
    fn from(e: &StorageError) -> Self {
        match e {
            StorageError::WrongKey | StorageError::Corrupt(_) => Self::Damaged,
            StorageError::Lost(_) => Self::Lost,
            StorageError::UnknownSchema { .. }
            | StorageError::RetiredSchema { .. }
            | StorageError::RetiredKeys { .. } => Self::Version,
            StorageError::Backend(_) | StorageError::OutcomeUnknown => Self::Storage,
            _ => Self::Other,
        }
    }
}

impl From<&HostError> for Why {
    fn from(e: &HostError) -> Self {
        match e {
            HostError::Held(_) => Self::Held,
            HostError::Gone => Self::Gone,
            HostError::Another => Self::Another,
            HostError::Storage(e) | HostError::Node(NodeError::Storage(e)) => e.into(),
            HostError::Node(NodeError::Core(agentconnect_core::Error::StorageKey)) => Self::Damaged,
            HostError::Node(
                NodeError::Core(agentconnect_core::Error::Storage(_))
                | NodeError::Identity(IdentityError::KeyStore(_)),
            )
            | HostError::Unflushed => Self::Storage,
            HostError::Node(NodeError::Identity(IdentityError::DbKeyMissing)) => Self::Lost,
            HostError::Setting(_)
            | HostError::Config(_)
            | HostError::NotAWorker
            | HostError::Name
            | HostError::Relay(_)
            | HostError::Node(NodeError::NoRelay | NodeError::NativeOnly(_)) => Self::Settings,
            _ => Self::Other,
        }
    }
}

impl From<HostError> for JsValue {
    /// An `Error` whose `why` is [`Why`]'s word, which the worker's script
    /// passes on to the page's. Of a database's or the browser's own words
    /// about what is stored it has none.
    fn from(e: HostError) -> Self {
        let why = Why::from(&e);
        let text = match why {
            Why::Full | Why::Storage | Why::Damaged => "the stored data can't be used".to_owned(),
            _ => e.to_string(),
        };
        let error = js_sys::Error::new(&text);
        let _ = js_sys::Reflect::set(&error, &"why".into(), &why.as_str().into());
        error.into()
    }
}

thread_local! {
    static ENDED: Cell<Option<Why>> = const { Cell::new(None) };
    static TELL: RefCell<Option<js_sys::Function>> = const { RefCell::new(None) };
}

/// Has the host told of this module's end: `tell` is called with [`Why`]'s
/// word, at most once, from inside whatever ended it, so it must not call the
/// module. Panics are watched from here on, and it also gets the place of one
/// (`file:line`), never the message, which can hold data. The place is for the
/// page to log: the worker is ended before its own console is read.
pub fn on_end(tell: js_sys::Function) {
    TELL.set(Some(tell));
    agentconnect_core::panic::install_hook(|_, file, line| {
        end_at(Why::Panicked, Some(&format!("{file}:{line}")));
    });
}

/// The module has ended.
pub fn end(why: Why) {
    end_at(why, None);
}

fn end_at(why: Why, place: Option<&str>) {
    if ENDED.get().is_some() {
        return;
    }
    ENDED.set(Some(why));
    // Not borrowed twice: only `on_end` changes it.
    TELL.with(|tell| {
        if let Ok(tell) = tell.try_borrow()
            && let Some(tell) = tell.as_ref()
        {
            let _ = tell.call2(&JsValue::NULL, &why.as_str().into(), &place.into());
        }
    });
}

/// Why the module has ended, if it has.
#[must_use]
pub fn ended() -> Option<Why> {
    ENDED.get()
}

/// `work`, which takes no further step once the module has ended, and then
/// never gives anything.
pub(crate) async fn guarded<F: Future>(work: F) -> F::Output {
    let mut work = pin!(work);
    poll_fn(|cx| match ended() {
        Some(_) => Poll::Pending,
        None => work.as_mut().poll(cx),
    })
    .await
}

/// Runs `task` on the event loop, [`guarded`].
pub(crate) fn spawn(task: impl Future<Output = ()> + 'static) {
    wasm_bindgen_futures::spawn_local(guarded(task));
}
