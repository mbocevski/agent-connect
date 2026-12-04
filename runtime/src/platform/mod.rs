//! The platform seams the runtime is written against (ADR-011 §2). Each
//! trait has a test implementation here; native ones are here where they
//! are thin, and the rest come with the hosts.
//!
//! | Seam | Test | Native |
//! | --- | --- | --- |
//! | [`Storage`] | [`MemoryStorage`] | [`SqlCipherStorage`] |
//! | [`KeyStore`] | [`MemoryKeyStore`] | the host's keyring or file |
//! | [`Transport`] | [`MemoryTransport`] | [`NativeTransport`] |
//! | [`PinnedTransport`] (not every host has it) | [`MemoryPinnedTransport`] | [`NativeTransport`] |
//! | [`Clock`] and [`Timer`] | [`FakeClock`] and [`ManualTimer`] | [`SystemClock`] and [`TokioTimer`] |
//! | [`Spawn`] | [`LocalSpawn`] | [`TokioSpawn`] |
//! | [`Failpoints`] | [`ArmedFailpoints`] | [`NoFailpoints`] |

mod failpoints;
mod keystore;
mod native;
mod pinned;
mod spawn;
mod storage;
mod timer;
mod transport;

pub use agentconnect_core::clock::{Clock, FakeClock, SystemClock};
pub use failpoints::{Action, ArmedFailpoints, FailpointError, Failpoints, NoFailpoints};
pub use keystore::{KeyStore, KeyStoreError, MemoryKeyStore};
pub use native::{MAX_BODY, NativeConnection, NativeTransport};
pub use pinned::{MemoryPinnedTransport, PinnedRequest, PinnedTransport};
pub use spawn::{LocalSpawn, Spawn, Task, TokioSpawn};
pub use storage::{
    Executed, MemoryStorage, Rows, SqlCipherStorage, SqlValue, Storage, StorageError, Tx,
};
pub use timer::{ManualTimer, Timer, TokioTimer};
pub use transport::{
    Connection, HttpRequest, HttpResponse, MemoryConnection, MemoryTransport, Peer, Transport,
    TransportError,
};
