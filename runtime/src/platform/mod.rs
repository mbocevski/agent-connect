//! The platform seams the runtime is written against (ADR-011 §2). Each
//! trait has a test implementation here; native ones are here where they
//! are thin, and the rest come with the hosts.
//!
//! | Seam | Test | Native |
//! | --- | --- | --- |
//! | [`Storage`] | [`MemoryStorage`] | [`SqlCipherStorage`] |
//! | [`KeyStore`] | [`MemoryKeyStore`] | [`FileKeyStore`], [`KeyringKeyStore`], as the config picks ([`open_keystore`]) |
//! | [`Transport`] | [`MemoryTransport`] | [`NativeTransport`] |
//! | [`PinnedTransport`] (not every host has it) | [`MemoryPinnedTransport`] | [`NativeTransport`] |
//! | [`Clock`] and [`Timer`] | [`FakeClock`] and [`ManualTimer`] | [`SystemClock`] and [`TokioTimer`] |
//! | [`Spawn`] | [`LocalSpawn`] | [`TokioSpawn`] |
//! | [`Failpoints`] | [`ArmedFailpoints`] | [`NoFailpoints`] |

mod failpoints;
#[cfg(all(feature = "native", unix))]
mod file_keystore;
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
mod keyring_keystore;
mod keystore;
#[cfg(all(feature = "native", unix))]
pub(crate) mod keystore_record;
#[cfg(feature = "native")]
mod native;
pub(crate) mod open_keystore;
mod pinned;
#[cfg(feature = "native")]
pub mod proxy;
mod spawn;
pub(crate) mod storage;
mod timer;
mod transport;
#[cfg(feature = "native")]
mod tunnel;

pub use agentconnect_core::clock::{Clock, FakeClock, SystemClock};
pub use failpoints::{Action, ArmedFailpoints, FailpointError, Failpoints, NoFailpoints};
#[cfg(all(feature = "native", unix))]
pub use file_keystore::FileKeyStore;
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub use keyring_keystore::{KeyringKeyStore, keyring_usable};
pub use keystore::{KeyStore, KeyStoreError, MemoryKeyStore};
#[cfg(feature = "native")]
pub use native::{NativeConnection, NativeTransport};
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub use open_keystore::open_keystore;
pub use open_keystore::{
    FILE as FILE_KEYSTORE, KEYRING as KEYRING_KEYSTORE, pick_keystore, resolve_keystore,
};
#[cfg(all(feature = "native", any(target_os = "linux", target_os = "macos")))]
pub(crate) use open_keystore::{OpenKeyring, open_keystore_with, usable_for};
pub use pinned::{MemoryPinnedTransport, PinnedRequest, PinnedTransport};
#[cfg(feature = "native")]
pub use spawn::TokioSpawn;
pub use spawn::{LocalSpawn, Spawn, Task};
#[cfg(feature = "native")]
pub(crate) use storage::private_file;
pub use storage::{
    CoreHeld, Executed, POISONED, Rows, SqlValue, Storage, StorageError, Tx, UNDER_CORE_LOCK,
    core_client_held, in_transaction,
};
#[cfg(feature = "sqlite")]
pub use storage::{MemoryStorage, SqlCipherStorage};
#[cfg(feature = "native")]
pub use timer::TokioTimer;
pub use timer::{ManualTimer, Timer};
pub use transport::{
    CertificateRefusal, Connection, HttpRequest, HttpResponse, MAX_BODY, MAX_WS_MESSAGE,
    MemoryConnection, MemoryTransport, Peer, Traffic, Transport, TransportError,
    origin as url_origin,
};
