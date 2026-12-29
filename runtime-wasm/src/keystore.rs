//! The browser's [`KeyStore`] (ADR-011 phase 4b): the runtime's secrets
//! (`identity`, `instance`, the database keys) wrapped by a non-extractable
//! AES-GCM WebCrypto key that IndexedDB keeps, each blob bound to its name.
//!
//! The seam is synchronous and WebCrypto and IndexedDB are not, so the
//! keystore unwraps every secret when it opens ([`BrowserKeyStore::open`]),
//! keeps them in this module's memory in [`Zeroizing`] buffers, answers from
//! there, and writes behind: a change is durable once
//! [`BrowserKeyStore::flush`] has returned, or [`KeyStore::durable`], which
//! a running node waits for before it tells anyone of an invite or a join.
//! An invite's or a join's secret counts as deleted only once its record is
//! gone: until then a deletion answers that it isn't written yet. Until a
//! flush the keystore has unflushed writes, and the browser host
//! ([`crate::host::BrowserHost`]) refuses to connect or open storage: a
//! database key that never reached IndexedDB would make the database
//! unreadable.
//!
//! A wrapping key is made once, and when two tabs make one at once, the one
//! stored first is the one both use. One that is gone while wrapped secrets
//! remain (site data cleared, a profile half restored) is lost state,
//! reported, never made again over them. A stored key this keystore never
//! makes (extractable, another algorithm, more usages) is refused, not
//! used. A plaintext crosses into page
//! JavaScript only inside WebCrypto's calls (`js/keystore.js`), which
//! overwrites its copies, and nothing the module exports returns a secret.
//! That is no barrier to page code: the wrapping key is non-extractable,
//! not unusable, so any code in the page's origin can open the store and
//! decrypt it, runtime running or not (SPEC §12). The wrapping covers a
//! reader of the stored records alone. Nor does it stop a rollback: whoever
//! can write the store can put older blobs back under the same names. It
//! holds only an agent's identity, never a human's `IK` (ADR-011 §7): the
//! module can't import one.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use agentconnect_runtime::platform::{KeyStore, KeyStoreError};
use agentconnect_runtime::send::BoxFuture;
use js_sys::{Array, Function, Reflect, Uint8Array};
use tokio::sync::oneshot;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

#[wasm_bindgen(module = "/js/keystore.js")]
extern "C" {
    #[wasm_bindgen(js_name = ksOpen, catch)]
    async fn ks_open(name: &str, in_memory: bool, make: bool) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksMarked, catch)]
    async fn ks_marked(name: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksMark, catch)]
    async fn ks_mark(name: &str, make: bool) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksDelete, catch)]
    async fn ks_delete(name: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksNewKey, catch)]
    async fn ks_new_key() -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksWrap, catch)]
    async fn ks_wrap(key: &JsValue, name: &str, plain: &Uint8Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksUnwrap, catch)]
    async fn ks_unwrap(
        key: &JsValue,
        name: &str,
        iv: &JsValue,
        ct: &JsValue,
    ) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = ksKeyIsSound)]
    fn ks_key_is_sound(key: &JsValue) -> bool;
    #[cfg(feature = "testing")]
    #[wasm_bindgen(js_name = ksExportable)]
    async fn ks_exportable(key: &JsValue) -> JsValue;
}

fn backend(why: impl Into<String>) -> KeyStoreError {
    KeyStoreError::Backend(why.into())
}

fn js_failure(e: &JsValue) -> KeyStoreError {
    let why = e
        .dyn_ref::<js_sys::Error>()
        .map(|e| String::from(e.message()))
        .unwrap_or_else(|| "a browser storage call failed".into());
    backend(why)
}

/// Call `method` on a JavaScript object and await the promise it returns.
async fn call(target: &JsValue, method: &str, args: &[JsValue]) -> Result<JsValue, KeyStoreError> {
    let f: Function = Reflect::get(target, &method.into())
        .map_err(|e| js_failure(&e))?
        .dyn_into()
        .map_err(|e| js_failure(&e))?;
    let promise = f
        .apply(target, &args.iter().collect::<Array>())
        .map_err(|e| js_failure(&e))?;
    JsFuture::from(js_sys::Promise::from(promise))
        .await
        .map_err(|e| js_failure(&e))
}

/// Closes the database under `records`: one that is open can't be deleted.
fn close(records: &JsValue) {
    if let Ok(close) = Reflect::get(records, &"close".into())
        && let Ok(close) = close.dyn_into::<Function>()
    {
        let _ = close.call0(records);
    }
}

/// Whether a deletion of the keystore `name` began and didn't finish. None is
/// made.
///
/// # Errors
///
/// [`KeyStoreError::Backend`] if the browser refuses.
pub async fn is_marked(name: &str) -> Result<bool, KeyStoreError> {
    let marked = ks_marked(name).await.map_err(|e| js_failure(&e))?;
    Ok(marked.is_truthy())
}

/// Deletes every key of the keystore `name`, in one step, and leaves a mark by
/// which each later start knows that the member is being deleted. A keystore
/// that isn't there is made for it with `make`, and else none is.
///
/// # Errors
///
/// [`KeyStoreError::Backend`] if the browser refuses: then nothing is deleted.
pub async fn mark(name: &str, make: bool) -> Result<(), KeyStoreError> {
    ks_mark(name, make).await.map_err(|e| js_failure(&e))?;
    Ok(())
}

/// Deletes the keystore `name`, its mark too: done when it is gone.
///
/// # Errors
///
/// [`KeyStoreError::Backend`] if the browser refuses.
pub async fn delete(name: &str) -> Result<(), KeyStoreError> {
    ks_delete(name).await.map_err(|e| js_failure(&e))?;
    Ok(())
}

/// The secrets that end while the node runs. The runtime keeps the name of one
/// that it can't delete on a list, and tries it again at each housekeeping and
/// each start, so it hears "not yet" until the record is gone: a worker that
/// ends before leaves no secret behind for good (SPEC §6.3).
const ENDS: [&str; 2] = ["invite/", "join/"];

/// The entries a browser member keeps: its agent identity, its instance and
/// the database keys, and the secrets of its invites and joins. Never a
/// human's `IK` (ADR-011 §7).
fn kept(name: &str) -> bool {
    matches!(name, "identity" | "instance")
        || ["db_key", "invite/", "join/"]
            .iter()
            .any(|kind| name.starts_with(kind))
}

fn check(name: &str) -> Result<(), KeyStoreError> {
    if kept(name) {
        return Ok(());
    }
    Err(backend(format!("a browser member keeps no {name:?}")))
}

/// SPEC §12, the browser member: the module trusts `crypto.getRandomValues`
/// completely, so before a key is made it checks the source isn't broken:
/// two 32-byte draws, neither all zeros and not equal. A polyfill that
/// returns without filling the array fails it. The draws are the source's
/// own (`getrandom`), not the DRBG's it seeds: two DRBG outputs differ even
/// from an all-zero seed.
///
/// # Errors
///
/// [`KeyStoreError::Backend`] if the source is broken or unavailable.
pub fn check_randomness() -> Result<(), KeyStoreError> {
    let broken = || backend("the browser's randomness source is broken");
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    getrandom::fill(&mut a).map_err(|_| broken())?;
    getrandom::fill(&mut b).map_err(|_| broken())?;
    if a == [0; 32] || b == [0; 32] || a == b {
        return Err(broken());
    }
    Ok(())
}

/// The browser objects of an open keystore: they can't leave this (the
/// page's only) thread, so the keystore holds a number for them.
struct Handles {
    records: JsValue,
    key: JsValue,
}

thread_local! {
    static OPEN: RefCell<HashMap<u64, Handles>> = RefCell::new(HashMap::new());
    static NEXT: Cell<u64> = const { Cell::new(0) };
}

#[derive(Default)]
struct State {
    secrets: BTreeMap<String, Zeroizing<Vec<u8>>>,
    /// Names changed since the last flush, each with how often, so a flush
    /// that raced a later change leaves the name dirty.
    dirty: BTreeMap<String, u64>,
    closed: bool,
}

/// The browser's [`KeyStore`]; see the module docs.
pub struct BrowserKeyStore {
    shared: Shared,
}

/// What a flush needs, also one that runs on its own.
#[derive(Clone)]
struct Shared {
    id: u64,
    state: Arc<Mutex<State>>,
    /// Held by the flush that is writing: of two at once, the one with the
    /// older value could otherwise write last.
    writing: Arc<tokio::sync::Mutex<()>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open_state(&self) -> Result<MutexGuard<'_, State>, KeyStoreError> {
        let state = self.lock();
        if state.closed {
            return Err(backend("the keystore is closed"));
        }
        Ok(state)
    }

    fn change(state: &mut State, name: &str) {
        *state.dirty.entry(name.to_owned()).or_default() += 1;
    }

    /// See [`BrowserKeyStore::flush`].
    async fn flush(&self) -> Result<(), KeyStoreError> {
        let _writing = self.writing.lock().await;
        let (records, key) = OPEN
            .with(|o| {
                o.borrow()
                    .get(&self.id)
                    .map(|h| (h.records.clone(), h.key.clone()))
            })
            .ok_or_else(|| backend("the keystore is closed"))?;
        let dirty: Vec<(String, u64)> = self
            .open_state()?
            .dirty
            .iter()
            .map(|(n, v)| (n.clone(), *v))
            .collect();
        for (name, version) in dirty {
            // Closed meanwhile, it holds nothing: that deletes no record.
            let value = self.open_state()?.secrets.get(&name).cloned();
            if let Some(value) = value {
                // A copy for WebCrypto, which overwrites it once used.
                let plain = Uint8Array::from(value.as_slice());
                let wrapped: Array = ks_wrap(&key, &name, &plain)
                    .await
                    .map_err(|e| js_failure(&e))?
                    .dyn_into()
                    .map_err(|e| js_failure(&e))?;
                call(
                    &records,
                    "putRecord",
                    &[name.clone().into(), wrapped.get(0), wrapped.get(1)],
                )
                .await?;
            } else {
                call(&records, "deleteRecord", &[name.clone().into()]).await?;
            }
            let mut state = self.lock();
            if state.dirty.get(&name) == Some(&version) {
                state.dirty.remove(&name);
            }
        }
        Ok(())
    }

    /// Flush on its own, whoever waits for it: the seam's futures are
    /// `Send`, and a browser's objects aren't.
    fn flush_soon(&self) -> oneshot::Receiver<Result<(), KeyStoreError>> {
        let (tx, rx) = oneshot::channel();
        let shared = self.clone();
        crate::end::spawn(async move {
            let _ = tx.send(shared.flush().await);
        });
        rx
    }
}

impl std::fmt::Debug for BrowserKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Names only, never a secret.
        let names: Vec<String> = self.shared.lock().secrets.keys().cloned().collect();
        f.debug_struct("BrowserKeyStore")
            .field("names", &names)
            .finish()
    }
}

impl BrowserKeyStore {
    /// Open the keystore kept in the IndexedDB database `name`, making its
    /// wrapping key on first start, and unwrap its secrets.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`]: the randomness check failed, storage
    /// failed, or the wrapping key is gone or doesn't open a secret (lost
    /// state).
    pub async fn open(name: &str) -> Result<Self, KeyStoreError> {
        Self::open_in(name, false).await
    }

    /// As [`BrowserKeyStore::open`], with `in_memory` for the fast tier in
    /// Node, which has WebCrypto but no IndexedDB.
    pub(crate) async fn open_in(name: &str, in_memory: bool) -> Result<Self, KeyStoreError> {
        Self::found_or_made(name, in_memory, true)
            .await?
            .ok_or_else(|| backend("no keystore was made"))
    }

    /// The keystore kept in the IndexedDB database `name`, if there is one with
    /// a wrapping key. Nothing is made.
    ///
    /// # Errors
    ///
    /// As [`BrowserKeyStore::open`].
    pub async fn find(name: &str) -> Result<Option<Self>, KeyStoreError> {
        Self::found_or_made(name, false, false).await
    }

    async fn found_or_made(
        name: &str,
        in_memory: bool,
        make: bool,
    ) -> Result<Option<Self>, KeyStoreError> {
        check_randomness()?;
        let records = ks_open(name, in_memory, make)
            .await
            .map_err(|e| js_failure(&e))?;
        if records.is_null() {
            return Ok(None);
        }
        let loaded = Self::loaded(&records, make).await;
        if !matches!(loaded, Ok(Some(_))) {
            close(&records);
        }
        loaded
    }

    async fn loaded(records: &JsValue, make: bool) -> Result<Option<Self>, KeyStoreError> {
        let loaded = call(records, "load", &[]).await?;
        let key = Reflect::get(&loaded, &"key".into()).map_err(|e| js_failure(&e))?;
        let stored: Array = Reflect::get(&loaded, &"records".into())
            .map_err(|e| js_failure(&e))?
            .dyn_into()
            .map_err(|e| js_failure(&e))?;
        let key = if key.is_null() || key.is_undefined() {
            if stored.length() > 0 {
                return Err(backend(format!(
                    "lost state: the wrapping key is gone, but {} wrapped secrets remain",
                    stored.length()
                )));
            }
            if !make {
                return Ok(None);
            }
            let made = ks_new_key().await.map_err(|e| js_failure(&e))?;
            // The key stored: this one, or one another tab stored first.
            call(records, "saveKey", std::slice::from_ref(&made)).await?
        } else {
            key
        };
        // One this keystore never makes (extractable, another algorithm,
        // more usages) is refused, not used.
        if !ks_key_is_sound(&key) {
            return Err(backend(
                "the stored wrapping key isn't one this keystore makes: refused",
            ));
        }
        let mut secrets = BTreeMap::new();
        for entry in stored.iter() {
            let entry: Array = entry.dyn_into().map_err(|e| js_failure(&e))?;
            let name = entry
                .get(0)
                .as_string()
                .ok_or_else(|| backend("a wrapped secret without a name"))?;
            let plain: Uint8Array = ks_unwrap(&key, &name, &entry.get(1), &entry.get(2))
                .await
                .map_err(|_| backend("lost state: a wrapped secret doesn't open"))?
                .dyn_into()
                .map_err(|e| js_failure(&e))?;
            let mut secret = Zeroizing::new(vec![0u8; plain.length() as usize]);
            plain.copy_to(&mut secret);
            plain.fill(0, 0, plain.length());
            secrets.insert(name, secret);
        }
        let id = NEXT.with(|n| {
            let id = n.get();
            n.set(id + 1);
            id
        });
        let records = records.clone();
        OPEN.with(|o| o.borrow_mut().insert(id, Handles { records, key }));
        Ok(Some(Self {
            shared: Shared {
                id,
                state: Arc::new(Mutex::new(State {
                    secrets,
                    ..State::default()
                })),
                writing: Arc::default(),
            },
        }))
    }

    /// Whether a change hasn't reached IndexedDB yet.
    #[must_use]
    pub fn has_unflushed_writes(&self) -> bool {
        !self.shared.lock().dirty.is_empty()
    }

    /// Make every change durable: each changed secret is wrapped again and
    /// replaces its blob in one IndexedDB transaction (never deleted first);
    /// a forgotten one's blob is deleted.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Backend`] if a write failed; what wasn't written
    /// stays unflushed.
    pub async fn flush(&self) -> Result<(), KeyStoreError> {
        self.shared.flush().await
    }

    /// Zeroize every secret and forget the browser objects; nothing works
    /// after this. Flush first: unflushed changes are dropped.
    pub fn close(&self) {
        let mut state = self.shared.lock();
        state.secrets.clear();
        state.dirty.clear();
        state.closed = true;
        if let Some(open) = OPEN.with(|o| o.borrow_mut().remove(&self.shared.id)) {
            close(&open.records);
        }
    }

    #[cfg(feature = "testing")]
    pub(crate) fn handles(&self) -> Option<(JsValue, JsValue)> {
        OPEN.with(|o| {
            o.borrow()
                .get(&self.shared.id)
                .map(|h| (h.records.clone(), h.key.clone()))
        })
    }

    #[cfg(feature = "testing")]
    pub(crate) async fn exportable(&self) -> bool {
        let Some((_, key)) = self.handles() else {
            return false;
        };
        ks_exportable(&key).await.is_truthy()
    }
}

impl Drop for BrowserKeyStore {
    fn drop(&mut self) {
        self.close();
    }
}

impl KeyStore for BrowserKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        Ok(self.shared.open_state()?.secrets.get(name).cloned())
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check(name)?;
        let mut state = self.shared.open_state()?;
        state
            .secrets
            .insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
        Shared::change(&mut state, name);
        Ok(())
    }

    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        check(name)?;
        let mut state = self.shared.open_state()?;
        if state.secrets.contains_key(name) {
            return Ok(false);
        }
        state
            .secrets
            .insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
        Shared::change(&mut state, name);
        Ok(true)
    }

    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        let mut state = self.shared.open_state()?;
        let had = state.secrets.remove(name).is_some();
        if had {
            Shared::change(&mut state, name);
        }
        if state.dirty.contains_key(name) {
            // Its record is there until then, and whether this works is known
            // too late to say here.
            drop(self.shared.flush_soon());
            if ENDS.iter().any(|kind| name.starts_with(kind)) {
                return Err(KeyStoreError::Unwritten);
            }
        }
        Ok(had)
    }

    fn durable(&self) -> BoxFuture<'_, Result<(), KeyStoreError>> {
        // Started now: what was changed before this call is in it.
        let flushed = self.shared.flush_soon();
        Box::pin(async {
            flushed
                .await
                .unwrap_or_else(|_| Err(backend("a flush was cut off")))
        })
    }
}
