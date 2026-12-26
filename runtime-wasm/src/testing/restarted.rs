//! A member whose worker ends and starts again: its node on OPFS and its
//! keystore in IndexedDB, for the test that ends it around the write of an
//! invite's or a join's secret (harness/browser).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::storage::{MEMORY_VFS, OPFS_VFS, OpfsStorage};

thread_local! {
    /// This worker's member, with its files.
    static MEMBER: RefCell<Option<(Rc<TestMember>, Option<OpfsStorage>)>> =
        const { RefCell::new(None) };
}

/// Open member `name` with `settings` and a test's human: on OPFS and
/// IndexedDB, or `in_memory`, gone with its worker.
#[wasm_bindgen(js_name = memberOpen)]
pub async fn member_open(name: String, settings: String, in_memory: bool) -> Result<(), JsError> {
    let keys = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let (member, files) = if in_memory {
        let member = TestMember::open_on(keys, MEMORY_VFS, &Empty, &settings, false, true).await?;
        (member, None)
    } else {
        let opfs = OpfsStorage::install().await.map_err(js)?;
        let member =
            TestMember::open_on(keys, OPFS_VFS, &opfs.files, &settings, false, true).await?;
        (member, Some(opfs))
    };
    MEMBER.set(Some((Rc::new(member), files)));
    Ok(())
}

/// A call as the member's test human ([`TestMember::as_test_human`]).
#[wasm_bindgen(js_name = memberCall)]
pub async fn member_call(method: String, target: String, body: String) -> Result<String, JsError> {
    let member = MEMBER.with_borrow(|m| m.as_ref().map(|(member, _)| Rc::clone(member)));
    let member = member.ok_or_else(|| JsError::new("not open"))?;
    member.as_test_human(method, target, body).await
}
