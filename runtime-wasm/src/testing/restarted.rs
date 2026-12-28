//! A member whose worker ends and starts again: its node on OPFS and its
//! keystore in IndexedDB, for the test that ends it around the write of an
//! invite's or a join's secret (harness/browser).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::host::HostError;
use crate::storage::{MEMORY_VFS, OPFS_VFS, OpfsStorage};

thread_local! {
    /// This worker's member, with its files.
    static MEMBER: RefCell<Option<(Rc<TestMember>, Option<OpfsStorage>)>> =
        const { RefCell::new(None) };
}

/// Open member `name` with `settings`: on OPFS and IndexedDB, or `in_memory`,
/// gone with its worker. `human` asks for the human's handle, and then there
/// is no test's human: a node has one token for its human.
#[wasm_bindgen(js_name = memberOpen)]
pub async fn member_open(
    name: String,
    settings: String,
    in_memory: bool,
    human: bool,
) -> Result<(), JsValue> {
    let keys = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(|e| HostError::Storage(crate::storage::backend(e)))?;
    let (member, files) = if in_memory {
        let member =
            TestMember::open_on(keys, MEMORY_VFS, &Empty, &settings, human, !human).await?;
        (member, None)
    } else {
        let opfs = OpfsStorage::install().await?;
        let member =
            TestMember::open_on(keys, OPFS_VFS, &opfs.files, &settings, human, !human).await?;
        (member, Some(opfs))
    };
    MEMBER.set(Some((Rc::new(member), files)));
    Ok(())
}

/// A call as the member's test human ([`TestMember::as_test_human`]).
#[wasm_bindgen(js_name = memberCall)]
pub async fn member_call(method: String, target: String, body: String) -> Result<String, JsError> {
    member()?.as_test_human(method, target, body).await
}

/// A call through the agent's handle.
#[wasm_bindgen(js_name = memberAgent)]
pub async fn member_agent(method: String, target: String, body: String) -> Result<String, JsError> {
    let member = member()?;
    let agent = member
        .agent
        .as_ref()
        .ok_or_else(|| JsError::new("no handle"))?;
    Ok(agent.call(method, target, body).await)
}

/// A call through the human's handle, for the human's port only.
#[wasm_bindgen(js_name = memberHuman)]
pub async fn member_human(method: String, target: String, body: String) -> Result<String, JsError> {
    let member = member()?;
    let human = member
        .human
        .as_ref()
        .ok_or_else(|| JsError::new("no handle"))?;
    Ok(human.call(method, target, body).await)
}

pub(super) fn member() -> Result<Rc<TestMember>, JsError> {
    MEMBER
        .with_borrow(|m| m.as_ref().map(|(member, _)| Rc::clone(member)))
        .ok_or_else(|| JsError::new("not open"))
}

/// Have `tell` called when this module ends ([`crate::end::on_end`]).
#[wasm_bindgen(js_name = moduleOnEnd)]
pub fn module_on_end(tell: js_sys::Function) {
    crate::end::on_end(tell);
}

/// Panic, in a task or a call, outside a transaction or in one that has
/// written 2,000 rows to the runtime's database. The message holds `SECRET`,
/// which nothing may show.
#[wasm_bindgen(js_name = memberPanic)]
pub async fn member_panic(in_task: bool, in_transaction: bool) -> Result<(), JsError> {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};

    let member = member()?;
    let node = member
        .node
        .as_ref()
        .ok_or_else(|| JsError::new("stopped"))?;
    let databases = node
        .inner()
        .databases()
        .ok_or_else(|| JsError::new("stopped"))?;
    let work = async move {
        if in_transaction {
            let _ = databases.store().transaction(|tx| {
                for n in 0..2000 {
                    let row = [
                        SqlValue::Text(format!("uncommitted/{n}")),
                        SqlValue::Text("x".repeat(300)),
                    ];
                    tx.execute("INSERT INTO kv VALUES (?, ?)", &row)?;
                }
                panic!("a row of SECRET");
                #[allow(unreachable_code)]
                Ok(())
            });
        }
        panic!("SECRET");
    };
    if in_task {
        crate::end::spawn(work);
        // The call itself ends with the module, unanswered.
        crate::end::guarded(std::future::pending::<()>()).await;
        Ok(())
    } else {
        work.await;
        Ok(())
    }
}

/// How many keys of the runtime's `kv` start with `prefix`, and what SQLite's
/// integrity check says of both databases.
#[wasm_bindgen(js_name = memberStored)]
pub fn member_stored(prefix: &str) -> Result<String, JsError> {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};

    let member = member()?;
    let node = member
        .node
        .as_ref()
        .ok_or_else(|| JsError::new("stopped"))?;
    let databases = node
        .inner()
        .databases()
        .ok_or_else(|| JsError::new("stopped"))?;
    let (rows, sound) = databases
        .store()
        .transaction(|tx| {
            let like = [SqlValue::Text(format!("{prefix}%"))];
            let rows = tx.query("SELECT COUNT(*) FROM kv WHERE key LIKE ?", &like)?;
            Ok((rows, tx.query("PRAGMA integrity_check", &[])?))
        })
        .map_err(js)?;
    let (SqlValue::Integer(rows), SqlValue::Text(sound)) = (&rows[0][0], &sound[0][0]) else {
        return Err(JsError::new("not a count and a text"));
    };
    Ok(json!({"rows": rows, "sound": sound}).to_string())
}

/// Make the member's files fail as [`file_faults`](super) says, from its
/// `nth` call on.
#[wasm_bindgen(js_name = memberFilesFail)]
pub fn member_files_fail(nth: u32, mode: &str) {
    faults_arm(nth, mode);
}

/// Never return, as code that hangs: the module first ends if `ended`, so the
/// page knows, or says nothing. The loop calls JavaScript if `calls`, and
/// otherwise never leaves the module: WebKit may not end that one.
#[wasm_bindgen(js_name = memberHang)]
pub fn member_hang(ended: bool, calls: bool) {
    step("memberHang", "hangs from here on");
    if ended {
        crate::end::end(crate::end::Why::Panicked);
    }
    loop {
        if calls {
            js_sys::Date::now();
        }
        std::hint::spin_loop();
    }
}

/// Every word a module can give for its end ([`crate::end::Why`]).
#[wasm_bindgen(js_name = endWords)]
pub fn end_words() -> Vec<String> {
    crate::end::Why::ALL
        .map(|why| why.as_str().to_owned())
        .into()
}
