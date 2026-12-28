//! The crash test of the node's own receive on the browser's storage
//! (ADR-004, ADR-011 phase 4; harness/browser): the member's worker stops for
//! good at a failpoint of its node or of the core, or before a call on OPFS's
//! files, while the node runs against the relay. The page ends it there and
//! opens the member again in a new worker.

use agentconnect_core::failpoint::{Action as CoreAction, POINTS};
use agentconnect_runtime::platform::{Action, SqlValue, Storage as _};

use super::crash::{file_calls, stop_here, watch_files};
use super::restarted::member;
use super::*;

/// Every failpoint of the open member's node, and of its core as
/// `core.<point>`.
#[wasm_bindgen(js_name = memberPoints)]
pub fn member_points() -> Result<String, JsError> {
    let member = member()?;
    let node = running(&member)?;
    let core = POINTS.iter().map(|p| format!("core.{p}"));
    let points: Vec<String> = node
        .failpoints_for_tests()
        .points()
        .iter()
        .map(|p| (*p).to_owned())
        .chain(core)
        .collect();
    Ok(json!(points).to_string())
}

type Running = agentconnect_runtime::node::Node<BrowserTransport, BrowserTimer>;

fn running(member: &TestMember) -> Result<&Running, JsError> {
    let node = member.node.as_ref();
    Ok(node.ok_or_else(|| JsError::new("stopped"))?.inner())
}

/// Stop this worker for good on the next pass of `point`, one of
/// [`member_points`].
#[wasm_bindgen(js_name = memberStopAt)]
pub fn member_stop_at(point: &str) -> Result<(), JsError> {
    // An armed failpoint panics, inside a transaction if that's where it is.
    // The hook runs before anything unwinds, so the transaction stays open.
    std::panic::set_hook(Box::new(|info| {
        let said = info.to_string();
        match said.split_once("failpoint ") {
            Some((_, point)) => stop_here(point),
            None => web_sys::console::error_1(&said.into()),
        }
    }));
    let member = member()?;
    let node = running(&member)?;
    match point.strip_prefix("core.") {
        Some(core) => node.arm_core_for_tests(core, CoreAction::Panic),
        None => node.failpoints_for_tests().arm(point, Action::Crash, 1),
    }
    .map_err(js)
}

/// Stop this worker for good before the `nth` call from here on that changes
/// a file (0: at none), a write half done if `half`.
#[wasm_bindgen(js_name = memberStopAtFileCall)]
pub fn member_stop_at_file_call(nth: u32, half: bool) {
    watch_files(nth, half);
}

/// How many calls changed a file since `memberStopAtFileCall`.
#[wasm_bindgen(js_name = memberFileCalls)]
#[must_use]
pub fn member_file_calls() -> u32 {
    file_calls()
}

/// What the member has of a group: its view of it, the inbox and the group's
/// events in order, what the core's journal still holds of any group, and
/// SQLite's check of the runtime's database.
#[wasm_bindgen(js_name = memberHolds)]
pub fn member_holds(group_id: &str) -> Result<String, JsError> {
    let member = member()?;
    let view = member.state_fingerprint(group_id)?;
    let databases = running(&member)?
        .databases()
        .ok_or_else(|| JsError::new("stopped"))?;
    let of_group = [SqlValue::Text(group_id.to_owned())];
    let read = |sql: &str, args: &[SqlValue]| -> Result<Vec<Value>, JsError> {
        let rows = databases
            .store()
            .transaction(|tx| tx.query(sql, args))
            .map_err(js)?;
        rows.iter()
            .map(|row| match row.first() {
                Some(SqlValue::Text(text)) => {
                    Ok(serde_json::from_str(text).unwrap_or_else(|_| json!(text)))
                }
                other => Err(js(format!("not text: {other:?}"))),
            })
            .collect()
    };
    let unconsumed = databases
        .client()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .journal_pending()
        .map_err(js)?
        .len();
    Ok(json!({
        "view": view,
        "inbox": read(
            "SELECT json_array(sender, msg_id, state) FROM inbox WHERE group_id = ? ORDER BY seq",
            &of_group,
        )?,
        "events": read(
            "SELECT json_array(type, json(data)) FROM events WHERE group_id = ? ORDER BY seq",
            &of_group,
        )?,
        "unconsumed": unconsumed,
        "integrity": read("PRAGMA integrity_check", &[])?,
    })
    .to_string())
}
