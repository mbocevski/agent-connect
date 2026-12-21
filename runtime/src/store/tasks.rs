//! The task bookkeeping, as the Python store keeps it (`agentconnect.store`,
//! SPEC 9.3, 7.2): the requests this instance sent and which task each
//! granted (`task_requests`, `request_tasks`), the requests it was asked and
//! which of its tasks answered each (`asked_requests`, `answered_tasks`), and
//! the human's decisions on tasks held for approval (`task_decisions`).
//! Each runs in the caller's transaction; their retention is
//! [`super::inbox::forget_hops`] and [`super::policy::task_states_purge`].

use super::{int, opt_text, t, text};
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::{self, Json};

fn i(n: i64) -> SqlValue {
    SqlValue::Integer(n)
}

fn opt(s: Option<&str>) -> SqlValue {
    s.map_or(SqlValue::Null, t)
}

/// A stored JSON list of strings (`json.loads`), as a list.
fn strings(v: &SqlValue, what: &str) -> Result<Vec<String>, StorageError> {
    let raw = text(v, what)?;
    let list: Vec<serde_json::Value> = serde_json::from_str(&raw).map_err(|_| super::bad(what))?;
    Ok(list
        .into_iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect())
}

/// A list of strings as `json.dumps` writes it.
fn dumps(items: &[String]) -> String {
    pyjson::dumps(&Json::Array(
        items.iter().map(|s| Json::String(s.clone())).collect(),
    ))
}

/// Remember a message this instance sent that a peer may answer with a
/// task (`record_request`): the task it names, if any, the identities it
/// asked and, with an instance hint, the one instance.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn record_request(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    task_id: Option<&str>,
    asked: &[&str],
    instance: Option<&str>,
    now: i64,
) -> Result<(), StorageError> {
    let mut asked: Vec<String> = asked.iter().map(|s| (*s).to_owned()).collect();
    asked.sort();
    asked.dedup();
    tx.execute(
        "INSERT OR IGNORE INTO task_requests (group_id, msg_id, task_id, asked, instance, at) \
         VALUES (?, ?, ?, ?, ?, ?)",
        &[
            t(group_id),
            t(msg_id),
            opt(task_id),
            t(&dumps(&asked)),
            opt(instance),
            i(now),
        ],
    )
    .map(drop)
}

/// Whether the request `msg_id` asked that instance of `identity`
/// (`request_asks`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn request_asks(
    tx: &dyn Tx,
    group_id: &str,
    msg_id: &str,
    identity: &str,
    instance: &str,
) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT asked, instance FROM task_requests WHERE group_id = ? AND msg_id = ?",
        &[t(group_id), t(msg_id)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let asked = strings(&row[0], "task_requests.asked")?;
    let hint = opt_text(&row[1], "task_requests.instance")?;
    Ok(asked.iter().any(|a| a == identity) && hint.is_none_or(|h| h == instance))
}

/// The request among `refs` that grants a task update from `responder`
/// (`instance`) about `task_id`, if any (`grant_task`, SPEC 9.3): a request
/// asked the responder, and grants one task per asked member, the one it
/// named, else the first the member answers it with, bound to the instance
/// that answered (recorded here).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn grant_task(
    tx: &mut dyn Tx,
    group_id: &str,
    refs: &[&str],
    responder: &str,
    instance: &str,
    task_id: &str,
    now: i64,
) -> Result<Option<String>, StorageError> {
    for reference in refs {
        let rows = tx.query(
            "SELECT task_id, asked, instance FROM task_requests WHERE group_id = ? AND msg_id = ?",
            &[t(group_id), t(reference)],
        )?;
        let Some(row) = rows.first() else {
            continue;
        };
        let named = opt_text(&row[0], "task_requests.task_id")?;
        let asked = strings(&row[1], "task_requests.asked")?;
        let hint = opt_text(&row[2], "task_requests.instance")?;
        if !asked.iter().any(|a| a == responder) || hint.is_some_and(|h| h != instance) {
            continue;
        }
        let granted = tx.query(
            "SELECT task_id, instance FROM request_tasks \
             WHERE group_id = ? AND msg_id = ? AND responder = ?",
            &[t(group_id), t(reference), t(responder)],
        )?;
        match granted.first() {
            None => {
                if named.is_some_and(|n| n != task_id) {
                    continue;
                }
                tx.execute(
                    "INSERT INTO request_tasks (group_id, msg_id, responder, instance, task_id, at) \
                     VALUES (?, ?, ?, ?, ?, ?)",
                    &[
                        t(group_id),
                        t(reference),
                        t(responder),
                        t(instance),
                        t(task_id),
                        i(now),
                    ],
                )?;
                return Ok(Some((*reference).to_owned()));
            }
            Some(grant) => {
                let task = text(&grant[0], "request_tasks.task_id")?;
                let bound = text(&grant[1], "request_tasks.instance")?;
                if task == task_id && bound == instance {
                    return Ok(Some((*reference).to_owned()));
                }
            }
        }
    }
    Ok(None)
}

/// The adapter this instance's message `msg_id` in the group went out
/// through, while its hop memory lasts (`sent_via`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn sent_via(tx: &dyn Tx, group_id: &str, msg_id: &str) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT adapter FROM sent_via WHERE group_id = ? AND msg_id = ?",
        &[t(group_id), t(msg_id)],
    )?;
    rows.first()
        .map(|r| text(&r[0], "sent_via.adapter"))
        .transpose()
}

/// Remember that this instance's message `msg_id` in the group went out
/// through `adapter` (`record_sent_via`), so a reply to it triggers that
/// adapter; kept if already recorded.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn record_sent_via(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    adapter: &str,
    now: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO sent_via (group_id, msg_id, adapter, at) VALUES (?, ?, ?, ?)",
        &[t(group_id), t(msg_id), t(adapter), SqlValue::Integer(now)],
    )
    .map(drop)
}

/// The request among `refs` that granted `task_id` to `responder`
/// (`granting_request`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn granting_request(
    tx: &dyn Tx,
    group_id: &str,
    refs: &[&str],
    responder: &str,
    task_id: &str,
) -> Result<Option<String>, StorageError> {
    for reference in refs {
        let rows = tx.query(
            "SELECT 1 FROM request_tasks WHERE group_id = ? AND msg_id = ? \
             AND responder = ? AND task_id = ?",
            &[t(group_id), t(reference), t(responder), t(task_id)],
        )?;
        if !rows.is_empty() {
            return Ok(Some((*reference).to_owned()));
        }
    }
    Ok(None)
}

/// The member running `task_id` for this instance, identity and instance,
/// if exactly one is known (`task_owner`, SPEC 9.3).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_owner(
    tx: &dyn Tx,
    group_id: &str,
    task_id: &str,
) -> Result<Option<(String, String)>, StorageError> {
    let rows = tx.query(
        "SELECT DISTINCT responder, instance FROM request_tasks \
         WHERE group_id = ? AND task_id = ? LIMIT 2",
        &[t(group_id), t(task_id)],
    )?;
    match rows.as_slice() {
        [row] => Ok(Some((
            text(&row[0], "request_tasks.responder")?,
            text(&row[1], "request_tasks.instance")?,
        ))),
        _ => Ok(None),
    }
}

/// Whether entering `state` triggers (`task_triggers`): the granted task
/// hasn't ended and hasn't triggered on `state` before (SPEC 9.3).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_triggers(
    tx: &dyn Tx,
    group_id: &str,
    request: &str,
    responder: &str,
    state: &str,
) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT triggered, ended FROM request_tasks \
         WHERE group_id = ? AND msg_id = ? AND responder = ?",
        &[t(group_id), t(request), t(responder)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let ended = int(&row[1], "request_tasks.ended")? != 0;
    let triggered = strings(&row[0], "request_tasks.triggered")?;
    Ok(!ended && !triggered.iter().any(|s| s == state))
}

/// The granted task entered `state` (`task_entered`): it triggers on it at
/// most once, and a terminal state ends the task.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_entered(
    tx: &mut dyn Tx,
    group_id: &str,
    request: &str,
    responder: &str,
    state: &str,
    terminal: bool,
) -> Result<(), StorageError> {
    let key = [t(group_id), t(request), t(responder)];
    let rows = tx.query(
        "SELECT triggered FROM request_tasks WHERE group_id = ? AND msg_id = ? AND responder = ?",
        &key,
    )?;
    let Some(row) = rows.first() else {
        return Ok(());
    };
    let mut states = strings(&row[0], "request_tasks.triggered")?;
    states.push(state.to_owned());
    states.sort();
    states.dedup();
    tx.execute(
        "UPDATE request_tasks SET triggered = ?, ended = MAX(ended, ?) \
         WHERE group_id = ? AND msg_id = ? AND responder = ?",
        &[
            t(&dumps(&states)),
            i(i64::from(terminal)),
            t(group_id),
            t(request),
            t(responder),
        ],
    )
    .map(drop)
}

/// This instance runs `task_id` for the request `msg_id` (`record_answered`):
/// the first task update it sent names it.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn record_answered(
    tx: &mut dyn Tx,
    group_id: &str,
    task_id: &str,
    msg_id: &str,
    now: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO answered_tasks (group_id, task_id, msg_id, at) VALUES (?, ?, ?, ?)",
        &[t(group_id), t(task_id), t(msg_id), i(now)],
    )
    .map(drop)
}

/// This instance sent an update of `task_id` (`touch_task`), both rows or
/// neither: while it runs,
/// it and the request it answers outlive [`super::inbox::forget_hops`], so
/// its requester stays known however long it runs (SPEC 7.2).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn touch_task(
    tx: &mut dyn Tx,
    group_id: &str,
    task_id: &str,
    now: i64,
) -> Result<(), StorageError> {
    let args = [i(now), t(group_id), t(task_id)];
    super::savepoint(tx, |tx| {
        tx.execute(
            "UPDATE asked_requests SET at = ? WHERE ended = 0 AND (group_id, msg_id) IN \
         (SELECT group_id, msg_id FROM answered_tasks WHERE group_id = ? AND task_id = ?)",
            &args,
        )?;
        tx.execute(
            "UPDATE answered_tasks SET at = ? WHERE group_id = ? AND task_id = ? AND EXISTS \
         (SELECT 1 FROM asked_requests r WHERE r.group_id = answered_tasks.group_id \
         AND r.msg_id = answered_tasks.msg_id AND r.ended = 0)",
            &args,
        )
        .map(drop)
    })
}

/// Remember a request this instance received that asked it, who sent it,
/// and the task it names, if any (`record_asked`, SPEC 9.3): this
/// instance's answer to it may trigger its requester.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn record_asked(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    task_id: Option<&str>,
    sender: &str,
    now: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO asked_requests (group_id, msg_id, task_id, sender, at) \
         VALUES (?, ?, ?, ?, ?)",
        &[t(group_id), t(msg_id), opt(task_id), t(sender), i(now)],
    )
    .map(drop)
}

/// Who asked for the task this instance runs (`task_requester`, SPEC 7.2):
/// the sender of the request its first update answered, if that request
/// asked this instance; `None` for a task this instance doesn't run, or no
/// longer remembers.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_requester(
    tx: &dyn Tx,
    group_id: &str,
    task_id: &str,
) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT r.sender FROM answered_tasks t JOIN asked_requests r \
         ON r.group_id = t.group_id AND r.msg_id = t.msg_id \
         WHERE t.group_id = ? AND t.task_id = ?",
        &[t(group_id), t(task_id)],
    )?;
    match rows.first() {
        None => Ok(None),
        Some(row) => opt_text(&row[0], "asked_requests.sender"),
    }
}

/// Whether this instance's update of `task_id` entering `state` answers the
/// received request `msg_id` as the requester's grant takes it
/// (`answer_triggers`, SPEC 9.3): the request asked this instance,
/// `task_id` is its task (the one it named, else the first this instance
/// answered it with, or none yet), which hasn't ended or entered `state`
/// before.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn answer_triggers(
    tx: &dyn Tx,
    group_id: &str,
    msg_id: &str,
    task_id: &str,
    state: &str,
) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT task_id, sent, ended FROM asked_requests WHERE group_id = ? AND msg_id = ?",
        &[t(group_id), t(msg_id)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let task = opt_text(&row[0], "asked_requests.task_id")?;
    let sent = strings(&row[1], "asked_requests.sent")?;
    let ended = int(&row[2], "asked_requests.ended")? != 0;
    Ok(task.is_none_or(|t| t == task_id) && !ended && !sent.iter().any(|s| s == state))
}

/// This instance sent an update of `task_id` answering the received request
/// `msg_id` (`answered_asked`), all or nothing: the first task answering it becomes its
/// task, and a `state` that triggers the requester ([`answer_triggers`]) is
/// used; a terminal one ends the task.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn answered_asked(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    task_id: &str,
    state: Option<&str>,
    terminal: bool,
) -> Result<(), StorageError> {
    super::savepoint(tx, |tx| {
        answer(tx, group_id, msg_id, task_id, state, terminal)
    })
}

/// [`answered_asked`]'s writes, in its savepoint.
fn answer(
    tx: &mut dyn Tx,
    group_id: &str,
    msg_id: &str,
    task_id: &str,
    state: Option<&str>,
    terminal: bool,
) -> Result<(), StorageError> {
    tx.execute(
        "UPDATE asked_requests SET task_id = ? \
         WHERE group_id = ? AND msg_id = ? AND task_id IS NULL",
        &[t(task_id), t(group_id), t(msg_id)],
    )?;
    if let Some(state) = state {
        tx.execute(
            "UPDATE asked_requests SET sent = json_insert(sent, '$[#]', ?), \
             ended = MAX(ended, ?) WHERE group_id = ? AND msg_id = ? AND task_id = ?",
            &[
                t(state),
                i(i64::from(terminal)),
                t(group_id),
                t(msg_id),
                t(task_id),
            ],
        )?;
    }
    Ok(())
}

/// The request this instance's task `task_id` answered (`answered_request`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn answered_request(
    tx: &dyn Tx,
    group_id: &str,
    task_id: &str,
) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT msg_id FROM answered_tasks WHERE group_id = ? AND task_id = ?",
        &[t(group_id), t(task_id)],
    )?;
    rows.first()
        .map(|row| text(&row[0], "answered_tasks.msg_id"))
        .transpose()
}

/// A task's state (`pending`, `approved`, `rejected`) and when it was set,
/// if any (`task_decision`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_decision(
    tx: &dyn Tx,
    group_id: &str,
    sender: &str,
    task_id: &str,
) -> Result<Option<(String, i64)>, StorageError> {
    let rows = tx.query(
        "SELECT state, at FROM task_decisions WHERE group_id = ? AND sender = ? AND task_id = ?",
        &[t(group_id), t(sender), t(task_id)],
    )?;
    rows.first()
        .map(|row| {
            Ok((
                text(&row[0], "task_decisions.state")?,
                int(&row[1], "task_decisions.at")?,
            ))
        })
        .transpose()
}

/// The human's decision on a task's first update held for approval
/// (`task_state`): `pending`, `approved` or `rejected`, if any.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn task_state(
    tx: &dyn Tx,
    group_id: &str,
    sender: &str,
    task_id: &str,
) -> Result<Option<String>, StorageError> {
    Ok(task_decision(tx, group_id, sender, task_id)?.map(|(state, _)| state))
}

/// Set a task's state, and when (`set_task_state`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn set_task_state(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &str,
    task_id: &str,
    state: &str,
    now: i64,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO task_decisions (group_id, sender, task_id, state, at) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT(group_id, sender, task_id) \
         DO UPDATE SET state = excluded.state, at = excluded.at",
        &[t(group_id), t(sender), t(task_id), t(state), i(now)],
    )
    .map(drop)
}

/// Forget a task's decision (`forget_task`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_task(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &str,
    task_id: &str,
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM task_decisions WHERE group_id = ? AND sender = ? AND task_id = ?",
        &[t(group_id), t(sender), t(task_id)],
    )
    .map(drop)
}
