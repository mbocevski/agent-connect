//! The MCP host's deliveries: `GET /v0/deliveries`, a long poll on the
//! node's delivery queue, and `POST /v0/deliveries/ack` and `.../release`
//! (`ApiServer._deliveries`, `DeliveryPoll`, `_deliveries_ack`,
//! `_deliveries_release`). They answer 409 `no_deliveries` unless the queue
//! is one of the node's adapters (`ApiServer._queue`).
//!
//! The poll waits for messages while watching its client and the server,
//! as `DeliveryPoll.run` does: a client that leaves first leases nothing,
//! one that leaves as its batch is taken has the batch released, and
//! either gets no answer; a stopping server answers at once, empty. At
//! most [`MAX_POLLS`](crate::api_server::router::MAX_POLLS) of one token's
//! polls wait at once.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{Request, Served, refuse};
use crate::api_server::params::{query_int, str_field};
use crate::delivery_queue::{Ask, Batch, DeliveryQueue, MAX_BATCH};
use crate::errors::ApiError;
use crate::node::Node;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &["_deliveries", "_deliveries_ack", "_deliveries_release"];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-deliveries.json",
    "runtime-api-routes-deliveries-none.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_deliveries" => poll(node, req),
        "_deliveries_ack" => ack(node, req),
        "_deliveries_release" => release(node, req),
        _ => return None,
    })
}

/// The longest one poll waits (`MAX_POLL_SECS`).
const MAX_POLL_SECS: i64 = 60;

fn bad(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// The node's queue, or 409 `no_deliveries` when it isn't an adapter.
fn queue<T: Transport + 'static, M: Timer + 'static>(
    node: &Node<T, M>,
) -> Result<Arc<DeliveryQueue<M>>, ApiError> {
    node.served_queue()
        .ok_or_else(|| refuse(409, "no_deliveries", "add \"mcp\" to daemon.adapters"))
}

/// The queue failed: an internal error, its reason in the log only.
fn internal() -> ApiError {
    tracing::warn!(reason = "deliveries", "api_internal");
    refuse(500, "internal", "internal error")
}

/// `GET /v0/deliveries`: `group`, `addressed_only` (`0` or `1`) and
/// `timeout` (seconds, `0..60`).
fn poll<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(async move {
        let addressed = req.params.non_empty("addressed_only").unwrap_or("0");
        if addressed != "0" && addressed != "1" {
            return Err(bad("addressed_only must be 0 or 1"));
        }
        let timeout = query_int(&req.params, "timeout")?;
        if timeout > MAX_POLL_SECS {
            return Err(bad(&format!("timeout must be 0..{MAX_POLL_SECS}")));
        }
        let queue = queue(node)?;
        let _slot = req.polls.wait(&req.caller)?;
        let ask = Ask {
            group: req.params.non_empty("group").map(str::to_owned),
            addressed_only: addressed == "1",
            #[allow(clippy::cast_precision_loss, reason = "0..=60")]
            wait_secs: timeout as f64,
            limit: MAX_BATCH,
        };
        let taking = queue.take(&ask, req.watch.stopping());
        tokio::pin!(taking);
        let taken = tokio::select! {
            // The batch first: one taken as its client leaves is released
            // below rather than lost.
            biased;
            taken = &mut taking => taken,
            () = req.watch.departed() => {
                // A take cancelled before it leased leases nothing.
                req.departed.store(true, Ordering::SeqCst);
                return Ok(Json::Null);
            }
        };
        let batch = taken.map_err(|_| internal())?;
        if left(req).await {
            let ids: Vec<i64> = batch.items.iter().map(|t| t.delivery_id).collect();
            queue.release(&batch.lease, &ids);
            req.departed.store(true, Ordering::SeqCst);
            return Ok(Json::Null);
        }
        Ok(answer(batch))
    })
}

/// Whether the client has left already, without waiting for it.
async fn left(req: &Request<'_>) -> bool {
    tokio::select! {
        biased;
        () = req.watch.departed() => true,
        () = std::future::ready(()) => false,
    }
}

/// A poll's answer (`DeliveryPoll.run`), in the Python's key order.
fn answer(batch: Batch) -> Json {
    let deliveries = batch
        .items
        .into_iter()
        .map(|t| {
            Json::Object(vec![
                ("delivery_id".into(), Json::String(t.delivery_id.to_string())),
                ("message".into(), t.payload),
            ])
        })
        .collect();
    Json::Object(vec![
        ("deliveries".into(), Json::Array(deliveries)),
        ("lease".into(), Json::String(batch.lease)),
        ("more".into(), Json::Bool(batch.more)),
        ("untrusted".into(), Json::Bool(true)),
    ])
}

/// The body's `lease` and `ids` (strings of digits), as the Python reads
/// them: the ids as written, and as numbers. Only ASCII digits are ids
/// here; the Python's `str.isdigit` also takes other scripts' digits.
fn lease_and_ids(body: &Json) -> Result<(String, Vec<(String, i64)>), ApiError> {
    let lease = str_field(body, "lease", None)?;
    let refused = || bad("ids must be a list of delivery ids");
    let Some(Json::Array(ids)) = body.get("ids") else {
        return Err(refused());
    };
    let ids = ids
        .iter()
        .map(|id| match id {
            Json::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<i64>().ok().map(|n| (s.clone(), n))
            }
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(refused)?;
    Ok((lease, ids))
}

/// `POST /v0/deliveries/ack`: `{acked, refused}`, the ids compared as
/// numbers: `"007"` is delivery 7, acked and not refused. Each id not
/// acked is refused as it was written.
fn ack<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(async move {
        let queue = queue(node)?;
        let (lease, ids) = lease_and_ids(&req.body)?;
        let numbers: Vec<i64> = ids.iter().map(|(_, n)| *n).collect();
        let done: std::collections::BTreeSet<i64> = queue
            .ack(&lease, &numbers)
            .map_err(|_| internal())?
            .into_iter()
            .collect();
        let refused: Vec<Json> = ids
            .into_iter()
            .filter(|(_, n)| !done.contains(n))
            .map(|(written, _)| Json::String(written))
            .collect();
        Ok(Json::Object(vec![
            ("acked".into(), Json::Number(done.len().into())),
            ("refused".into(), Json::Array(refused)),
        ]))
    })
}

/// `POST /v0/deliveries/release`: `{released: true}`.
fn release<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(async move {
        let queue = queue(node)?;
        let (lease, ids) = lease_and_ids(&req.body)?;
        let numbers: Vec<i64> = ids.iter().map(|(_, n)| *n).collect();
        queue.release(&lease, &numbers);
        Ok(Json::Object(vec![("released".into(), Json::Bool(true))]))
    })
}

#[cfg(test)]
mod tests {
    //! The routes over a node whose queue is its adapter: what the recorded
    //! cases can't hold, a lease being drawn at random and a poll waiting.

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::api_server::Watch;
    use crate::api_server::params::Params;
    use crate::api_server::router::{Polls, Streams};
    use crate::delivery::{Adapter, Settings};
    use crate::delivery_queue::{ADAPTER_NAME, QUEUE_KEEP};
    use crate::node::api::Caller;
    use crate::node::test_support::node_on;
    use crate::platform::{
        FakeClock, ManualTimer, NativeTransport, Spawn, Storage as _, TokioSpawn,
    };

    type TestNode = Node<NativeTransport, ManualTimer>;

    /// A node whose delivery queue is one of its adapters, with
    /// `with_queue`; with no adapter otherwise.
    fn node(with_queue: bool) -> (tempfile::TempDir, Arc<TestNode>) {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let (dir, node, _) = node_on(clock, timer);
        let node = Arc::new(node);
        let adapters: Vec<Arc<dyn Adapter>> = if with_queue {
            vec![node.delivery_queue()]
        } else {
            Vec::new()
        };
        let spawn: Arc<dyn Spawn> = Arc::new(TokioSpawn::new(tokio::runtime::Handle::current()));
        node.start_adapters(adapters, Settings::default(), Vec::new(), &spawn)
            .unwrap();
        (dir, node)
    }

    /// A message queued for the agent, as the delivery workers queue one.
    fn queued(node: &TestNode, event_id: &str) {
        let payload = Json::Object(vec![("event".into(), Json::String("message".into()))]);
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| {
                crate::store::queue::add(tx, ADAPTER_NAME, event_id, &payload, QUEUE_KEEP, true)
                    .map(drop)
            })
            .unwrap();
    }

    struct Call {
        query: Vec<(String, String)>,
        body: Json,
        watch: Watch,
        polls: Arc<Polls>,
        streams: Arc<Streams>,
    }

    impl Call {
        fn new(query: &[(&str, &str)], body: Json, watch: Watch, polls: &Arc<Polls>) -> Self {
            Self {
                query: query.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
                body,
                watch,
                polls: Arc::clone(polls),
                streams: Arc::default(),
            }
        }

        fn request(&self) -> Request<'_> {
            Request {
                caller: Caller::Agent,
                params: Params::new(&[], &self.query),
                body: self.body.clone(),
                accept: "",
                watch: &self.watch,
                polls: &self.polls,
                streams: &self.streams,
                                last_event_id: None,
                peer_uid: None,
                departed: AtomicBool::new(false),
            }
        }
    }

    fn body(lease: &str, ids: &[&str]) -> Json {
        Json::Object(vec![
            ("lease".into(), Json::String(lease.to_owned())),
            (
                "ids".into(),
                Json::Array(ids.iter().map(|i| Json::String((*i).to_owned())).collect()),
            ),
        ])
    }

    fn field<'a>(json: &'a Json, key: &str) -> &'a Json {
        json.get(key).unwrap_or_else(|| panic!("no {key}"))
    }

    fn ids(answer: &Json) -> Vec<String> {
        match field(answer, "deliveries") {
            Json::Array(items) => items
                .iter()
                .map(|d| match field(d, "delivery_id") {
                    Json::String(s) => s.clone(),
                    other => panic!("{other:?}"),
                })
                .collect(),
            other => panic!("{other:?}"),
        }
    }

    fn text(json: &Json) -> String {
        match json {
            Json::String(s) => s.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn without_the_queue_as_an_adapter_every_route_answers_no_deliveries() {
        let (_dir, node) = node(false);
        let polls = Arc::new(Polls::default());
        for (handler, json) in [
            ("_deliveries", Json::Object(Vec::new())),
            ("_deliveries_ack", body("l", &["1"])),
            ("_deliveries_release", body("l", &["1"])),
        ] {
            let call = Call::new(&[], json, Watch::detached(), &polls);
            let req = call.request();
            let refused = serve::<_, _, true>(&*node, handler, &req).unwrap().await.unwrap_err();
            assert_eq!((refused.status, refused.code.as_str()), (409, "no_deliveries"), "{handler}");
        }
    }

    #[tokio::test]
    async fn a_poll_takes_what_is_queued_and_its_lease_acks_it() {
        let (_dir, node) = node(true);
        queued(&node, "e1");
        let polls = Arc::new(Polls::default());
        let call = Call::new(&[("timeout", "0")], Json::Null, Watch::detached(), &polls);
        let answer = serve::<_, _, true>(&*node, "_deliveries", &call.request()).unwrap().await.unwrap();
        let taken = ids(&answer);
        assert_eq!(taken.len(), 1);
        assert_eq!(field(&answer, "more"), &Json::Bool(false));
        assert_eq!(field(&answer, "untrusted"), &Json::Bool(true));
        let lease = text(field(&answer, "lease"));
        assert_ne!(lease, "");
        // Written with leading zeros, the id is the same delivery: acked,
        // and not refused.
        let padded = format!("00{}", taken[0]);
        let call = Call::new(&[], body(&lease, &[&padded]), Watch::detached(), &polls);
        let acked = serve::<_, _, true>(&*node, "_deliveries_ack", &call.request()).unwrap().await.unwrap();
        assert_eq!(field(&acked, "acked"), &Json::Number(1.into()));
        assert_eq!(field(&acked, "refused"), &Json::Array(Vec::new()));
        let call = Call::new(&[("timeout", "0")], Json::Null, Watch::detached(), &polls);
        let after = serve::<_, _, true>(&*node, "_deliveries", &call.request()).unwrap().await.unwrap();
        assert_eq!(ids(&after), Vec::<String>::new(), "acked: gone from the queue");
    }

    #[tokio::test]
    async fn a_client_that_leaves_while_its_poll_waits_leases_nothing_and_is_answered_nothing() {
        let (_dir, node) = node(true);
        let polls = Arc::new(Polls::default());
        let (watch, left, _stopping) = Watch::driven();
        let call = Call::new(&[("timeout", "30")], Json::Null, watch, &polls);
        let req = call.request();
        let mut waiting = serve::<_, _, true>(&*node, "_deliveries", &req).unwrap();
        tokio::select! {
            _ = &mut waiting => panic!("answered while nothing is queued"),
            () = tokio::task::yield_now() => {}
        }
        left.send_replace(true);
        assert_eq!(waiting.await.unwrap(), Json::Null);
        assert!(req.departed.load(Ordering::SeqCst), "answered nothing");
        queued(&node, "e1");
        let call = Call::new(&[("timeout", "0")], Json::Null, Watch::detached(), &polls);
        let answer = serve::<_, _, true>(&*node, "_deliveries", &call.request()).unwrap().await.unwrap();
        assert_eq!(ids(&answer).len(), 1, "nothing was leased");
    }

    #[tokio::test]
    async fn a_client_gone_as_its_batch_is_taken_has_the_batch_released() {
        let (_dir, node) = node(true);
        queued(&node, "e1");
        let polls = Arc::new(Polls::default());
        let (watch, left, _stopping) = Watch::driven();
        left.send_replace(true);
        let call = Call::new(&[("timeout", "0")], Json::Null, watch, &polls);
        let req = call.request();
        assert_eq!(serve::<_, _, true>(&*node, "_deliveries", &req).unwrap().await.unwrap(), Json::Null);
        assert!(req.departed.load(Ordering::SeqCst));
        let call = Call::new(&[("timeout", "0")], Json::Null, Watch::detached(), &polls);
        let answer = serve::<_, _, true>(&*node, "_deliveries", &call.request()).unwrap().await.unwrap();
        assert_eq!(ids(&answer).len(), 1, "released, so taken again");
    }

    #[tokio::test]
    async fn a_stopping_server_answers_a_waiting_poll_at_once_and_empty() {
        let (_dir, node) = node(true);
        let polls = Arc::new(Polls::default());
        let (watch, _left, stopping) = Watch::driven();
        let call = Call::new(&[("timeout", "30")], Json::Null, watch, &polls);
        let req = call.request();
        let mut waiting = serve::<_, _, true>(&*node, "_deliveries", &req).unwrap();
        tokio::select! {
            _ = &mut waiting => panic!("answered while nothing is queued"),
            () = tokio::task::yield_now() => {}
        }
        stopping.send_replace(true);
        let answer = waiting.await.unwrap();
        assert_eq!(ids(&answer), Vec::<String>::new());
        assert_eq!(field(&answer, "lease"), &Json::String(String::new()));
        assert!(!req.departed.load(Ordering::SeqCst), "answered");
    }

    #[tokio::test]
    async fn a_queue_the_store_fails_under_answers_internal() {
        let (_dir, node) = node(true);
        queued(&node, "e1");
        let polls = Arc::new(Polls::default());
        let call = Call::new(&[("timeout", "0")], Json::Null, Watch::detached(), &polls);
        let answer = serve::<_, _, true>(&*node, "_deliveries", &call.request()).unwrap().await.unwrap();
        let (lease, taken) = (text(field(&answer, "lease")), ids(&answer));
        node.databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.execute("DROP TABLE adapter_events", &[]).map(drop))
            .unwrap();
        for (handler, query, json) in [
            ("_deliveries", vec![("timeout", "0")], Json::Null),
            ("_deliveries_ack", vec![], body(&lease, &[&taken[0]])),
        ] {
            let call = Call::new(&query, json, Watch::detached(), &polls);
            let refused = serve::<_, _, true>(&*node, handler, &call.request())
                .unwrap()
                .await
                .unwrap_err();
            assert_eq!((refused.status, refused.code.as_str()), (500, "internal"), "{handler}");
        }
    }

    #[tokio::test]
    async fn a_fifth_poll_of_one_token_is_busy() {
        let (_dir, node) = node(true);
        let polls = Arc::new(Polls::default());
        let _held: Vec<_> = (0..4).map(|_| polls.wait(&Caller::Agent).unwrap()).collect();
        let call = Call::new(&[("timeout", "0")], Json::Null, Watch::detached(), &polls);
        let refused = serve::<_, _, true>(&*node, "_deliveries", &call.request())
            .unwrap()
            .await
            .unwrap_err();
        assert_eq!((refused.status, refused.code.as_str()), (429, "busy"));
    }
}
