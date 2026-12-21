//! The invite routes: `POST /v0/groups/{gid}/invites`, `DELETE
//! /v0/invites/{invite_id}`, `POST /v0/invites/inspect` and `POST
//! /v0/invites/accept` (`ApiServer._create_invite`, `_revoke`, `_inspect`,
//! `_accept`). The node's methods read their bodies and tell the human's
//! requests from the agent's, as the Python's handlers do.

use super::{Request, Served};
use crate::node::Node;
use crate::platform::{Timer, Transport};

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_create_invite",
    "_revoke",
    "_inspect",
    "_accept",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-invites.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_create_invite" => create(node, req),
        "_revoke" => revoke(node, req),
        "_inspect" => inspect(node, req),
        "_accept" => accept(node, req),
        _ => return None,
    })
}

/// `POST /v0/groups/{gid}/invites`.
pub(super) fn create<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.create_invite(&req.caller, req.params.path("gid"), &req.body))
}

/// `DELETE /v0/invites/{invite_id}`.
pub(super) fn revoke<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.revoke_invite(&req.caller, req.params.path("invite_id")))
}

/// `POST /v0/invites/inspect`.
pub(super) fn inspect<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.inspect_invite(&req.caller, &req.body))
}

/// `POST /v0/invites/accept`.
pub(super) fn accept<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    Box::pin(node.accept_invite(&req.caller, &req.body))
}

#[cfg(test)]
mod tests {
    //! Each invite route's way through the router to an answer, over the
    //! data-directory fixture and a relay this test answers: the recorded
    //! cases stop short of the relay, so its success paths are here.

    use std::sync::{Arc, Mutex};

    use agentconnect_core::clock::FakeClock;
    use serde_json::{Value, json};

    use crate::api_server::head::{end_of_head, parse};
    use crate::api_server::router::Router;
    use crate::api_server::{Conn, Routes, Watch};
    use crate::node::test_support::node_over;
    use crate::platform::{
        HttpRequest, HttpResponse, ManualTimer, MemoryKeyStore, MemoryTransport,
    };
    use crate::pyjson;
    use crate::tokens::{API_TOKEN_FILE, HUMAN_TOKEN_FILE};

    type Answers = Arc<Mutex<Vec<(u16, Value)>>>;

    const MAIN: Conn = Conn {
        restricted: false,
        peer: None,
        human_allowed: true,
        restricted_allowed: false,
    };

    async fn call(
        router: &Router<MemoryTransport, ManualTimer>,
        method: &str,
        target: &str,
        token: &str,
        body: &Value,
    ) -> (u16, Value) {
        let body = body.to_string();
        let text = format!(
            "{method} {target} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        let n = end_of_head(text.as_bytes()).unwrap().unwrap();
        let head = parse(&text.as_bytes()[..n]).unwrap();
        let found = router
            .route(&head, &MAIN)
            .unwrap_or_else(|a| panic!("{target}: refused {}", a.status));
        let answer = router
            .run(found, body.into_bytes(), Watch::detached())
            .await
            .expect("answered");
        let payload: Value = serde_json::from_str(&pyjson::dumps(&answer.payload)).unwrap();
        (answer.status, payload)
    }

    /// An invite is created, inspected, accepted and revoked through the
    /// bound routes, each reaching the relay and answering as it did.
    #[tokio::test(flavor = "current_thread")]
    async fn each_invite_route_answers_through_the_router() {
        let answers: Answers = Arc::new(Mutex::new(Vec::new()));
        let next = Arc::clone(&answers);
        let (relay, _links) = MemoryTransport::new(move |_: &HttpRequest| {
            let mut queue = next.lock().unwrap();
            let (status, body) = if queue.is_empty() {
                (200, json!({}))
            } else {
                queue.remove(0)
            };
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            })
        });
        let relay = Arc::new(relay);
        let clock = Arc::new(FakeClock::new(std::time::Duration::from_hours(482_136)));
        let (dir, node, group) = node_over(
            Arc::clone(&clock),
            Arc::new(ManualTimer::new(clock)),
            Arc::new(MemoryKeyStore::new()),
            Arc::clone(&relay),
        );
        let token = |file: &str| {
            std::fs::read_to_string(dir.path().join(file))
                .unwrap()
                .trim()
                .to_owned()
        };
        let (agent, human) = (token(API_TOKEN_FILE), token(HUMAN_TOKEN_FILE));
        let router = Router::new(Arc::new(node));

        let invites = format!("/v0/groups/{group}/invites");
        let (status, made) =
            call(&router, "POST", &invites, &agent, &json!({"ttl_secs": 600})).await;
        assert_eq!(status, 200, "{made}");
        let url = made["url"].as_str().unwrap().to_owned();
        let id = made["invite_id"].as_str().unwrap().to_owned();
        assert!(url.starts_with("https://relay.test/"), "{made}");

        answers.lock().unwrap().push((
            200,
            json!({"status": "open", "group_name": "Fixture", "expires_at": made["expires_at"]}),
        ));
        let (status, shown) = call(
            &router,
            "POST",
            "/v0/invites/inspect",
            &human,
            &json!({"url": url}),
        )
        .await;
        assert_eq!(
            (status, &shown["untrusted"]),
            (200, &json!(true)),
            "{shown}"
        );
        assert_eq!(shown["meta"]["group_name"], "Fixture");

        answers.lock().unwrap().push((
            200,
            json!({"status": "open", "group_name": "Fixture", "expires_at": made["expires_at"]}),
        ));
        let (status, accepted) = call(
            &router,
            "POST",
            "/v0/invites/accept",
            &agent,
            &json!({"url": url}),
        )
        .await;
        assert_eq!(status, 200, "{accepted}");
        assert_eq!(
            (&accepted["invite_id"], &accepted["status"]),
            (&json!(id), &json!("pending"))
        );

        let (status, revoked) = call(
            &router,
            "DELETE",
            &format!("/v0/invites/{id}"),
            &human,
            &json!({}),
        )
        .await;
        assert_eq!((status, revoked), (200, json!({"revoked": id})));

        let asked: Vec<String> = relay.requests().into_iter().map(|r| r.method).collect();
        assert_eq!(asked, ["POST", "GET", "GET", "DELETE"]);
    }
}
