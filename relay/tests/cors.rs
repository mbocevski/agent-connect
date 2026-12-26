//! CORS on the REST routes (`AC_RELAY_WEB_ORIGINS`): a page on a listed
//! origin can call them, every other origin gets no CORS header, and a relay
//! without the setting answers as it always did.

mod common;

use agentconnect_core::operator::WebOrigins;
use agentconnect_relay::cors::with_web_origins;
use agentconnect_relay::{Server, ServerLimits, app};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use common::{HOST, Harness, fresh_id, invite_body, mailbox_of, signed_request, signing_key};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const PAGE: &str = "https://app.example.org";
const OTHER: &str = "https://other.example.org";
/// The knock worker always waits on its next tick: one standing sleep.
const KNOCK_WORKER: usize = 1;

fn origins(value: &str) -> WebOrigins {
    WebOrigins::from_lookup("AC_RELAY", |_| Some(value.to_owned())).unwrap()
}

/// Two are listed: the answer names the one that asked, never both.
fn listing(h: &Harness) -> Router {
    with_web_origins(
        app(h.relay.clone()),
        origins(&format!("https://first.example.org,{PAGE}")),
    )
}

async fn send(router: Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let answer = router.oneshot(request).await.unwrap();
    let (head, body) = answer.into_parts();
    let body = body.collect().await.unwrap().to_bytes().to_vec();
    (head.status, head.headers, body)
}

fn preflight(path: &str, origin: &str, method: &str) -> Request<Body> {
    Request::options(path)
        .header(header::ORIGIN, origin)
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, method)
        .header(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            "authorization,content-type",
        )
        .body(Body::empty())
        .unwrap()
}

/// The headers of CORS itself (`Vary` belongs to caching).
fn cors_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut found: Vec<_> = headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("access-control-"))
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        .collect();
    found.sort();
    found
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// A signed registration of an invite, sent by a page on `origin`.
fn create(h: &Harness, id: &str, origin: Option<&str>) -> Request<Body> {
    let key = signing_key(1);
    let body = invite_body(&mailbox_of(&key), id, h.now_secs() + 3600, 2).to_string();
    let mut request = signed_request(&key, "POST", "/v0/invites", body.as_bytes(), h.ts(), HOST);
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
    }
    request
}

#[tokio::test]
async fn a_preflight_from_a_listed_origin_names_what_the_route_takes() {
    let h = Harness::start().await;
    let id = fresh_id();
    for (path, method, methods) in [
        ("/v0/invites".to_owned(), "POST", "POST"),
        (format!("/v0/invites/{id}"), "GET", "GET, DELETE"),
        (format!("/v0/invites/{id}"), "DELETE", "GET, DELETE"),
        ("/v0/doors".to_owned(), "POST", "POST"),
        (format!("/v0/doors/{id}"), "DELETE", "DELETE"),
        // What the route doesn't take is for the browser to refuse.
        ("/v0/invites".to_owned(), "PUT", "POST"),
    ] {
        let (status, headers, body) = send(listing(&h), preflight(&path, PAGE, method)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{method} {path}");
        assert!(body.is_empty());
        assert_eq!(
            cors_headers(&headers),
            pairs(&[
                (
                    "access-control-allow-headers",
                    "authorization, content-type"
                ),
                ("access-control-allow-methods", methods),
                ("access-control-allow-origin", PAGE),
                ("access-control-max-age", "600"),
            ]),
            "{method} {path}"
        );
        assert_eq!(headers[header::VARY], "origin");
        // As every answer under /v0/.
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }
}

/// The methods a preflight names are the ones the routes take: each other
/// one is answered 405.
#[tokio::test]
async fn the_methods_named_are_the_routes_own() {
    let h = Harness::start().await;
    let id = fresh_id();
    for path in [
        "/v0/invites".to_owned(),
        format!("/v0/invites/{id}"),
        "/v0/doors".to_owned(),
        format!("/v0/doors/{id}"),
    ] {
        let (_, headers, _) = send(listing(&h), preflight(&path, PAGE, "POST")).await;
        let named = headers[header::ACCESS_CONTROL_ALLOW_METHODS]
            .to_str()
            .unwrap()
            .to_owned();
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            let request = Request::builder()
                .method(&method)
                .uri(&path)
                .body(Body::empty())
                .unwrap();
            let (status, _, _) = send(app(h.relay.clone()), request).await;
            assert_eq!(
                status != StatusCode::METHOD_NOT_ALLOWED,
                named.split(", ").any(|m| m == method.as_str()),
                "{method} {path}"
            );
        }
    }
}

#[tokio::test]
async fn a_page_on_a_listed_origin_reads_answers_and_refusals() {
    let h = Harness::start().await;
    let id = fresh_id();
    let allowed = pairs(&[("access-control-allow-origin", PAGE)]);

    let (status, headers, _) = send(listing(&h), create(&h, &id, Some(PAGE))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(cors_headers(&headers), allowed);
    assert_eq!(headers[header::VARY], "origin");

    let get = |id: &str| {
        Request::get(format!("/v0/invites/{id}"))
            .header(header::ORIGIN, PAGE)
            .body(Body::empty())
            .unwrap()
    };
    let (status, headers, _) = send(listing(&h), get(&id)).await;
    assert_eq!(
        (status, cors_headers(&headers)),
        (StatusCode::OK, allowed.clone())
    );
    let (status, headers, _) = send(listing(&h), get(&fresh_id())).await;
    assert_eq!(
        (status, cors_headers(&headers)),
        (StatusCode::NOT_FOUND, allowed.clone())
    );

    // The origin vouches for nothing: without a signature it's refused, and
    // the page can read why.
    let unsigned = Request::post("/v0/invites")
        .header(header::ORIGIN, PAGE)
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(listing(&h), unsigned).await;
    assert_eq!(
        (status, cors_headers(&headers)),
        (StatusCode::UNAUTHORIZED, allowed)
    );
}

#[tokio::test]
async fn an_origin_that_isnt_listed_gets_no_cors_header() {
    let h = Harness::start().await;
    let longer = format!("{PAGE}.other.example");
    let slash = format!("{PAGE}/");
    for origin in [
        OTHER,
        "null",
        "*",
        "",
        "http://app.example.org",
        "https://app.example.org:8443",
        &longer,
        &slash,
    ] {
        let ask = || preflight("/v0/invites", origin, "POST");
        let (status, headers, body) = send(listing(&h), ask()).await;
        assert_eq!(cors_headers(&headers), [], "{origin}");
        // What a cache kept for it is never what a listed one gets.
        assert_eq!(headers[header::VARY], "origin", "{origin}");
        // Otherwise the relay's own answer.
        let plain = send(app(h.relay.clone()), ask()).await;
        assert_eq!((status, body), (plain.0, plain.2), "{origin}");

        // The request itself is judged as from any other client.
        let (status, headers, _) = send(listing(&h), create(&h, &fresh_id(), Some(origin))).await;
        assert_eq!(status, StatusCode::CREATED, "{origin}");
        assert_eq!(cors_headers(&headers), [], "{origin}");
    }
    let (_, headers, _) = send(listing(&h), create(&h, &fresh_id(), None)).await;
    assert_eq!(cors_headers(&headers), []);
    assert_eq!(headers[header::VARY], "origin");

    // Two origins are no origin.
    let mut two = preflight("/v0/invites", PAGE, "POST");
    two.headers_mut()
        .append(header::ORIGIN, OTHER.parse().unwrap());
    let (_, headers, _) = send(listing(&h), two).await;
    assert_eq!(cors_headers(&headers), []);
}

/// Only the REST routes: not the landing page, health, the WebSocket or an
/// unknown path.
#[tokio::test]
async fn no_other_route_answers_cors() {
    let h = Harness::start().await;
    for path in [
        "/i/x",
        "/healthz",
        "/v0/ws",
        "/v0/nothing",
        "/v0/invites/",
        "/",
    ] {
        for method in [Method::OPTIONS, Method::GET] {
            let mut request = preflight(path, PAGE, "GET");
            *request.method_mut() = method.clone();
            let (status, headers, _) = send(listing(&h), request).await;
            assert_eq!(cors_headers(&headers), [], "{method} {path}");
            assert!(!headers.contains_key(header::VARY), "{method} {path}");
            assert_ne!(status, StatusCode::NO_CONTENT, "{method} {path}");
        }
    }
}

/// Without the setting nothing changes: a preflight is refused as before
/// and no answer has a CORS header or `Vary`.
#[tokio::test]
async fn a_relay_without_the_setting_answers_as_before() {
    let h = Harness::start().await;
    let unset = || with_web_origins(app(h.relay.clone()), WebOrigins::default());
    let (status, headers, _) = send(unset(), preflight("/v0/invites", PAGE, "POST")).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let mut names: Vec<_> = headers.keys().map(header::HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "allow",
            "cache-control",
            "content-length",
            "x-content-type-options"
        ]
    );
    let (status, headers, _) = send(unset(), create(&h, &fresh_id(), Some(PAGE))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(cors_headers(&headers), []);
    assert!(!headers.contains_key(header::VARY));
}

/// Over a connection, as `main` serves it: the preflight, and the 408 of a
/// body that never comes, which a layer further out than the routes gives.
#[tokio::test]
async fn a_server_with_the_setting_answers_over_a_connection() {
    let h = Harness::start().await;
    let server =
        Server::new(h.relay.clone(), ServerLimits::default()).with_web_origins(origins(PAGE));
    let ask = |head: String| {
        let (mut client, io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(server.connection(io));
        async move {
            client.write_all(head.as_bytes()).await.unwrap();
            client
        }
    };
    let allowed = format!("access-control-allow-origin: {PAGE}");

    let mut client = ask(format!(
        "OPTIONS /v0/invites HTTP/1.1\r\nhost: {HOST}\r\norigin: {PAGE}\r\n\
         access-control-request-method: POST\r\nconnection: close\r\n\r\n"
    ))
    .await;
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 204"), "{answer}");
    assert!(answer.contains(&allowed), "{answer}");

    let mut client = ask(format!(
        "POST /v0/doors HTTP/1.1\r\nhost: {HOST}\r\norigin: {PAGE}\r\ncontent-length: 9\r\n\r\n{{"
    ))
    .await;
    h.timer.until_sleepers(KNOCK_WORKER + 1).await;
    h.timer.advance(ServerLimits::default().request_timeout);
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    assert!(answer.contains(&allowed), "{answer}");
}
