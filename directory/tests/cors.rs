//! CORS on the read routes (`AC_DIRECTORY_WEB_ORIGINS`): a page on a listed
//! origin can read them, every other origin gets no CORS header, nothing
//! that writes answers CORS, and a directory without the setting answers as
//! it always did.

mod common;

use agentconnect_core::operator::WebOrigins;
use agentconnect_directory::ratelimit::Limits;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{Harness, Resp, identity};

const PAGE: &str = "https://app.example.org";
const READS: [&str; 6] = [
    "/search?q=x",
    "/a/pg-helper",
    "/a/pg-helper.json",
    "/a/nobody.json",
    "/v0/withdrawals",
    "/.well-known/agentconnect-directory.json",
];

async fn harness(value: Option<&str>) -> Harness {
    let mut h = Harness::new();
    h.http.web_origins =
        WebOrigins::from_lookup("AC_DIRECTORY", |_| value.map(str::to_owned)).unwrap();
    let listing = h.spec("pg-helper", &identity());
    h.publish(&listing).await;
    h
}

async fn listing_two() -> Harness {
    harness(Some(&format!("https://first.example.org,{PAGE}"))).await
}

async fn ask(h: &Harness, method: Method, path: &str, origin: Option<&str>) -> Resp {
    let host = h.dir.settings().host.clone();
    let mut request = Request::builder()
        .method(&method)
        .uri(path)
        .header("host", host);
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    if method == Method::OPTIONS {
        request = request.header("access-control-request-method", "GET");
    }
    h.send(request.body(Body::empty()).unwrap()).await
}

/// The headers of CORS itself (`Vary` belongs to caching).
fn cors_headers(r: &Resp) -> Vec<(String, String)> {
    let mut found: Vec<_> = r
        .headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("access-control-"))
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        .collect();
    found.sort();
    found
}

fn allowed() -> Vec<(String, String)> {
    vec![("access-control-allow-origin".to_owned(), PAGE.to_owned())]
}

fn vary(r: &Resp) -> Vec<&str> {
    r.headers
        .get_all("vary")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect()
}

#[tokio::test]
async fn a_page_on_a_listed_origin_reads_what_a_client_reads() {
    let (h, unset) = (listing_two().await, harness(None).await);
    for path in READS {
        for method in [Method::GET, Method::HEAD] {
            let r = ask(&h, method.clone(), path, Some(PAGE)).await;
            assert_eq!(cors_headers(&r), allowed(), "{method} {path}");
            assert!(vary(&r).contains(&"origin"), "{method} {path}");
            // The answer is otherwise the one it was.
            let plain = ask(&unset, method, path, Some(PAGE)).await;
            assert_eq!(r.status, plain.status, "{path}");
            assert_eq!(r.header("cache-control"), plain.header("cache-control"));
            let mut expected = vary(&plain);
            expected.push("origin");
            assert_eq!(vary(&r), expected, "{path}");
        }
        let r = ask(&h, Method::OPTIONS, path, Some(PAGE)).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{path}");
        let mut expected = allowed();
        expected.insert(0, ("access-control-allow-methods".into(), "GET".into()));
        expected.push(("access-control-max-age".into(), "600".into()));
        assert_eq!(cors_headers(&r), expected, "{path}");
        assert_eq!(vary(&r), ["origin"]);
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    }
}

#[tokio::test]
async fn an_origin_that_isnt_listed_gets_no_cors_header() {
    let (h, unset) = (listing_two().await, harness(None).await);
    for origin in [
        None,
        Some("https://other.example.org"),
        Some("https://app.example.org.other.example"),
        Some("null"),
        Some("*"),
    ] {
        for path in READS {
            for method in [Method::GET, Method::OPTIONS] {
                let r = ask(&h, method.clone(), path, origin).await;
                assert_eq!(cors_headers(&r), [], "{method} {path} {origin:?}");
                // A cache keeps it apart from a listed origin's answer.
                assert!(vary(&r).contains(&"origin"), "{method} {path} {origin:?}");
                let plain = ask(&unset, method, path, origin).await;
                assert_eq!(r.status, plain.status, "{path} {origin:?}");
            }
        }
    }
}

/// Nothing that writes, no page and no MCP: also not the answer to a
/// withdrawal, whose path the feed shares.
#[tokio::test]
async fn nothing_but_a_read_answers_cors() {
    let h = listing_two().await;
    for (method, path) in [
        (Method::POST, "/v0/withdrawals"),
        (Method::POST, "/v0/listings"),
        (Method::OPTIONS, "/v0/listings"),
        (Method::POST, "/v0/revocations"),
        (Method::OPTIONS, "/v0/revocations"),
        (Method::POST, "/mcp"),
        (Method::OPTIONS, "/mcp"),
        (Method::GET, "/"),
        (Method::OPTIONS, "/"),
        (Method::GET, "/healthz"),
        (Method::GET, "/nothing"),
        (Method::OPTIONS, "/nothing"),
    ] {
        let r = ask(&h, method.clone(), path, Some(PAGE)).await;
        assert_eq!(cors_headers(&r), [], "{method} {path}");
        assert_ne!(r.status, StatusCode::NO_CONTENT, "{method} {path}");
    }
}

/// A page can read that it is over the rate, and a preflight counts for
/// nothing.
#[tokio::test]
async fn a_page_reads_that_it_is_over_the_rate() {
    let h = listing_two().await;
    let mut over = None;
    for _ in 0..=Limits::default().search.max {
        let r = ask(&h, Method::OPTIONS, "/search", Some(PAGE)).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        let r = ask(&h, Method::GET, "/search?q=x", Some(PAGE)).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            over = Some(r);
        } else {
            assert!(over.is_none());
        }
    }
    let over = over.expect("the last search is over the rate");
    assert_eq!(cors_headers(&over), allowed());
}

#[tokio::test]
async fn a_directory_without_the_setting_answers_as_before() {
    let h = harness(None).await;
    for path in READS {
        let r = ask(&h, Method::GET, path, Some(PAGE)).await;
        assert_eq!(cors_headers(&r), [], "{path}");
        assert!(!vary(&r).contains(&"origin"), "{path}");
        let r = ask(&h, Method::OPTIONS, path, Some(PAGE)).await;
        assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(cors_headers(&r), [], "{path}");
        assert!(vary(&r).is_empty(), "{path}");
    }
}
