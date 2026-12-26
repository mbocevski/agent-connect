//! CORS (Fetch standard) for the routes a client reads: search, a listing,
//! the feed of withdrawals and the directory file. A page on one of the
//! operator's web origins (`AC_DIRECTORY_WEB_ORIGINS`) can read them from a
//! browser. Without an origin the layer isn't there at all.
//!
//! It says who a browser lets read an answer; it isn't access control. These
//! answers are public, and no cookie or other ambient credential is read, so
//! `Access-Control-Allow-Credentials` is never sent.

use std::sync::Arc;

use agentconnect_core::operator::WebOrigins;
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};

use crate::http::CACHE_NONE;

/// The routes that answer CORS, for reads only: publishing and withdrawing
/// are for the agent's own runtime, and the pages for people.
const READ_ROUTES: [&str; 4] = [
    "/search",
    "/a/{name}",
    "/v0/withdrawals",
    "/.well-known/agentconnect-directory.json",
];

/// Seconds a browser may keep a preflight's answer.
const MAX_AGE: HeaderValue = HeaderValue::from_static("600");

/// `router` answering CORS for `origins` on the read routes; `router`
/// itself if there are none. Outside the rate limits, so a page can also
/// read that it is over them.
pub fn with_web_origins(router: Router, origins: WebOrigins) -> Router {
    if origins.is_empty() {
        return router;
    }
    router.layer(middleware::from_fn_with_state(Arc::new(origins), cors))
}

/// The request's origin, if it names exactly one and the operator listed it.
fn listed(headers: &HeaderMap, origins: &WebOrigins) -> Option<HeaderValue> {
    let mut sent = headers.get_all(header::ORIGIN).iter();
    let origin = sent.next()?;
    (sent.next().is_none() && origins.contains(origin.as_bytes())).then(|| origin.clone())
}

async fn cors(State(origins): State<Arc<WebOrigins>>, request: Request, next: Next) -> Response {
    let reads = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|r| READ_ROUTES.contains(&r.as_str()));
    if !reads {
        return next.run(request).await;
    }
    let origin = listed(request.headers(), &origins);
    let preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    // `/v0/withdrawals` also takes a withdrawal, which no page may read the
    // answer to.
    let read = preflight || matches!(*request.method(), Method::GET | Method::HEAD);
    let mut response = if preflight && origin.is_some() {
        let mut response = StatusCode::NO_CONTENT.into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(CACHE_NONE));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET"),
        );
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, MAX_AGE);
        response
    } else {
        next.run(request).await
    };
    // On every answer of these routes, one without an origin included: they
    // may be cached, and a cache must not give one to a page whose origin is
    // listed, or the other way round.
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("origin"));
    if let Some(origin) = origin.filter(|_| read) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    response
}
