//! CORS (Fetch standard) for the REST routes of SPEC §8.1, so that a page on
//! one of the operator's web origins (`AC_RELAY_WEB_ORIGINS`) can call them.
//! Without an origin the layer isn't there at all.
//!
//! It says who a browser lets read an answer; it isn't access control. A
//! request is judged by its signature whatever its origin, and a client that
//! isn't a browser never asks. No cookie or other ambient credential is read
//! by these routes, so `Access-Control-Allow-Credentials` is never sent.

use std::sync::Arc;

use agentconnect_core::operator::WebOrigins;
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};

use crate::rest::set_api_headers;

/// The request headers a client of these routes sets: the signature of
/// SPEC §8.1.1 and the body's type.
const REQUEST_HEADERS: HeaderValue = HeaderValue::from_static("authorization, content-type");

/// Seconds a browser may keep a preflight's answer.
const MAX_AGE: HeaderValue = HeaderValue::from_static("600");

/// `router` answering CORS for `origins` on the REST routes; `router` itself
/// if there are none. Outside every other layer, so a page can also read the
/// answers those give.
pub fn with_web_origins(router: Router, origins: WebOrigins) -> Router {
    if origins.is_empty() {
        return router;
    }
    router.layer(middleware::from_fn_with_state(Arc::new(origins), cors))
}

/// The methods of a route that answers CORS; `None` for every other: the
/// landing page is no API, and a browser asks for no CORS on a WebSocket.
fn methods(route: &str) -> Option<HeaderValue> {
    Some(HeaderValue::from_static(match route {
        "/v0/invites" | "/v0/doors" => "POST",
        "/v0/invites/{invite_id}" => "GET, DELETE",
        "/v0/doors/{door_id}" => "DELETE",
        _ => return None,
    }))
}

/// The request's origin, if it names exactly one and the operator listed it.
fn listed(headers: &HeaderMap, origins: &WebOrigins) -> Option<HeaderValue> {
    let mut sent = headers.get_all(header::ORIGIN).iter();
    let origin = sent.next()?;
    (sent.next().is_none() && origins.contains(origin.as_bytes())).then(|| origin.clone())
}

async fn cors(State(origins): State<Arc<WebOrigins>>, request: Request, next: Next) -> Response {
    let route = request.extensions().get::<MatchedPath>();
    let Some(methods) = route.and_then(|r| methods(r.as_str())) else {
        return next.run(request).await;
    };
    let origin = listed(request.headers(), &origins);
    let preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut response = if preflight && origin.is_some() {
        let mut response = StatusCode::NO_CONTENT.into_response();
        let headers = response.headers_mut();
        set_api_headers(headers);
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, methods);
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, REQUEST_HEADERS);
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, MAX_AGE);
        response
    } else {
        next.run(request).await
    };
    // On every answer of these routes, one without an origin included: a
    // cache must not give it to a page whose origin is listed, or the other
    // way round.
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("origin"));
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    response
}
