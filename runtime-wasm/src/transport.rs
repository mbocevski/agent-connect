//! The browser's [`Transport`] (ADR-011 phase 4c): the relay's WebSocket
//! through the browser's `WebSocket`, and HTTP through `fetch`, so the relay
//! client and the directory calls run unchanged in WebAssembly. Also the
//! browser's [`Timer`] (`setTimeout`) and [`Spawn`] (the page's event loop,
//! through `wasm-bindgen-futures`).
//!
//! It refuses what the native transport refuses: plain `ws://` and `http://`
//! anywhere but this machine ([`check_relay_url`]), a frame past
//! [`MAX_WS_MESSAGE`] or a response body past [`MAX_BODY`], a socket that
//! doesn't open within
//! [`CONNECT_TIMEOUT`]. A binary frame is skipped, as natively: the relay
//! sends text frames only (SPEC §8.2). `fetch` follows no redirect, as the
//! native client follows none, and sends no cookies or other credentials,
//! and caches nothing. Owner-file fetches (`PinnedTransport`) stay native:
//! a browser can't choose the address a request goes to.
//!
//! Three differences from the native transport stay, all the browser's:
//! - A page can't send a WebSocket ping, nor see the bytes of a message that
//!   is still arriving. [`Connection::ping`] sends the frame `ping` instead
//!   (SPEC §8.2), and [`Connection::traffic`] counts whole frames, as they
//!   arrive. Nor does it see a message leave: `bufferedAmount` is zero long
//!   before, in every engine, so the relay client goes by the size.
//! - `fetch` decodes a compressed body itself. A response the native
//!   transport hands over still encoded (`content-encoding: gzip`), which
//!   the owner-file readers refuse, arrives here decoded. [`MAX_BODY`]
//!   caps the decoded body all the same.
//! - A header value is a byte string to `fetch`, each byte one character
//!   (Latin-1), where the native transport reads UTF-8 first. A value with
//!   bytes past ASCII reads differently; only values compared with ASCII
//!   words are read, and such a value matches none of them either way.
//!
//! The seams' futures are `Send`, and a browser's objects aren't. So no
//! future here holds one: each socket lives in a registry on this (the only)
//! thread, keyed by a number, and what a future awaits is a channel its
//! event handlers feed.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_runtime::platform::{
    Connection, HttpRequest, HttpResponse, MAX_BODY, MAX_WS_MESSAGE, Spawn, Task, Timer, Traffic,
    Transport, TransportError,
};
use agentconnect_runtime::relay::{PING_FRAME, check_relay_url};
use js_sys::{Array, Promise, Reflect, Uint8Array};
use tokio::sync::{mpsc, oneshot};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    BinaryType, CloseEvent, Headers, MessageEvent, ReadableStreamDefaultReader, Request,
    RequestCache, RequestCredentials, RequestInit, RequestRedirect, Response, WebSocket,
};

/// How long a WebSocket may take to open, as the native transport's TCP
/// connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[wasm_bindgen]
extern "C" {
    // The global ones: a page's, a worker's and Node's alike.
    #[wasm_bindgen(js_name = fetch)]
    fn global_fetch(request: &Request) -> Promise;
    #[wasm_bindgen(js_name = setTimeout)]
    fn set_timeout(callback: &JsValue, ms: f64) -> JsValue;
    #[wasm_bindgen(js_name = clearTimeout)]
    fn clear_timeout(handle: &JsValue);
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;
}

/// What a socket's event handlers report.
enum Event {
    Text(String),
    Closed,
    Failed(String),
}

/// An open socket, and what must live as long as it: its handlers.
struct Socket {
    ws: WebSocket,
    _handlers: Vec<Closure<dyn FnMut(JsValue)>>,
    timeout: Option<JsValue>,
}

impl Socket {
    /// Detach the handlers and close: nothing more is reported.
    fn shut(&self) {
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        if let Some(handle) = &self.timeout {
            clear_timeout(handle);
        }
        let _ = self.ws.close();
    }
}

thread_local! {
    static SOCKETS: RefCell<HashMap<u64, Socket>> = RefCell::new(HashMap::new());
    static NEXT: Cell<u64> = const { Cell::new(0) };
}

/// How many sockets are registered (open, or still opening).
#[cfg(feature = "testing")]
pub(crate) fn registered() -> usize {
    SOCKETS.with(|s| s.borrow().len())
}

fn forget(id: u64) {
    if let Some(socket) = SOCKETS.with(|s| s.borrow_mut().remove(&id)) {
        socket.shut();
    }
}

/// [`forget`] from inside one of the socket's own handlers: once it has
/// returned, since forgetting drops the handlers.
fn forget_later(id: u64) {
    crate::end::spawn(async move { forget(id) });
}

fn why(value: &JsValue) -> String {
    value
        .dyn_ref::<js_sys::Error>()
        .map(|e| String::from(e.message()))
        .or_else(|| value.as_string())
        .unwrap_or_else(|| "unknown error".into())
}

/// The browser's [`Transport`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserTransport;

/// A WebSocket the browser transport opened. Dropping it closes the socket.
#[derive(Debug)]
pub struct BrowserConnection {
    id: u64,
    events: mpsc::UnboundedReceiver<Event>,
    traffic: Traffic,
    done: bool,
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never a frame's contents.
        f.write_str(match self {
            Self::Text(_) => "Text",
            Self::Closed => "Closed",
            Self::Failed(_) => "Failed",
        })
    }
}

impl Drop for BrowserConnection {
    fn drop(&mut self) {
        forget(self.id);
    }
}

impl Connection for BrowserConnection {
    fn send(&mut self, frame: String) -> impl Future<Output = Result<(), TransportError>> + Send {
        let sent = if self.done {
            Err(TransportError::Connection(
                "the connection is closed".into(),
            ))
        } else {
            SOCKETS.with(|s| match s.borrow().get(&self.id) {
                Some(socket) if socket.ws.ready_state() == WebSocket::OPEN => socket
                    .ws
                    .send_with_str(&frame)
                    .map_err(|e| TransportError::Connection(why(&e))),
                _ => Err(TransportError::Connection(
                    "the connection is closed".into(),
                )),
            })
        };
        std::future::ready(sent)
    }

    /// Cancel-safe: a channel's `recv` takes nothing until it yields.
    async fn recv(&mut self) -> Result<Option<String>, TransportError> {
        if self.done {
            return Ok(None);
        }
        match self.events.recv().await {
            Some(Event::Text(text)) => Ok(Some(text)),
            None | Some(Event::Closed) => {
                self.done = true;
                Ok(None)
            }
            Some(Event::Failed(why)) => {
                self.done = true;
                Err(TransportError::Connection(why))
            }
        }
    }

    fn traffic(&self) -> Option<Traffic> {
        Some(self.traffic.clone())
    }

    fn ping(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.traffic.add_ping();
        self.send(PING_FRAME.to_owned())
    }
}

/// A socket just opened and registered: what the connect future awaits.
struct Opening {
    id: u64,
    opened: oneshot::Receiver<Result<(), String>>,
    events: mpsc::UnboundedReceiver<Event>,
    traffic: Traffic,
}

/// Open a socket and register it.
fn open(url: &str) -> Result<Opening, TransportError> {
    let failed = |e: JsValue| TransportError::Connection(why(&e));
    let ws = WebSocket::new(url).map_err(failed)?;
    ws.set_binary_type(BinaryType::Arraybuffer);
    let id = NEXT.with(|n| {
        let id = n.get();
        n.set(id + 1);
        id
    });
    let (events_tx, events) = mpsc::unbounded_channel();
    let (opened_tx, opened) = oneshot::channel();
    let opened_tx = Rc::new(RefCell::new(Some(opened_tx)));
    let settle = {
        let opened_tx = Rc::clone(&opened_tx);
        move |result: Result<(), String>| {
            if let Some(tx) = opened_tx.borrow_mut().take() {
                let _ = tx.send(result);
            }
        }
    };

    let on_open = {
        let settle = settle.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |_| {
            let timeout =
                SOCKETS.with(|s| s.borrow_mut().get_mut(&id).and_then(|s| s.timeout.take()));
            if let Some(handle) = timeout {
                clear_timeout(&handle);
            }
            settle(Ok(()));
        })
    };
    let traffic = Traffic::of_whole_frames();
    let on_message = {
        let events_tx = events_tx.clone();
        let traffic = traffic.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
            let data = event.unchecked_into::<MessageEvent>().data();
            // A sign of life, whatever it is and even if it is empty.
            traffic.add_received(1);
            let Some(js) = data.dyn_ref::<js_sys::JsString>() else {
                return; // a binary frame: skipped, as natively
            };
            // A UTF-16 unit is at least one UTF-8 byte: a string longer than
            // the cap is refused before it is copied into this module's
            // memory, and one that isn't copies at most 3 bytes a unit.
            let text = (js.length() as usize <= MAX_WS_MESSAGE)
                .then(|| String::from(js))
                .filter(|text| text.len() <= MAX_WS_MESSAGE);
            let Some(text) = text else {
                let _ = events_tx.send(Event::Failed(format!(
                    "a frame past the {MAX_WS_MESSAGE}-byte cap"
                )));
                forget_later(id);
                return;
            };
            let _ = events_tx.send(Event::Text(text));
        })
    };
    let on_error = {
        let events_tx = events_tx.clone();
        let settle = settle.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |_| {
            // A browser says nothing about why, on purpose.
            settle(Err("the WebSocket failed".into()));
            let _ = events_tx.send(Event::Failed("the WebSocket failed".into()));
            forget_later(id);
        })
    };
    let on_close = {
        let settle = settle.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
            let event = event.unchecked_into::<CloseEvent>();
            settle(Err(format!("closed before it opened ({})", event.code())));
            // A clean close ends the stream; any other is a broken one.
            let _ = events_tx.send(if event.was_clean() {
                Event::Closed
            } else {
                Event::Failed(format!("the WebSocket closed ({})", event.code()))
            });
            forget_later(id);
        })
    };
    let on_timeout = Closure::<dyn FnMut(JsValue)>::new(move |_| {
        settle(Err(format!("no answer in {} s", CONNECT_TIMEOUT.as_secs())));
        forget_later(id);
    });
    ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    let timeout = set_timeout(on_timeout.as_ref(), duration_ms(CONNECT_TIMEOUT));
    SOCKETS.with(|s| {
        s.borrow_mut().insert(
            id,
            Socket {
                ws,
                _handlers: vec![on_open, on_message, on_error, on_close, on_timeout],
                timeout: Some(timeout),
            },
        );
    });
    Ok(Opening {
        id,
        opened,
        events,
        traffic,
    })
}

#[allow(clippy::cast_precision_loss)]
fn duration_ms(d: Duration) -> f64 {
    d.as_millis() as f64
}

impl Transport for BrowserTransport {
    type Conn = BrowserConnection;

    fn connect(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send {
        let url = url.to_owned();
        // Nothing is opened until the future is first polled: one dropped
        // before that leaves no socket behind. Once open, the connection's
        // Drop closes it.
        async move {
            check_relay_url(&url, "wss", "ws")
                .map_err(|e| TransportError::Connection(e.to_string()))?;
            let Opening {
                id,
                opened,
                events,
                traffic,
            } = open(&url)?;
            let mut conn = BrowserConnection {
                id,
                events,
                traffic,
                done: false,
            };
            match opened.await {
                Ok(Ok(())) => Ok(conn),
                Ok(Err(why)) => {
                    conn.done = true;
                    Err(TransportError::Connection(why))
                }
                Err(_) => {
                    conn.done = true;
                    Err(TransportError::Connection("the WebSocket went away".into()))
                }
            }
        }
    }

    fn request(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let (tx, rx) = oneshot::channel();
        match check_relay_url(&request.url, "https", "http") {
            Err(e) => {
                let _ = tx.send(Err(TransportError::Request(e.to_string())));
            }
            Ok(()) => crate::end::spawn(async move {
                let _ = tx.send(fetch(request).await.map_err(TransportError::Request));
            }),
        }
        async move {
            rx.await
                .unwrap_or_else(|_| Err(TransportError::Request("the request went away".into())))
        }
    }
}

async fn fetch(request: HttpRequest) -> Result<HttpResponse, String> {
    let failed = |e: JsValue| why(&e);
    let init = RequestInit::new();
    init.set_method(&request.method);
    // As natively: no redirect followed, nothing but what the caller sends.
    init.set_redirect(RequestRedirect::Error);
    init.set_credentials(RequestCredentials::Omit);
    init.set_cache(RequestCache::NoStore);
    let headers = Headers::new().map_err(failed)?;
    for (name, value) in &request.headers {
        headers.append(name, value).map_err(failed)?;
    }
    init.set_headers(&headers);
    if !request.body.is_empty() {
        init.set_body(&Uint8Array::from(request.body.as_slice()));
    }
    let req = Request::new_with_str_and_init(&request.url, &init).map_err(failed)?;
    let response: Response = JsFuture::from(global_fetch(&req))
        .await
        .map_err(failed)?
        .dyn_into()
        .map_err(failed)?;
    let status = response.status();
    let headers = headers_of(&response)?;
    let body = read_capped(&response).await?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// The response's headers as [`HttpResponse::headers`] holds them. `fetch`
/// gives each name lowercase, once, with the values of a field sent more
/// than once joined by `", "`: what [`HttpResponse::header`] reads from the
/// native transport's list too. A page sees only the headers CORS exposes.
fn headers_of(response: &Response) -> Result<Vec<(String, String)>, String> {
    let failed = |e: JsValue| why(&e);
    let Some(entries) = js_sys::try_iter(&response.headers()).map_err(failed)? else {
        return Ok(Vec::new());
    };
    let mut headers = Vec::new();
    for entry in entries {
        let entry: Array = entry.map_err(failed)?.unchecked_into();
        headers.push((
            entry.get(0).as_string().unwrap_or_default(),
            entry.get(1).as_string().unwrap_or_default(),
        ));
    }
    Ok(headers)
}

/// The body, stopped as soon as it passes [`MAX_BODY`] (not read into
/// memory first).
async fn read_capped(response: &Response) -> Result<Vec<u8>, String> {
    let failed = |e: JsValue| why(&e);
    let Some(stream) = response.body() else {
        return Ok(Vec::new());
    };
    let reader: ReadableStreamDefaultReader = stream.get_reader().unchecked_into();
    let mut body = Vec::new();
    loop {
        let chunk = JsFuture::from(reader.read()).await.map_err(failed)?;
        if Reflect::get(&chunk, &"done".into())
            .map_err(failed)?
            .is_truthy()
        {
            return Ok(body);
        }
        let bytes: Uint8Array = Reflect::get(&chunk, &"value".into())
            .map_err(failed)?
            .unchecked_into();
        if body.len() + bytes.length() as usize > MAX_BODY {
            let _ = reader.cancel();
            return Err(format!("a body past the {MAX_BODY}-byte cap"));
        }
        body.extend(bytes.to_vec());
    }
}

/// The browser's [`Timer`]: `setTimeout`, against the browser's clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserTimer;

/// `setTimeout` takes at most 2^31 - 1 ms; a longer sleep waits again.
const LONGEST_TIMEOUT_MS: f64 = 2_147_483_647.0;

fn arm(ms: f64) -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    let fire = Closure::once_into_js(move || {
        let _ = tx.send(());
    });
    let _ = set_timeout(&fire, ms);
    rx
}

impl Timer for BrowserTimer {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs_f64(js_sys::Date::now() / 1000.0)
    }

    fn running(&self) -> Duration {
        Duration::from_secs_f64((performance_now() / 1000.0).max(0.0))
    }

    async fn sleep_until(&self, at: SystemTime) {
        loop {
            let Ok(left) = at.duration_since(self.now()) else {
                return;
            };
            if left.is_zero() {
                return;
            }
            let _ = arm(duration_ms(left).clamp(1.0, LONGEST_TIMEOUT_MS)).await;
        }
    }
}

/// The browser's [`Spawn`]: tasks on the page's (or the worker's) event
/// loop.
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserSpawn;

impl Spawn for BrowserSpawn {
    fn spawn(&self, task: Task) {
        crate::end::spawn(task);
    }
}
