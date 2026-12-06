//! Contract vector `testdata/runtime-ownerfile.json`: the Rust runtime
//! picks the addresses a host named by untrusted text may be dialled at,
//! fetches owner files and sends a directory's requests as the Python
//! runtime does (`agentconnect.ownerfile`, `agentconnect.directory_client`):
//! what it looks up, which address it dials, what it sends and what it
//! makes of the answer (ADR-011; the Python side is
//! `daemon/tests/test_discovery_vectors.py`).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::{Clock, FakeClock};
use agentconnect_core::encoding::{b64_decode, hex};
use agentconnect_core::listing::{MAX_LISTING_BYTES, MAX_OWNER_FILE_BYTES};
use agentconnect_runtime::config::directory_url;
use agentconnect_runtime::directory::{
    DirectoryClient, DirectoryError, MAX_ANSWER_BYTES, MAX_SEARCH_BYTES, REQUEST_TIMEOUT,
};
use agentconnect_runtime::ownerfile::{
    FETCH_TIMEOUT, HTTPS_PORT, OwnerFetch, fetch_owner_file, public_addresses,
};
use agentconnect_runtime::platform::{
    HttpRequest, HttpResponse, ManualTimer, MemoryPinnedTransport, PinnedTransport, TransportError,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-ownerfile.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_limits_are_the_pythons() {
    let v = vectors();
    let limits = &v["limits"];
    assert_eq!(
        FETCH_TIMEOUT.as_secs_f64(),
        limits["fetch_timeout_secs"].as_f64().unwrap()
    );
    assert_eq!(
        REQUEST_TIMEOUT.as_secs_f64(),
        limits["request_timeout_secs"].as_f64().unwrap()
    );
    assert_eq!(limits["https_port"], HTTPS_PORT);
    assert_eq!(limits["max_owner_file_bytes"], MAX_OWNER_FILE_BYTES);
}

#[tokio::test]
async fn the_addresses_kept_are_the_pythons() {
    let v = vectors();
    let cases = v["public_addresses"].as_array().unwrap();
    for case in cases {
        let host = case["host"].as_str().unwrap();
        let port = u16::try_from(case["port"].as_u64().unwrap()).unwrap();
        // The resolver answers the absolute name the Python one was asked.
        let mut names = HashMap::new();
        if let Some(answer) = case["resolves_to"].as_array() {
            let addresses: Vec<IpAddr> = answer
                .iter()
                .map(|a| a.as_str().unwrap().parse().unwrap())
                .collect();
            names.insert(format!("{}.", host.trim_end_matches('.')), addresses);
        }
        let net = MemoryPinnedTransport::new(names, |_, _| {
            Err(TransportError::Request("no requests here".into()))
        });
        match public_addresses(&net, host, port).await {
            Ok(kept) => {
                let kept: Vec<String> = kept.iter().map(ToString::to_string).collect();
                assert_eq!(json!(kept), case["public"], "{case}");
            }
            Err(_) => assert_eq!(case["error"], true, "{case}"),
        }
        let lookups: Vec<Value> = net
            .lookups()
            .into_iter()
            .map(|(name, port)| json!([name, port]))
            .collect();
        assert_eq!(Value::Array(lookups), case["lookups"], "{case}");
    }
    // Literals, kept and refused, names with mixed answers, and a name that
    // doesn't resolve are all in the file.
    let any = |pred: &dyn Fn(&Value) -> bool| cases.iter().any(pred);
    assert!(any(
        &|c| c["lookups"] == json!([]) && c["public"] != json!([])
    ));
    assert!(any(
        &|c| c["lookups"] == json!([]) && c["public"] == json!([])
    ));
    assert!(any(&|c| c["error"] == true));
    assert!(any(&|c| {
        let (all, kept) = (&c["resolves_to"], &c["public"]);
        all.as_array()
            .is_some_and(|a| a.len() > kept.as_array().map_or(0, Vec::len))
            && kept.as_array().is_some_and(|k| !k.is_empty())
    }));
}

/// The names a case's resolver knows, and an answer from its server (or a
/// refused connection when it has none), as a memory transport.
fn pinned(case: &Value) -> MemoryPinnedTransport {
    let names = case["names"]
        .as_object()
        .unwrap()
        .iter()
        .filter_map(|(name, found)| {
            let found: Vec<IpAddr> = found
                .as_array()?
                .iter()
                .map(|a| a.as_str().unwrap().parse().unwrap())
                .collect();
            Some((name.clone(), found))
        })
        .collect();
    let answer = case.get("answer").cloned();
    MemoryPinnedTransport::new(names, move |_, _| match &answer {
        None => Err(TransportError::Request("connection refused".into())),
        Some(a) => {
            let mut body = b64_decode(a["body"].as_str().unwrap(), "body").unwrap();
            let pad = usize::try_from(a["pad"].as_u64().unwrap()).unwrap();
            body.extend(std::iter::repeat_n(b' ', pad));
            Ok(HttpResponse {
                status: u16::try_from(a["status"].as_u64().unwrap()).unwrap(),
                headers: a["headers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
                    .collect(),
                body,
            })
        }
    })
}

/// What a case's transport saw: the lookups, the address dialled and the
/// request sent, as the vectors write them.
fn seen(net: &MemoryPinnedTransport, case: &Value) {
    let lookups: Vec<Value> = net
        .lookups()
        .into_iter()
        .map(|(name, port)| json!([name, port]))
        .collect();
    assert_eq!(Value::Array(lookups), case["lookups"], "{case}");
    let requests = net.requests();
    let dialled = requests.first().map(|r| r.address.to_string());
    assert_eq!(json!(dialled), case["dialled"], "{case}");
    if !case["request"].is_null() {
        let r = &requests[0].request;
        let want = json!({
            "method": r.method,
            "url": r.url,
            "headers": r.headers.iter().map(|(k, v)| [k, v]).collect::<Vec<_>>(),
        });
        assert_eq!(want, case["request"], "{case}");
    }
}

fn clock() -> (Arc<FakeClock>, ManualTimer) {
    let clock = Arc::new(FakeClock::new(Duration::from_secs(1_735_689_600)));
    let timer = ManualTimer::new(Arc::clone(&clock));
    (clock, timer)
}

#[tokio::test]
async fn owner_files_are_fetched_as_the_python_fetches_them() {
    let v = vectors();
    let cases = v["fetch"].as_array().unwrap();
    for case in cases {
        let net = pinned(case);
        let (clock, timer) = clock();
        let got = fetch_owner_file(
            &net,
            &timer,
            clock.as_ref(),
            case["domain"].as_str().unwrap(),
        )
        .await;
        let data = got.data.as_ref().map(|d| hex(&Sha256::digest(d)));
        assert_eq!(json!(data), case["data"], "{case}");
        assert_eq!(json!(got.failure), case["failure"], "{case}");
        seen(&net, case);
        for r in net.requests() {
            assert_eq!(r.max_body, MAX_OWNER_FILE_BYTES, "{case}");
            assert_eq!(r.timeout, FETCH_TIMEOUT, "{case}");
        }
    }
    for failure in [
        "bad_domain",
        "blocked",
        "unreachable",
        "redirect",
        "status",
        "content_type",
    ] {
        assert!(cases.iter().any(|c| c["failure"] == failure), "{failure}");
    }
    for failure in ["encoding", "too_large"] {
        assert!(cases.iter().any(|c| c["failure"] == failure), "{failure}");
    }
    assert!(cases.iter().any(|c| c["failure"].is_null()));
}

fn error_json(e: &DirectoryError) -> Value {
    json!({
        "code": e.code,
        "status": e.status,
        "detail": e.detail,
        "kind": e.kind,
        "transient": e.transient(),
        "maybe_accepted": e.maybe_accepted(),
        "text": e.to_string(),
    })
}

#[tokio::test]
async fn a_directory_is_dialled_as_the_python_dials_it() {
    let v = vectors();
    for case in v["directory"].as_array().unwrap() {
        let net = Arc::new(pinned(case));
        let (clock, timer) = clock();
        let client = DirectoryClient::new(
            "https://directory.example.org",
            Arc::clone(&net),
            Arc::new(timer),
            clock as Arc<dyn Clock>,
        )
        .unwrap();
        let listing = br#"{"listing": 1}"#;
        let got = match case["call"].as_str().unwrap() {
            "publish" => client.publish(listing).await.map(Value::Object),
            "withdraw" => client.withdraw(listing).await.map(Value::Object),
            "search" => client.search(Some("plan"), None).await.map(Value::Object),
            _ => client
                .fetch_listing("alice")
                .await
                .map(|b| json!(hex(&Sha256::digest(b)))),
        };
        match got {
            Ok(answer) => assert_eq!(answer, case["ok"], "{case}"),
            Err(e) => {
                let mut want = case["error"].clone();
                if e.code == "unreachable" {
                    // Python's detail is the exception's class name, which
                    // names nothing this runtime has: left empty here.
                    assert_eq!(
                        (e.detail.as_str(), e.to_string()),
                        ("", "unreachable".into())
                    );
                    let want = want.as_object_mut().unwrap();
                    want.insert("detail".into(), json!(""));
                    want.insert("text".into(), json!("unreachable"));
                }
                assert_eq!(error_json(&e), want, "{case}");
            }
        }
        seen(&net, case);
        let cap = match case["call"].as_str() {
            Some("fetch_listing") => MAX_LISTING_BYTES,
            Some("search") => MAX_SEARCH_BYTES,
            _ => MAX_ANSWER_BYTES,
        };
        for r in net.requests() {
            assert_eq!(r.max_body, cap, "{case}");
            assert_eq!(r.timeout, REQUEST_TIMEOUT, "{case}");
        }
    }
}

/// A transport whose every call waits forever.
struct Hanging;

impl PinnedTransport for Hanging {
    fn resolve(
        &self,
        _host: &str,
        _port: u16,
    ) -> impl Future<Output = Result<Vec<IpAddr>, TransportError>> + Send {
        std::future::pending()
    }

    fn request_to(
        &self,
        _request: HttpRequest,
        _address: IpAddr,
        _max_body: usize,
        _timeout: Duration,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        std::future::pending()
    }
}

/// The whole exchange, resolution included, has its deadline: an owner
/// file's 5 seconds, a directory request's 10, on the runtime's timer.
#[tokio::test]
async fn a_fetch_or_a_request_that_takes_too_long_times_out() {
    let (clock, timer) = clock();
    let timer = Arc::new(timer);
    let fetch = {
        let (clock, timer) = (Arc::clone(&clock), Arc::clone(&timer));
        tokio::spawn(async move {
            fetch_owner_file(&Hanging, &timer, clock.as_ref(), "example.org").await
        })
    };
    let client = DirectoryClient::new(
        "http://localhost:8471",
        Arc::new(Hanging),
        Arc::clone(&timer),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();
    let request = tokio::spawn(async move { client.publish(b"{}").await });
    // Bounded, so code that never sleeps fails here instead of hanging.
    for _ in 0..10_000 {
        if timer.waiting() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(timer.waiting(), 2);
    timer.advance(FETCH_TIMEOUT - Duration::from_secs(1));
    tokio::task::yield_now().await;
    assert!(!fetch.is_finished());
    timer.advance(Duration::from_secs(1));
    assert_eq!(
        fetch.await.unwrap(),
        OwnerFetch {
            data: None,
            failure: Some("timeout")
        }
    );
    timer.advance(REQUEST_TIMEOUT - FETCH_TIMEOUT - Duration::from_secs(1));
    tokio::task::yield_now().await;
    assert!(!request.is_finished());
    timer.advance(Duration::from_secs(1));
    let e = request.await.unwrap().unwrap_err();
    assert_eq!((e.code.as_str(), e.status), ("timeout", 0));
}

/// What localhost resolves to (`None`: nothing), a directory URL, and the
/// address dialled or the code of the error.
type Loopback = (
    Option<Vec<IpAddr>>,
    &'static str,
    Result<IpAddr, &'static str>,
);

/// A loopback `http://` directory is dialled at its literal or at the
/// first loopback address its name resolves to, never anywhere else; a
/// name with no loopback address is blocked, and one that doesn't resolve,
/// or a port that isn't a number, unreachable.
#[tokio::test]
async fn a_loopback_directory_is_dialled_only_on_loopback() {
    let ok = |_: &HttpRequest, _: IpAddr| {
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: b"{}".to_vec(),
        })
    };
    let local: IpAddr = "127.0.0.1".parse().unwrap();
    let private: IpAddr = "10.0.0.1".parse().unwrap();
    let (clock, timer) = clock();
    let (timer, clock) = (Arc::new(timer), clock as Arc<dyn Clock>);
    // What localhost resolves to, the URL, and the address dialled or the
    // error's code.
    let cases: [Loopback; 7] = [
        (Some(vec![local]), "http://localhost:8471", Ok(local)),
        (
            Some(vec![private, local]),
            "http://localhost:8471/",
            Ok(local),
        ),
        (Some(vec![private]), "http://localhost:8471", Err("blocked")),
        (Some(vec![]), "http://localhost:8471", Err("blocked")),
        (None, "http://localhost:8471", Err("unreachable")),
        (
            Some(vec![local]),
            "http://localhost:abc",
            Err("unreachable"),
        ),
        (
            None,
            "http://[::ffff:127.0.0.1]:8471",
            Ok("::ffff:127.0.0.1".parse().unwrap()),
        ),
    ];
    for (found, url, want) in cases {
        let names = found
            .map(|f| ("localhost".to_owned(), f))
            .into_iter()
            .collect();
        let net = Arc::new(MemoryPinnedTransport::new(names, ok));
        let client = DirectoryClient::new(
            url,
            Arc::clone(&net),
            Arc::clone(&timer),
            Arc::clone(&clock),
        )
        .unwrap();
        let got = client.publish(b"{}").await;
        let dialled = net
            .requests()
            .first()
            .map(|r| (r.address, r.request.url.clone()));
        match want {
            Ok(address) => {
                assert!(got.is_ok(), "{url}");
                let base = url.trim_end_matches('/');
                assert_eq!(
                    dialled,
                    Some((address, format!("{base}/v0/listings"))),
                    "{url}"
                );
            }
            Err(code) => {
                assert_eq!(got.unwrap_err().code, code, "{url}");
                assert_eq!(dialled, None, "{url}");
            }
        }
    }
    let net = Arc::new(MemoryPinnedTransport::new(HashMap::new(), ok));
    for url in [
        "http://10.0.0.1:8080",
        "http://private.example",
        "not a url",
    ] {
        let e = DirectoryClient::new(
            url,
            Arc::clone(&net),
            Arc::clone(&timer),
            Arc::clone(&clock),
        )
        .unwrap_err();
        assert_eq!(e.code, "bad_directory_url", "{url}");
        assert!(!e.detail.contains("10.0.0.1") && !e.detail.contains("private"));
    }
    let client = DirectoryClient::new("https://directory.example.org/", net, timer, clock).unwrap();
    assert!(format!("{client:?}").contains(r#""https://directory.example.org""#));
}

/// A directory's base URL is taken, made plain, or refused as the Python
/// config does it (`_directory_url`), by both ways in: the config and the
/// directory client, which checks it with the config's parser.
#[test]
fn directory_urls_are_checked_as_the_python_config_checks_them() {
    let v = vectors();
    let (clock, timer) = clock();
    let (timer, clock) = (Arc::new(timer), clock as Arc<dyn Clock>);
    let net = Arc::new(MemoryPinnedTransport::new(HashMap::new(), |_, _| {
        Err(TransportError::Request("nothing is sent".into()))
    }));
    for case in v["directory_urls"].as_array().unwrap() {
        let url = case["url"].as_str().unwrap();
        let configured = directory_url(url, "directory.example.org");
        assert_eq!(
            configured.as_ref().ok().map(String::as_str),
            case["ok"].as_str(),
            "config: {case}"
        );
        let client = DirectoryClient::new(
            url,
            Arc::clone(&net),
            Arc::clone(&timer),
            Arc::clone(&clock),
        );
        assert_eq!(client.is_ok(), case["ok"].is_string(), "client: {case}");
        if let Ok(client) = client {
            let shown = format!("{client:?}");
            assert!(shown.contains(case["ok"].as_str().unwrap()), "{case}");
        } else if let Err(e) = client {
            assert_eq!(e.code, "bad_directory_url");
            assert!(url.len() < 8 || !e.to_string().contains(url), "{case}");
        }
    }
}

/// A transport that gives up at its own deadline is a timeout, as the
/// runtime's own deadline is, not an unreachable host.
#[tokio::test]
async fn a_transport_timeout_is_a_timeout() {
    let names = HashMap::from([
        ("example.org.".to_owned(), vec!["8.8.8.8".parse().unwrap()]),
        (
            "directory.example.org.".to_owned(),
            vec!["8.8.8.8".parse().unwrap()],
        ),
    ]);
    let net = Arc::new(MemoryPinnedTransport::new(names, |_, _| {
        Err(TransportError::TimedOut)
    }));
    let (clock, timer) = clock();
    let timer = Arc::new(timer);
    let got = fetch_owner_file(net.as_ref(), timer.as_ref(), clock.as_ref(), "example.org").await;
    assert_eq!(got.failure, Some("timeout"));
    let client = DirectoryClient::new(
        "https://directory.example.org",
        net,
        timer,
        clock as Arc<dyn Clock>,
    )
    .unwrap();
    let e = client.publish(b"{}").await.unwrap_err();
    assert_eq!((e.code.as_str(), e.status), ("timeout", 0));
}
