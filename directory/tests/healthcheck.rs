//! `agentconnect-directory healthcheck`: the probe a container health check
//! runs in the distroless image (no shell, no curl). It asks the
//! operator's listener (`AC_DIRECTORY_METRICS_ADDR`) for `/healthz` and
//! exits 0 or 1.

mod common;

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use agentconnect_core::encoding::b64;
use common::{HOST, Harness, RELAY};

/// Kills the directory when the test ends, however it ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn directory(addr: &str, key: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentconnect-directory"));
    cmd.env("AC_DIRECTORY_ADDR", addr)
        .env("AC_DIRECTORY_HOST", HOST)
        .env("AC_DIRECTORY_RELAYS", RELAY)
        .env("AC_DIRECTORY_TOKEN_KEYS", key)
        .env("AC_DIRECTORY_DB", "memory:")
        .env("NO_COLOR", "1");
    cmd
}

/// `agentconnect-directory healthcheck` with the public listener at `addr`
/// and the operator's at `metrics`.
fn healthcheck(addr: &str, key: &str, metrics: &str) -> Output {
    let child = directory(addr, key)
        .env("AC_DIRECTORY_METRICS_ADDR", metrics)
        .arg("healthcheck")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A directory that ignored the argument would serve forever: bounded.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(child.wait_with_output()));
    rx.recv_timeout(Duration::from_secs(20))
        .expect("healthcheck did not exit")
        .unwrap()
}

/// A directory serving on free ports, its log lines on `rx`.
fn serving(key: &str) -> (Running, mpsc::Receiver<String>) {
    let mut child = directory("127.0.0.1:0", key)
        .env("AC_DIRECTORY_METRICS_ADDR", "127.0.0.1:0")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let running = Running(child);
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    (running, rx)
}

#[test]
fn healthcheck_exits_0_for_a_running_directory_and_1_otherwise() {
    let key = b64(&Harness::new().dk.public_key());
    let (running, rx) = serving(&key);
    let metrics = address_from(&rx, "metrics listening");
    let public = address_from(&rx, "directory listening").to_string();

    let healthy = healthcheck(&public, &key, &metrics.to_string());
    assert_eq!(healthy.status.code(), Some(0), "{healthy:?}");
    let any = healthcheck(&public, &key, &format!("0.0.0.0:{}", metrics.port()));
    assert_eq!(any.status.code(), Some(0), "{any:?}");

    drop(running);
    let down = healthcheck(&public, &key, &metrics.to_string());
    assert_eq!(down.status.code(), Some(1), "{down:?}");
    assert!(String::from_utf8_lossy(&down.stderr).contains("unhealthy"));
}

/// The address after `marker` on the directory's log line that has it.
fn address_from(rx: &mpsc::Receiver<String>, marker: &str) -> SocketAddr {
    loop {
        let line = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("directory did not start");
        if line.contains(marker) {
            let at = line.find("127.0.0.1:").expect("listen address");
            let text: String = line[at..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ':')
                .collect();
            return text.parse().unwrap();
        }
    }
}

#[test]
fn healthcheck_probes_the_metrics_listener_not_the_public_one() {
    // The public listener's connection caps can refuse a probe under load,
    // and an orchestrator would then restart a working directory: the probe
    // goes to the operator's listener.
    let key = b64(&Harness::new().dk.public_key());
    let (_running, rx) = serving(&key);
    let metrics = address_from(&rx, "metrics listening");
    let _public = address_from(&rx, "directory listening");
    // Nothing listens at this public address: only the metrics listener
    // can answer.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let out = healthcheck(&closed, &key, &metrics.to_string());
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}
