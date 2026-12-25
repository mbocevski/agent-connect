//! What a crash left while a token, a webhook secret or the local API's
//! certificate was written goes at the next start, once the data directory's lock is held.

use std::sync::Arc;

use super::keystore_choice_tests::open;
use crate::platform::MemoryKeyStore;

/// Whatever process id wrote them, and never while another runtime holds the
/// directory: that one may be writing. Regression: only a file under the
/// daemon's own process id went, and the others kept their secret for good.
#[tokio::test]
async fn a_start_removes_what_a_crash_left_but_not_another_runtimes_files() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyStore::new());
    let own = std::process::id();
    let left = [
        format!(".api-token.{own}.tmp"),
        format!(".api-tls.key.{own}.tmp"),
        ".human-token.1.tmp".to_owned(),
        ".api-tls.key.1.tmp".to_owned(),
        ".webhook-secret.a1b2c3d4.tmp".to_owned(),
        ".a2a-facade-token.a1b2c3d4.tmp".to_owned(),
    ];
    let leave = || {
        for name in &left {
            std::fs::write(dir.path().join(name), b"left by a crash").unwrap();
        }
    };
    let there = || left.iter().filter(|n| dir.path().join(n).exists()).count();

    leave();
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(there(), 0);
    leave();
    assert!(open(dir.path(), "auto", true, &keyring).is_err(), "locked");
    assert_eq!(there(), left.len());
    node.stop().await;
    let node = open(dir.path(), "auto", true, &keyring).unwrap();
    assert_eq!(there(), 0);
    node.stop().await;
}
