//! The directory's panic hook (`logging::install_panic_hook`, installed
//! first in `main`): a panic is logged by its thread and location, never its
//! message, which can carry data. A test binary of its own: the hook and the
//! subscriber are the process's.

use std::sync::{Arc, Mutex};

use agentconnect_directory::logging;
use tracing_subscriber::fmt::MakeWriter;

/// The log, captured.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Captured {
    type Writer = Captured;

    fn make_writer(&self) -> Captured {
        self.clone()
    }
}

/// `text` without its terminal colour codes.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            chars.by_ref().find(|&c| c == 'm');
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn a_panic_is_logged_by_its_location_never_its_message() {
    let logs = Captured::default();
    tracing::subscriber::set_global_default(logging::subscriber(Some("info"), false, logs.clone()))
        .unwrap();
    logging::install_panic_hook();
    // Not the number alone: a short one turns up in a line's timestamp.
    let value = format!("data-{:x}", std::process::id() ^ 0x5eed);
    let marker = value.clone();
    let at = line!() + 3;
    let unwound = std::thread::Builder::new()
        .name("panicking".into())
        .spawn(move || panic!("a bad value {value}"))
        .unwrap()
        .join();
    assert!(unwound.is_err(), "unwinding is unchanged");
    // The test's own failures keep their messages.
    drop(std::panic::take_hook());
    let text = plain(&String::from_utf8(logs.0.lock().unwrap().clone()).unwrap());
    assert!(!text.contains(&marker), "{text}");
    let line = text.lines().find(|l| l.contains("panic")).expect("logged");
    assert!(line.contains("ERROR"), "{line}");
    assert!(line.contains("thread=\"panicking\""), "{line}");
    assert!(line.contains(&format!("line={at}")), "{line}");
    assert!(line.contains("panic_hook.rs"), "{line}");
}
