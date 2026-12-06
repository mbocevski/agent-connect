//! A panic reported without its message.
//!
//! Rust's default panic hook writes the panic's message to stderr, and a
//! message can carry data: an `unwrap()` on an error formats the error, an
//! `expect` or a `panic!` can format a value. Each entry point (the relay,
//! the directory, the Python bindings) installs [`install_hook`] first, so a
//! panic is reported by the fact, its thread and its location only: the
//! reporter is never handed the message or the payload. Unwinding is
//! unchanged.

/// Where a panic is reported: the thread's name, and the file and line.
pub type Report = fn(thread: &str, file: &str, line: u32);

/// Replace the panic hook with one that hands `report` the panic's thread
/// and location, never its message.
pub fn install_hook(report: Report) {
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        let (file, line) = info
            .location()
            .map_or(("unknown", 0), |at| (at.file(), at.line()));
        report(name, file, line);
    }));
}

/// A [`Report`] writing one JSON line to stderr: `event` (`panic`),
/// `level`, `thread`, `file` and `line`.
pub fn report_to_stderr(thread: &str, file: &str, line: u32) {
    let record = serde_json::json!({
        "event": "panic",
        "level": "error",
        "thread": thread,
        "file": file,
        "line": line,
    });
    eprintln!("{record}");
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static REPORTED: Mutex<Vec<(String, String, u32)>> = Mutex::new(Vec::new());

    fn record(thread: &str, file: &str, line: u32) {
        REPORTED
            .lock()
            .unwrap()
            .push((thread.to_owned(), file.to_owned(), line));
    }

    /// A panic reaches the reporter as its thread and location; its message,
    /// which here formats a value, never does (the reporter has no way to
    /// see it), and unwinding goes on.
    #[test]
    fn a_panic_is_reported_by_its_thread_and_location() {
        install_hook(record);
        let value = format!("{:x}", std::process::id());
        let at = line!() + 3;
        let unwound = std::thread::Builder::new()
            .name("reported".into())
            .spawn(move || panic!("bad value {value}"))
            .unwrap()
            .join();
        assert!(unwound.is_err(), "unwinding is unchanged");
        let reported = REPORTED.lock().unwrap();
        let ours: Vec<_> = reported.iter().filter(|r| r.0 == "reported").collect();
        assert_eq!(ours, [&("reported".to_owned(), file!().to_owned(), at)]);
    }
}
