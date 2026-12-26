//! A panic reported without its message.
//!
//! Rust's default panic hook writes the panic's message to stderr, and a
//! message can carry data: an `unwrap()` on an error formats the error, an
//! `expect` or a `panic!` can format a value. Each entry point (the relay,
//! the directory, the Python bindings) installs [`install_hook`] first, so a
//! panic is reported by the fact, its thread and its location only: the
//! reporter is never handed the message or the payload. Unwinding is
//! unchanged.

use std::io::Write as _;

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
/// `level`, `thread`, `file` and `line`. A stderr that can't be written (a
/// closed pipe) loses the line, never the process: a panic inside the hook
/// would abort it.
pub fn report_to_stderr(thread: &str, file: &str, line: u32) {
    let record = serde_json::json!({
        "event": "panic",
        "level": "error",
        "thread": thread,
        "file": file,
        "line": line,
    });
    write_stderr_line(&record.to_string());
}

/// Write `line` and its line break to stderr in one call. Stderr is shared
/// with writers this library knows nothing of (the host language's logging),
/// so a line written in pieces can have one of theirs inside it, and whoever
/// reads line by line loses both. A stderr that can't be written loses the
/// line, never the process.
pub fn write_stderr_line(line: &str) {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{line}\n").as_bytes());
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static REPORTED: Mutex<Vec<(String, String, u32)>> = Mutex::new(Vec::new());

    /// A panic reported to a stderr nobody reads (a pipe whose reader is
    /// gone) still unwinds to its `catch_unwind`, and the process goes on:
    /// the report is lost, not the process. Run in a child process, whose
    /// stderr is such a pipe from the start.
    #[cfg(unix)]
    #[test]
    fn a_panic_reported_to_a_closed_stderr_still_unwinds() {
        const CHILD: &str = "AC_TEST_PANIC_CLOSED_STDERR";
        if std::env::var_os(CHILD).is_some() {
            install_hook(report_to_stderr);
            let unwound = std::panic::catch_unwind(|| panic!("in the child")).is_err();
            println!("unwound={unwound}");
            std::process::exit(0);
        }
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "panic::tests::a_panic_reported_to_a_closed_stderr_still_unwinds",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stderr(writer)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{:?}: {said}", out.status);
        assert!(said.contains("unwound=true"), "{said}");
    }

    /// `report_to_stderr` writes one JSON line with the thread, file and line
    /// and nothing of the message. Run in a child process, whose stderr is
    /// read here.
    #[test]
    fn a_panic_is_written_to_stderr_as_one_json_line_without_its_message() {
        const CHILD: &str = "AC_TEST_PANIC_STDERR_LINE";
        if std::env::var_os(CHILD).is_some() {
            install_hook(report_to_stderr);
            let _ = std::thread::Builder::new()
                .name("child-thread".into())
                .spawn(|| panic!("secret message"))
                .unwrap()
                .join();
            std::process::exit(0);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "panic::tests::a_panic_is_written_to_stderr_as_one_json_line_without_its_message",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!said.contains("secret message"), "{said}");
        let line = said
            .lines()
            .find(|l| l.contains("\"event\""))
            .unwrap_or_else(|| panic!("no report in {said}"));
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["event"], "panic");
        assert_eq!(record["level"], "error");
        assert_eq!(record["thread"], "child-thread");
        assert_eq!(record["file"], file!());
        assert!(record["line"].as_u64().unwrap() > 0);
    }

    /// A panic report is written in one piece, so a line another writer puts
    /// on the same stderr can't land inside it. The other writers here go to
    /// the descriptor itself, as another language's do: the standard
    /// library's lock doesn't hold them back. Run in a child process, whose
    /// stderr is read here.
    #[cfg(unix)]
    #[test]
    fn panic_reports_and_other_lines_on_stderr_stay_whole() {
        use std::os::fd::AsFd as _;

        const CHILD: &str = "AC_TEST_PANIC_STDERR_SHARED";
        const THREADS: usize = 8;
        const EACH: usize = 200;
        if std::env::var_os(CHILD).is_some() {
            install_hook(report_to_stderr);
            let stderr = std::io::stderr().as_fd().try_clone_to_owned().unwrap();
            let stderr = std::fs::File::from(stderr);
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    let mut out = &stderr;
                    scope.spawn(move || {
                        for _ in 0..EACH {
                            out.write_all(b"{\"event\":\"other\"}\n").unwrap();
                        }
                    });
                    scope.spawn(|| {
                        for _ in 0..EACH {
                            assert!(std::panic::catch_unwind(|| panic!("in the child")).is_err());
                        }
                    });
                }
            });
            std::process::exit(0);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "panic::tests::panic_reports_and_other_lines_on_stderr_stay_whole",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        let said = String::from_utf8_lossy(&out.stderr);
        let mut events = Vec::new();
        for line in said.lines() {
            let record: serde_json::Value =
                serde_json::from_str(line).unwrap_or_else(|_| panic!("not one record: {line:?}"));
            events.push(record["event"].as_str().unwrap().to_owned());
        }
        let count = |event: &str| events.iter().filter(|e| *e == event).count();
        assert_eq!(
            (count("panic"), count("other")),
            (THREADS * EACH, THREADS * EACH)
        );
    }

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
