//! What a person hears of a database that can't work: which file it is, what
//! is wrong with it, and what helps.
//!
//! - **A call** from outside that met it answers `503 database_unusable`
//!   ([`super::outage::Outcome`]), so an app reads it from the error, and
//!   `agentconnect status` prints it.
//! - **The status** names a database that the call itself could do without.
//! - **The log and the events** have it once, then at most once in
//!   [`TELL_EVERY`] with the number of failures since, however often somebody
//!   asks. The event waits until it can be recorded, which the runtime's own
//!   database may refuse meanwhile.
//!
//! Every text here is fixed: nothing of `SQLite`'s, which may quote a
//! statement, and no path.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use agentconnect_core::provider::{StoreFaults, Trouble};

use super::Node;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::store::kv;

/// How often, at most, the log and the events tell of one database.
const TELL_EVERY: Duration = Duration::from_hours(1);
/// How often, at most, a database that failed is tried, and an event that
/// couldn't be recorded.
const TRY_EVERY: Duration = Duration::from_mins(1);
/// A damaged file is taken for mended once nothing has failed in it for so
/// long: longer than the pauses of what is tried again until it works.
const MENDED_AFTER: Duration = Duration::from_mins(5);

/// The row written, and deleted, to try the runtime's own.
const TRY_KEY: &str = "try_a_write";

/// The databases, the runtime's own first.
const FILES: [&str; 2] = ["daemon.sqlite3", "mls.sqlite3"];

/// A database that can't work now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unusable {
    file: &'static str,
    trouble: Trouble,
}

impl Unusable {
    /// The database that has failed since `before` was read ([`counts`]).
    pub(super) fn since(before: [u64; 2], faults: [&StoreFaults; 2]) -> Option<Self> {
        let now = counts(faults);
        (0..FILES.len())
            .find(|&n| now[n] > before[n])
            .map(|n| Self {
                file: FILES[n],
                // Another call may have written to it since.
                trouble: faults[n].trouble().unwrap_or(Trouble::Other),
            })
    }

    /// What helps.
    fn help(self) -> &'static str {
        match self.trouble {
            Trouble::Full => "Free some disk space: it goes on by itself then.",
            Trouble::Io => "Check the disk: it goes on by itself once the file can be used.",
            Trouble::Damaged => {
                "Groups that don't need the damaged part go on. Check the disk. If it stays like \
                 this, start with an empty data directory and ask to be invited again."
            }
            Trouble::Refused => {
                "Check the file's owner and permissions, and that its disk isn't read-only."
            }
            Trouble::Busy => "Stop the other program that uses it.",
            Trouble::Moved => {
                "Move the same file back, or stop the runtime before you change its data directory."
            }
            Trouble::Other => "If it stays like this, stop the runtime and start it again.",
        }
    }

    /// It in one line.
    pub(super) fn sentence(self) -> String {
        format!(
            "{} can't be used: {}. {}",
            self.file,
            self.trouble,
            self.help()
        )
    }

    /// It as fields, for the status and the events.
    fn fields(self) -> Vec<(String, Json)> {
        let text = |s: &str| Json::String(s.to_owned());
        vec![
            ("database".into(), text(self.file)),
            ("problem".into(), Json::String(self.trouble.to_string())),
            ("help".into(), text(self.help())),
        ]
    }
}

/// How often each database has failed.
pub(super) fn counts(faults: [&StoreFaults; 2]) -> [u64; 2] {
    faults.map(StoreFaults::outages)
}

/// What was told of one database.
#[derive(Default)]
struct Told {
    /// Its failures by then.
    failures: u64,
    /// Its failures when it was last looked at, and since when it is so many.
    seen: Option<(u64, SystemTime)>,
    logged: Option<SystemTime>,
    /// The event not recorded yet.
    owed: Option<(Unusable, u64)>,
    /// When it was last tried to record it, or to write to the database.
    tried: Option<SystemTime>,
}

/// What was told of the databases.
#[derive(Default)]
pub(super) struct Telling(Mutex<[Told; 2]>);

/// What [`Telling::take`] found due.
#[derive(Default)]
struct Due {
    /// To log, each with its failures since the last time.
    log: Vec<(Unusable, u64)>,
    /// The databases to write to, to know whether they work again.
    write: [bool; 2],
    /// The events to record.
    record: Vec<(usize, Unusable, u64)>,
}

/// Whether `every` has passed since `last`, or the clock went back.
fn due(last: Option<SystemTime>, now: SystemTime, every: Duration) -> bool {
    last.is_none_or(|last| {
        now.duration_since(last)
            .map_or(true, |since| since >= every)
    })
}

impl Telling {
    /// What is to be done now.
    fn take(&self, faults: [&StoreFaults; 2], now: SystemTime) -> Due {
        let mut todo = Due::default();
        let mut told = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for (n, told) in told.iter_mut().enumerate() {
            let failures = faults[n].outages();
            match told.seen {
                Some((seen, since)) if seen == failures => {
                    if due(Some(since), now, MENDED_AFTER) {
                        faults[n].damage_over();
                    }
                }
                _ => told.seen = Some((failures, now)),
            }
            if failures > told.failures && due(told.logged, now, TELL_EVERY) {
                let unusable = Unusable {
                    file: FILES[n],
                    trouble: faults[n].trouble().unwrap_or(Trouble::Other),
                };
                let since = failures - told.failures;
                (told.failures, told.logged) = (failures, Some(now));
                todo.log.push((unusable, since));
                told.owed = Some((unusable, since + told.owed.map_or(0, |(_, n)| n)));
            }
            let failing = faults[n].trouble().is_some();
            if (failing || told.owed.is_some()) && due(told.tried, now, TRY_EVERY) {
                told.tried = Some(now);
                todo.write[n] = failing;
                todo.record
                    .extend(told.owed.map(|(unusable, since)| (n, unusable, since)));
            }
        }
        todo
    }

    fn recorded(&self, n: usize) {
        let mut told = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        told[n].owed = None;
    }
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Tell the log and the human of a database that has failed since they
    /// last heard of it, if it is time to, and find out whether it works
    /// again: that it can be read doesn't say so, and a quiet group's
    /// database would be written to only with its next message. Never in a
    /// transaction.
    pub(crate) fn tell_unusable(&self) {
        let Some(databases) = self.databases() else {
            return;
        };
        let due = self.telling.take(databases.both_faults(), self.timer.now());
        for (unusable, failures) in due.log {
            tracing::warn!(
                database = unusable.file,
                problem = %unusable.trouble,
                failures,
                "database_unusable"
            );
        }
        // Each failure is counted where it happens.
        if due.write[0] {
            let _ = self.tx(|tx| {
                kv::set(tx, TRY_KEY, "1")?;
                kv::delete(tx, TRY_KEY)
            });
        }
        if due.write[1] {
            let _ = databases.client().lock().map(|core| core.try_a_write());
        }
        for (n, unusable, failures) in due.record {
            let mut data = unusable.fields();
            data.push(("failures".into(), Json::Number(failures.into())));
            let data = Json::Object(data);
            if self
                .emit_event(None, "database_unusable", None, &data)
                .is_ok()
            {
                self.telling.recorded(n);
            }
        }
    }

    /// The databases that have failed and in which nothing was saved since,
    /// for the status.
    pub(super) fn unusable_now(&self) -> Vec<Json> {
        let Some(databases) = self.databases() else {
            return Vec::new();
        };
        let faults = databases.both_faults();
        (0..FILES.len())
            .filter_map(|n| {
                Some(Json::Object(
                    Unusable {
                        file: FILES[n],
                        trouble: faults[n].trouble()?,
                    }
                    .fields(),
                ))
            })
            .collect()
    }

    /// The database to blame for a frame that one kept from being handled.
    pub(super) fn blamed(&self) -> Vec<(String, Json)> {
        let Some(databases) = self.databases() else {
            return Vec::new();
        };
        let faults = databases.both_faults();
        (0..FILES.len())
            .find_map(|n| Some((n, faults[n].trouble()?)))
            .map_or_else(Vec::new, |(n, trouble)| {
                Unusable {
                    file: FILES[n],
                    trouble,
                }
                .fields()
            })
    }
}

#[cfg(test)]
mod tests;
