//! Fault injection at the runtime's step boundaries (ADR-004): compiled
//! into tests, absent from a native build.

use std::collections::HashMap;
use std::sync::Mutex;

/// What an armed failpoint does when it is hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Fail with [`FailpointError`]: a transient failure the runtime
    /// retries.
    Error,
    /// Panic: nothing in the runtime handles it, as if the process died
    /// there; the test starts the runtime again.
    Crash,
    /// Kill the process (`SIGKILL`), where a test runs the node in one of
    /// its own: what [`Action::Crash`] stands for.
    #[cfg(unix)]
    Kill,
}

/// An injected transient failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("failpoint {0}")]
pub struct FailpointError(pub String);

/// The runtime's failpoints: a step boundary calls [`Failpoints::hit`] with
/// its name.
pub trait Failpoints: Send + Sync {
    /// Pass the failpoint `name`.
    ///
    /// # Errors
    ///
    /// [`FailpointError`] when it is armed to fail.
    ///
    /// # Panics
    ///
    /// When it is armed to crash.
    fn hit(&self, name: &str) -> Result<(), FailpointError>;
}

/// No failpoints: a native build.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoFailpoints;

impl Failpoints for NoFailpoints {
    fn hit(&self, _name: &str) -> Result<(), FailpointError> {
        Ok(())
    }
}

/// Failpoints a test arms by name, each for a number of hits.
#[derive(Debug)]
pub struct ArmedFailpoints {
    points: &'static [&'static str],
    armed: Mutex<HashMap<String, (Action, u32)>>,
    fired: Mutex<Vec<String>>,
}

impl ArmedFailpoints {
    /// None armed, of the failpoints `points` that the code under test has.
    #[must_use]
    pub fn new(points: &'static [&'static str]) -> Self {
        Self {
            points,
            armed: Mutex::default(),
            fired: Mutex::default(),
        }
    }

    /// Arm `name` to do `action` on its next `times` hits.
    ///
    /// # Errors
    ///
    /// The code under test has no failpoint of that name: armed, it would
    /// never fire, and its test would pass without the failure it is about.
    pub fn arm(&self, name: &str, action: Action, times: u32) -> Result<(), String> {
        if !self.points.contains(&name) {
            return Err(format!("no failpoint {name}"));
        }
        lock(&self.armed).insert(name.to_owned(), (action, times));
        Ok(())
    }

    /// Every failpoint of the code under test.
    #[must_use]
    pub fn points(&self) -> &'static [&'static str] {
        self.points
    }

    /// The failpoints that fired, in order.
    #[must_use]
    pub fn fired(&self) -> Vec<String> {
        lock(&self.fired).clone()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Failpoints for ArmedFailpoints {
    /// # Panics
    ///
    /// Also when `name` isn't one of its points, armed or not: a new
    /// failpoint is listed before a test can arm it.
    fn hit(&self, name: &str) -> Result<(), FailpointError> {
        assert!(
            self.points.contains(&name),
            "the failpoint {name} isn't listed"
        );
        let action = {
            let mut armed = lock(&self.armed);
            let Some((action, left)) = armed.get_mut(name) else {
                return Ok(());
            };
            let action = *action;
            *left -= 1;
            if *left == 0 {
                armed.remove(name);
            }
            action
        };
        lock(&self.fired).push(name.to_owned());
        match action {
            Action::Error => Err(FailpointError(name.to_owned())),
            Action::Crash => panic!("simulated crash at failpoint {name}"),
            #[cfg(unix)]
            Action::Kill => {
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", &std::process::id().to_string()])
                    .status();
                panic!("not killed at failpoint {name}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_armed_failpoint_fires_its_number_of_times() {
        let f = ArmedFailpoints::new(&["receive.in_tx", "other"]);
        assert_eq!(f.hit("receive.in_tx"), Ok(()));
        f.arm("receive.in_tx", Action::Error, 2).unwrap();
        assert_eq!(f.hit("other"), Ok(()));
        assert_eq!(
            f.hit("receive.in_tx"),
            Err(FailpointError("receive.in_tx".into()))
        );
        assert!(f.hit("receive.in_tx").is_err());
        assert_eq!(f.hit("receive.in_tx"), Ok(()));
        assert_eq!(f.fired(), vec!["receive.in_tx", "receive.in_tx"]);
        assert_eq!(NoFailpoints.hit("receive.in_tx"), Ok(()));
    }

    #[test]
    fn a_crash_is_a_panic_nothing_handles() {
        let f = ArmedFailpoints::new(&["confirm.after_tx"]);
        f.arm("confirm.after_tx", Action::Crash, 1).unwrap();
        let crashed = std::panic::catch_unwind(|| f.hit("confirm.after_tx"));
        assert!(crashed.is_err());
        assert_eq!(f.hit("confirm.after_tx"), Ok(()));
    }

    /// A name no failpoint has is refused and arms nothing.
    #[test]
    fn an_unknown_failpoint_isnt_armed() {
        let f = ArmedFailpoints::new(&["confirm.after_tx"]);
        assert_eq!(
            f.arm("confirm.after_txn", Action::Error, 1),
            Err("no failpoint confirm.after_txn".into())
        );
        assert!(lock(&f.armed).is_empty());
    }

    /// The list can't fall behind the code: passing a failpoint that isn't
    /// listed fails the test that does, whatever it armed.
    #[test]
    #[should_panic(expected = "the failpoint confirm.new isn't listed")]
    fn a_failpoint_that_isnt_listed_fails_the_test_that_passes_it() {
        let f = ArmedFailpoints::new(&["confirm.after_tx"]);
        let _ = f.hit("confirm.new");
    }
}
