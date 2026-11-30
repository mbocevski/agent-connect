//! Exponential backoff with jitter for reconnects and retries
//! (`agentconnect.backoff`).

use std::time::Duration;

use agentconnect_core::rng::Rng;

/// Parameters [`Backoff::new`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("need 0 < base <= cap and factor >= 1")]
pub struct BackoffError;

/// Delays `base * factor^n` capped at `cap`, with "equal jitter": each delay
/// is drawn uniformly from `[d/2, d]`, so retries from many daemons spread
/// out but never collapse to zero. Delays are in seconds.
#[derive(Debug)]
pub struct Backoff {
    base: f64,
    cap: f64,
    factor: f64,
    rng: Rng,
    /// How many delays [`Backoff::next_delay`] has given since the last reset.
    pub attempts: u32,
}

impl Backoff {
    /// The defaults: 0.5 s doubling up to 60 s.
    pub const DEFAULT_BASE: f64 = 0.5;
    /// See [`Backoff::DEFAULT_BASE`].
    pub const DEFAULT_CAP: f64 = 60.0;
    /// See [`Backoff::DEFAULT_BASE`].
    pub const DEFAULT_FACTOR: f64 = 2.0;

    /// A backoff from `base` seconds, multiplied by `factor` each attempt
    /// up to `cap`, jittered from `rng` (seeded in tests).
    ///
    /// # Errors
    ///
    /// [`BackoffError`] unless `0 < base <= cap` and `factor >= 1`.
    pub fn new(base: f64, cap: f64, factor: f64, rng: Rng) -> Result<Self, BackoffError> {
        // As the Python: a comparison with NaN is false, so it isn't refused.
        if base <= 0.0 || cap < base || factor < 1.0 {
            return Err(BackoffError);
        }
        Ok(Self {
            base,
            cap,
            factor,
            rng,
            attempts: 0,
        })
    }

    /// The un-jittered delay for `attempt` (0-based).
    #[must_use]
    pub fn ceiling(&self, attempt: u32) -> f64 {
        // The exponent is clamped, so a huge attempt count can't overflow.
        // `powf` is C's `pow`, as Python's `**` on floats, so the ceilings
        // are the Python's to the last bit (testdata/runtime-leaves.json).
        self.cap
            .min(self.base * self.factor.powf(f64::from(attempt.min(64))))
    }

    /// The next delay, in seconds (the Python's `next`).
    pub fn next_delay(&mut self) -> f64 {
        let d = self.ceiling(self.attempts);
        self.attempts = self.attempts.saturating_add(1);
        // 52 random bits as the mantissa of a float in [1, 2), less one: a
        // uniform float in [0, 1). If the source fails the delay is the
        // ceiling, the slower choice.
        let unit = self.rng.array::<8>().map_or(1.0, |b| {
            f64::from_bits(0x3FF0_0000_0000_0000 | (u64::from_be_bytes(b) >> 12)) - 1.0
        });
        d / 2.0 + unit * (d / 2.0)
    }

    /// [`Backoff::next_delay`] as a [`Duration`].
    pub fn next_duration(&mut self) -> Duration {
        Duration::from_secs_f64(self.next_delay())
    }

    /// Start again from the first delay.
    pub fn reset(&mut self) {
        self.attempts = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::{prop_assert, proptest};

    fn backoff(base: f64, cap: f64, label: &str) -> Backoff {
        Backoff::new(base, cap, 2.0, Rng::for_test(label)).unwrap()
    }

    #[test]
    fn delays_grow_with_jitter_and_cap() {
        let mut b = backoff(1.0, 8.0, "backoff-grow");
        for i in 0..7 {
            let ceiling = 8f64.min(2f64.powi(i));
            let d = b.next_delay();
            assert!(ceiling / 2.0 <= d && d <= ceiling, "{i}: {d}");
        }
        assert_eq!(b.attempts, 7);
        b.reset();
        assert_eq!(b.attempts, 0);
        let d = b.next_delay();
        assert!((0.5..=1.0).contains(&d), "{d}");
        assert!(b.next_duration() <= Duration::from_secs(2));
    }

    #[test]
    fn same_seed_same_delays() {
        let run = || {
            let mut b = Backoff::new(0.5, 60.0, 2.0, Rng::for_test("backoff-seed")).unwrap();
            (0..5).map(|_| b.next_delay()).collect::<Vec<_>>()
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn huge_attempt_counts_do_not_overflow() {
        assert!((backoff(0.5, 60.0, "backoff-huge").ceiling(10_000) - 60.0).abs() < f64::EPSILON);
        assert!(
            backoff(0.5, 60.0, "backoff-max")
                .ceiling(u32::MAX)
                .is_finite()
        );
    }

    #[test]
    fn invalid_parameters() {
        for (base, cap, factor) in [(0.0, 1.0, 2.0), (2.0, 1.0, 2.0), (1.0, 2.0, 0.5)] {
            let r = Backoff::new(base, cap, factor, Rng::for_test("backoff-bad"));
            assert_eq!(r.err(), Some(BackoffError), "{base} {cap} {factor}");
        }
        assert_eq!(
            BackoffError.to_string(),
            "need 0 < base <= cap and factor >= 1"
        );
    }

    proptest! {
        #[test]
        fn every_delay_is_within_half_and_all_of_its_ceiling(
            base in 0.001f64..10.0,
            extra in 0.0f64..100.0,
            factor in 1.0f64..4.0,
            n in 0u32..80,
        ) {
            let cap = base + extra;
            let mut b = Backoff::new(base, cap, factor, Rng::for_test("backoff-prop")).unwrap();
            for attempt in 0..n {
                let ceiling = b.ceiling(attempt);
                let d = b.next_delay();
                prop_assert!(ceiling <= cap);
                prop_assert!(ceiling / 2.0 <= d && d <= ceiling, "{attempt}: {d} of {ceiling}");
            }
        }
    }
}
