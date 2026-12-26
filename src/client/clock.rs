//! The clock of the computer, which can be wrong, or be set at any time.

use std::fmt;
use std::time::Duration;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use tokio::time::{Instant, sleep};
use tracing::warn;

use crate::directory::Consensus;
use crate::error::into_error;
use crate::internal::clock;

/// How far the clock must move, more than the time that passed, to count as having been set.
pub(super) const JUMP: SignedDuration = SignedDuration::from_mins(1);

/// How often a client that waits for something looks whether it is there. That can be a network
/// connection, or that the user sets the clock.
pub(super) const CHANGE_CHECK: Duration = Duration::from_secs(5);

/// Notices when the clock is set or the computer was suspended.
pub(super) struct ClockWatch {
    start: Instant,
    clock: Timestamp,
}

impl ClockWatch {
    pub(super) fn new() -> ClockWatch {
        ClockWatch { start: Instant::now(), clock: clock::now() }
    }

    /// Returns how far the clock has been set forward since then, or back if that is negative.
    /// This includes the time during which the computer was suspended.
    pub(super) fn jump(&self) -> SignedDuration {
        clock::now().duration_since(self.clock) - SignedDuration::try_from(self.start.elapsed()).unwrap_or_default()
    }
}

/// Waits until `changed` returns true, and reports whether it did. It gives up after the given
/// time, if the clock is set, or if the computer was suspended.
pub(super) async fn wait_for_change(wait: Duration, changed: impl Fn() -> bool) -> bool {
    let watch = ClockWatch::new();
    while !changed() {
        let left = wait.saturating_sub(watch.start.elapsed());
        if left.is_zero() || watch.jump().abs() >= JUMP {
            return false;
        }
        sleep(left.min(CHANGE_CHECK)).await;
    }
    true
}

/// A consensus with valid signatures is not valid at the time that the clock shows.
#[derive(Clone, Debug)]
pub(super) struct ClockError {
    now: Timestamp,
    valid_after: Timestamp,
    valid_until: Timestamp,
}

into_error!(ClockError);

impl ClockError {
    /// Fails unless the consensus is valid now.
    pub(super) fn check(consensus: &Consensus) -> Result<(), ClockError> {
        let Consensus { valid_after, valid_until, .. } = *consensus;
        consensus.check_time().map_err(|_| ClockError { now: clock::now(), valid_after, valid_until })
    }

    /// Whether the clock is slow. That is certain, as the authorities do not sign a consensus long
    /// before it becomes valid. A clock that seems to be fast may be right: the consensus can also
    /// be an old one.
    pub(super) fn is_slow(&self) -> bool {
        self.now < self.valid_after
    }
}

impl std::error::Error for ClockError {}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now = local(self.now);
        if self.is_slow() {
            let from = local(self.valid_after);
            write!(f, "this computer's clock is slow: it says {now}, but the consensus is only valid from {from}")
        } else {
            let until = local(self.valid_until);
            write!(f, "this computer's clock seems to be fast: it says {now}, but the consensus expired at {until}")
        }
    }
}

/// Warns the user if the consensus, which the client uses, is not valid now.
pub(super) fn warn_about(consensus: &Consensus) {
    if let Err(problem) = ClockError::check(consensus) {
        warn!(%problem, "please check the date, the time and the time zone");
    }
}

/// Formats a time like the clock that the user sees.
pub(super) fn local(time: Timestamp) -> String {
    time.to_zoned_datetime(TimeZone::system()).strftime("%Y-%m-%d %H:%M %Z").to_string()
}

#[cfg(test)]
mod tests {
    use super::super::log::testing::Logs;
    use super::*;
    use crate::directory::testing::consensus;

    /// The client tells the user when it uses a consensus that is not valid according to the
    /// clock, and only then.
    #[test]
    fn warns_about_clock() {
        for (hours, want) in [(6, "clock is slow: it says "), (-8, "clock seems to be fast: it says "), (0, "")] {
            let mut consensus = consensus(Vec::new());
            consensus.valid_after += SignedDuration::from_hours(hours);
            consensus.valid_until += SignedDuration::from_hours(hours);
            let logs = Logs::new();
            warn_about(&consensus);
            let text = logs.normal();
            assert!(text.contains(want) && text.is_empty() == want.is_empty(), "valid {hours} hours later: {text}");
            assert_eq!(ClockError::check(&consensus).is_err_and(|err| err.is_slow()), hours > 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_change() {
        let start = Instant::now();
        let after = |seconds| move || start.elapsed() >= Duration::from_secs(seconds);
        assert!(wait_for_change(Duration::from_secs(60), after(0)).await && start.elapsed().is_zero());
        assert!(wait_for_change(Duration::from_secs(60), after(12)).await);
        assert_eq!(start.elapsed(), 3 * CHANGE_CHECK);
        assert!(!wait_for_change(Duration::from_secs(8), after(1000)).await);
        assert_eq!(start.elapsed(), 3 * CHANGE_CHECK + Duration::from_secs(8));
    }

    /// Whatever the user or the computer does with the clock, the client looks again soon. But small
    /// corrections, as from a time server, do not matter.
    #[tokio::test(start_paused = true)]
    async fn notices_that_clock_is_set() {
        use crate::internal::clock::fake;
        for (seconds, noticed) in [(3600 * 26, true), (-3600 * 26, true), (2, false), (-2, false)] {
            let _clock = fake::set("2026-01-01T00:00:00Z".parse().unwrap());
            let start = Instant::now();
            tokio::spawn(async move {
                sleep(Duration::from_secs(21)).await;
                fake::jump(SignedDuration::from_secs(seconds));
            });
            assert!(!wait_for_change(Duration::from_secs(60), || false).await);
            let want = Duration::from_secs(if noticed { 25 } else { 60 });
            assert_eq!(start.elapsed(), want, "clock set by {seconds} seconds");
        }
    }
}
