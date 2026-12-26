//! The clock that shows the time of day. It can be wrong, and it can be set at any time, so
//! what is only about a duration uses [`tokio::time::Instant`] instead. That one stands still
//! while the computer is suspended, though.

use jiff::Timestamp;

/// Returns the time of day.
pub(crate) fn now() -> Timestamp {
    #[cfg(test)]
    if let Some(now) = fake::now() {
        return now;
    }
    Timestamp::now()
}

/// A clock for tests. It goes on with the time of tokio, which tests can pause.
#[cfg(test)]
pub(crate) mod fake {
    use std::cell::{Cell, RefCell};

    use jiff::{SignedDuration, Timestamp};
    use tokio::time::Instant;

    thread_local! {
        static SET: Cell<Option<(Timestamp, Instant)>> = const { Cell::new(None) };
        static LAST_READ: Cell<Option<Instant>> = const { Cell::new(None) };
        static TIMES_READ: Cell<usize> = const { Cell::new(0) };
        static ON_READ: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    pub(super) fn now() -> Option<Timestamp> {
        let (time, at) = SET.get()?;
        if LAST_READ.replace(Some(Instant::now())) != Some(Instant::now()) {
            TIMES_READ.set(TIMES_READ.get() + 1);
        }
        if let Some(run) = ON_READ.take() {
            run();
        }
        Some(time + SignedDuration::try_from(at.elapsed()).unwrap())
    }

    /// Returns at how many different times the clock was read since the last call of this.
    pub(crate) fn times_read() -> usize {
        TIMES_READ.take()
    }

    /// Has something happen when the clock is read the next time.
    pub(crate) fn on_read(run: impl FnOnce() + 'static) {
        ON_READ.set(Some(Box::new(run)));
    }

    /// Sets the clock of this thread until the result is dropped.
    pub(crate) fn set(time: Timestamp) -> Reset {
        SET.set(Some((time, Instant::now())));
        Reset
    }

    /// Sets the clock forward, or back.
    pub(crate) fn jump(by: SignedDuration) {
        SET.set(Some((super::now() + by, Instant::now())));
    }

    pub(crate) struct Reset;

    impl Drop for Reset {
        fn drop(&mut self) {
            SET.set(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jiff::{SignedDuration, Timestamp};

    #[tokio::test(start_paused = true)]
    async fn fake_clock_follows_paused_time() {
        let start: Timestamp = "2026-01-02T03:04:05Z".parse().unwrap();
        let _reset = super::fake::set(start);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(super::now(), start + SignedDuration::from_secs(60));
        super::fake::jump(SignedDuration::from_secs(-3600));
        assert_eq!(super::now(), start - SignedDuration::from_secs(3540));
    }
}
