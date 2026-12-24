//! A time that a task waits for and that others can move.

use std::sync::Mutex;

use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

/// A time that one task waits for with [`Alarm::wait`]. It can be moved as often as cells
/// arrive: the task only wakes up for that if the new time is before the one it waits for.
#[derive(Default)]
pub(crate) struct Alarm {
    times: Mutex<Times>,
    earlier: Notify,
}

#[derive(Default)]
struct Times {
    /// When the alarm goes off.
    at: Option<Instant>,
    /// When the task looks at it again.
    look: Option<Instant>,
}

impl Alarm {
    /// Has the alarm go off at a time, and not at the one that was set before.
    pub(crate) fn set(&self, at: Instant) {
        let mut times = self.times.lock().unwrap();
        times.at = Some(at);
        if times.look.is_none_or(|look| at < look) {
            self.earlier.notify_one();
        }
    }

    /// Has the alarm not go off.
    pub(crate) fn clear(&self) {
        self.times.lock().unwrap().at = None;
    }

    /// Returns when the alarm goes off, which it does once for each time that is set. It can
    /// be dropped and called again.
    pub(crate) async fn wait(&self) {
        loop {
            let look = {
                let mut times = self.times.lock().unwrap();
                if times.at.is_some_and(|at| at <= Instant::now()) {
                    *times = Times::default();
                    return;
                }
                times.look = times.at;
                times.look
            };
            match look {
                Some(look) => tokio::select! {
                    () = sleep_until(look) => {}
                    () = self.earlier.notified() => {}
                },
                None => self.earlier.notified().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::time::{sleep, timeout};

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// Returns how many seconds pass until the alarm goes off.
    async fn seconds(alarm: &Alarm) -> f64 {
        let start = Instant::now();
        alarm.wait().await;
        start.elapsed().as_secs_f64().round()
    }

    #[tokio::test(start_paused = true)]
    async fn goes_off_once_at_the_last_time_set() {
        let alarm = Arc::new(Alarm::default());
        alarm.set(Instant::now() + 9 * SECOND);
        alarm.set(Instant::now() + 5 * SECOND);
        assert_eq!(seconds(&alarm).await, 5.0);
        assert!(timeout(100 * SECOND, alarm.wait()).await.is_err());

        // Moved while it is waited for: first later, then before that.
        alarm.set(Instant::now() + 2 * SECOND);
        let other = alarm.clone();
        tokio::spawn(async move {
            sleep(SECOND).await;
            other.set(Instant::now() + 9 * SECOND);
            sleep(3 * SECOND).await;
            other.set(Instant::now() + 2 * SECOND);
        });
        assert_eq!(seconds(&alarm).await, 6.0);
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_go_off_after_clear() {
        let alarm = Alarm::default();
        alarm.set(Instant::now() + SECOND);
        assert!(timeout(SECOND / 2, alarm.wait()).await.is_err());
        alarm.clear();
        assert!(timeout(100 * SECOND, alarm.wait()).await.is_err());
        alarm.set(Instant::now() + 3 * SECOND);
        assert_eq!(seconds(&alarm).await, 3.0);
    }
}
