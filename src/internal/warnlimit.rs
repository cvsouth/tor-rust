//! Keeps a warning about something that goes wrong all the time from filling the log.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// How long a reason is not logged again.
const INTERVAL: Duration = Duration::from_secs(60);

/// Decides which warnings to log.
#[derive(Default)]
pub(crate) struct WarnLimit {
    /// When each reason was last logged, for up to [`INTERVAL`].
    logged: Mutex<HashMap<String, Instant>>,
}

impl WarnLimit {
    /// Reports whether to log a warning with this reason now: if it is a new one, or was last
    /// logged a minute ago or longer. The reason must not contain anything that differs each
    /// time, such as an address.
    pub(crate) fn allow(&self, reason: &str) -> bool {
        let now = Instant::now();
        let mut logged = self.logged.lock().unwrap();
        logged.retain(|_, at| now - *at < INTERVAL);
        if logged.contains_key(reason) {
            return false;
        }
        logged.insert(reason.to_owned(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn allows_each_reason_once_a_minute() {
        let limit = WarnLimit::default();
        assert!(limit.allow("a"));
        assert!(!limit.allow("a"));
        assert!(limit.allow("b"));
        advance(INTERVAL - Duration::from_millis(1)).await;
        assert!(!limit.allow("a"));
        advance(Duration::from_millis(1)).await;
        assert!(limit.allow("a"));
        assert!(!limit.allow("a"));
    }

    #[tokio::test(start_paused = true)]
    async fn forgets_old_reasons() {
        let limit = WarnLimit::default();
        for i in 0..100 {
            assert!(limit.allow(&i.to_string()));
        }
        advance(INTERVAL).await;
        assert!(limit.allow("new"));
        assert_eq!(limit.logged.lock().unwrap().len(), 1);
    }
}
