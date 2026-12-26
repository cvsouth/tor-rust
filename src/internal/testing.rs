//! What the tests of several modules need.

use std::sync::LazyLock;
use std::time::Duration;

use tracing::subscriber::{DefaultGuard, NoSubscriber, set_default};
use tracing::{Dispatch, Subscriber};

/// Has a subscriber get what this thread logs, until the guard is dropped.
pub(crate) fn listen(subscriber: impl Subscriber + Send + Sync) -> DefaultGuard {
    // While there is only one subscriber, `tracing` never logs an event of which the first one was in a
    // thread without any, and that can be the thread of another test. So there is always this other one.
    static ANOTHER: LazyLock<Dispatch> = LazyLock::new(|| {
        let another = Dispatch::new(NoSubscriber::new());
        // A thread that has just logged its first event can still note that nobody wants it.
        std::thread::sleep(Duration::from_millis(20));
        tracing::callsite::rebuild_interest_cache();
        another
    });
    LazyLock::force(&ANOTHER);
    set_default(subscriber)
}
