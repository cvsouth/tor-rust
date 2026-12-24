//! Lets only one writer at a time send several cells at once.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use tokio::sync::Notify;
use tokio::sync::futures::OwnedNotified;

/// Those who write several cells at once must have the permit from before they prepare them until
/// the link has written them. So however many there are, a cell of somebody else waits for one
/// such write at most.
///
/// This is no semaphore, as that would give the permit to somebody who has stopped waiting for
/// it without saying so, and then nobody else could write.
#[derive(Default)]
pub(crate) struct Bulk {
    taken: AtomicBool,
    given_back: Arc<Notify>,
}

/// The right to send several cells at once.
pub(crate) struct BulkPermit(Arc<Bulk>);

impl Drop for BulkPermit {
    fn drop(&mut self) {
        self.0.taken.store(false, Ordering::Release);
        self.0.given_back.notify_waiters();
    }
}

/// Somebody who waits for the permit.
#[derive(Default)]
pub(crate) struct BulkWaiter(Option<Pin<Box<OwnedNotified>>>);

impl BulkWaiter {
    pub(crate) fn poll(&mut self, bulk: &Arc<Bulk>, cx: &mut Context<'_>) -> Poll<BulkPermit> {
        loop {
            // This comes before the attempt, or the permit could be given back unnoticed.
            let waiting = self.0.get_or_insert_with(|| Box::pin(bulk.given_back.clone().notified_owned()));
            if !bulk.taken.swap(true, Ordering::Acquire) {
                self.0 = None;
                return Poll::Ready(BulkPermit(bulk.clone()));
            }
            ready!(waiting.as_mut().poll(cx));
            self.0 = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::task::yield_now;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn one_at_a_time() {
        let bulk = Arc::new(Bulk::default());
        let mut forgotten = BulkWaiter::default();
        let first = poll_fn(|cx| BulkWaiter::default().poll(&bulk, cx)).await;
        let short = Duration::from_secs(1);
        assert!(timeout(short, poll_fn(|cx| forgotten.poll(&bulk, cx))).await.is_err());

        let turns = Arc::new(Mutex::new(Vec::new()));
        let tasks: Vec<_> = (0..3)
            .map(|name| {
                let (bulk, turns) = (bulk.clone(), turns.clone());
                tokio::spawn(async move {
                    let mut waiter = BulkWaiter::default();
                    for _ in 0..3 {
                        let _permit = poll_fn(|cx| waiter.poll(&bulk, cx)).await;
                        turns.lock().unwrap().push(name);
                        yield_now().await; // Somebody else would be in the list twice in a row
                        turns.lock().unwrap().push(name);
                    }
                })
            })
            .collect();
        yield_now().await;
        drop(first);
        for task in tasks {
            timeout(short, task).await.expect("the permit went to somebody who does not wait").unwrap();
        }
        let turns = turns.lock().unwrap();
        assert_eq!(turns.len(), 18);
        assert!(turns.as_chunks::<2>().0.iter().all(|[a, b]| a == b), "two had the permit at once: {turns:?}");
    }
}
