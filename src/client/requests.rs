//! Connects the requests from applications with the attempts to get what the client needs to
//! serve them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::{Notify, SetOnce};
use tokio::time::{Instant, timeout, timeout_at};

use super::builder::Builder;
use super::clock::ClockError;
use super::refresh::{MIN_RETRY, NothingNewer, refresh_time};
use crate::directory::Consensus;
use crate::error::{Error, Result};
use crate::internal::clock;
use crate::onion::period_over;

/// How long a request from an application waits until the client can serve it. C Tor gives up after
/// as long (`SocksTimeout`).
pub(super) const MAX_HOLD: Duration = Duration::from_secs(2 * 60);

/// What the requests and the attempts know of each other.
#[derive(Default)]
pub(super) struct Requests {
    /// Set when the client has started.
    pub(super) started: SetOnce<()>,
    /// Whether there was a request since the last attempt began.
    pub(super) asked: AtomicBool,
    /// Whether an onion service has needed a newer consensus since then.
    pub(super) for_onion: AtomicBool,
    /// Has [`refresh`](super::refresh::refresh) look at the clock now, as timers stand still while
    /// the computer is suspended.
    pub(super) look: Notify,
    /// Wakes all who wait for the end of the next attempt to refresh the consensus, or of the
    /// present one.
    ended: Notify,
    plan: Mutex<Plan>,
}

/// When the next attempt to refresh the consensus is made. Those who need a newer one can wait for
/// that.
#[derive(Default)]
struct Plan {
    /// When it is due, or the present one was.
    due: Timestamp,
    /// The same if a request needs it or `moved` returns true.
    early: Timestamp,
    /// Whether the client now connects over another version of IP than in the last attempt.
    moved: Option<Box<dyn Fn() -> bool + Send>>,
    /// Whether a request should wait for it before it is due.
    worth_waiting: bool,
}

/// Tells whether an attempt that failed with this error could succeed soon. If directories did
/// answer, but have no newer consensus or only the clock does not fit, asking again would just
/// repeat the download.
pub(super) fn worth_repeating(err: &Error) -> bool {
    !err.is::<ClockError>() && !err.is::<NothingNewer>()
}

impl Requests {
    /// Is called for each request. It returns when the client has started, or an error if that
    /// takes too long.
    pub(super) async fn wait(&self) -> Result<()> {
        self.asked.store(true, Ordering::Relaxed);
        self.look.notify_one();
        let started = timeout(MAX_HOLD, self.started.wait()).await;
        started.map(|_| ()).map_err(|_| Error::msg("the client has not started yet"))
    }

    /// Plans the next attempt to refresh the consensus. The present one, if any, has ended.
    fn plan(&self, plan: Plan) {
        *self.plan.lock().unwrap() = plan;
        self.ended.notify_waiters();
    }

    /// Plans the attempt to replace this consensus, which is in use now. Nobody has to wait for it
    /// before it is due: the consensus is good until then, or the directories have none that fits
    /// the clock any better.
    pub(super) fn plan_for(&self, consensus: &Consensus) {
        self.plan_at(refresh_time(consensus));
    }

    pub(super) fn plan_at(&self, due: Timestamp) {
        self.plan(Plan { due, early: due, moved: None, worth_waiting: false });
    }

    /// Plans another attempt after one has failed. It is made after the time `retry`, or earlier
    /// because of a request or if `moved` returns true.
    pub(super) fn plan_after(&self, err: &Error, retry: Duration, moved: impl Fn() -> bool + Send + 'static) {
        let worth_waiting = worth_repeating(err);
        let early = if worth_waiting { retry.min(MIN_RETRY) } else { retry };
        let now = clock::now();
        self.plan(Plan { due: now + retry, early: now + early, moved: Some(Box::new(moved)), worth_waiting });
    }

    /// Returns when the next attempt to replace the builder's consensus is due, or the present one
    /// was, and whether those who need a newer one should wait until that has ended.
    fn next(&self, builder: &Builder) -> (Timestamp, bool) {
        let plan = self.plan.lock().unwrap();
        let needed = self.for_onion.load(Ordering::Relaxed)
            || self.asked.load(Ordering::Relaxed) && !builder.consensus().is_reasonably_live()
            || plan.moved.as_ref().is_some_and(|moved| moved());
        let due = if needed { plan.early } else { plan.due };
        (due, plan.worth_waiting || due <= clock::now())
    }

    /// Returns when the next attempt to replace the builder's consensus is due.
    pub(super) fn due(&self, builder: &Builder) -> Timestamp {
        self.next(builder).0
    }

    /// Returns the builder's consensus. If that is too old to build circuits, or to connect to an
    /// onion service if it is for that, this first waits until it has been replaced, for up to
    /// [`MAX_HOLD`]. But if the directories have nothing newer, the old one is all there is.
    pub(super) async fn fresh_consensus(&self, builder: &Builder, for_onion: bool) -> Arc<Consensus> {
        let deadline = Instant::now() + MAX_HOLD;
        loop {
            let consensus = builder.consensus();
            let moved = for_onion && period_over(&consensus, clock::now());
            if !moved && consensus.is_reasonably_live() {
                return consensus;
            }
            if moved {
                self.for_onion.store(true, Ordering::Relaxed);
            }
            let ended = self.ended.notified(); // Before the plan is read, as that can change at any time
            self.look.notify_one();
            if !self.next(builder).1 {
                return builder.consensus(); // It may just have been replaced
            }
            if timeout_at(deadline, ended).await.is_err() {
                return consensus;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::AtomicU64;

    use jiff::SignedDuration;
    use tokio::time::sleep;

    use super::super::NotConnected;
    use super::super::adapters::{OnionBuilder, PoolBuilder};
    use super::super::clock::CHANGE_CHECK;
    use super::super::onion_keys::OnionKeys;
    use super::super::refresh::testing::*;
    use super::*;
    use crate::circpool::Builder as _;
    use crate::directory::testing::relay;
    use crate::error::bail;
    use crate::internal::clock::fake;
    use crate::onion;

    /// How long a request waits for the client to start.
    #[tokio::test(start_paused = true)]
    async fn wait_for_start() {
        for (starts, want) in [(0, 0), (30, 30), (180, 120)] {
            let (starts, want) = (starts * SECOND, want * SECOND);
            let requests = Arc::new(Requests::default());
            let starting = requests.clone();
            let start = Instant::now();
            if starts.is_zero() {
                requests.started.set(()).unwrap();
            } else {
                tokio::spawn(async move {
                    sleep(starts).await;
                    starting.started.set(()).unwrap();
                });
            }
            let result = requests.wait().await;
            assert_eq!((start.elapsed(), result.is_ok()), (want, starts <= MAX_HOLD), "starts after {starts:?}");
            assert!(requests.asked.load(Ordering::Relaxed));
        }
    }

    /// A client on a computer that is suspended at 23:30 UTC. It has the consensus of 23:00.
    struct Sleeper {
        builder: Arc<Builder>,
        requests: Arc<Requests>,
        /// How long the computer will have slept.
        sleep: SignedDuration,
        /// When it woke up, and when the client tried to get a new consensus since then.
        woke: Cell<Option<Instant>>,
        attempts: RefCell<Vec<Duration>>,
    }

    /// How long it takes a sleeper to get a new consensus.
    const FETCH_TIME: Duration = Duration::from_secs(3);

    impl Sleeper {
        /// `online` tells whether there is a route, given how long the computer has been awake.
        fn new(sleep_hours: i64, online: fn(Duration) -> bool) -> (Sleeper, Arc<AtomicU64>, fake::Reset) {
            let clock = fake::set(midnight() + 23 * HOUR + 30 * MINUTE);
            let start = Instant::now();
            // In milliseconds after the start, as the function for the routes can be sent to others.
            let woke = Arc::new(AtomicU64::new(u64::MAX));
            let woke_at = woke.clone();
            let builder = Arc::new(builder(move || {
                let now = start.elapsed().as_millis() as u64;
                online(Duration::from_millis(now.saturating_sub(woke_at.load(Ordering::Relaxed))))
            }));
            let sleep = SignedDuration::from_hours(sleep_hours);
            let (requests, attempts) = (Arc::new(Requests::default()), RefCell::default());
            requests.started.set(()).unwrap();
            (Sleeper { builder, requests, sleep, woke: Cell::new(None), attempts }, woke, clock)
        }

        /// Runs `test` while the consensus is refreshed with `fetch`, which gets how long the computer
        /// has been awake.
        async fn run<T>(&self, fetch: impl AsyncFn(Duration) -> Result<Consensus>, test: impl Future<Output = T>) -> T {
            let fetch = async || {
                self.attempts.borrow_mut().push(self.awake());
                fetch(self.awake()).await.map(Arc::new)
            };
            while_refreshing(&self.builder, &self.requests, fetch, async {
                sleep(20 * SECOND).await; // Not a whole number of minutes
                test.await
            })
            .await
        }

        /// Ends the time for which the computer is suspended. The client does not notice.
        fn wake(&self) {
            fake::jump(self.sleep);
            self.woke.set(Some(Instant::now()));
            self.attempts.take();
            fake::times_read();
        }

        fn awake(&self) -> Duration {
            self.woke.get().map_or(Duration::ZERO, |woke| woke.elapsed())
        }

        /// Waits for a consensus as a request does, and reports whether it got a new one.
        async fn connect(&self, onion: bool) -> bool {
            self.requests.wait().await.unwrap();
            self.requests.fresh_consensus(&self.builder, onion).await.check_time().is_ok()
        }
    }

    async fn fetch_latest(_: Duration) -> Result<Consensus> {
        sleep(FETCH_TIME).await;
        Ok(latest())
    }

    /// How soon the requests of a user who has just opened the lid can be served if they need a new
    /// consensus.
    #[tokio::test(start_paused = true)]
    async fn requests_after_sleep() {
        /// When the network works, in the cases where it is late.
        const WORKS: Duration = Duration::from_secs(8);
        // After 0, 5 and 15 seconds
        const THREE_ATTEMPTS: Duration = Duration::from_secs(15);
        type Routes = fn(Duration) -> bool; // Whether there are any, by how long the computer has been awake
        let (online, late): (Routes, Routes) = (|_| true, |awake| awake >= WORKS);
        for (name, hours, onion, lacks, routes, dead, waits, attempts) in [
            ("3 days", 72, false, 0, online, false, Duration::ZERO, 1),
            ("25 hours, onion service", 25, true, 0, online, false, Duration::ZERO, 1),
            ("microdescriptors are missing", 72, false, 5, online, false, Duration::ZERO, 1),
            ("network is late", 72, false, 0, late, false, 2 * CHANGE_CHECK, 1),
            ("network is late, onion service", 25, true, 0, late, false, 2 * CHANGE_CHECK, 1),
            ("network does not work yet", 72, false, 0, online, true, THREE_ATTEMPTS, 3),
            ("network does not work yet, onion service", 25, true, 0, online, true, THREE_ATTEMPTS, 3),
        ] {
            let (sleeper, woke, _clock) = Sleeper::new(hours, routes);
            let mut consensus = latest();
            consensus.relays =
                (0..lacks).map(|n| crate::directory::Relay { microdesc: None, ..relay(n, "") }).collect();
            sleeper.builder.set_consensus(consensus);
            let fetch = async |awake| {
                if dead && awake < WORKS {
                    return Err(Error::new(NotConnected));
                }
                fetch_latest(awake).await
            };
            let start = Instant::now();
            sleeper
                .run(fetch, async {
                    woke.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    sleeper.wake();
                    assert!(sleeper.connect(onion).await, "{name}: the request got the old consensus");
                    assert_eq!(sleeper.awake(), waits + FETCH_TIME, "{name}");
                    assert_eq!(sleeper.attempts.borrow().len(), attempts, "{name}");
                })
                .await;
        }
    }

    /// Requests do not wait if what they want works with the consensus from before the computer was
    /// suspended. But they have the client get a new one, if that is due.
    #[tokio::test(start_paused = true)]
    async fn requests_that_can_use_old_consensus() {
        for (hours, onion, due) in [(25, false, true), (20, true, true), (5, true, true), (0, true, false)] {
            let (sleeper, _, _clock) = Sleeper::new(hours, |_| true);
            sleeper
                .run(fetch_latest, async {
                    sleeper.wake();
                    sleeper.connect(onion).await;
                    assert_eq!(sleeper.awake(), Duration::ZERO, "slept {hours} hours, onion service: {onion}");
                    sleep(SECOND).await;
                    let attempts = sleeper.attempts.take();
                    assert_eq!(attempts, vec![Duration::ZERO; due.into()], "slept {hours} hours");
                })
                .await;
        }
    }

    /// A request waits only for an attempt that is being made if the directories have nothing newer,
    /// and causes none.
    #[tokio::test(start_paused = true)]
    async fn requests_without_newer_consensus() {
        for name in ["nothing newer", "too old", "an old one"] {
            let (sleeper, _, _clock) = Sleeper::new(25, |_| true);
            let fetch = async |_| {
                sleep(FETCH_TIME).await;
                let old = hourly(midnight() - DAY);
                match name {
                    "nothing newer" => Err(NothingNewer.into()),
                    "too old" => Err(ClockError::check(&old).unwrap_err().into()),
                    _ => Ok(old),
                }
            };
            sleeper
                .run(fetch, async {
                    sleeper.wake();
                    let mut waited = Duration::ZERO;
                    while sleeper.awake() < 3 * HOUR {
                        let start = Instant::now();
                        assert!(!sleeper.connect(true).await, "{name}: got a new consensus");
                        waited += start.elapsed();
                        sleep(SECOND).await;
                    }
                    let attempts = sleeper.attempts.borrow().len() as u32;
                    assert!(
                        !waited.is_zero() && waited <= attempts * FETCH_TIME,
                        "{name}: requests waited {waited:?} for {attempts} attempts"
                    );
                    // Usually about 15, and about 180 if requests cause any
                    assert!(attempts <= 90, "{name}: {attempts} attempts in 3 hours");
                })
                .await;
        }
    }

    /// A request does not wait for the attempt of the next hour if the new consensus arrives when it
    /// has just seen the old one.
    #[tokio::test(start_paused = true)]
    async fn consensus_replaced_meanwhile() {
        let _clock = fake::set(midnight() + 72 * HOUR);
        let (builder, requests) = (Arc::new(builder(|| true)), Arc::new(Requests::default()));
        builder.set_consensus(hourly(midnight() + DAY));
        let (replaced, plan) = (builder.clone(), requests.clone());
        // The request asks for the time after it has read the consensus.
        fake::on_read(move || {
            replaced.set_consensus(latest());
            plan.plan_for(&replaced.consensus());
        });
        let start = Instant::now();
        let got = requests.fresh_consensus(&builder, true).await;
        assert!(start.elapsed().is_zero() && Arc::ptr_eq(&got, &builder.consensus()), "it has waited");
    }

    /// How often the client tries to reach the directories if that fails, and that requests end in
    /// time.
    #[tokio::test(start_paused = true)]
    async fn requests_without_directories() {
        let (sleeper, _, _clock) = Sleeper::new(25, |_| true);
        let test = async {
            sleeper.wake();
            while sleeper.awake() < 3 * HOUR {
                let start = Instant::now();
                assert!(!sleeper.connect(true).await, "got a new consensus");
                assert!(start.elapsed() <= MAX_HOLD, "a request waited {:?}", start.elapsed());
                sleep(SECOND).await;
            }
            let attempts = sleeper.attempts.borrow().clone();
            let mut want = 5 * SECOND;
            for pair in attempts.windows(2) {
                let wait = pair[1] - pair[0];
                assert!(wait >= want && (want == MIN_RETRY || wait == want), "waited {wait:?}, not {want:?}");
                want = MIN_RETRY.min(2 * want);
            }
            // Requests have it try each minute.
            assert!((170..=185).contains(&attempts.len()), "{} attempts in 3 hours of requests", attempts.len());

            sleep(3 * HOUR).await;
            let more = sleeper.attempts.borrow().len() - attempts.len(); // Usually about 15
            assert!(more <= 90, "{more} attempts in 3 hours without requests");
        };
        sleeper.run(async |_| Err(Error::new(NotConnected)), test).await;
    }

    /// A client gets a new consensus within about a minute if nobody asks, and it does not wake up the
    /// processor more often for that.
    #[tokio::test(start_paused = true)]
    async fn idle_client_after_sleep() {
        for failing in [false, true] {
            let (sleeper, _, _clock) = Sleeper::new(72, |_| true);
            let fetch = async |awake| if failing { bail!("no luck") } else { fetch_latest(awake).await };
            sleeper
                .run(fetch, async {
                    sleeper.wake();
                    sleep(HOUR).await;
                    let attempts = sleeper.attempts.borrow();
                    assert!(attempts.first().is_some_and(|first| *first <= MINUTE), "attempts after {attempts:?}");
                    // One a minute, and two for each attempt
                    let (read, limit) = (fake::times_read(), 61 + 2 * attempts.len());
                    assert!(read <= limit, "failing: {failing}: looked at the clock {read} times in an hour");
                })
                .await;
        }
    }

    /// A computer that is suspended again before it has a network connection does not count that as an
    /// attempt, nor make one without a connection.
    #[tokio::test(start_paused = true)]
    async fn sleep_without_network() {
        let (sleeper, woke, _clock) = Sleeper::new(60, |awake| awake > CHANGE_CHECK);
        let start = Instant::now();
        sleeper
            .run(fetch_latest, async {
                fake::jump(SignedDuration::from_hours(12)); // It wakes up for some minutes
                sleep(10 * MINUTE + 2 * SECOND).await;
                woke.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                sleeper.wake();
                assert!(sleeper.connect(false).await);
                assert!(sleeper.awake() <= 2 * CHANGE_CHECK + FETCH_TIME, "it took {:?}", sleeper.awake());
                let attempts = sleeper.attempts.borrow();
                assert!(attempts.len() == 1 && attempts[0] > CHANGE_CHECK, "attempts after {attempts:?}");
            })
            .await;
    }

    /// Failures from before the computer was suspended do not delay the attempts afterwards.
    #[tokio::test(start_paused = true)]
    async fn sleep_ends_back_off() {
        let (sleeper, _, _clock) = Sleeper::new(25, |_| true);
        let test = async {
            sleep(10 * HOUR).await;
            sleeper.wake();
            sleep(3 * MINUTE).await;
            let attempts = sleeper.attempts.borrow();
            assert!(attempts.len() >= 2 && attempts[1] - attempts[0] <= MIN_RETRY + SECOND, "{attempts:?}");
        };
        sleeper.run(async |_| bail!("no luck"), test).await;
    }

    /// Circuits that need a new consensus wait for it too.
    #[tokio::test(start_paused = true)]
    async fn circuits_after_sleep() {
        const ADDRESS: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        for (hours, for_onion) in [(72, false), (25, true)] {
            let (sleeper, _, _clock) = Sleeper::new(hours, |_| true);
            let (builder, requests) = (sleeper.builder.clone(), sleeper.requests.clone());
            let test = async {
                sleeper.wake();
                match for_onion {
                    false => PoolBuilder { builder, requests }.build(None).await.map(drop),
                    true => {
                        let keys = Arc::new(OnionKeys::open(None).unwrap());
                        let client = onion::Client::new(OnionBuilder { builder, requests, keys });
                        client.connect(ADDRESS, 80, None).await.map(drop)
                    }
                }
            };
            // There are no relays in either consensus, so it fails in the end.
            let err = sleeper.run(fetch_latest, test).await.unwrap_err().to_string();
            assert_eq!(sleeper.awake(), FETCH_TIME, "after {hours} hours: {err}");
            assert!(!err.contains("expired"), "after {hours} hours: {err}");
        }
    }
}
