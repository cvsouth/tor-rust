//! Has the circuits for an attempt to connect to a service built.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::client::{Builder, Built, NoEntry, Shared};
use super::queue::CONNECT_BUILDS;
use super::services::Key;
use crate::descriptor::RelayInfo;
use crate::error::{Context as _, Error, Result, bail};

/// How long building a circuit to an HSDir or an introduction point may take before the next one is tried.
/// With live ones, it took less than 1 second in 90 of 91 cases.
const TARGET_TIMEOUT: Duration = Duration::from_secs(15);

/// The builds of one attempt. Each waits for its turn in the queue of the client.
pub(super) struct Builds<B> {
    pub(super) shared: Arc<Shared>,
    pub(super) builder: Arc<B>,
    pub(super) key: Key,
    /// That of the attempt.
    pub(super) id: u64,
    /// How many circuits it has asked for.
    count: AtomicUsize,
}

impl<B: Builder> Builds<B> {
    pub(super) fn new(shared: Arc<Shared>, builder: Arc<B>, key: Key, id: u64) -> Builds<B> {
        Builds { shared, builder, key, id, count: AtomicUsize::new(0) }
    }

    /// Builds a circuit to the target, or one to a random relay that can be the rendezvous point if there is
    /// none. The circuit `begun` is one without a target, and becomes this one.
    pub(super) async fn build(&self, mut begun: Option<Built>, target: Option<&RelayInfo>) -> Result<Built> {
        loop {
            let turn = self.turn(begun.is_some()).await;
            let build = self.builder.build(begun.take(), target);
            let result = match target {
                None => build.await,
                Some(_) => match timeout(TARGET_TIMEOUT, build).await {
                    Ok(result) => result,
                    // Nobody knows yet whether it got past the guard, so the turn does not hear of an end.
                    Err(_) => bail!("build circuit: it takes longer than {TARGET_TIMEOUT:?}"),
                },
            };
            turn.ended(result.as_ref().map(drop).map_err(Error::clone));
            match result {
                Err(err) if err.is::<NoEntry>() => self.failed(&err),
                result => return result.context("build circuit"),
            }
        }
    }

    /// Waits until a circuit may be built, or finished if it is begun.
    async fn turn(&self, is_begun: bool) -> Turn<'_> {
        let before = (!is_begun).then(|| self.count.fetch_add(1, Ordering::Relaxed));
        let enter = self.shared.update(|state| state.queue.enter(&self.key.isolation, self.id, before));
        let (build, may_begin) = enter;
        let turn = Turn { shared: &self.shared, build };
        let _ = may_begin.await; // It is only dropped together with the turn
        turn
    }

    /// Notes why a step of the attempt failed.
    pub(super) fn failed(&self, err: &Error) {
        self.shared.update(|state| state.services.failed(&self.key, self.id, err.clone()));
    }
}

/// The place of a build in the queue. If this is dropped before its end, the build was given up.
struct Turn<'a> {
    shared: &'a Shared,
    build: u64,
}

impl Turn<'_> {
    fn ended(self, result: Result<(), Error>) {
        self.shared.update(|state| state.queue.ended(self.build, result));
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.shared.update(|state| state.queue.give_up(self.build));
    }
}

/// Circuits that are built before it is known where they are to end.
///
/// All circuits have the same path up to the target. So any of these can become any of those that a connection
/// needs, and it does not have to wait for them one after the other. A service that does not exist costs no
/// more circuits than otherwise, as each HSDir gets one.
pub(super) struct Prepared {
    builds: Mutex<JoinSet<Result<Built>>>,
    /// Has a permit for each of them that nobody has asked for.
    unused: Semaphore,
}

impl Prepared {
    pub(super) fn new() -> Prepared {
        Prepared { builds: Mutex::default(), unused: Semaphore::new(0) }
    }

    /// Begins to build as many as a connection needs.
    pub(super) async fn fill<B: Builder>(&self, builds: &Arc<Builds<B>>) {
        let mut tasks = self.builds.lock().await;
        for _ in self.unused.available_permits()..CONNECT_BUILDS {
            let builds = builds.clone();
            tasks.spawn(async move { builds.build(None, None).await });
            self.unused.add_permits(1);
        }
    }

    /// Returns one that can be extended to the target, if there is any.
    pub(super) async fn take(&self, target: Option<&RelayInfo>) -> Option<Built> {
        self.unused.try_acquire().ok()?.forget();
        // If it could not be built, another one is from the start.
        let built = self.builds.lock().await.join_next().await?.ok()?.ok()?;
        let is_on_path = target.is_some_and(|target| built.path.contains(&target.rsa_id));
        (!is_on_path).then_some(built)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    use tokio::task::JoinHandle;
    use tokio::time::{Instant, sleep, sleep_until};

    use super::super::client::{CONNECT_TIMEOUT, Client};
    use super::super::testing::relay;
    use super::*;
    use crate::directory::Consensus;
    use crate::link::testing::settle;

    const SECOND: Duration = Duration::from_secs(1);

    /// Builds no circuits, but notes when it should.
    struct Script {
        start: Instant,
        /// How long the nth build takes, from 1, and how it fails.
        build: Box<dyn Fn(usize) -> (Duration, Error) + Send + Sync>,
        /// Whether the limits of the guard apply.
        is_limited: AtomicBool,
        /// When each build began, since the start.
        begun: Mutex<Vec<Duration>>,
    }

    impl Builder for Arc<Script> {
        async fn build(&self, _: Option<Built>, _: Option<&RelayInfo>) -> Result<Built> {
            let n = {
                let mut begun = self.begun.lock().unwrap();
                begun.push(self.start.elapsed());
                begun.len()
            };
            let (time, err) = (self.build)(n);
            sleep(time).await;
            Err(err)
        }

        async fn consensus(&self) -> Arc<Consensus> {
            unreachable!("nobody asks for a service")
        }

        fn may_be_second_link(&self) -> bool {
            self.is_limited.load(Ordering::Relaxed)
        }
    }

    fn silent() -> Error {
        Error::msg("the target does not answer")
    }

    fn no_entry() -> Error {
        Error::msg("no network").marked(NoEntry)
    }

    /// Attempts to connect that never get further than having circuits built.
    struct Test {
        script: Arc<Script>,
        client: Client,
        attempts: AtomicU64,
    }

    impl Test {
        /// Each build takes a second.
        fn new(is_limited: bool) -> Test {
            Test::with(is_limited, |_| (SECOND, silent()))
        }

        fn with(is_limited: bool, build: impl Fn(usize) -> (Duration, Error) + Send + Sync + 'static) -> Test {
            let (build, start) = (Box::new(build), Instant::now());
            let script = Script { start, build, is_limited: is_limited.into(), begun: Mutex::default() };
            let script = Arc::new(script);
            Test { client: Client::new(script.clone()), script, attempts: AtomicU64::new(0) }
        }

        /// Returns when each build began.
        fn begun(&self) -> Vec<Duration> {
            self.script.begun.lock().unwrap().clone()
        }

        /// Starts an attempt that needs that many circuits. The result is how long it took until it had them or
        /// its time was up.
        fn connect(&self, isolation: &str, circuits: usize) -> JoinHandle<Duration> {
            self.connect_for(CONNECT_TIMEOUT, isolation, circuits)
        }

        fn connect_for(&self, time: Duration, isolation: &str, circuits: usize) -> JoinHandle<Duration> {
            let key = Key { service: [1; 32], isolation: Some(isolation.into()) };
            let id = self.attempts.fetch_add(1, Ordering::Relaxed);
            let builds = Builds::new(self.client.shared.clone(), Arc::new(self.script.clone()), key, id);
            tokio::spawn(async move {
                let start = Instant::now();
                let attempt = async {
                    for _ in 0..circuits {
                        let _ = builds.build(None, Some(&relay(1))).await;
                    }
                };
                let _ = timeout(time, attempt).await;
                start.elapsed()
            })
        }
    }

    async fn all(attempts: Vec<JoinHandle<Duration>>) -> Vec<Duration> {
        let mut took = Vec::new();
        for attempt in attempts {
            took.push(attempt.await.unwrap());
        }
        took.sort();
        took
    }

    /// How many are built at the same time is the only limit while the guard has none.
    #[tokio::test(start_paused = true)]
    async fn builds_at_the_same_time() {
        let test = Test::new(false);
        let mut attempts: Vec<_> = (0..100).map(|_| test.connect("page", CONNECT_BUILDS)).collect();
        settle().await;
        assert_eq!(test.begun().len(), 24, "for one application");
        attempts.extend((0..100).map(|n| test.connect(&n.to_string(), CONNECT_BUILDS)));
        settle().await;
        assert_eq!(test.begun().len(), 32);
        let took = all(attempts).await;
        assert!(took[199] <= 200 * 3 * SECOND / 24, "{took:?}");
    }

    /// A guard that counts two connections would never refuse the circuits for a page with many onion services.
    #[tokio::test(start_paused = true)]
    async fn keeps_to_limits_of_guard() {
        for tokens in [1, 100] {
            let test = Test::new(true);
            let took = all((0..100).map(|n| test.connect(&(n % tokens).to_string(), CONNECT_BUILDS)).collect()).await;
            let begun = test.begun();
            assert!(begun.len() >= 200, "only {} circuits", begun.len());
            for (i, from) in begun.iter().enumerate() {
                for (n, to) in begun[i..].iter().enumerate() {
                    let allowed = 60 + 2 * (*to - *from).as_secs() as usize;
                    assert!(n + 1 < allowed, "{} circuits between {from:?} and {to:?}", n + 1);
                }
            }
            // Those of one application come one after the other. If they all advanced together, half of them
            // would be too late.
            let late = took.iter().filter(|took| **took >= CONNECT_TIMEOUT).count();
            assert!(tokens > 1 || took[50] <= CONNECT_TIMEOUT * 2 / 3 && late <= 30, "{late} are late, {took:?}");
        }

        // A page with a few does not have to wait.
        let test = Test::new(true);
        assert_eq!(all((0..10).map(|_| test.connect("", CONNECT_BUILDS)).collect()).await[..8], [3 * SECOND; 8]);
    }

    /// The guard can begin to count two connections in the middle of much traffic. It has counted all circuits
    /// before that.
    #[tokio::test(start_paused = true)]
    async fn limits_of_guard_apply_later() {
        for (rest, most) in [(0, 25), (200, 3)] {
            let test = Test::new(false);
            all((0..100).map(|_| test.connect("", CONNECT_BUILDS)).collect()).await;
            sleep(rest * SECOND).await; // The guard forgets circuits
            let second_link = test.script.start.elapsed();
            test.script.is_limited.store(true, Ordering::Relaxed);
            let took = all((0..5).map(|_| test.connect("", CONNECT_BUILDS)).collect()).await;
            assert!(took[4] <= most * SECOND, "{took:?}");
            let (mut allowed, mut last) = (60.0, Duration::ZERO);
            for at in test.begun() {
                allowed = f64::max(f64::min(allowed + 2.0 * (at - last).as_secs_f64(), 60.0) - 1.0, 0.0);
                last = at;
                assert!(allowed >= 1.0 || at < second_link, "the guard refuses a circuit at {at:?}");
            }
        }
    }

    /// While an application connects to 100 services that do not answer, others do not wait.
    #[tokio::test(start_paused = true)]
    async fn who_has_to_wait() {
        for is_limited in [false, true] {
            let test = Test::new(is_limited);
            (0..100).for_each(|_| drop(test.connect("page", 13)));
            for at in [0, 20, 50] {
                sleep_until(test.script.start + at * SECOND).await;
                let took = test.connect("other", CONNECT_BUILDS).await.unwrap();
                assert_eq!(took, 3 * SECOND, "limited: {is_limited}, after {at} seconds");
            }
        }
        // Of the same application, one goes before those that had their share.
        let test = Test::new(true);
        (0..20).for_each(|_| drop(test.connect("", 13)));
        sleep(30 * SECOND).await;
        let took = test.connect("", CONNECT_BUILDS).await.unwrap();
        assert!(took <= 5 * SECOND, "{took:?}");
    }

    /// One build at a time finds out whether an outage is over. Once it is, all others go on, even if the target
    /// does not answer.
    #[tokio::test(start_paused = true)]
    async fn after_an_outage() {
        let start = Instant::now();
        let test = Test::with(false, move |n| match n {
            1 => (Duration::ZERO, no_entry()),
            _ if start.elapsed() < 30 * SECOND => (60 * SECOND, silent()), // No answer from anyone
            _ => (SECOND, silent()),
        });
        let mut attempts = vec![test.connect("", CONNECT_BUILDS)];
        settle().await;
        attempts.extend((0..9).map(|n| test.connect(&n.to_string(), CONNECT_BUILDS)));
        sleep_until(start + 29 * SECOND).await;
        assert_eq!(test.begun().len(), 3, "one before the outage was noticed, and one for each 15 seconds");
        let took = all(attempts).await;
        assert!(took[9] <= 35 * SECOND, "{took:?}");
    }

    /// Another attempt finds out whether an outage is over if the one that was doing so is given up.
    #[tokio::test(start_paused = true)]
    async fn attempt_to_end_an_outage_is_given_up() {
        let test = Test::with(false, |n| (if n == 2 { 60 * SECOND } else { Duration::ZERO }, no_entry()));
        test.connect_for(10 * SECOND, "", 1);
        settle().await;
        test.connect_for(20 * SECOND, "", 1);
        sleep(30 * SECOND).await;
        let begun = test.begun();
        assert!(begun[1] < SECOND && begun[2] == 10 * SECOND, "{begun:?}");
    }

    /// Those that are given up at once do not have circuits built faster than others, and leave nothing behind.
    #[tokio::test(start_paused = true)]
    async fn attempts_that_are_given_up() {
        let test = Test::with(false, |_| (60 * SECOND, silent()));
        for _ in 0..500 {
            test.connect_for(SECOND / 10, "page", 1);
            sleep(SECOND / 100).await;
        }
        let begun = test.begun();
        assert_eq!(begun.len(), 48);
        assert!(begun[24] - begun[0] >= 3 * SECOND, "{begun:?}");
        sleep(4 * SECOND).await;
        (0..200).for_each(|n| drop(test.connect(&(n % 5).to_string(), 1)));
        settle().await;
        assert_eq!(test.begun().len(), 48 + 32);
    }

    /// A target that does not answer in time is given up, and does not count any more.
    #[tokio::test(start_paused = true)]
    async fn targets_that_do_not_answer() {
        let test = Test::with(false, |_| (60 * SECOND, silent()));
        let took = all((0..48).map(|_| test.connect("", 1)).collect()).await;
        assert_eq!((took[0], took[23], took[24], took[47]), (15 * SECOND, 15 * SECOND, 30 * SECOND, 30 * SECOND));
    }
}
