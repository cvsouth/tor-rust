//! Makes attempts to build a circuit until one succeeds.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{Instant, interval_at};

use crate::error::{Context as _, Error, Result};
use crate::pathselect::NoGuard;

/// How many circuits the client has guards create at most to get one. Behind some guards, more than
/// half of them get no answer when they are extended.
pub(super) const CIRCUITS: usize = 5;

/// How many failed attempts it gives up after.
pub(super) const FAILURES: usize = 3;

/// How many circuits are extended to a relay that an onion service may have chosen: each shows that
/// relay one more relay next to it. But one is not enough, as often it is the relay before the target
/// that does not answer.
pub(super) const TARGET_CIRCUITS: usize = 2;

/// How long it can take to extend a circuit before the client makes another attempt next to it. Most
/// take less than a second, but if a relay does not answer, it takes 30 seconds to fail. The slow one
/// goes on, as the client's connection may be slow.
pub(super) const SLOW: Duration = Duration::from_secs(3);

/// How long a guard can take to fail before the next one is left to the next build. If a build takes
/// long, the client for onion services thinks that its target does not answer. Without a network, a
/// connection can take 10 seconds to fail.
const SLOW_GUARD: Duration = Duration::from_secs(5);

/// Decides when [`build`] makes another attempt.
///
/// Attempts share the link to the guard, so if that cannot be opened they fail together. Therefore only
/// one at a time waits for a guard to create its circuit. If it fails there, the next one may get
/// another guard.
#[derive(Clone)]
pub(super) struct Attempts {
    /// Whether another attempt is wanted.
    next: bool,
    /// Whether one is waiting for its guard.
    waiting: bool,
    running: usize,
    /// Circuits that may still be begun.
    left: usize,
    /// Give up if a guard takes longer to fail.
    slow_guard: Option<Duration>,
    begin_failures: usize,
    /// Of circuits that were begun.
    failures: usize,
    last_failure: Option<Instant>,
}

impl Attempts {
    /// Allows for that many circuits.
    pub(super) fn new(circuits: usize) -> Attempts {
        Attempts {
            next: true,
            waiting: false,
            running: 0,
            left: circuits,
            slow_guard: None,
            begin_failures: 0,
            failures: 0,
            last_failure: None,
        }
    }

    /// For the part of a circuit before its target.
    pub(super) fn before_target() -> Attempts {
        Attempts { slow_guard: Some(SLOW_GUARD), ..Attempts::new(CIRCUITS) }
    }

    /// For extending a circuit to a target. If the part before the target cannot be built, there is no
    /// point in starting over.
    pub(super) fn to_target() -> Attempts {
        Attempts { begin_failures: FAILURES - 1, ..Attempts::new(TARGET_CIRCUITS) }
    }

    /// Reports whether to make another attempt now.
    fn start(&mut self) -> bool {
        if !self.next || self.waiting || self.left == 0 {
            return false;
        }
        (self.next, self.waiting) = (false, true);
        self.running += 1;
        true
    }

    /// Notes that the last circuit to be created is taking long.
    fn slow(&mut self) {
        self.next |= !self.waiting;
    }

    /// Notes that a guard has created a circuit.
    fn created(&mut self) {
        self.waiting = false;
        self.left = self.left.saturating_sub(1);
    }

    /// Notes that an attempt that began at that time has failed, and reports whether to give up.
    fn failed(&mut self, err: &Error, began: Instant, created: bool) -> bool {
        self.running -= 1;
        self.next = true;
        if !created {
            self.waiting = false;
            self.begin_failures += 1;
            if self.slow_guard.is_some_and(|limit| began.elapsed() > limit) {
                self.begin_failures = FAILURES;
            }
        } else if self.last_failure.is_none_or(|last| began >= last) {
            // Otherwise they may have failed together.
            self.failures += 1;
            self.last_failure = Some(Instant::now());
        }
        if err.is::<NoGuard>() || self.begin_failures.max(self.failures) >= FAILURES {
            self.left = 0; // Trying again at once cannot help
        }
        self.running == 0 && self.left == 0
    }
}

enum Event<T> {
    Created,
    Ended { result: Result<T>, began: Instant, created: bool },
}

/// Returns the first circuit that an attempt completes. An attempt has a guard create a circuit with
/// `begin` and then extends it with `complete`. Each that fails is reported to `failed`.
///
/// No more attempts begin when this is dropped, but those that have begun go on until they fail or have
/// a circuit: they find out which relays do not work.
pub(super) async fn build<B, T, Begin, Complete>(
    mut attempts: Attempts,
    mut begin: impl FnMut() -> Begin,
    complete: impl FnOnce(B) -> Complete + Clone + Send + 'static,
    failed: impl Fn(&Error),
) -> Result<T>
where
    B: Send + 'static,
    T: Send + 'static,
    Begin: Future<Output = Result<B>> + Send + 'static,
    Complete: Future<Output = Result<T>> + Send + 'static,
{
    let (events, mut received) = mpsc::unbounded_channel();
    let mut slow = interval_at(Instant::now() + SLOW, SLOW);
    loop {
        if attempts.start() {
            let (begin, complete, events) = (begin(), complete.clone(), events.clone());
            tokio::spawn(async move {
                let began = Instant::now();
                let (result, created) = match begin.await {
                    Err(err) => (Err(err), false),
                    Ok(_) if events.send(Event::Created).is_err() => return, // Nobody needs it any more
                    Ok(begun) => (complete(begun).await, true),
                };
                let _ = events.send(Event::Ended { result, began, created });
            });
        }
        tokio::select! {
            _ = slow.tick() => attempts.slow(),
            event = received.recv() => match event.expect("this holds a sender") {
                Event::Created => {
                    attempts.created();
                    slow.reset();
                }
                Event::Ended { result: Ok(built), .. } => return Ok(built),
                Event::Ended { result: Err(err), began, created } => {
                    failed(&err);
                    if attempts.failed(&err, began, created) {
                        return Err(err).context("failed to build circuit");
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::time::sleep;

    use super::*;
    use crate::error::bail;

    fn no_answer() -> Error {
        Error::msg("no answer")
    }

    /// Attempts for which no guard created a circuit are not counted as circuits.
    #[tokio::test(start_paused = true)]
    async fn failures_of_guards_leave_all_circuits() {
        let mut attempts = Attempts::new(FAILURES);
        for _ in 0..FAILURES - 1 {
            assert!(attempts.start() && !attempts.failed(&no_answer(), Instant::now(), false));
        }
        let mut circuits = 0;
        while attempts.start() {
            attempts.created();
            circuits += 1;
            attempts.slow();
        }
        assert_eq!(circuits, FAILURES);
    }

    #[tokio::test(start_paused = true)]
    async fn one_at_a_time_waits_for_its_guard() {
        type Step = fn(&mut Attempts);
        let steps: [(&str, Step, bool); 6] = [
            ("at the start", |_| {}, true),
            ("the guard is slow", Attempts::slow, false),
            ("the guard has created the circuit", Attempts::created, false),
            ("the circuit is slow", Attempts::slow, true),
            (
                "the first fails while the second waits",
                |attempts| {
                    attempts.failed(&no_answer(), Instant::now(), true);
                },
                false,
            ),
            ("the second has its circuit", Attempts::created, true),
        ];
        let mut attempts = Attempts::new(CIRCUITS);
        for (name, step, start) in steps {
            step(&mut attempts);
            assert_eq!(attempts.start(), start, "{name}");
        }
    }

    /// Nothing follows an attempt that gets its circuit when there have already been too many failures.
    #[tokio::test(start_paused = true)]
    async fn nothing_after_giving_up() {
        let mut attempts = Attempts::new(CIRCUITS);
        for _ in 0..FAILURES {
            assert!(attempts.start());
            attempts.created();
            attempts.slow();
        }
        assert!(attempts.start());
        for _ in 0..FAILURES {
            assert!(!attempts.failed(&no_answer(), Instant::now(), true), "one is still running");
        }
        attempts.created();
        attempts.slow();
        assert!(!attempts.start());
        assert!(attempts.failed(&no_answer(), Instant::now(), true));
    }

    /// The build of a circuit to a target ends if a guard took long to fail. Several of these take
    /// longer than a client waits for a target.
    #[tokio::test(start_paused = true)]
    async fn target_is_not_blamed_for_guards() {
        for (seconds, gives_up) in [(1, false), (10, true)] {
            let (mut attempts, began) = (Attempts::before_target(), Instant::now());
            assert!(attempts.start());
            sleep(Duration::from_secs(seconds)).await;
            assert_eq!(attempts.failed(&no_answer(), began, false), gives_up);
            assert_eq!(attempts.start(), !gives_up);
        }
    }

    /// The limit on circuits that reach a target holds in whatever order those that run at the same time
    /// are slow, get there and fail.
    #[tokio::test(start_paused = true)]
    async fn limit_holds_in_any_order() {
        fn most(mut attempts: Attempts, reached: usize, steps: usize) -> usize {
            if steps == 0 {
                return reached;
            }
            attempts.start();
            let after = |event: &dyn Fn(&mut Attempts), reached| {
                let mut next = attempts.clone();
                event(&mut next);
                most(next, reached, steps - 1)
            };
            let fail = |created| {
                move |attempts: &mut Attempts| {
                    attempts.failed(&no_answer(), Instant::now(), created);
                }
            };
            let mut found = vec![after(&Attempts::slow, reached)];
            if attempts.waiting {
                found.extend([after(&Attempts::created, reached + 1), after(&fail(false), reached)]);
            }
            if attempts.running > usize::from(attempts.waiting) {
                found.push(after(&fail(true), reached));
            }
            found.into_iter().max().unwrap()
        }
        assert_eq!(most(Attempts::to_target(), 0, 9), TARGET_CIRCUITS);
    }

    /// What an attempt does: how long its guard and the others take, in seconds, and whether they work.
    type Plan = (u64, bool, u64, bool);

    /// Runs attempts with these plans. Returns the number of the one that succeeded, if any, and what
    /// happened when.
    async fn run(attempts: Attempts, plans: &[Plan]) -> (Option<usize>, String) {
        let (plans, start, count) = (plans.to_vec(), Instant::now(), AtomicUsize::new(0));
        let log = Arc::new(Mutex::new(Vec::new()));
        let note = move |log: &Mutex<Vec<String>>, what: &str, n: usize| {
            log.lock().unwrap().push(format!("{what} {n} at {}", start.elapsed().as_secs()));
        };
        let begin = || {
            let (n, log) = (count.fetch_add(1, Ordering::Relaxed), log.clone());
            let plan = plans[n];
            note(&log, "begin", n);
            async move {
                sleep(Duration::from_secs(plan.0)).await;
                if !plan.1 {
                    bail!("no answer from the guard");
                }
                Ok((n, plan))
            }
        };
        let done = log.clone();
        let complete = move |(n, plan): (usize, Plan)| async move {
            sleep(Duration::from_secs(plan.2)).await;
            note(&done, if plan.3 { "built" } else { "failed" }, n);
            if plan.3 { Ok(n) } else { Err(no_answer()) }
        };
        let built = build(attempts, begin, complete, |_| {}).await;
        let ended = start.elapsed().as_secs();
        sleep(Duration::from_secs(1000)).await;
        let log = log.lock().unwrap().join(", ");
        (built.ok(), format!("{log}; ended at {ended}"))
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_next_to_slow_ones() {
        let new = || Attempts::new(CIRCUITS);
        for (name, attempts, plans, built, want) in [
            ("normal", new(), &[(1, true, 1, true)][..], Some(0), "begin 0 at 0, built 0 at 2; ended at 2"),
            (
                "no answer to the first",
                new(),
                &[(1, true, 30, false), (1, true, 1, true)],
                Some(1),
                "begin 0 at 0, begin 1 at 4, built 1 at 6, failed 0 at 31; ended at 6",
            ),
            (
                "the first is slow but the best",
                new(),
                &[(1, true, 8, true), (1, true, 20, true), (3, true, 1, true)],
                Some(0),
                "begin 0 at 0, begin 1 at 4, begin 2 at 8, built 0 at 9, built 1 at 25; ended at 9",
            ),
            (
                "slow guard, and no other attempt meanwhile",
                new(),
                &[(10, false, 0, false), (1, true, 1, true)],
                Some(1),
                "begin 0 at 0, begin 1 at 10, built 1 at 12; ended at 12",
            ),
            (
                "all refuse",
                new(),
                &[(1, true, 1, false); 3],
                None,
                "begin 0 at 0, failed 0 at 2, begin 1 at 2, failed 1 at 4, begin 2 at 4, failed 2 at 6; ended at 6",
            ),
            (
                "none answers",
                new(),
                &[(0, true, 30, false); 5],
                None,
                "begin 0 at 0, begin 1 at 3, begin 2 at 6, begin 3 at 9, begin 4 at 12, failed 0 at 30, \
                 failed 1 at 33, failed 2 at 36, failed 3 at 39, failed 4 at 42; ended at 42",
            ),
            (
                "none reaches the target",
                Attempts::to_target(),
                &[(0, true, 30, false); 2],
                None,
                "begin 0 at 0, begin 1 at 3, failed 0 at 30, failed 1 at 33; ended at 33",
            ),
            ("no way to the target", Attempts::to_target(), &[(2, false, 0, false)], None, "begin 0 at 0; ended at 2"),
        ] {
            assert_eq!(run(attempts, plans).await, (built, want.to_string()), "{name}");
        }
    }

    /// If the client has no guard to try, no other attempt begins.
    #[tokio::test(start_paused = true)]
    async fn no_guard() {
        let (begun, failures) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let begin = || {
            begun.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>(Error::new(NoGuard).context("select path")) }
        };
        let failed = |_: &Error| {
            failures.fetch_add(1, Ordering::Relaxed);
        };
        let result = build(Attempts::new(CIRCUITS), begin, async |()| Ok(()), failed).await;
        assert!(result.unwrap_err().is::<NoGuard>());
        assert_eq!((begun.into_inner(), failures.into_inner()), (1, 1));
    }

    /// Those that have begun go on when nobody waits for the circuit any more, and no more begin.
    #[tokio::test(start_paused = true)]
    async fn nobody_waits() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let (begun, ended) = (events.clone(), events.clone());
        let begin = move || {
            begun.lock().unwrap().push("begun");
            async { Ok(()) }
        };
        let complete = async move |()| {
            sleep(Duration::from_secs(30)).await;
            ended.lock().unwrap().push("ended");
            Err::<(), _>(no_answer())
        };
        let building = build(Attempts::new(CIRCUITS), begin, complete, |_| {});
        assert!(tokio::time::timeout(Duration::from_secs(4), building).await.is_err());
        assert_eq!(*events.lock().unwrap(), ["begun", "begun"]);
        sleep(Duration::from_secs(60)).await;
        assert_eq!(*events.lock().unwrap(), ["begun", "begun", "ended", "ended"]);
    }
}
