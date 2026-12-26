//! Starts the client, which can take until there is a network connection.

use std::sync::atomic::Ordering;
use std::time::Duration;

use jiff::SignedDuration;
use tokio::time::Instant;

use super::clock::{CHANGE_CHECK, ClockError, local, wait_for_change};
use super::log::say;
use super::refresh::{MAX_RETRY, MIN_RETRY, random_retry};
use super::requests::{Requests, worth_repeating};
use super::routes::RouteWatch;
use crate::error::{Error, Result};
use crate::internal::clock::now;

/// Calls `attempt` until it succeeds and there is a network connection. With a good cache, it can
/// succeed without one. The wait between attempts is random and grows. It ends early if the clock is
/// set, the computer wakes up, a missing network connection comes up, or an application has a request
/// and the time that `least_wait` returns has passed. It also ends and begins to grow anew if the
/// client can connect over IPv4 again or has to use IPv6, but at most once every [`MIN_RETRY`], as a
/// network can change all the time.
///
/// `least_wait` gets how long attempts have been failing.
///
/// A request can be the moment when the user has logged in to a network, which the client does not
/// notice. C Tor also tries again then, at once if it is not already trying.
pub(super) async fn start_up(
    attempt: impl AsyncFn() -> Result<()>,
    routes: &RouteWatch,
    requests: &Requests,
    least_wait: impl Fn(Duration) -> Duration,
) {
    let mut retry = Duration::ZERO;
    let mut failing = None; // Since when, not counting attempts without a network connection
    let mut moved: Option<Instant> = None; // When it last changed between IPv4 and IPv6
    loop {
        requests.asked.store(false, Ordering::Relaxed);
        let version_changed = routes.version_changed();
        let result = attempt().await;
        let failed = Instant::now();
        if !routes.look().online {
            (retry, failing) = (Duration::ZERO, None); // The attempt reached nobody, so it does not count
            say!("{}", not_ready(result.as_ref().err(), MAX_RETRY, None));
            wait_for_change(MAX_RETRY, || routes.look().online).await;
        } else if let Err(err) = result {
            let least = least_wait(failing.get_or_insert(failed).elapsed());
            let worth_repeating = worth_repeating(&err);
            retry = random_retry(retry, least).max(if worth_repeating { Duration::ZERO } else { MIN_RETRY });
            say!("{}", not_ready(Some(&err), retry, Some(least)));
            wait_for_change(retry, || {
                let asked = requests.asked.load(Ordering::Relaxed) && failed.elapsed() >= least;
                let may_move = moved.is_none_or(|moved| moved.elapsed() >= MIN_RETRY);
                worth_repeating && (asked || may_move && version_changed())
            })
            .await;
        } else {
            return;
        }
        if version_changed() {
            (retry, failing, moved) = (Duration::ZERO, None, Some(Instant::now()));
        }
    }
}

/// Returns the least time before the next attempt to start, given how long attempts have been
/// failing. Without bridges, each can ask every directory authority. With bridges it must not be less
/// than the time for which [`Guards`](crate::pathselect::Guards) leaves a failed one alone, or there
/// would be none to try.
pub(super) fn least_wait(bridges: bool, failing: Duration) -> Duration {
    if bridges { failing.clamp(Duration::from_secs(1), Duration::from_secs(10)) } else { MIN_RETRY }
}

/// Tells the user why the client has not started and what it waits for. `least` is `None` if there is
/// no network connection. If there is, a request of an application can shorten the wait, but not to
/// less than that.
fn not_ready(err: Option<&Error>, wait: Duration, least: Option<Duration>) -> String {
    let trying_again = format!("Trying again in {:#}", SignedDuration::from_secs(wait.as_secs() as i64));
    let (reason, next) = match (err, least) {
        (Some(err), Some(least)) => match err.find::<ClockError>() {
            Some(clock) => {
                let advice = "Please check the date, the time and the time zone.";
                let or = " If they are right, the Tor network has no newer consensus.";
                (format!("{err}.\n{advice}{}", if clock.is_slow() { "" } else { or }), trying_again + ".")
            }
            None => {
                let or = if wait >= least + CHANGE_CHECK { ", or sooner if an application connects" } else { "" };
                let says = local(now());
                let advice = "A firewall can cause this, or a wrong clock: this computer's clock says";
                (format!("{err}.\n{advice} {says}."), format!("{trying_again}{or}."))
            }
        },
        _ => (
            "there is no network connection that the client can use.".to_string(),
            "It will start when there is one.".to_string(),
        ),
    };
    format!("\nNot ready: {reason}\nApplications have to wait. {next} Press Ctrl-C to quit.\n")
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use tokio::time::{sleep, sleep_until};

    use super::super::refresh::testing::*;
    use super::super::routes::IPV4_PATIENCE;
    use super::super::routes::testing::{ONLY_IPV4, ONLY_IPV6};
    use super::*;
    use crate::error::bail;
    use crate::internal::clock::fake;

    /// Has the start fail a number of times before one attempt succeeds. Returns when each attempt
    /// was made, counted from the beginning.
    async fn attempts(
        failures: usize,
        online: impl Fn() -> bool + Send + Sync + 'static,
        bridges: bool,
    ) -> Vec<Duration> {
        let (start, made) = (Instant::now(), RefCell::new(Vec::new()));
        let attempt = async || {
            made.borrow_mut().push(start.elapsed());
            if made.borrow().len() <= failures { bail!("no luck") } else { Ok(()) }
        };
        start_up(attempt, &routes(online), &Requests::default(), |failing| least_wait(bridges, failing)).await;
        made.into_inner()
    }

    /// A client that cannot start keeps trying, and waits longer and longer, so that it does not
    /// flood the authorities. With bridges it begins with a second or two.
    #[tokio::test(start_paused = true)]
    async fn backs_off() {
        let _clock = fake::set(midnight());
        for bridges in [false, true] {
            let made = attempts(100, || true, bridges).await;
            assert_eq!(made.len(), 101);
            let waits: Vec<_> = made.windows(2).map(|pair| (pair[0], pair[1] - pair[0])).collect();
            let mut last = Duration::ZERO;
            for (i, &(at, wait)) in waits.iter().enumerate() {
                let least = least_wait(bridges, at);
                // The timers of tokio have a resolution of a millisecond.
                let upper = (least + SECOND).max(last * 3).min(MAX_RETRY) + SECOND / 100;
                assert!(wait >= least && wait <= upper, "wait {i} is {wait:?}, want {least:?} to {upper:?}");
                last = wait;
            }
            let longest = waits.iter().map(|(_, wait)| *wait).max().unwrap();
            assert!(longest >= 10 * MINUTE, "the longest wait is {longest:?}, so the waits do not grow");
        }
    }

    /// The client tries again soon after a change between IPv4 and IPv6, but not if there was one just before.
    #[tokio::test(start_paused = true)]
    async fn network_changes() {
        for _ in 0..20 {
            let _clock = fake::set(midnight());
            let (start, made) = (Instant::now(), RefCell::new(Vec::new()));
            let routes = RouteWatch::with_routes(move || match start.elapsed().as_secs() {
                100..400 | 410.. => ONLY_IPV6,
                _ => ONLY_IPV4,
            });
            let attempt = async || {
                made.borrow_mut().push(start.elapsed());
                if start.elapsed() < HOUR / 2 { bail!("no luck") } else { Ok(()) }
            };
            start_up(attempt, &routes, &Requests::default(), |failing| least_wait(false, failing)).await;
            let made = made.into_inner();
            let next = |from: Duration| *made.iter().find(|at| **at >= from).unwrap();
            // It waits for IPv4 from when it has noticed the change.
            for (change, limit) in [(100 * SECOND, IPV4_PATIENCE + 2 * CHANGE_CHECK), (400 * SECOND, CHANGE_CHECK)] {
                assert!(next(change + limit - CHANGE_CHECK) <= change + limit, "after {change:?}: {made:?}");
            }
            assert!(next(next(400 * SECOND) + SECOND / 10) >= 400 * SECOND + MIN_RETRY, "{made:?}");
        }
    }

    /// The client starts soon after the network connection comes up, however long that takes, and the
    /// attempts it made without one do not make it wait longer afterwards.
    #[tokio::test(start_paused = true)]
    async fn waits_for_network() {
        const UP: Duration = Duration::from_secs((5 * 60 + 7) * 60);
        let _clock = fake::set(midnight());
        let start = Instant::now();
        let made = attempts(20, move || start.elapsed() >= UP, false).await;
        let first = made.iter().position(|at| *at >= UP).unwrap();
        assert!(made[first] <= UP + CHANGE_CHECK, "attempts at {made:?}");
        assert!(first as u64 <= UP.as_secs() / MAX_RETRY.as_secs() + 1, "{first} attempts without a network");
        let wait = made[first + 1] - made[first];
        assert!(wait <= MIN_RETRY + SECOND, "waited {wait:?} after the first attempt with a network");
    }

    /// A client with bridges tries again soon after an interruption of the network connection, although
    /// it had failed for long before that.
    #[tokio::test(start_paused = true)]
    async fn after_an_interruption() {
        let _clock = fake::set(midnight());
        let start = Instant::now();
        let online = move || start.elapsed() < HOUR || start.elapsed() >= 3 * HOUR;
        let made = attempts(100, online, true).await;
        let first = made.iter().position(|at| *at >= 3 * HOUR).unwrap();
        let wait = made[first + 1] - made[first];
        assert!(wait <= 2 * SECOND, "waited {wait:?} after the first attempt, want 1 to 2 seconds");
    }

    /// A client that has all it needs in its cache still waits for a network connection.
    #[tokio::test(start_paused = true)]
    async fn full_cache_but_no_network() {
        const UP: Duration = Duration::from_secs(42);
        let _clock = fake::set(midnight());
        let start = Instant::now();
        let made = attempts(0, move || start.elapsed() >= UP, false).await;
        assert_eq!(made.len(), 2);
        assert!((UP..=UP + CHANGE_CHECK).contains(&start.elapsed()), "started after {:?}", start.elapsed());
    }

    /// The client tries again soon after the clock is set, but not because of a small correction.
    #[tokio::test(start_paused = true)]
    async fn clock_is_set() {
        for (seconds, noticed) in [(26 * 3600, true), (-26 * 3600, true), (2, false), (-2, false)] {
            let _clock = fake::set(midnight());
            let start = Instant::now();
            tokio::spawn(async move {
                sleep_until(start + 20 * SECOND).await;
                fake::jump(SignedDuration::from_secs(seconds));
            });
            let made = attempts(1, || true, false).await;
            assert_eq!(made[1] <= 20 * SECOND + CHANGE_CHECK, noticed, "clock set by {seconds} seconds: {made:?}");
        }
    }

    /// A client that cannot reach the directories tries again soon if an application asks, but not more
    /// often than it may. This changes nothing if there is no network or if only the clock is wrong.
    #[tokio::test(start_paused = true)]
    async fn on_request() {
        /// How long it takes until the user has logged in to the network.
        const WORKS: Duration = Duration::from_secs(10 * 3600);
        for (name, wrong_clock, offline, bridges, every, attempts, least) in [
            ("asks all the time", false, false, false, SECOND, 540..=601, MIN_RETRY),
            ("asks every 20 minutes", false, false, false, 20 * MINUTE, 30..=200, MIN_RETRY),
            ("no network", false, true, false, SECOND, 20..=21, Duration::ZERO),
            ("wrong clock", true, false, false, SECOND, 20..=100, MIN_RETRY),
            ("asks all the time, bridges", false, false, true, SECOND, 2300..=3610, 10 * SECOND),
            // By chance, one run in 1,100 has more than 100. If requests counted, it would be 540.
            ("wrong clock, bridges", true, false, true, SECOND, 20..=200, MIN_RETRY),
        ] {
            let _clock = fake::set(midnight());
            let (start, requests) = (Instant::now(), Requests::default());
            let works = move || start.elapsed() >= WORKS;
            let (made, last) = (Cell::new(0), Cell::new(None::<Instant>));
            let attempt = async || {
                let wait = last.replace(Some(Instant::now())).map(|last| last.elapsed());
                let too_soon = start.elapsed() > 30 * SECOND && wait.is_some_and(|wait| wait < least);
                assert!(!too_soon, "{name}: two attempts within {wait:?}");
                made.set(made.get() + 1);
                match (works(), wrong_clock) {
                    (true, _) => Ok(()),
                    (_, true) => Err(ClockError::check(&hourly(midnight() - DAY)).unwrap_err().into()),
                    _ => bail!("unreachable"),
                }
            };
            let routes = routes(move || !offline || works());
            let starting = async {
                start_up(attempt, &routes, &requests, |failing| least_wait(bridges, failing)).await;
                requests.started.set(()).unwrap();
            };
            let asking = async {
                while !works() {
                    requests.asked.store(true, Ordering::Relaxed);
                    sleep(every).await;
                }
                if !wrong_clock && !offline {
                    let asked = Instant::now();
                    assert!(requests.wait().await.is_ok(), "{name}: a request after the login");
                    let took = asked.elapsed();
                    assert!(took <= least + CHANGE_CHECK, "{name}: started {took:?} after the request");
                }
            };
            tokio::join!(starting, asking);
            assert!(attempts.contains(&made.get()), "{name}: {} attempts, want {attempts:?}", made.get());
        }
    }

    /// The user is told what the client waits for.
    #[test]
    fn says_why_it_is_not_ready() {
        let _clock = fake::set(midnight());
        let of_clock = |hours: i64| {
            let consensus = hourly(midnight() + SignedDuration::from_hours(hours));
            (
                ClockError::check(&consensus).unwrap_err().into(),
                local(consensus.valid_after),
                local(consensus.valid_until),
            )
        };
        let ((slow, from, _), (fast, _, until)): ((Error, _, _), (Error, _, _)) = (of_clock(6), of_clock(-9));
        let other = Error::msg("no directory supplied a valid new consensus");
        let (says, minute) = (&*local(midnight()), Some(MIN_RETRY));
        let no_network = &["there is no network connection", "will start when there is one"][..];
        for (name, err, least, want) in [
            (
                "slow clock",
                Some(&slow),
                minute,
                &["clock is slow", says, &from, "check the date", "again in 1m 30s."][..],
            ),
            (
                "fast clock",
                Some(&fast),
                minute,
                &["clock seems to be fast", says, &until, "check the date", "no newer consensus", "again in 1m 30s."],
            ),
            ("no network", Some(&other), None, no_network),
            ("only the network is missing", None, None, no_network),
            (
                "other",
                Some(&other),
                minute,
                &[
                    "no directory supplied a valid new consensus.\n",
                    "firewall",
                    "clock says 20",
                    says,
                    "again in 1m 30s, or sooner if an application connects.",
                ],
            ),
        ] {
            let text = not_ready(err, 90 * SECOND, least);
            for want in want.iter().chain(&["Not ready: ", "Applications have to wait", "Ctrl-C"]) {
                assert!(text.contains(want), "{name}: {want:?} is missing from:\n{text}");
            }
        }
        // An application cannot shorten the wait.
        let text = not_ready(Some(&other), 61 * SECOND, minute);
        assert!(text.contains("Trying again in 1m 1s.") && !text.contains("sooner"), "{text}");
    }
}
