//! Keeps the consensus up to date.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use rand::RngExt;
use tokio::sync::Notify;
use tokio::time::sleep;
use tracing::{info, warn};

use super::NotConnected;
use super::builder::Builder;
use super::clock::{self, ClockWatch, wait_for_change, warn_about};
use super::requests::Requests;
use super::routes::RouteWatch;
use crate::directory::{Consensus, Relay};
use crate::error::{Error, Result, into_error};
use crate::internal::clock::now;

/// The limits on the time to wait after a failed attempt before the next one.
pub(super) const MIN_RETRY: Duration = Duration::from_secs(60);
pub(super) const MAX_RETRY: Duration = Duration::from_secs(30 * 60);

/// That time if no directory could be reached. It doubles with each attempt until it is in those
/// limits. When a computer wakes up, it can take some seconds after there is a route until the
/// network connection works.
const FIRST_RECONNECT: Duration = Duration::from_secs(5);

/// How often the client asks again for microdescriptors that are missing from a consensus. There may
/// be some that nobody has.
const MAX_MICRODESC_RETRIES: usize = 4;

/// Directories did answer, but have no newer consensus.
#[derive(Debug, thiserror::Error)]
#[error("there is no newer consensus")]
pub(super) struct NothingNewer;

into_error!(NothingNewer);

/// Replaces the builder's consensus with a newer one from `fetch` each time it is due. `fetch` must
/// return a consensus that is ready for use, with its microdescriptors. While it fails, the builder
/// keeps the consensus it has. If a few microdescriptors are missing from the one in use, this asks
/// for them again with `fetch_missing`.
///
/// While there is no network connection, this calls `fetch` only once every [`MAX_RETRY`], in case
/// the routes are misleading. That way the wait after a failed attempt does not grow, and the client
/// gets a new consensus soon after the network is back. The attempts that can reach a directory are
/// as far apart as without an outage.
///
/// A request that needs a newer consensus ends the wait after a failed attempt, and so does a change
/// between IPv4 and IPv6. But see [`Requests::plan_after`] for how long it is at least.
pub(super) async fn refresh(
    builder: &Builder,
    requests: &Requests,
    fetch: impl AsyncFn() -> Result<Arc<Consensus>>,
    fetch_missing: impl AsyncFn(&mut Consensus),
) -> Infallible {
    requests.plan_for(&builder.consensus());
    complete(builder, requests, &fetch_missing).await;
    let mut retry = Duration::ZERO;
    let mut moved = builder.routes.version_changed();
    loop {
        let watch = ClockWatch::new();
        wait_until(|| requests.due(builder), &requests.look).await;
        let connected = wait_for_network(&builder.routes).await;
        let current = builder.consensus();
        if now() < requests.due(builder) {
            requests.plan_for(&current); // The clock was set back, so that is too late
            continue;
        }
        if watch.jump() >= clock::JUMP {
            retry = Duration::ZERO; // What failed before the computer was suspended may work now
        }
        if moved() {
            retry = retry.min(MIN_RETRY); // The same, but this can happen all the time
        }
        moved = builder.routes.version_changed();
        requests.asked.store(false, Ordering::Relaxed);
        requests.for_onion.store(false, Ordering::Relaxed);
        let result = match fetch().await {
            Ok(consensus) if consensus.valid_after <= current.valid_after => Err(NothingNewer.into()),
            result => result,
        };
        match result {
            Ok(consensus) => {
                builder.set_consensus(consensus.clone());
                retry = Duration::ZERO;
                requests.plan_for(&consensus);
                info!(valid_until = %consensus.valid_until, "consensus refreshed");
                warn_about(&consensus);
                complete(builder, requests, &fetch_missing).await;
            }
            Err(err) if !connected => {
                requests.plan_after(&err, MIN_RETRY, moved.clone());
                warn!(current_valid_until = %current.valid_until, "cannot refresh the consensus without a network connection");
            }
            Err(err) => {
                retry = retry_after(&err, retry);
                requests.plan_after(&err, retry, moved.clone());
                let retry_in = Duration::from_secs(retry.as_secs());
                warn!(error = %err, current_valid_until = %current.valid_until, ?retry_in, "consensus refresh failed");
            }
        }
    }
}

/// Asks for the microdescriptors that are missing from the builder's consensus, using
/// `fetch_missing`, with a growing wait before each attempt. The client can do without them, but
/// whoever supplied the others may have left them out on purpose. It gives up after some attempts, or
/// when the consensus is due to be replaced.
async fn complete(builder: &Builder, requests: &Requests, fetch_missing: &impl AsyncFn(&mut Consensus)) {
    let mut wait = Duration::ZERO;
    for _ in 0..MAX_MICRODESC_RETRIES {
        let current = builder.consensus();
        let missing = missing(&current.relays);
        if missing == 0 {
            return;
        }
        wait = random_retry(wait, MIN_RETRY);
        let next = now() + wait;
        if next > requests.due(builder) {
            return;
        }
        wait_until(|| next, &requests.look).await;
        if now() >= requests.due(builder) {
            return;
        }
        let mut updated = Consensus::clone(&current); // Others are using the current one
        fetch_missing(&mut updated).await;
        if self::missing(&updated.relays) < missing {
            builder.set_consensus(updated);
        }
    }
}

/// Returns how many relays have no microdescriptor.
pub(super) fn missing(relays: &[Relay]) -> usize {
    relays.iter().filter(|relay| relay.microdesc.is_none()).count()
}

/// Picks a random time to replace a consensus at, so that clients do not all ask at once. It is no
/// earlier than 3/4 of a consensus interval after the consensus stops being fresh, and no later than
/// 7/8 of the time from then until it expires (dir-spec, "Downloading network-status documents"). If
/// the clock is outside the time that the consensus is valid, it cannot be compared with those times,
/// and the result is one to two intervals from now.
pub(super) fn refresh_time(consensus: &Consensus) -> Timestamp {
    let interval = consensus.fresh_until.duration_since(consensus.valid_after);
    let up_to = |limit: SignedDuration| match Duration::try_from(limit) {
        Ok(limit) if !limit.is_zero() => rand::rng().random_range(Duration::ZERO..limit),
        _ => Duration::ZERO,
    };
    if consensus.check_time().is_err() {
        return now() + interval + up_to(interval);
    }
    let earliest = consensus.fresh_until + interval * 3 / 4;
    earliest + up_to(consensus.valid_until.duration_since(earliest) * 7 / 8)
}

/// Returns how long to wait after a failed attempt, at least `least`, given the wait before it, or 0
/// for the first failure. It is the randomized exponential back-off from dir-spec, "Retrying failed
/// downloads".
pub(super) fn random_retry(previous: Duration, least: Duration) -> Duration {
    let upper = (previous * 3).max(least + Duration::from_secs(1));
    rand::rng().random_range(least..upper).min(MAX_RETRY)
}

/// Returns how long to wait after an attempt failed with this error, given the wait before it, or 0
/// for the first failure.
fn retry_after(err: &Error, previous: Duration) -> Duration {
    if err.is::<NotConnected>() && previous < MIN_RETRY {
        return FIRST_RECONNECT.max(previous * 2);
    }
    random_retry(previous, MIN_RETRY)
}

/// Waits until the clock reaches the time that `due` returns, or is set back. Timers stand still
/// while the computer is suspended, so this checks the clock each time `look` is notified, and at
/// least once a minute.
async fn wait_until(due: impl Fn() -> Timestamp, look: &Notify) {
    let watch = ClockWatch::new();
    loop {
        let wait = due().duration_since(now());
        if wait <= SignedDuration::ZERO || watch.jump() <= -clock::JUMP {
            return;
        }
        let minute = Duration::from_secs(60);
        tokio::select! {
            () = look.notified() => {}
            () = sleep(Duration::try_from(wait).unwrap_or(minute).min(minute)) => {}
        }
    }
}

/// Waits until there is a network connection, and reports whether there is one. It gives up after
/// [`MAX_RETRY`], not counting what came before the computer was suspended.
async fn wait_for_network(routes: &RouteWatch) -> bool {
    loop {
        let watch = ClockWatch::new();
        if wait_for_change(MAX_RETRY, || routes.look().online).await {
            return true;
        }
        if watch.jump().abs() < clock::JUMP {
            return false;
        }
    }
}

#[cfg(test)]
pub(super) mod testing {
    use super::super::routes::testing::{NO_NETWORK, ONLY_IPV4};
    use super::*;

    pub(crate) const SECOND: Duration = Duration::from_secs(1);
    pub(crate) const MINUTE: Duration = Duration::from_secs(60);
    pub(crate) const HOUR: Duration = Duration::from_secs(3600);
    pub(crate) const DAY: Duration = Duration::from_secs(24 * 3600);

    /// When the clock of a test starts.
    pub(crate) fn midnight() -> Timestamp {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    /// Returns a consensus with the usual lifetimes: fresh for an hour and valid for three.
    pub(crate) fn hourly(valid_after: Timestamp) -> Consensus {
        let mut consensus = Consensus::default();
        consensus.valid_after = valid_after;
        consensus.fresh_until = valid_after + HOUR;
        consensus.valid_until = valid_after + 3 * HOUR;
        consensus
    }

    /// Returns the one that authorities serve at the moment.
    pub(crate) fn latest() -> Consensus {
        hourly(Timestamp::from_second(now().as_second() / 3600 * 3600).unwrap())
    }

    /// Returns routes for IPv4 that are there while the function returns true.
    pub(crate) fn routes(online: impl Fn() -> bool + Send + Sync + 'static) -> RouteWatch {
        RouteWatch::with_routes(move || if online() { ONLY_IPV4 } else { NO_NETWORK })
    }

    /// Returns a client with the latest consensus and these [`routes`].
    pub(crate) fn builder(online: impl Fn() -> bool + Send + Sync + 'static) -> Builder {
        let builder = Builder::new(None, routes(online));
        builder.set_consensus(latest());
        builder
    }

    /// Runs a test while the consensus is refreshed.
    pub(crate) async fn while_refreshing<T>(
        builder: &Builder,
        requests: &Requests,
        fetch: impl AsyncFn() -> Result<Arc<Consensus>>,
        test: impl Future<Output = T>,
    ) -> T {
        tokio::select! {
            never = refresh(builder, requests, fetch, async |_: &mut Consensus| {}) => match never {},
            result = test => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use tokio::time::{Instant, sleep_until, timeout};

    use super::super::clock::ClockError;
    use super::testing::*;
    use super::*;
    use crate::directory::testing::relay;
    use crate::error::bail;
    use crate::internal::clock::fake;

    /// The example in dir-spec: a consensus valid from 1:00, fresh until 2:00 and expiring at 4:00 is
    /// replaced between 2:45 and 3:50.
    #[test]
    fn time_of_refresh() {
        let mut consensus = hourly(midnight() + HOUR);
        let _clock = fake::set(consensus.fresh_until);
        let earliest = midnight() + 2 * HOUR + 45 * MINUTE;
        let latest = midnight() + 3 * HOUR + 50 * MINUTE + 38 * SECOND; // 7/8 of 75 minutes is 65:37.5
        let times: Vec<_> = (0..2000).map(|_| refresh_time(&consensus)).collect();
        let (first, last) = (*times.iter().min().unwrap(), *times.iter().max().unwrap());
        assert!(first >= earliest && last <= latest, "refresh from {first} to {last}");
        assert!(last.duration_since(first) > SignedDuration::from_hours(1), "only spread from {first} to {last}");

        // One that expires at once then leaves no choice.
        consensus.valid_until = earliest;
        assert_eq!(refresh_time(&consensus), earliest);
    }

    /// A consensus that the clock says is not valid is replaced after one to two hours, instead of at
    /// once or much too late.
    #[test]
    fn time_of_refresh_with_wrong_clock() {
        let _clock = fake::set(midnight());
        for hours in [-20, -4, 1, 20] {
            let consensus = hourly(midnight() + SignedDuration::from_hours(hours));
            for _ in 0..100 {
                let wait = refresh_time(&consensus).duration_since(midnight());
                assert!((3600..=7200).contains(&wait.as_secs()), "valid {hours} hours from now: refresh in {wait:#}");
            }
        }
    }

    /// A client left running always has a valid consensus and does not ask for one more often than
    /// needed.
    #[tokio::test(start_paused = true)]
    async fn keeps_consensus_valid() {
        const HOURS: usize = 7 * 24;
        let _clock = fake::set(midnight());
        let (builder, requests, fetches) = (builder(|| true), Requests::default(), Cell::new(0));
        let fetch = async || {
            fetches.set(fetches.get() + 1);
            Ok(latest().into())
        };
        while_refreshing(&builder, &requests, fetch, async {
            for _ in 0..HOURS * 60 {
                sleep(MINUTE).await;
                let valid_until = builder.consensus().valid_until;
                assert!(now() <= valid_until, "it is {}, and the consensus has expired at {valid_until}", now());
            }
        })
        .await;
        // Each consensus is replaced 1:45 to 2:51 after it became valid.
        assert!((HOURS / 3..=HOURS).contains(&fetches.get()), "{} in {HOURS} hours", fetches.get());
    }

    /// A refresh is not put off when a clock that was 5 hours fast is set right.
    #[tokio::test(start_paused = true)]
    async fn clock_is_set_back() {
        let _clock = fake::set(midnight());
        let (builder, requests) = (builder(|| true), Requests::default());
        let attempts = RefCell::new(Vec::new());
        let fetch = async || {
            attempts.borrow_mut().push(Instant::now());
            if attempts.borrow().len() == 1 { Err(Error::msg("unreachable")) } else { Ok(latest().into()) }
        };
        while_refreshing(&builder, &requests, fetch, async {
            sleep(HOUR).await;
            fake::jump(SignedDuration::from_hours(5)); // So that the client has to refresh at once
            while attempts.borrow().is_empty() {
                sleep(SECOND).await;
            }
            sleep(10 * SECOND).await;
            fake::jump(SignedDuration::from_hours(-5)); // The next attempt was planned for 6:01
            sleep(12 * HOUR).await;
        })
        .await;
        let attempts = attempts.into_inner();
        assert!(attempts.len() > 4, "{} attempts", attempts.len());
        for pair in attempts.windows(2) {
            let wait = pair[1] - pair[0];
            assert!(wait >= 40 * MINUTE && wait <= 3 * HOUR, "an attempt came after {wait:?}");
        }
    }

    /// A client that cannot refresh keeps its consensus until it is too old, backs off, and recovers.
    #[tokio::test(start_paused = true)]
    async fn attempts_fail() {
        for old_consensus in [false, true] {
            let _clock = fake::set(midnight());
            let (builder, requests) = (builder(|| true), Requests::default());
            let first = builder.consensus();
            let (attempts, fixed) = (RefCell::new(Vec::new()), Cell::new(false));
            let fetch = async || {
                attempts.borrow_mut().push(Instant::now());
                match (fixed.get(), old_consensus) {
                    (true, _) => Ok(latest().into()),
                    (_, true) => Ok(hourly(midnight()).into()),
                    _ => bail!("unreachable"),
                }
            };
            while_refreshing(&builder, &requests, fetch, async {
                sleep(3 * HOUR + DAY).await;
                assert!(Arc::ptr_eq(&builder.consensus(), &first), "it was replaced");
                assert!(first.is_reasonably_live(), "it has expired 24 hours ago, and that is all right");
                sleep(SECOND).await;
                assert!(!first.is_reasonably_live());
                fixed.set(true);
                sleep(MAX_RETRY).await;
                assert!(builder.consensus().check_time().is_ok(), "still no new one");
            })
            .await;

            let attempts = attempts.into_inner();
            for (i, pair) in attempts.windows(2).enumerate() {
                let wait = pair[1] - pair[0];
                assert!((MIN_RETRY..=MAX_RETRY + SECOND).contains(&wait), "attempt {} came after {wait:?}", i + 2);
            }
            // They go on for about 24 hours. Without a growing wait there would be over 1000.
            assert!((24..=200).contains(&attempts.len()), "{} attempts", attempts.len());
        }
    }

    /// A long outage does not slow down the first retry of a later one.
    #[tokio::test(start_paused = true)]
    async fn wait_starts_again_after_success() {
        let _clock = fake::set(midnight());
        let (builder, requests) = (builder(|| true), Requests::default());
        let (attempts, success) = (RefCell::new(Vec::new()), Cell::new(0));
        let fetch = async || {
            let mut attempts = attempts.borrow_mut();
            attempts.push(Instant::now());
            if success.get() == 0 && attempts[0].elapsed() > 12 * HOUR {
                success.set(attempts.len());
                return Ok(latest().into());
            }
            bail!("unreachable")
        };
        while_refreshing(&builder, &requests, fetch, sleep(DAY)).await;
        let (attempts, success) = (attempts.into_inner(), success.get());
        let wait = attempts[success + 1] - attempts[success];
        assert!(wait <= MIN_RETRY + SECOND, "the first retry of the second outage came after {wait:?}");
    }

    /// A request has a client whose consensus is too old try again, but not more than once a minute,
    /// and not while the client works or if the directories have nothing newer.
    #[tokio::test(start_paused = true)]
    async fn attempts_on_request() {
        const TOO_OLD_AFTER: Duration = Duration::from_secs(27 * 3600);
        let unreachable = || Error::msg("unreachable");
        let nothing_newer = || Error::from(ClockError::check(&hourly(midnight() - DAY)).unwrap_err());
        for (name, err, every, longest, most) in [
            ("asks all the time", &unreachable as &dyn Fn() -> Error, SECOND, MIN_RETRY + 5 * SECOND, 23 * 60),
            ("asks now and then", &unreachable, 7 * MINUTE, 7 * MINUTE + 5 * SECOND, 2 * 23 * 60 / 7),
            ("nothing newer", &nothing_newer, SECOND, MAX_RETRY + SECOND, 200),
        ] {
            let _clock = fake::set(midnight());
            let (builder, requests, start) = (builder(|| true), Requests::default(), Instant::now());
            requests.started.set(()).unwrap();
            let attempts = RefCell::new(Vec::new());
            let fetch = async || {
                attempts.borrow_mut().push(start.elapsed());
                Err(err())
            };
            while_refreshing(&builder, &requests, fetch, async {
                while start.elapsed() < 50 * HOUR {
                    requests.wait().await.unwrap();
                    sleep(every).await;
                }
            })
            .await;

            let (mut early, mut late) = (0, 0);
            for pair in attempts.into_inner().windows(2) {
                let wait = pair[1] - pair[0];
                assert!(wait >= MIN_RETRY, "{name}: two attempts within {wait:?}");
                if pair[0] <= TOO_OLD_AFTER {
                    early += 1;
                } else {
                    late += 1;
                    assert!(wait <= longest, "{name}: no attempt for {wait:?}");
                }
            }
            // Without requests there are about 4 in an hour.
            assert!(early <= 200 && late <= most, "{name}: {early} attempts in 27 hours, {late} in the next 23");
        }
    }

    /// Asks for circuits every 5 seconds for the given time, as the circuit pool does while
    /// applications wait for one. Returns after how long the consensus is good enough for them.
    async fn ask_for_circuits(builder: &Builder, limit: Duration) -> Option<Duration> {
        let start = Instant::now();
        while start.elapsed() < limit {
            if builder.consensus().is_reasonably_live() {
                return Some(start.elapsed());
            }
            sleep(5 * SECOND).await;
        }
        None
    }

    /// A client that had no network connection until its consensus was too old to build circuits can
    /// do so soon after it is back.
    #[tokio::test(start_paused = true)]
    async fn after_an_outage() {
        for i in 0..10 {
            // Of different lengths, as an attempt could come right after one by chance.
            let outage = 30 * HOUR + i * 197 * SECOND;
            let _clock = fake::set(midnight());
            let up = Instant::now() + outage;
            let (builder, requests) = (builder(move || Instant::now() >= up), Requests::default());
            let attempts = Cell::new(0);
            let fetch = async || {
                attempts.set(attempts.get() + 1);
                if Instant::now() < up { Err(Error::msg("no route")) } else { Ok(latest().into()) }
            };
            while_refreshing(&builder, &requests, fetch, async {
                sleep(28 * HOUR).await;
                let took = ask_for_circuits(&builder, up - Instant::now() - 5 * SECOND).await;
                assert_eq!(took, None, "the consensus is not too old, so this tests nothing");
                sleep_until(up).await;
                let (made, limit) = (attempts.take(), outage.as_secs() / MAX_RETRY.as_secs());
                assert!(made <= limit, "{made} attempts without a network, want at most {limit}");
                let took = ask_for_circuits(&builder, MAX_RETRY).await.expect("no circuits after the outage");
                assert!(took <= MIN_RETRY + 15 * SECOND, "after an outage of {outage:?}, circuits after {took:?}");
                assert_eq!(attempts.get(), 1);
            })
            .await;
        }
    }

    /// A network connection that comes and goes does not make a client ask directories more often,
    /// even if applications keep asking for circuits. Here the directories never have a newer
    /// consensus.
    #[tokio::test(start_paused = true)]
    async fn unsteady_network() {
        for period in [10 * SECOND, MINUTE, 10 * MINUTE] {
            let _clock = fake::set(midnight());
            let start = Instant::now();
            let online = move || (start.elapsed().as_secs() / period.as_secs()).is_multiple_of(2);
            let (builder, requests) = (builder(online), Requests::default());
            let (last, reached) = (Cell::new(None::<Instant>), Cell::new(0));
            let fetch = async || {
                if online() {
                    let wait = last.replace(Some(Instant::now())).map(|last| last.elapsed());
                    assert!(wait.is_none_or(|wait| wait >= MIN_RETRY), "{period:?}: two attempts within {wait:?}");
                    reached.set(reached.get() + 1);
                }
                sleep(period).await; // So that the connection has changed when the attempt fails
                bail!("no newer consensus")
            };
            while_refreshing(&builder, &requests, fetch, async {
                sleep(28 * HOUR).await;
                ask_for_circuits(&builder, 5 * DAY).await;
            })
            .await;
            // With a steady connection there are 400 to 560. Without a growing wait there would be
            // thousands.
            assert!((100..=700).contains(&reached.get()), "{period:?}: {} attempts", reached.get());
        }
    }

    /// The client goes on asking for missing microdescriptors, but not forever, and it does not change
    /// the consensus that others are using.
    #[tokio::test(start_paused = true)]
    async fn asks_for_missing_microdescriptors() {
        for (name, lacks, sends, due, attempts, left) in [
            ("nothing missing", 0, &[][..], DAY, 0, 0),
            ("all at once", 5, &[5], DAY, 1, 0),
            ("in parts", 5, &[2, 0, 3], DAY, 3, 0),
            ("some that nobody has", 5, &[2], DAY, MAX_MICRODESC_RETRIES, 3),
            ("consensus due for replacement", 5, &[5], 30 * SECOND, 0, 5),
        ] {
            let _clock = fake::set(midnight());
            let (builder, requests) = (builder(|| true), Requests::default());
            let mut consensus = latest();
            consensus.relays = (0..5).map(|n| relay(n, "")).collect();
            let known = consensus.relays[0].microdesc.clone();
            consensus.relays.iter_mut().take(lacks).for_each(|relay| relay.microdesc = None);
            builder.set_consensus(consensus);
            let original = builder.consensus();
            requests.plan_at(now() + due);
            let (last, made) = (Cell::new(Instant::now()), Cell::new(0));
            complete(&builder, &requests, &async |consensus: &mut Consensus| {
                let wait = last.replace(Instant::now()).elapsed();
                assert!((MIN_RETRY..=MAX_RETRY).contains(&wait), "{name}: an attempt came after {wait:?}");
                let sent = sends.get(made.replace(made.get() + 1)).copied().unwrap_or(0);
                let lacking = consensus.relays.iter_mut().filter(|relay| relay.microdesc.is_none());
                lacking.take(sent).for_each(|relay| relay.microdesc = known.clone());
            })
            .await;
            assert_eq!((made.get(), missing(&builder.consensus().relays)), (attempts, left), "{name}");
            assert_eq!(missing(&original.relays), lacks, "{name}: changed the consensus that was in use");
        }
    }

    /// Missing microdescriptors are asked for again both at the start and after each refresh.
    #[tokio::test(start_paused = true)]
    async fn asks_for_them_after_each_refresh() {
        let _clock = fake::set(midnight());
        let incomplete = || {
            let mut consensus = latest();
            consensus.relays = vec![crate::directory::Relay { microdesc: None, ..relay(1, "") }];
            consensus
        };
        let (builder, requests) = (builder(|| true), Requests::default());
        builder.set_consensus(incomplete());
        let (refreshes, completed, enough) = (Cell::new(0), Cell::new(0), Notify::new());
        let refreshing = refresh(
            &builder,
            &requests,
            async || {
                refreshes.set(refreshes.get() + 1);
                Ok(incomplete().into())
            },
            async |consensus: &mut Consensus| {
                consensus.relays[0].microdesc = relay(1, "").microdesc;
                completed.set(completed.get() + 1);
                if completed.get() == 9 {
                    enough.notify_one();
                }
            },
        );
        tokio::select! {
            never = refreshing => match never {},
            result = timeout(7 * DAY, enough.notified()) => assert!(result.is_ok()),
        }
        assert_eq!((refreshes.get(), completed.get()), (8, 9));
    }
}
