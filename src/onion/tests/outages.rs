//! What the client does while it cannot reach its guard, or must not build many circuits.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use jiff::ToSpan;

use super::*;

/// Has all builds fail until then, and returns how many there are.
fn offline_until(test: &Test, end: Instant) -> Arc<AtomicUsize> {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    test.network.builds(move |_| {
        if Instant::now() >= end {
            return WORKS;
        }
        count.fetch_add(1, Ordering::Relaxed);
        offline()
    });
    attempts
}

/// Connections wait until the network is back. They do not take that for the fault of an HSDir or an introduction
/// point, and only one at a time tries.
#[tokio::test(start_paused = true)]
async fn network_comes_back() {
    const COUNT: usize = 5;
    for outage in [5, 100] {
        for is_known in [false, true] {
            let test = Test::new(1).await; // There is no other introduction point to turn to
            if is_known {
                for token in 0..COUNT {
                    test.visit(&token.to_string()).await;
                }
                test.network.destroy_circuits().await;
            }
            let ((_, before), start) = (test.network.visits(), Instant::now());
            let attempts = offline_until(&test, start + outage * SECOND);
            let streams: JoinSet<_> = (0..COUNT).map(|token| test.connect(&token.to_string())).collect();
            streams.join_all().await.into_iter().for_each(|stream| drop(stream.unwrap()));
            let took = start.elapsed();
            assert!(took <= (outage + 5) * SECOND, "connected after {took:?}, although {outage} s would do");
            // All can begin before the first one fails.
            let attempts = attempts.load(Ordering::Relaxed);
            assert!(attempts <= 3 * COUNT + outage as usize + 2, "{attempts} attempts in {outage} s");
            assert_eq!(test.network.visits().1 - before, if is_known { 0 } else { COUNT });
            test.end().await;
        }
    }
}

/// The error says what the client was waiting for, and the next connection does not have to wait any more.
#[tokio::test(start_paused = true)]
async fn network_comes_back_too_late() {
    let test = Test::new(3).await;
    offline_until(&test, Instant::now() + 110 * SECOND + SECOND / 2);
    let (err, took) = test.fail("").await;
    let text = "gave up after 110s: cannot enter the Tor network: no network";
    assert_eq!((err.to_string().as_str(), took), (text, 110 * SECOND));
    sleep(SECOND).await;
    assert_eq!(test.visit("").await, Duration::ZERO);
    test.end().await;
}

/// Those who join an attempt that began before them still have all of their own time. If it fails for another reason
/// than the time, they get the error too.
#[tokio::test(start_paused = true)]
async fn joining_an_attempt() {
    const JOINED: [u64; 4] = [0, 60, 100, 109];
    for outage in [115, 3600] {
        let test = Test::new(3).await;
        let start = Instant::now();
        offline_until(&test, start + Duration::from_secs(outage));
        // All of them have to notice that the first circuit is dead.
        test.network.react(|ask, n| if ask == Ask::Stream && n < JOINED.len() { SILENCE } else { USUAL });
        let mut callers = JoinSet::new();
        for joined in JOINED {
            let connect = test.connect("");
            callers.spawn(async move {
                sleep(Duration::from_secs(joined)).await;
                (connect.await.is_ok(), joined, start.elapsed().as_secs())
            });
        }
        for (is_connected, joined, ended) in callers.join_all().await {
            if joined + 110 < outage {
                assert_eq!((is_connected, ended), (false, joined + 110));
            } else {
                assert!(is_connected && ended <= outage + 30 + 5, "from {joined} to {ended}: {is_connected}");
            }
        }
        test.end().await;
    }

    let test = Test::new(3).await;
    let slow = || (5 * SECOND, PADDING, Vec::new());
    test.network.react(move |_, _| Reaction::Only([vec![slow()], not_found()].concat()));
    let callers: JoinSet<_> = (0..3)
        .map(|joined| {
            let connect = test.connect("");
            async move {
                sleep(joined * SECOND).await;
                connect.await.unwrap_err()
            }
        })
        .collect();
    callers.join_all().await;
    assert_eq!(test.network.visits(), (0, 6));
    test.end().await;
}

/// After a long time offline, the client needs a new consensus. The service can have other keys in that.
#[tokio::test(start_paused = true)]
async fn consensus_is_old() {
    let test = Test::new(3).await;
    offline_until(&test, Instant::now() + 30 * SECOND);
    let renew = async {
        sleep(30 * SECOND).await;
        Arc::make_mut(&mut test.network.state().consensus).valid_after += 48.hours();
    };
    let (took, ()) = tokio::join!(test.visit(""), renew);
    assert!(took <= 31 * SECOND, "{took:?}");
    assert_eq!(test.network.visits(), (1, 6 + 1)); // The old HSDirs do not have the descriptor
    test.end().await;

    // It can also take too long until there is one. Later connections do not wait with that one.
    let test = Test::new(3).await;
    test.network.state().consensus_at = Instant::now() + 220 * SECOND;
    let (err, took) = test.fail("").await;
    assert_eq!((err.to_string().as_str(), took), ("gave up after 110s", 110 * SECOND));
    test.network.state().consensus_at = Instant::now();
    assert_eq!(test.visit("").await, Duration::ZERO);
    test.end().await;
}

/// Connections that wait for their services do not keep others from being made.
#[tokio::test(start_paused = true)]
async fn services_that_do_not_come() {
    let test = Test::new(3).await;
    let works = Arc::new(AtomicBool::new(false));
    let come = works.clone();
    test.network.react(move |ask, _| match ask {
        Ask::Visit if !come.load(Ordering::Relaxed) => SILENCE,
        _ => USUAL,
    });
    let callers: JoinSet<_> = (0..40).map(|token| test.connect(&token.to_string())).collect();
    sleep(SECOND).await;
    assert_eq!(test.network.visits(), (40, 40));
    works.store(true, Ordering::Relaxed);
    assert_eq!(test.visit("other").await, Duration::ZERO);
    drop(callers);
    test.end().await;
}

/// The guard can count two connections of the client, and then it limits how fast that creates circuits.
#[tokio::test(start_paused = true)]
async fn limits_of_the_guard() {
    let test = Test::new(3).await;
    test.network.state().is_limited = true;
    let start = Instant::now();
    let streams: JoinSet<_> = (0..16).map(|token| test.connect(&token.to_string())).collect();
    streams.join_all().await.into_iter().for_each(|stream| drop(stream.unwrap()));
    // 40 of the 48 circuits are built at once, and then one each half a second.
    assert_eq!(start.elapsed(), 4 * SECOND);
    test.end().await;
}
