use std::cell::Cell;
use std::collections::HashSet;
use std::fs;
use std::rc::Rc;
use std::sync::Arc;

use tokio::time::sleep;

use super::testing::*;
use super::*;
use crate::internal::clock::fake;

const NEVER: fn(&Client, usize) -> bool = |_, _| false;
const ALWAYS: fn(&Client, usize) -> bool = |_, _| true;

#[tokio::test(start_paused = true)]
async fn keep_first_guard() {
    let mut client = Client::with_dir(60);
    for _ in 0..100 {
        assert_eq!(client.connect().await, Ok(0));
        sleep(MINUTE).await;
    }
    client.consensus.relays.reverse();
    client.restart();
    assert_eq!(client.connect().await, Ok(0));
    assert_eq!(client.sample(), (0..MIN_SAMPLE).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn use_next_while_first_fails() {
    let mut client = Client::with_dir(60);
    assert_eq!(client.connect().await, Ok(0));
    client.works = Box::new(|_, guard| guard != 0);
    let start = Instant::now();
    while start.elapsed() < DAY {
        let result = client.connect().await;
        if result != Ok(1) {
            assert_eq!((result, client.connect().await), (Err(Some(0)), Ok(1)));
        }
        sleep(MINUTE).await;
    }
    // The delays are random and grow from 30 seconds to at most 6 hours. In a simulation of
    // 200,000 days there were between 10 and 158 attempts.
    let attempts = client.tried.iter().filter(|guard| **guard == 0).count();
    assert!((4..400).contains(&attempts), "the client tried the first guard {attempts} times");
    let file = fs::read_to_string(client.file("guards.json")).unwrap();
    assert!(!file.contains("leave_alone"), "this is only saved for bridges");

    client.works = Box::new(ALWAYS);
    sleep(6 * HOUR).await;
    assert_eq!(client.connect().await, Ok(0));
}

/// The client waits up to three times as long as the last time, within limits.
#[test]
fn delays() {
    for (known, least, most) in [(true, 30 * SECOND, 6 * HOUR), (false, 10 * MINUTE, 36 * HOUR)] {
        assert_eq!(next_delay(Duration::ZERO, known), least);
        for (waited, longest) in [(least, 3 * least), (most / 2, most), (30 * DAY, most)] {
            let delays: Vec<_> = (0..1000).map(|_| next_delay(waited, known)).collect();
            assert!(delays.iter().all(|delay| (least..=longest).contains(delay)), "after {waited:?}");
            assert!(delays.iter().any(|delay| *delay > longest * 9 / 10), "after {waited:?}");
        }
    }
}

/// A client can make circuits so rarely that there is never a recent one to show that the network
/// is up. The pool of an idle client replaces its circuits every ten minutes.
#[tokio::test(start_paused = true)]
async fn return_with_few_circuits() {
    for pause in [MINUTE, 11 * MINUTE, DAY] {
        let mut client = Client::new(60);
        assert_eq!(client.connect().await, Ok(0));
        sleep(pause).await;
        client.works = Box::new(|_, guard| guard != 0);
        assert_eq!(client.connect().await, Err(Some(0)));
        assert_eq!(client.connect().await, Ok(1));
        client.works = Box::new(ALWAYS);
        sleep(pause).await;
        assert_eq!(client.connect().await, Ok(0));
    }
}

/// The first guard is gone for good, and the client makes a circuit now and then. It must not wait
/// for that guard each time.
#[tokio::test(start_paused = true)]
async fn dead_guard_does_not_delay_few_circuits() {
    let (mut failed, mut circuits) = (0, 0);
    for _ in 0..30 {
        let mut client = Client::new(30);
        assert_eq!(client.connect().await, Ok(0));
        client.works = Box::new(|_, guard| guard != 0);
        for _ in 0..38 {
            while client.connect().await != Ok(1) {
                failed += 1;
            }
            circuits += 1;
            sleep(75 * MINUTE).await;
        }
        assert_eq!(client.contacted(), [0, 1]);
    }
    assert!(failed <= circuits / 2, "the client tried the dead guard {failed} times for {circuits} circuits");
}

/// There is a guard that worked once, but that the client cannot turn to in an outage. That it has
/// not failed since does not show that the network is up, so the failures of the others must not
/// add up.
#[tokio::test(start_paused = true)]
async fn outage_after_other_worked() {
    for unlisted in [true, false] {
        for shift in 0..3 {
            let mut client = Client::new(50);
            assert_eq!(client.connect().await, Ok(0));
            if unlisted {
                client.works = Box::new(|_, guard| guard == 1);
                assert_eq!(client.keep_connecting(MINUTE).await, Some(1));
                client.relay(1).flags.guard = false;
            } else {
                // A new guard works first, but the client then does not need it.
                client.works = Box::new(|_, guard| guard >= PRIMARY_GUARDS);
                client.wait_for(Err(Some(PRIMARY_GUARDS))).await;
            }
            client.works = Box::new(ALWAYS);
            client.keep_connecting(MINUTE).await;
            assert_eq!(client.connect().await, Ok(0));
            sleep(20 * MINUTE).await;

            client.works = Box::new(NEVER);
            client.keep_connecting(2 * HOUR + shift * 1300 * SECOND / 1000).await;
            client.works = Box::new(|_, guard| guard == 2); // The first one to be back
            assert_eq!(client.keep_connecting(MINUTE).await, Some(2), "the other one is unlisted: {unlisted}");
            client.works = Box::new(ALWAYS);
            assert_eq!(client.connect().await, Ok(0), "the other one is unlisted: {unlisted}");
        }
    }
}

/// An attacker makes connections fail until the client reaches a guard of theirs. They may let each
/// guard work for one circuit first, so that the client counts it as used.
#[tokio::test(start_paused = true)]
async fn resist_walk() {
    for works_once in [false, true] {
        let mut client = Client::new(60);
        client.works = Box::new(move |client, guard| works_once && !client.used.contains(&guard));
        let start = Instant::now();
        for (time, most) in [(29 * SECOND, 3), (MINUTE, 4), (HOUR, 9), (DAY, 14), (30 * DAY, MIN_SAMPLE)] {
            while start.elapsed() < time {
                client.keep_connecting(time - start.elapsed()).await;
            }
            let contacted = client.contacted().len();
            assert!(contacted <= most, "{contacted} guards within {time:?}; they work once: {works_once}");
        }
        assert_eq!(client.sample().len(), MIN_SAMPLE, "failures must not add guards");
        assert!(!works_once || client.used.len() >= PRIMARY_GUARDS);
    }
}

/// The client is soon back on its first guard, whenever the network returns, and uses no new one.
#[tokio::test(start_paused = true)]
async fn after_outage() {
    for outage in [SECOND, 20 * SECOND, 31 * SECOND, 5 * MINUTE, 2 * HOUR, 3 * DAY] {
        for shift in 0..3 {
            let mut client = Client::new(30);
            assert_eq!(client.connect().await, Ok(0));
            sleep(20 * MINUTE).await;
            client.works = Box::new(NEVER);
            assert_eq!(client.keep_connecting(outage + shift * 2300 * SECOND / 1000).await, None);

            client.works = Box::new(ALWAYS);
            let back = Instant::now();
            let guard = client.keep_connecting(MINUTE).await.unwrap();
            assert!(guard < PRIMARY_GUARDS, "a new guard after {outage:?}");
            assert!(back.elapsed() <= OUTAGE_RETRY + SECOND, "{:?} without a circuit after {outage:?}", back.elapsed());
            client.keep_connecting(SECOND).await;
            sleep(SECOND).await;
            assert_eq!(client.connect().await, Ok(0));
        }
    }
}

/// Guards are left alone for longer than bridges, although none works.
#[tokio::test(start_paused = true)]
async fn are_not_tried_again_at_once() {
    let mut client = Client::new(50);
    client.works = Box::new(NEVER);
    for guard in 0..PRIMARY_GUARDS {
        assert_eq!(client.connect().await, Err(Some(guard)));
    }
    sleep(OUTAGE_RETRY - SECOND).await;
    assert_eq!(client.connect().await, Err(None));
    sleep(SECOND).await;
    assert_eq!(client.connect().await, Err(Some(0)));
}

/// A guard failed in an outage, and again much later. The first failure says nothing about it, so
/// it is not left alone for long.
#[tokio::test(start_paused = true)]
async fn failure_long_after_outage() {
    for _ in 0..5 {
        let mut client = Client::new(60);
        assert_eq!(client.connect().await, Ok(0));
        client.works = Box::new(NEVER);
        client.keep_connecting(MINUTE).await;
        client.wait_for(Err(Some(0))).await;
        sleep(8 * HOUR).await;
        client.works = Box::new(|_, guard| guard == 1);
        assert_eq!(client.keep_connecting(MINUTE).await, Some(1));
        assert_eq!(client.connect().await, Err(Some(0)));
        assert_eq!(client.connect().await, Ok(1));

        client.works = Box::new(ALWAYS);
        sleep(90 * SECOND).await;
        assert_eq!(client.connect().await, Ok(0));
    }
}

/// A client whose first guards are all gone gets a new one, but not before it has made sure that
/// they really are.
#[tokio::test(start_paused = true)]
async fn replace_dead_guards() {
    for (outage, timeout, least, most) in [
        (Duration::ZERO, Duration::ZERO, NEW_GUARD_DELAY, 2 * NEW_GUARD_DELAY),
        (Duration::ZERO, 30 * SECOND, 90 * SECOND + NEW_GUARD_DELAY, 4 * MINUTE),
        (3 * DAY, Duration::ZERO, Duration::ZERO, 11 * MINUTE),
    ] {
        let mut client = Client::with_dir(60);
        assert_eq!(client.connect().await, Ok(0));
        sleep(20 * MINUTE).await;
        client.works = Box::new(NEVER);
        client.keep_connecting(outage).await;

        client.timeout = timeout;
        client.works = Box::new(|_, guard| guard >= PRIMARY_GUARDS);
        let start = Instant::now();
        let new = client.keep_connecting(15 * MINUTE).await.unwrap();
        let took = start.elapsed();
        assert!((least..=most).contains(&took), "{took:?} after an outage of {outage:?}");
        assert_eq!(client.sample()[..3], [0, new, 1], "a used guard comes ahead of those that are not");
        for old in 0..PRIMARY_GUARDS {
            assert!(client.failure(old).unwrap().own, "the client did not try guard {old} again");
        }
        client.restart();
        for _ in 0..5 {
            assert_eq!(client.keep_connecting(5 * MINUTE).await, Some(new));
        }
    }
}

/// Several circuits go over a new guard when an outage ends. None of them may be used, or the
/// client would have one more guard after each outage.
#[tokio::test(start_paused = true)]
async fn refuse_every_circuit_over_new_guard() {
    let mut client = Client::new(60);
    client.works = Box::new(|_, guard| guard >= PRIMARY_GUARDS);
    client.wait_for(Err(Some(PRIMARY_GUARDS))).await;
    assert!(!client.guards.succeeded(&client.hop(PRIMARY_GUARDS)), "the others have not been tried again yet");
    client.works = Box::new(ALWAYS);
    assert_eq!(client.connect().await, Ok(0));
    assert!(client.with(PRIMARY_GUARDS, |guard| guard.used_on.is_none()));
}

#[tokio::test(start_paused = true)]
async fn expire() {
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    let start = Instant::now();
    while client.sample()[0] == 0 {
        sleep(DAY / 2).await;
        let _ = client.connect().await;
    }
    let days = start.elapsed().as_secs() / DAY.as_secs();
    assert!((47..=60).contains(&days), "the client replaced its guard after {days} days");
    assert_eq!(client.used.last(), Some(&1), "the second guard takes over");

    while start.elapsed() < 121 * DAY {
        sleep(DAY / 2).await;
        let _ = client.connect().await;
    }
    let sample = &client.guards.state.lock().unwrap().sample;
    let oldest = sample.iter().filter(|guard| guard.used_on.is_none()).map(|guard| guard.sampled_on).min().unwrap();
    assert!(clock::now().duration_since(oldest) <= SAMPLED_LIFETIME, "an unused guard is too old");
    assert_eq!(sample.len(), MIN_SAMPLE);
}

#[tokio::test(start_paused = true)]
async fn unlisted() {
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    client.relay(0).flags.running = false;
    assert_eq!(client.connect().await, Ok(1));
    sleep(15 * DAY).await;
    assert_eq!(client.connect().await, Ok(1));
    client.relay(0).flags.running = true;
    assert_eq!(client.connect().await, Ok(0));

    client.relay(0).flags.running = false;
    assert_eq!(client.connect().await, Ok(1));
    sleep(21 * DAY).await;
    // With a wrong clock, the consensus looks expired, or not yet valid.
    let mut other = client.consensus.clone();
    client.guards.select(&other).ok().unwrap();
    let now = clock::now();
    (other.valid_after, other.valid_until) = (now + SignedDuration::from_secs(1), now + SignedDuration::from_hours(3));
    client.guards.select(&other).ok().unwrap();
    assert!(client.sample().contains(&0), "the client dropped a guard although the consensus is not valid");
    sleep(SECOND).await;
    client.guards.select(&other).ok().unwrap();
    assert!(!client.sample().contains(&0), "the client kept a guard that was not listed for 21 days");
}

/// The date since when a guard is not listed is a random one, but stays the same.
#[tokio::test(start_paused = true)]
async fn ignore_older_consensus() {
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    let old = client.consensus.clone();
    sleep(HOUR).await;
    client.relay(0).flags.guard = false;
    assert_eq!(client.connect().await, Ok(1));
    let unlisted_since = |client: &Client| client.with(0, |guard| guard.unlisted_since);
    let since = unlisted_since(&client).unwrap();
    assert!((SignedDuration::ZERO..=UNLISTED_LIMIT / 5).contains(&clock::now().duration_since(since)));

    // A circuit was begun just before the consensus was replaced.
    let hop = client.guards.select(&old).ok().unwrap();
    assert_eq!(hop.addr, client.hop(1).addr);
    assert_eq!(client.connect().await, Ok(1));
    assert_eq!(unlisted_since(&client), Some(since));
}

/// What a new consensus says about a guard counts at once, also if it was failing.
#[tokio::test(start_paused = true)]
async fn follow_new_consensus() {
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    let changes: [fn(&mut Relay); 4] = [
        |relay| relay.ipv4.set_ip([172, 16, 0, 1].into()),
        |relay| relay.ipv4.set_port(9002),
        |relay| Arc::make_mut(relay.microdesc.as_mut().unwrap()).ntor_key[0] ^= 1,
        |relay| Arc::make_mut(relay.microdesc.as_mut().unwrap()).ed25519_id = Some([1; 32]),
    ];
    for (i, change) in changes.iter().enumerate() {
        client.fail_for_long(DAY).await;
        change(client.relay(0));
        assert_eq!(client.connect().await, Ok(0), "change {i}");
        let (hop, relay) = (client.hop(0), client.relay(0));
        assert_eq!((hop.addr, hop.relay.microdesc), (relay.ipv4.into(), relay.microdesc.clone()), "change {i}");
    }

    // The guard leaves the consensus while it is down, and then comes back.
    client.fail_for_long(DAY).await;
    client.relay(0).flags.running = false;
    assert_eq!(client.connect().await, Ok(1));
    client.relay(0).flags.running = true;
    assert_eq!(client.connect().await, Ok(0));

    // Other changes say nothing about whether it works.
    client.fail_for_long(DAY).await;
    client.relay(0).bandwidth += 1;
    assert_eq!(client.connect().await, Ok(1));
    assert_eq!(client.contacted(), [0, 1]);
}

/// Circuits that were begun at the same time wait for the same connection, so its failure must not
/// count for each of them.
#[tokio::test(start_paused = true)]
async fn count_one_failure() {
    for took in [10 * SECOND, Duration::ZERO] {
        let mut client = Client::new(60);
        assert_eq!(client.connect().await, Ok(0));
        let (first, second) = (client.hop(0), client.hop(1));
        assert!(client.guards.succeeded(&second)); // The network is up, so failures add up
        let began = Instant::now();
        sleep(took).await;
        client.guards.failed(&first, began);
        let failure = |client: &Client| client.failure(0).map(|failure| (failure.at, failure.delay));
        let counted = failure(&client);
        sleep(took).await;
        for _ in 0..20 {
            client.guards.failed(&first, began);
        }
        assert_eq!(failure(&client), counted);
        sleep(SECOND).await;
        client.guards.failed(&first, Instant::now());
        assert_eq!(client.failure(0).unwrap().at, Instant::now(), "this was a new attempt");
    }
}

#[tokio::test(start_paused = true)]
async fn sample_size() {
    // With 200 guards, 180 are left when the first sample is gone, and 20% of that is 36.
    for (guards, first, most) in [(1, 1, 1), (10, 10, 10), (200, 20, 36), (400, 20, MAX_SAMPLE)] {
        let mut client = Client::new(guards);
        assert_eq!(client.sample().len(), first);
        // Guards that disappear are replaced, up to the limit.
        for _ in 0..4 {
            for guard in client.sample() {
                client.relay(guard).flags.guard = false;
            }
            let _ = client.connect().await;
        }
        assert_eq!(client.sample().len(), most, "{guards} guards");
    }
}

/// Of these relays, the client only samples the one that suits. The others have much more
/// bandwidth.
#[tokio::test(start_paused = true)]
async fn sample_only_guards() {
    let mut client = Client::new(9);
    let changes: [fn(&mut Relay); 8] = [
        |relay| relay.flags.guard = false,
        |relay| relay.flags.fast = false,
        |relay| relay.flags.stable = false,
        |relay| relay.flags.running = false,
        |relay| relay.flags.valid = false,
        |relay| relay.flags.v2_dir = false,
        |relay| relay.flags.no_ed_consensus = true,
        |relay| Arc::make_mut(relay.microdesc.as_mut().unwrap()).ed25519_id = None,
    ];
    for (i, change) in changes.iter().enumerate() {
        change(client.relay(i));
        client.relay(i).bandwidth = 1 << 40;
    }
    assert_eq!(client.connect().await, Ok(8), "those that no longer suit are not used");
    client.guards = Guards::new(None);
    assert_eq!(client.connect().await, Ok(8));
    assert_eq!(client.sample(), [8]);
}

/// A directory cannot choose the guards by leaving out the microdescriptors of the others.
#[tokio::test(start_paused = true)]
async fn missing_microdescriptors() {
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    let microdescs: Vec<_> = (0..3).map(|guard| client.relay(guard).microdesc.take()).collect();
    assert_eq!(client.keep_connecting(HOUR).await, None);
    client.relay(2).microdesc = microdescs[2].clone();
    client.works = Box::new(|_, guard| guard != 2);
    assert_eq!(client.keep_connecting(HOUR).await, None);
    assert_eq!(client.contacted(), [0, 2], "the client turned to new guards");
    client.relay(1).microdesc = microdescs[1].clone();
    assert_eq!(client.connect().await, Ok(1));
    client.relay(0).microdesc = microdescs[0].clone();
    assert_eq!(client.connect().await, Ok(0));

    // This one is known to have no identity to check.
    Arc::make_mut(client.relay(0).microdesc.as_mut().unwrap()).ed25519_id = None;
    assert_eq!(client.connect().await, Ok(1));

    // It does not matter that one is missing that the client does not know.
    client.relay(4).microdesc = None;
    client.works = Box::new(|_, guard| guard > 4);
    assert_eq!(client.keep_connecting(HOUR).await, Some(5));
}

/// A file that cannot be written is reported at once and then once a minute, not for each circuit,
/// and the client goes on trying to write it.
#[tokio::test(start_paused = true)]
async fn save_failures() {
    let log = Log::new();
    let mut client = Client::with_dir(60);
    let path = client.file("guards.json");
    // A directory in place of the file cannot be replaced with a file.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    for _ in 0..10 * 60 {
        assert_eq!(client.connect().await, Ok(0));
        sleep(SECOND).await;
    }
    assert_eq!(log.count("cannot save entry guards"), 10);
    fs::remove_dir(&path).unwrap();
    assert_eq!(client.connect().await, Ok(0));
    client.restart();
    assert_eq!(client.connect().await, Ok(0));
    assert!(client.with(0, |guard| guard.used_on.is_some()));
}

#[tokio::test(start_paused = true)]
async fn file_is_private() {
    let client = Client::with_dir(30);
    let dir = client.file("a/b");
    let guards = Guards::new(Some(dir.clone()));
    assert!(guards.select(&Consensus::default()).is_err());
    assert!(!dir.exists(), "there is nothing to save");
    sleep(SECOND / 3).await;
    guards.select(&client.consensus).ok().unwrap();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert!(!fs::read_to_string(dir.join("guards.json")).unwrap().contains('.'), "it has the time of the start");
    #[cfg(unix)]
    for (path, mode) in [("a", 0o700), ("a/b", 0o700), ("a/b/guards.json", 0o600)] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(client.file(path)).unwrap().permissions().mode() & 0o777, mode, "{path}");
    }
}

#[tokio::test(start_paused = true)]
async fn damaged_file() {
    let mut client = Client::with_dir(60);
    assert_eq!(client.connect().await, Ok(0));
    let path = client.file("guards.json");
    let good = fs::read_to_string(&path).unwrap();
    let entry = |id: u8| format!(r#"{{"identity":"{id:040x}","sampled_on":"2026-06-01T00:00:00Z"}}"#);
    let file = |entries: &[String]| format!(r#"{{"version":1,"guards":[{}]}}"#, entries.join(","));
    let many = |n: u8| (0..n).map(entry).collect::<Vec<_>>();
    for (damaged, content) in [
        (true, String::new()),
        (true, good[..good.len() / 2].to_string()),
        (true, good.replace(r#""version": 1"#, r#""version": 9"#)),
        (true, file(&["null".into()])),
        (true, file(&[entry(1), entry(1)])),
        (true, file(&[r#"{"identity":"xyz"}"#.into()])),
        (true, file(&[entry(1).replacen("00", "", 1)])),
        (true, file(&many(61))),
        (false, file(&many(60))),
        (false, file(&[entry(1).replace("}", r#","new":{}}"#)])),
    ] {
        fs::write(&path, &content).unwrap();
        client.restart();
        let has_old = client.guards.state.lock().unwrap().sample.iter().any(|guard| guard.identity[..19] == [0; 19]);
        assert_eq!(has_old, !damaged, "{content}");
        if damaged {
            let guard = client.connect().await.unwrap();
            assert_eq!(client.sample().len(), MIN_SAMPLE, "{content}");
            client.restart();
            assert_eq!(client.connect().await, Ok(guard), "the file is of use again");
        }
    }

    // If it cannot be read, it may still be good and must be left alone.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    client.restart();
    assert!(client.connect().await.is_ok());
    fs::remove_dir(&path).unwrap();
    client.connect().await.unwrap();
    assert!(!path.exists());
}

/// A guard cannot outlive its time because the clock was wrong when its dates were set.
#[tokio::test(start_paused = true)]
async fn clock_was_ahead() {
    let mut client = Client::new(60);
    client.relay(1).flags.guard = false;
    assert_eq!(client.connect().await, Ok(0));
    let (start, now) = (Instant::now(), clock::now());
    let ahead = now + SignedDuration::from_hours(1000 * 24);
    client.with(0, |guard| guard.used_on = Some(ahead));
    client.with(1, |guard| guard.unlisted_since = Some(ahead));
    client.with(9, |guard| guard.sampled_on = ahead);
    client.select();
    for (guard, days) in [(1, 20), (0, 60), (9, 120)] {
        let id = client.with(guard, |guard| guard.identity);
        for (days, is_there) in [(days, true), (days + 1, false)] {
            sleep(days * DAY - start.elapsed()).await;
            client.select();
            let sample = &client.guards.state.lock().unwrap().sample;
            // One that was dropped can have been drawn again.
            let is_old = |guard: &Guard| guard.identity == id && guard.sampled_on <= now;
            assert_eq!(sample.iter().any(is_old), is_there, "guard {guard} after {days} days");
        }
    }
}

/// tor-go has written the files here. Each client can take over those of the other.
#[tokio::test(start_paused = true)]
async fn format_of_tor_go() {
    let mut client = Client::with_dir(30);
    let texts = [include_str!("../../../testdata/bridges.json"), include_str!("../../../testdata/guards.json")];
    let path = client.file("guards.json");
    for text in texts {
        fs::write(&path, text).unwrap();
        let (file, guards) = File::open(path.parent().unwrap(), "guards.json", MAX_SAMPLE);
        let mut file = file.unwrap();
        fs::remove_file(&path).unwrap();
        file.save(&guards);
        assert!(!path.exists(), "nothing has changed");
        file.save(&guards[1..]);
        file.save(&guards);
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }

    // The second guard was not listed.
    client.restart();
    let hop = client.guards.select(&client.consensus).ok().unwrap();
    assert_eq!(hop.relay.nickname, "relay2");
    let sample = &client.guards.state.lock().unwrap().sample;
    let names: Vec<_> = sample.iter().take(4).map(|guard| guard.relay.as_ref().unwrap().nickname.as_str()).collect();
    assert_eq!(names, ["relay2", "relay4", "relay3", "relay1"]);
    assert!(sample[0].used_on.is_some() && sample[1..].iter().all(|guard| guard.used_on.is_none()));
}

/// The guard creates circuits on every new link, but soon does not answer any more.
#[tokio::test(start_paused = true)]
async fn leave_silent_guard() {
    let mut client = Client::new(60);
    client.run(HOUR, 10 * SECOND).await;
    client.stalls = Box::new(|_, (guard, age)| guard == 0 && age >= 5 * SECOND);
    assert!(client.wait_for(Ok(1)).await <= 30 * SECOND);
    assert!(client.wait_for(Ok(0)).await >= 29 * SECOND, "the client tried the guard again too early");
    client.used.clear();
    client.run(2 * HOUR, 2 * SECOND).await;
    let used = client.used.iter().filter(|guard| **guard == 0).count();
    assert!(used * 20 <= client.used.len(), "{used} of {} circuits are on the guard", client.used.len());
    assert_eq!(client.contacted(), [0, 1]);

    client.stalls = Box::new(|_, _| false);
    assert!(client.wait_for(Ok(0)).await <= MAX_SILENT_DELAY + SECOND);
    // It has worked for a while, so another silence is the first one again.
    client.run(MAX_SILENT_DELAY + SILENT_AGAIN, 10 * SECOND).await;
    client.silent(0, Instant::now());
    assert_eq!(client.connect().await, Ok(0));
}

/// The client's own connection stalls now and then.
#[tokio::test(start_paused = true)]
async fn bad_connection() {
    for (every, most) in [(HOUR, 1), (3 * MINUTE, 1), (MINUTE, PRIMARY_GUARDS), (30 * SECOND, PRIMARY_GUARDS)] {
        let mut client = Client::new(30);
        assert_eq!(client.connect().await, Ok(0));
        let start = Instant::now();
        client.stalls = Box::new(move |_, _| start.elapsed().as_secs() % every.as_secs() >= every.as_secs() - 15);
        client.run(3 * HOUR, 5 * SECOND).await;
        assert!(client.contacted().len() <= most, "{:?}, stalls every {every:?}", client.contacted());
        client.stalls = Box::new(|_, _| false);
        assert!(client.wait_for(Ok(0)).await <= MAX_SILENT_DELAY + SECOND);
    }
}

/// This is [`after_outage`] for a network that still takes connections, but delivers nothing else.
#[tokio::test(start_paused = true)]
async fn after_silent_outage() {
    for outage in [15 * SECOND, MINUTE, 5 * MINUTE, DAY] {
        for shift in 0..3 {
            let mut client = Client::new(30);
            client.run(20 * MINUTE, MINUTE).await;
            client.stalls = Box::new(|_, _| true);
            let pause = (outage / 1000).max(2 * SECOND);
            client.run(outage + shift * 2300 * SECOND / 1000, pause).await;

            client.stalls = Box::new(|_, _| false);
            let back = Instant::now();
            client.used.clear();
            client.keep_connecting(MINUTE).await;
            assert!(back.elapsed() <= OUTAGE_RETRY + SECOND, "{:?} without a circuit after {outage:?}", back.elapsed());
            client.wait_for(Ok(0)).await;
            assert!(back.elapsed() <= 31 * SECOND, "the first guard is back {:?} after {outage:?}", back.elapsed());
            assert!(client.used.iter().all(|guard| *guard < PRIMARY_GUARDS), "a new guard after {outage:?}");
        }
    }
}

/// An outage ends just as the client tries a new guard, after a bad connection has made the waits
/// for the known ones long. The client must not use the new guard, nor be left without circuits.
#[tokio::test(start_paused = true)]
async fn new_guard_works_first() {
    let mut client = Client::new(30);
    let start = Instant::now();
    client.stalls = Box::new(move |_, _| start.elapsed().as_secs() % 60 >= 45);
    client.run(3 * HOUR, 5 * SECOND).await;
    assert!(client.contacted().len() == PRIMARY_GUARDS && client.failure(0).unwrap().delay > MINUTE);

    let back = Rc::new(Cell::new(None));
    let when = back.clone();
    client.stalls = Box::new(move |_, (guard, _)| {
        when.set(when.get().or((guard >= PRIMARY_GUARDS).then(Instant::now)));
        when.get().is_none()
    });
    let used = client.keep_connecting(5 * MINUTE).await.unwrap();
    let took = back.get().unwrap().elapsed();
    assert!(used < PRIMARY_GUARDS && took <= 5 * SECOND, "a circuit over guard {used} after {took:?}");
}

/// This is [`resist_walk`] for an attacker who lets connections work for a while and then stalls
/// them. This must not get them further.
#[tokio::test(start_paused = true)]
async fn resist_silent_walk() {
    for (works, limits) in [
        (Duration::ZERO, [(MINUTE, 4), (HOUR, 9), (DAY, 14)]),
        (5 * SECOND, [(MINUTE, 3), (HOUR, 3), (2 * HOUR, 3)]),
        (90 * SECOND, [(MINUTE, 3), (HOUR, 3), (2 * HOUR, 3)]),
    ] {
        let mut client = Client::new(60);
        client.stalls = Box::new(move |_, (_, age)| age >= works);
        let start = Instant::now();
        for (time, most) in limits {
            client.run(time - start.elapsed(), (time / 1500).max(2 * SECOND)).await;
            let contacted = client.contacted().len();
            assert!(contacted <= most, "{contacted} guards within {time:?}; links work for {works:?}");
        }
        assert!(works.is_zero() || (0..PRIMARY_GUARDS).all(|guard| client.used.contains(&guard)));
    }
}

/// What counts as another silence, and when.
#[tokio::test(start_paused = true)]
async fn silence_again() {
    // The guard has a new address, so there are two links to it. They go silent together after a
    // suspend, which is no failure of the new link.
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    let opened = Instant::now();
    sleep(MINUTE).await;
    client.silent(0, opened - SECOND);
    sleep(SECOND).await;
    client.silent(0, opened);
    assert_eq!(client.connect().await, Ok(0));
    for rsa_id in [None, Some([1; 20])] {
        client.guards.silent(&link::Relay { rsa_id, ..client.link(0) }, Instant::now()); // This is not a guard
    }
    assert_eq!(client.connect().await, Ok(0));

    // It is only soon after the last one if both clocks say so. One stands still while the
    // computer is suspended, and the other can be set.
    let hours = SignedDuration::from_hours;
    for (passes, jumps, is_failure) in [
        (SILENT_AGAIN - SECOND, hours(0), true),
        (SILENT_AGAIN, hours(0), false),
        (SECOND, hours(1), false),
        (SECOND, hours(-1), true),
        (HOUR, hours(-2), false),
    ] {
        let mut client = Client::new(60);
        assert_eq!(client.connect().await, Ok(0));
        client.silent(0, Instant::now());
        let opened = Instant::now();
        sleep(passes).await;
        fake::jump(jumps);
        client.silent(0, opened);
        assert_eq!(client.failure(0).is_some(), is_failure, "{passes:?} later, clock set by {jumps:?}");
        assert_eq!(client.connect().await, Ok(usize::from(is_failure)));
    }
}

/// How long the client leaves the guard alone grows up to a limit, although it creates circuits
/// each time in between.
#[tokio::test(start_paused = true)]
async fn silent_delay_grows() {
    let mut client = Client::new(60);
    assert_eq!(client.connect().await, Ok(0));
    assert!(client.guards.succeeded(&client.hop(1)));
    client.silent(0, Instant::now());
    let (mut last, mut longest) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..200 {
        // The time that it was left alone does not count.
        sleep(last + SILENT_AGAIN - SECOND).await;
        assert!(client.guards.succeeded(&client.hop(0)));
        client.silent(0, Instant::now());
        last = client.failure(0).unwrap().delay;
        longest = longest.max(last);
    }
    assert_eq!(longest, MAX_SILENT_DELAY);
}

/// The computer is on another network every few hours. The client has the same guard on each at
/// once, and never collects more.
#[tokio::test(start_paused = true)]
async fn move_between_networks() {
    for (without, over_ipv4, over_ipv6, starts_with_ipv6) in [
        (&[][..], 0, 0, false),
        (&[0], 0, 1, false),
        (&[0, 1, 2, 3, 4], 0, 5, false),
        (&[0, 1], 2, 2, true), // It was the first one to be used
    ] {
        let log = Log::new();
        let mut client = Client::with_dir(60);
        client.give_ipv6(without);
        let (mut now_over_ipv6, mut was_over_ipv6, mut changes) = (starts_with_ipv6, false, 0);
        let mut contacted = HashSet::new();
        for moves in 1..=200 {
            client.set_over_ipv6(now_over_ipv6);
            changes += usize::from(now_over_ipv6 != was_over_ipv6);
            for _ in 0..3 {
                assert_eq!(client.connect().await, Ok(if now_over_ipv6 { over_ipv6 } else { over_ipv4 }));
            }
            contacted.extend(client.contacted());
            sleep(rand::random_range(Duration::ZERO..6 * HOUR)).await;
            was_over_ipv6 = now_over_ipv6;
            if moves % 20 == 0 {
                client.restart();
                was_over_ipv6 = false;
            }
            now_over_ipv6 = rand::random();
        }
        assert_eq!(contacted, HashSet::from([over_ipv4, over_ipv6]));
        assert_eq!(log.count("connecting to entry guards over"), changes);
    }
}

/// Without IPv4, the first three guards that have an IPv6 address take the place of the first
/// three.
#[tokio::test(start_paused = true)]
async fn first_guards_without_ipv4() {
    let mut client = Client::new(60);
    client.give_ipv6(&[0, 1, 2, 4]);
    client.set_over_ipv6(true);
    client.works = Box::new(NEVER);
    client.keep_connecting(NEW_GUARD_DELAY - SECOND).await;
    assert_eq!(client.contacted(), [3, 5, 6]);
    client.keep_connecting(5 * SECOND).await;
    assert_eq!(client.contacted(), [3, 5, 6, 7]);
}

/// The client draws no more guards because few of its guards have an IPv6 address.
#[tokio::test(start_paused = true)]
async fn sample_does_not_grow_without_ipv4() {
    let mut client = Client::new(400); // Enough for a larger sample
    client.give_ipv6(&(0..MIN_SAMPLE - 1).collect::<Vec<_>>());
    for relay in &mut client.consensus.relays {
        relay.ipv6 = relay.ipv6.filter(|addr| *addr == ipv6(MIN_SAMPLE as u16 - 1));
    }
    assert_eq!(client.connect().await, Ok(0));
    client.set_over_ipv6(true);
    assert_eq!(client.connect().await, Ok(MIN_SAMPLE - 1));
    client.works = Box::new(NEVER);
    assert_eq!(client.keep_connecting(DAY).await, None);
    assert_eq!((client.contacted(), client.sample().len()), (vec![0, MIN_SAMPLE - 1], MIN_SAMPLE));
}

/// A client with a route for IPv4 never connects over IPv6, even if nothing gets through for days.
/// [`Client::connect`] checks that.
#[tokio::test(start_paused = true)]
async fn broken_ipv4() {
    let mut client = Client::new(60);
    client.give_ipv6(&[]);
    client.works = Box::new(NEVER);
    client.timeout = 10 * SECOND;
    client.keep_connecting(3 * DAY).await;
    assert!(client.contacted().len() > PRIMARY_GUARDS);
}

/// This is [`resist_walk`] for an attacker who also decides whether there is IPv4, and can change
/// that at any time. Over each version of IP, the client keeps to the same limits, and it goes
/// through the same guards in the same order. So the only ones to add are those among the first
/// guards that have no IPv6 address.
#[tokio::test(start_paused = true)]
async fn resist_walk_between_networks() {
    const WITHOUT: [usize; 6] = [0, 1, 2, 6, 9, 12];
    for works_once in [false, true] {
        for every in [Duration::MAX, 5 * SECOND, 40 * SECOND, 10 * MINUTE, 5 * HOUR] {
            let mut client = Client::new(60);
            client.give_ipv6(&WITHOUT);
            client.works = Box::new(move |client, guard| works_once && !client.used.contains(&guard));
            let start = Instant::now();
            for (time, most) in [(29 * SECOND, 3), (MINUTE, 4), (HOUR, 9), (DAY, 14)] {
                while start.elapsed() < time {
                    client.set_over_ipv6((start.elapsed().as_secs() / every.as_secs()).is_multiple_of(2));
                    let _ = client.connect().await;
                    sleep((time / 250).max(SECOND / 2)).await;
                }
                let without = WITHOUT.iter().filter(|guard| every != Duration::MAX && **guard < most).count();
                let contacted = client.contacted().len();
                assert!(contacted <= most + without, "{contacted} guards within {time:?}, changes every {every:?}");
            }
        }
    }
}

/// What happened over one version of IP does not count over the other.
#[tokio::test(start_paused = true)]
async fn forget_other_network() {
    let mut client = Client::new(60);
    client.give_ipv6(&[]);
    for over_ipv6 in [false, true, false, true] {
        client.set_over_ipv6(over_ipv6);
        client.works = Box::new(ALWAYS);
        assert_eq!(client.connect().await, Ok(0));
        client.fail_for_long(DAY).await;
    }

    // Neither does a silence.
    client.silent(0, Instant::now());
    for over_ipv6 in [false, true] {
        client.set_over_ipv6(over_ipv6);
        client.select();
    }
    client.silent(0, Instant::now());
    assert_eq!(client.connect().await, Ok(0));
}

/// Reports about the network that the client was on before change nothing.
#[tokio::test(start_paused = true)]
async fn ignore_late_reports() {
    let mut client = Client::new(60);
    client.give_ipv6(&[]);
    assert_eq!(client.connect().await, Ok(0));
    client.works = Box::new(|_, guard| guard != 0);
    for over_ipv6 in [true, false] {
        let hop = client.hop(1);
        let began = Instant::now();
        sleep(SECOND).await;
        client.set_over_ipv6(over_ipv6);
        assert_eq!(client.connect().await, Err(Some(0)));
        assert_eq!(client.connect().await, Ok(1));
        let failure = client.failure(0).unwrap().delay;

        client.guards.failed(&hop, began);
        for _ in 0..2 {
            let relay = link::Relay { addr: hop.addr, ..client.link(1) };
            client.guards.silent(&relay, Instant::now());
        }
        sleep(SECOND).await;
        assert!(client.guards.succeeded(&hop), "the circuit works, so it can be used");
        assert!(client.with(1, |guard| matches!(guard.outcome, Outcome::Worked(at) if at.elapsed() == SECOND)));
        assert_eq!(client.failure(0).unwrap().delay, failure);
    }
}

/// A failing guard gets another try when its address in the consensus changes, but only if that is
/// the one that the client uses.
#[tokio::test(start_paused = true)]
async fn new_address() {
    for over_ipv6 in [false, true] {
        let mut client = Client::new(60);
        client.give_ipv6(&[]);
        client.set_over_ipv6(over_ipv6);
        assert_eq!(client.connect().await, Ok(0));
        client.fail_for_long(HOUR).await;
        for changes_ipv6 in [!over_ipv6, over_ipv6] {
            match (&mut client.relay(0).ipv6, changes_ipv6) {
                (Some(addr), true) => addr.set_port(1),
                _ => client.relay(0).ipv4.set_port(1),
            }
            assert_eq!(client.connect().await, Ok(usize::from(changes_ipv6 != over_ipv6)));
        }
    }
}
