//! Bridges that the client can reach, but that are of no use.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::clock::ClockError;
use super::super::refresh::testing::{HOUR, MINUTE};
use super::super::testing::DESCRIPTOR;
use super::bridges::{Bridges, Client, LISTED};
use super::*;
use crate::bridge::Line;
use crate::circpool::Builder as _;
use crate::circuit::MAX_DATA_LEN;
use crate::directory::testing::{consensus_document, ok};
use crate::internal::clock::now;
use crate::pathselect::FirstHop;

/// Returns a network with that many bridges, a client that has them all, and their places in the order in
/// which it tries them.
fn client(bridges: usize) -> (Bridges, Client, Vec<usize>, tempfile::TempDir) {
    let (bridges, dir) = (Bridges::new(bridges), tempfile::tempdir().unwrap());
    let client = bridges.client(dir.path(), &bridges.lines());
    let place = |hop: &FirstHop| bridges.relays.iter().position(|relay| hop.addr == relay.ipv4.into()).unwrap();
    let order = client.builder.guards.due_bridges().iter().map(place).collect();
    (bridges, client, order, dir)
}

/// Uses the client until something is so.
async fn use_until(client: &Client, mut is_so: impl FnMut(&Result<()>) -> bool) {
    for _ in 0..100 {
        if is_so(&client.try_out().await) {
            return;
        }
        tokio::time::sleep(SECOND).await;
    }
    panic!("nothing changes");
}

/// A bridge that creates circuits which cannot be extended is replaced by the next one, and this stays so
/// when the client is started again.
#[tokio::test(start_paused = true)]
async fn replaced() {
    let (bridges, client, order, dir) = client(2);
    let first = order[0];
    bridges.script(move |act| match act.what {
        What::Extend(..) if act.entry() == first => Reaction::Refuse,
        _ => Reaction::Answer,
    });
    let count = || bridges.count(|act| act.entry() == first && act.extends_to().is_some());
    client.start().await.unwrap();
    // It takes 4 different second relays, and the client chooses them at random.
    use_until(&client, Result::is_ok).await;
    let before = count();
    for _ in 0..5 {
        client.try_out().await.unwrap();
    }
    bridges.client(dir.path(), &bridges.lines()).start_and_try_out().await.unwrap();
    assert_eq!(count(), before);
}

/// Circuits from before a bridge became a dead end get no new streams once another bridge works. Until then
/// they are the only ones there are.
#[tokio::test(start_paused = true)]
async fn circuits_from_before() {
    let (bridges, client, order, _dir) = client(2);
    client.start().await.unwrap();
    let build = async || {
        let ordinary = pool_builder(&client.builder).build(Some(80)).await.unwrap().0;
        [ordinary, super::build(&client.builder).await.unwrap()]
    };
    let accept_streams = |circuits: &[Arc<Circuit>; 2]| circuits.each_ref().map(|circuit| circuit.accepts_streams());
    let set_dead_ends = |ends: Vec<usize>| {
        bridges.script(move |act| match act.what {
            What::Extend(..) if ends.contains(&act.entry()) => Reaction::Refuse,
            _ => Reaction::Answer,
        });
    };

    let over_first = build().await;
    assert_eq!(accept_streams(&over_first), [true; 2]);
    set_dead_ends(order.clone());
    use_until(&client, |_| client.builder.guards.bridges_fail()).await;
    assert_eq!(accept_streams(&over_first), [true; 2], "no bridge works");
    set_dead_ends(vec![order[0]]);
    use_until(&client, Result::is_ok).await;
    let over_second = build().await;
    assert_eq!([&over_first, &over_second].map(accept_streams), [[false; 2], [true; 2]], "the second one works");
    set_dead_ends(order);
    use_until(&client, |_| client.builder.guards.bridges_fail()).await;
    assert_eq!(accept_streams(&over_second), [true; 2], "no bridge works any more");
}

/// For what a bridge counts as a dead end, and what the client says if it has no other one.
#[tokio::test(start_paused = true)]
async fn what_makes_a_dead_end() {
    for (name, reaction, every_fourth_works, want) in [
        ("it refuses", Reaction::Refuse, false, true),
        ("nothing comes back", Reaction::Ignore, false, true),
        ("nothing comes back at all", Reaction::Silent, false, false),
        ("other relays refuse", Reaction::RefusedByNext, false, false),
        ("other relays refuse, old bridge", Reaction::TruncatedByNext, false, false),
        ("every fourth circuit works", Reaction::Refuse, true, false),
    ] {
        const BUILDS: usize = 30; // So that each of the 4 second relays for onion services gets its turn
        let (bridges, client, ..) = client(1);
        client.start().await.unwrap();
        let circuits = Arc::new(AtomicUsize::new(0));
        let count = circuits.clone();
        bridges.script(move |act| match act.extends_to() {
            Some((_, 2)) if count.fetch_add(1, Ordering::Relaxed) % 4 == 3 && every_fourth_works => Reaction::Answer,
            Some((_, 2)) => reaction,
            _ => Reaction::Answer,
        });
        let mut said = String::new();
        for _ in 0..BUILDS {
            if let Err(err) = build(&client.builder).await {
                said = client.builder.with_advice(err).to_string();
            }
            tokio::time::sleep(MINUTE).await;
            assert!(want || !client.builder.guards.dead_ends(), "{name}");
        }
        let circuits = circuits.load(Ordering::Relaxed);
        assert!(client.builder.guards.dead_ends() == want && circuits >= 4, "{name}: {circuits} circuits");
        // One is enough to see whether it still is one.
        assert!(!want || circuits <= 2 * BUILDS, "{name}: {circuits} circuits");
        let advice = "the bridge can be reached, but does not get through to the Tor network: ";
        assert!(!said.is_empty() && said.starts_with(advice) == want, "{name}: {said}");
    }
}

/// The client asks all bridges before it uses an expired consensus or says that the clock is wrong.
#[tokio::test(start_paused = true)]
async fn outdated() {
    // How old the consensus of each bridge is, in the order in which the client asks them
    for (ages, starts) in
        [([48 * HOUR, 48 * HOUR, HOUR / 2], true), ([5 * HOUR, 5 * HOUR, HOUR / 2], true), ([48 * HOUR; 3], false)]
    {
        let (bridges, client, order, _dir) = client(3);
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        *bridges.directory.lock().unwrap() = Box::new(move |network, place, path| {
            if !path.ends_with("/consensus-microdesc") {
                return ok(&network.document(place, path));
            }
            count.fetch_add(1, Ordering::Relaxed);
            let age = ages[order.iter().position(|bridge| *bridge == place).unwrap()];
            ok(&consensus_document(&network.consensus_from(now() - age)))
        });
        match client.start().await {
            Ok(()) => assert!(starts && ClockError::check(&client.builder.consensus()).is_ok(), "{ages:?}"),
            Err(err) => assert!(!starts && err.to_string().contains("clock seems to be fast"), "{ages:?}: {err}"),
        }
        assert_eq!(asked.load(Ordering::Relaxed), 3, "{ages:?}");
    }
}

/// A bridge that sends its descriptor slowly does not hold up the client for long. One behind a pluggable
/// transport gets more time.
#[tokio::test(start_paused = true)]
async fn slow_descriptor() {
    const EVERY: Duration = Duration::from_secs(9); // If nothing comes for twice as long, the client gives up
    for (transport, cells, gives_up) in
        [(Some("x"), 4, None), (None, 4, Some(30 * SECOND)), (Some("x"), 12, Some(60 * SECOND))]
    {
        let (bridges, dir) = (Bridges::new(1), tempfile::tempdir().unwrap());
        *bridges.directory.lock().unwrap() = Box::new(move |network, place, path| {
            assert_eq!(path, DESCRIPTOR);
            let mut answer = ok(&network.document(place, path)).remove(0).1;
            assert!(answer.len() <= cells * MAX_DATA_LEN);
            answer.resize(cells * MAX_DATA_LEN, b'\n'); // What follows the signature is ignored
            answer.chunks(MAX_DATA_LEN).map(|chunk| (EVERY, chunk.to_vec())).collect()
        });
        let line = Line { transport: transport.map(str::to_string), ..bridges.lines().remove(0) };
        let Client { builder, .. } = bridges.client(dir.path(), &[line]);
        let hop = builder.guards.due_bridges().remove(0);
        assert_eq!(hop.addr, bridges.relays[LISTED.len()].ipv4.into());
        let start = Instant::now();
        let described = builder.describe(hop).await.map(|_| ());
        let took = start.elapsed();
        match gives_up {
            None => assert!(described.is_ok() && took >= 4 * EVERY, "after {took:?}: {described:?}"),
            Some(limit) => assert!(described.is_err() && took >= limit && took < limit + SECOND, "after {took:?}"),
        }
    }
}
