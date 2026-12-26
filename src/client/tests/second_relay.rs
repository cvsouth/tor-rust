//! How relays come to be avoided as the second one of circuits for onion services.

use std::collections::{BTreeMap, HashSet};

use super::onion::large;
use super::*;
use crate::cell;
use crate::link::testing::Line;

const MINUTE: Duration = Duration::from_secs(60);

/// Returns how many of 1000 circuits would have each relay as their second one.
fn second_relays(network: &Network, client: &Builder) -> BTreeMap<usize, usize> {
    let mut count = BTreeMap::new();
    for _ in 0..1000 {
        let [second, _] = client.vanguards.select(&client.consensus(), &network.relays[0].rsa_id, None).unwrap();
        let place = network.relays.iter().position(|relay| relay.rsa_id == second.rsa_id).unwrap();
        *count.entry(place).or_default() += 1;
    }
    count
}

/// Somebody who can stop the traffic between the client and its guard does so whenever a circuit does not go
/// over a certain second relay, which is theirs. That does not make the client prefer this relay later.
#[tokio::test(start_paused = true)]
async fn broken_links_do_not_choose_second_relay() {
    for how in [Reaction::HangUp, Reaction::Silent, Reaction::Deaf] {
        for hop in [2, 3] {
            let (network, client) = large();
            *network.pad_every.lock().unwrap() = (how == Reaction::Deaf).then_some(5 * SECOND);
            let before = second_relays(&network, &client);
            let theirs = *before.keys().next().unwrap();
            network.script(move |act| match act.extends_along() {
                Some(path) if path.len() == hop && path[1] != theirs => how,
                _ => Reaction::Answer,
            });
            for _ in 0..10 {
                while build(&client).await.is_err() {}
                tokio::time::sleep(MINUTE).await; // The last attempts can go on for 30 seconds
            }

            // Usually it is about 30.
            assert!(network.connections() > 2, "{how:?} at hop {hop}: only {} breaks", network.connections());
            let after = second_relays(&network, &client);
            assert!(
                after.keys().eq(before.keys()) && after.values().all(|n| *n >= 150),
                "{how:?} at hop {hop}: {after:?}"
            );
        }
    }
}

/// For how long the client prefers the other second relays to one that gave it trouble while the link to the
/// guard worked.
#[tokio::test(start_paused = true)]
async fn troublesome_second_relay_is_avoided() {
    let times = [5 * SECOND, 25 * SECOND, 59 * MINUTE, 61 * MINUTE];
    for (reaction, avoided, tests) in [
        (Reaction::Refuse, [true, true, true, false], 0),
        (Reaction::RefusedByNext, [true, true, true, false], 0),
        (Reaction::TruncatedByNext, [true, true, true, false], 0),
        (Reaction::Ignore, [true, true, true, false], 2),
        (Reaction::After(10 * SECOND), [true, false, false, false], 1),
    ] {
        let (network, client) = large();
        *network.line.lock().unwrap() = Line { delay: Duration::from_millis(10), ..Line::default() };
        let mut first = None;
        network.script(move |act| match act.extends_to() {
            Some((_, 2)) if *first.get_or_insert(act.circuit) == act.circuit => reaction,
            _ => Reaction::Answer,
        });
        let start = Instant::now();
        let circuit = build(&client).await.unwrap();
        let relay = network.count(|_| true); // Everything until then
        assert!(relay > 0);
        let acts = network.take();
        let relay = acts.iter().find_map(|act| act.extends_to()).unwrap().0;
        let mut tested = acts.iter().filter(|act| act.what == What::Create(cell::CREATE_FAST)).count();
        for (at, avoided) in times.into_iter().zip(avoided) {
            tokio::time::sleep_until(start + at).await;
            let used = second_relays(&network, &client);
            assert_eq!(!used.contains_key(&relay), avoided, "{reaction:?} after {at:?}: {used:?}");
            assert!(used.len() >= 3, "{reaction:?} after {at:?}: {used:?}");
        }
        tested += network
            .take()
            .iter()
            .filter(|act| act.what == What::Create(cell::CREATE_FAST) && act.at < start + 30 * SECOND)
            .count();
        assert_eq!(tested, tests, "{reaction:?}: tests of the guard");
        drop(circuit);
    }
}

/// A relay is not avoided as the second one because it has failed as the third one: that can also be because
/// of the relay before it.
#[tokio::test(start_paused = true)]
async fn third_relay_refuses() {
    let (network, client) = large();
    let before = second_relays(&network, &client);
    let candidates: HashSet<_> = before.keys().copied().collect();
    network.script(move |act| match act.extends_to() {
        Some((to, 3)) if candidates.contains(&to) => Reaction::Refuse,
        _ => Reaction::Answer,
    });
    let mut refused = HashSet::new();
    while refused.len() < before.len() {
        let _ = build(&client).await; // It fails if three in a row refuse
        let third = network.take().into_iter().filter_map(|act| act.extends_to()).filter(|(_, hop)| *hop == 3);
        refused.extend(third.map(|(to, _)| to).filter(|to| before.contains_key(to)));
    }
    assert!(second_relays(&network, &client).keys().eq(before.keys()));
}
