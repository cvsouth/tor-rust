//! Circuits for onion services.

use std::collections::HashSet;

use data_encoding::BASE32_NOPAD;
use x25519_dalek::StaticSecret;

use super::super::adapters::OnionBuilder;
use super::super::attempts::{CIRCUITS, FAILURES, SLOW, TARGET_CIRCUITS};
use super::super::onion_keys::OnionKeys;
use super::super::testing::dir_with;
use super::*;
use crate::circuit::relay;
use crate::onion::testing::TestService;
use crate::onion::{Builder as _, NoEntry, decode_address};

/// The number of relays in the consensus of [`large`]. Those after them are only known to onion services.
const LISTED: usize = 41;
/// One of these.
const HIDDEN: usize = LISTED;

/// Returns a network with 40 relays besides the client's guard, half of them guards too, and a client in it.
pub(super) fn large() -> (Arc<Network>, Arc<Builder>) {
    large_with(|_| {})
}

fn large_with(change: impl FnOnce(&mut [Relay])) -> (Arc<Network>, Arc<Builder>) {
    let flags: Vec<_> = (0..LISTED + 2).map(|i| if i % 2 == 0 && i < LISTED { "Guard" } else { "" }).collect();
    let mut network = Network::new(&flags);
    network.listed = LISTED;
    network.relays[0].bandwidth = 1 << 40; // So that it is the client's guard
    change(&mut network.relays);
    let network = Arc::new(network);
    let client = network.client(None);
    (network, client)
}

/// Returns what a service says about a relay.
fn info(network: &Network, place: usize) -> RelayInfo {
    network.relays[place].info().unwrap()
}

/// How long circuits are, and that a target does not change which relays the client uses, even if it is
/// the guard or a relative of it.
#[tokio::test(start_paused = true)]
async fn paths() {
    let (network, client) = large_with(|relays| {
        let [a, b, ..] = relays[0].ipv4.ip().octets();
        relays[LISTED + 1].ipv4.set_ip([a, b, 9, 9].into()); // In the network of the guard
        for relative in [0, 1] {
            microdesc(&mut relays[relative]).family_ids = vec!["ed25519:x".into()];
        }
        relays[1].bandwidth = 1 << 40; // The client uses this one for nearly all circuits
    });
    let mut second = HashSet::new();
    for (name, target) in [
        ("rendezvous point", None),
        ("relay not in the consensus", Some(HIDDEN)),
        ("the guard", Some(0)),
        ("in the family of the guard, and used before the target", Some(1)),
        ("in the network of the guard", Some(LISTED + 1)),
        ("another guard", Some(4)),
    ] {
        for _ in 0..10 {
            let relay = target.map(|target| info(&network, target));
            let built = client.build_for_onion(None, relay.as_ref()).await.unwrap();
            let paths = network.take_paths();
            assert_eq!(paths.len(), 1, "{name}: other circuits were extended too");
            let (path, last) = (&paths[0], *paths[0].last().unwrap());
            assert_eq!((path.len(), built.circuit.hops()), (3 + relay.iter().count(), path.len()), "{name}");
            assert!(path[0] == 0 && target.is_none_or(|target| target == last), "{name}: {path:?}");
            assert_eq!(built.last_hop, info(&network, last), "{name}");
            let ids: Vec<_> = path[1..].iter().map(|place| network.relays[*place].rsa_id).collect();
            assert_eq!(built.path, ids, "{name}");
            // Relays do not extend circuits to themselves or to the relay before them.
            for part in path.windows(3) {
                assert!(part[0] != part[1] && part[1] != part[2] && part[0] != part[2], "{name}: {path:?}");
            }
            second.insert(path[1]);
        }
    }
    assert!(second.len() <= 4, "{second:?} were next to the guard");
}

/// An onion service can have relays that refuse to be the introduction point. That does not make the client
/// use other relays next to its guard, or another guard.
#[tokio::test(start_paused = true)]
async fn target_refuses() {
    let (network, client) = large();
    network.script(|act| match act.extends_to() {
        Some((HIDDEN, _)) => Reaction::Refuse,
        _ => Reaction::Answer,
    });
    let (mut second, mut third) = (HashSet::new(), HashSet::new());
    for _ in 0..50 {
        assert!(build_to(&client, &info(&network, HIDDEN)).await.is_err());
        let paths = network.take_paths();
        assert_eq!(paths.len(), TARGET_CIRCUITS);
        for path in paths {
            assert!(path.len() == 4 && path[0] == 0 && path[3] == HIDDEN, "{path:?}");
            second.insert(path[1]);
            third.insert(path[2]);
        }
    }
    assert_eq!(second.len(), 4);
    assert!(third.len() >= 15, "only {} of 20 relays were next to the target", third.len());
}

/// The client soon tries once more, over another path, if it gets no answer from a target: often, the relay
/// before that is at fault.
#[tokio::test(start_paused = true)]
async fn target_does_not_answer() {
    for answers_second in [true, false] {
        let (network, client) = large();
        let mut asked = 0;
        network.script(move |act| match act.extends_to() {
            Some((HIDDEN, _)) => {
                asked += 1;
                if answers_second && asked == 2 { Reaction::Answer } else { Reaction::Ignore }
            }
            _ => Reaction::Answer,
        });
        let start = Instant::now();
        let built = build_to(&client, &info(&network, HIDDEN)).await;
        assert_eq!(built.is_ok(), answers_second);
        assert_eq!(start.elapsed(), if answers_second { SLOW } else { SLOW + 30 * SECOND });
        assert_eq!(network.take_paths().len(), TARGET_CIRCUITS);
    }
}

/// A guard may not be able to connect to one of the relays of the second layer. That does not slow down
/// every fourth circuit until the relay is replaced.
#[tokio::test(start_paused = true)]
async fn second_relay_does_not_answer() {
    let (network, client) = large();
    let mut bad = None;
    network.script(move |act| match act.extends_to() {
        Some((to, 2)) if *bad.get_or_insert(to) == to => Reaction::Ignore,
        _ => Reaction::Answer,
    });
    for _ in 0..40 {
        build(&client).await.unwrap();
    }
    let paths = network.take_paths();
    let bad = paths.iter().find(|path| path.len() == 2).unwrap()[1];
    let met = paths.iter().filter(|path| path[1] == bad).count();
    // Until the client knows, the attempt after a slow one can meet the relay too.
    assert!(met <= 2, "{met} of 40 circuits met the relay that does not answer");
}

/// The client does not start over if all attempts have failed before the target.
#[tokio::test(start_paused = true)]
async fn all_relays_refuse() {
    let (network, client) = large();
    network.script(|act| act.extends_to().map_or(Reaction::Answer, |_| Reaction::Refuse));
    assert!(build_to(&client, &info(&network, HIDDEN)).await.is_err());
    assert_eq!(network.take_paths().len(), FAILURES);
}

/// Attempts that fail before the target are not visible to it.
#[tokio::test(start_paused = true)]
async fn target_is_spared_other_failures() {
    let (network, client) = large();
    let mut refused = 0;
    network.script(move |act| match act.extends_to() {
        Some((_, 3)) if refused < FAILURES - 1 => {
            refused += 1;
            Reaction::Refuse
        }
        _ => Reaction::Answer,
    });
    let mut circuit = build_to(&client, &info(&network, HIDDEN)).await.unwrap().circuit;
    circuit.send(relay::ESTABLISH_RENDEZVOUS, &[0; 20]).await.unwrap();
    circuit.receive(relay::RENDEZVOUS_ESTABLISHED).await.unwrap();
    let paths = network.take_paths();
    assert_eq!((paths.len(), paths.iter().filter(|path| path.contains(&HIDDEN)).count()), (FAILURES, 1));
}

/// A circuit that was built before its target was known becomes the one that would have been built for it.
#[tokio::test(start_paused = true)]
async fn begun_circuit_is_extended() {
    let (network, client) = large();
    let ready = client.build_for_onion(None, None).await.unwrap();
    let target = info(&network, HIDDEN);
    let built = client.build_for_onion(Some(ready), Some(&target)).await.unwrap();
    let paths = network.take_paths();
    assert_eq!((paths.len(), paths[0].len(), built.circuit.hops()), (1, 4, 4));
    assert_eq!(built.last_hop, target);
    let ids: Vec<_> = paths[0][1..].iter().map(|place| network.relays[*place].rsa_id).collect();
    assert_eq!(built.path, ids);
}

/// If such a circuit cannot be extended, there is one more attempt over another path, and no more than that.
#[tokio::test(start_paused = true)]
async fn begun_circuit_cannot_be_extended() {
    for answers_second in [true, false] {
        let (network, client) = large();
        let ready = client.build_for_onion(None, None).await.unwrap();
        let mut asked = 0;
        network.script(move |act| match act.extends_to() {
            Some((HIDDEN, _)) => {
                asked += 1;
                if answers_second && asked == 2 { Reaction::Answer } else { Reaction::Refuse }
            }
            _ => Reaction::Answer,
        });
        match client.build_for_onion(Some(ready), Some(&info(&network, HIDDEN))).await {
            Ok(built) => assert!(answers_second && built.circuit.hops() == 4),
            Err(err) => assert!(!answers_second && !err.is::<NoEntry>(), "{err}"),
        }
        let paths = network.take_paths();
        assert_eq!(paths.len(), TARGET_CIRCUITS);
        assert!(paths.iter().all(|path| path.len() == 4), "{paths:?}");
    }
}

/// A circuit that was lost in an outage is not held against its target, and one that cannot be used is
/// ended.
#[tokio::test(start_paused = true)]
async fn begun_circuit_without_network() {
    for offline in [true, false] {
        let (network, client) = large();
        let ready = client.build_for_onion(None, None).await.unwrap();
        if offline {
            network.script(|act| match act.what {
                What::Connect(_) => Reaction::Refuse,
                _ => Reaction::HangUp,
            });
        } else {
            let mut old = network.consensus();
            old.valid_until = crate::internal::clock::now() - Duration::from_secs(25 * 3600);
            client.set_consensus(old);
        }
        network.take();
        let err = client.build_for_onion(Some(ready), Some(&info(&network, HIDDEN))).await.err().unwrap();
        assert!(err.is::<NoEntry>(), "{err}");
        settle().await;
        assert_eq!(network.count(|act| act.what == What::Destroy), usize::from(!offline));
    }
}

/// No more attempts to build a circuit begin if nobody needs it, whether the first one fails or gets no
/// answer.
#[tokio::test(start_paused = true)]
async fn circuit_is_no_longer_needed() {
    for reaction in [Reaction::Refuse, Reaction::Ignore] {
        // Before the rendezvous point, the middle relay, and the target
        for (hop, to_target) in [(2, false), (3, true), (4, true)] {
            let (network, client) = large();
            network.script(move |act| match act.extends_to() {
                Some((_, to)) if to == hop => reaction,
                _ => Reaction::Answer,
            });
            let relay = to_target.then(|| info(&network, HIDDEN));
            // It takes much longer until the first circuit has failed.
            network.line.lock().unwrap().delay = SECOND;
            let build = client.build_for_onion(None, relay.as_ref());
            assert!(tokio::time::timeout(SECOND, build).await.is_err());
            tokio::time::sleep(CIRCUITS as u32 * SLOW).await;
            assert_eq!(network.count(|act| act.is_create()), 1, "{reaction:?} at hop {hop}");
        }
    }
}

/// Without some of the things that the onion service client learns from the program, it works, but not
/// always.
#[tokio::test(start_paused = true)]
async fn onion_client_is_told() {
    let (network, client) = start();
    let (service, key) = (TestService::new([]), StaticSecret::random());
    let line = format!("{}:descriptor:x25519:{}", service.address(), BASE32_NOPAD.encode(key.as_bytes()));
    let dir = dir_with(&[("a.auth_private", &line.replace(".onion", ""))]);
    let keys = Arc::new(OnionKeys::open(Some(dir.path().into())).unwrap());
    let onions = OnionBuilder { builder: client.clone(), requests: Arc::default(), keys };

    let found = onions.client_key(&decode_address(&service.address()).unwrap()).unwrap();
    assert_eq!(found.as_bytes(), key.as_bytes());
    assert!(onions.client_key(&[1; 32]).is_none());

    let _circuit = build(&client).await.unwrap();
    assert!(!onions.may_be_second_link());
    network.script(|_| Reaction::Ignore);
    assert!(build(&client).await.is_err());
    assert!(onions.may_be_second_link(), "a link that has gone silent does not count");
}
