//! The relays that circuits go through.

use super::super::attempts::CIRCUITS;
use super::*;
use crate::circpool::Builder as _;
use crate::directory::PortPolicy;
use crate::pathselect::select_exit;

/// Builds an ordinary circuit of the given kind.
async fn build_ordinary(client: &Arc<Builder>, kind: &str) -> Result<Arc<Circuit>> {
    let port = match kind {
        "directory cache" => return client.directory_caches(1)[0].circuit().await,
        "exit" => None,
        port => Some(port.parse().unwrap()),
    };
    Ok(pool_builder(client).build(port).await?.0)
}

/// Circuits keep to the first guard, and the other relays are not near it or near each other.
#[tokio::test(start_paused = true)]
async fn ordinary_paths() {
    const RELATIVE: usize = 2;
    const NEIGHBOUR: usize = 3;
    const SUITABLE: std::ops::RangeInclusive<usize> = 4..=6;
    const NEAR_LAST: usize = 7;
    for guard_is_exit in [false, true] {
        let first = if guard_is_exit { "Guard Exit" } else { "Guard" };
        let mut network = Network::new(&[first, "Guard", "Exit", "Exit", "Exit", "Exit", "Exit", ""]);
        let relays = &mut network.relays;
        relays[0].bandwidth = 1 << 40; // So that it is the client's first guard
        relays[NEIGHBOUR].bandwidth = 1 << 30; // So that the client would nearly always choose it
        for i in [0, RELATIVE] {
            microdesc(&mut relays[i]).family_ids = vec!["ed25519:x".into()];
        }
        let neighbour = |relay: &Relay| {
            let [a, b, ..] = relay.ipv4.ip().octets();
            std::net::SocketAddrV4::new([a, b, 9, 9].into(), 9001)
        };
        (relays[NEIGHBOUR].ipv4, relays[NEAR_LAST].ipv4) = (neighbour(&relays[0]), neighbour(&relays[*SUITABLE.end()]));
        relays[..NEAR_LAST]
            .iter_mut()
            .for_each(|relay| microdesc(relay).exit_policy = PortPolicy::parse("accept 22,80,443"));

        let network = Arc::new(network);
        let client = network.client(None);
        for kind in ["exit", "22", "directory cache"] {
            for _ in 0..30 {
                build_ordinary(&client, kind).await.unwrap();
                let path = network.take_paths().pop().unwrap();
                let [guard, middle, last] = path[..] else { panic!("{path:?}") };
                assert_eq!(guard, 0, "{kind}: the client uses another guard");
                let near_guard = [0, RELATIVE, NEIGHBOUR].iter().any(|near| [middle, last].contains(near));
                let near_last = middle == last || (middle, last) == (NEAR_LAST, *SUITABLE.end());
                assert!(
                    !near_guard && !near_last && SUITABLE.contains(&last)
                        || kind == "directory cache" && !near_guard && !near_last,
                    "{kind}: {path:?}"
                );
            }
        }
    }
}

/// The client keeps to one guard for all circuits, also after a restart, and moves on when that fails.
#[tokio::test(start_paused = true)]
async fn client_keeps_its_guard() {
    let network = Arc::new(Network::new(&[&["Guard"; 10], &SMALL[1..]].concat()));
    let dir = tempfile::tempdir().unwrap();
    let guards = || {
        let mut guards: Vec<_> = network.take().iter().filter(|act| act.is_create()).map(|act| act.entry()).collect();
        guards.sort_unstable();
        guards.dedup();
        guards
    };
    let client = network.client(Some(dir.path()));
    for _ in 0..10 {
        build(&client).await.unwrap();
    }
    let first = guards();
    assert_eq!(first.len(), 1);
    let file = std::fs::read_to_string(dir.path().join("guards.json")).unwrap();
    assert_eq!(file.matches("used_on").count(), 1, "{file}");

    let client = network.client(Some(dir.path()));
    build(&client).await.unwrap();
    assert_eq!(guards(), first, "after a restart");

    let stopped = first[0];
    network.script(move |act| if act.entry() == stopped { Reaction::HangUp } else { Reaction::Answer });
    let client = network.client(Some(dir.path()));
    for _ in 0..10 {
        build(&client).await.unwrap();
        tokio::time::sleep(SECOND).await; // Failures at the same moment count as one
    }
    let next = guards();
    assert!(next.len() == 1 && next != first, "{next:?} after {first:?}");
}

/// Returns the link specifiers with which a C Tor client extends a circuit to a relay
/// (`extend_cell_format` in its `src/core/or/onion.c`). It names no IPv6 address.
fn link_specifiers(relay: &RelayInfo, by_ed25519_id: bool) -> Vec<u8> {
    let mut specs = [&[2, 0, 6], &relay.addr.ip().octets()[..], &relay.addr.port().to_be_bytes()].concat();
    specs.extend([&[2, 20], &relay.rsa_id[..]].concat());
    if let Some(id) = relay.ed25519_id.filter(|_| by_ed25519_id) {
        specs[0] += 1;
        specs.extend([&[3, 32], &id[..]].concat());
    }
    specs
}

/// The client names relays by their Ed25519 identity too when it extends circuits to them, if that is
/// known and the consensus says so.
#[tokio::test(start_paused = true)]
async fn extends_by_ed25519_id() {
    for (param, by_ed25519_id) in [(None, false), (Some(0), false), (Some(1), true)] {
        let mut network = Network::new(&SMALL);
        for (i, relay) in network.relays.iter_mut().enumerate() {
            relay.ipv6 = format!("[2001:{}::1]:9001", i + 1).parse().ok(); // Each in another network
        }
        // Like one with the flag NoEdConsensus, or that a service names without it.
        microdesc(&mut network.relays[TARGET]).ed25519_id = None;
        network.listed = TARGET;
        let network = Arc::new(network);
        let client = network.client(None);
        let mut consensus = network.consensus();
        consensus.params.extend(param.map(|value| ("ExtendByEd25519ID".to_string(), value)));
        client.set_consensus(consensus);

        for target in [None, Some(1), Some(TARGET)] {
            let relay = target.map(|target| network.relays[target].info().unwrap());
            let built = client.build_for_onion(None, relay.as_ref()).await.unwrap();
            // A service is told the identity of its rendezvous point in any case.
            assert_eq!(built.last_hop.ed25519_id.is_some(), target != Some(TARGET));
        }
        client.build_ordinary(CIRCUITS, select_exit).await.unwrap();
        let mut extended = 0;
        for act in network.take() {
            if let What::Extend(to, message) = act.what {
                let specs = &message[..message.len() - (2 + 2 + 84)];
                assert_eq!(specs, link_specifiers(&network.relays[to].info().unwrap(), by_ed25519_id), "{param:?}");
                extended += 1;
            }
        }
        assert_eq!(extended, 2 + 3 + 3 + 2);
    }
}
