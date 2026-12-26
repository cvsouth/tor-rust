//! The connections to guards.

use super::super::attempts::FAILURES;
use super::*;
use crate::directory::testing::consensus;
use crate::onion::NoEntry;

/// Circuits begun at the same time use one connection. The relay is told when one ends, and the others go
/// on.
#[tokio::test(start_paused = true)]
async fn circuits_share_link() {
    let (network, client) = start();
    let mut circuits = at_once(8, || Box::pin(build(&client))).await;
    while let Some(circuit) = circuits.pop() {
        echo(circuit.as_ref().unwrap()).await.unwrap();
        settle().await;
        network.take();
        drop(circuit);
        settle().await;
        assert_eq!(network.count(|act| act.what == What::Destroy), 1);
        for other in &circuits {
            echo(other.as_ref().unwrap()).await.unwrap();
        }
    }
    echo(&build(&client).await.unwrap()).await.unwrap();
    assert_eq!(network.connections(), 1);
}

/// If the guard closes the link, all circuits on it end, and the next ones get another one. The guard is
/// not avoided for that.
#[tokio::test(start_paused = true)]
async fn dead_link_ends_its_circuits() {
    let (network, client) = start();
    let circuits = at_once(3, || Box::pin(build(&client))).await;
    network.script(|act| if act.link == 0 { Reaction::HangUp } else { Reaction::Answer });
    assert!(echo(circuits[0].as_ref().unwrap()).await.is_err());
    assert!(circuits.iter().all(|circuit| circuit.as_ref().unwrap().has_ended()));
    for _ in 0..2 {
        echo(&build(&client).await.unwrap()).await.unwrap();
    }
    assert_eq!(network.connections(), 2);
}

/// A connection can die without the client being told. The next circuits soon get another one, also when
/// several are begun at the same time, and the guard is not blamed.
#[tokio::test(start_paused = true)]
async fn silent_link_is_replaced() {
    let (network, client) = start();
    let old = build(&client).await.unwrap();
    network.script(|act| if act.link == 0 { Reaction::Silent } else { Reaction::Answer });
    let start = Instant::now();
    for circuit in at_once(5, || Box::pin(build(&client))).await {
        echo(&circuit.unwrap()).await.unwrap();
    }
    assert_eq!(network.connections(), 2);
    assert!(start.elapsed() <= 12 * SECOND, "it took {:?}", start.elapsed());
    assert!(!old.has_ended(), "the old link may only be slow");
}

/// Circuits begun at the same time do not each connect to a guard that does not work.
#[tokio::test(start_paused = true)]
async fn failed_handshake_is_shared() {
    for reaction in [Reaction::Refuse, Reaction::HangUp, Reaction::Ignore] {
        let (network, client) = start();
        network.script(move |_| reaction);
        for result in at_once(10, || Box::pin(build(&client))).await {
            assert!(result.unwrap_err().is::<NoEntry>());
        }
        assert_eq!(network.connections(), 1, "{reaction:?}");
    }
}

/// Once the consensus has another address for the guard, no circuit is put on the link to the old one.
#[tokio::test(start_paused = true)]
async fn new_address_of_guard_gets_new_link() {
    let network = Network::new(&SMALL);
    let mut relays = network.relays.clone();
    relays[0].ipv4 = "10.77.0.1:443".parse().unwrap();
    network.addresses.lock().unwrap().insert(relays[0].ipv4.into(), 0);
    let network = Arc::new(network);
    let client = network.client(None);
    let old = build(&client).await.unwrap();

    client.set_consensus(consensus(relays.clone()));
    for _ in 0..2 {
        echo(&build(&client).await.unwrap()).await.unwrap();
    }
    let count = |relay: &Relay| network.count(|act| act.what == What::Connect(relay.ipv4.into()));
    assert_eq!((count(&network.relays[0]), count(&relays[0])), (1, 1));
    echo(&old).await.unwrap(); // It is still fine
}

/// The client stays with a link on which the guard ignores one circuit, but creates others at the same
/// time.
#[tokio::test(start_paused = true)]
async fn ignored_circuit_keeps_link() {
    let (network, client) = start();
    build(&client).await.unwrap();
    let mut ignored = false;
    network.script(move |act| match act.is_create() && !std::mem::replace(&mut ignored, true) {
        true => Reaction::Ignore,
        false => Reaction::Answer,
    });
    let start = Instant::now();
    let slow = tokio::spawn(build(&client));
    settle().await;
    build(&client).await.unwrap();
    assert!(start.elapsed() < SECOND && !slow.is_finished());
    slow.await.unwrap().unwrap();
    assert_eq!(start.elapsed().as_secs(), 12, "it takes that until the guard is asked again");
    assert_eq!(network.connections(), 1);
}

/// No circuit is created over a link to another relay than the guard that was selected.
#[tokio::test(start_paused = true)]
async fn guard_with_another_identity() {
    let mut network = Network::new(&SMALL);
    microdesc(&mut network.relays[0]).ed25519_id = Some([1; 32]);
    let network = Arc::new(network);
    assert!(build(&network.client(None)).await.unwrap_err().is::<NoEntry>());
    assert_eq!((network.connections(), network.count(|act| act.is_create())), (1, 0));
}

/// A build goes on to the next guard after one that does not work. But if that took long and the circuit
/// is to a relay of an onion service, that is left to the next build: the service is not to be blamed for
/// it.
#[tokio::test(start_paused = true)]
async fn dead_guard_is_left_for_the_next() {
    for (reaction, to_target, works) in [
        (Reaction::HangUp, false, true),
        (Reaction::HangUp, true, true),
        (Reaction::Ignore, false, true),
        (Reaction::Ignore, true, false),
    ] {
        let mut network = Network::new(&[&["Guard"], &SMALL[..]].concat());
        network.relays[0].bandwidth = 1 << 40; // So that it is preferred
        let network = Arc::new(network);
        network.script(move |act| if act.entry() == 0 { reaction } else { Reaction::Answer });
        let client = network.client(None);
        let result = match to_target {
            true => {
                build_to(&client, &network.relays[TARGET].info().unwrap()).await.map(|built| built.circuit.finish())
            }
            false => build(&client).await,
        };
        assert_eq!(result.is_ok(), works, "{reaction:?}, to a target: {to_target}");
        assert_eq!(network.count(|act| act.entry() == 0), 1);
        if works {
            echo(&result.unwrap()).await.unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn build_ends_if_no_guard_works() {
    let network = Arc::new(Network::new(&[&["Guard"; 6], &SMALL[..]].concat()));
    network.script(|_| Reaction::HangUp);
    let err = build(&network.client(None)).await.unwrap_err();
    assert!(err.is::<NoEntry>(), "{err}");
    let mut entries: Vec<_> = network.take().iter().map(|act| act.entry()).collect();
    assert_eq!(entries.len(), FAILURES);
    entries.sort_unstable();
    entries.dedup();
    assert_eq!(entries.len(), FAILURES, "a guard was tried again");
}
