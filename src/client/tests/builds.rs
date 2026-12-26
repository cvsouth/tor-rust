//! Attempts to build circuits that are slow or fail.

use super::super::attempts::{CIRCUITS, FAILURES, SLOW};
use super::super::log::testing::Logs;
use super::*;
use crate::circpool::Builder as _;
use crate::circuit::relay;
use crate::directory::testing::consensus;
use crate::directory::{Consensus, PortPolicy};
use crate::onion::NoEntry;

/// How long the client waits for an answer when it extends a circuit.
const NO_ANSWER: Duration = crate::circuit::CREATE_TIMEOUT;

/// Messages can be exchanged with a relay of an onion service before the circuit has streams.
#[tokio::test(start_paused = true)]
async fn circuits_for_onion_services() {
    let (network, client) = start();
    let target = network.relays[TARGET].info().unwrap();
    for target in [None, Some(&target)] {
        let built = client.build_for_onion(None, target).await.unwrap();
        let (path, hops) =
            (network.relays.iter().filter(|relay| built.path.contains(&relay.rsa_id)), built.circuit.hops());
        assert_eq!((path.count() + 1, hops), (hops, 3 + target.iter().count()));
        assert_eq!(*built.path.last().unwrap(), built.last_hop.rsa_id);
        assert!(built.last_hop.ed25519_id.is_some() && target.is_none_or(|target| *target == built.last_hop));

        let mut circuit = built.circuit;
        circuit.send(relay::ESTABLISH_RENDEZVOUS, &[0; 20]).await.unwrap();
        circuit.receive(relay::RENDEZVOUS_ESTABLISHED).await.unwrap();
    }
}

/// Circuits for a port end at an exit that allows it, and the others at one that allows the web ports.
#[tokio::test(start_paused = true)]
async fn exit_is_chosen_by_port() {
    let mut network = Network::new(&SMALL);
    let [web, ssh] = network.relays.get_disjoint_mut([7, 8]).unwrap().map(microdesc);
    (web.exit_policy, web.ipv6_policy) = (PortPolicy::parse("accept 80,443"), PortPolicy::parse("accept 443"));
    ssh.exit_policy = PortPolicy::parse("accept 22");
    let network = Arc::new(network);
    let pool = pool_builder(&network.client(None));
    for (port, allowed) in [(None, &[80, 443][..]), (Some(443), &[80, 443]), (Some(22), &[22])] {
        for _ in 0..5 {
            let (circuit, allows) = pool.build(port).await.unwrap();
            echo(&circuit).await.unwrap();
            for port in [22, 80, 443] {
                assert_eq!(allows(port), allowed.contains(&port), "{port}");
                assert_eq!(circuit.exit_allows_ipv6(port), port == 443 && allows(443), "{port}");
            }
        }
    }
    assert!(pool.has_exit(22) && !pool.has_exit(25) && pool.build(Some(25)).await.is_err());
}

/// One relay that does not answer does not hold up the build, nor any of eight at once.
#[tokio::test(start_paused = true)]
async fn unanswered_extend_does_not_hold_up_build() {
    for builds in [1, 8] {
        let (network, client) = start();
        let mut first = None;
        network.script(move |act| match act.extends_to() {
            Some(_) if *first.get_or_insert(act.circuit) == act.circuit => Reaction::Ignore,
            _ => Reaction::Answer,
        });
        let start = Instant::now();
        for circuit in at_once(builds, || Box::pin(build(&client))).await {
            echo(&circuit.unwrap()).await.unwrap();
        }
        assert_eq!(start.elapsed(), SLOW, "{builds} at once");
    }
}

/// An attempt that takes longer than most is not given up, and those that were started next to it leave no
/// circuits behind.
#[tokio::test(start_paused = true)]
async fn slow_connection_still_builds_circuits() {
    let (network, client) = start();
    let mut first = None;
    network.script(move |act| match act.extends_to() {
        // Until another attempt has begun
        Some((_, 2)) if *first.get_or_insert(act.circuit) == act.circuit => Reaction::After(SLOW + SECOND),
        Some((_, 2)) => Reaction::After(4 * SLOW),
        _ => Reaction::Answer,
    });
    let start = Instant::now();
    let circuit = build(&client).await.unwrap();
    assert_eq!(start.elapsed(), SLOW + SECOND);
    tokio::time::sleep(NO_ANSWER).await;
    let acts = network.take();
    let created: Vec<_> = acts.iter().filter(|act| act.is_create()).map(|act| act.circuit).collect();
    let has_ended = |id: &u32| acts.iter().any(|act| act.what == What::Destroy && act.circuit == *id);
    assert_eq!(created.iter().map(has_ended).collect::<Vec<_>>(), [false, true]);
    echo(&circuit).await.unwrap();
}

/// Attempts that fail before a guard has created a circuit are not replaced for as long as another one goes
/// on.
#[tokio::test(start_paused = true)]
async fn failed_attempts_are_limited() {
    let (network, client) = start();
    let guard = network.relays[0].clone();
    let mut logs = Logs::new();
    let broken = client.clone();
    network.script(move |act| match act.extends_to() {
        Some(_) => {
            // This attempt gets no answer, and all others fail for want of relays.
            broken.set_consensus(consensus(vec![guard.clone()]));
            Reaction::Ignore
        }
        None => Reaction::Answer,
    });
    let slow = tokio::spawn(build(&client));
    tokio::time::sleep(NO_ANSWER - SECOND).await;
    assert!(!slow.is_finished());
    assert_eq!(logs.debug().matches("circuit build attempt failed").count(), FAILURES);
    assert!(slow.await.unwrap().is_err());
}

/// How many attempts are made if none gets an answer. See `target_does_not_answer` for those that reach the
/// target.
#[tokio::test(start_paused = true)]
async fn slow_attempts_are_limited() {
    let (network, client) = start();
    network.script(|act| act.extends_to().map_or(Reaction::Answer, |_| Reaction::Ignore));
    let target = network.relays[TARGET].info().unwrap();
    for target in [None, Some(&target)] {
        let start = Instant::now();
        let err = client.build_for_onion(None, target).await.err().unwrap();
        assert!(!err.is::<NoEntry>(), "{err}");
        let created: Vec<_> = network.take().into_iter().filter(|act| act.is_create()).collect();
        assert_eq!(created.len(), CIRCUITS);
        assert_eq!(start.elapsed(), NO_ANSWER + (CIRCUITS as u32 - 1) * SLOW);
        tokio::time::sleep(NO_ANSWER).await;
    }
}

/// Circuits that relays refuse to extend are limited too.
#[tokio::test(start_paused = true)]
async fn refused_extends_are_limited() {
    let (network, client) = start();
    network.script(|act| match act.extends_to() {
        Some((_, 3)) => Reaction::RefusedByNext,
        _ => Reaction::Answer,
    });
    assert!(build(&client).await.is_err());
    assert_eq!(network.count(|act| act.is_create()), FAILURES);
}

/// A build goes on if the link to the guard dies while several of its circuits wait for an answer. On the
/// next link, the first circuit gets no answer either.
#[tokio::test(start_paused = true)]
async fn link_that_dies_is_one_failure() {
    let (network, client) = start();
    let (mut extends, mut silent) = (0, None);
    network.script(move |act| match act.extends_to() {
        None => Reaction::Answer,
        Some(_) if act.link == 0 => {
            extends += 1;
            if extends == FAILURES { Reaction::HangUp } else { Reaction::Ignore }
        }
        Some(_) if *silent.get_or_insert(act.circuit) == act.circuit => Reaction::Ignore,
        Some(_) => Reaction::Answer,
    });
    let start = Instant::now();
    echo(&build(&client).await.unwrap()).await.unwrap();
    assert_eq!((start.elapsed(), network.connections()), ((FAILURES as u32 - 1) * SLOW, 2));
}

/// Each attempt chooses an exit, and the circuit comes with the policy of its own one, whichever attempt was
/// the first to succeed.
#[tokio::test(start_paused = true)]
async fn circuit_has_policy_of_its_exit() {
    for (first_works, allowed, refused) in [(true, 22, 993), (false, 993, 22)] {
        let (network, client) = start();
        let with_policy = |policy: &str| -> Consensus {
            let mut relays = network.relays.clone();
            relays[7..9].iter_mut().for_each(|relay| microdesc(relay).exit_policy = PortPolicy::parse(policy));
            consensus(relays)
        };
        client.set_consensus(with_policy("accept 22,80,443"));
        let (mut first, later, builder) = (None, with_policy("accept 80,443,993"), client.clone());
        network.script(move |act| {
            if act.is_create() && *first.get_or_insert(act.circuit) == act.circuit {
                builder.set_consensus(later.clone()); // The other attempts begin only after this
            }
            let is_first = first == Some(act.circuit);
            match act.extends_to() {
                Some((_, 2)) if is_first && first_works => Reaction::After(2 * SLOW),
                Some((_, 2)) if is_first != first_works => Reaction::Ignore,
                _ => Reaction::Answer,
            }
        });
        let (_, allows) = pool_builder(&client).build(None).await.unwrap();
        assert!(allows(allowed) && !allows(refused), "the first attempt works: {first_works}");
        assert!(network.count(|act| act.is_create()) > 1);
    }
}

/// Which errors say that the client did not get past its guard. The client for onion services gives up on a
/// target after any other.
#[tokio::test(start_paused = true)]
async fn no_entry() {
    let target = TARGET;
    for to_target in [false, true] {
        for (name, no_entry) in [
            ("offline", true),
            ("no guard to try yet", true),
            ("consensus out of date", true),
            ("relay refuses", false),
        ] {
            let (network, client) = start();
            match name {
                "consensus out of date" => {
                    let mut old = network.consensus();
                    old.valid_until = crate::internal::clock::now() - Duration::from_secs(25 * 3600);
                    client.set_consensus(old);
                }
                "relay refuses" => network.script(move |act| match act.extends_to() {
                    Some((to, _)) if !to_target || to == target => Reaction::Refuse,
                    _ => Reaction::Answer,
                }),
                _ => network.script(|_| Reaction::Refuse),
            }
            if name == "no guard to try yet" {
                assert!(build(&client).await.is_err());
            }
            let relay = to_target.then(|| network.relays[target].info().unwrap());
            let err = client.build_for_onion(None, relay.as_ref()).await.err().unwrap();
            assert_eq!(err.is::<NoEntry>(), no_entry, "{name}, to a target: {to_target}: {err}");
        }
    }
}
