//! The servers that clients without bridges get their documents from.

use data_encoding::BASE64_NOPAD;
use sha2::{Digest, Sha256};

use super::super::bootstrap::MAX_CACHES;
use super::super::dirserver::Kind;
use super::super::refresh::testing::{HOUR, hourly, midnight, routes};
use super::*;
use crate::directory::testing::{microdesc_document, ok, relay};
use crate::directory::{AUTHORITIES, Cache, MICRODESCS_PER_REQUEST, fetch_consensus};
use crate::internal::clock::{fake, now};
use crate::internal::outgoing;

const CONSENSUS: &str = "/tor/status-vote/current/consensus-microdesc";

/// The authorities are left alone unless the client has no live consensus, and they come after the caches.
#[tokio::test(start_paused = true)]
async fn authorities_are_the_last_resort() {
    let _clock = fake::set(midnight());
    let (caches, authorities) = ([Kind::Cache; MAX_CACHES], [Kind::Authority; AUTHORITIES.len()]);
    for (age, want) in [
        (None, authorities.to_vec()), // The first start
        (Some(HOUR), caches.to_vec()),
        (Some(4 * HOUR), [&caches[..], &authorities].concat()), // It has expired an hour ago
        (Some(28 * HOUR), authorities.to_vec()),
    ] {
        let client = Arc::new(Builder::new(None, routes(|| true)));
        if let Some(age) = age {
            let mut consensus = hourly(now() - age);
            consensus.relays = vec![relay(1, "")];
            client.set_consensus(consensus);
        }
        let servers = client.consensus_servers();
        assert_eq!(servers.iter().map(|server| server.kind).collect::<Vec<_>>(), want, "{age:?}");
    }
}

/// Requests to directory caches share the connection to the guard, and none leaves its circuit open.
#[tokio::test(start_paused = true)]
async fn circuits_to_caches_end() {
    let (network, client) = start();
    let mut servers = client.directory_caches(3);
    assert_eq!(servers.len(), 3);
    for server in &mut servers {
        *network.directory.lock().unwrap() = Box::new(|_, _, _| ok(b"a document"));
        let circuit = server.circuit().await.unwrap();
        assert_eq!(fetch_consensus(&circuit).await.unwrap(), b"a document");
        let count = |what| network.count(|act| act.what == what);
        assert_eq!((count(What::Create(crate::cell::CREATE2)), count(What::Destroy)), (1, 0));
        drop(circuit);
        settle().await;
        assert_eq!(network.take().last().unwrap().what, What::Destroy);
    }
    assert_eq!(network.connections(), 1);
}

/// A client whose cached consensus has expired or lacks some microdescriptors asks directory caches over
/// circuits through its guard, if it can build these.
#[tokio::test(start_paused = true)]
async fn used_at_the_start() {
    const EXIT: usize = 7;
    let _clock = fake::set(midnight());
    // The authorities do not answer.
    let _replaced = outgoing::replace(Arc::new(|_, _| Box::pin(async { Err(std::io::ErrorKind::TimedOut.into()) })));
    let mut network = Network::new(&["Guard", "", "", "", "", "", "", "Exit"]);
    network.relays[3].bandwidth = 1; // So that the client can build most paths without it
    let network = Arc::new(network);
    *network.published.lock().unwrap() = b"not a consensus".into();
    let digest = Sha256::digest(microdesc_document(network.relays[3].microdesc.as_ref().unwrap()));
    let wanted = format!("/tor/micro/d/{}", BASE64_NOPAD.encode(&digest));
    for (name, age, lacks, starts, want) in [
        ("expired", 10 * HOUR, None, false, [CONSENSUS, "/tor/keys/all"].repeat(MAX_CACHES)),
        ("one is missing", HOUR, Some(3), true, vec![&*wanted]),
        ("too few to build circuits", 10 * HOUR, Some(EXIT), false, vec![]),
    ] {
        let mut client = Builder::new(None, routes(|| true));
        network.serve(&mut client);
        let client = Arc::new(client);
        let mut consensus = network.known_consensus_from(now() - age);
        if let Some(relay) = lacks {
            consensus.relays[relay].microdesc = None;
        }
        network.take();
        let started = client.bootstrap(Some(consensus)).await;
        assert_eq!(started.is_ok(), starts, "{name}: {started:?}");
        let acts = network.take();
        let requests = acts.iter().filter_map(|act| match &act.what {
            What::Request(request) => {
                assert_eq!(act.path.len(), 3);
                Some(request.split(' ').nth(1).unwrap())
            }
            _ => None,
        });
        assert_eq!(requests.collect::<Vec<_>>(), want, "{name}");
        if starts {
            assert!(client.consensus().relays.iter().all(|relay| relay.microdesc.is_some()), "{name}");
        }
    }
}

/// What the first caches do not have is fetched from another one, and nothing is fetched again after a
/// restart.
#[tokio::test(start_paused = true)]
async fn rest_is_fetched() {
    let _clock = fake::set(midnight());
    let (network, _) = start();
    let dir = tempfile::tempdir().unwrap();
    let client = network.client(Some(dir.path()));
    let requests = || network.take().iter().filter(|act| matches!(act.what, What::Request(_))).count();
    let known = network.known_consensus_from(now());
    let lacks = |consensus: &Consensus| consensus.relays.iter().filter(|relay| relay.microdesc.is_none()).count();

    let mut consensus = known.clone();
    consensus.relays[3].microdesc = None;
    client.fetch_rest(&mut consensus).await;
    assert_eq!((requests(), lacks(&consensus)), (1, 0));
    let mut restarted = known.clone();
    restarted.relays.iter_mut().for_each(|relay| relay.microdesc = None);
    Cache::new(Some(dir.path().into())).load_microdescs(&mut restarted.relays);
    assert_eq!(lacks(&restarted), 0);

    // One cache is asked for a limited number.
    for _ in 0..2 * MICRODESCS_PER_REQUEST {
        consensus.relays.push(Relay {
            microdesc: None,
            microdesc_digest: Some(rand::random()),
            ..known.relays[3].clone()
        });
    }
    client.fetch_rest(&mut consensus).await;
    assert_eq!(requests(), 3);
}
