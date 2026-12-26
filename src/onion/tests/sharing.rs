//! Which streams share a circuit, for how long, and what the client remembers of a service.

use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::ToSpan;

use super::*;
use crate::stream::EndError;

/// All who ask for a service at the same time wait for the same circuit, and later ones use that too.
#[tokio::test(start_paused = true)]
async fn one_circuit_for_all() {
    let test = Test::new(3).await;
    let address = test.network.state().service.address();
    let mut streams = JoinSet::new();
    for i in 0..30 {
        // There are other ways to write the address.
        let address = if i % 2 == 0 { address.clone() } else { format!("www.{}", address.to_uppercase()) };
        let client = test.client.clone();
        streams.spawn(async move { echo(&mut client.connect(&address, 80, None).await.unwrap()).await });
    }
    streams.join_all().await;
    test.visit("").await;
    assert_eq!((test.network.visits(), test.network.open().await), ((1, 1), 1));
    test.end().await;
}

/// Streams with different tokens share nothing that the service or an HSDir could see.
#[tokio::test(start_paused = true)]
async fn isolation() {
    let test = Test::new(3).await;
    for (n, token) in ["", "a", "b"].into_iter().enumerate() {
        test.visit(token).await;
        test.visit(token).await;
        assert_eq!((test.network.visits(), test.network.open().await), ((n + 1, n + 1), n + 1));
    }
    test.end().await;
}

/// A circuit gets new streams until 10 minutes after the last of them. Those that it has then go on.
#[tokio::test(start_paused = true)]
async fn old_circuits() {
    let test = Test::new(3).await;
    let mut first = test.connect("").await.unwrap();
    for _ in 0..3 {
        sleep(10 * MINUTE - SECOND).await;
        test.visit("").await;
    }
    assert_eq!(test.network.visits(), (1, 1));
    sleep(10 * MINUTE).await;
    let mut second = test.connect("").await.unwrap();
    assert_eq!((test.network.visits(), test.network.open().await), ((2, 1), 2)); // The descriptor is still good
    echo(&mut first).await;
    echo(&mut second).await;

    // One without streams ends when it gets no more.
    drop((first, second));
    sleep(2 * MINUTE).await;
    assert_eq!(test.network.open().await, 1);
    sleep(8 * MINUTE - SECOND).await;
    assert_eq!(test.network.open().await, 1);
    sleep(SECOND).await;
    assert_eq!(test.network.open().await, 0);
    test.end().await;
}

/// A circuit can end, or its link can be one that the client does not want to use any more.
#[tokio::test(start_paused = true)]
async fn circuits_that_take_no_streams() {
    let test = Test::new(3).await;
    let mut stream = test.connect("").await.unwrap();
    test.network.destroy_circuits().await;
    let mut first = test.connect("").await.unwrap();
    assert_eq!((test.network.visits(), test.network.open().await), ((2, 1), 1));
    assert!(stream.read_u8().await.is_err());

    test.network.supersede();
    let mut second = test.connect("").await.unwrap();
    assert_eq!((test.network.visits(), test.network.open().await), ((3, 1), 2));
    assert_eq!(test.network.state().begins.len(), 3);
    echo(&mut first).await;
    echo(&mut second).await;
    drop((first, second));
    sleep(2 * MINUTE).await;
    assert_eq!(test.network.open().await, 1);
    // This one has no streams, and nothing of an upload can be on its way any more.
    test.network.supersede();
    test.visit("").await;
    assert_eq!((test.network.visits(), test.network.open().await), ((4, 1), 1));
    test.end().await;
}

/// If the service does not answer in time, the circuit may be dead, and there is one more try on another one. That goes
/// on for as long as there is time: the server behind the service may be slow.
#[tokio::test(start_paused = true)]
async fn service_does_not_answer() {
    let test = Test::new(3).await;
    test.network.react(|ask, n| match (ask, n) {
        (Ask::Stream, 1) => USUAL,
        (Ask::Stream, 3) => late(79),
        (Ask::Stream, _) => SILENCE,
        _ => USUAL,
    });
    let mut stream = test.connect("").await.unwrap();
    assert_eq!((test.visit("").await, test.network.visits()), ((30 + 79) * SECOND, (2, 1)));
    echo(&mut stream).await; // The first circuit is not dead

    let (err, took) = test.fail("").await;
    assert_eq!((err.to_string().as_str(), took), ("stream begin: the onion service does not answer", 110 * SECOND));
    assert_eq!((test.network.visits(), test.network.asked(Ask::Stream)), ((3, 1), 5));
    drop(stream);
    test.end().await;
}

/// A caller whose time is up while the service has some left does not take the circuit from others.
#[tokio::test(start_paused = true)]
async fn too_little_time_for_the_service() {
    let test = Test::new(3).await;
    test.network.builds(|target| (if target.is_none() { 100 * SECOND } else { Duration::ZERO }, Ok(())));
    test.network.react(|ask, n| if ask == Ask::Stream && n == 1 { SILENCE } else { USUAL });
    assert_eq!(test.fail("").await.1, 110 * SECOND);
    test.visit("").await;
    assert_eq!((test.network.visits(), test.network.asked(Ask::Stream)), ((1, 1), 2));
    test.end().await;
}

/// That says nothing about the circuit, so others go on using it.
#[tokio::test(start_paused = true)]
async fn service_refuses_a_stream() {
    let test = Test::new(3).await;
    let refuse = || Reaction::Only(vec![now(relay::END, &[EndError::CONNECT_REFUSED])]);
    test.network.react(move |ask, n| if ask == Ask::Stream && n == 2 { refuse() } else { USUAL });
    test.visit("").await;
    let (err, took) = test.fail("").await;
    assert_eq!((err.find::<EndError>().unwrap().reason, took), (EndError::CONNECT_REFUSED, Duration::ZERO));
    test.visit("").await;
    assert_eq!((test.network.visits(), test.network.asked(Ask::Stream)), ((1, 1), 3));
    test.end().await;
}

/// A service can replace its introduction points at any time. Half of the attempts find out, and the others are for
/// the new ones. HSDirs cannot bring back an older descriptor.
#[tokio::test(start_paused = true)]
async fn new_introduction_points() {
    for old_lets_in in [true, false] {
        let test = Test::new(6).await;
        test.visit("").await;
        let old = {
            let state = &mut *test.network.state();
            state.service.revision -= 1;
            if !old_lets_in {
                state.service.clients = vec![PublicKey::from(&StaticSecret::random())];
            }
            let old = state.service.descriptor(&state.consensus);
            state.service.clients.clear();
            state.service.revision += 2;
            state.service.intro_points = vec![test.network.intro_point(50)];
            old
        };
        test.network.destroy_circuits().await;
        let gone = Arc::new(AtomicUsize::new(0));
        let count = gone.clone();
        test.network.builds(move |target| match target {
            Some(target) if kind(Some(target)) == Some(INTRO) && target.rsa_id != [50; 20] => {
                count.fetch_add(1, Ordering::Relaxed);
                down()
            }
            _ => WORKS,
        });
        test.network.react(move |ask, n| match ask {
            Ask::Descriptor if n < 4 => Reaction::Only(serve(&old)),
            _ => USUAL,
        });
        test.visit("").await;
        assert_eq!((test.network.visits(), gone.load(Ordering::Relaxed)), ((2, 4), 3));
        // From now on, the client has the new one.
        test.network.destroy_circuits().await;
        test.visit("").await;
        assert_eq!((test.network.visits(), gone.load(Ordering::Relaxed)), ((3, 4), 3));
        test.end().await;
    }
}

/// If the introduction points only failed for a while, the HSDirs still have the descriptor that the client knows.
#[tokio::test(start_paused = true)]
async fn same_introduction_points() {
    let test = Test::new(3).await;
    test.visit("").await;
    test.network.destroy_circuits().await;
    test.network.react(|ask, n| match ask {
        Ask::Introduction if n < 5 => Reaction::Only(vec![now(relay::INTRODUCE_ACK, &[0, 1, 0])]),
        _ => USUAL,
    });
    test.visit("").await;
    assert_eq!(test.network.visits(), (5, 2));
    test.end().await;
}

/// In the next time period, the service has other keys, and other HSDirs.
#[tokio::test(start_paused = true)]
async fn new_time_period() {
    let test = Test::new(3).await;
    test.visit("").await;
    test.network.destroy_circuits().await;
    Arc::make_mut(&mut test.network.state().consensus).valid_after += 24.hours();
    test.visit("").await;
    assert_eq!(test.network.visits(), (2, 2));
    test.end().await;
}

/// All who wait for the same circuit get the error, and the next one tries again.
#[tokio::test(start_paused = true)]
async fn failure() {
    let test = Test::new(3).await;
    test.network.builds(|_| (SECOND, Err(Error::msg("the relay is down"))));
    let callers: JoinSet<_> = (0..5).map(|_| test.connect("")).collect();
    for result in callers.join_all().await {
        let text = "resolve onion service: failed to fetch descriptor from all HSDirs: \
                    build circuit to HSDir: build circuit: the relay is down";
        assert_eq!(result.unwrap_err().to_string(), text);
    }
    assert_eq!(test.network.circuits(), 3 + 6); // The three from before the client knows the HSDirs, and one for each
    test.network.builds(|_| WORKS);
    test.visit("").await;
    test.end().await;
}
