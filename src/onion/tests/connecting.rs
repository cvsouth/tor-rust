//! How an attempt to connect to a service deals with relays that do not do their part.

use std::collections::HashSet;

use super::testing::TestService;
use super::*;

/// Returns the reaction of an introduction point that does not know the service.
fn refuse() -> Reaction {
    Reaction::Only(vec![now(relay::INTRODUCE_ACK, &[0, 1, 0])])
}

#[tokio::test(start_paused = true)]
async fn connects() {
    let test = Test::new(3).await;
    test.network.react(|ask, _| if ask == Ask::Visit { late(10) } else { USUAL });
    let waiting = async {
        sleep(SECOND).await;
        // As with C Tor, the circuit to the introduction point ends as soon as that has answered.
        assert_eq!((test.network.visits(), test.network.open().await), ((1, 1), 1));
    };
    assert_eq!(tokio::join!(test.visit(""), waiting).0, 10 * SECOND);
    assert_eq!(test.network.open().await, 1);
    {
        let (state, relay) = (test.network.state(), test.network.rendezvous_point());
        // Services look only at the port.
        assert_eq!(state.begins, [b":80\0"]);
        // The service learns the rendezvous point's key, its IPv4 address, its two identities and its IPv6 address.
        let point = [&[0, 1, 0, 32][..], &relay.ntor_key, &[4, 0, 6, 198, 51, 100, 9]].concat();
        assert_eq!(state.introduced[0][20..][..point.len()], point);
    }
    test.end().await;
}

/// HSDirs are not trusted. A bad answer of one is treated like none.
#[tokio::test(start_paused = true)]
async fn bad_answers_of_hs_dirs() {
    for (name, bad) in [
        ("not found", 6),
        ("not found", 2),
        ("garbage", 2),
        ("of another service", 6),
        ("no introduction points", 2),
        ("too long", 2),
    ] {
        let test = Test::new(1).await;
        let answer = {
            let state = &mut *test.network.state();
            match name {
                "not found" => not_found(),
                "garbage" => serve("hs-descriptor 3\nsignature AAAA\n"),
                "of another service" => {
                    let other = TestService::new([test.network.rendezvous_point()]);
                    serve(&other.descriptor(&state.consensus))
                }
                "no introduction points" => {
                    let points = std::mem::take(&mut state.service.intro_points);
                    let answer = serve(&state.service.descriptor(&state.consensus));
                    state.service.intro_points = points;
                    answer
                }
                _ => serve(&"x".repeat(50_000)),
            }
        };
        test.network.react(move |ask, n| match ask {
            Ask::Descriptor if n <= bad => Reaction::Only(answer.clone()),
            _ => USUAL,
        });
        if bad == 2 {
            test.visit("").await;
            assert_eq!(test.network.visits(), (1, 3), "{name}");
        } else {
            let (err, _) = test.fail("").await;
            let text = "resolve onion service: failed to fetch descriptor from all HSDirs: ";
            assert!(err.to_string().starts_with(text), "{name}: {err}");
            assert_eq!(test.network.visits(), (0, 6), "{name}");
            // Each HSDir gets one of the circuits, and no more are built.
            let targets = test.network.state().targets.clone();
            assert_eq!((test.network.circuits(), HashSet::<_>::from_iter(targets).len()), (6, 6), "{name}");
        }
        test.end().await;
    }
}

/// The order is random, so that no one relay is always the first to know of a visit.
#[tokio::test(start_paused = true)]
async fn order_is_random() {
    let test = Test::new(6).await;
    for token in 0..12 {
        test.visit(&token.to_string()).await;
    }
    let targets = test.network.state().targets.clone();
    assert_eq!(targets.len(), 24);
    for kind in [HS_DIR, INTRO] {
        let different: HashSet<_> = targets.iter().filter(|addr| addr.ip().octets()[0] == kind).collect();
        assert!(different.len() > 1, "{targets:?}");
    }
    test.end().await;
}

/// The consensus says how long a descriptor can be. Services keep below that, and C Tor takes none that is as long.
#[tokio::test(start_paused = true)]
async fn length_of_descriptor() {
    for (more, works) in [(0, false), (1, true)] {
        let test = Test::new(3).await;
        {
            let state = &mut *test.network.state();
            let len = state.service.descriptor(&state.consensus).len() as i64;
            Arc::make_mut(&mut state.consensus).params.insert("HSV3MaxDescriptorSize".into(), len + more);
        }
        assert_eq!(test.connect("").await.is_ok(), works);
        assert_eq!(test.network.asked(Ask::Descriptor), if works { 1 } else { 6 });
        test.end().await;
    }
}

/// If an introduction does not lead to the service, there is another one, with a new rendezvous point: the service
/// drops one that repeats a cookie as a replay.
#[tokio::test(start_paused = true)]
async fn introductions_that_fail() {
    let ack = |body: &[u8]| Some(Reaction::Only(vec![now(relay::INTRODUCE_ACK, body)]));
    let first = |command, body: &[u8]| Some(Reaction::After(vec![now(command, body)]));
    let only = |command, body: &[u8]| Some(Reaction::Only(vec![now(command, body)]));
    // What the first introduction point does, what comes on the circuit to the first rendezvous point, and how long
    // it takes until the client gives up.
    for (name, introduction, visit, wait) in [
        ("refused", ack(&[0, 1, 0]), None, 0),
        ("refused with the first byte", ack(&[1, 0, 0]), None, 0),
        ("no status", ack(&[]), None, 0),
        ("half a status", ack(&[0]), None, 0),
        ("no number of extensions", ack(&[0, 0]), None, 0),
        ("an extension is missing", ack(&[0, 0, 1]), None, 0),
        ("an extension without a length", ack(&[0, 0, 1, 9]), None, 0),
        ("an extension is cut off", ack(&[0, 0, 2, 9, 1, 7, 9, 2, 7]), None, 0),
        ("another message", only(relay::RENDEZVOUS_ESTABLISHED, b""), None, 0),
        ("SENDME for nothing", first(relay::SENDME, b""), Some(SILENCE), 0),
        ("circuit ends", Some(Reaction::Destroy), None, 0),
        ("no answer", Some(SILENCE), None, 30),
        ("only unknown messages", only(99, b""), None, 30),
        ("the service does not come", None, Some(SILENCE), 20),
        ("the service does not know the keys", None, only(relay::RENDEZVOUS2, &[7; 64]), 0),
        ("established twice", None, first(relay::RENDEZVOUS_ESTABLISHED, b""), 0),
        ("acknowledged by the rendezvous point", None, first(relay::INTRODUCE_ACK, &[0; 3]), 0),
        ("extended", None, first(relay::EXTENDED2, &[0; 66]), 0),
        ("circuit to the rendezvous point ends", None, Some(Reaction::Destroy), 0),
    ] {
        let test = Test::new(3).await;
        let (mut introduction, mut visit) = (introduction, visit);
        test.network.react(move |ask, _| {
            let first = match ask {
                Ask::Introduction => introduction.take(),
                Ask::Visit => visit.take(),
                _ => None,
            };
            first.unwrap_or(USUAL)
        });
        assert_eq!(test.visit("").await, wait * SECOND, "{name}");
        assert_eq!((test.network.visits(), test.network.asked(Ask::Rendezvous)), ((2, 1), 2), "{name}");
        let targets = test.network.state().targets.clone();
        assert_ne!(targets[1], targets[2], "{name}: the same introduction point twice");
        assert_eq!(test.network.open().await, 1, "{name}: not only the circuit to the service is open");
        test.end().await;
    }
}

/// None of this keeps the first introduction from leading to the service, as it does not with C Tor.
#[tokio::test(start_paused = true)]
async fn unusual_messages() {
    // Relays can send padding on any circuit, and messages that this client does not know.
    let ignored = || Reaction::After(vec![now(PADDING, &[1; 9]), now(99, b"x"), now(relay::DATA, b"x")]);
    let extensions = [0, 0, 2, 9, 0, 9, 2, 7, 7, 1];
    for (name, asked, reaction, visit) in [
        ("padding of an introduction point", Ask::Introduction, ignored(), 1),
        ("padding of a rendezvous point", Ask::Rendezvous, ignored(), 0),
        ("padding before the service comes", Ask::Visit, ignored(), 0),
        ("extensions", Ask::Introduction, Reaction::After(vec![now(relay::INTRODUCE_ACK, &extensions)]), 1),
        ("the introduction point is slow", Ask::Introduction, late(29), 30),
        ("the service is faster", Ask::Introduction, late(29), 28),
        ("the introduction point never answers", Ask::Introduction, late(3600), 0),
    ] {
        let test = Test::new(3).await;
        let mut reaction = Some(reaction);
        test.network.react(move |ask, _| match ask {
            _ if ask == asked => reaction.take().unwrap(),
            Ask::Visit => late(visit),
            _ => USUAL,
        });
        assert_eq!(test.visit("").await, visit as u32 * SECOND, "{name}");
        assert_eq!((test.network.visits(), test.network.open().await), ((1, 1), 1), "{name}");
        test.end().await;
    }
}

/// Circuits are begun before it is known where they are to end, so a visit waits only once for the relays that they
/// have in common.
#[tokio::test(start_paused = true)]
async fn circuits_in_advance() {
    let test = Test::new(3).await;
    test.network.state().times = (3 * SECOND, SECOND);
    assert_eq!((test.visit("").await, test.network.circuits()), ((3 + 1 + 1) * SECOND, 3));
    test.network.destroy_circuits().await;
    // The client has the descriptor now.
    assert_eq!((test.visit("").await, test.network.circuits()), ((3 + 1) * SECOND, 3 + 2));
    test.end().await;

    // No circuit is extended to a relay that is on it, so this takes another one.
    let test = Test::new(3).await;
    {
        let state = &mut *test.network.state();
        state.times = (3 * SECOND, SECOND);
        state.path = state.consensus.relays.iter().map(|relay| relay.rsa_id).collect();
    }
    assert_eq!((test.visit("").await, test.network.circuits()), ((3 + 3 + 1 + 1) * SECOND, 4));
    test.end().await;

    // Nobody waits for one that is not needed.
    let test = Test::new(3).await;
    Arc::make_mut(&mut test.network.state().consensus).relays.truncate(2);
    let mut begun = 0;
    test.network.builds(move |target| {
        begun += usize::from(target.is_none());
        (if target.is_none() && begun == 3 { MINUTE } else { Duration::ZERO }, Ok(()))
    });
    test.network.react(|_, _| Reaction::Only(not_found()));
    assert_eq!(test.fail("").await.1, Duration::ZERO);
    assert_eq!((test.network.open().await, test.network.building(), test.network.circuits()), (0, 0, 3));
    test.end().await;

    // They can be lost before the client needs them. That is not the fault of the HSDir.
    let test = Test::new(3).await;
    let start = Instant::now();
    test.network.builds(move |_| match start.elapsed() {
        Duration::ZERO => (SECOND, Ok(())),
        time if time < 20 * SECOND => offline(),
        _ => WORKS,
    });
    let took = test.visit("").await;
    assert!(took >= 20 * SECOND && took <= 21 * SECOND, "{took:?}");
    let targets = test.network.state().targets.clone();
    let hs_dirs: HashSet<_> = targets.iter().filter(|addr| addr.ip().octets()[0] == HS_DIR).collect();
    assert!(hs_dirs.len() == 1 && test.network.visits() == (1, 1), "{targets:?}");
    test.end().await;
}

/// A rendezvous point that was not made known to the service is good for the next introduction point.
#[tokio::test(start_paused = true)]
async fn introduction_points_are_down() {
    let test = Test::new(3).await;
    let mut tried = 0;
    test.network.builds(move |target| {
        tried += usize::from(kind(target) == Some(INTRO));
        if kind(target) == Some(INTRO) && tried < 3 { down() } else { WORKS }
    });
    test.visit("").await;
    assert_eq!((test.network.visits(), test.network.asked(Ask::Rendezvous)), ((1, 1), 1));
    test.end().await;

    let test = Test::new(20).await;
    test.network.builds(|target| if kind(target) == Some(INTRO) { down() } else { WORKS });
    let (err, took) = test.fail("").await;
    assert_eq!(
        err.to_string(),
        "all introduction points failed: build intro circuit: build circuit: the relay is down"
    );
    assert_eq!((took, test.network.circuits(), test.network.open().await), (Duration::ZERO, 2 + 6, 0));
    test.end().await;
}

/// The circuit to the introduction point is kept for the next rendezvous point.
#[tokio::test(start_paused = true)]
async fn rendezvous_points_fail() {
    let test = Test::new(1).await;
    test.network.state().times = (3 * SECOND, SECOND);
    test.network.react(|ask, n| if ask == Ask::Rendezvous && n < 3 { Reaction::Destroy } else { USUAL });
    assert_eq!(test.visit("").await, (3 + 1 + 1 + 2 * 3) * SECOND);
    assert_eq!((test.network.visits(), test.network.circuits()), ((1, 1), 5));

    test.network.react(|ask, _| if ask == Ask::Rendezvous { Reaction::Destroy } else { USUAL });
    let (err, _) = test.fail("other").await;
    assert!(err.to_string().starts_with("all introduction points failed: receive RENDEZVOUS_ESTABLISHED: "), "{err}");
    assert_eq!((test.network.visits(), test.network.circuits()), ((1, 2), 5 + 2 + 6));
    test.end().await;
}

/// The service writes the list of introduction points, so that does not decide what a visit costs.
#[tokio::test(start_paused = true)]
async fn number_of_introductions_is_limited() {
    let test = Test::new(20).await;
    test.network.react(|ask, _| if ask == Ask::Introduction { refuse() } else { USUAL });
    let (err, took) = test.fail("").await;
    assert_eq!(err.to_string(), "all introduction points failed: INTRODUCE_ACK status=1 (non-zero)");
    assert_eq!((took, test.network.visits(), test.network.open().await), (Duration::ZERO, (6, 1), 0));
    assert_eq!(test.network.circuits(), 1 + 2 * 6);
    test.end().await;
}

/// A relay that does not answer does not hold up the others for long.
#[tokio::test(start_paused = true)]
async fn silent_relays() {
    // No circuit can be built to the first HSDir and the first introduction point.
    let test = Test::new(3).await;
    let mut tried = HashSet::new();
    test.network.builds(move |target| match kind(target) {
        Some(kind) if tried.insert(kind) => (MINUTE, Ok(())),
        _ => WORKS,
    });
    assert_eq!(test.visit("").await, 2 * 15 * SECOND);
    test.end().await;

    let trickle = || Reaction::Only((0..60).map(|_| (7 * SECOND, relay::DATA, b"x".to_vec())).collect());
    for (asked, reaction, wait) in
        [(Ask::Descriptor, SILENCE, 20), (Ask::Descriptor, trickle(), 30), (Ask::Rendezvous, SILENCE, 30)]
    {
        let test = Test::new(1).await;
        let mut reaction = Some(reaction);
        test.network.react(move |ask, _| if ask == asked { reaction.take().unwrap_or(USUAL) } else { USUAL });
        assert_eq!(test.visit("").await, wait * SECOND, "{asked:?}");
        assert_eq!(test.network.asked(asked), 2);
        test.end().await;
    }

    // There is time for all introductions, even if the service only comes at the last one.
    let test = Test::new(6).await;
    test.network.react(|ask, n| if ask == Ask::Visit && n < 6 { SILENCE } else { USUAL });
    assert_eq!(test.visit("").await, 5 * 20 * SECOND);
    test.end().await;
}

/// The error says why.
#[tokio::test(start_paused = true)]
async fn time_is_up() {
    for (asked, reason) in [
        (Some(Ask::Visit), ": receive RENDEZVOUS2: no answer within 20s"),
        (Some(Ask::Descriptor), ": /tor/hs/3/<blinded key>: the directory request has timed out"),
        (None, ""), // The builds of all circuits to rendezvous points hang
    ] {
        let test = Test::new(6).await;
        test.network.react(move |ask, _| if Some(ask) == asked { SILENCE } else { USUAL });
        if asked.is_none() {
            test.network.builds(|target| if target.is_none() { (60 * MINUTE, Ok(())) } else { WORKS });
        }
        let (err, took) = test.fail("").await;
        assert_eq!((err.to_string(), took), (format!("gave up after 110s{reason}"), 110 * SECOND));
        assert_eq!(test.network.open().await, 0);
        test.end().await;
    }
}

/// If the service has a client key, the next HSDir may have a newer descriptor, that lets this client in.
#[tokio::test(start_paused = true)]
async fn services_with_client_keys() {
    let (alice, bob) = (StaticSecret::random(), StaticSecret::random());
    let test = Test::new(3).await;
    test.network.state().service.clients = vec![PublicKey::from(&StaticSecret::random()), PublicKey::from(&alice)];
    let (err, _) = test.fail("").await;
    assert!(err.is::<NeedsClientKey>(), "{err}");
    test.network.state().client_key = Some(bob);
    let (err, _) = test.fail("").await;
    assert!(err.is::<WrongClientKey>(), "{err}");
    assert_eq!((test.network.visits(), test.network.open().await), ((0, 4), 0));
    // The next attempt uses a key that was not there before. Those with other tokens still share nothing.
    test.network.state().client_key = Some(alice);
    for (n, token) in ["", "a"].into_iter().enumerate() {
        test.visit(token).await;
        assert_eq!(test.network.visits(), (1 + n, 5 + n));
    }
    test.end().await;

    // The revisions of the descriptors, in the order in which the client asks for them. With `true`, the descriptor
    // lets the client in. The other HSDirs have none.
    for (name, descriptors, works, asked) in [
        ("first has an old one", &[(5, false), (6, true)][..], true, 2),
        ("changed twice in a second", &[(5, false), (5, true)], true, 2),
        ("others have none", &[(0, false), (5, false), (0, false), (0, false), (6, true)], true, 5),
        ("not let in", &[(5, false), (5, false), (6, true)], false, 2),
        ("not let in, second is newer", &[(5, false), (6, false), (7, true)], false, 2),
        ("no longer let in", &[(6, false), (5, true), (7, true)], false, 2),
        ("only one HSDir knows it", &[(5, false)], false, 6),
    ] {
        // Whether the client has a key must not show.
        for has_key in [true, false] {
            let test = Test::new(3).await;
            let key = StaticSecret::random();
            let mut answers = {
                let state = &mut *test.network.state();
                state.client_key = has_key.then(|| key.clone());
                let answer = |&(revision, lets_in)| {
                    let client = if lets_in { key.clone() } else { StaticSecret::random() };
                    state.service.clients = vec![PublicKey::from(&client)];
                    state.service.revision = revision;
                    if revision > 0 { serve(&state.service.descriptor(&state.consensus)) } else { not_found() }
                };
                descriptors.iter().map(answer).collect::<Vec<_>>().into_iter()
            };
            test.network.react(move |ask, _| match ask {
                Ask::Descriptor => Reaction::Only(answers.next().unwrap_or_else(not_found)),
                _ => USUAL,
            });
            match test.connect("").await {
                Ok(_) => assert!(works && has_key, "{name}"),
                Err(err) if has_key => assert!(!works && err.is::<WrongClientKey>(), "{name}: {err}"),
                Err(err) => assert!(err.is::<NeedsClientKey>(), "{name}: {err}"),
            }
            assert_eq!(test.network.asked(Ask::Descriptor), asked, "{name}, has a key: {has_key}");
            test.end().await;
        }
    }
}
