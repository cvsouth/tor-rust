//! What goes on when callers do not wait any more, and when the client is dropped.

use super::*;
use crate::stream::EndError;

/// A test in which each circuit needs 3 seconds, and a target another one.
async fn slow() -> Test {
    let test = Test::new(3).await;
    test.network.state().times = (3 * SECOND, SECOND);
    test
}

/// The attempt goes on for 2 seconds. That is time for one more HSDir at the most.
#[tokio::test(start_paused = true)]
async fn attempt_without_callers() {
    for (after, hs_dirs) in [(500, 0), (3500, 2)] {
        let test = slow().await;
        test.network.react(|_, _| Reaction::Only(not_found()));
        test.leave("", Duration::from_millis(after)).await;
        sleep(2 * SECOND - Duration::from_millis(1)).await;
        assert!(test.network.building() > 0);
        sleep(Duration::from_millis(1)).await;
        assert_eq!((test.network.open().await, test.network.building()), (0, 0));
        assert_eq!(tasks(), test.tasks + 1, "the attempt goes on");
        sleep(MINUTE).await;
        assert_eq!((test.network.circuits(), test.network.visits()), (3, (0, hs_dirs)));
        test.end().await;
    }
}

/// Those who come back soon find the same attempt, and what it found out is there for later ones too.
#[tokio::test(start_paused = true)]
async fn callers_who_come_back() {
    let test = slow().await;
    let start = Instant::now();
    test.leave("", SECOND / 2).await;
    sleep(SECOND).await;
    test.leave("", SECOND / 2).await; // The 2 seconds begin again
    sleep(2 * SECOND - Duration::from_millis(1)).await;
    tokio::join!(test.leave("", SECOND / 10), test.visit(""));
    assert_eq!(start.elapsed(), (3 + 1 + 1) * SECOND);
    assert_eq!((test.network.circuits(), test.network.visits()), (3, (1, 1)));
    test.end().await;

    let test = slow().await;
    test.leave("", 5 * SECOND / 2).await; // The attempt has the descriptor when it ends
    sleep(MINUTE).await;
    assert_eq!((test.network.visits(), test.network.open().await), ((0, 1), 0));
    assert_eq!((test.visit("").await, test.network.circuits()), ((3 + 1) * SECOND, 3 + 2));
    assert_eq!(test.network.visits(), (1, 1));
    test.end().await;
}

/// Returns at which try an application gets a stream that gives up after that time and tries again 10 seconds later.
async fn tries(test: &Test, patience: Duration) -> usize {
    for n in 1..10 {
        if let Ok(stream) = timeout(patience, test.connect("")).await {
            echo(&mut stream.unwrap()).await;
            return n;
        }
        sleep(10 * SECOND).await;
    }
    panic!("no try with {patience:?} got a stream");
}

/// That gets to a slow service too, and does not cost the client the descriptor.
#[tokio::test(start_paused = true)]
async fn little_patience() {
    let test = slow().await;
    // There is time for the descriptor or, with that, for the service, but not for both.
    for expected in [3, 2, 2, 2] {
        assert_eq!(tries(&test, 5 * SECOND / 2).await, expected);
        test.network.destroy_circuits().await;
    }
    assert_eq!(test.network.visits(), (4, 1));
    test.end().await;
}

/// If the introduction points of a descriptor are gone, not every try begins with that.
#[tokio::test(start_paused = true)]
async fn little_patience_and_old_introduction_points() {
    // What happens at an old introduction point.
    enum Old {
        /// It takes a minute to find out that it is gone.
        Silent,
        Gone,
        /// It is there, but does not get the introduction to the service.
        Accepts,
    }
    use Old::*;
    for (name, was_visited, old, patience, introductions) in [
        ("before the first one fails", true, Silent, 6, 2),
        ("after one", true, Silent, 20, 2),
        ("after two", true, Silent, 30, 2),
        ("just before the last one fails", true, Silent, 40, 2),
        ("while the descriptor is fetched again", true, Gone, 12, 2),
        ("after one accepts", true, Accepts, 20, 3),
        ("fetched just now, before the first one fails", false, Silent, 6, 1),
        ("fetched just now, after one", false, Silent, 20, 1),
    ] {
        let test = slow().await;
        if was_visited {
            test.visit("").await;
            test.network.destroy_circuits().await;
        }
        let accepts = matches!(old, Accepts);
        test.network.builds(move |target| match (kind(target), &old) {
            (Some(INTRO), Silent) if target.unwrap().rsa_id != [50; 20] => (MINUTE, down().1),
            (Some(INTRO), Gone) if target.unwrap().rsa_id != [50; 20] => down(),
            _ => WORKS,
        });
        if !was_visited {
            test.leave("", patience * SECOND).await;
            sleep(10 * SECOND).await;
        }
        let descriptor = {
            let state = &mut *test.network.state();
            let old = std::mem::replace(&mut state.service.intro_points, vec![test.network.intro_point(50)]);
            state.service.revision += 1;
            let descriptor = state.service.descriptor(&state.consensus);
            state.service.intro_points.extend(old);
            descriptor
        };
        test.network.react(move |ask, n| match ask {
            Ask::Descriptor => Reaction::Only(serve(&descriptor)),
            Ask::Visit if accepts && n == 2 => SILENCE,
            _ => USUAL,
        });
        assert_eq!(tries(&test, patience * SECOND).await, 2, "{name}");
        assert_eq!(test.network.visits(), (introductions, 2), "{name}");
        test.end().await;
    }
}

/// Callers who leave before the service answers do not take the circuit from others. But if nobody waits long enough
/// to be sure that it is dead, all of them together find out.
#[tokio::test(start_paused = true)]
async fn callers_who_do_not_wait_for_the_service() {
    let test = Test::new(3).await;
    test.network.react(|ask, n| if ask == Ask::Stream && n == 2 { SILENCE } else { USUAL });
    let mut stream = test.connect("").await.unwrap();
    test.leave("", SECOND).await;
    echo(&mut stream).await;
    drop(stream);
    test.visit("").await;
    assert_eq!(test.network.visits(), (1, 1));
    test.end().await;

    for (patience, expected) in [(5, 4), (29, 3)] {
        let test = slow().await;
        let mut introductions = 0;
        test.network.react(move |ask, n| match ask {
            Ask::Introduction => {
                introductions = n;
                USUAL
            }
            // Nothing comes back on the first circuit any more.
            Ask::Stream if introductions == 1 && n > 1 => SILENCE,
            _ => USUAL,
        });
        test.visit("").await;
        assert_eq!(tries(&test, patience * SECOND).await, expected);
        assert_eq!(test.network.visits(), (2, 1));
        test.end().await;
    }

    // Any answer in between shows that the circuit works.
    for refuses in [false, true] {
        let test = Test::new(3).await;
        test.network.react(move |ask, n| match (ask, n) {
            (Ask::Stream, 1 | 3) => SILENCE,
            (Ask::Stream, 2) if refuses => Reaction::Only(vec![now(relay::END, &[EndError::CONNECT_REFUSED])]),
            _ => USUAL,
        });
        test.leave("", SECOND).await;
        sleep(15 * SECOND).await;
        assert_eq!(test.connect("").await.is_err(), refuses);
        sleep(15 * SECOND).await;
        test.leave("", SECOND).await;
        test.visit("").await;
        assert_eq!(test.network.visits(), (1, 1));
        test.end().await;
    }
}

/// When the client is dropped, only streams that are open and uploads go on.
#[tokio::test(start_paused = true)]
async fn client_is_dropped() {
    let test = Test::new(3).await;
    test.visit("idle").await;
    let mut stream = test.connect("open").await.unwrap();
    sleep(2 * MINUTE).await;
    test.visit("upload").await;
    test.network.builds(|_| (MINUTE, Ok(())));
    test.leave("building", SECOND).await;
    test.network.react(|_, _| SILENCE);
    test.leave("open", SECOND).await;
    assert_eq!((test.network.open().await, test.network.building()), (3, 3));

    let Test { network, client, tasks: before } = test;
    drop(client);
    // Each circuit has a task, and there is one for that which lingers.
    assert_eq!((network.open().await, network.building(), tasks()), (2, 0, before + 2 + 1));
    network.react(|_, _| USUAL);
    sleep(2 * MINUTE - 3 * SECOND).await;
    assert_eq!(network.open().await, 2);
    sleep(SECOND).await;
    assert_eq!((network.open().await, tasks()), (1, before + 1));
    sleep(30 * MINUTE).await;
    echo(&mut stream).await;
    drop(stream);
    sleep(2 * MINUTE - SECOND).await;
    assert_eq!(network.open().await, 1);
    sleep(SECOND).await;
    assert_eq!((network.open().await, tasks()), (0, before));
}
