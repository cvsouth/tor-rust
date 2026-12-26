//! Which exits are asked, how often, and for how long.

use super::super::testing::*;
use super::super::*;

const MISC: u8 = EndError::MISC;

/// The first exit that is asked does as a test says, and the others connect.
fn first_fails(act: Act) -> impl Fn(usize, &str) -> Act {
    let first = Mutex::new(None);
    move |exit, _| if *first.lock().unwrap().get_or_insert(exit) == exit { act.clone() } else { Act::Connect }
}

#[tokio::test(start_paused = true)]
async fn credentials_isolate_streams() {
    let exits = Exits::new(|_, _| Act::Connect).await;
    let server = Server::new(exits.pool(1)); // so that streams would share a circuit if they were allowed to
    let logins: [Login; 7] = [
        None,
        Some(("alice", "1")),
        Some(("alice", "2")),
        Some(("bob", "1")),
        Some(("", "")),
        Some(("<torS0X>0", "1")),
        Some(("<torS0X>0", "2")),
    ];
    let mut seen = Vec::new();
    for login in logins {
        for host in ["a.example", "a.example", "b.example"] {
            assert_eq!(server.connect(login, host, 80).await.1, 0);
        }
        let asked = exits.take_asked();
        let exit = asked[0].0;
        assert!(asked.iter().all(|(other, _)| *other == exit), "{login:?} is on several circuits: {asked:?}");
        assert!(!seen.contains(&exit), "{login:?} shares a circuit");
        seen.push(exit);
    }
}

#[tokio::test(start_paused = true)]
async fn another_exit_is_tried() {
    let acts = [
        Act::End(MISC),
        Act::End(EndError::RESOLVE_FAILED),
        Act::End(EndError::EXIT_POLICY),
        Act::End(EndError::TIMEOUT),
        Act::End(EndError::NO_ROUTE),
        Act::End(EndError::HIBERNATING),
        Act::End(EndError::RESOURCE_LIMIT),
        Act::Destroy,
        Act::Nonsense,
    ];
    for act in acts {
        for login in [None, Some(("alice", "1"))] {
            let exits = Exits::new(first_fails(act.clone())).await;
            let server = Server::new(exits.pool(2));
            for _ in 0..3 {
                assert_eq!(server.connect(login, "irc.example", 6697).await.1, 0, "{act:?}");
            }
            // The first is only asked once.
            let asked = exits.asked("irc.example:6697");
            assert!(asked.len() == 4 && !asked[1..].contains(&asked[0]), "{act:?}: {asked:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn attempts_are_limited() {
    for (reason, asked, reply) in [
        (EndError::EXIT_POLICY, 3, Reply::NotAllowed),
        (EndError::CONNECT_REFUSED, 1, Reply::Refused),
        (EndError::RESOLVE_FAILED, 3, Reply::HostUnreachable),
        (EndError::TIMEOUT, 3, Reply::Expired),
    ] {
        let exits = Exits::new(move |_, _| Act::End(reason)).await;
        let server = Server::new(exits.pool(2));
        assert_eq!(server.connect(None, "a.example", 80).await.1, reply as u8, "reason {reason}");
        assert_eq!(exits.asked("a.example:80").len(), asked, "reason {reason}");
    }
}

/// The replies are those of `stream_end_reason_to_socks5_response` in C Tor.
#[test]
fn replies_tell_the_reason() {
    let want = [1, 1, 4, 5, 2, 1, 5, 6, 4, 1, 1, 1, 5, 1, 1, 1];
    for (reason, want) in (0..).zip(want) {
        let err = Error::from(EndError { reason }).context("stream rejected");
        assert_eq!(Failed::new(err).reply as u8, want, "reason {reason}");
    }
    assert_eq!(Failed::new(Error::msg("the circuit is gone")).reply, Reply::HostUnreachable);
}

/// Exits have policies. Those of circuits that were built for a port allow that, the others the
/// web. No exit allows port 25.
#[tokio::test(start_paused = true)]
async fn exits_are_chosen_by_port() {
    let ports = Arc::new(Mutex::new(Vec::new()));
    let built = ports.clone();
    let plan = move |_, port: Option<u16>| {
        let allows = port.map_or(vec![80, 443], |port| vec![port]);
        built.lock().unwrap().push(allows.clone());
        (Duration::ZERO, Some(allows))
    };
    let exits = Exits::planned(|_, _| Act::Connect, plan, |_, _| true).await;
    let server = Server::new(exits.pool(2));
    for login in [None, Some(("alice", "")), Some(("bob", ""))] {
        for port in [443, 22, 6697, 80, 22] {
            assert_eq!(server.connect(login, "a.example", port).await.1, 0, "port {port}");
        }
        assert_eq!(server.connect(login, "a.example", 25).await.1, Reply::NotAllowed as u8);
    }
    let asked = exits.all_asked();
    assert_eq!(asked.len(), 15);
    for (exit, target) in asked {
        let port = target.split_once(':').unwrap().1.parse().unwrap();
        assert!(ports.lock().unwrap()[exit - 1].contains(&port), "exit {exit} does not allow {target}");
    }
}

/// An exit whose policy refuses IPv6 addresses is not asked for one, but still used for names. What
/// it was not asked says nothing about whether it answers.
#[tokio::test(start_paused = true)]
async fn ipv6_address_needs_an_exit_that_allows_it() {
    for (address, want) in [
        (&[&[4][..], &"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets()].concat()[..], 2),
        (&[1, 192, 0, 2, 1], 1),
        (&name("a.example"), 1),
    ] {
        let exits =
            Exits::planned(|_, _| Act::Connect, |_, _| (Duration::ZERO, None), |exit, port| exit == 2 && port == 443);
        let exits = exits.await;
        let server = Server::new(exits.pool(1));
        let (request, _) = socks5(None, 1, address, 443);
        let mut app = server.open();
        app.write_all(&request).await.unwrap();
        sleep(SECOND).await;
        let asked: Vec<_> = exits.all_asked().iter().map(|(exit, _)| *exit).collect();
        assert_eq!(asked, [want], "{address:?}");
    }
}

/// The first exits cannot resolve any name, so a stream that is tried on all of the pool's circuits
/// finds none that works.
#[tokio::test(start_paused = true)]
async fn exits_that_resolve_no_names_are_given_up() {
    for login in [None, Some(("alice", "1"))] {
        let act = |exit, _: &str| if exit <= 3 { Act::End(EndError::RESOLVE_FAILED) } else { Act::Connect };
        let exits = Exits::new(act).await;
        let server = Server::new(exits.pool(3));
        let mut failed = 0;
        for i in 0..12 {
            failed += usize::from(server.connect(login, &format!("host{i}.example"), 443).await.1 != 0);
        }
        assert!(failed <= 3, "{login:?}: {failed} of 12 hosts failed, though most exits work");
    }
}

/// If the destination refuses, the exit has resolved its name.
#[tokio::test(start_paused = true)]
async fn exit_is_blamed_if_another_one_finds_the_name() {
    let finds = first_fails(Act::End(EndError::RESOLVE_FAILED));
    let exits = Exits::new(move |exit, target| match finds(exit, target) {
        Act::Connect => Act::End(EndError::CONNECT_REFUSED),
        fails => fails,
    });
    let exits = exits.await;
    let server = Server::new(exits.pool(2));
    for _ in 0..3 {
        assert_eq!(server.connect(None, "a.example", 443).await.1, Reply::Refused as u8);
    }
    let asked = exits.asked("a.example:443");
    assert!(asked.len() == 4 && !asked[1..].contains(&asked[0]), "{asked:?}");
}

/// Names that do not exist cost nobody the circuit, whether it is always the same one or not.
#[tokio::test(start_paused = true)]
async fn missing_names_move_nobody() {
    for same in [true, false] {
        let exits = Exits::new(|_, target| match target.starts_with("missing") {
            true => Act::End(EndError::RESOLVE_FAILED),
            false => Act::Connect,
        });
        let exits = exits.await;
        let server = Server::new(exits.pool(1));
        for login in [None, Some(("alice", "1"))] {
            for i in 0..8 {
                // The hosts come first, so that they are on a circuit that they could be moved from.
                for host in ["a.example", "b.example"] {
                    assert_eq!(server.connect(login, host, 443).await.1, 0);
                }
                let missing = if same { "missing.example".to_owned() } else { format!("missing{i}.example") };
                let reply = server.connect(login, &missing, 443).await.1;
                assert_eq!(reply, Reply::HostUnreachable as u8);
            }
        }
        let mut asked = [exits.asked("a.example:443"), exits.asked("b.example:443")].concat();
        asked.sort_unstable();
        asked.dedup();
        assert_eq!(asked.len(), 2, "want one exit for each user, not {asked:?}");
        // Three for each, and one that is ready.
        assert!(!same || exits.built() <= 7, "{} circuits were built for one name", exits.built());
    }
}

/// How long a request waits: long enough for a guard that does not answer for a minute, and for a
/// destination that is slow to answer, but not as long if it is clear that it does not work.
#[tokio::test(start_paused = true)]
async fn requests_wait_long_enough() {
    let s = |seconds| seconds * SECOND;
    let policy = Act::End(EndError::EXIT_POLICY);
    let fails = Act::End(EndError::RESOLVE_FAILED);
    let (late, silent) = (Act::ConnectLate, Act::NoAnswer);
    // How long the first circuit takes, and each of the others; what the first exit answers, and
    // the others; and what the server says after how long.
    for (what, circuits, acts, reply, takes) in [
        ("guard stalls", [s(70), s(70)], [Act::Connect, Act::Connect], Reply::Success, s(70)),
        ("then a circuit dies", [s(70), s(5)], [Act::Destroy, Act::Connect], Reply::Success, s(75)),
        ("no circuits at all", [NEVER, NEVER], [Act::Connect, Act::Connect], Reply::Failure, s(90)),
        ("exit refuses, no other circuit", [s(0), NEVER], [policy, Act::Connect], Reply::NotAllowed, s(30)),
        ("circuit dies, no other", [s(0), NEVER], [Act::Destroy, Act::Connect], Reply::HostUnreachable, s(90)),
        ("exit does not answer", [s(0), s(0)], [silent.clone(), Act::Connect], Reply::Success, s(10)),
        ("destination is slow", [s(0), s(0)], [late.clone(), late.clone()], Reply::Success, s(20) + LATE),
        ("and an exit fails", [s(0), s(0)], [fails, late], Reply::Success, s(20) + LATE),
        ("no answers", [s(0), s(0)], [silent.clone(), silent.clone()], Reply::HostUnreachable, s(20 + 6 * 15)),
        ("and guard stalls", [s(80), s(80)], [silent.clone(), silent], Reply::HostUnreachable, s(105)),
    ] {
        let act = move |exit: usize, _: &str| acts[exit.min(2) - 1].clone();
        let plan = move |n: usize, _| (circuits[n.min(2) - 1], None);
        let exits = Exits::planned(act, plan, |_, _| true).await;
        let server = Server::new(exits.pool(1));
        let ((_app, got), took) = time(server.connect(None, "a.example", 80)).await;
        assert_eq!(got, reply as u8, "{what}");
        assert!((takes..takes + SECOND).contains(&took), "{what}: took {took:?}, want {takes:?}");
    }
}

/// Has an application ask for a connection, or for an address, and give up after some time. It
/// closes the connection at once if it gets one. Returns whether it has.
async fn request(server: &Server, login: Login, host: &str, lookup: bool, patience: Duration) -> bool {
    let request = async {
        match lookup {
            true => server.ask(login, 0xF0, &name(host)).await[1] == 0,
            false => server.connect(login, host, 80).await.1 == 0,
        }
    };
    timeout(patience, request).await.unwrap_or(false)
}

/// The number of the try at which an application connects if the exit that it is given first never
/// answers. The application gives up after some time and tries again 10 seconds later. Nobody else is
/// given that exit then.
#[tokio::test(start_paused = true)]
async fn applications_leave_a_silent_exit() {
    for (patience, other_hosts, lookup, want) in [
        (5, false, false, 3),
        (8, false, false, 3),
        (12, false, false, 1), // Longer than the exit has
        (5, false, true, 3),
        (5, true, false, 4),
        (5, true, true, 4),
    ] {
        for login in [None, Some(("alice", ""))] {
            let answers = first_fails(Act::NoAnswer);
            let exits = Exits::new(move |exit, what| match answers(exit, what) {
                Act::Connect if !what.contains(':') => resolved(&["192.0.2.1"]),
                act => act,
            });
            let exits = exits.await;
            let server = Server::new(exits.pool(1));
            let mut tries = 1;
            loop {
                let host = if other_hosts { format!("a{tries}.example") } else { "a.example".to_owned() };
                if request(&server, login, &host, lookup, patience * SECOND).await {
                    break;
                }
                tries += 1;
                assert!(tries < 10);
                sleep(10 * SECOND).await;
            }
            assert_eq!(tries, want, "{patience} s, other hosts: {other_hosts}, lookup: {lookup}, {login:?}");
            for i in 0..5 {
                let host = format!("b{i}.example");
                assert!(request(&server, login, &host, false, SECOND).await, "{host} was given the silent exit");
            }
        }
    }
}

/// A circuit whose exit has answered nonsense may be broken, so no other application gets it.
#[tokio::test(start_paused = true)]
async fn exit_that_answers_nonsense_is_given_up() {
    let act = |_: usize, target: &str| if target == "a.example:80" { Act::Nonsense } else { Act::Connect };
    let exits = Exits::new(act).await;
    let server = Server::new(exits.pool(2));
    assert!(!request(&server, None, "a.example", false, 60 * SECOND).await);
    let given_up = exits.asked("a.example:80");
    for host in ["b.example", "c.example", "d.example", "e.example"] {
        assert!(request(&server, None, host, false, SECOND).await, "{host}");
        let asked = exits.asked(&format!("{host}:80"));
        assert!(!given_up.contains(&asked[0]), "{given_up:?} answered nonsense, and {asked:?} was asked for {host}");
    }
}

/// A circuit is not given up because an application did not wait for the answer. Then there are no
/// more attempts for it.
#[tokio::test(start_paused = true)]
async fn application_that_gives_up_keeps_the_circuit() {
    let act = |_: usize, target: &str| if target == "slow.example:80" { Act::NoAnswer } else { Act::Connect };
    let exits = Exits::new(act).await;
    let server = Server::new(exits.pool(1));
    assert!(!request(&server, None, "slow.example", false, 5 * SECOND).await);
    assert!(request(&server, None, "b.example", false, SECOND).await);
    sleep(60 * SECOND).await;
    let slow = exits.asked("slow.example:80");
    assert!(slow.len() == 1 && slow == exits.asked("b.example:80"), "{:?}", exits.all_asked());
    assert_eq!(exits.ended(), 2);
}

/// A site that no exit gets an answer from does not cost others their circuits, however often and
/// for how long an application asks for it.
#[tokio::test(start_paused = true)]
async fn dead_site_moves_nobody() {
    const SIZE: usize = 3;
    for patience in [5 * SECOND, 60 * SECOND] {
        for login in [None, Some(("page", ""))] {
            let act = |_: usize, target: &str| if target == "dead.example:80" { Act::NoAnswer } else { Act::Connect };
            let exits = Exits::new(act).await;
            let server = &Server::new(exits.pool(SIZE));
            let until = tokio::time::Instant::now() + 8 * 60 * SECOND; // Circuits are replaced after 10 minutes
            let ask = |host, patience, pause| async move {
                while tokio::time::Instant::now() < until {
                    request(server, login, host, false, patience).await;
                    sleep(pause).await;
                }
            };
            let live = |host| ask(host, SECOND, 7 * SECOND);
            tokio::join!(
                live("a.example"),
                live("b.example"),
                live("c.example"),
                live("d.example"),
                ask("dead.example", patience, 3 * SECOND)
            );
            for host in ["a.example:80", "b.example:80", "c.example:80", "d.example:80"] {
                let asked = exits.asked(host);
                assert!(asked.len() >= 50 && asked.iter().all(|exit| *exit == asked[0]), "{host}: {asked:?}");
            }
            // One is always ready, and a session has only as many as a request is tried on.
            let most = if login.is_none() { SIZE + 1 } else { 3 + SIZE };
            assert!(exits.built() <= most, "{} circuits were built, want at most {most}", exits.built());
        }
    }
}

/// A site that one exit cannot reach is asked for at another one from then on, and the others stay
/// with an exit that answers for them, if only with a no.
#[tokio::test(start_paused = true)]
async fn only_the_site_that_an_exit_cannot_reach_is_moved() {
    for answer in [Act::Connect, Act::End(EndError::CONNECT_REFUSED)] {
        let act = move |exit: usize, target: &str| match target {
            "b.example:80" => answer.clone(),
            _ if exit == 1 => Act::NoAnswer,
            _ => Act::Connect,
        };
        let exits = Exits::new(act).await;
        let server = &Server::new(exits.pool(1));
        request(server, None, "b.example", false, SECOND).await;
        let again = async {
            sleep(5 * SECOND).await;
            request(server, None, "b.example", false, SECOND).await;
        };
        assert!(tokio::join!(request(server, None, "a.example", false, 60 * SECOND), again).0);
        assert!(request(server, None, "a.example", false, SECOND).await, "the first exit was asked again");
        request(server, None, "b.example", false, SECOND).await;
        assert_eq!(exits.asked("b.example:80"), [1, 1, 1]);
    }
}
