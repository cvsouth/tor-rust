//! A web page must not be able to choose the exit for what others look up and connect to. So it must
//! not get circuits replaced all the time, until there is one with that exit.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use tokio::time::Instant;

use super::super::dns::Lookup;
use super::super::dns_message::{Answer, Code};
use super::super::testing::*;
use super::super::*;

/// How a page tries it. It uses names and hosts of its own, which not all exits get an answer from,
/// or ports that hardly any other exit allows.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Way {
    Nothing,
    /// The first exit that is asked for a name does not find it, the second one does, and so on.
    Names,
    /// The same with only one name.
    OneName,
    /// The same with hosts without an answer.
    Hosts,
    Ports,
    /// It gives up before there is a circuit.
    PortsBriefly,
}

/// Whose request it is.
#[derive(Debug, Clone, Copy)]
enum Who {
    /// An application with such a username, or none.
    User(Option<&'static str>),
    Dns,
}

/// Connects to a host, or looks it up, and gives up after some time.
async fn request(server: &Server, who: Who, host: &str, port: u16, patience: Duration) {
    let request = async {
        match who {
            Who::User(name) => _ = server.connect(name.map(|name| (name, "")), host, port).await,
            Who::Dns => _ = server.inner.look_up(&Lookup::AddrsOf(host.to_owned())).await,
        }
    };
    let _ = timeout(patience, request).await;
}

const ANYBODY: Who = Who::User(None);
const ALICE: Who = Who::User(Some("alice"));
const BOB: Who = Who::User(Some("bob"));

#[tokio::test(start_paused = true)]
async fn page_cannot_choose_the_exit_with_hosts() {
    steer(Way::Nothing, ANYBODY, ANYBODY).await;
    for who in [Who::Dns, ANYBODY, ALICE] {
        steer(Way::Names, who, who).await;
    }
    for who in [Who::Dns, ANYBODY] {
        steer(Way::OneName, who, who).await;
    }
    for who in [Who::Dns, ALICE] {
        steer(Way::Hosts, who, who).await;
    }
}

#[tokio::test(start_paused = true)]
async fn page_cannot_choose_the_exit_with_ports() {
    steer(Way::Ports, ANYBODY, ANYBODY).await;
    for others in [ALICE, BOB, Who::Dns] {
        steer(Way::PortsBriefly, ALICE, others).await;
    }
}

async fn steer(way: Way, page: Who, others: Who) {
    let what = format!("{way:?} of {page:?}, others {others:?}");
    let asked = Mutex::new(HashMap::new());
    let act = move |_: usize, target: &str| {
        let host = target.split(':').next().unwrap();
        let connects = || if target.contains(':') { Act::Connect } else { resolved(&["192.0.2.1"]) };
        if !host.ends_with(".page.example") || matches!(way, Way::Ports | Way::PortsBriefly) {
            return connects();
        }
        let mut asked = asked.lock().unwrap();
        let times = asked.entry(host.to_owned()).or_insert(0);
        *times += 1;
        match way {
            _ if *times % 2 == 0 => connects(),
            Way::Hosts => Act::NoAnswer,
            _ if target.contains(':') => Act::End(EndError::RESOLVE_FAILED),
            _ => Act::Resolved(vec![0xF0, 0, 0, 0, 0, 0]),
        }
    };
    // Which circuits were built for another port than the web's.
    let for_port = Arc::new(Mutex::new(Vec::new()));
    let built = for_port.clone();
    let plan = move |_, port: Option<u16>| {
        built.lock().unwrap().push(port.is_some());
        (SECOND, Some([&[80, 443][..], port.as_slice()].concat()))
    };
    let exits = Exits::planned(act, plan, |_, _| true).await;
    let server = Server::new(exits.pool(1));

    let until = Instant::now() + 60 * 60 * SECOND;
    let steering = async {
        for i in 0.. {
            if way == Way::Nothing || Instant::now() >= until {
                return;
            }
            let (host, port) = match way {
                Way::Names | Way::Hosts => (format!("host{i}.page.example"), 443),
                Way::OneName => ("same.page.example".to_owned(), 443),
                _ => ("same.page.example".to_owned(), 1024 + i),
            };
            let patience = if way == Way::PortsBriefly { SECOND / 2 } else { 30 * SECOND };
            request(&server, page, &host, port, patience).await;
            sleep(10 * SECOND).await;
        }
    };
    let mut got = HashSet::new(); // The exits that got something of others
    let working = async {
        for i in 0.. {
            if Instant::now() >= until {
                return;
            }
            sleep(20 * SECOND).await;
            let host = format!("host{i}.example");
            request(&server, others, &host, 443, 30 * SECOND).await;
            let asked = exits.take_asked().into_iter();
            got.extend(asked.filter(|(_, target)| target.starts_with(&host)).map(|(exit, _)| exit));
        }
    };
    tokio::join!(steering, working);

    // Without a page, the circuit is replaced every 10 minutes, so there are up to 7. The page can
    // have one more replaced in that time.
    assert!((6..=14).contains(&got.len()), "{what}: {} exits got something of others", got.len());
    let for_port = for_port.lock().unwrap();
    assert!(!got.iter().any(|exit| for_port[exit - 1]), "{what}: others got a circuit that is for a port of the page");
    // There is a budget for more circuits. Lookups must not use up that of connections.
    let limit = if matches!(page, Who::Dns) { 50 } else { 200 };
    assert!(exits.built() <= limit, "{what}: {} circuits were built", exits.built());
}

/// Names are looked up although the circuit that takes the place of one that was given up has an exit
/// without a working resolver too, so that it stays for a while.
#[tokio::test(start_paused = true)]
async fn lookups_work_while_broken_exits_stay() {
    const NAMES: usize = 20;
    // The first exit that is asked and the one that takes its place, and how often they were asked.
    let broken = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
    let seen = broken.clone();
    let known = Mutex::new(HashSet::new());
    let act = move |exit: usize, _: &str| {
        let is_new = known.lock().unwrap().insert(exit);
        let mut broken = seen.lock().unwrap();
        let first_is_given_up = matches!(broken[..], [(_, 3)]);
        if is_new && (broken.is_empty() || first_is_given_up) {
            broken.push((exit, 0));
        }
        match broken.iter_mut().find(|(broken, _)| *broken == exit) {
            Some((_, times)) => {
                *times += 1;
                Act::Resolved(vec![0xF0, 0, 0, 0, 0, 0])
            }
            None => resolved(&["192.0.2.1"]),
        }
    };
    let exits = Exits::new(act).await;
    let server = Server::new(exits.pool(1));
    for i in 0..NAMES {
        let answer = server.inner.look_up(&Lookup::AddrsOf(format!("host{i}.example"))).await;
        assert_eq!(answer, Answer::Addrs(vec!["192.0.2.1".parse().unwrap()]), "name {i}");
    }
    let times: Vec<_> = broken.lock().unwrap().iter().map(|(_, times)| *times).collect();
    assert_eq!(times, [3, NAMES - 3]);
}

/// Lookups that fail at every exit do not have a circuit replaced. That would have to wait if the
/// next exit is broken.
#[tokio::test(start_paused = true)]
async fn names_that_no_exit_finds_keep_the_circuit() {
    let works = Arc::new(AtomicBool::new(true));
    let act = {
        let works = works.clone();
        move |_: usize, _: &str| match works.load(Relaxed) {
            true => resolved(&["192.0.2.1"]),
            false => Act::Resolved(vec![0xF0, 0, 0, 0, 0, 0]),
        }
    };
    let exits = Exits::new(act).await;
    let server = Server::new(exits.pool(1));
    let look_up = async |name: String| server.inner.look_up(&Lookup::AddrsOf(name)).await;
    look_up("a.example".to_owned()).await;
    works.store(false, Relaxed);
    for i in 0..10 {
        assert_eq!(look_up(format!("missing{i}.example")).await, Answer::Nothing(Code::Failure));
    }
    works.store(true, Relaxed);
    look_up("b.example".to_owned()).await;
    assert_eq!(exits.asked("a.example"), exits.asked("b.example"));
}
