//! The DNS server.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::time::Instant;

use super::super::dns::{Lookup, MAX_QUESTIONS, Questions};
use super::super::dns_message::{A, AAAA, Answer, HTTPS, PTR, Question, SVCB};
use super::super::exits::DNS_ISOLATION;
use super::super::testing::*;
use super::super::*;

const SOA: u16 = 6;
const MX: u16 = 15;
const SRV: u16 = 33;

/// Codes of answers.
const SUCCESS: u8 = 0;
const BAD_FORMAT: u8 = 1;
const FAILURE: u8 = 2;
const NO_NAME: u8 = 3;
const UNSUPPORTED: u8 = 4;

/// How long the server tries to look something up.
const WINDOW: Duration = Duration::from_secs(30);

/// Returns a name as it is in a DNS message.
fn encoded(name: &str) -> Vec<u8> {
    let labels = name.split('.').filter(|_| !name.is_empty());
    let mut data: Vec<u8> = labels.flat_map(|label| [&[label.len() as u8], label.as_bytes()].concat()).collect();
    data.push(0);
    data
}

/// Returns a message with a question in it, about a name that is already encoded.
fn message(id: u8, name: &[u8], kind: u16) -> Vec<u8> {
    [&[0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], name, &kind.to_be_bytes(), &[0, 1]].concat()
}

fn question(id: u8, name: &str, kind: u16) -> Vec<u8> {
    message(id, &encoded(name), kind)
}

/// An exit finds the name of an address.
fn hostname(name: &str) -> Act {
    Act::Resolved([&[0, name.len() as u8], name.as_bytes(), &[0, 0, 0, 60]].concat())
}

/// The resolver of an exit does not work.
fn fails() -> Act {
    Act::Resolved(vec![0xF0, 0, 0, 0, 0, 0])
}

fn from(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Has the server handle a question, and returns the answer.
async fn ask(questions: &mut Questions, message: &[u8]) -> Vec<u8> {
    match questions.add(message, from(1000)) {
        Some((answer, _)) => answer,
        None => timeout(NEVER, questions.answers()).await.expect("no answer").remove(0).0,
    }
}

/// Returns all that is answered in some time: the ID of each, its code, and where it goes.
async fn answers(questions: &mut Questions, time: Duration) -> Vec<(u8, u8, SocketAddr)> {
    let until = Instant::now() + time;
    let mut all = Vec::new();
    while let Ok(answers) = tokio::time::timeout_at(until, questions.answers()).await {
        all.extend(answers.into_iter().map(|(answer, to)| (answer[1], answer[3] & 0xf, to)));
    }
    all
}

#[tokio::test(start_paused = true)]
async fn questions_are_answered() {
    const ONE: &str = "1.2.0.192.in-addr.arpa";
    const V4: &[u8] = &[192, 0, 2, 1];
    let v6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
    let reverse6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
    let service = &format!("{}.Onion", "a".repeat(56));
    let long_name = format!("{}aaa", format!("{}.", "a".repeat(62)).repeat(4));
    let long_label = format!("{}.example", "a".repeat(64));
    let host = encoded("host.example");
    // What the exits answer; the code and the record in the answer; what the exits were asked for,
    // and how many were.
    for (name, kind, exits, code, record, asked, times) in [
        ("a.example", A, resolved(&["192.0.2.1"]), SUCCESS, V4, "a.example", 1),
        ("wWw.A.eXample", A, resolved(&["192.0.2.1"]), SUCCESS, V4, "www.a.example", 1),
        ("a.example", A, resolved(&["2001:db8::1", "192.0.2.1", "192.0.2.2"]), SUCCESS, V4, "a.example", 1),
        ("a.example", AAAA, resolved(&["192.0.2.1", "2001:db8::1"]), SUCCESS, &v6, "a.example", 1),
        ("a.example", AAAA, resolved(&["192.0.2.1"]), SUCCESS, &[], "a.example", 1),
        ("a.example", A, resolved(&["2001:db8::1"]), SUCCESS, &[], "a.example", 3),
        ("a.example", AAAA, resolved(&["2001:db8::1"]), SUCCESS, &v6, "a.example", 3),
        ("a.example", A, resolved(&[]), NO_NAME, &[], "a.example", 1),
        ("a.example", A, fails(), FAILURE, &[], "a.example", 3),
        ("a.example", A, resolved(&["10.0.0.1", "::ffff:127.0.0.1"]), FAILURE, &[], "a.example", 3),
        ("a.example", A, resolved(&["10.0.0.1", "192.0.2.1"]), SUCCESS, V4, "a.example", 1),
        ("www.onion.example", A, resolved(&["192.0.2.1"]), SUCCESS, V4, "www.onion.example", 1),
        // Names of addresses
        ("1.2.0.192.in-addr.ARPA", PTR, hostname("Host.example"), SUCCESS, &host, ONE, 1),
        (&reverse6.to_uppercase(), PTR, hostname("host.example"), SUCCESS, &host, reverse6, 1),
        (ONE, PTR, resolved(&[]), NO_NAME, &[], ONE, 1),
        (ONE, PTR, resolved(&["192.0.2.1"]), FAILURE, &[], ONE, 3),
        (ONE, PTR, hostname("localhost"), NO_NAME, &[], ONE, 1),
        (ONE, PTR, hostname("name.onion."), NO_NAME, &[], ONE, 1),
        (ONE, PTR, hostname("192.0.2.9"), NO_NAME, &[], ONE, 1),
        (ONE, PTR, hostname("a b\0"), NO_NAME, &[], ONE, 1),
        (ONE, PTR, hostname("host.example\0"), NO_NAME, &[], ONE, 1),
        (ONE, PTR, hostname(&long_name), SUCCESS, &[], ONE, 1), // There is no room for it
        (ONE, PTR, hostname(&long_label), SUCCESS, &[], ONE, 1),
    ] {
        let network = Exits::new(move |_, _| exits.clone()).await;
        let mut questions = Questions::new(Server::new(network.pool(1)).inner);
        let answer = ask(&mut questions, &question(7, name, kind)).await;
        let text = [&encoded(name)[..], &kind.to_be_bytes(), &[0, 1]].concat();
        let mut want =
            [&[0, 7, 0x81, 0x80 | code, 0, 1, 0, (!record.is_empty()).into(), 0, 0, 0, 0], &text[..]].concat();
        if !record.is_empty() {
            want.extend(
                [&[0xc0, 12], &kind.to_be_bytes()[..], &[0, 1, 0, 0, 0, 60, 0, record.len() as u8], record].concat(),
            );
        }
        assert_eq!(answer.escape_ascii().to_string(), want.escape_ascii().to_string(), "{name}, type {kind}");
        assert_eq!(network.asked(asked).len(), times, "{name}, type {kind}: {:?}", network.all_asked());
        assert_eq!(network.all_asked().len(), times);
    }

    let mut questions = Questions::new(Server::new(Pool::new(NoCircuits)).inner);
    for (name, kind, code) in [
        (&service[..], A, NO_NAME),
        (&format!("www.{service}"), AAAA, NO_NAME),
        ("LocalHost", A, NO_NAME),
        ("printer.local", AAAA, NO_NAME),
        ("1.0.0.10.in-addr.arpa", PTR, NO_NAME),
        (&format!("1.{}ip6.arpa", "0.".repeat(31)), PTR, NO_NAME),
        ("192.0.2.1", A, BAD_FORMAT),
        ("a b.example", A, BAD_FORMAT),
        ("name.onion\0.example", A, BAD_FORMAT),
        ("a.example\0", A, BAD_FORMAT),
        ("", A, BAD_FORMAT),
        ("a.example", MX, UNSUPPORTED),
        ("example", MX, UNSUPPORTED),
        ("a.example", HTTPS, SUCCESS),
        ("_dns.a.example", SVCB, SUCCESS),
        // Another DNS server must not learn these names either, so there must be an answer.
        (service, MX, NO_NAME),
        (&format!("_xmpp-client._tcp.{service}"), SRV, NO_NAME),
        (service, HTTPS, NO_NAME),
        (service, PTR, NO_NAME),
        (&format!("a b.{service}"), A, NO_NAME),
        (&format!("{service}.lan.example"), A, NO_NAME), // It has a search domain
        (&format!("www.{service}.example"), MX, NO_NAME),
        ("My Printer._ipp._tcp.local", SRV, NO_NAME),
        ("printer.local", HTTPS, NO_NAME),
        ("nas.Home.Arpa", A, NO_NAME),
        ("home.arpa", SOA, NO_NAME),
        ("nas.internal", A, NO_NAME),
        ("printer", A, NO_NAME),
        ("168.192.in-addr.arpa", SOA, NO_NAME),
        ("lb._dns-sd._udp.0.1.168.192.in-addr.arpa", PTR, NO_NAME),
        ("0.8.e.f.ip6.arpa", SOA, NO_NAME),
        ("0.0.ip6.arpa", SOA, UNSUPPORTED), // Only some of it is internal
        // These are not names of addresses.
        ("01.2.0.192.in-addr.arpa", PTR, UNSUPPORTED),
        ("+1.2.0.192.in-addr.arpa", PTR, UNSUPPORTED),
        ("256.2.0.192.in-addr.arpa", PTR, UNSUPPORTED),
        ("a.1.2.0.192.in-addr.arpa", PTR, UNSUPPORTED),
        ("a.example", PTR, UNSUPPORTED),
        ("2.0.192.in-addr.arpa", PTR, UNSUPPORTED),
        (&reverse6[2..], PTR, UNSUPPORTED),
        (&reverse6[4..], PTR, UNSUPPORTED),
        (&format!("0{reverse6}"), PTR, UNSUPPORTED),
    ] {
        let sent = question(7, name, kind);
        let (answer, _) = questions.add(&sent, from(1)).unwrap_or_else(|| panic!("an exit is asked for {name:?}"));
        let want = [&[0, 7, 0x81, 0x80 | code], &sent[4..]].concat();
        assert_eq!(answer.escape_ascii().to_string(), want.escape_ascii().to_string(), "{name:?}, type {kind}");
    }
}

/// If an exit fails to look up the IPv4 address, but finds an IPv6 address, it answers as if there
/// were only that.
#[tokio::test(start_paused = true)]
async fn other_exits_are_asked_for_ipv4() {
    let (v4, v6) = ("192.0.2.1", "2001:db8::1");
    for (answers, want) in [
        (vec![resolved(&[v6]), resolved(&[v4])], &[v6, v4][..]),
        (vec![resolved(&[v6]), fails(), resolved(&[v4])], &[v6, v4]),
        (vec![resolved(&[v6]), resolved(&[]), resolved(&[])], &[v6]),
        (vec![fails(), resolved(&[v6]), fails()], &[v6]),
        (vec![resolved(&[v4])], &[v4]),
        (vec![resolved(&[v6, "10.0.0.1"]), resolved(&[v4])], &[v6, v4]),
        (vec![resolved(&[])], &[]),
        (vec![fails(), resolved(&[])], &[]),
    ] {
        let next = Mutex::new(answers.clone().into_iter());
        let exits = Exits::new(move |_, _| next.lock().unwrap().next().unwrap()).await;
        let server = Server::new(exits.pool(1));
        let found = server.inner.look_up(&Lookup::AddrsOf("a.example".to_owned())).await;
        let want = match want {
            [] => Answer::Nothing(super::super::dns_message::Code::NoName),
            want => Answer::Addrs(want.iter().map(|addr| addr.parse().unwrap()).collect()),
        };
        assert_eq!((found, exits.all_asked().len()), (want, answers.len()), "{answers:?}");
    }
}

/// What is not a question gets no answer, in particular the UDP packets that a web page can make a
/// browser send.
#[tokio::test(start_paused = true)]
async fn only_questions_are_answered() {
    let good = question(1, "name.onion", A); // This would get one at once
    let text = &good[12..];
    let mut questions = Questions::new(Server::new(Pool::new(NoCircuits)).inner);
    assert!(questions.add(&good, from(1)).is_some());
    for sent in [
        b"\0\x01\0\0\x21\x12\xa4\x42aaaaaaaaaaaa".to_vec(), // STUN
        [b"\0\x01\0\x2c\x21\x12\xa4\x42aaaaaaaaaaaa\0\x06\0\x28", text].concat(),
        [&b"\xc3\0\0\0\x01\x08bbbbbbbb"[..], &[0; 1186]].concat(), // QUIC
        b"\x16\xfe\xfd\0\0\0\0\0\0\0\0\0\x30\x01".to_vec(),        // DTLS
        Vec::new(),
        vec![0; 12],
        vec![b'a'; 9000],
        [&good[..2], &[0x81, 0x80], &good[4..]].concat(), // An answer
        [&good[..4], &[0, 0], &good[6..]].concat(),       // No question
        [&good[..4], &[0, 2], &good[6..], text].concat(), // Two of them
        good[..good.len() - 4].to_vec(),
        good[..good.len() - 1].to_vec(),
        good[..16].to_vec(),
        message(1, &[0xc0, 12], A), // The name is said to be elsewhere
        message(1, &[&[64][..], &[b'a'; 64], b"\x05onion\0"].concat(), A),
        // The name has 256 bytes.
        message(1, &encoded(&format!("{}{}.onion", format!("{}.", "a".repeat(63)).repeat(3), "a".repeat(56))), A),
    ] {
        assert_eq!(questions.add(&sent, from(1)), None, "{:?}", sent.escape_ascii().to_string());
    }
    let longest = format!("{}{}.onion", format!("{}.", "a".repeat(63)).repeat(3), "a".repeat(55));
    assert_eq!(encoded(&longest).len(), 255);
    assert!(questions.add(&question(1, &longest, A), from(1)).is_some());
    assert_eq!(questions.add(&good, "192.0.2.1:1".parse().unwrap()), None, "it is from another computer");
}

#[tokio::test(start_paused = true)]
async fn other_messages_have_a_code() {
    let good = question(9, "a.example", A);
    let onion = question(9, "name.onion", A);
    let mut questions = Questions::new(Server::new(Pool::new(NoCircuits)).inner);
    for (what, sent, want) in [
        ("status request", [&good[..2], &[0x10, 0], &good[4..]].concat(), [0x90, 0x84]),
        ("update", [&good[..2], &[0x28, 0], &good[4..]].concat(), [0xa8, 0x84]),
        ("dot in a label", message(9, b"\x06a.name\x07example\0", A), [0x81, 0x81]),
        ("class", [&good[..good.len() - 1], &[3]].concat(), [0x81, 0x84]),
        ("class of .onion", [&onion[..onion.len() - 1], &[3]].concat(), [0x81, 0x83]),
        ("more flags", [&good[..2], &[7, 0x7f], &question(9, "a.example", MX)[4..]].concat(), [0x81, 0x94]),
    ] {
        let (answer, _) = questions.add(&sent, from(1)).expect(what);
        assert_eq!(answer[2..4], want, "{what}");
    }
}

/// Programs ask for both kinds of addresses at once, and again if there is no answer yet.
#[tokio::test(start_paused = true)]
async fn questions_for_one_name_are_joined() {
    let answer = Act::Resolved(match (resolved(&["192.0.2.1"]), resolved(&["2001:db8::1"])) {
        (Act::Resolved(v4), Act::Resolved(v6)) => [v4, v6].concat(),
        _ => unreachable!(),
    });
    let exits = Exits::new(move |_, _| answer.clone()).await;
    let server = Server::new(exits.pool(1));
    let mut questions = Questions::new(server.inner.clone());
    let (a, b) = (from(1000), "[::1]:1000".parse().unwrap());
    for (id, name, kind, from) in [
        (1, "a.example", A, a),
        (2, "a.example", AAAA, a),
        (1, "a.example", A, a), // Again
        (1, "A.example", A, a), // It is spelled in another way, so it is not the same
        (1, "a.example", A, b),
        (3, "a.example", A, b),
    ] {
        assert_eq!(questions.add(&question(id, name, kind), from), None);
    }
    let answers = answers(&mut questions, SECOND).await;
    assert_eq!(answers, [(1, 0, a), (2, 0, a), (1, 0, a), (1, 0, b), (3, 0, b)]);
    assert_eq!(exits.all_asked().len(), 1);
    // A connection to such an address needs no warning.
    let looked_up = server.inner.notes.looked_up.lock().unwrap();
    assert!(["192.0.2.1", "2001:db8::1"].iter().all(|addr| looked_up.contains(&addr.parse().unwrap())));
    assert_eq!(server.inner.questions.available_permits(), MAX_QUESTIONS);
}

/// Names that cannot be looked up must neither block the server nor keep the client busy.
#[tokio::test(start_paused = true)]
async fn questions_are_limited() {
    let (log, _guard) = Log::collect();
    let act = |_: usize, name: &str| if name.starts_with("good") { resolved(&["192.0.2.1"]) } else { Act::NoAnswer };
    let exits = Exits::new(act).await;
    let server = Server::new(exits.pool(1));
    let mut questions = Questions::new(server.inner.clone());
    for i in 0..MAX_QUESTIONS {
        assert_eq!(questions.add(&question(1, &format!("bad{i}.example"), A), from(1)), None);
        sleep(Duration::from_millis(1)).await;
    }
    let good = question(2, "good.example", A);
    questions.add(&good, from(1));
    assert_eq!(answers(&mut questions, SECOND).await, [], "all places have just been taken");
    assert_eq!(exits.ended(), 0);

    sleep(5 * SECOND).await;
    questions.add(&good, from(1));
    assert_eq!(answers(&mut questions, SECOND).await, [(2, SUCCESS, from(1))]);
    assert_eq!(exits.ended(), 1, "want one, that of the oldest lookup");
    // That one can be asked again. The next one is still there.
    questions.add(&question(1, "bad0.example", A), from(1));
    questions.add(&question(1, "bad1.example", A), from(1));

    let answers = answers(&mut questions, 2 * WINDOW).await;
    assert_eq!(answers, vec![(1, FAILURE, from(1)); MAX_QUESTIONS]);
    assert_eq!(server.inner.questions.available_permits(), MAX_QUESTIONS);
    assert!(exits.built() <= 5, "{} circuits were built", exits.built());
    let warnings = log.lines("WARN");
    for want in ["too many DNS questions at once", "DNS lookup failed"] {
        assert_eq!(warnings.iter().filter(|line| line.contains(want)).count(), 1, "{want}: {warnings:?}");
    }
}

/// A question can take the place of the lookup that it would have joined. The end of the old one
/// must not end the new one.
#[tokio::test(start_paused = true)]
async fn question_can_replace_its_own_lookup() {
    let asked = Mutex::new(0);
    let exits = Exits::new(move |_, _| {
        let mut asked = asked.lock().unwrap();
        *asked += 1;
        if *asked > 2 { resolved(&["192.0.2.1"]) } else { Act::NoAnswer }
    });
    let server = Server::new(exits.await.pool(1));
    let mut questions = Questions::new(server.inner.clone());
    for i in 0..MAX_QUESTIONS as u16 {
        questions.add(&question(1, "a.example", A), from(1000 + i));
    }
    sleep(5 * SECOND).await;
    questions.add(&question(2, "a.example", A), from(1000));
    assert_eq!(answers(&mut questions, 2 * WINDOW).await, [(2, SUCCESS, from(1000))]);
    assert_eq!(server.inner.questions.available_permits(), MAX_QUESTIONS);
}

/// Lookups take nothing that a connection needs, and never share its circuit.
#[tokio::test(start_paused = true)]
async fn lookups_take_nothing_from_connections() {
    let allows = Arc::new(Mutex::new(usize::MAX)); // The first exit that allows what is picky
    let first = allows.clone();
    let exits = Exits::new(move |exit, target| match target {
        "good.example" => resolved(&["192.0.2.1"]),
        _ if target.starts_with("bad") => fails(),
        "picky.example:80" if exit < *first.lock().unwrap() => Act::End(EndError::EXIT_POLICY),
        _ if target.contains(':') => Act::Connect,
        _ => Act::NoAnswer,
    });
    let exits = exits.await;
    let server = Server::new(exits.pool(1));
    let mut questions = Questions::new(server.inner.clone());
    assert_eq!(ask(&mut questions, &question(1, "good.example", A)).await[3] & 0xf, SUCCESS);
    let exit = exits.asked("good.example")[0];
    for i in 0..40 {
        assert_eq!(ask(&mut questions, &question(1, &format!("bad{i}.example"), A)).await[3] & 0xf, FAILURE);
    }
    for i in 0..MAX_QUESTIONS {
        questions.add(&question(1, &format!("slow{i}.example"), A), from(1));
    }
    for (i, login) in [None, Some(("dns", "")), Some(("", "dns")), Some(("dns", "dns"))].into_iter().enumerate() {
        let host = format!("b{i}.example");
        assert_eq!(server.connect(login, &host, 80).await.1, 0);
        assert_ne!(exits.asked(&format!("{host}:80")), [exit], "{login:?} has the circuit of lookups");
    }
    // This one needs another circuit than all there are. Only so many can get that.
    *allows.lock().unwrap() = exits.built() + 1;
    assert_eq!(server.connect(None, "picky.example", 80).await.1, 0);
}

/// Whatever credentials an application has, it must not get a circuit that looks up names.
#[tokio::test]
async fn isolation_of_lookups_is_for_nobody_else() {
    let http = |fields: &str| format!("CONNECT a.example:80 HTTP/1.1\r\n{fields}: dns\r\n\r\n").into_bytes();
    let v5 = |login| socks5(Some(login), 1, &name("a.example"), 80).0;
    for request in [
        v5(("dns", "")),
        v5(("", "dns")),
        v5(("dns", "dns")),
        v5(("<torS0X>0", "dns")),
        socks4(1, "dns", "a.example"),
        http("Proxy-Authorization"),
        http("Tor-Stream-Isolation"),
        http("X-Tor-Stream-Isolation"),
    ] {
        let isolation = read_request(&request).await.0.unwrap().isolation.unwrap();
        assert!(isolation.contains("dns") && isolation != DNS_ISOLATION, "{isolation:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn names_are_not_logged() {
    let (log, _guard) = Log::collect();
    let exits = Exits::new(|_, name| if name == "secret.example" { fails() } else { resolved(&[]) }).await;
    let mut questions = Questions::new(Server::new(exits.pool(1)).inner);
    for name in ["secret.example", "missing.secret.example", "secret.onion", "secret.local", "secret .example"] {
        ask(&mut questions, &question(1, name, A)).await;
    }
    assert!(!log.text().contains("secret"), "{}", log.text());
    let warnings = log.lines("WARN");
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].starts_with("WARN DNS lookup failed error="), "{warnings:?}");
    assert!(warnings[1].starts_with("WARN refused a request reason=\"a .onion name"), "{warnings:?}");
}

/// Nobody waits for an answer for as long as the client can need to start.
#[tokio::test(start_paused = true)]
async fn questions_wait_for_the_client() {
    let exits = Exits::new(|_, _| resolved(&["192.0.2.1"])).await;
    let ready = tokio_util::sync::CancellationToken::new();
    let is_ready = ready.clone();
    let server = Server::new(exits.pool(1)).with_ready(move || {
        let ready = is_ready.clone();
        async move {
            timeout(120 * SECOND, ready.cancelled()).await.map_err(|_| Error::msg("the client has not started yet"))
        }
    });
    let mut questions = Questions::new(server.inner.clone());
    assert_eq!(questions.add(&question(1, "a.example", A), from(1)), None);
    sleep(10 * SECOND).await;
    assert_eq!(questions.add(&question(2, "b.example", A), from(1)), None);
    assert!(questions.add(&question(3, "name.onion", A), from(1)).is_some(), "it needs no exit");
    let (failed, took) = time(questions.answers()).await;
    assert_eq!((failed[0].0[1], failed[0].0[3] & 0xf), (1, FAILURE));
    assert!((WINDOW - 10 * SECOND..WINDOW - 9 * SECOND).contains(&took), "took {took:?}");
    ready.cancel();
    assert_eq!(answers(&mut questions, SECOND).await, [(2, SUCCESS, from(1))]);
    assert_eq!(exits.all_asked().len(), 1);
}

/// All ends when the future is dropped, and without a warning.
#[tokio::test]
async fn questions_arrive_at_a_socket() {
    let (log, _guard) = Log::collect();
    let act = |_: usize, name: &str| if name.starts_with("slow") { Act::NoAnswer } else { resolved(&["192.0.2.1"]) };
    let exits = Exits::new(act).await;
    let server = Server::new(exits.pool(1));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let asking = async {
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        app.connect(addr).await.unwrap();
        for sent in [&b"no question"[..], &question(1, "slow.example", A), &question(2, "printer.local", A)] {
            app.send(sent).await.unwrap();
        }
        let mut answer = [0; 1000];
        let len = app.recv(&mut answer).await.unwrap();
        assert_eq!((answer[1], answer[3] & 0xf), (2, NO_NAME), "{:?}", &answer[..len]);
        app.send(&question(3, "a.example", A)).await.unwrap();
        let len = app.recv(&mut answer).await.unwrap();
        assert_eq!((answer[1], &answer[len - 4..len]), (3, &[192, 0, 2, 1][..]));
    };
    tokio::select! {
        result = server.serve_dns(socket) => panic!("{result:?}"),
        result = timeout(20 * SECOND, asking) => result.expect("no answer"),
    }
    while exits.ended() == 0 {
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(server.inner.questions.available_permits(), MAX_QUESTIONS);
    assert_eq!(log.lines("WARN"), [""; 0]);
    assert_eq!(log.lines("INFO"), [format!("INFO DNS server listening addr={addr}")]);
}

/// Whatever is asked, no exit learns a name that it must not, and an answer is about the question.
#[tokio::test]
async fn random_questions_are_harmless() {
    let onion = "a".repeat(56);
    let seeds = [
        question(1, "wWw.example", A),
        question(1, "www.Name.Onion", AAAA),
        message(1, b"\x0aname.onion\0", A),
        question(1, "name.onion\0", A),
        question(1, &format!("{onion}.onion.example"), A),
        question(1, "a.0.8.e.f.ip6.arpa", PTR),
        question(1, "1.2.0.192.in-addr.arpa", PTR),
        question(1, &format!("{}ip6.arpa", "1.".repeat(32)), PTR),
    ];
    let answer = Answer::Addrs(vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()]);
    let mut rng = StdRng::seed_from_u64(1);
    let mut lookups = 0;
    for i in 0..20_000 {
        let mut sent = seeds[i % seeds.len()].clone();
        for _ in 0..rng.random_range(1..3) {
            let at = rng.random_range(12..sent.len()); // After the head
            match rng.random_range(0..3) {
                0 => sent[at] = rng.random(),
                1 => sent.insert(at, rng.random()),
                _ => _ = sent.remove(at),
            }
        }
        let Some(asked) = Question::parse(&sent) else { continue };
        match Lookup::new(&asked) {
            Ok(Lookup::AddrsOf(name)) => {
                lookups += 1;
                assert!(name.eq_ignore_ascii_case(asked.name.trim_end_matches('.')), "{asked:?}: {name:?}");
                assert!(!name.ends_with(".onion") && !name.contains(&format!("{onion}.onion")), "{name:?}");
                assert!(name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)), "{name:?}");
            }
            Ok(Lookup::NameOf(addr)) => assert!(asked.kind == PTR && check_addr(addr).is_ok(), "{asked:?}: {addr}"),
            Err(_) => {}
        }
        let mut answer = asked.answer(&answer);
        assert!(answer.len() <= 512 && answer[2] & 0x80 != 0);
        assert_eq!(answer[..2], sent[..2]);
        // Without the flag of an answer, it has to be the same question.
        answer[2] &= 0x7f;
        let back = Question::parse(&answer).unwrap();
        assert_eq!((back.name, back.kind, back.class), (asked.name, asked.kind, asked.class));
    }
    assert!(lookups > 50, "only {lookups} questions were good");
}
