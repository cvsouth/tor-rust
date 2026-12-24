use std::collections::HashMap;
use std::io::Write;

use data_encoding::BASE64_NOPAD;
use flate2::Compression;
use flate2::write::GzEncoder;
use jiff::ToSpan;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::fetch::TimedOut;
use super::testing::*;
use super::*;
use crate::cell;
use crate::circuit::relay as relay_command;
use crate::circuit::testing::{Relays, build};
use crate::descriptor::testing::TestDescriptor;
use crate::internal::rsa_key::testing::{private_key, public_der};
use crate::link::testing::FakeRelay;
use crate::stream::EndError;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

// Relays

#[test]
fn families() {
    let with = |number: u16, family: &[&Relay], ids: &[&str]| {
        let relay = relay(number, "");
        let microdesc = Microdesc {
            family: family.iter().map(|relay| relay.rsa_id).collect(),
            family_ids: ids.iter().map(|id| id.to_string()).collect(),
            ..Microdesc::clone(relay.microdesc.as_ref().unwrap())
        };
        Relay { microdesc: Some(microdesc.into()), ..relay }
    };
    let (one, two) = (relay(1, ""), relay(2, ""));
    for (name, a, b, want) in [
        ("nothing listed", with(1, &[], &[]), with(2, &[], &[]), false),
        ("both list each other", with(1, &[&one, &two], &[]), with(2, &[&one], &[]), true),
        ("only one lists the other", with(1, &[&two], &[]), with(2, &[&two], &[]), false),
        ("a common ID", with(1, &[], &["a", "b"]), with(2, &[], &["c", "b"]), true),
        ("other IDs", with(1, &[], &["a"]), with(2, &[], &["b"]), false),
        ("nothing known", Relay { microdesc: None, ..relay(1, "") }, with(2, &[&one], &["a"]), false),
    ] {
        assert_eq!((a.same_family(&b), b.same_family(&a)), (want, want), "{name}");
    }
}

#[test]
fn ports() {
    let unknown = |flags| Relay { microdesc: None, ..relay(1, flags) };
    let policy = |ipv4, ipv6| {
        let (exit_policy, ipv6_policy) = (PortPolicy::parse(ipv4), PortPolicy::parse(ipv6));
        Relay {
            microdesc: Some(Arc::new(Microdesc { exit_policy, ipv6_policy, ..Microdesc::default() })),
            ..relay(1, "Exit")
        }
    };
    for (relay, port, want) in [
        (unknown("Exit"), 443, [true, false]),
        (unknown("Exit"), 80, [true, false]),
        (unknown("Exit"), 22, [false, false]),
        (unknown(""), 443, [false, false]),
        (policy("accept 22", "accept 443"), 22, [true, false]),
        (policy("accept 22", "accept 443"), 443, [false, true]),
    ] {
        assert_eq!([relay.allows_port(port), relay.allows_ipv6_port(port)], want);
    }
}

#[test]
fn info_needs_microdescriptor() {
    let mut relay = relay(1, "");
    let microdesc = relay.microdesc.clone().unwrap();
    let info = relay.info().unwrap();
    assert_eq!((info.rsa_id, info.ed25519_id, info.ntor_key), (relay.rsa_id, microdesc.ed25519_id, microdesc.ntor_key));
    assert_eq!((info.addr, info.ipv6), (relay.ipv4, None));
    relay.flags.no_ed_consensus = true;
    assert_eq!(relay.info().unwrap().ed25519_id, None);
    relay.microdesc = None;
    assert_eq!(relay.info(), None);
}

// Requests

#[tokio::test(start_paused = true)]
async fn fetches_documents() {
    for (hops, accept) in [(1, "Accept-Encoding: deflate, gzip, identity\r\n"), (3, "")] {
        let (circuit, requests) = directory(hops, |_| ok(b"document")).await;
        assert_eq!(fetch(&circuit, "/tor/keys/all", 8).await.unwrap(), b"document");
        let addr = circuit.last_addr();
        assert_eq!(*requests.lock().unwrap(), [format!("GET /tor/keys/all HTTP/1.0\r\nHost: {addr}\r\n{accept}\r\n")]);

        let err = fetch(&circuit, "/tor/keys/all", 7).await.unwrap_err().to_string();
        assert!(err.contains("/tor/keys/all"), "{err}");
        fetch(&circuit, "/x\r\nHost: y", 100).await.unwrap_err();
        assert_eq!(requests.lock().unwrap().len(), 2, "two lines are no path");
    }
}

/// Errors do not get longer than what somebody reads.
#[tokio::test(start_paused = true)]
async fn errors_are_short() {
    let (circuit, _) = directory(1, |_| vec![(Duration::ZERO, b"HTTP/1.0 503 Busy\r\n\r\n".into())]).await;
    let err = fetch(&circuit, &format!("/tor/micro/d/{}", "x".repeat(22_000)), 100).await.unwrap_err().to_string();
    assert!(err.contains("/tor/micro/d/xx") && err.contains("503") && err.len() < 150, "{err}");
}

/// A consensus comes through unchanged, even at a rate that takes most of the time allowed.
#[tokio::test(start_paused = true)]
async fn slow_consensus() {
    let want = b"0123456789abcdef".repeat(4_000_000 / 16);
    let mut pieces = ok(b"");
    pieces.extend(want.chunks(120_000).map(|piece| (15 * SECOND, piece.to_vec()))); // 8 KB/s
    let (circuit, _) = directory(1, move |_| pieces.clone()).await;
    let start = Instant::now();
    assert!(fetch_consensus(&circuit).await.unwrap() == want);
    assert!(start.elapsed() > 8 * MINUTE);
}

#[tokio::test(start_paused = true)]
async fn time_limits() {
    let hour = 60 * MINUTE;
    let header = |after| (after, b"HTTP/1.0 200 OK\r\n\r\npartial".to_vec());
    let trickle = [header(Duration::ZERO)].into_iter().chain(vec![(10 * SECOND, b"x".to_vec()); 1000]).collect();
    for (name, answer, want) in [
        ("no response", vec![header(hour)], 20 * SECOND),
        ("stops halfway", vec![header(10 * SECOND), header(hour)], 30 * SECOND),
        ("stops in the headers", vec![(10 * SECOND, b"HTTP/1.0 200 OK\r\n".into()), header(hour)], 30 * SECOND),
        ("trickles", trickle, 10 * MINUTE),
    ] {
        let (circuit, _) = directory(1, move |_| answer.clone()).await;
        let start = Instant::now();
        let err = fetch(&circuit, "/test", 10_000).await.unwrap_err();
        assert!(err.is::<TimedOut>(), "{name}: {err}");
        assert_eq!(start.elapsed().as_secs(), want.as_secs(), "{name}");
    }
}

/// They also hold as long as the request itself cannot be sent.
#[tokio::test(start_paused = true)]
async fn time_limit_while_writing() {
    for blocked in ["line", "window"] {
        let (setup, _relays) = build(1).await;
        let circuit = setup.finish();
        let window = circuit.window().clone();
        let mut taken = None;
        match blocked {
            "line" => circuit.block_line(),
            _ => taken = window.clone().try_acquire_many_owned(window.available_permits() as u32).ok(),
        }
        let start = Instant::now();
        let result = fetch::fetch_within(10 * SECOND, &circuit, "/test", None, 100).await;
        assert!(result.unwrap_err().is::<TimedOut>(), "{blocked}");
        assert_eq!(start.elapsed().as_secs(), 10, "{blocked}");
        drop(taken);
    }
}

/// What has arrived counts if it is complete, however the stream has ended.
#[tokio::test(start_paused = true)]
async fn early_end() {
    let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
    compressed.write_all(b"document").unwrap();
    let compressed = compressed.finish().unwrap();
    let with = |header: &str, body: &[u8]| [b"HTTP/1.0 200 OK\r\n", header.as_bytes(), b"\r\n", body].concat();
    for (name, response, works) in [
        ("no length", with("", b"document"), false),
        ("whole length", with("Content-Length: 8\r\n", b"document"), true),
        ("part of the length", with("Content-Length: 9\r\n", b"document"), false),
        ("compressed", with("Content-Encoding: gzip\r\n", &compressed), true),
        ("compressed, but cut off", with("Content-Encoding: gzip\r\n", &compressed[..compressed.len() - 1]), false),
    ] {
        let (setup, mut relays) = build(1).await;
        let circuit = setup.finish();
        let relay = async {
            let stream = relays.next().await.message().stream;
            relays.answer(relay_command::CONNECTED, stream, b"");
            relays.answer(relay_command::DATA, stream, &response);
            relays.answer(relay_command::END, stream, &[4]);
            relays.drain().await
        };
        let (result, _) = tokio::join!(fetch(&circuit, "/test", 100), relay);
        assert_eq!(result.as_ref().is_ok_and(|document| document == b"document"), works, "{name}: {result:?}");
        assert!(works || result.unwrap_err().to_string().contains("ended early"), "{name}");
    }
}

/// A server can have sent all of a compressed document and then leave the stream open.
#[tokio::test(start_paused = true)]
async fn compressed_document_without_an_end() {
    let mut response =
        GzEncoder::new(b"HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec(), Compression::default());
    response.write_all(b"document").unwrap();
    let response = response.finish().unwrap();
    for (missing, works) in [(0, true), (1, false)] {
        let piece = response[..response.len() - missing].to_vec();
        let answer = move |_: &str| vec![(Duration::ZERO, piece.clone()), (60 * MINUTE, Vec::new())];
        let (circuit, _) = directory(1, answer).await;
        let result = fetch(&circuit, "/test", 100).await;
        assert_eq!(result.is_ok(), works, "{result:?}");
        assert!(works || result.unwrap_err().is::<TimedOut>());
    }
}

/// If the server refuses the stream while the request is still being sent, the error says why.
#[tokio::test(start_paused = true)]
async fn refused_while_writing() {
    let (setup, mut relays) = build(1).await;
    let circuit = setup.finish();
    let window = circuit.window().clone();
    let taken = window.clone().try_acquire_many_owned(window.available_permits() as u32).unwrap();
    let relay = async {
        let stream = relays.next().await.message().stream;
        relays.answer(relay_command::END, stream, &[EndError::NOT_DIRECTORY]);
        relays
    };
    let (result, _relays) = tokio::join!(fetch(&circuit, "/test", 100), relay);
    let err = result.unwrap_err();
    assert_eq!(err.find::<EndError>().map(|end| end.reason), Some(EndError::NOT_DIRECTORY), "{err}");
    drop(taken);
}

// Documents

#[tokio::test(start_paused = true)]
async fn newer_consensus() {
    let dated = |hour| {
        let items = format!("network-status-version 3 microdesc\nvalid-after 2026-06-01 {hour}:00:00\n");
        signed(&(items + "fresh-until 2026-06-01 20:00:00\nvalid-until 2026-06-01 20:00:00\n"), 5)
    };
    let current = Consensus::verify(dated(12), &key_certs()).unwrap();
    let _clock = crate::internal::clock::fake::set(current.valid_after + 2.hours());
    let newer = dated(13);
    let hash = |text: &[u8]| data_encoding::HEXUPPER.encode(&sha3::Sha3_256::digest(text));
    let text = str::from_utf8(&newer).unwrap();
    let (line, rest) = text.split_once("fresh").unwrap();
    let signatures = &rest[rest.find("directory-signature").unwrap()..];
    let diff = |from: &[u8], change: &str| {
        let hashes = format!("hash {} {}\n", hash(from), hash(&newer));
        let commands = format!("5,$d\n4a\n{signatures}.\n{change}c\n{line}.\n");
        ok(format!("network-status-diff-version 1\n{hashes}{commands}").as_bytes())
    };
    let status = |status: &str| vec![(Duration::ZERO, format!("HTTP/1.0 {status}\r\n\r\n").into_bytes())];

    let held = format!(
        "If-Modified-Since: Mon, 01 Jun 2026 12:03:00 GMT\r\nAccept-Encoding: deflate, gzip, identity\r\n\
                        X-Or-Diff-From-Consensus: {}\r\n\r\n",
        hash(current.signed())
    );
    let nothing_held = "Accept-Encoding: deflate, gzip, identity\r\n\r\n";
    let empty = Consensus::default();
    #[derive(Debug, PartialEq)]
    enum Want {
        Newer,
        Nothing,
        BadDiff,
        Error,
    }
    for (name, current, answer, want) in [
        ("diff", &current, diff(current.signed(), "1,2"), Want::Newer),
        ("whole consensus", &current, ok(&newer), Want::Newer),
        ("diff that does not fit", &current, diff(current.signed(), "1,3"), Want::BadDiff),
        ("diff for another one", &current, diff(b"other", "1,2"), Want::BadDiff),
        ("nothing newer", &current, status("304 Not modified"), Want::Nothing),
        ("busy", &current, status("503 Directory busy"), Want::Error),
        ("no consensus yet", &empty, ok(&newer), Want::Newer),
        ("nothing newer than none", &empty, status("304 Not modified"), Want::Error),
    ] {
        let (circuit, requests) = directory(1, move |_| answer.clone()).await;
        let got = match fetch_newer_consensus(&circuit, current).await {
            Ok(Some(document)) => {
                assert!(document == newer, "{name}");
                Want::Newer
            }
            Ok(None) => Want::Nothing,
            Err(err) if err.is::<BadDiff>() => Want::BadDiff,
            Err(_) => Want::Error,
        };
        assert_eq!(got, want, "{name}");
        let headers = if current.signed().is_empty() { nothing_held } else { &held };
        let path = "/tor/status-vote/current/consensus-microdesc";
        let want = format!("GET {path} HTTP/1.0\r\nHost: {}\r\n{headers}", circuit.last_addr());
        assert_eq!(*requests.lock().unwrap(), [want], "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn key_certs_from_directory() {
    let _clock = crate::internal::clock::fake::set("2026-12-24T00:00:00Z".parse().unwrap());
    let real = include_bytes!("../../testdata/keycert.txt");
    for (document, works) in [(&real[..], true), (b"", false), (&real[..1000], false)] {
        let (circuit, requests) = directory(1, move |_| ok(document)).await;
        assert_eq!(fetch_key_certs(&circuit).await.is_ok_and(|certs| certs.len() == 1), works);
        assert!(requests.lock().unwrap()[0].starts_with("GET /tor/keys/all "));
    }
}

/// Returns relays without their microdescriptors, and those, by the names in requests.
fn relays_without_microdescs(n: usize) -> (Vec<Relay>, HashMap<String, String>) {
    let relays = (0..n).map(|i| {
        let key = BASE64_NOPAD.encode(&Sha256::digest(i.to_be_bytes()));
        let text = format!("onion-key\nntor-onion-key {key}\n");
        let digest = Sha256::digest(&text).into();
        let relay = Relay { microdesc_digest: Some(digest), microdesc: None, ..relay(i as u16, "") };
        (relay, (BASE64_NOPAD.encode(&digest), text))
    });
    relays.unzip()
}

/// Returns what a directory with these microdescriptors answers to a request.
fn microdescs(request: &str, texts: &HashMap<String, String>) -> Vec<u8> {
    let digests = request.strip_prefix("GET /tor/micro/d/").unwrap().split_once(' ').unwrap().0;
    digests.split('-').filter_map(|digest| texts.get(digest)).flat_map(|text| text.bytes()).collect()
}

fn known(relays: &[Relay]) -> usize {
    relays.iter().filter(|relay| relay.microdesc.is_some()).count()
}

/// A second directory is only asked for what the first one has left out.
#[tokio::test(start_paused = true)]
async fn missing_microdescriptors() {
    let (mut relays, texts) = relays_without_microdescs(700);
    let name = |i: usize| BASE64_NOPAD.encode(&relays[i].microdesc_digest.unwrap());
    let missing = [name(7), name(650)];
    let mut partial = texts.clone();
    partial.retain(|name, _| !missing.contains(name));

    let (first, requests) = directory(1, move |request| ok(&microdescs(request, &partial))).await;
    fetch_microdescs(&first, &mut relays).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 2, "500 at a time");
    assert_eq!((known(&relays), relays[7].microdesc.is_none(), relays[650].microdesc.is_none()), (698, true, true));

    let (second, requests) = directory(1, move |request| ok(&microdescs(request, &texts))).await;
    fetch_microdescs(&second, &mut relays).await.unwrap();
    assert_eq!(known(&relays), 700);
    let path = format!("GET /tor/micro/d/{} ", missing.join("-"));
    assert!(requests.lock().unwrap().iter().all(|request| request.starts_with(&path)), "asks for something else");
    fetch_microdescs(&second, &mut relays).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1, "asks although nothing is missing");
}

#[tokio::test(start_paused = true)]
async fn useless_microdescriptors() {
    let (relays, texts) = relays_without_microdescs(3);
    let text = texts.values().next().unwrap().clone();
    let other = text.replace("ntor-onion-key ", "id ed25519 x\nntor-onion-key ");
    for (name, answer) in [
        ("none", ok(b"")),
        ("not asked for", ok(other.as_bytes())),
        ("refused", vec![(Duration::ZERO, b"HTTP/1.0 404 Not found\r\n\r\n".into())]),
    ] {
        let (circuit, _) = directory(1, move |_| answer.clone()).await;
        assert!(fetch_microdescs(&circuit, &mut relays.clone()).await.is_err(), "{name}");
    }
}

/// A directory must not have the client use a lot of memory with a small compressed answer.
#[tokio::test(start_paused = true)]
async fn long_microdescriptors() {
    const MAX: usize = 10 * 1024 * 1024;
    let (relays, texts) = relays_without_microdescs(1);
    let text = texts.values().next().unwrap().clone().into_bytes();
    for extra in [0, 1] {
        let mut answer =
            GzEncoder::new(b"HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec(), Compression::fast());
        answer.write_all(&text).unwrap();
        answer.write_all(&vec![b'x'; MAX + extra - text.len()]).unwrap();
        let answer = answer.finish().unwrap();
        // That is part of the microdescriptor, so its hash is another one than what was asked for.
        let (circuit, _) = directory(1, move |_| vec![(Duration::ZERO, answer.clone())]).await;
        let err = fetch_microdescs(&circuit, &mut relays.clone()).await.unwrap_err().to_string();
        assert_eq!(err.contains("more than"), extra > 0, "{err}");
    }
}

/// The time limits are for all microdescriptors together, not for each request.
#[tokio::test(start_paused = true)]
async fn slow_microdescriptors() {
    for (name, delay, want, count) in [
        ("silent", 60 * MINUTE, 20 * SECOND, 0),
        ("slow", 15 * SECOND, 10 * MINUTE, 13 * MICRODESCS_PER_REQUEST), // 13 of 15 requests in 10 minutes
    ] {
        let (mut relays, texts) = relays_without_microdescs(15 * MICRODESCS_PER_REQUEST);
        let answer = move |request: &str| {
            let response = [b"HTTP/1.0 200 OK\r\n\r\n", &microdescs(request, &texts)[..]].concat();
            response.chunks(response.len() / 3 + 1).map(|piece| (delay, piece.to_vec())).collect()
        };
        let (circuit, _) = directory(1, answer).await;
        let start = Instant::now();
        assert_eq!(fetch_microdescs(&circuit, &mut relays).await.is_ok(), count > 0, "{name}");
        assert_eq!(start.elapsed().as_secs(), want.as_secs(), "{name}");
        assert_eq!(known(&relays), count, "{name}");
    }
}

// Bridges

/// Returns the answer to a request for the descriptor of a bridge at `addr`. `change` can change
/// what the bridge says.
async fn bridge(addr: &str, change: impl FnOnce(&mut TestDescriptor)) -> (Result<Relay>, TestDescriptor) {
    let bridge = FakeRelay::new().with_rsa_identity(0);
    let mut test = TestDescriptor::of(bridge.identity_key.clone());
    test.items = format!("or-address [2001:db8::7]:9002\nfamily ${}\n", "0A".repeat(20));
    change(&mut test);
    let (link, from, to) = bridge.link_at(addr.parse().unwrap()).await;
    let mut relays = Relays::new(from, to);
    let share = link.into();
    let circuit = relays.add_circuit(&share, 1).await.finish();
    let requests = Requests::default();
    let text = test.text();
    tokio::spawn(serve(relays, move |_| ok(text.as_bytes()), requests.clone()));
    let result = fetch_bridge(&circuit, share.link(), MINUTE).await;
    assert!(requests.lock().unwrap()[0].starts_with("GET /tor/server/authority.z HTTP/1.0\r\n"));
    (result, test)
}

#[tokio::test]
async fn bridge_descriptor() {
    for (addr, ipv4, ipv6) in [
        ("192.0.2.7:9001", "192.0.2.7:9001", "[2001:db8::7]:9002"),
        ("192.0.2.1:443", "192.0.2.1:443", "[2001:db8::7]:9002"),
        ("[2001:db8::1]:443", "192.0.2.7:9001", "[2001:db8::1]:443"),
    ] {
        let (relay, test) = bridge(addr, |_| {}).await;
        let relay = relay.unwrap();
        assert_eq!((relay.ipv4, relay.ipv6), (ipv4.parse().unwrap(), Some(ipv6.parse().unwrap())), "{addr}");
        let info = relay.info().unwrap();
        assert_eq!((info.rsa_id, info.ed25519_id), (test.rsa_id(), Some(test.identity.verifying_key().to_bytes())));
        assert_eq!(info.ntor_key, test.ntor_key);
        assert_eq!(relay.microdesc.as_ref().unwrap().family, [[0x0a; 20]]);
        assert!(!relay.allows_port(443), "nothing is known about that");
    }
}

/// The link has proved that the relay at its end is another one than that of the descriptor.
#[tokio::test]
async fn descriptor_of_another_bridge() {
    let (other_rsa, _) = bridge("192.0.2.7:9001", |test| test.rsa = private_key(1)).await;
    let (other_ed25519, _) = bridge("192.0.2.7:9001", |test| *test = TestDescriptor::new()).await;
    for result in [other_rsa, other_ed25519] {
        let err = result.unwrap_err().to_string();
        assert!(err.contains("another relay") && !err.contains("192.0"), "{err}");
    }
    let (wrong, _) = bridge("192.0.2.7:9001", |test| test.signer = test.identity.clone()).await;
    assert!(wrong.is_err());
}

/// A bridge that sends its descriptor very slowly cannot have the client wait for longer than it
/// wants to.
#[tokio::test(start_paused = true)]
async fn slow_bridge() {
    let (link, from, to) = FakeRelay::new().link().await;
    let mut relays = Relays::new(from, to);
    let share = link.into();
    let circuit = relays.add_circuit(&share, 1).await.finish();
    let pieces: Answer = ok(b"").into_iter().chain(vec![(SECOND, b"x".to_vec()); 1000]).collect();
    tokio::spawn(serve(relays, move |_| pieces.clone(), Requests::default()));
    let start = Instant::now();
    assert!(fetch_bridge(&circuit, share.link(), 45 * SECOND).await.unwrap_err().is::<TimedOut>());
    assert_eq!(start.elapsed().as_secs(), 45);
}

// The first circuit

/// The client creates a circuit only with the relay that has the authority's identity. Nothing
/// else protects that circuit.
#[tokio::test]
async fn bootstrap_checks_identity() {
    let nobody = "127.0.0.1:1".parse().unwrap(); // Where it must not connect to
    let nobody_v6 = "[::1]:1".parse().unwrap();
    for (name, rsa_key, over_ipv6, creates) in [
        ("authority", Some(0), false, true),
        ("authority over IPv6", Some(0), true, true),
        ("another relay", Some(1), false, false),
        ("no RSA identity", None, false, false),
    ] {
        let listener = TcpListener::bind(if over_ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).await.unwrap();
        let (ipv4, ipv6) = match listener.local_addr().unwrap() {
            SocketAddr::V4(addr) => (addr, nobody_v6),
            SocketAddr::V6(addr) => (nobody, addr),
        };
        let rsa_id = crate::internal::rsa_key::RsaKey::from_der(&public_der(&private_key(0))).unwrap().digest();
        let authority = Authority { nickname: "test", ipv4, ipv6: Some(ipv6), v3_ident: [1; 20], rsa_id };
        let relay = match rsa_key {
            Some(key) => FakeRelay::new().with_rsa_identity(key),
            None => FakeRelay::new(),
        };
        let relay = async {
            let (mut from, _to, _) = relay.accept(listener.accept().await.unwrap().0).await.ok()?;
            from.cell().await.ok().map(|cell| cell.command())
        };
        let client = tokio::spawn(async move { bootstrap_circuit(&authority, over_ipv6).await.map(drop) });
        let asked = tokio::time::timeout(5 * SECOND, relay).await.unwrap();
        assert_eq!(asked, creates.then_some(cell::CREATE_FAST), "{name}");
        if !creates {
            let err = client.await.unwrap().unwrap_err().to_string();
            assert!(err.starts_with(&format!("circuit to test ({ipv4}): ")), "{err}");
        }
    }
    let no_ipv6 = Authority { ipv6: None, ..AUTHORITIES[0].clone() };
    assert!(bootstrap_circuit(&no_ipv6, true).await.unwrap_err().to_string().contains("no IPv6"));
}
