use std::collections::HashSet;

use data_encoding::HEXLOWER_PERMISSIVE;
use tokio::time::{sleep, timeout};

use super::testing::{Event, Relays, build, build_watched, sendme};
use super::*;
use crate::descriptor::RelayInfo;
use crate::link::testing::{FakeRelay, settle};

const SECOND: Duration = Duration::from_secs(1);
/// How long it takes until a link that nothing arrives on gets no more streams.
const SILENT: Duration = Duration::from_secs(10);

fn hex(text: &str) -> Vec<u8> {
    HEXLOWER_PERMISSIVE.decode(text.split_whitespace().collect::<String>().as_bytes()).unwrap()
}

fn service_keys() -> ServiceKeys {
    ServiceKeys { forward_digest: [1; 32], backward_digest: [2; 32], forward_key: [3; 32], backward_key: [4; 32] }
}

// Building

/// Messages get through in both directions, over any number of hops and to an onion service.
/// The first cells that go past the guard are RELAY_EARLY.
#[tokio::test(start_paused = true)]
async fn messages_get_through() {
    for (hops, service) in [(1, false), (2, false), (3, false), (4, false), (4, true)] {
        let (mut setup, mut relays) = build(hops).await;
        if service {
            setup.add_service(&service_keys());
            relays.add_service(&service_keys());
        }
        let last = setup.hops() - 1;
        assert_eq!(last, relays.hops() - 1);
        let (mut early, mut late) = (0, false);
        for i in 0..20u8 {
            let body = vec![i; 25 * i as usize];
            setup.send(relay::INTRODUCE1, &body).await.unwrap();
            let got = relays.next().await.message();
            assert_eq!((got.hop, got.command, got.stream, got.data), (last, relay::INTRODUCE1, 0, body.clone()));
            assert!(!(got.early && late), "they are not the first ones");
            late |= !got.early;
            early += usize::from(got.early);
            relays.send(last, relay::INTRODUCE_ACK, 0, &body);
            assert_eq!(setup.receive(relay::INTRODUCE_ACK).await.unwrap().data(), body);
        }
        // Those with EXTEND2 count too. The first number is random.
        let extensions = hops - 1;
        match hops {
            1 => assert_eq!(early, 0, "C Tor sends none to a directory either"),
            _ => assert!((7..=8).contains(&(early + extensions)), "{early} messages were RELAY_EARLY"),
        }
        drop(setup);
        relays.expect_destroy().await;
    }
}

/// The number of RELAY_EARLY cells is random, as in C Tor.
#[tokio::test(start_paused = true)]
async fn early_cells_vary() {
    let mut counts = HashSet::new();
    for _ in 0..40 {
        let (mut setup, mut relays) = build(2).await;
        let mut count = 0;
        for _ in 0..10 {
            setup.send(relay::INTRODUCE1, b"").await.unwrap();
            count += u8::from(relays.next().await.message().early);
        }
        counts.insert(count);
    }
    assert_eq!(counts, HashSet::from([6, 7]));
}

/// Relays refuse EXTEND2 in any other cell than RELAY_EARLY. If there is none left, the circuit
/// goes on as it was.
#[tokio::test(start_paused = true)]
async fn extend_after_data() {
    let (mut setup, mut relays) = build(2).await;
    let third = relays.info(3);
    for _ in 0..3 {
        setup.send(relay::INTRODUCE1, b"").await.unwrap();
        relays.next().await;
    }
    let (extended, ()) = tokio::join!(setup.extend(&third, true), relays.extend());
    extended.unwrap();
    for _ in 0..8 {
        setup.send(relay::INTRODUCE1, b"").await.unwrap();
        relays.next().await;
    }
    assert!(setup.extend(&third, true).await.is_err());
    relays.expect_nothing().await;
    setup.send(relay::INTRODUCE1, b"goes on").await.unwrap();
    assert_eq!(relays.next().await.message().data, b"goes on");
    assert_eq!(setup.last_addr, third.addr.into());
}

/// The body of CREATED2 and EXTENDED2 has the length of the handshake first.
fn wrong_answers(right: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let changed = |at: usize| {
        let mut body = right.to_vec();
        body[at] ^= 1;
        body
    };
    vec![
        ("wrong length", changed(1)),
        ("another key", changed(2)),
        ("wrong proof", changed(65)),
        ("nothing", Vec::new()),
        ("too short", right[..65].to_vec()),
    ]
}

/// The client gives a circuit up unless the relay's answer is right, and says so to the relay if
/// that has made one. Nothing of the circuit stays on the link.
#[tokio::test(start_paused = true)]
async fn create_fails() {
    let (link, from, to) = FakeRelay::new().link().await;
    let share = Share::from(link);
    let mut relays = Relays::new(from, to);
    let info = relays.info(1);
    for (name, command, body, told) in [
        ("DESTROY", cell::DESTROY, vec![7], false),
        ("another cell", cell::RELAY, vec![], true),
        ("wrong length", cell::CREATED2, vec![0, 63], true),
        ("wrong handshake", cell::CREATED2, vec![0, 64], true),
    ] {
        let create = Setup::create(share.clone(), &info, CREATE_TIMEOUT);
        let answer = async {
            let Event::Create(create) = relays.next().await else { panic!("{name}: no CREATE") };
            relays.circuit = create.circuit();
            let mut cell = Cell::new(create.circuit(), command);
            cell.payload_mut()[..body.len()].copy_from_slice(&body);
            relays.write(&cell);
        };
        let (result, ()) = tokio::join!(create, answer);
        let err = result.err().unwrap_or_else(|| panic!("{name}: there is a circuit"));
        assert_eq!(err.find::<Destroyed>().map(|err| err.reason), (!told).then_some(7), "{name}: {err}");
        if told {
            relays.expect_destroy().await;
        } else {
            relays.expect_nothing().await;
        }
    }

    // No answer in time, and nobody who waits for it
    for limit in [SECOND, 10 * CREATE_TIMEOUT] {
        let result = timeout(2 * SECOND, Setup::create(share.clone(), &info, limit)).await;
        if let Ok(result) = result {
            assert!(result.err().unwrap().is::<NoAnswer>());
        }
        let Event::Create(create) = relays.next().await else { panic!("no CREATE") };
        relays.circuit = create.circuit();
        relays.expect_destroy().await;
    }
    let (result, ()) = tokio::join!(Setup::create(share.clone(), &info, CREATE_TIMEOUT), async { relays.close() });
    assert!(result.err().unwrap().is::<NoAnswer>());
}

/// Sends a message each way on a circuit that was made with CREATE_FAST.
#[tokio::test(start_paused = true)]
async fn create_fast() {
    for right in [true, false] {
        let (link, from, to) = FakeRelay::new().link().await;
        let addr = link.addr();
        let mut relays = Relays::new(from, to);
        let relay = async {
            let Event::Create(create) = relays.next().await else { panic!("no CREATE_FAST") };
            assert_eq!(create.command(), cell::CREATE_FAST);
            let (x, rest) = create.payload().split_at(20);
            assert!(x != [0; 20] && rest.iter().all(|&byte| byte == 0));
            let y = [9; 20];
            let output = setup::kdf_tor(&[x, &y].concat());
            let mut created = Cell::new(create.circuit(), cell::CREATED_FAST);
            created.payload_mut()[..20].copy_from_slice(&y);
            created.payload_mut()[20..40].copy_from_slice(&output[..20]);
            created.payload_mut()[39] ^= u8::from(!right);
            relays.add(create.circuit(), &crate::ntor::Keys::from_bytes(&output[20..]));
            relays.write(&created);
        };
        let (setup, ()) = tokio::join!(Setup::create_fast(link.into(), CREATE_TIMEOUT), relay);
        if !right {
            assert!(setup.is_err());
            relays.expect_destroy().await;
            continue;
        }
        let mut setup = setup.unwrap();
        assert_eq!((setup.hops(), setup.last_addr), (1, addr));
        setup.send(relay::BEGIN_DIR, b"request").await.unwrap();
        assert_eq!(relays.next().await.message().data, b"request");
        relays.answer(relay::DATA, 1, b"answer");
        assert_eq!(setup.receive(relay::DATA).await.unwrap().data(), b"answer");
    }
}

/// These are values of C Tor (`test_crypto_kdf_TAP` in test_crypto.c).
#[test]
fn kdf_tor() {
    for (secret, output) in [
        (
            "",
            "5ba93c9db0cff93f52b521d7420e43f6eda2784fbf8b4530d8d246dd74ac53a13471bba17941dff7c4ea21bb365bbeeaf5f2
             c654883e56d11e43c44e9842926af7ca0a8cca12604f945414f07b01e13da42c6cf1de3abfdea9b95f34687cbbe92b9a7383",
        ),
        (
            "Tor",
            "776c6214fc647aaa5f683c737ee66ec44f03d0372e1cce69227950f236ddf1e329a7ce7c227903303f525a8c6662426e8034
             870642a6dabbd41b5d97ec9bf2312ea729992f48f8ea2d0ba83f45dfda1a80bdc8b80de01b23e3e0ffae099b3e4ccf28dc28",
        ),
    ] {
        assert_eq!(setup::kdf_tor(secret.as_bytes())[..], hex(output));
    }
}

/// Compares EXTEND2 with cells in C Tor's `test_cfmt_extend_cells` (test_cell_formats.c). One of
/// them has an IPv6 address too, which clients leave out (see
/// `circuit_send_intermediate_onion_skin`).
#[test]
fn extend2_is_like_ctor() {
    let mut relay = RelayInfo {
        rsa_id: *b"anarchoindividualist",
        ed25519_id: Some(*b"brownshoesdontmakeit/brownshoesd"),
        ntor_key: [0; 32],
        addr: "18.244.0.1:61681".parse().unwrap(),
        ipv6: Some("[2002::f0:c51e]:4370".parse().unwrap()),
    };
    let short = b"\x02\x00\x06\x12\xf4\x00\x01\xf0\xf1\x02\x14anarchoindividualist";
    let long = [&[3], &short[1..], b"\x03\x20brownshoesdontmakeit/brownshoesd"].concat();
    assert_eq!(setup::link_specifiers(&relay, true), long);
    assert_eq!(setup::link_specifiers(&relay, false), short);
    relay.ed25519_id = None;
    assert_eq!(setup::link_specifiers(&relay, true), short);
}

/// Which errors of `extend` say that nothing came back, and which that a relay has ended the
/// circuit. The others are held against the relay, so nobody on the way to the guard may cause
/// them.
#[tokio::test(start_paused = true)]
async fn extend_fails() {
    let mut cases = vec![
        ("ended by the first relay", 0, false, Some((3, true))),
        ("ended by the next one", 0, false, Some((11, false))),
        ("no answer", 0, true, None),
        ("link closed", 0, true, None),
        ("silent link", 0, true, None),
        ("truncated", 0, false, None),
        ("another answer", 0, false, None),
        ("from the guard", 0, false, None),
        ("not encrypted", 0, false, None),
    ];
    cases.extend((0..5).map(|i| ("wrong answer", i, false, None)));
    for (name, i, no_answer, destroyed) in cases {
        let (mut setup, mut relays) = build_watched(2).await;
        let info = relays.info(3);
        let start = Instant::now();
        let relay = async {
            let extend = relays.next().await.message();
            assert_eq!(extend.command, relay::EXTEND2);
            let (right, _) = relays.answer_extend(&extend);
            match name {
                "ended by the first relay" => relays.destroy(3),
                "ended by the next one" => relays.destroy(11),
                "no answer" => {
                    while start.elapsed() < CREATE_TIMEOUT {
                        sleep(SECOND).await;
                        relays.write(&Cell::new(0, cell::PADDING)); // The link works
                    }
                }
                "link closed" => relays.close(),
                "silent link" => {}
                "truncated" => _ = relays.send(0, relay::TRUNCATED, 0, &[1]),
                "another answer" => _ = relays.send(1, relay::INTRODUCE_ACK, 0, &right),
                "from the guard" => _ = relays.send(0, relay::EXTENDED2, 0, &right),
                "not encrypted" => relays.write(&Cell::new(extend.circuit, cell::RELAY)),
                _ => {
                    let (what, body) = &wrong_answers(&right)[i];
                    println!("{what}");
                    relays.send(1, relay::EXTENDED2, 0, body);
                }
            }
            sleep(Duration::ZERO).await;
        };
        let (result, ()) = tokio::join!(setup.extend(&info, false), relay);
        let err = result.unwrap_err();
        assert_eq!(err.is::<NoAnswer>(), no_answer, "{name}: {err}");
        assert_eq!(err.find::<Destroyed>().map(|err| (err.reason, err.by_first_relay())), destroyed, "{name}: {err}");
        match name {
            "no answer" => assert!(start.elapsed() >= CREATE_TIMEOUT),
            "silent link" => assert!(start.elapsed() < SILENT + SECOND),
            _ => assert!(start.elapsed() < SECOND, "{name}"),
        }
        drop(setup);
        if name != "link closed" {
            let told = relays.drain().await.contains(&Event::Destroy(relays.circuit));
            assert_eq!(told, destroyed.is_none(), "{name}");
        }
    }
}

/// The replies to messages about the circuit come from the last hop. One from another hop ends
/// the circuit, as does an answer to something else. Other messages are ignored, whoever sends
/// them.
#[tokio::test(start_paused = true)]
async fn reply_from_wrong_hop() {
    const DROP: u8 = 10;
    const UNKNOWN: u8 = 200;
    for hop in 0..3 {
        for command in [relay::RENDEZVOUS_ESTABLISHED, relay::RENDEZVOUS2, relay::SENDME, DROP, UNKNOWN] {
            let (mut setup, mut relays) = build(3).await;
            relays.send(hop, command, 0, b"");
            relays.answer(relay::RENDEZVOUS_ESTABLISHED, 0, b"right");
            let got = setup.receive(relay::RENDEZVOUS_ESTABLISHED).await;
            let want: Option<&[u8]> = match command {
                DROP | UNKNOWN => Some(b"right"),
                relay::RENDEZVOUS_ESTABLISHED if hop == 2 => Some(b""),
                _ => None,
            };
            assert_eq!(got.ok().as_ref().map(RelayCell::data), want, "command {command} from hop {hop}");
            if want.is_some() {
                relays.expect_nothing().await;
            } else {
                relays.expect_destroy().await;
                assert!(setup.send(relay::INTRODUCE1, b"").await.is_err());
            }
        }
    }
}

/// Nothing is lost if somebody stops waiting for a message, and the circuit goes on.
#[tokio::test(start_paused = true)]
async fn waiting_can_stop() {
    let (mut setup, mut relays) = build(3).await;
    assert!(timeout(SECOND, setup.receive(relay::INTRODUCE_ACK)).await.is_err());
    relays.write(&Cell::new(relays.circuit, cell::PADDING));
    relays.answer(relay::INTRODUCE_ACK, 0, b"");
    assert!(timeout(SECOND, setup.receive(relay::INTRODUCE_ACK)).await.unwrap().is_ok());
    relays.expect_nothing().await;
}

/// A message that has to be answered does not wait for longer than the answer would, if the
/// connection died while there was more to send than the system takes. The relay is told to end
/// the circuit if the connection recovers and the message is sent after all.
#[tokio::test(start_paused = true)]
async fn stuck_link() {
    let (link, from, to) = FakeRelay::new().watched_link().await;
    let share = Share::from(link);
    let mut relays = Relays::new(from, to);
    let info = relays.info(1);
    let upload = share.link().channel().send(vec![0; 200 * cell::CELL_LEN], None);
    let start = Instant::now();
    let err = Setup::create(share.clone(), &info, CREATE_TIMEOUT).await.err().unwrap();
    assert!(err.is::<Silent>(), "{err}");
    assert!(start.elapsed() < SILENT + 2 * SECOND, "gave up after {:?}", start.elapsed());

    let recovered = async {
        loop {
            match relays.next().await {
                Event::Create(cell) if cell.command() == cell::CREATE2 => relays.circuit = cell.circuit(),
                Event::Destroy(circuit) if circuit == relays.circuit => break,
                _ => {}
            }
        }
    };
    timeout(SECOND, recovered).await.expect("the relay keeps the circuit");
    upload.await.unwrap();
}

// Encryption

/// The rest of a cell is 4 zeros and then random bytes. The relay can check that, and a later
/// version of the protocol can use it.
#[test]
fn padding() {
    for len in [0, 1, 493, 494, 495, MAX_DATA_LEN] {
        let mut payload = [0; cell::PAYLOAD_LEN];
        relay::write(&mut payload, relay::DATA, 5, &vec![1; len]);
        let padding = &payload[11 + len..];
        let (zeros, random) = padding.split_at(padding.len().min(4));
        assert!(zeros.iter().all(|&byte| byte == 0));
        assert!(random.len() < 8 || random.iter().any(|&byte| byte != 0));
    }
}

// Streams

/// Returns a complete circuit.
async fn finished(hops: usize) -> (Arc<Circuit>, Relays) {
    let (setup, relays) = build(hops).await;
    (setup.finish(), relays)
}

async fn has_ended(circuit: &Circuit) -> bool {
    settle().await;
    circuit.has_ended()
}

/// Cells get to their streams, in order. Those for others are dropped.
#[tokio::test(start_paused = true)]
async fn routes_cells() {
    let (circuit, mut relays) = finished(3).await;
    let mut streams: Vec<_> = (0..10).map(|_| circuit.open_stream().unwrap()).collect();
    let unknown = streams[9].id.wrapping_add(1).max(1);
    let mut sent = [0u8; 10];
    for _ in 0..500 {
        let i = rand::random_range(0..10);
        relays.answer(relay::DATA, streams[i].id, &[i as u8, sent[i]]);
        sent[i] += 1;
        match rand::random_range(0..5) {
            0 => _ = relays.answer(relay::DATA, unknown, b"unknown stream"),
            1 => _ = relays.answer(200, streams[i].id, b"unknown command"),
            2 => _ = relays.answer(200, 0, b"about the circuit"),
            3 => relays.write(&Cell::new(relays.circuit, cell::PADDING)),
            _ => {}
        }
    }
    settle().await;
    for (i, stream) in streams.iter_mut().enumerate() {
        for n in 0..sent[i] {
            let cell = stream.cells.try_recv().unwrap();
            assert_eq!((cell.command(), cell.data()), (relay::DATA, &[i as u8, n][..]));
        }
        assert!(stream.cells.try_recv().is_err());
    }
    assert!(!circuit.has_ended());
}

/// What was queued when a stream or the circuit ended can still be read.
#[tokio::test(start_paused = true)]
async fn queued_cells_come_first() {
    let (circuit, mut relays) = finished(3).await;
    let [mut ended, mut other] = [(); 2].map(|()| circuit.open_stream().unwrap());
    for id in [ended.id, other.id] {
        relays.answer(relay::DATA, id, b"data");
    }
    relays.answer(relay::END, ended.id, &[6]);
    settle().await;
    assert!(ended.window.ended.is_cancelled() && !other.window.ended.is_cancelled());
    relays.answer(relay::DATA, ended.id, b"after the end");
    relays.destroy(5);
    circuit.ended().await;
    assert!(other.window.ended.is_cancelled());
    for (stream, want) in [(&mut ended, vec![relay::DATA, relay::END]), (&mut other, vec![relay::DATA])] {
        for command in want {
            assert_eq!(stream.cells.recv().await.unwrap().command(), command);
        }
        assert!(stream.cells.recv().await.is_none());
    }
    relays.expect_nothing().await; // Neither END nor DESTROY, as the relay has ended both
    assert!(circuit.open_stream().is_err());
    assert!(circuit.send(relay::DATA, 5, b"").is_err());
}

/// A circuit ends with its last user, or before that when it is told to, and the relay hears of
/// it. Then its ID is free.
#[tokio::test(start_paused = true)]
async fn destroy() {
    let (link, from, to) = FakeRelay::new().link().await;
    let share = Share::from(link);
    let mut relays = Relays::new(from, to);
    for how in ["dropped", "destroyed", "dropped before it was finished"] {
        let setup = relays.add_circuit(&share, 3).await;
        if how == "dropped before it was finished" {
            drop(setup);
        } else {
            let circuit = setup.finish();
            let mut stream = circuit.open_stream().unwrap();
            relays.answer(relay::CONNECTED, stream.id, b"");
            settle().await;
            if how == "dropped" {
                drop(circuit);
            } else {
                circuit.destroy();
                circuit.destroy();
                assert!(circuit.has_ended());
            }
            assert!(stream.cells.recv().await.is_some());
            assert!(stream.cells.recv().await.is_none());
        }
        relays.expect_destroy().await;
        assert_eq!(share.link().channel().circuits_for_test(), 0);
    }
}

/// What ends a circuit, and that nothing else does. The relay is told unless it has done that.
#[tokio::test(start_paused = true)]
async fn protocol_violations() {
    for (name, ends) in [
        ("DATA from another hop", true),
        ("DATA from another hop for an unknown stream", true),
        ("DATA for an unknown stream", false),
        ("END from the guard", true),
        ("SENDME for the circuit from the guard", true),
        ("SENDME for the circuit that was not due", true),
        ("SENDME for the stream that was not due", true),
        ("something about the circuit from the guard", false),
        ("TRUNCATED from the guard", true),
        ("TRUNCATED from the last hop", true),
        ("RELAY_EARLY", true),
        ("a cell that nobody sent", true),
        ("a wrong length", true),
        ("another kind of cell", true),
    ] {
        let (circuit, mut relays) = finished(3).await;
        let stream = circuit.open_stream().unwrap();
        let unknown = stream.id ^ 0x8000;
        match name {
            "DATA from another hop" => _ = relays.send(1, relay::DATA, stream.id, b""),
            "DATA from another hop for an unknown stream" => _ = relays.send(1, relay::DATA, unknown, b""),
            "DATA for an unknown stream" => _ = relays.send(2, relay::DATA, unknown, b""),
            "END from the guard" => _ = relays.send(0, relay::END, stream.id, &[6]),
            "SENDME for the circuit from the guard" => _ = relays.send(0, relay::SENDME, 0, &sendme(&[0; 20])),
            "SENDME for the circuit that was not due" => _ = relays.send(2, relay::SENDME, 0, &sendme(&[0; 20])),
            "SENDME for the stream that was not due" => _ = relays.send(2, relay::SENDME, stream.id, b""),
            "something about the circuit from the guard" => _ = relays.send(0, relay::DATA, 0, b""),
            "TRUNCATED from the guard" => _ = relays.send(0, relay::TRUNCATED, 0, &[1]),
            "TRUNCATED from the last hop" => _ = relays.send(2, relay::TRUNCATED, 0, &[1]),
            "RELAY_EARLY" => {
                let (cell, _) = relays.encrypt(2, relay::DATA, stream.id, b"");
                let mut early = Cell::new(cell.circuit(), cell::RELAY_EARLY);
                early.payload_mut().copy_from_slice(cell.payload());
                relays.write(&early);
            }
            "a cell that nobody sent" => relays.write(&Cell::new(relays.circuit, cell::RELAY)),
            "a wrong length" => {
                let cell = relays.encrypt_with_length(2, stream.id, MAX_DATA_LEN as u16 + 1);
                relays.write(&cell);
            }
            _ => relays.write(&Cell::new(relays.circuit, cell::CREATED2)),
        }
        assert_eq!(has_ended(&circuit).await, ends, "{name}");
        if ends {
            relays.expect_destroy().await;
        } else {
            relays.expect_nothing().await;
        }
    }
}

/// A relay may send 500 DATA cells on a stream before we have read any, with CONNECTED before and
/// END after them. They do not hold up other streams, and none is lost. One more ends the circuit.
#[tokio::test(start_paused = true)]
async fn unread_stream() {
    for extra in 0..=1 {
        let (circuit, mut relays) = finished(3).await;
        let [mut unread, mut other] = [(); 2].map(|()| circuit.open_stream().unwrap());
        relays.answer(relay::CONNECTED, unread.id, b"");
        for _ in 0..STREAM_WINDOW + extra {
            relays.answer(relay::DATA, unread.id, b"");
        }
        relays.answer(relay::END, unread.id, &[6]);
        relays.answer(relay::DATA, other.id, b"other");
        assert_eq!(has_ended(&circuit).await, extra > 0);
        if extra == 0 {
            assert_eq!(other.cells.recv().await.unwrap().data(), b"other");
            let mut count = 0;
            while unread.cells.recv().await.is_some() {
                count += 1;
            }
            assert_eq!(count, STREAM_WINDOW + 2);
        }
    }
}

/// The SENDME for each 100th DATA cell goes to the hop that has sent it and has the digest of
/// that cell, whatever stream it is on. An onion service has longer digests.
#[tokio::test(start_paused = true)]
async fn sends_sendmes() {
    for service in [false, true] {
        let (mut setup, mut relays) = build(3).await;
        if service {
            setup.add_service(&service_keys());
            relays.add_service(&service_keys());
        }
        let circuit = setup.finish();
        let mut streams = [(); 3].map(|()| circuit.open_stream().unwrap());
        let unknown = streams[2].id ^ 0x8000;
        for i in 1..=350 {
            let stream = if i % 7 == 0 { unknown } else { streams[i % 3].id };
            relays.answer(relay::CONNECTED, streams[0].id, b"not DATA");
            let digest = relays.answer(relay::DATA, stream, b"");
            if i % 100 == 0 {
                let got = relays.next().await.message();
                assert_eq!((got.command, got.stream, got.hop), (relay::SENDME, 0, relays.hops() - 1));
                assert_eq!(got.data, sendme(&digest));
            }
        }
        relays.expect_nothing().await;
        assert!(streams.iter_mut().all(|stream| stream.cells.try_recv().is_ok()));
    }
}

/// Sends that many DATA cells, one by one, and returns the digests that the relay needs to
/// acknowledge every 100th.
async fn send_data(circuit: &Circuit, relays: &mut Relays, stream: u16, count: usize) -> Vec<[u8; 20]> {
    let mut digests = Vec::new();
    for i in 1..=count {
        circuit.window().try_acquire().expect("the window is large enough").forget();
        circuit.send_data(stream, b"data", None).unwrap().await.unwrap();
        let got = relays.next().await.message();
        assert_eq!((got.command, got.stream), (relay::DATA, stream));
        if i % SENDME_EVERY == 0 {
            digests.push(got.digest);
        }
    }
    digests
}

/// A SENDME for the circuit must be version 1 and have the digest of the 100th DATA cell since
/// the last one. Anything else closes the circuit.
#[tokio::test(start_paused = true)]
async fn checks_sendmes() {
    for service in [false, true] {
        for (name, right) in [
            ("right", true),
            ("longer digest", true),
            ("another digest", false),
            ("those in the wrong order", false),
            ("version 0", false),
            ("empty", false),
            ("no length", false),
            ("short digest", false),
            ("wrong length", false),
        ] {
            let (mut setup, mut relays) = build(3).await;
            if service {
                setup.add_service(&service_keys());
                relays.add_service(&service_keys());
            }
            let circuit = setup.finish();
            let stream = circuit.open_stream().unwrap();
            let digests = send_data(&circuit, &mut relays, stream.id, 200).await;
            let [first, second] = [0, 1].map(|i| sendme(&digests[i]));
            let body = match name {
                "right" => first,
                "longer digest" => [&[1, 0, 32], &digests[0][..], &[7; 12]].concat(),
                "another digest" => sendme(&[7; 20]),
                "those in the wrong order" => second.clone(),
                "version 0" => [&[0], &first[1..]].concat(),
                "empty" => vec![],
                "no length" => vec![1],
                "short digest" => [&[1, 0, 19], &digests[0][..19]].concat(),
                _ => [&[1, 0, 21], &digests[0][..]].concat(),
            };
            relays.answer(relay::SENDME, 0, &body);
            assert_eq!(!has_ended(&circuit).await, right, "{name}");
            if right {
                assert_eq!(circuit.window().available_permits(), CIRCUIT_WINDOW - 100);
                relays.answer(relay::SENDME, 0, &second);
                settle().await;
                assert_eq!(circuit.window().available_permits(), CIRCUIT_WINDOW);
                relays.answer(relay::SENDME, 0, &second);
                assert!(has_ended(&circuit).await, "{name}: a third SENDME");
            }
        }
    }
}

/// A circuit whose last relay has stopped acknowledging DATA gets no new streams, until it does so
/// again.
#[tokio::test(start_paused = true)]
async fn used_up_window_takes_no_streams() {
    let (circuit, mut relays) = finished(3).await;
    let stream = circuit.open_stream().unwrap();
    let digests = send_data(&circuit, &mut relays, stream.id, CIRCUIT_WINDOW).await;
    assert!(circuit.accepts_streams(), "a relay that works takes a while too");
    sleep(WINDOW_STALL - SECOND).await;
    assert!(circuit.accepts_streams());
    sleep(2 * SECOND).await;
    assert!(!circuit.accepts_streams());
    relays.answer(relay::SENDME, 0, &sendme(&digests[0]));
    settle().await;
    assert!(circuit.accepts_streams());
}

/// When a circuit gets no new streams although it has not ended.
#[tokio::test(start_paused = true)]
async fn refuses_streams() {
    let (mut setup, mut relays) = build_watched(3).await;
    let superseded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shared = superseded.clone();
    setup.set_superseded(move || shared.load(std::sync::atomic::Ordering::Relaxed));
    let circuit = setup.finish();
    let mut stream = circuit.open_stream().unwrap();
    assert!(circuit.accepts_streams());
    superseded.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(!circuit.accepts_streams());
    superseded.store(false, std::sync::atomic::Ordering::Relaxed);

    circuit.request(relay::BEGIN, stream.id, b"").await.unwrap();
    sleep(SILENT + SECOND).await;
    assert!(!circuit.accepts_streams(), "the link is silent");
    assert!(circuit.open_stream().err().unwrap().is::<Silent>());
    relays.answer(relay::CONNECTED, stream.id, b"");
    assert!(stream.cells.recv().await.is_some(), "an open stream goes on");

    let (circuit, relays) = finished(3).await;
    drop(relays);
    settle().await;
    assert!(!circuit.accepts_streams(), "the link has ended");
}

/// Since when a circuit has had no streams.
#[tokio::test(start_paused = true)]
async fn unused_since() {
    let (circuit, _relays) = finished(3).await;
    let unused_for = || circuit.unused_since().map(|since| since.elapsed());
    sleep(SECOND).await;
    assert_eq!(unused_for(), Some(SECOND), "it is new");
    let streams = [circuit.open_stream().unwrap(), circuit.open_stream().unwrap()];
    assert_eq!(unused_for(), None);
    for (stream, unused) in streams.iter().zip([None, Some(SECOND)]) {
        circuit.close_stream(stream.id, &[1]);
        sleep(SECOND).await;
        assert_eq!(unused_for(), unused);
    }
    circuit.destroy();
    assert_eq!(unused_for(), None);
}

/// Which messages have the link watched. Those that are never answered must not: the link would
/// be tested for nothing after every download.
#[tokio::test(start_paused = true)]
async fn messages_that_need_an_answer() {
    for needs in [true, false] {
        let (setup, mut relays) = build_watched(3).await;
        let circuit = setup.finish();
        let stream = circuit.open_stream().unwrap();
        if needs {
            circuit.request(relay::BEGIN, stream.id, b"").await.unwrap();
        } else {
            circuit.send(relay::SENDME, stream.id, b"").unwrap().await.unwrap();
            circuit.send_data(stream.id, b"data", None).unwrap().await.unwrap();
            circuit.close_stream(stream.id, &[1]);
        }
        sleep(SILENT + SECOND).await;
        assert_eq!(circuit.is_silent(), needs);
        let tests = relays.drain().await.iter().filter(|event| matches!(event, Event::Create(_))).count();
        assert_eq!(tests, usize::from(needs));
    }
}

// Stream IDs

#[tokio::test(start_paused = true)]
async fn stream_ids() {
    let (circuit, _relays) = finished(3).await;
    circuit.shared.streams.lock().unwrap().as_mut().unwrap().next_id = u16::MAX - 1;
    let first = circuit.open_stream().unwrap();
    let rest: Vec<_> = (0..u16::MAX - 1).map(|_| circuit.open_stream().unwrap().id).collect();
    assert_eq!((first.id, rest[0], rest[1]), (u16::MAX - 1, u16::MAX, 1), "0 is no ID");
    let mut unique: HashSet<_> = rest.iter().copied().collect();
    unique.insert(first.id);
    assert_eq!(unique.len(), usize::from(u16::MAX));
    assert!(circuit.open_stream().is_err(), "all are in use");
    circuit.close_stream(777, &[1]);
    assert_eq!(circuit.open_stream().unwrap().id, 777);
}

/// An exit that sees two circuits must not be able to tell from the stream IDs that they belong
/// to the same client.
#[tokio::test(start_paused = true)]
async fn stream_ids_do_not_link_circuits() {
    let mut first = HashSet::new();
    for _ in 0..8 {
        let (circuit, _relays) = finished(1).await;
        first.insert(circuit.open_stream().unwrap().id / 256);
    }
    assert!(first.len() > 3, "{first:?}");
}
