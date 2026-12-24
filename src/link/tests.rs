use data_encoding::HEXLOWER;
use jiff::ToSpan;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::io::{AsyncReadExt, DuplexStream, duplex};
use tokio::task::JoinSet;
use tokio_util::task::AbortOnDropHandle;

use super::certs::testing::{CROSS_CERT_CONTEXT, KEYS, cross_cert, rsa_id, rsa_identity_cert};
use super::testing::*;
use super::*;
use crate::cell::testing::var_cell;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const MS: Duration = Duration::from_millis(1);

fn relay_cell(circuit: u32, data: &[u8]) -> Cell {
    let mut cell = Cell::new(circuit, cell::RELAY);
    cell.payload_mut()[..data.len()].copy_from_slice(data);
    cell
}

/// Returns a function that connects to `io` once.
fn dial_once(io: impl Io + 'static) -> Box<Dial> {
    let io = Mutex::new(Some(Box::new(io) as Box<dyn Io>));
    Box::new(move |_| {
        let io = io.lock().unwrap().take().unwrap();
        Box::pin(async { Ok(io) })
    })
}

/// Does a handshake over the line while `serve` does what the relay does.
async fn handshake_over<F: Future<Output: Send> + Send + 'static>(
    line: Line,
    want: &Relay,
    serve: impl FnOnce(DuplexStream) -> F,
) -> Result<Link> {
    let (client, relay) = line.connect();
    let served = tokio::spawn(serve(relay));
    let connected = Mutex::new(Some(client));
    let took = line.queue + 2 * line.delay;
    let dial = move |_| -> BoxFuture<io::Result<Box<dyn Io>>> {
        let client = connected.lock().unwrap().take().unwrap();
        Box::pin(async move {
            sleep(took).await;
            Ok(Box::new(client) as Box<dyn Io>)
        })
    };
    let result = Link::open(want, &dial, Options::default()).await;
    drop(served); // It goes on
    result
}

fn is_timeout(err: &Error) -> bool {
    err.find::<io::Error>().is_some_and(|err| err.kind() == io::ErrorKind::TimedOut)
        || err.to_string().contains("took longer")
}

/// Relays that accept a connection, but then stop to answer at some point of the handshake.
#[tokio::test(start_paused = true)]
async fn silent_relay_in_handshake() {
    let line = Line { delay: 50 * MS, ..Line::default() };
    for cells in [None, Some(0), Some(1), Some(2), Some(3)] {
        let mut relay = FakeRelay::new();
        relay.cells.truncate(cells.unwrap_or_default());
        let want = relay.relay();
        let start = Instant::now();
        let result = handshake_over(line, &want, move |io| async move {
            match cells {
                Some(_) => drop(relay.accept(io).await),
                None => std::future::pending().await,
            }
        });
        let err = result.await.unwrap_err();
        let took = start.elapsed();
        assert!(is_timeout(&err), "{err}");
        assert!(
            took > ANSWER_TIMEOUT && took < ANSWER_TIMEOUT + 3 * SECOND,
            "{cells:?} cells: given up after {took:?}"
        );
    }
}

/// A relay cannot draw out the handshake.
#[tokio::test(start_paused = true)]
async fn slow_handshake_ends() {
    let want = FakeRelay::new().relay();
    let start = Instant::now();
    let result = handshake_over(Line::default(), &want, |mut io| async move {
        for byte in [22, 3, 3, 16, 0].into_iter().chain([0; 100]) {
            sleep(ANSWER_TIMEOUT / 2).await; // It is part of a long TLS record
            if io.write_all(&[byte]).await.is_err() {
                return;
            }
        }
    });
    assert!(is_timeout(&result.await.unwrap_err()));
    assert_eq!(start.elapsed(), HANDSHAKE_TIMEOUT);

    // A connection that does not take anything
    let (client, _relay) = duplex(1);
    let start = Instant::now();
    let slow = Relay { handshake_timeout: Some(2 * MINUTE), ..want };
    let result = Link::open(&slow, &*dial_once(client), Options::default()).await;
    assert!(is_timeout(&result.unwrap_err()));
    assert_eq!(start.elapsed(), 2 * MINUTE);
}

/// A relay behind a pluggable transport gets the time that the caller sets, also if nothing
/// arrives for most of it.
#[tokio::test(start_paused = true)]
async fn handshake_timeout_of_caller() {
    let limit = 2 * MINUTE;
    for (answers_after, works) in [(limit - 5 * SECOND, true), (HOUR, false)] {
        let relay = FakeRelay::new();
        let want = Relay { handshake_timeout: Some(limit), ..relay.relay() };
        let start = Instant::now();
        let result = handshake_over(Line::default(), &want, move |io| async move {
            sleep(answers_after).await;
            relay.accept(io).await
        });
        assert_eq!(result.await.is_ok(), works);
        assert_eq!(start.elapsed(), answers_after.min(limit));
    }
}

/// A computer can be so busy that it gets to a read only after the time for it is over. The
/// answer may have arrived long before.
#[tokio::test(start_paused = true)]
async fn late_read_in_handshake() {
    let (client, mut relay) = duplex(100);
    let (mut conn, in_handshake) = Conn::new(Box::new(client), SECOND);
    let write = async {
        sleep(SECOND + conn::LATE_READ / 2).await;
        relay.write_all(b"answer").await.unwrap();
    };
    let mut buf = [0; 100];
    let (read, ()) = tokio::join!(conn.read(&mut buf), write);
    assert_eq!(read.unwrap(), 6);

    let start = Instant::now();
    assert_eq!(conn.read(&mut buf).await.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), SECOND + conn::LATE_READ);

    in_handshake.store(false, Ordering::Relaxed);
    let write = async {
        sleep(HOUR).await;
        relay.write_all(b"cell").await.unwrap();
    };
    let (read, ()) = tokio::join!(conn.read(&mut buf), write);
    assert_eq!(read.unwrap(), 4);
}

/// A relay that works is not given up because the connection is slow, and its link has no
/// deadline later.
#[tokio::test(start_paused = true)]
async fn slow_line() {
    const KBIT: u32 = 1000 / 8;
    let half = SECOND / 2;
    for (name, line, busy) in [
        ("64 kbit/s", Line { rate: 64 * KBIT, delay: half, queue: Duration::ZERO }, 0),
        ("64 kbit/s, uplink busy", Line { rate: 64 * KBIT, delay: half, queue: 6 * SECOND }, 0),
        ("9 kbit/s", Line { rate: 9 * KBIT, delay: half, queue: Duration::ZERO }, 0),
        ("answers that take 9 seconds", Line { delay: 9 * half, ..Line::default() }, 0),
        ("busy uplink and relay", Line { delay: half, queue: 8 * SECOND, rate: 0 }, 12),
    ] {
        let relay = FakeRelay::new();
        let want = relay.relay();
        let start = Instant::now();
        let link = handshake_over(line, &want, move |io| async move {
            sleep(busy * SECOND).await;
            let (mut from, mut to, _) = relay.accept(io).await.unwrap();
            let request = from.cell().await.unwrap();
            sleep(HOUR).await;
            send_cell(&mut to, &request).await.unwrap();
            from.cell().await
        });
        let link = link.await.unwrap_or_else(|err| panic!("{name}, after {:?}: {err}", start.elapsed()));
        let (id, mut cells) = link.channel().register().unwrap();
        link.channel().send(relay_cell(id.get(), b"echo").into_bytes(), None).await.unwrap();
        assert_eq!(&cells.recv().await.unwrap().payload()[..4], b"echo", "{name}");
    }
}

#[test]
fn versions() {
    for (offered, want) in [
        (&[3, 4, 5][..], Some(5)),
        (&[3, 4], Some(4)),
        (&[5], Some(5)),
        (&[4, 5, 6], Some(5)),
        (&[3], None),
        (&[], None),
    ] {
        assert_eq!(negotiate_version(offered), want, "{offered:?}");
    }
}

/// Compares the cell with what a C Tor client sends.
#[test]
fn netinfo_cell() {
    for (addr, want) in [
        ("1.2.3.4", "000000000404 01020304 00"),
        ("::ffff:1.2.3.4", "000000000404 01020304 00"),
        ("2001:db8::5", "000000000610 20010db8000000000000000000000005 00"),
    ] {
        let cell = netinfo(addr.parse().unwrap());
        let mut payload = HEXLOWER.decode(want.replace(' ', "").as_bytes()).unwrap();
        payload.resize(cell::PAYLOAD_LEN, 0);
        assert_eq!((cell.circuit(), cell.command()), (0, cell::NETINFO));
        assert_eq!(cell.payload(), payload, "{addr}");
    }
}

/// A link leads to the right relay, also if only the RSA identity of that is known. If not,
/// the relay does not learn that the client is one.
#[tokio::test(start_paused = true)]
async fn checks_identity() {
    let [key, _] = &*KEYS;
    let mut relay = FakeRelay::new();
    let (now, rsa_known) = (clock::now(), rsa_id(key));
    let public = rsa::pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&key.to_public_key()).unwrap();
    relay.certs.push((2, rsa_identity_cert(public.as_bytes(), key, now - 1.hour(), now + 1.hour())));
    relay.certs.push((7, cross_cert(&relay.identity, now + 2.hours(), CROSS_CERT_CONTEXT, key)));
    relay.build_cells();
    let only_ed25519 = FakeRelay::new();
    let mut other = rsa_known;
    other[19] ^= 1;
    let (rsa, ed25519, wrong) = (Some(rsa_known), Some(relay.identity), Some([1; 32]));
    let (relay, only_ed25519) = (Arc::new(relay), Arc::new(only_ed25519));

    for (name, relay, rsa_id, ed25519_id, any_identity, connects, works) in [
        ("right RSA identity", &relay, rsa, None, false, true, true),
        ("wrong RSA identity", &relay, Some(other), None, false, true, false),
        ("both right", &relay, rsa, ed25519, false, true, true),
        ("right RSA, but wrong Ed25519 identity", &relay, rsa, wrong, false, true, false),
        ("wrong RSA, but right Ed25519 identity", &relay, Some(other), ed25519, false, true, true),
        ("relay only proves an Ed25519 identity", &only_ed25519, rsa, None, false, true, false),
        ("which is known", &only_ed25519, rsa, Some(only_ed25519.identity), false, true, true),
        ("client does not know who the relay is", &relay, None, None, false, false, false),
        ("which does not matter", &relay, None, None, true, true, true),
        ("but the relay has to have an identity", &only_ed25519, None, None, true, true, false),
        ("and the right one if it is known", &relay, Some(other), None, true, true, false),
    ] {
        let want = Relay { rsa_id, ed25519_id, any_identity, ..relay.relay() };
        let (client, server) = duplex(64 << 10);
        let connected = Arc::new(AtomicBool::new(false));
        let dial = dial_once(client);
        let dial = {
            let connected = connected.clone();
            move |addr| {
                connected.store(true, Ordering::Relaxed);
                dial(addr)
            }
        };
        let accepted = tokio::spawn({
            let relay = relay.clone();
            async move { relay.accept(server).await }
        });
        let link = Link::open(&want, &dial, Options::default()).await;
        drop(dial);
        assert_eq!(connected.load(Ordering::Relaxed), connects, "{name}");
        // It only knows that this is a client if it gets the NETINFO cell.
        assert_eq!(accepted.await.unwrap().is_ok(), works, "{name}");
        match link {
            Ok(link) => {
                assert!(works, "{name}");
                assert_eq!(link.ed25519_id(), relay.identity, "{name}");
                assert_eq!(link.rsa_id(), (relay.certs.len() > 2).then_some(rsa_known), "{name}");
            }
            Err(err) => {
                assert!(!works, "{name}: {err}");
                let text = err.to_string().to_lowercase();
                for id in [rsa_known, other] {
                    assert!(!text.contains(&HEXLOWER.encode(&id[..4])), "this can be a bridge, a secret: {err}");
                }
            }
        }
    }
}

/// The client tells a relay its own address, also if that is an IPv6 address.
#[tokio::test(start_paused = true)]
async fn handshake_over_ipv6() {
    let relay = FakeRelay::new();
    let want = Relay { addr: "[2001:db8::1]:9001".parse().unwrap(), ..relay.relay() };
    let (client, server) = duplex(64 << 10);
    let client = Mutex::new(Some(client));
    let dial = move |addr| -> BoxFuture<io::Result<Box<dyn Io>>> {
        assert_eq!(addr, "[2001:db8::1]:9001".parse().unwrap());
        let client = client.lock().unwrap().take().unwrap();
        Box::pin(async { Ok(Box::new(client) as Box<dyn Io>) })
    };
    let (link, accepted) = tokio::join!(Link::open(&want, &dial, Options::default()), relay.accept(server));
    link.unwrap();
    assert_eq!(accepted.unwrap().2.as_bytes(), netinfo(want.addr.ip()).as_bytes());
}

/// Returns the cells with one random change.
fn mutate(rng: &mut StdRng, mut cells: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let (i, j) = (rng.random_range(0..cells.len()), rng.random_range(0..cells.len()));
    match rng.random_range(0..7) {
        0 => drop(cells.remove(i)),
        1 => cells.swap(i, j),
        2 => {
            let len = rng.random_range(0..=cells[i].len());
            cells[i].truncate(len);
        }
        3 if !cells[i].is_empty() => {
            for _ in 0..rng.random_range(1..5) {
                let at = rng.random_range(0..cells[i].len());
                cells[i][at] = rng.random();
            }
        }
        4 => cells[i] = Cell::new(rng.random(), rng.random_range(0..7)).into_bytes(),
        5 => {
            for _ in 0..rng.random_range(0..150) {
                let padding = var_cell(0, cell::VPADDING, &vec![0; rng.random_range(0..9000)]);
                cells.insert(i, padding.into_bytes());
            }
        }
        _ => {
            let [high, low]: [u8; 2] = rng.random();
            cells[i] = vec![0, 0, 0, 0, rng.random_range(128..=255), high, low]; // the start of a long cell
        }
    }
    cells
}

/// Does handshakes with a relay that sends the right cells with random changes. Each must end,
/// leave nothing open if it fails, and succeed if nothing was changed.
#[tokio::test(start_paused = true)]
async fn handshake_chaos() {
    let relay = Arc::new(FakeRelay::new());
    let mut rng = StdRng::seed_from_u64(1);
    let mut worked = 0;
    for i in 0..300 {
        let mut script = relay.cells.clone();
        for _ in 0..i % 3 {
            if !script.is_empty() {
                script = mutate(&mut rng, script);
            }
        }
        let (client, server) = duplex(64 << 10);
        let tls = relay.tls.clone();
        let served = tokio::spawn(async move {
            let mut conn = tls.accept(server).await?;
            for cell in script {
                conn.write_all(&cell).await?;
            }
            conn.shutdown().await?;
            conn.read_to_end(&mut Vec::new()).await // until the client closes
        });
        let start = Instant::now();
        match Link::open(&relay.relay(), &*dial_once(client), Options::default()).await {
            Ok(_) => worked += 1,
            Err(err) => assert!(i % 3 > 0, "with nothing changed: {err}"),
        }
        assert!(start.elapsed() < 2 * SECOND);
        timeout(2 * SECOND, served).await.expect("the connection is still open").unwrap().ok();
    }
    assert!(worked > 100 && worked < 200, "{worked} of 300 worked");
}

/// Cells get to their circuits, in order.
#[tokio::test(start_paused = true)]
async fn routes_cells() {
    let (link, _from, mut to) = FakeRelay::new().link().await;
    let mut circuits: Vec<_> = (0..20).map(|_| link.channel().register().unwrap()).collect();
    for (id, _) in &circuits {
        assert_ne!(id.get() & 1 << 31, 0, "the relay chooses IDs without this bit");
    }
    let mut rng = StdRng::seed_from_u64(1);
    let mut sent = [0u8; 20];
    for _ in 0..2000 {
        let i = rng.random_range(0..20);
        send_cell(&mut to, &relay_cell(circuits[i].0.get(), &[i as u8, sent[i]])).await.unwrap();
        sent[i] = sent[i].wrapping_add(1);
        match rng.random_range(0..10) {
            0 => send_cell(&mut to, &Cell::new(circuits[i].0.get(), cell::PADDING)).await.unwrap(),
            1 => send_cell(&mut to, &relay_cell(5, b"no such circuit")).await.unwrap(),
            2 => send_cell(&mut to, &var_cell(circuits[i].0.get(), cell::VPADDING, &[1; 99])).await.unwrap(),
            _ => {}
        }
    }
    for (i, (id, cells)) in circuits.iter_mut().enumerate() {
        for n in 0..sent[i] {
            let cell = cells.recv().await.unwrap();
            assert_eq!((cell.circuit(), cell.command()), (id.get(), cell::RELAY));
            assert_eq!(cell.payload()[..2], [i as u8, n]);
        }
        assert!(timeout(SECOND, cells.recv()).await.is_err(), "there is one more cell");
    }
}

/// A circuit whose cells nobody reads ends when its queue is full. The others go on.
#[tokio::test(start_paused = true)]
async fn full_queue_closes_only_its_circuit() {
    let (link, _from, mut to) = FakeRelay::new().link().await;
    let (a, mut full) = link.channel().register().unwrap();
    let (b, mut other) = link.channel().register().unwrap();
    for _ in 0..CIRCUIT_QUEUE_LEN {
        send_cell(&mut to, &relay_cell(a.get(), b"")).await.unwrap();
    }
    settle().await;
    assert!(full.recv().await.is_some(), "the queue is too short");
    for _ in 0..2 {
        send_cell(&mut to, &relay_cell(a.get(), b"")).await.unwrap();
    }
    send_cell(&mut to, &relay_cell(b.get(), b"")).await.unwrap();
    assert!(other.recv().await.is_some());
    // Something was lost, so what is still in the queue is of no use.
    assert!(full.recv().await.is_none());
    assert!(!link.is_closed());
}

/// What arrived before the relay closed the link is delivered, such as the end of a download.
#[tokio::test(start_paused = true)]
async fn queued_cells_at_link_death_are_delivered() {
    let (link, _from, mut to) = FakeRelay::new().link().await;
    let (id, mut cells) = link.channel().register().unwrap();
    for n in 0..100 {
        send_cell(&mut to, &relay_cell(id.get(), &[n])).await.unwrap();
    }
    send_cell(&mut to, &Cell::new(id.get(), cell::DESTROY)).await.unwrap();
    to.shutdown().await.unwrap();
    link.closed().await;
    settle().await;
    for n in 0..100 {
        assert_eq!(cells.recv().await.unwrap().payload()[0], n);
    }
    assert_eq!(cells.recv().await.unwrap().command(), cell::DESTROY);
    assert!(cells.recv().await.is_none());
    assert!(!link.channel.lost.load(Ordering::Relaxed), "the relay knows that the link has ended");
    assert!(link.channel().register().is_err(), "a dead link takes a circuit");
    assert!(link.channel().send(vec![0; cell::CELL_LEN], None).await.is_err(), "a dead link takes a cell");
}

/// The end of a circuit frees its ID, and a cell that arrives for it later is dropped.
#[tokio::test(start_paused = true)]
async fn ended_circuits_get_no_cells() {
    let (link, _from, mut to) = FakeRelay::new().link().await;
    let (id, _cells) = link.channel().register().unwrap();
    let ended = id.get();
    drop(id);
    assert_eq!(link.channel.circuits.lock().unwrap().as_ref().unwrap().len(), 0);
    let (id, mut cells) = link.channel().register().unwrap();
    send_cell(&mut to, &relay_cell(ended, b"late")).await.unwrap();
    send_cell(&mut to, &relay_cell(id.get(), b"right")).await.unwrap();
    assert_eq!(&cells.recv().await.unwrap().payload()[..5], b"right");
}

/// What was sent before a link is closed still gets to the relay, which is told of the end.
#[tokio::test(start_paused = true)]
async fn close_sends_what_is_queued() {
    let (link, mut from, _to) = FakeRelay::new().link().await;
    let (id, mut cells) = link.channel().register().unwrap();
    for n in 0..100 {
        link.channel().notify(relay_cell(id.get(), &[n]));
    }
    drop(link);
    assert!(cells.recv().await.is_none());
    for n in 0..100 {
        assert_eq!(from.cell().await.unwrap().payload()[0], n);
    }
    let err = from.cell().await.unwrap_err();
    assert_eq!(err.find::<io::Error>().unwrap().kind(), io::ErrorKind::UnexpectedEof);
}

/// A relay that keeps the connection open but stops reading cannot block senders forever:
/// every write fails, and the link ends.
#[tokio::test(start_paused = true)]
async fn relay_that_stops_reading_kills_link() {
    let (link, _from, _to) = FakeRelay::new().link().await;
    let link = Arc::new(link);
    let (_id, mut cells) = link.channel().register().unwrap();
    let mut senders = JoinSet::new();
    let start = Instant::now();
    for _ in 0..4 {
        let link = link.clone();
        senders.spawn(async move {
            loop {
                if let Err(err) = link.channel().send(vec![0; cell::CELL_LEN], None).await {
                    assert!(link.is_closed(), "a link takes circuits although a write on it has failed");
                    return err;
                }
            }
        });
    }
    let errors = senders.join_all().await;
    assert!(errors.iter().any(is_timeout), "{errors:?}");
    assert_eq!(start.elapsed(), WRITE_TIMEOUT);
    assert!(cells.recv().await.is_none());
    assert!(link.channel().register().is_err());
    assert!(link.channel.lost.load(Ordering::Relaxed), "the relay was not told");
}

/// An upload goes on after the network was away for a few minutes, like an open stream on
/// which nothing is waiting to be sent.
#[tokio::test(start_paused = true)]
async fn write_survives_outage() {
    let (link, mut from, _to) = FakeRelay::new().link().await;
    let writes: Vec<_> = (0..1000).map(|_| link.channel().send(vec![0; cell::CELL_LEN], None)).collect();
    sleep(WRITE_TIMEOUT - SECOND).await;
    tokio::spawn(async move { while from.cell().await.is_ok() {} });
    for write in writes {
        write.await.unwrap();
    }
    sleep(24 * HOUR).await; // An idle link has no deadline
    link.channel().send(vec![0; cell::CELL_LEN], None).await.unwrap();
}

/// Has circuits come and go while the relay sends random cells for them. Each must get its own
/// cells only, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_chaos() {
    const CIRCUITS: u32 = 12;
    let relay = Arc::new(FakeRelay::new());
    let delivered = Arc::new(AtomicUsize::new(0));
    for round in 0..40 {
        let (link, mut from, mut to) = relay.link().await;
        let link = Arc::new(link);
        // The relay learns the IDs from the cells of the circuits.
        let ids = Arc::new(Mutex::new(vec![1 << 31; CIRCUITS as usize]));
        let known = ids.clone();
        let reader = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Ok(cell) = from.cell().await {
                let slot = cell.payload()[0] as usize;
                known.lock().unwrap()[slot] = cell.circuit();
            }
        }));
        let sender = tokio::spawn(async move {
            let _reader = reader; // The connection closes when both have ended
            let mut rng = StdRng::seed_from_u64(round);
            for number in 0..rng.random_range(0..4000u64) {
                let id = ids.lock().unwrap()[rng.random_range(0..CIRCUITS as usize)];
                let cell = match rng.random_range(0..1000) {
                    0 => {
                        let _ = to.write_all(&relay_cell(id, b"").as_bytes()[..rng.random_range(0..400)]).await;
                        return;
                    }
                    1..10 => Cell::new(rng.random::<u32>() & !(1 << 31), rng.random_range(8..108)),
                    10..20 => var_cell(id, rng.random_range(129..=255), &vec![0; rng.random_range(0..9000)]),
                    _ => relay_cell(id, &[&id.to_be_bytes()[..], &(number + 1).to_be_bytes()].concat()),
                };
                if send_cell(&mut to, &cell).await.is_err() {
                    return;
                }
            }
        });
        let mut users = JoinSet::new();
        for slot in 0..CIRCUITS as u8 {
            let (link, delivered) = (link.clone(), delivered.clone());
            users.spawn(async move {
                let mut rng = StdRng::seed_from_u64(round * 100 + slot as u64);
                while let Ok((id, mut cells)) = link.channel().register() {
                    link.channel().notify(relay_cell(id.get(), &[slot]));
                    let mut last = 0;
                    for _ in 0..rng.random_range(0..60) {
                        let Some(cell) = cells.recv().await else { break };
                        assert_eq!(cell.circuit(), id.get());
                        if cell.command() != cell::RELAY {
                            continue;
                        }
                        let number = u64::from_be_bytes(cell.payload()[4..12].try_into().unwrap());
                        assert_eq!(cell.payload()[..4], id.get().to_be_bytes());
                        assert!(number > last, "cell {number} came after cell {last}");
                        last = number;
                        delivered.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
        if round % 3 == 0 {
            sleep(round as u32 % 5 * MS).await; // otherwise the relay closes the connection
            link.close();
        }
        timeout(10 * SECOND, users.join_all()).await.expect("circuits are stuck");
        timeout(10 * SECOND, sender).await.expect("the relay is stuck").unwrap();
    }
    assert!(delivered.load(Ordering::Relaxed) > 1000);
}
