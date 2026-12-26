use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::task::JoinSet;

use super::*;
use crate::cell::testing::var_cell;
use crate::cell::{self, Cell};
use crate::circuit::Setup;
use crate::circuit::testing::{Event, Message, Relays, build, build_watched, sendme};
use crate::link::Share;
use crate::link::testing::{FakeRelay, settle};

/// The most that fits into a cell.
const FULL: usize = MAX_DATA_LEN;
const SECOND: Duration = Duration::from_secs(1);
/// How long it takes until a link that nothing arrives on counts as silent.
const SILENT: Duration = Duration::from_secs(10);

async fn finished(built: impl Future<Output = (Setup, Relays)>) -> (Arc<Circuit>, Relays) {
    let (setup, relays) = built.await;
    (setup.finish(), relays)
}

/// Opens a stream, and has the relay agree.
async fn begin(circuit: &Arc<Circuit>, relays: &mut Relays) -> Stream {
    let agree = async {
        let begin = relays.next().await.message();
        assert_eq!(begin.command, relay::BEGIN);
        relays.answer(relay::CONNECTED, begin.stream, b"");
    };
    tokio::join!(Stream::begin(circuit, "example.com:80", BEGIN_TIMEOUT), agree).0.unwrap()
}

/// Returns a stream on a circuit of its own.
async fn open() -> (Stream, Relays) {
    let (circuit, mut relays) = finished(build(3)).await;
    (begin(&circuit, &mut relays).await, relays)
}

/// Returns the commands and streams of messages.
fn commands(sent: Vec<Event>) -> Vec<(u8, u16)> {
    sent.into_iter().map(Event::message).map(|message| (message.command, message.stream)).collect()
}

fn end_reason(err: &(dyn std::error::Error + 'static)) -> Option<u8> {
    crate::find_in::<EndError>(err).map(|end| end.reason)
}

// Opening

/// What an exit gets is the same as from C Tor.
#[tokio::test(start_paused = true)]
async fn begin_message() {
    for (target, only_443, flags) in [
        ("example.com:443", true, "\0\0\0\x01"),
        ("example.com:80", true, ""),
        ("192.0.2.1:443", true, ""),
        ("[2001:db8::1]:443", true, "\0\0\0\x03"),
        ("[2001:db8::1]:80", true, "\0\0\0\x02"),
        ("example.com:80", false, "\0\0\0\x01"), // As most exits have it
        ("example.com:65616", false, ""),
        (":80", false, ""), // An onion service
        (":443", true, ""),
    ] {
        let (mut setup, mut relays) = build(3).await;
        if only_443 {
            setup.set_exit_allows_ipv6(|port| port == 443);
        }
        let circuit = setup.finish();
        let _ = timeout(SECOND, Stream::begin(&circuit, target, BEGIN_TIMEOUT)).await;
        let begin = relays.next().await.message();
        assert_eq!((begin.command, begin.hop), (relay::BEGIN, 2));
        assert_eq!(String::from_utf8(begin.data).unwrap(), format!("{target}\0{flags}"));
    }
}

#[tokio::test(start_paused = true)]
async fn refuses_onion_names() {
    let (circuit, mut relays) = finished(build(3)).await;
    let long = "a".repeat(600);
    for target in [
        "name.onion:80",
        "www.Name.Onion:80",
        "name.onion.:80",
        "name.onion",
        ".onion:80",
        "name.onion:80:443",
        "name.onion /:80",
        "user@name.onion:80",
        "name.onion\n:80",
        "http://name.onion/:80",
        "name.onion\0.example",
        "example.com\0",
        &long,
    ] {
        assert!(Stream::begin(&circuit, target, BEGIN_TIMEOUT).await.is_err(), "{target:?}");
        assert!(resolve(&circuit, target, BEGIN_TIMEOUT).await.is_err(), "{target:?}");
    }
    relays.expect_nothing().await;
}

/// The error has the reason if the relay refuses, and says so if nothing came back. In any other
/// case than a refusal the relay is told to end the stream: it may still be connecting. An answer
/// that comes late does no harm.
#[tokio::test(start_paused = true)]
async fn requests_fail() {
    for (request, command) in [("begin", relay::BEGIN), ("begin_dir", relay::BEGIN_DIR), ("resolve", relay::RESOLVE)] {
        for (name, reason, no_answer) in [
            ("refused", Some(4), false),
            ("without a reason", Some(EndError::MISC), false),
            ("another answer", None, false),
            ("too late", None, true),
            ("given up", None, false),
            ("circuit destroyed", None, false),
        ] {
            let (circuit, mut relays) = finished(build(3)).await;
            let start = Instant::now();
            let client = async {
                let limit = if name == "given up" { SECOND } else { 2 * BEGIN_TIMEOUT };
                let request = async {
                    match request {
                        "begin" => Stream::begin(&circuit, "example.com:25", BEGIN_TIMEOUT).await.map(drop),
                        "begin_dir" => Stream::begin_dir(&circuit, BEGIN_TIMEOUT).await.map(drop),
                        _ => resolve(&circuit, "example.com", BEGIN_TIMEOUT).await.map(drop),
                    }
                };
                timeout(limit, request).await.ok()
            };
            let relay = async {
                let message = relays.next().await.message();
                assert_eq!(message.command, command);
                match name {
                    "refused" => _ = relays.answer(relay::END, message.stream, &[4]),
                    "without a reason" => _ = relays.answer(relay::END, message.stream, &[]),
                    "another answer" => _ = relays.answer(relay::DATA, message.stream, b"data"),
                    "circuit destroyed" => relays.destroy(1),
                    _ => {}
                }
                message.stream
            };
            let (result, id) = tokio::join!(client, relay);
            let name = format!("{request}, {name}");
            if let Some(result) = result {
                let err = result.expect_err(&name);
                assert_eq!((end_reason(&err), err.is::<NoAnswer>()), (reason, no_answer), "{name}: {err}");
                assert_eq!(start.elapsed() >= BEGIN_TIMEOUT, no_answer, "{name}");
            }
            let told = reason.is_none() && !name.ends_with("destroyed");
            let want = if told { vec![(relay::END, id)] } else { vec![] };
            assert_eq!(commands(relays.drain().await), want, "{name}");
            if !circuit.has_ended() {
                relays.answer(relay::CONNECTED, id, b"");
                begin(&circuit, &mut relays).await;
            }
        }
    }
}

/// A request to a directory can go out right behind BEGIN_DIR. Reading returns why the relay does
/// not connect the stream.
#[tokio::test(start_paused = true)]
async fn begin_dir_early() {
    let (circuit, mut relays) = finished(build_watched(3)).await;
    for refused in [false, true] {
        let mut stream = Stream::begin_dir_early(&circuit).await.unwrap();
        stream.write_all(b"GET").await.unwrap();
        let sent: Vec<_> = relays.drain().await.into_iter().map(Event::message).collect();
        assert_eq!(
            sent.iter().map(|m| (m.command, &m.data[..])).collect::<Vec<_>>(),
            [(relay::BEGIN_DIR, &b""[..]), (relay::DATA, b"GET")]
        );
        let mut got = Vec::new();
        if refused {
            relays.answer(relay::END, stream.id, &[EndError::NOT_DIRECTORY]);
            for _ in 0..2 {
                let err = stream.read_to_end(&mut got).await.unwrap_err();
                assert_eq!((err.kind(), end_reason(&err)), (io::ErrorKind::UnexpectedEof, Some(14)), "{err}");
            }
        } else {
            relays.answer(relay::CONNECTED, stream.id, b"");
            relays.answer(relay::DATA, stream.id, b"200 OK");
            relays.answer(relay::END, stream.id, &[EndError::DONE]);
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"200 OK");
        }
    }

    let mut stream = Stream::begin_dir_early(&circuit).await.unwrap();
    let start = Instant::now();
    let err = stream.read(&mut [0]).await.unwrap_err();
    assert!(crate::find_in::<NoAnswer>(&err).is_some() && start.elapsed() < SILENT + SECOND, "{err}");
}

// Reading

/// Reading returns what has arrived already, in one go. The end comes after it, in a call of its
/// own, and stays.
#[tokio::test(start_paused = true)]
async fn read_takes_all_that_arrived() {
    for (name, command, body, want) in [
        ("done", relay::END, vec![EndError::DONE], None),
        ("reset", relay::END, vec![12], Some((io::ErrorKind::UnexpectedEof, Some(12)))),
        ("misc", relay::END, vec![1], Some((io::ErrorKind::UnexpectedEof, Some(1)))),
        ("no reason", relay::END, vec![], Some((io::ErrorKind::UnexpectedEof, Some(1)))),
        ("unexpected command", relay::CONNECTED, vec![], Some((io::ErrorKind::InvalidData, None))),
        ("circuit destroyed", 0, vec![], Some((io::ErrorKind::UnexpectedEof, None))),
        ("done before the circuit was", relay::END, vec![EndError::DONE], None),
    ] {
        let (mut stream, mut relays) = open().await;
        for data in ["one ", "", "two ", "three"] {
            relays.answer(relay::DATA, stream.id, data.as_bytes());
            relays.answer(200, stream.id, b"to be ignored");
        }
        if command != 0 {
            relays.answer(command, stream.id, &body);
        }
        if name.contains("circuit") {
            relays.destroy(1);
        }
        settle().await;
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        let mut buf = [0; 100];
        let len = stream.read(&mut buf[..5]).await.unwrap();
        assert_eq!(&buf[..len], b"one t", "{name}");
        let len = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"wo three", "{name}");
        for _ in 0..2 {
            let end = stream.read(&mut buf).await.map_err(|err| (err.kind(), end_reason(&err)));
            assert_eq!(end, want.map_or(Ok(0), Err), "{name}");
        }
    }
}

/// A SENDME tells the relay that the data before the cell it is for has been dealt with. So
/// reading must not take that cell before the caller comes back for more, or the relay would send
/// more to a reader that is stuck.
#[tokio::test(start_paused = true)]
async fn sends_no_sendme_early() {
    for size in [FULL, 1 << 20] {
        let (mut stream, mut relays) = open().await;
        let digests: Vec<_> = (0..220).map(|_| relays.answer(relay::DATA, stream.id, &[0; FULL])).collect();
        let (mut buf, mut sendmes, mut cells) = (vec![0; size], 0, 0);
        while cells < 220 {
            settle().await;
            let len = stream.read(&mut buf).await.unwrap();
            for message in relays.drain().await.into_iter().map(Event::message) {
                if (message.command, message.stream) == (relay::SENDME, stream.id) {
                    sendmes += 1;
                    assert_eq!(message.data, sendme(&digests[50 * sendmes - 1]));
                }
            }
            assert_eq!(sendmes, (cells + 1) / 50, "after a read that began at cell {}", cells + 1);
            cells += len / FULL;
        }
    }
}

/// The relay gets no SENDMEs for a stream that it has ended, and no END.
#[tokio::test(start_paused = true)]
async fn ended_by_relay() {
    let (mut stream, mut relays) = open().await;
    for _ in 0..70 {
        relays.answer(relay::DATA, stream.id, b"x");
    }
    relays.answer(relay::END, stream.id, &[EndError::DONE]);
    settle().await;
    let err = stream.write(b"lost").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), 70, "the failed write must not cost what has arrived");
    let _circuit = stream.circuit.clone();
    drop(stream);
    relays.expect_nothing().await;
}

/// A client must not give an exit any other reason than MISC (tor-spec, "Closing streams").
#[tokio::test(start_paused = true)]
async fn dropping_sends_end() {
    let (mut stream, mut relays) = open().await;
    let id = stream.id;
    relays.answer(relay::DATA, id, b"not read");
    stream.write_all(b"last").await.unwrap();
    drop(stream);
    let data = relays.next().await.message();
    let end = relays.next().await.message();
    assert_eq!((data.command, &data.data[..]), (relay::DATA, &b"last"[..]));
    assert_eq!((end.command, end.stream, &end.data[..]), (relay::END, id, &[EndError::MISC][..]));
    relays.expect_destroy().await; // It was the last user of the circuit
}

// Writing

/// Cells that can be sent at once go to the link together, as far as the windows allow, and take
/// exactly their own number from both.
#[tokio::test(start_paused = true)]
async fn writes_cells_together() {
    for (size, stream_window, circuit_window, want) in [
        (1, 500, 1000, vec![1]),
        (FULL, 500, 1000, vec![FULL]),
        (FULL + 1, 500, 1000, vec![FULL + 1]),
        (20 * FULL + 1, 500, 1000, vec![8 * FULL, 8 * FULL, 4 * FULL + 1]),
        (3 * FULL + 1, 3, 1000, vec![3 * FULL]),
        (3 * FULL + 1, 500, 3, vec![3 * FULL]),
    ] {
        let (mut stream, mut relays) = open().await;
        let (free, all_free) = (stream.window.free.clone(), stream.circuit.window().clone());
        free.try_acquire_many(500 - stream_window).unwrap().forget();
        all_free.try_acquire_many(1000 - circuit_window).unwrap().forget();
        let data: Vec<_> = (0..size).map(|i| i as u8).collect();
        let mut rest = &data[..];
        for want in want {
            let len = stream.write(rest).await.unwrap();
            assert_eq!(len, want, "of {size} bytes with windows of {stream_window} and {circuit_window}");
            rest = &rest[len..];
        }
        let sent: Vec<Message> = relays.drain().await.into_iter().map(Event::message).collect();
        assert_eq!(sent.iter().flat_map(|message| message.data.clone()).collect::<Vec<_>>(), data[..size - rest.len()]);
        let cells = sent.len() as u32;
        if !rest.is_empty() {
            assert!(timeout(SECOND, stream.write(rest)).await.is_err());
        }
        drop(stream);
        // What the blocked write had taken is back.
        assert_eq!(free.available_permits() as u32, stream_window - cells);
        assert_eq!(all_free.available_permits() as u32, circuit_window - cells);
    }
}

/// The part of the last relay that acknowledges uploads.
#[derive(Default)]
struct Receiver {
    cells: HashMap<u16, usize>,
}

impl Receiver {
    fn received(&mut self, relays: &mut Relays, message: &Message) {
        assert_eq!(message.command, relay::DATA);
        for (stream, every, body) in [(0, 100, sendme(&message.digest)), (message.stream, 50, vec![])] {
            let cells = self.cells.entry(stream).or_default();
            *cells += 1;
            if cells.is_multiple_of(every) {
                relays.answer(relay::SENDME, stream, &body);
            }
        }
    }
}

/// Uploads are larger than either window. They wait for a slow receiver as long as they have to,
/// and go on when SENDMEs arrive, although nobody reads.
#[tokio::test(start_paused = true)]
async fn waits_for_slow_receiver() {
    for (streams, window) in [(1, 500), (3, 1000)] {
        let (circuit, mut relays) = finished(build(3)).await;
        let mut open = Vec::new();
        for _ in 0..streams {
            open.push(begin(&circuit, &mut relays).await);
        }
        let mut uploads = JoinSet::new();
        for mut stream in open {
            uploads.spawn(async move { stream.write_all(&[0; 1200 * FULL]).await.map(|()| stream) });
        }
        let (mut receiver, mut total) = (Receiver::default(), 0);
        while total < streams * 1200 {
            let sent = relays.drain().await;
            if total == 0 {
                assert_eq!(sent.len(), window);
                assert!(timeout(3600 * SECOND, relays.next()).await.is_err());
                let ended = uploads.try_join_next();
                assert!(ended.is_none(), "{ended:?}");
            }
            assert!(!sent.is_empty());
            total += sent.len();
            for event in sent {
                receiver.received(&mut relays, &event.message());
            }
        }
        for stream in uploads.join_all().await {
            stream.unwrap();
        }
    }
}

/// A write that waits for either window notices that the stream or the circuit has ended.
#[tokio::test(start_paused = true)]
async fn blocked_write_notices_end() {
    for how in ["END", "DESTROY", "destroyed by us", "link closed"] {
        for window in ["stream", "circuit"] {
            let (mut stream, mut relays) = open().await;
            let (circuit, id) = (stream.circuit.clone(), stream.id);
            let free = if window == "stream" { stream.window.free.clone() } else { circuit.window().clone() };
            free.try_acquire_many(free.available_permits() as u32).unwrap().forget();
            let end = async {
                tokio::time::sleep(SECOND).await;
                match how {
                    "END" => _ = relays.answer(relay::END, id, &[EndError::DONE]),
                    "DESTROY" => relays.destroy(1),
                    "destroyed by us" => circuit.destroy(),
                    _ => relays.close(),
                }
            };
            let (written, ()) = tokio::join!(timeout(2 * SECOND, stream.write(b"x")), end);
            assert_eq!(written.expect(how).unwrap_err().kind(), io::ErrorKind::BrokenPipe, "{how}, {window} window");
        }
    }
}

/// However many uploads there are, only one of their writes at a time waits for the link. So the
/// message of somebody else is next in line, on the same circuit and on others.
#[tokio::test(start_paused = true)]
async fn uploads_do_not_delay_others() {
    for same_circuit in [true, false] {
        let (link, from, to) = FakeRelay::new().link().await;
        let share = Share::from(link);
        let mut relays = Relays::new(from, to);
        let circuit = relays.add_circuit(&share, 3).await.finish();
        let mut streams = Vec::new();
        for _ in 0..20 {
            streams.push(begin(&circuit, &mut relays).await);
        }
        let other = if same_circuit { circuit.clone() } else { relays.add_circuit(&share, 3).await.finish() };
        let mut uploads = JoinSet::new();
        for mut stream in streams {
            uploads.spawn(async move { stream.write_all(&[0; 100 * FULL]).await.map(|()| stream) });
        }
        settle().await; // The uploads begin, and fill the line
        let agree = async {
            let mut before = 0;
            loop {
                match relays.next().await.message() {
                    Message { command: relay::DATA, .. } => before += 1,
                    Message { command: relay::BEGIN, stream, .. } => {
                        relays.answer(relay::CONNECTED, stream, b"");
                        return before;
                    }
                    message => panic!("{message:?}"),
                }
            }
        };
        let (stream, before) = tokio::join!(Stream::begin(&other, "example.com:80", BEGIN_TIMEOUT), agree);
        stream.unwrap();
        // The line holds 64 kB, and one write or two wait until it has room.
        assert!((100..64 * 1024 / cell::CELL_LEN + 3 * 8).contains(&before), "{before} cells of uploads came first");
    }
}

// Names

/// Returns one of the answers in RESOLVED.
fn answer(kind: u8, value: impl AsRef<[u8]>) -> Vec<u8> {
    let value = value.as_ref();
    [&[kind, value.len() as u8], value, &[0, 0, 0, 60]].concat()
}

/// Has the relay give an answer to RESOLVE. Returns what `ask` does, and what the relay was asked.
async fn asked<T>(
    ask: impl AsyncFnOnce(Arc<Circuit>) -> Result<T>,
    command: u8,
    body: &[u8],
) -> (Result<T>, String, Vec<Event>) {
    let (circuit, mut relays) = finished(build(3)).await;
    let relay = async {
        let message = relays.next().await.message();
        assert_eq!(message.command, relay::RESOLVE);
        relays.answer(command, message.stream, body);
        String::from_utf8(message.data).unwrap()
    };
    let (result, name) = tokio::join!(ask(circuit.clone()), relay);
    (result, name, relays.drain().await)
}

#[tokio::test(start_paused = true)]
async fn resolves_names() {
    let (v4, v6): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
    let ipv4 = answer(4, [192, 0, 2, 1]);
    let ipv6 = answer(6, [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let resolved = relay::RESOLVED;
    for (name, command, body, want, reason, not_found) in [
        ("IPv4", resolved, ipv4.clone(), vec![v4], None, false),
        ("IPv6", resolved, ipv6.clone(), vec![v6], None, false),
        ("both", resolved, [&ipv4[..], &ipv6].concat(), vec![v4, v6], None, false),
        (
            "with others",
            resolved,
            [answer(0, "a.example"), answer(9, ""), ipv4.clone()].concat(),
            vec![v4],
            None,
            false,
        ),
        ("transient error", resolved, answer(0xF0, "Error resolving hostname"), vec![], Some(2), false),
        ("permanent error", resolved, answer(0xF1, ""), vec![], Some(2), true),
        ("no answers", resolved, vec![], vec![], Some(2), false),
        ("only a host name", resolved, answer(0, "a.example"), vec![], Some(2), false),
        ("address too long", resolved, answer(4, "12345"), vec![], Some(2), false),
        ("cut in the value", resolved, ipv4[..5].to_vec(), vec![], None, false),
        ("cut in the TTL", resolved, ipv4[..9].to_vec(), vec![], None, false),
        ("cut in the header", resolved, [&ipv4[..], &[4]].concat(), vec![], None, false),
        ("END", relay::END, vec![4], vec![], Some(4), false),
        ("END, resolve failed", relay::END, vec![2], vec![], Some(2), false),
    ] {
        let ask = async |circuit| resolve(&circuit, "www.example.com", BEGIN_TIMEOUT).await;
        let (result, asked, after) = asked(ask, command, &body).await;
        assert_eq!(asked, "www.example.com\0");
        // There is no stream that would have to be closed.
        assert!(after.is_empty(), "{name}: {after:?}");
        match result {
            Ok(addrs) => assert_eq!(addrs, want, "{name}"),
            Err(err) => {
                assert!(want.is_empty(), "{name}: {err}");
                assert_eq!((end_reason(&err), err.is::<NotFound>()), (reason, not_found), "{name}: {err}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn resolves_addresses() {
    let several = [answer(4, [192, 0, 2, 1]), answer(0, "a.example"), answer(0, "b.example")].concat();
    for (addr, name, body, want) in [
        ("192.0.2.1", "1.2.0.192.in-addr.arpa", answer(0, "a.example"), Some("a.example")),
        ("::ffff:192.0.2.1", "1.2.0.192.in-addr.arpa", answer(0, "a.example"), Some("a.example")),
        (
            "2001:db8::1f",
            "f.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            several,
            Some("a.example"),
        ),
        ("192.0.2.1", "1.2.0.192.in-addr.arpa", answer(4, [192, 0, 2, 1]), None),
        ("192.0.2.1", "1.2.0.192.in-addr.arpa", answer(0xF1, ""), None),
    ] {
        let ask = async |circuit| resolve_ptr(&circuit, addr.parse().unwrap(), BEGIN_TIMEOUT).await;
        let (result, asked, _) = asked(ask, relay::RESOLVED, &body).await;
        assert_eq!(asked, format!("{name}\0"));
        match result {
            Ok(got) => assert_eq!(Some(&got[..]), want),
            Err(err) => assert_eq!((None, Some(2)), (want, end_reason(&err)), "{err}"),
        }
    }
}

// Links that have died

/// A new stream does not wait long on a link that has died, while one that is open can go on when
/// the link recovers.
#[tokio::test(start_paused = true)]
async fn silent_link() {
    let (circuit, mut relays) = finished(build_watched(3)).await;
    let mut open = begin(&circuit, &mut relays).await;
    let start = Instant::now();
    let err = Stream::begin(&circuit, "example.com:80", BEGIN_TIMEOUT).await.unwrap_err();
    assert!(err.is::<NoAnswer>() && start.elapsed() < SILENT + SECOND, "{err} after {:?}", start.elapsed());
    let start = Instant::now();
    let err = Stream::begin(&circuit, "example.com:80", BEGIN_TIMEOUT).await.unwrap_err();
    assert!(err.is::<Silent>() && start.elapsed() < SECOND, "{err}");

    relays.answer(relay::DATA, open.id, b"late");
    relays.answer(relay::END, open.id, &[EndError::DONE]);
    let mut got = String::new();
    open.read_to_string(&mut got).await.unwrap();
    assert_eq!(got, "late");
}

/// A request ends when its time is over although the line to the relay takes no cells. The relay
/// is told to end the stream as soon as it does.
#[tokio::test(start_paused = true)]
async fn blocked_line() {
    for (name, watched, sent, limit) in [
        ("given up", false, false, SECOND),
        ("given up after it was sent", false, true, SECOND),
        ("silent", true, false, SILENT + SECOND),
    ] {
        for command in [relay::BEGIN, relay::RESOLVE] {
            let (setup, mut relays) = if watched { build_watched(3).await } else { build(3).await };
            let circuit = setup.finish();
            if !sent {
                circuit.block_line();
            }
            let request = async {
                match command {
                    relay::BEGIN => Stream::begin(&circuit, "example.com:80", BEGIN_TIMEOUT).await.map(drop),
                    _ => resolve(&circuit, "example.com", BEGIN_TIMEOUT).await.map(drop),
                }
            };
            let blocked_later = async {
                tokio::time::sleep(SECOND / 2).await;
                if sent {
                    circuit.block_line();
                }
            };
            let (result, ()) = tokio::join!(timeout(limit, request), blocked_later);
            assert_eq!(result.is_ok_and(|result| result.unwrap_err().is::<NoAnswer>()), watched, "{name}");
            let mut sent = relays.drain().await;
            sent.retain(|event| !matches!(event, Event::Create(_))); // Tests of the silent link
            let sent = commands(sent);
            assert_eq!(sent, [(command, sent[0].1), (relay::END, sent[0].1)], "{name}");
        }
    }
}

/// Its limit holds while the request waits for the line to the relay too, and so does the end of the circuit.
#[tokio::test(start_paused = true)]
async fn blocked_request_ends() {
    for (destroyed, no_answer, time) in [(false, true, BEGIN_TIMEOUT), (true, false, SECOND)] {
        for command in [relay::BEGIN, relay::RESOLVE] {
            let (circuit, _relays) = finished(build(3)).await;
            circuit.block_line();
            let start = Instant::now();
            let request = async {
                match command {
                    relay::BEGIN => Stream::begin(&circuit, "example.com:80", BEGIN_TIMEOUT).await.map(drop),
                    _ => resolve(&circuit, "example.com", BEGIN_TIMEOUT).await.map(drop),
                }
            };
            let destroy = async {
                tokio::time::sleep(SECOND).await;
                if destroyed {
                    circuit.destroy();
                }
            };
            let (result, ()) = tokio::join!(timeout(2 * BEGIN_TIMEOUT, request), destroy);
            let err = result.expect("it still waits").unwrap_err();
            assert_eq!((err.is::<NoAnswer>(), start.elapsed().as_secs()), (no_answer, time.as_secs()), "{err}");
        }
    }
}

/// Data that has arrived is delivered although the line to the relay takes no cells, so that the
/// SENDME for it has to wait.
#[tokio::test(start_paused = true)]
async fn reading_does_not_wait_for_blocked_line() {
    let (mut stream, mut relays) = open().await;
    stream.circuit.block_line();
    for _ in 0..STREAM_SENDME_EVERY {
        relays.answer(relay::DATA, stream.id, b"x");
    }
    timeout(SECOND, stream.read_exact(&mut [0; STREAM_SENDME_EVERY])).await.unwrap().unwrap();
    assert_eq!(commands(relays.drain().await), [(relay::SENDME, stream.id)]);
}

// Chaos

/// Far more than anything here takes.
const CHAOS_LIMIT: Duration = Duration::from_secs(10);
/// The number of ways to break the protocol.
const ATTACKS: usize = 7;

/// All data in the chaos test is made of numbered records that name their stream, so that any
/// lost, repeated or misdirected byte shows. This makes them.
struct Records {
    stream: u16,
    next: u32,
}

impl Records {
    fn new(stream: u16) -> Records {
        Records { stream, next: 0 }
    }

    fn make(&mut self, count: usize, last: bool) -> Vec<u8> {
        let mut data = Vec::new();
        for i in 1..=count {
            data.extend(self.stream.to_be_bytes());
            data.extend([0xda, u8::from(last && i == count)]);
            data.extend(self.next.to_be_bytes());
            self.next += 1;
        }
        data
    }
}

/// This checks them.
struct Checker {
    want: Records,
    rest: Vec<u8>,
    /// Whether the last one has arrived.
    complete: bool,
}

impl Checker {
    fn new(stream: u16) -> Checker {
        Checker { want: Records::new(stream), rest: Vec::new(), complete: false }
    }

    fn add(&mut self, data: &[u8]) {
        self.rest.extend(data);
        let whole = self.rest.len() / 8 * 8;
        for record in self.rest.drain(..whole).collect::<Vec<_>>().chunks(8) {
            assert!(!self.complete, "data after the end");
            self.complete = record[3] == 1;
            assert_eq!(record, self.want.make(1, self.complete));
        }
    }
}

/// The relays' side of a circuit.
#[derive(Default)]
struct ChaosCircuit {
    streams: HashMap<u16, ChaosStream>,
    /// DATA cells received.
    received: usize,
    /// The digests of the DATA cells that were sent, and how many SENDMEs came for them.
    digests: Vec<[u8; 20]>,
    sendmes: usize,
}

struct ChaosStream {
    records: Records,
    upload: Checker,
    received: usize,
    /// How many DATA cells the client still takes.
    window: usize,
    digests: Vec<[u8; 20]>,
    sendmes: usize,
    ended: bool,
}

/// The last relay of some circuits. It has the right keys, and sends cells at random.
struct ChaosRelay {
    relays: Relays,
    circuits: HashMap<u32, ChaosCircuit>,
    rng: StdRng,
}

impl ChaosRelay {
    /// Answers a message from the client.
    fn receive(&mut self, message: Message) {
        let id = message.stream;
        self.relays.circuit = message.circuit;
        let circuit = self.circuits.get_mut(&message.circuit).unwrap();
        match message.command {
            relay::BEGIN => match self.rng.random_range(0..20) {
                0 => _ = self.relays.answer(relay::END, id, &[self.rng.random_range(0..20)]),
                1 => {} // No answer
                2 => circuit.digests.push(self.relays.answer(relay::DATA, id, b"not connected")),
                _ => {
                    self.relays.answer(relay::CONNECTED, id, &vec![0; self.rng.random_range(0..20)]);
                    let stream = ChaosStream {
                        records: Records::new(id),
                        upload: Checker::new(id),
                        received: 0,
                        window: 500,
                        digests: Vec::new(),
                        sendmes: 0,
                        ended: false,
                    };
                    circuit.streams.insert(id, stream);
                }
            },
            relay::DATA => {
                circuit.received += 1;
                if circuit.received.is_multiple_of(100) {
                    self.relays.answer(relay::SENDME, 0, &sendme(&message.digest));
                }
                let stream = circuit.streams.get_mut(&id).expect("DATA only comes on open streams");
                stream.upload.add(&message.data);
                stream.received += 1;
                if stream.received.is_multiple_of(50) {
                    self.relays.answer(relay::SENDME, id, b"");
                }
            }
            relay::SENDME if id == 0 => {
                circuit.sendmes += 1;
                assert_eq!(message.data, sendme(&circuit.digests[100 * circuit.sendmes - 1]));
            }
            relay::SENDME => {
                let stream = circuit.streams.get_mut(&id).expect("SENDME only comes on open streams");
                stream.sendmes += 1;
                stream.window += 50;
                assert_eq!(message.data, sendme(&stream.digests[50 * stream.sendmes - 1]));
            }
            relay::END => assert_eq!(message.data, [EndError::MISC]),
            command => panic!("relay command {command}"),
        }
    }

    /// Does one thing that a relay may do, or that the client must ignore.
    fn act(&mut self) {
        let (rng, relays) = (&mut self.rng, &mut self.relays);
        let nth = rng.random_range(0..self.circuits.len());
        let (&id, circuit) = self.circuits.iter_mut().nth(nth).unwrap();
        relays.circuit = id;
        let unknown = rng.random();
        let exists = circuit.streams.contains_key(&unknown) || unknown == 0;
        if circuit.streams.is_empty() {
            return;
        }
        let nth = rng.random_range(0..circuit.streams.len());
        let (&id, stream) = circuit.streams.iter_mut().nth(nth).unwrap();
        let junk = vec![7; rng.random_range(0..=FULL)];
        match rng.random_range(0..1000) {
            0..800 if !stream.ended && stream.window > 0 => {
                let data = stream.records.make(rng.random_range(0..=FULL / 8), false);
                let digest = relays.answer(relay::DATA, id, &data);
                stream.window -= 1;
                stream.digests.push(digest);
                circuit.digests.push(digest);
            }
            800..845 if !stream.ended && stream.window > 0 => {
                let digest = relays.answer(relay::DATA, id, &stream.records.make(1, true));
                stream.digests.push(digest); // The client may acknowledge it before END arrives
                circuit.digests.push(digest);
                relays.answer(relay::END, id, &[EndError::DONE]);
                stream.ended = true;
            }
            845..860 if !stream.ended => {
                relays.answer(relay::END, id, &[EndError::MISC][..rng.random_range(0..2)]);
                stream.ended = true;
            }
            860..880 if stream.ended => circuit.digests.push(relays.answer(relay::DATA, id, b"after END")),
            880..900 => _ = relays.answer(rng.random_range(100..250), id, &junk), // No such command
            900..920 if !exists => circuit.digests.push(relays.answer(relay::DATA, unknown, &junk)),
            920..960 => {
                let commands = [relay::DATA, relay::END, relay::CONNECTED, relay::EXTENDED2, relay::RENDEZVOUS2, 200];
                relays.answer(commands[rng.random_range(0..commands.len())], 0, &junk);
            }
            960..980 => relays.write(&Cell::new(relays.circuit, cell::PADDING)),
            980..1000 => relays.write(&Cell::new(relays.circuit ^ rng.random_range(1..1000), cell::RELAY)),
            _ => {}
        }
    }

    /// Does one thing that must end a circuit.
    fn attack(&mut self, circuit: u32, attack: usize) {
        let (rng, relays) = (&mut self.rng, &mut self.relays);
        relays.circuit = circuit;
        let stream = self.circuits[&circuit].streams.keys().next().copied().unwrap_or(7);
        match attack {
            0 => _ = relays.send(rng.random_range(0..2), relay::DATA, stream, b"from another hop"),
            1 => _ = relays.send(rng.random_range(0..3), relay::TRUNCATED, 0, &[1]),
            2 => relays.destroy(1),
            3 => {
                let mut early = Cell::new(circuit, cell::RELAY_EARLY);
                early.payload_mut().copy_from_slice(relays.encrypt(2, relay::DATA, stream, b"").0.payload());
                relays.write(&early);
            }
            4 => relays.write(&Cell::new(circuit, cell::RELAY)), // No hop recognizes it
            5 => relays.write(&var_cell(circuit, cell::CERTS, &vec![0; rng.random_range(0..9000)])),
            _ => {
                for _ in 0..20 {
                    relays.answer(relay::SENDME, 0, &sendme(&[7; 20]));
                }
            }
        }
    }

    /// Runs for a while, and then until the first circuit has ended after an attack. The others
    /// must go on.
    async fn run(&mut self, circuits: &[(u32, Arc<Circuit>)], attack: usize) {
        let mut turns: u32 = self.rng.random_range(100..2000);
        while !circuits[0].1.has_ended() {
            let pause = Duration::from_micros(self.rng.random_range(0..400));
            tokio::select! {
                () = circuits[0].1.ended() => {}
                event = self.relays.next() => match event {
                    Event::Message(message) => self.receive(message),
                    Event::Destroy(circuit) => assert!(turns == 0 && circuit == circuits[0].0, "a circuit has ended"),
                    event => panic!("{event:?}"),
                },
                () = tokio::time::sleep(pause), if turns > 0 => {
                    for _ in 0..self.rng.random_range(0..12) {
                        self.act();
                    }
                }
                () = tokio::time::sleep(CHAOS_LIMIT), if turns == 0 => {
                    panic!("the circuit has survived attack {attack}")
                }
            }
            if turns == 1 {
                assert!(!circuits[0].1.has_ended(), "the circuit has ended without an attack");
                self.attack(circuits[0].0, attack);
            }
            turns = turns.saturating_sub(1);
        }
        assert!(circuits[1..].iter().all(|(_, circuit)| !circuit.has_ended()), "a relay that kept to the protocol");
    }
}

/// Opens streams and uses them until the circuit has ended.
async fn chaos_client(circuit: Arc<Circuit>, mut rng: StdRng, opened: Arc<AtomicUsize>) {
    while !circuit.has_ended() {
        let Ok(stream) = Stream::begin(&circuit, "example.com:80", SECOND / 10).await else { continue };
        opened.fetch_add(1, Ordering::Relaxed);
        let id = stream.id;
        let (mut from, mut to) = tokio::io::split(stream);
        let records = rng.random_range(1..400);
        let upload = tokio::spawn(async move {
            let mut upload = Records::new(id);
            for _ in 0..40 {
                if let Err(err) = to.write_all(&upload.make(records, false)).await {
                    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{err}");
                    break;
                }
            }
        });
        let (mut checker, mut buf) = (Checker::new(id), vec![0; rng.random_range(1..1500)]);
        let reads = rng.random_range(0..100);
        let download = async {
            for _ in 0..reads {
                match from.read(&mut buf).await {
                    Ok(0) => {
                        assert!(checker.complete && checker.rest.is_empty(), "the end came too early");
                        break;
                    }
                    Ok(len) => checker.add(&buf[..len]),
                    Err(err) => {
                        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{err}");
                        break;
                    }
                }
            }
        };
        if rng.random_range(0..3) == 0 {
            // Give up in the middle of whatever it does.
            let _ = timeout(Duration::from_micros(rng.random_range(0..4000)), download).await;
            upload.abort();
        } else {
            download.await;
            drop(from);
        }
        match upload.await {
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            _ => {}
        }
    }
}

/// Relays that have the right keys send random cells, while the client opens, reads, writes and
/// closes streams on several circuits of a link. Nothing may panic or hang, data must arrive in
/// order on its own stream, and a circuit must end if its own relay breaks the protocol, but not
/// otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos() {
    let opened = Arc::new(AtomicUsize::new(0));
    let mut rounds = JoinSet::new();
    for seed in 0..2 * ATTACKS {
        rounds.spawn(chaos_round(seed, opened.clone()));
    }
    timeout(2 * CHAOS_LIMIT, rounds.join_all()).await.expect("something is stuck");
    println!("{opened:?} streams");
    assert!(opened.load(Ordering::Relaxed) > 100);
    let start = Instant::now();
    while Handle::current().metrics().num_alive_tasks() > 0 {
        assert!(start.elapsed() < CHAOS_LIMIT, "there are tasks left");
        tokio::time::sleep(SECOND / 100).await;
    }
}

async fn chaos_round(seed: usize, opened: Arc<AtomicUsize>) {
    let mut rng = StdRng::seed_from_u64(seed as u64);
    let (link, from, to) = FakeRelay::new().link().await;
    let share = Share::from(link);
    let mut relays = Relays::new(from, to);
    let mut circuits = Vec::new();
    for _ in 0..rng.random_range(1..=3) {
        let circuit = relays.add_circuit(&share, 3).await.finish();
        circuits.push((relays.circuit, circuit));
    }
    let mut clients = JoinSet::new();
    for (_, circuit) in &circuits {
        for _ in 0..rng.random_range(1..=6) {
            clients.spawn(chaos_client(Arc::clone(circuit), StdRng::seed_from_u64(rng.random()), opened.clone()));
        }
    }
    let ids = circuits.iter().map(|(id, _)| (*id, ChaosCircuit::default())).collect();
    let mut relay = ChaosRelay { relays, circuits: ids, rng };
    relay.run(&circuits, seed % ATTACKS).await;
    if relay.rng.random_range(0..3) == 0 {
        relay.relays.close();
    }
    for (_, circuit) in circuits {
        circuit.destroy();
    }
    clients.join_all().await;
}
