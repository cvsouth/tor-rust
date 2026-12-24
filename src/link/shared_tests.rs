//! Tests of [`Links`], and of the links that it watches and pads.

use std::collections::HashSet;

use super::testing::*;
use super::watch::{DEAD_AFTER, QUIET_AFTER, SILENT_AFTER, TEST_AFTER};
use super::*;

const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
const IDLE: Duration = Duration::from_secs(3 * 60);
/// How long a relay counts a link that was lost.
const LOST: Duration = Duration::from_secs(23 * 60);

fn is_silent(share: &Share) -> bool {
    share.link().channel().silent().unwrap().is_cancelled()
}

fn is_open(share: &Share) -> bool {
    !share.link().is_closed()
}

fn same(a: &Share, b: &Share) -> bool {
    Arc::ptr_eq(&a.link().channel, &b.link().channel)
}

// Sharing

#[tokio::test(start_paused = true)]
async fn share_one_handshake() {
    for refuse in [false, true] {
        let net = Net::new();
        *net.shared.handshake.lock().unwrap() = 5 * SECOND;
        net.shared.refuse.store(refuse, Ordering::Relaxed);
        let mut waiting = tokio::task::JoinSet::new();
        for i in 0..20 {
            let (links, relay) = (net.links.clone(), net.relay.clone());
            waiting.spawn(async move {
                sleep(i * 100 * MS).await;
                links.get(&relay).await
            });
        }
        let results = waiting.join_all().await;
        assert_eq!(net.dialed(), 1, "handshakes for circuits begun at the same time");
        if refuse {
            for result in results {
                let err = result.unwrap_err();
                assert_eq!(err.find::<io::Error>().unwrap().kind(), io::ErrorKind::HostUnreachable);
            }
            net.shared.refuse.store(false, Ordering::Relaxed);
            assert!(!net.get().await.is_reused());
            assert_eq!(net.dialed(), 2);
        } else {
            let shares: Vec<_> = results.into_iter().map(Result::unwrap).collect();
            assert!(shares.iter().all(|share| same(share, &shares[0]) && !share.is_reused()));
            let later = net.get().await;
            assert!(same(&later, &shares[0]) && later.is_reused());
        }
    }
}

/// A handshake goes on when the circuit that began it is given up, for others and for later.
#[tokio::test(start_paused = true)]
async fn handshake_outlives_its_first_circuit() {
    let net = Net::new();
    *net.shared.handshake.lock().unwrap() = 5 * SECOND;
    assert!(timeout(SECOND, net.links.get(&net.relay)).await.is_err());
    let share = net.get().await;
    assert_eq!(net.dialed(), 1);
    drop(share);

    // Nobody waits when it is done.
    sleep(2 * IDLE).await;
    assert!(timeout(SECOND, net.links.get(&net.relay)).await.is_err());
    sleep(10 * SECOND).await;
    let share = net.get().await;
    assert!(share.is_reused());
    assert_eq!(net.dialed(), 2);
    drop(share);
    assert!(timeout(SECOND, net.links.get(&Relay { rsa_id: Some([1; 20]), ..net.relay.clone() })).await.is_err());
    sleep(10 * SECOND + 2 * IDLE).await;
    assert!(!net.links.may_be_second());
    assert_eq!(format!("{:?}", net.links), "Links(0 open)", "a link that nobody used stays open");
}

#[tokio::test(start_paused = true)]
async fn close_unused_link() {
    let net = Net::new();
    let (a, b) = (net.get().await, net.get().await);
    let link = a.link().channel.clone();
    drop(a);
    sleep(2 * DAY).await;
    assert!(is_open(&b), "link was closed while it had a circuit");

    // A circuit now and then keeps it open.
    drop(b);
    for _ in 0..100 {
        sleep(IDLE - SECOND).await;
        assert!(!link.done.is_cancelled(), "link was closed too early");
        let share = net.get().await;
        sleep(MINUTE).await;
        drop(share);
    }
    assert_eq!(net.dialed(), 1);
    sleep(IDLE * 3 / 2).await;
    assert!(link.done.is_cancelled(), "unused link was not closed");
    net.get().await;
    assert_eq!(net.dialed(), 2);
}

/// The time does not identify this client.
#[tokio::test(start_paused = true)]
async fn idle_time_varies() {
    let net = Net::new();
    let mut times = HashSet::new();
    for _ in 0..20 {
        let link = net.get().await.link().channel.clone();
        let start = Instant::now();
        link.done.cancelled().await;
        assert!((IDLE..IDLE * 3 / 2 + 2 * MS).contains(&start.elapsed()), "{:?}", start.elapsed());
        times.insert(start.elapsed());
    }
    assert!(times.len() > 10, "only {} different times out of 20", times.len());
}

#[tokio::test(start_paused = true)]
async fn relays_are_kept_apart() {
    let net = Net::new();
    let first = net.get().await;
    let same_relay = || net.relay.clone();
    for relay in [
        Relay { addr: "192.0.2.2:443".parse().unwrap(), ..same_relay() },
        Relay { addr: "192.0.2.1:9001".parse().unwrap(), ..same_relay() },
        Relay { rsa_id: Some([1; 20]), ..same_relay() },
        Relay { any_identity: true, ..same_relay() },
        Relay { handshake_timeout: Some(MINUTE), ..same_relay() },
    ] {
        assert!(!same(&net.links.get(&relay).await.unwrap(), &first), "{relay:?} shares the link");
    }
    assert!(net.links.get(&Relay { ed25519_id: Some([1; 32]), ..same_relay() }).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn replace_old_link() {
    let net = Net::new();
    let old = net.get().await;
    sleep(7 * DAY - SECOND).await;
    assert!(same(&old, &net.get().await), "link was replaced too early");
    sleep(SECOND).await;
    assert!(!same(&old, &net.get().await), "a week-old link was given a new circuit");
    assert!(is_open(&old), "the old link was closed while it had a circuit");
    let link = old.link().channel.clone();
    let other = old.clone();
    drop(old);
    assert!(!link.done.is_cancelled(), "its circuit has another clone of the share");
    drop(other);
    assert!(link.done.is_cancelled(), "the old link stays open without circuits");
}

#[tokio::test(start_paused = true)]
async fn replace_dead_link() {
    let net = Net::new();
    let (a, b) = (net.get().await, net.get().await);
    let (_id, mut cells) = a.link().channel().register().unwrap();
    let mut end = net.end();
    a.link().close(); // As a write that times out does
    let c = net.get().await;
    assert!(!same(&a, &c), "a circuit got the dead link just after it died");
    assert!(cells.recv().await.is_none(), "circuit on the dead link goes on");
    assert!(end.cells.recv().await.is_none(), "the relay was not told");
    drop((a, b));
    assert!(is_open(&c), "the end of circuits on the dead link closed the new one");
    assert!(same(&c, &net.get().await));
}

#[tokio::test(start_paused = true)]
async fn create_failed() {
    let net = Net::new();
    // Two circuits wait for a new link, and the relay creates neither.
    let (a, b) = tokio::join!(net.get(), net.get());
    assert!(a.create_failed() && b.create_failed(), "it counts against the relay, as the link is new");
    let c = net.get().await;
    assert!(!same(&a, &c), "circuit was put on a link that does not work");
    assert!(is_open(&a), "link was closed while it had circuits");
    let link = a.link().channel.clone();
    drop((a, b));
    assert!(link.done.is_cancelled(), "link that does not work stays open without circuits");

    // The relay creates one circuit but not the next, which was begun before.
    let d = net.get().await;
    c.created();
    assert!(!d.create_failed(), "failure counts against a relay that creates other circuits");
    let e = net.get().await;
    assert!(same(&c, &e), "link was replaced although it works");

    // The link has died since, but its TCP connection does not know.
    assert!(!e.create_failed(), "failure on an old link counts against the relay");
    assert!(!same(&e, &net.get().await), "circuit was put on a link that no longer works");
    assert!(is_open(&c), "link was closed while it had circuits");
}

/// Whether a link counts as another one after one before it has ended in some way.
#[tokio::test(start_paused = true)]
async fn may_be_second() {
    for (end, counted) in [
        ("closed by the relay", Duration::ZERO),
        ("closed when unused", Duration::ZERO),
        ("error on the connection", LOST),
        ("dead while nobody needs it", LOST),
        ("quiet for a while", Duration::ZERO),
        ("silent", LOST),
        ("older one still in use", HOUR),
    ] {
        let net = Net::new();
        let check = async |when: &str, want: bool| {
            settle().await;
            assert_eq!(net.links.may_be_second(), want, "{end}, {when}");
        };
        check("without a link", false).await;
        let mut share = Some(net.get().await);
        check("with one link", false).await;
        let relay = net.end();
        let link = share.as_ref().unwrap().link().channel.clone();
        match end {
            "closed by the relay" => relay.close(),
            "closed when unused" => {
                share = None;
                sleep(2 * IDLE).await;
            }
            "error on the connection" => relay.break_connection(),
            "dead while nobody needs it" | "quiet for a while" => {
                relay.stop_padding();
                sleep(QUIET_AFTER + SILENT_AFTER + SECOND).await;
                if end == "quiet for a while" {
                    relay.send_padding();
                    settle().await;
                }
                link.done.cancel();
            }
            "silent" => {
                relay.stop_padding();
                link.expect_answer();
                sleep(TEST_AFTER + SILENT_AFTER + DEAD_AFTER).await;
            }
            _ => drop(share.as_ref().unwrap().create_failed()),
        }
        settle().await;
        let ended = Instant::now();
        let is_counted = !counted.is_zero();
        check("before the next link", is_counted).await;
        let _next = net.get().await;
        check("with a new link", is_counted).await;
        if is_counted {
            sleep(counted - ended.elapsed() - SECOND).await;
            check("before the relay gives up", true).await;
        }
        sleep(2 * SECOND).await;
        check("later", counted == HOUR).await;
        drop(share);
        settle().await;
        check("when the older one is closed too", false).await;
    }
}

/// An earlier link does not matter once the client uses another relay.
#[tokio::test(start_paused = true)]
async fn may_be_second_to_another_relay() {
    let net = Net::new();
    let _lost = net.get().await;
    net.end().break_connection();
    settle().await;
    let with_id = |id| Relay { rsa_id: Some([id; 20]), ..net.relay.clone() };
    let in_use = net.links.get(&with_id(1)).await.unwrap();
    assert!(!net.links.may_be_second(), "the lost link was to another relay");
    in_use.create_failed();
    let _third = net.links.get(&with_id(2)).await.unwrap();
    assert!(!net.links.may_be_second(), "the older link that is in use is to another relay");
    let _back = net.get().await;
    assert!(net.links.may_be_second(), "the client is back at the relay that was not told");
}

// Silence

#[tokio::test(start_paused = true)]
async fn dead_link_is_replaced_and_closed() {
    let net = Net::new();
    let share = net.get().await;
    let mut relay = net.end();
    sleep(DAY).await;
    assert!(!is_silent(&share), "link counts as silent although padding arrives");

    relay.stop_padding();
    share.link().channel().expect_answer();
    sleep(TEST_AFTER - MS).await;
    share.link().channel().expect_answer(); // Must not start again
    assert!(relay.arrived().is_empty(), "relay was tested too early");
    sleep(2 * MS).await;
    let tests = relay.arrived();
    assert_eq!((tests.len(), tests[0].command()), (1, cell::CREATE_FAST));
    assert_ne!(tests[0].circuit() & 1 << 31, 0);
    assert_ne!(tests[0].payload()[..20], [0; 20]);

    sleep(SILENT_AFTER - 3 * MS).await;
    assert!(!is_silent(&share), "link was given up too early");
    sleep(3 * MS).await;
    assert!(is_silent(&share), "link still takes streams");
    let other = net.get().await;
    assert!(!same(&share, &other), "a new circuit got the silent link");

    sleep(DEAD_AFTER - 5 * MS).await;
    assert!(is_open(&share), "link was closed too early");
    sleep(10 * MS).await;
    assert!(!is_open(&share), "dead link was not closed");
    assert!(is_open(&other), "the new link was closed too");
}

/// The report comes before anything that waits on the link is told, as that may make a new
/// attempt at once.
#[tokio::test(start_paused = true)]
async fn silent_link_is_reported() {
    let mut net = Net::new();
    let (reports, silent) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None::<CancellationToken>)));
    net.links = net.links.on_silent({
        let (reports, silent) = (reports.clone(), silent.clone());
        move |relay, opened| {
            assert!(!silent.lock().unwrap().as_ref().unwrap().is_cancelled(), "the circuits were told first");
            reports.lock().unwrap().push((relay.clone(), opened));
        }
    });
    *net.shared.handshake.lock().unwrap() = SECOND;
    let share = net.get().await;
    let opened = Instant::now();
    *silent.lock().unwrap() = share.link().channel().silent().cloned();
    let relay = net.end();
    sleep(HOUR).await;
    relay.stop_padding();
    share.link().channel().expect_answer();
    sleep(HOUR).await;
    assert!(is_silent(&share));
    assert_eq!(*reports.lock().unwrap(), [(net.relay.clone(), opened)]);
    assert!(!same(&share, &net.get().await));
}

/// An answer can be missing although the guard is fine, for example because an exit cannot
/// reach a website.
#[tokio::test(start_paused = true)]
async fn answered_test_keeps_link() {
    let net = Net::new();
    let share = net.get().await;
    let mut relay = net.end();
    relay.answer();
    relay.stop_padding();
    for _ in 0..3 {
        share.link().channel().expect_answer();
        sleep(HOUR).await;
        assert!(!is_silent(&share), "link was given up although the relay answered");
        let cells = relay.arrived();
        let got: Vec<_> = cells.iter().map(Cell::command).collect();
        assert_eq!(got, [cell::CREATE_FAST, cell::DESTROY]);
        assert_eq!(cells[0].circuit(), cells[1].circuit());
        assert!(share.link().channel.circuits.lock().unwrap().as_ref().unwrap().is_empty());
    }
}

/// A slow link is not given up: what counts is that something arrives, not whether it is the
/// answer.
#[tokio::test(start_paused = true)]
async fn any_cell_keeps_link() {
    let net = Net::new();
    let share = net.get().await;
    let mut relay = net.end();
    relay.stop_padding();
    for _ in 0..100 {
        share.link().channel().expect_answer();
        sleep(TEST_AFTER + SILENT_AFTER - 2 * MS).await;
        relay.send_padding();
        settle().await;
    }
    assert!(!is_silent(&share), "link was given up although cells arrive");
    assert_eq!(relay.arrived().len(), 1, "it is not tested again before it has answered");

    // A stall that ends in time costs new streams, but not those that are open.
    for _ in 0..3 {
        share.link().channel().expect_answer();
        sleep(TEST_AFTER + SILENT_AFTER + DEAD_AFTER - 2 * MS).await;
        assert!(is_silent(&share), "silent link still takes streams");
        relay.send_padding();
        sleep(HOUR).await;
        assert!(is_open(&share), "link was closed although a cell arrived in time");
    }
    share.link().channel().expect_answer();
    sleep(TEST_AFTER + SILENT_AFTER + DEAD_AFTER + 2 * MS).await;
    assert!(!is_open(&share), "link was not closed when it stalled again and did not recover");
}

/// The steps are taken in time when the connection does not even take the cells any more.
#[tokio::test(start_paused = true)]
async fn blocked_write_on_dead_link() {
    let net = Net::new();
    let share = net.get().await;
    let relay = net.end();
    relay.stop_padding();
    relay.stop_reading();
    settle().await;
    let write = share.link().channel().send(vec![0; 1 << 20], None);
    share.link().channel().expect_answer();
    sleep(TEST_AFTER + SILENT_AFTER + 2 * MS).await;
    assert!(is_silent(&share), "link still takes streams");
    assert!(timeout(DEAD_AFTER + 5 * SECOND, write).await.unwrap().is_err(), "write on a dead link succeeded");
}

/// A link that dies while no answer is due. Nothing may come of it until somebody needs the
/// link, who must then not have to wait.
#[tokio::test(start_paused = true)]
async fn quiet_link_is_given_up_at_once() {
    let mut net = Net::new();
    let reports = Arc::new(AtomicUsize::new(0));
    let counter = reports.clone();
    net.links = net.links.on_silent(move |_, _| {
        counter.fetch_add(1, Ordering::Relaxed);
    });
    let share = net.get().await;
    let mut relay = net.end();
    sleep(DAY).await;
    relay.stop_padding();
    sleep(QUIET_AFTER - PAD_AFTER - SECOND).await;
    assert!(relay.arrived().is_empty(), "relay was tested although it sent padding");
    sleep(PAD_AFTER + 2 * SECOND).await;
    assert_eq!(relay.commands(), [cell::CREATE_FAST], "relay was not tested");
    sleep(DAY).await;
    assert!(!is_silent(&share) && is_open(&share) && relay.arrived().is_empty(), "link was not left alone");
    assert_eq!(reports.load(Ordering::Relaxed), 0);

    share.link().channel().expect_answer();
    assert!(is_silent(&share));
    assert_eq!(reports.load(Ordering::Relaxed), 1);
    assert!(!same(&share, &net.get().await), "a new circuit got the silent link");
    sleep(DEAD_AFTER - 5 * MS).await;
    assert!(is_open(&share), "link was closed too early");
    sleep(10 * MS).await;
    assert!(!is_open(&share), "dead link was not closed");
    assert_eq!(reports.load(Ordering::Relaxed), 1);
}

/// A connection that stalls while nobody needs it.
#[tokio::test(start_paused = true)]
async fn quiet_link_recovers() {
    for stall in [QUIET_AFTER + SILENT_AFTER / 2, HOUR] {
        let net = Net::new();
        let share = net.get().await;
        let mut relay = net.end();
        relay.stop_padding();
        sleep(stall).await;
        relay.send_padding();
        settle().await;
        share.link().channel().expect_answer();
        sleep(TEST_AFTER + SECOND).await;
        assert!(!is_silent(&share), "after {stall:?}");
        assert_eq!(relay.arrived().len(), 1, "after {stall:?}: want one test only");
    }
}

/// A relay that does not send padding is not tested over and over, but only once after it has
/// sent something else.
#[tokio::test(start_paused = true)]
async fn relay_without_padding() {
    let net = Net::new();
    let share = net.get().await;
    let mut relay = net.end();
    relay.answer();
    relay.stop_padding();
    for day in 0..3 {
        sleep(DAY).await;
        assert!(!is_silent(&share), "link was given up although the relay answers");
        assert_eq!(relay.commands(), [cell::CREATE_FAST, cell::DESTROY], "day {day}");
        relay.send_padding();
    }
}

/// An answer that becomes due during the test of a quiet link does not start the wait again,
/// and the link is then closed as well.
#[tokio::test(start_paused = true)]
async fn answer_due_on_quiet_link() {
    let net = Net::new();
    let share = net.get().await;
    net.end().stop_padding();
    sleep(QUIET_AFTER + SILENT_AFTER / 2).await;
    share.link().channel().expect_answer();
    sleep(SILENT_AFTER / 2 + 10 * MS).await;
    assert!(is_silent(&share), "the wait for the test was started again");
    sleep(DEAD_AFTER).await;
    assert!(!is_open(&share), "dead link was not closed");
}

/// A relay only counts as having had time to answer if it answers a test before that time and
/// one after it.
#[tokio::test(start_paused = true)]
async fn had_time() {
    for link_ends in [false, true] {
        let net = Net::new();
        let share = net.get().await;
        let mut relay = net.end();
        let answer = |cells: Vec<Cell>, relay: &End| {
            assert_eq!(cells.iter().map(Cell::command).collect::<Vec<_>>(), [cell::CREATE_FAST]);
            relay.send(Cell::new(cells[0].circuit(), cell::CREATED_FAST));
        };
        let result = tokio::spawn({
            let share = share.clone();
            async move { share.link().channel().had_time().await }
        });
        settle().await;
        let first = relay.arrived();
        sleep(20 * SECOND).await; // Something holds up the test and what was sent before it
        assert!(relay.arrived().is_empty());
        answer(first, &relay);
        settle().await;
        assert_eq!(relay.commands(), [cell::DESTROY]);
        sleep(10 * SECOND - 5 * MS).await;
        assert!(relay.arrived().is_empty(), "the second test came too early");
        sleep(10 * MS).await;
        let second = relay.arrived();
        assert!(!result.is_finished());
        if link_ends {
            relay.close();
        } else {
            answer(second, &relay);
        }
        assert_eq!(result.await.unwrap(), !link_ends);
    }
}

// Padding

/// Makes links send PADDING after exactly this time.
const WAIT: Duration = Duration::from_secs(10);

fn params(low: i64, high: i64, before_usage: i64) -> HashMap<String, i64> {
    let params = [("nf_ito_low", low), ("nf_ito_high", high), ("nf_pad_before_usage", before_usage)];
    params.map(|(name, value)| (name.to_owned(), value)).into()
}

fn fixed(before_usage: i64) -> HashMap<String, i64> {
    params(10_000, 10_000, before_usage)
}

/// Returns a link whose relay sends nothing by itself.
async fn padded(consensus: &HashMap<String, i64>) -> (Net, Share, End) {
    let net = Net::new();
    net.links.set_params(consensus);
    let share = net.get().await;
    let relay = net.end();
    relay.stop_padding();
    settle().await;
    (net, share, relay)
}

/// Checks that the relay gets one PADDING after `WAIT`, and nothing before.
async fn want_padding(relay: &mut End, since: Instant) {
    sleep(WAIT - since.elapsed() - MS).await;
    assert!(relay.arrived().is_empty(), "padding came too early");
    sleep(2 * MS).await;
    let cells = relay.arrived();
    assert_eq!(cells.len(), 1);
    assert_eq!((cells[0].circuit(), cells[0].command()), (0, cell::PADDING));
}

async fn want_no_padding(relay: &mut End) {
    sleep(3 * WAIT).await;
    assert!(relay.arrived().is_empty());
}

#[tokio::test(start_paused = true)]
async fn idle_link_is_padded() {
    let (_net, share, mut relay) = padded(&HashMap::new()).await;
    share.link().channel().start_padding();
    let mut last = Instant::now();
    for _ in 0..1000 {
        assert_eq!(relay.cells.recv().await.unwrap().command(), cell::PADDING);
        let wait = last.elapsed();
        assert!(wait > 1499 * MS && wait < 9502 * MS, "PADDING after {wait:?}");
        last = Instant::now();
        relay.send(Cell::new(1, cell::DESTROY)); // so that the relay is not tested
        settle().await;
    }
}

/// PADDING is only sent if there was no other cell, in either direction.
#[tokio::test(start_paused = true)]
async fn cells_start_wait_again() {
    let (_net, share, mut relay) = padded(&fixed(1)).await;
    share.link().channel().start_padding();
    let start = Instant::now();
    want_padding(&mut relay, start).await;
    want_padding(&mut relay, start + WAIT).await;
    sleep(WAIT / 2).await;
    share.link().channel().notify(Cell::new(1, cell::RELAY));
    let sent = Instant::now();
    settle().await;
    assert_eq!(relay.commands(), [cell::RELAY]);
    want_padding(&mut relay, sent).await;
    for command in [cell::RELAY, cell::PADDING] {
        sleep(WAIT / 2).await;
        relay.send(Cell::new(1, command));
        want_padding(&mut relay, Instant::now()).await;
    }
}

#[tokio::test(start_paused = true)]
async fn unpadded_links() {
    let (_net, _share, mut relay) = padded(&fixed(1)).await;
    relay.send(Cell::new(1, cell::RELAY));
    want_no_padding(&mut relay).await; // No circuit was extended

    let (_net, share, mut relay) = padded(&params(0, 0, 1)).await;
    share.link().channel().start_padding();
    want_no_padding(&mut relay).await; // Off

    let mut old = FakeRelay::new();
    old.cells[0] = cell::versions_cell(&[3, 4]);
    let (link, mut from, _to) = old.link().await;
    link.channel().start_padding();
    assert!(timeout(HOUR, from.cell()).await.is_err(), "version 4 of the protocol has no padding");
}

/// Open links follow a new consensus.
#[tokio::test(start_paused = true)]
async fn padding_follows_consensus() {
    let (net, share, mut relay) = padded(&fixed(1)).await;
    let start = Instant::now();
    share.link().channel().start_padding();
    want_padding(&mut relay, start).await;
    net.links.set_params(&params(0, 0, 1));
    want_padding(&mut relay, start + WAIT).await; // This wait had begun
    want_no_padding(&mut relay).await;
    net.links.set_params(&fixed(1));
    relay.send(Cell::new(1, cell::RELAY));
    want_padding(&mut relay, Instant::now()).await;
    net.links.set_params(&params(0, 0, 1));
    relay.send(Cell::new(1, cell::RELAY));
    want_no_padding(&mut relay).await;
}

#[tokio::test(start_paused = true)]
async fn padding_after_usage() {
    let (_net, share, mut relay) = padded(&fixed(0)).await;
    relay.send(Cell::new(1, cell::RELAY)); // for a circuit that is not extended
    settle().await;
    share.link().channel().start_padding();
    relay.send(Cell::new(1, cell::CREATED2));
    want_no_padding(&mut relay).await;
    for command in [cell::RELAY, cell::PADDING] {
        relay.send(Cell::new(1, command));
        want_padding(&mut relay, Instant::now()).await;
    }
}

/// No PADDING is added while cells wait because the connection is slow.
#[tokio::test(start_paused = true)]
async fn no_padding_on_busy_link() {
    let relay = FakeRelay::new();
    let (link, mut from, _to) = relay.link().await;
    *link.channel.padding.params_for_test().lock().unwrap() = padding::Params::new(&fixed(1));
    link.channel().start_padding();
    let write = link.channel().send([Cell::new(1, cell::RELAY).as_bytes(); 1000].concat(), None);
    sleep(5 * WAIT / 2).await;
    link.channel().notify(Cell::new(1, cell::RELAY));
    for _ in 0..1001 {
        assert_eq!(from.cell().await.unwrap().command(), cell::RELAY);
    }
    write.await.unwrap();
    assert_eq!(from.cell().await.unwrap().command(), cell::PADDING);
}

/// A link is padded after its last circuit, but not kept open by that.
#[tokio::test(start_paused = true)]
async fn padded_link_closes() {
    let (_net, share, mut relay) = padded(&fixed(1)).await;
    share.link().channel().start_padding();
    let link = share.link().channel.clone();
    drop(share);
    want_padding(&mut relay, Instant::now()).await;
    sleep(IDLE - WAIT - SECOND).await;
    assert!(!link.done.is_cancelled(), "unused link was closed too early");
    sleep(IDLE / 2 + 2 * SECOND).await;
    assert!(link.done.is_cancelled(), "unused link was not closed");
}

/// PADDING from this end does not hide that the relay has gone silent, whether an answer is due
/// or not.
#[tokio::test(start_paused = true)]
async fn padding_is_no_sign_of_life() {
    for due in [true, false] {
        let (_net, share, mut relay) = padded(&params(1000, 1000, 1)).await;
        share.link().channel().start_padding();
        if due {
            share.link().channel().expect_answer();
            sleep(TEST_AFTER + SILENT_AFTER + 2 * MS).await;
        } else {
            sleep(QUIET_AFTER + SILENT_AFTER + 2 * MS).await;
            assert!(!is_silent(&share), "PADDING made an answer due");
            share.link().channel().expect_answer(); // Now the link is known to be dead
        }
        assert!(is_silent(&share), "silent relay was not noticed");
        assert!(relay.arrived().len() >= 8, "want PADDING too");
    }
}

/// A relay which sends PADDING like this end does is hardly ever tested.
#[tokio::test(start_paused = true)]
async fn padding_from_both_ends() {
    let (_net, share, mut relay) = padded(&HashMap::new()).await;
    share.link().channel().start_padding();
    let theirs = Padding::new(5, Default::default());
    theirs.start();
    let (mut tests, mut padding, start) = (0, 0, Instant::now());
    while start.elapsed() < 4 * DAY {
        tokio::select! {
            () = theirs.alarm.wait() => {
                relay.send_padding();
                theirs.sent();
            }
            cell = relay.cells.recv() => {
                let cell = cell.unwrap();
                theirs.received(cell.command());
                match cell.command() {
                    cell::PADDING => padding += 1,
                    cell::CREATE_FAST => {
                        tests += 1;
                        relay.send(Cell::new(cell.circuit(), cell::CREATED_FAST));
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(tests <= 10, "relay was tested {tests} times in 4 days, want about one");
    assert!((7000..8000).contains(&(padding / 4)), "sent {} cells per day", padding / 4);
}
