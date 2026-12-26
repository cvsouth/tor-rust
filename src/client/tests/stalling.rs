//! Guards that stop answering, and connections on which nothing arrives for some time.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use super::super::builder::REUSED_LINK_TIMEOUT;
use super::super::refresh::testing::{HOUR, MINUTE};
use super::*;
use crate::circpool::{ASSIGN_TIMEOUT, Pool, Request};
use crate::circuit::relay;
use crate::link::testing::Line;

const GUARDS: usize = 5;

/// A client and its guards.
struct Stalling {
    network: Arc<Network>,
    client: Arc<Builder>,
    state: Arc<Mutex<State>>,
}

struct State {
    /// Whether the link to a guard gets no answers at that age.
    stalls: Box<dyn Fn(usize, Duration) -> bool + Send>,
    /// Until then, nothing that the client sends gets anywhere.
    late: Instant,
    /// When the client began to use each link.
    opened: HashMap<usize, Instant>,
    /// How many there were to each guard.
    connections: [usize; GUARDS],
    /// The guard of the last stream.
    used: usize,
}

impl Stalling {
    fn new() -> Stalling {
        let flags = [&["Guard"; GUARDS][..], &[""; 6], &["Exit"; 2]].concat();
        let network = Arc::new(Network::new(&flags));
        *network.line.lock().unwrap() = Line { delay: Duration::from_millis(25), ..Line::default() };
        let mut consensus = network.consensus();
        consensus.valid_until += 365 * 24 * HOUR;
        let client = network.client(None);
        client.set_consensus(consensus);
        let state = State {
            stalls: Box::new(|_, _| false),
            late: Instant::now(),
            opened: HashMap::new(),
            connections: [0; GUARDS],
            used: GUARDS,
        };
        let state = Arc::new(Mutex::new(state));
        let script = state.clone();
        network.script(move |act| script.lock().unwrap().react(act));
        Stalling { network, client, state }
    }

    fn stall(&self, stalls: impl Fn(usize, Duration) -> bool + Send + 'static) {
        self.state.lock().unwrap().stalls = Box::new(stalls);
    }

    /// Has nothing that the client sends get anywhere for some time. Then all of it does.
    fn pause(&self, time: Duration) {
        self.state.lock().unwrap().late = Instant::now() + time;
    }

    fn connections(&self) -> [usize; GUARDS] {
        self.state.lock().unwrap().connections
    }

    /// Returns to how many guards the client has connected.
    fn contacted(&self) -> usize {
        self.connections().iter().filter(|connections| **connections > 0).count()
    }

    /// Builds a circuit and opens a stream on it. Returns which guard it is on.
    async fn request(&self) -> Option<usize> {
        let circuit = build(&self.client).await.ok()?;
        Stream::begin(&circuit, "example.com:80", 10 * SECOND).await.ok()?;
        self.network.take(); // They would take much memory
        Some(self.state.lock().unwrap().used)
    }

    /// Opens a page as somebody who has not opened any before. Returns the guard, and how long it took.
    async fn page(&self, pool: &Pool) -> (usize, Duration) {
        let start = Instant::now();
        let isolation = Some(rand::random::<u64>().to_string());
        let mut request = Request { host: "example.com".to_string(), port: Some(80), isolation, avoid: Vec::new() };
        loop {
            let circuit = pool.assign(&request, ASSIGN_TIMEOUT).await.unwrap();
            if Stream::begin(&circuit, "example.com:80", 10 * SECOND).await.is_ok() {
                self.network.take();
                return (self.state.lock().unwrap().used, start.elapsed());
            }
            request.avoid.push(circuit);
        }
    }
}

impl State {
    fn react(&mut self, act: &super::super::testing::Act) -> Reaction {
        let late = self.late.saturating_duration_since(act.at);
        match act.what {
            What::Connect(_) => {
                self.connections[act.entry()] += 1;
                return if late.is_zero() { Reaction::Answer } else { Reaction::After(late) };
            }
            What::Message(relay::BEGIN, _) => self.used = act.entry(),
            _ => {}
        }
        let opened = *self.opened.entry(act.link).or_insert(act.at);
        match (self.stalls)(act.entry(), act.at - opened) {
            true => Reaction::Ignore,
            false if late.is_zero() => Reaction::Answer,
            false => Reaction::After(late),
        }
    }
}

/// A guard accepts connections and creates circuits, but then goes silent, on every new link. The client
/// turns to another guard, and does not lose much time when it tries the first one again.
#[tokio::test(start_paused = true)]
async fn guard_is_left() {
    for works in [Duration::from_millis(60), 5 * SECOND] {
        let test = Stalling::new();
        let first = test.request().await.unwrap();
        tokio::time::sleep(HOUR).await;
        test.stall(move |guard, age| guard == first && age >= works);
        let start = Instant::now();
        while test.request().await.is_none_or(|guard| guard == first) {
            assert!(start.elapsed() < 40 * SECOND, "{works:?}: the client still uses the guard");
            tokio::time::sleep(SECOND).await;
        }

        // Each time that it tries the guard again, one link is enough.
        let before = test.connections()[first];
        let (mut switches, mut last) = (0, None);
        let start = Instant::now();
        while start.elapsed() < 5 * MINUTE {
            let guard = test.request().await;
            assert!(guard.is_some(), "{works:?}: a request failed after {:?}", start.elapsed());
            switches += usize::from(guard != last && last == Some(first));
            last = guard;
            tokio::time::sleep(SECOND).await;
        }
        let connections = test.connections()[first] - before;
        assert!(connections <= 10, "{works:?}: {connections} connections");
        assert!(works < SECOND || connections <= switches + 1, "{connections} connections, {switches} switches");
        assert_eq!(test.contacted(), 2, "{works:?}");
    }
}

/// The guard has been blamed for a silent link by the time that a circuit on it fails, so that the next one
/// can get another guard.
#[tokio::test(start_paused = true)]
async fn silence_is_noticed_in_time() {
    let test = Stalling::new();
    let circuit = build(&test.client).await.unwrap();
    test.stall(|_, _| true);
    let start = Instant::now();
    let stream = Stream::begin(&circuit, "example.com:80", MINUTE);
    tokio::select! {
        biased;
        () = circuit.silent().unwrap().cancelled() => {}
        _ = stream => panic!("the stream has ended first"),
    }
    assert!(start.elapsed() < REUSED_LINK_TIMEOUT, "after {:?}", start.elapsed());
}

/// The client stays with its first guard if its own connection stalls for a moment, and soon returns to it
/// after an outage.
#[tokio::test(start_paused = true)]
async fn own_connection_stalls() {
    let test = Stalling::new();
    let first = test.request().await;
    for _ in 0..5 {
        test.pause(12 * SECOND);
        let guard = test.request().await;
        assert!(guard == first && test.contacted() == 1, "{guard:?}, not {first:?}: {:?}", test.connections());
        for _ in 0..5 {
            tokio::time::sleep(MINUTE).await;
            test.request().await;
        }
    }

    let start = Instant::now();
    test.pause(3 * MINUTE);
    let mut used = HashSet::new();
    while start.elapsed() < 4 * MINUTE {
        used.extend(test.request().await);
        tokio::time::sleep(SECOND).await;
    }
    assert_eq!(test.request().await, first, "a minute after the outage");
    assert!(used.len() <= 3, "{used:?}");
}

/// The guard goes silent soon after each new link was opened, and somebody opens a page every few minutes.
/// The client finds out between the pages that its link is dead, so that none has to wait for that.
#[tokio::test(start_paused = true)]
async fn pages_on_stalling_guard() {
    let test = Stalling::new();
    let pool = Pool::new(pool_builder(&test.client));
    test.page(&pool).await;
    test.stall(|_, age| age >= 3 * SECOND);
    for number in 0..30 {
        tokio::time::sleep(3 * MINUTE + 7 * SECOND).await;
        let (_, took) = test.page(&pool).await;
        assert!(took <= 2 * SECOND, "page {number} took {took:?}");
    }
}

/// The client pads the link to its guard, as the consensus says, once it has made a circuit there that goes
/// on to other relays.
#[tokio::test(start_paused = true)]
async fn idle_client_sends_padding() {
    let test = Stalling::new();
    let mut consensus = Consensus::clone(&test.client.consensus());
    consensus.params.extend(["nf_ito_low", "nf_ito_high"].map(|name| (name.to_string(), 20000)));
    test.client.set_consensus(consensus);
    let padding = || test.network.padding.swap(0, Ordering::Relaxed);

    let guard = test.client.select_first_hop(&test.client.consensus()).await.unwrap();
    let first = test.client.create(&guard).await.unwrap();
    tokio::time::sleep(MINUTE).await;
    assert_eq!(padding(), 0, "before a circuit was extended");
    drop(first);

    let pool = Pool::new(pool_builder(&test.client));
    test.page(&pool).await;
    padding();
    tokio::time::sleep(20 * MINUTE).await;
    let sent = padding();
    assert!((50..=60).contains(&sent), "{sent} cells in 20 minutes, not about one every 20 seconds");
}

/// A client that nobody uses does nothing about an outage, and goes on with the same link.
#[tokio::test(start_paused = true)]
async fn idle_client_in_outage() {
    let test = Stalling::new();
    let pool = Pool::new(pool_builder(&test.client));
    let (first, _) = test.page(&pool).await;
    test.pause(5 * MINUTE);
    tokio::time::sleep(6 * MINUTE).await;
    let (guard, took) = test.page(&pool).await;
    assert!(guard == first && took <= 2 * SECOND, "a page took {took:?} on guard {guard}, not {first}");
    assert_eq!((test.contacted(), test.connections()[first]), (1, 1));
}
