//! A client that connects to guards or bridges, for tests.

use std::fmt;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use tempfile::TempDir;
use tokio::time::sleep;
use tracing::field::Field;
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, set_default};
use tracing::{Dispatch, Event, Metadata, Subscriber};

use super::*;
use crate::directory::testing::{consensus, relay};
use crate::internal::clock::fake;

pub(super) const SECOND: Duration = Duration::from_secs(1);
pub(super) const MINUTE: Duration = Duration::from_secs(60);
pub(super) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(super) const DAY: Duration = Duration::from_secs(24 * 60 * 60);

type Condition<T> = Box<dyn Fn(&Client, T) -> bool>;

/// A client that makes circuits. It names each guard by its place in the first sample. Those that
/// it adds later have the places after that.
pub(super) struct Client {
    pub(super) guards: Guards,
    pub(super) consensus: Consensus,
    /// The bridges that it uses instead, if there are any.
    pub(super) bridges: Vec<SocketAddr>,
    dir: Option<TempDir>,
    over_ipv6: Arc<AtomicBool>,
    order: Vec<[u8; 20]>,
    /// Whether a connection to this guard succeeds.
    pub(super) works: Condition<usize>,
    /// How long it takes to fail.
    pub(super) timeout: Duration,
    /// Whether a link to this guard delivers nothing when it has this age.
    pub(super) stalls: Condition<(usize, Duration)>,
    /// When the links that are open were opened.
    links: HashMap<usize, Instant>,
    /// The guards that it has connected to, with one entry each time.
    pub(super) tried: Vec<usize>,
    /// Those that it has used for a circuit.
    pub(super) used: Vec<usize>,
    attempts: u32,
    _clock: fake::Reset,
}

impl Client {
    /// Returns a client that keeps its guards in memory, with that many in the consensus.
    pub(super) fn new(guards: u16) -> Client {
        Client::create(guards, Vec::new(), None)
    }

    /// Returns one that keeps them in a file.
    pub(super) fn with_dir(guards: u16) -> Client {
        Client::create(guards, Vec::new(), Some(tempfile::tempdir().unwrap()))
    }

    /// Returns one that uses that many bridges, with a file. The consensus lists guards too.
    pub(super) fn with_bridges(bridges: u16) -> Client {
        let client = Client::create(30, bridge_addrs(bridges), Some(tempfile::tempdir().unwrap()));
        Client { timeout: 10 * SECOND, ..client }
    }

    fn create(guards: u16, bridges: Vec<SocketAddr>, dir: Option<TempDir>) -> Client {
        let clock = fake::set("2026-06-10T12:00:00Z".parse().unwrap());
        let mut client = Client {
            guards: Guards::new(None),
            consensus: consensus((1..=guards).map(|number| relay(number, "Guard")).collect()),
            bridges,
            dir,
            over_ipv6: Arc::default(),
            order: Vec::new(),
            works: Box::new(|_, _| true),
            timeout: Duration::ZERO,
            stalls: Box::new(|_, _| false),
            links: HashMap::new(),
            tried: Vec::new(),
            used: Vec::new(),
            attempts: 0,
            _clock: clock,
        };
        client.restart();
        client.select();
        client.order = client.guards.state.lock().unwrap().sample.iter().map(|guard| guard.identity).collect();
        client
    }

    pub(super) fn file(&self, name: &str) -> PathBuf {
        self.dir.as_ref().unwrap().path().join(name)
    }

    /// Has the client read its guards from the file again, or its bridges.
    pub(super) fn restart(&mut self) {
        let dir = self.dir.as_ref().map(|dir| dir.path().to_owned());
        let over_ipv6 = self.over_ipv6.clone();
        let guards = match &self.bridges[..] {
            [] => Guards::new(dir),
            bridges => Guards::with_bridges(dir, bridges),
        };
        self.guards = guards.with_ipv6(move || over_ipv6.load(Ordering::Relaxed));
        self.tried.clear();
    }

    /// Gives the relays IPv6 addresses, except for some guards.
    pub(super) fn give_ipv6(&mut self, without: &[usize]) {
        for relay in &mut self.consensus.relays {
            let guard = self.order.iter().position(|id| *id == relay.rsa_id);
            relay.ipv6 = match guard {
                Some(guard) if without.contains(&guard) => None,
                _ => Some(ipv6(guard.map_or(relay.ipv4.ip().octets()[1].into(), |guard| guard as u16))),
            };
        }
    }

    /// Moves the client to a network with only IPv6, or to one with IPv4.
    pub(super) fn set_over_ipv6(&self, over_ipv6: bool) {
        self.over_ipv6.store(over_ipv6, Ordering::Relaxed);
    }

    /// Selects a guard with a consensus that is valid now.
    pub(super) fn select(&mut self) -> Option<FirstHop> {
        let now = clock::now();
        (self.consensus.valid_after, self.consensus.valid_until) = (now, now + SignedDuration::from_hours(3));
        self.guards.select(&self.consensus).ok()
    }

    /// Makes a circuit. It returns the guard if the client uses the circuit, or else the guard that
    /// it has tried, if there was one to try.
    pub(super) async fn connect(&mut self) -> Result<usize, Option<usize>> {
        self.attempts += 1;
        assert!(self.attempts < 20_000, "the test waits for something that does not happen");
        let mut hop = self.select().ok_or(None)?;
        let guard = if self.bridges.is_empty() {
            assert_eq!(hop.addr.is_ipv6(), self.over_ipv6.load(Ordering::Relaxed));
            self.place(hop.relay.rsa_id)
        } else {
            assert!(self.bridges.contains(&hop.addr), "not a bridge");
            hop.relay.rsa_id = [1; 20]; // The client learns this from the descriptor
            self.place(bridges::id(hop.addr))
        };
        self.tried.push(guard);
        let began = Instant::now();
        if !(self.works)(self, guard) {
            sleep(self.timeout).await;
            self.guards.failed(&hop, began);
            return Err(Some(guard));
        }
        let opened = *self.links.entry(guard).or_insert(began);
        while (self.stalls)(self, (guard, opened.elapsed())) {
            // This is how long links wait for an answer.
            if began.elapsed() >= 10 * SECOND {
                self.links.remove(&guard);
                self.silent(guard, opened);
                return Err(Some(guard));
            }
            sleep(SECOND).await;
        }
        if !self.guards.succeeded(&hop) {
            return Err(Some(guard));
        }
        self.used.push(guard);
        Ok(guard)
    }

    /// Makes a circuit over a bridge and extends it to a new relay. Dead ends take a second to fail
    /// at that.
    pub(super) async fn extend(&mut self, dead_ends: &[usize]) -> Result<usize, Option<usize>> {
        let bridge = self.connect().await?;
        let (hop, began) = (self.hop(bridge), Instant::now());
        self.guards.extending(&hop);
        if dead_ends.contains(&bridge) {
            sleep(SECOND).await;
            self.guards.cannot_extend(&hop, &rand::random(), began);
            return Err(Some(bridge));
        }
        self.guards.extended(&hop);
        sleep(SECOND / 1000).await;
        Ok(bridge)
    }

    /// Returns the bridges that the client may try now, in this order.
    pub(super) fn due(&mut self) -> Vec<usize> {
        let due = self.guards.due_bridges();
        due.into_iter().map(|hop| self.place(bridges::id(hop.addr))).collect()
    }

    /// Tries until a circuit can be used or the time is up. It tries twice a second, or less often
    /// to limit the number of attempts.
    pub(super) async fn keep_connecting(&mut self, limit: Duration) -> Option<usize> {
        let (start, pause) = (Instant::now(), (limit / 400).max(SECOND / 2));
        while start.elapsed() < limit {
            if let Ok(guard) = self.connect().await {
                return Some(guard);
            }
            sleep(pause).await;
        }
        None
    }

    /// Makes circuits for some time, with a pause after each.
    pub(super) async fn run(&mut self, time: Duration, pause: Duration) {
        let start = Instant::now();
        while start.elapsed() < time {
            let _ = self.connect().await;
            sleep(pause).await;
        }
    }

    /// Makes circuits until one ends like this, and returns how long that takes.
    pub(super) async fn wait_for(&mut self, end: Result<usize, Option<usize>>) -> Duration {
        let start = Instant::now();
        while self.connect().await != end {
            sleep(SECOND).await;
        }
        start.elapsed()
    }

    /// Has the first guard fail for some time while the second one works. When it works again, the
    /// client is not to try it for at least ten minutes.
    pub(super) async fn fail_for_long(&mut self, time: Duration) {
        self.works = Box::new(|_, guard| guard != 0);
        self.run(time, 5 * MINUTE).await;
        while self.connect().await != Err(Some(0)) || self.failure(0).unwrap().delay < 10 * MINUTE {
            sleep(MINUTE).await;
        }
        self.works = Box::new(|_, _| true);
        assert_eq!(self.connect().await, Ok(1));
    }

    /// Reports that a link to the guard has gone silent.
    pub(super) fn silent(&self, guard: usize, opened: Instant) {
        self.guards.silent(&self.link(guard), opened);
    }

    /// Returns what the link to a guard is for.
    pub(super) fn link(&self, guard: usize) -> link::Relay {
        let FirstHop { relay, addr } = self.hop(guard);
        let rsa_id = Some(relay.rsa_id);
        link::Relay { addr, rsa_id, ed25519_id: None, any_identity: false, handshake_timeout: None }
    }

    fn place(&mut self, identity: [u8; 20]) -> usize {
        let place = self.order.iter().position(|id| *id == identity);
        place.unwrap_or_else(|| {
            self.order.push(identity);
            self.order.len() - 1
        })
    }

    /// Returns the guards in the sample, in the order of preference.
    pub(super) fn sample(&mut self) -> Vec<usize> {
        let sample: Vec<_> = self.guards.state.lock().unwrap().sample.iter().map(|guard| guard.identity).collect();
        sample.into_iter().map(|identity| self.place(identity)).collect()
    }

    /// Returns the guards that the client has connected to, in the order of the first time.
    pub(super) fn contacted(&self) -> Vec<usize> {
        let mut contacted = Vec::new();
        for guard in &self.tried {
            if !contacted.contains(guard) {
                contacted.push(*guard);
            }
        }
        contacted
    }

    /// Returns what the consensus says about a guard.
    pub(super) fn relay(&mut self, guard: usize) -> &mut Relay {
        let id = self.order[guard];
        self.consensus.relays.iter_mut().find(|relay| relay.rsa_id == id).unwrap()
    }

    /// Returns the first hop that is this guard or this bridge.
    pub(super) fn hop(&self, guard: usize) -> FirstHop {
        let relay = self.with(guard, |guard| guard.relay.clone()).unwrap();
        FirstHop { addr: self.guards.state.lock().unwrap().source.addr(&relay).unwrap(), relay }
    }

    /// Returns what the client knows about the last failure of a guard.
    pub(super) fn failure(&self, guard: usize) -> Option<Failure> {
        self.with(guard, |guard| guard.failure())
    }

    pub(super) fn with<T>(&self, guard: usize, f: impl FnOnce(&mut Guard) -> T) -> T {
        let mut state = self.guards.state.lock().unwrap();
        f(state.sample.iter_mut().find(|other| other.identity == self.order[guard]).unwrap())
    }
}

/// Returns the addresses of that many bridges. Every other one is for IPv6.
pub(super) fn bridge_addrs(bridges: u16) -> Vec<SocketAddr> {
    let ipv4 = |number: u16| SocketAddr::from(([192, 0, 2, number as u8], 443));
    (0..bridges).map(|number| if number % 2 == 0 { ipv4(number) } else { ipv6(number).into() }).collect()
}

/// Returns an address in an IPv6 network of its own.
pub(super) fn ipv6(number: u16) -> SocketAddrV6 {
    SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, number, 0, 0, 0, 0, 1), 443, 0, 0)
}

/// Keeps what is logged in this thread, for as long as it exists.
pub(super) struct Log {
    messages: Arc<Mutex<Vec<String>>>,
    _set: DefaultGuard,
}

struct Messages {
    level: LevelFilter,
    messages: Arc<Mutex<Vec<String>>>,
}

/// While there is only one subscriber, the first thread that logs a message decides for all threads
/// whether anyone wants it. That can be a thread that has no subscriber. So there is always this
/// other one, which wants nothing.
static OTHER: LazyLock<Dispatch> =
    LazyLock::new(|| Dispatch::new(Messages { level: LevelFilter::OFF, messages: Arc::default() }));

impl Log {
    pub(super) fn new() -> Log {
        LazyLock::force(&OTHER);
        let messages = Arc::default();
        let _set = set_default(Messages { level: LevelFilter::INFO, messages: Arc::clone(&messages) });
        Log { messages, _set }
    }

    /// Returns how many messages contain this text.
    pub(super) fn count(&self, text: &str) -> usize {
        self.messages.lock().unwrap().iter().filter(|message| message.contains(text)).count()
    }
}

impl Subscriber for Messages {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.level
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.level)
    }

    fn event(&self, event: &Event<'_>) {
        let mut messages = self.messages.lock().unwrap();
        event.record(&mut |field: &Field, value: &dyn fmt::Debug| {
            if field.name() == "message" {
                messages.push(format!("{value:?}"));
            }
        });
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
