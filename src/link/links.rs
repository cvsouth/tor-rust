//! Lets the circuits to a relay share one link.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt;
use tokio::sync::watch;
use tokio::time::Instant;

use super::padding::Params;
use super::{Channel, Dial, Io, Link, Options, Relay, dial_tcp};
use crate::error::{Error, Result};
use crate::internal::BoxFuture;
use crate::internal::alarm::Alarm;

/// How long a link stays open without circuits, plus up to half of that at random. The limits
/// are those of C Tor for clients.
const IDLE_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// How old a link may be to be given new circuits.
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// How long a relay can go on counting a connection that has died without a word to it. It
/// sends something at least every 5 minutes (`KeepalivePeriod` of C Tor). From then on it takes
/// Linux 15.4 minutes to give up, or up to 2 more, as that is the time between its last
/// attempts (`tcp_retries2`).
const LOST_TIME: Duration = Duration::from_secs(23 * 60);

/// Lets the circuits to a relay share one link, as tor-spec asks for in "Channels". A link is
/// closed some minutes after its last circuit has ended.
///
/// Its clones are the same.
#[derive(Clone)]
pub struct Links {
    dial: Arc<Dial>,
    on_silent: Arc<OnSilent>,
    state: Arc<Mutex<State>>,
    padding: Arc<Mutex<Params>>,
}

type OnSilent = dyn Fn(&Relay, Instant) + Send + Sync;

#[derive(Default)]
struct State {
    /// The links that take new circuits.
    open: HashMap<Relay, Key>,
    /// These, and the others that still have circuits.
    links: HashMap<Key, Entry>,
    next_key: Key,
    /// See [`Links::may_be_second`].
    counted: Vec<Counted>,
}

type Key = u64;

/// A link and its use by circuits.
struct Entry {
    relay: Relay,
    /// The link or the error, when the handshake is over.
    link: watch::Receiver<Option<Result<Arc<Link>>>>,
    opened: Instant,
    /// How many circuits have a share.
    shares: usize,
    /// How many circuits were created on the link.
    created: usize,
    /// When it is closed because it has no circuits.
    idle_until: Option<Instant>,
    idle: Arc<Alarm>,
}

/// A connection that its relay may count.
struct Counted {
    relay: Relay,
    is: Connection,
}

enum Connection {
    Open(Key),
    Lost(Instant),
}

impl Links {
    /// Returns an empty set of links.
    pub fn new() -> Links {
        Links {
            dial: Arc::new(dial_tcp),
            on_silent: Arc::new(|_, _| {}),
            state: Arc::default(),
            padding: Arc::default(),
        }
    }

    /// Has `dial` open the connections to relays, for example through a proxy. Without it, they
    /// are direct. It has to give up after some time, as nothing else limits that.
    pub fn with_dial<F, S>(self, dial: impl Fn(SocketAddr) -> F + Send + Sync + 'static) -> Links
    where
        F: Future<Output = io::Result<S>> + Send + 'static,
        S: Io + 'static,
    {
        let dial = Arc::new(move |addr| -> BoxFuture<io::Result<Box<dyn Io>>> {
            let connection = dial(addr);
            Box::pin(async { Ok(Box::new(connection.await?) as Box<dyn Io>) })
        });
        Links { dial, ..self }
    }

    /// Has `report` called when a link goes silent that was opened at the given time: nothing has
    /// arrived for some time although something should have. Its circuits are told after that.
    pub fn on_silent(self, report: impl Fn(&Relay, Instant) + Send + Sync + 'static) -> Links {
        Links { on_silent: Arc::new(report), ..self }
    }

    /// Gives the links the network parameters of the current consensus. They are for the padding
    /// that links send while they are idle. The defaults apply until then.
    pub fn set_params(&self, consensus: &HashMap<String, i64>) {
        *self.padding.lock().unwrap() = Params::new(consensus);
    }

    /// Returns a share in the link to the relay, for one circuit. It opens a link if there is
    /// none. Calls at the same time wait for the same handshake, and all get its error if it
    /// fails.
    pub async fn get(&self, relay: &Relay) -> Result<Share> {
        let (claim, mut link) = self.claim(relay);
        let link = match link.wait_for(Option::is_some).await {
            Ok(link) => link.clone().expect("it has waited for that")?,
            Err(_) => return Err(Error::msg("the handshake was broken off")),
        };
        Ok(Share(Arc::new(Inner { link, claim: Some(claim) })))
    }

    /// Takes a share in a link that may still have to be opened, and has that done.
    fn claim(&self, relay: &Relay) -> (Claim, watch::Receiver<Option<Result<Arc<Link>>>>) {
        let mut state = self.state.lock().unwrap();
        if let Some(&key) = state.open.get(relay)
            && state.links[&key].is_expired()
        {
            state.retire(key);
        }
        let key = match state.open.get(relay) {
            Some(&key) => key,
            None => {
                let (result, link) = watch::channel(None);
                let key = state.add(relay, link);
                tokio::spawn(self.clone().connect(relay.clone(), key, result));
                key
            }
        };
        let entry = state.links.get_mut(&key).expect("open links are in links");
        entry.shares += 1;
        entry.idle_until = None;
        entry.idle.clear();
        let reused = entry.link.borrow().is_some();
        let claim = Claim { state: self.state.clone(), key, reused, created: entry.created };
        (claim, entry.link.clone())
    }

    /// Opens a link, and looks after it from then on. It is a task of its own, so that it goes on
    /// when the first circuit that wants the link does not need it any more.
    async fn connect(self, relay: Relay, key: Key, result: watch::Sender<Option<Result<Arc<Link>>>>) {
        let on_silent = {
            let (state, report, relay) = (self.state.clone(), self.on_silent.clone(), relay.clone());
            Box::new(move || {
                let mut state = state.lock().unwrap();
                state.retire(key);
                let opened = state.links.get(&key).map_or_else(Instant::now, |entry| entry.opened);
                drop(state);
                report(&relay, opened);
            })
        };
        let options = Options { watch: Some(on_silent), padding: self.padding.clone() };
        match Link::open(&relay, &*self.dial, options).await {
            Ok(link) => {
                let shared = link.channel.clone();
                let idle = self.state.lock().unwrap().opened(key, link, result);
                self.look_after(relay, key, &shared, &idle).await;
            }
            Err(err) => {
                self.state.lock().unwrap().remove(key);
                result.send_replace(Some(Err(err)));
            }
        }
    }

    /// Closes a link that has had no circuits for some time, and notes when a link has ended.
    async fn look_after(&self, relay: Relay, key: Key, link: &Channel, idle: &Alarm) {
        loop {
            tokio::select! {
                () = link.done.cancelled() => break,
                () = idle.wait() => {
                    let mut state = self.state.lock().unwrap();
                    let idle = state.links.get(&key).and_then(|entry| entry.idle_until);
                    if idle.is_some_and(|until| until <= Instant::now()) {
                        state.retire(key);
                    }
                }
            }
        }
        let mut state = self.state.lock().unwrap();
        state.retire(key);
        state.counted.retain(|counted| match counted.is {
            Connection::Open(other) => other != key,
            Connection::Lost(at) => at.elapsed() < LOST_TIME,
        });
        if link.lost.load(Ordering::Relaxed) {
            state.counted.push(Counted { relay, is: Connection::Lost(Instant::now()) });
        }
    }

    /// Reports whether a relay may count another connection from this client next to the link
    /// that new circuits use. That can be an older link that still has circuits, or one that was
    /// lost less than 23 minutes ago, so that the relay was not told of its end. Relays limit how
    /// many circuits such a client can create (the `DoSCircuitCreation` parameters of the
    /// consensus).
    pub fn may_be_second(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.counted.iter().any(|counted| {
            let open = match counted.is {
                Connection::Lost(at) if at.elapsed() >= LOST_TIME => return false,
                Connection::Lost(_) => None,
                Connection::Open(key) => Some(key),
            };
            match state.open.get(&counted.relay) {
                Some(current) => Some(*current) != open,
                None => state.open.is_empty(), // The next one is likely to the same relay
            }
        })
    }
}

impl Default for Links {
    fn default() -> Links {
        Links::new()
    }
}

impl std::fmt::Debug for Links {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Links({} open)", self.state.lock().unwrap().open.len())
    }
}

impl Entry {
    /// Reports whether the link is dead or too old for new circuits.
    fn is_expired(&self) -> bool {
        match &*self.link.borrow() {
            Some(Ok(link)) => link.is_closed() || self.opened.elapsed() >= MAX_AGE,
            _ => false, // Still being opened
        }
    }

    /// Has the link closed after some time, unless it gets a circuit before.
    fn start_idle(&mut self) {
        let until = Instant::now() + IDLE_TIMEOUT + rand::rng().random_range(Duration::ZERO..IDLE_TIMEOUT / 2);
        self.idle_until = Some(until);
        self.idle.set(until);
    }
}

impl State {
    fn add(&mut self, relay: &Relay, link: watch::Receiver<Option<Result<Arc<Link>>>>) -> Key {
        let key = self.next_key;
        self.next_key += 1;
        self.open.insert(relay.clone(), key);
        let entry = Entry {
            relay: relay.clone(),
            link,
            opened: Instant::now(),
            shares: 0,
            created: 0,
            idle_until: None,
            idle: Arc::default(),
        };
        self.links.insert(key, entry);
        key
    }

    /// Notes that the handshake was successful, and tells those who wait for the link.
    fn opened(&mut self, key: Key, link: Link, result: watch::Sender<Option<Result<Arc<Link>>>>) -> Arc<Alarm> {
        let entry = self.links.get_mut(&key).expect("it stays until the handshake is over");
        entry.opened = Instant::now();
        result.send_replace(Some(Ok(Arc::new(link))));
        if entry.shares == 0 {
            entry.start_idle(); // Nobody has waited for it
        }
        self.counted.push(Counted { relay: entry.relay.clone(), is: Connection::Open(key) });
        entry.idle.clone()
    }

    /// Stops new circuits from using the link. The circuits that it has go on, and it is closed
    /// when they have ended.
    fn retire(&mut self, key: Key) {
        if let Some(entry) = self.links.get(&key)
            && self.open.get(&entry.relay) == Some(&key)
        {
            self.open.remove(&entry.relay);
            if entry.shares == 0 {
                self.links.remove(&key); // This drops the link, which closes it
            }
        }
    }

    fn remove(&mut self, key: Key) {
        self.retire(key);
        self.links.remove(&key);
    }

    /// Gives a share up.
    fn release(&mut self, key: Key) {
        let Some(entry) = self.links.get_mut(&key) else { return };
        entry.shares -= 1;
        if entry.shares > 0 {
            return;
        }
        if self.open.get(&entry.relay) != Some(&key) {
            self.links.remove(&key);
        } else if entry.link.borrow().is_some() {
            entry.start_idle();
        }
    }
}

/// The part that one circuit has in a link. It is given up when all clones are dropped. The
/// circuit must not close the link, as others may use it.
#[derive(Clone)]
pub struct Share(Arc<Inner>);

struct Inner {
    link: Arc<Link>,
    /// `None` if the link does not belong to [`Links`].
    claim: Option<Claim>,
}

struct Claim {
    state: Arc<Mutex<State>>,
    key: Key,
    reused: bool,
    /// [`Entry::created`] when the circuit began.
    created: usize,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.state.lock().unwrap().release(self.key);
    }
}

impl Share {
    /// The link.
    pub fn link(&self) -> &Link {
        &self.0.link
    }

    /// Whether the link was open before. Such a link can have died unnoticed, for example while
    /// the computer was suspended.
    pub fn is_reused(&self) -> bool {
        self.0.claim.as_ref().is_some_and(|claim| claim.reused)
    }

    /// Reports that the relay created the circuit.
    pub fn created(&self) {
        if let Some(claim) = &self.0.claim
            && let Some(entry) = claim.state.lock().unwrap().links.get_mut(&claim.key)
        {
            entry.created += 1;
        }
    }

    /// Reports that the relay did not create the circuit. Unless it has created another one in
    /// the meantime, no more circuits are put on the link. The result is whether this says
    /// something about the relay itself: only a new link does, because one that was open before
    /// may have died.
    pub fn create_failed(&self) -> bool {
        let Some(claim) = &self.0.claim else { return true };
        let mut state = claim.state.lock().unwrap();
        // Not times: they can be equal, as some clocks tick coarsely.
        if state.links.get(&claim.key).is_some_and(|entry| entry.created != claim.created) {
            return false;
        }
        state.retire(claim.key);
        !claim.reused
    }
}

/// A link that only serves the circuits that have the share. It closes with the last of them.
impl From<Link> for Share {
    fn from(link: Link) -> Share {
        Share(Arc::new(Inner { link: Arc::new(link), claim: None }))
    }
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Share({:?})", self.link())
    }
}
