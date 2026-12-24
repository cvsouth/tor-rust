//! Which circuits are in use, by whom, and which are wanted.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::watch;
use tokio::task::Id;
use tokio::time::Instant;

use super::stock::{Exit, Stock};
use super::{Allows, NoExit, Outcome, Request};
use crate::circuit::Circuit;
use crate::error::{Error, Result, bail};
use crate::internal::clock;

/// For how long after its first use a circuit gets new streams (`MaxCircuitDirtiness` of C Tor).
const MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// How long a circuit without streams is kept before it is closed. The stream it was assigned
/// for may not be open yet. And data that was sent just before the last stream ended may still be
/// on its way: relays drop what they have queued for a circuit when it is destroyed.
const IDLE_GRACE: Duration = Duration::from_secs(60);
/// How much of that is left to a circuit if there are too many and another one is needed.
const MIN_IDLE_GRACE: Duration = Duration::from_secs(5);

/// A budget allows this many circuits at once, and one per interval after that.
const BURST: u32 = 8;
const INTERVAL: Duration = Duration::from_secs(30);
/// How many circuits an isolated session can have before it needs a budget for more: as many as
/// a stream is tried on.
const FREE_CIRCUITS: usize = 3;

/// For how many hosts an exit may fail to resolve the name before it is taken to be unable to
/// resolve any.
const MAX_UNRESOLVED: usize = 3;

/// How long an exit may leave streams to a destination without an answer before they go on
/// another circuit. C Tor waits as long.
const MAX_SILENCE: Duration = Duration::from_secs(10);
/// A stream that was given up sooner than this says nothing about the exit. Most answers take a
/// second or less. A web page can open connections to any host and cancel them, and would have
/// its streams go on another circuit.
const MIN_SILENCE: Duration = Duration::from_secs(3);
/// For how many hosts an exit may do so, if it answers for no others, before it is taken to be
/// dead.
const MAX_UNANSWERED: usize = 3;
/// After how many exits without an answer it is taken to be the destination that is dead.
const MAX_MOVES: usize = 3;

/// Returns the port if it is not one of the web's, which all circuits that are kept ready allow.
pub(super) fn unusual(port: Option<u16>) -> Option<u16> {
    port.filter(|port| ![80, 443].contains(port))
}

/// Identifies the streams that go on the same circuit, or on the same few if no exit takes them
/// all.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    /// Those that ask for the same isolation.
    Session(String),
    /// Those to the same host, without isolation.
    Host(String),
}

impl From<&Request> for Key {
    fn from(request: &Request) -> Key {
        match &request.isolation {
            Some(token) => Key::Session(token.clone()),
            None => Key::Host(request.host.clone()),
        }
    }
}

/// Why streams with a key go on a circuit. Those before others are preferred.
///
/// A web page may have chosen the exit of a circuit that was added: with a port that hardly any
/// exit but its own allows, or by having one added after the other until there is one with that
/// exit. So such a circuit never takes the place of the regular one when that has expired, and
/// streams for the web never go on one that is there for another port. Otherwise the page could
/// choose the exit for the other streams with the key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    /// It is the regular one, for the web and for whatever else its exit allows.
    Regular,
    /// The regular one did not take a stream for the web.
    OtherExit,
    /// No other one took a stream to an unusual port.
    Port,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Is one of the few for all streams without isolation.
    Shared,
    /// Was added for a stream without isolation that none of those took.
    Added,
    /// The same for an unusual port. Streams for the web do not share it.
    AddedForPort,
    /// Is for the streams of one session.
    Isolated,
    /// Gets no new streams. It is closed some time after its last one.
    Retired,
}

/// A circuit that was given to streams.
struct Used {
    exit: Exit,
    role: Role,
    /// When it was first given to a stream, by the clock for durations and by that for dates. The
    /// first one can stand still while the computer is suspended.
    first_used: (Instant, Timestamp),
    /// When it was last given to a stream. That may not be open yet.
    last_used: Instant,
    /// Whose streams go on it, why and since when.
    keys: HashMap<Key, (Reason, Instant)>,
    /// What its exit has not done, by host and port.
    trouble: HashMap<String, HashMap<Option<u16>, Trouble>>,
    /// The hosts whose names its exit could not resolve, and whether another exit could.
    unresolved: HashMap<String, bool>,
    /// When its exit last answered a stream.
    answered: Option<Instant>,
}

enum Trouble {
    /// The exit does not connect to the destination.
    Refused,
    /// The exit did not answer. The first stream without an answer was begun at that time.
    /// Streams to the destination go on another circuit if `moved` is set.
    Silent { since: Instant, moved: bool },
}

impl Used {
    /// Reports whether the stream can be put on the circuit, as far as its exit is concerned.
    fn takes(&self, request: &Request) -> bool {
        let trouble = self.trouble.get(&request.host).and_then(|ports| ports.get(&request.port));
        !matches!(trouble, Some(Trouble::Refused | Trouble::Silent { moved: true, .. }))
            && !request.avoid.iter().any(|circuit| Arc::ptr_eq(circuit, &self.exit.circuit))
            && self.exit.serves(request.port)
    }

    /// Reports whether the streams that a circuit is wanted for may be put on this one at all.
    fn is_open_to(&self, want: &Want) -> bool {
        match (&want.key, self.role) {
            (Key::Session(_), _) => self.keys.contains_key(&want.key),
            (Key::Host(_), Role::Shared | Role::Added) => true,
            (Key::Host(_), Role::AddedForPort) => want.port.is_some(),
            (Key::Host(_), Role::Isolated | Role::Retired) => false,
        }
    }

    /// Returns the circuit for a stream that is about to be opened.
    fn lend(&mut self) -> Pick {
        self.last_used = Instant::now();
        Pick::Circuit(self.exit.circuit.clone())
    }

    /// Returns for how long there have been no streams on the circuit, or `None` if there are.
    fn idle(&self) -> Option<Duration> {
        let since = self.exit.circuit.unused_since()?;
        Some(since.max(self.last_used).elapsed())
    }

    fn retire(&mut self) {
        self.role = Role::Retired;
        self.keys.clear();
    }

    fn note(&mut self, request: &Request, trouble: Trouble) {
        self.trouble.entry(request.host.clone()).or_default().insert(request.port, trouble);
    }

    /// Returns since when the exit has not answered for the destination, if streams to it go on
    /// another circuit because of that.
    fn moved_since(&self, request: &Request) -> Option<Instant> {
        match self.trouble.get(&request.host)?.get(&request.port)? {
            Trouble::Silent { since, moved: true } => Some(*since),
            _ => None,
        }
    }

    /// Forgets that the exit did not answer for the destination.
    fn forget_silence(&mut self, request: &Request) {
        if let Some(ports) = self.trouble.get_mut(&request.host) {
            ports.retain(|port, trouble| *port != request.port || matches!(trouble, Trouble::Refused));
        }
    }

    /// Reports whether the exit seems to be dead: for some time it has not answered for several
    /// hosts, nor for any other. A single host may be dead itself.
    fn is_silent(&self) -> bool {
        let silent = |trouble: &Trouble| match trouble {
            Trouble::Silent { since, .. } if Some(*since) > self.answered => Some(*since),
            _ => None,
        };
        let hosts: Vec<Instant> =
            self.trouble.values().filter_map(|ports| ports.values().filter_map(silent).min()).collect();
        hosts.len() >= MAX_UNANSWERED && hosts.iter().min().is_some_and(|first| first.elapsed() >= MAX_SILENCE)
    }
}

/// A circuit that calls wait for.
struct Want {
    key: Key,
    port: Option<u16>,
    reason: Reason,
    role: Role,
    /// What it was taken from, `None` if there is no limit.
    budget: Option<Limit>,
    /// The calls hold receivers. They hear of it when this is dropped, and pick again.
    calls: watch::Sender<()>,
}

impl Want {
    fn is_awaited(&self) -> bool {
        self.calls.receiver_count() > 0
    }

    fn wait(&self) -> Pick {
        Pick::Wait(self.calls.subscribe())
    }
}

/// Limits how many circuits are added because no exit at hand takes a stream. Without that, an
/// application that tries one port after the other would have the client build circuits all the
/// time.
#[derive(Clone, Copy)]
enum Limit {
    NewPorts,
    /// This is for streams to a port that exits at hand do allow, but whose destination they
    /// refused or could not find. An application can ask for such destinations without end, which
    /// must not keep others from getting a circuit for their port.
    OtherExits,
}

struct Budgets {
    new_ports: Budget,
    other_exits: Budget,
}

impl Budgets {
    fn of(&mut self, limit: Limit) -> &mut Budget {
        match limit {
            Limit::NewPorts => &mut self.new_ports,
            Limit::OtherExits => &mut self.other_exits,
        }
    }
}

/// See [`BURST`]. The time is when nothing of it will be used up any more.
struct Budget(Instant);

impl Budget {
    /// Reports whether a circuit may be added now, and counts it.
    fn take(&mut self) -> bool {
        let now = Instant::now();
        let full = self.0.max(now) + INTERVAL;
        let allowed = full <= now + BURST * INTERVAL;
        if allowed {
            self.0 = full;
        }
        allowed
    }

    /// Undoes a [`Budget::take`] that no circuit was built for.
    fn give_back(&mut self) {
        self.0 -= INTERVAL;
    }
}

/// When a circuit was last given up because of what its exit has not done, by isolation.
///
/// Whoever runs a server or a DNS zone decides which exits it answers. So a web page could have
/// one circuit after the other given up until there is one with the exit that it wants, which
/// then gets the streams of all others with this isolation. That is why it is only done once in
/// the time after which a circuit is replaced anyway. An exit that is really broken rarely comes
/// right after another one, and streams to what it has failed for go elsewhere.
#[derive(Default)]
struct GivenUp(HashMap<Option<String>, Instant>);

impl GivenUp {
    /// Reports whether a circuit with the isolation of the request may be given up now, and notes
    /// that.
    fn allow(&mut self, request: &Request) -> bool {
        let allowed = !self.0.contains_key(&request.isolation);
        if allowed {
            self.0.insert(request.isolation.clone(), Instant::now());
        }
        allowed
    }
}

/// What a call has to do to get a circuit.
pub(super) enum Pick {
    Circuit(Arc<Circuit>),
    /// Wait until the sender is dropped, and pick again.
    Wait(watch::Receiver<()>),
    /// Pick again after a while, because there is a limit.
    Later(&'static str),
}

pub(super) struct State {
    /// How many circuits are shared by the streams without isolation.
    size: usize,
    /// How many others there may be without streams.
    max_extra: usize,
    stock: Stock,
    used: Vec<Used>,
    wants: Vec<Want>,
    budgets: Budgets,
    given_up: GivenUp,
}

impl State {
    pub(super) fn new(size: usize, max_extra: usize) -> State {
        let now = Instant::now();
        State {
            size,
            max_extra,
            stock: Stock::new(),
            used: Vec::new(),
            wants: Vec::new(),
            budgets: Budgets { new_ports: Budget(now), other_exits: Budget(now) },
            given_up: GivenUp::default(),
        }
    }

    /// Returns the circuit that the stream should use now, or what to wait for. `share` is
    /// whether the call has waited for so long that the stream should rather share a circuit.
    pub(super) fn pick(&mut self, request: &Request, has_exit: bool, share: bool) -> Result<Pick> {
        self.stock.note_use();
        self.retire_expired();
        self.forget_abandoned();

        let (key, port) = (Key::from(request), unusual(request.port));
        let is_regular = |used: &Used| used.keys.get(&key).is_some_and(|(reason, _)| *reason == Reason::Regular);
        let has_regular = self.used.iter().any(is_regular);
        let own = self.used.iter_mut().filter(|used| used.takes(request));
        let own = own.filter_map(|used| Some((*used.keys.get(&key)?, used)));
        let own = own.filter(|((reason, _), _)| port.is_some() || has_regular && *reason != Reason::Port);
        if let Some((_, used)) = own.min_by_key(|(why, _)| *why) {
            return Ok(used.lend());
        }
        if !has_exit {
            return Err(NoExit.into());
        }

        // A circuit for the web may take the stream too. But one for an unusual port may not be
        // built for a long time, so nothing else waits for it.
        let is_joined = |want: &&Want| want.key == key && (want.port.is_none() || want.port == port);
        let joined = self.wants.iter().find(is_joined).map(Want::wait);
        let reason = match port {
            Some(_) => Reason::Port,
            None if has_regular => Reason::OtherExit,
            None => Reason::Regular,
        };
        let role = match (&key, port) {
            (Key::Session(_), _) => Role::Isolated,
            (Key::Host(_), None) => Role::Added,
            (Key::Host(_), Some(_)) => Role::AddedForPort,
        };
        let want = Want { key, port, reason, role, budget: None, calls: watch::Sender::new(()) };
        if role != Role::Isolated {
            return self.pick_shared(request, want, joined, share);
        }
        if let Some(wait) = joined {
            return Ok(wait);
        }
        let own = self.used.iter().filter(|used| used.keys.contains_key(&want.key)).count()
            + self.wants.iter().filter(|other| other.key == want.key).count();
        self.add(request, want, own >= FREE_CIRCUITS && reason != Reason::Regular)
    }

    /// Chooses a circuit for a host that has none it can use.
    fn pick_shared(&mut self, request: &Request, want: Want, joined: Option<Pick>, share: bool) -> Result<Pick> {
        let shared = self.count_shared() + self.wants.iter().filter(|want| want.role == Role::Shared).count();
        let has_room = shared < self.size;
        // One for an unusual port is not built in the place of one for the web. But the exits of
        // those that are ready may allow it too.
        if has_room && let Some(exit) = self.stock.take(want.port) {
            return Ok(self.put_to_use(Want { role: Role::Shared, ..want }, exit));
        }
        if share && let Some(circuit) = self.share(request, &want) {
            return Ok(circuit);
        }
        if let Some(wait) = joined {
            return Ok(wait);
        }
        if has_room && want.port.is_none() {
            return Ok(self.wait_for(Want { role: Role::Shared, ..want }));
        }
        if let Some(circuit) = self.share(request, &want) {
            return Ok(circuit);
        }
        let is_same = |other: &&Want| matches!(other.key, Key::Host(_)) && other.port == want.port;
        if let Some(other) = self.wants.iter().find(is_same) {
            return Ok(other.wait());
        }
        self.add(request, want, true)
    }

    /// Returns one of the circuits that the stream can share with others.
    fn share(&mut self, request: &Request, want: &Want) -> Option<Pick> {
        let open = self.used.iter_mut().filter(|used| used.is_open_to(want) && used.takes(request));
        // It is a random one, because a web page could otherwise have it be the one it wants.
        // Those that were added for some destination are the last choice for the same reason.
        let used = open.min_by_key(|used| (used.role != Role::Shared, rand::random::<u32>()))?;
        used.keys.insert(want.key.clone(), (want.reason, Instant::now()));
        Some(used.lend())
    }

    /// Gets a circuit on top of those that are shared, for a stream that can use none of those
    /// there are. If `limited` is set, that needs a budget. An isolated stream must never be put
    /// on a circuit with others, so there is an error if a limit is reached.
    fn add(&mut self, request: &Request, mut want: Want, limited: bool) -> Result<Pick> {
        if self.trim(self.max_extra - 1) >= self.max_extra {
            return Ok(Pick::Later("too many new circuits at once"));
        }
        if limited {
            let allowed = self.used.iter().any(|used| used.is_open_to(&want) && used.exit.serves(request.port));
            let limit = if allowed { Limit::OtherExits } else { Limit::NewPorts };
            if !self.budgets.of(limit).take() {
                match limit {
                    // Exits have answered for this destination, so do not wait for another one.
                    Limit::OtherExits => bail!(
                        "no circuit has an exit that takes this destination, and too many were added for others lately"
                    ),
                    Limit::NewPorts => {
                        return Ok(Pick::Later(
                            "no circuit has an exit that allows this port, and too many were added for others lately",
                        ));
                    }
                }
            }
            want.budget = Some(limit);
        }
        match self.stock.take(want.port) {
            Some(exit) => Ok(self.put_to_use(want, exit)),
            None => Ok(self.wait_for(want)),
        }
    }

    fn wait_for(&mut self, want: Want) -> Pick {
        let wait = want.wait();
        self.wants.push(want);
        wait
    }

    /// Takes a new circuit into use for the stream that it is wanted for.
    fn put_to_use(&mut self, want: Want, exit: Exit) -> Pick {
        let now = Instant::now();
        let mut used = Used {
            exit,
            role: want.role,
            first_used: (now, clock::now()),
            last_used: now,
            keys: HashMap::from([(want.key, (want.reason, now))]),
            trouble: HashMap::new(),
            unresolved: HashMap::new(),
            answered: None,
        };
        let circuit = used.lend();
        self.used.push(used);
        circuit
    }

    /// Returns how many circuits are shared.
    fn count_shared(&self) -> usize {
        self.used.iter().filter(|used| used.role == Role::Shared).count()
    }

    /// Counts the circuits that are not shared and have no streams, and those that are wanted. If
    /// there are more than `limit`, it closes some, those that were unused for longest first. It
    /// returns how many are left, which can be more than `limit` if they were used just now.
    fn trim(&mut self, limit: usize) -> usize {
        let extra = self.used.iter().filter(|used| used.role != Role::Shared);
        let mut idle: Vec<_> = extra.filter_map(|used| Some((used.idle()?, &used.exit.circuit))).collect();
        idle.sort_by_key(|(time, _)| Reverse(*time));
        let mut left = idle.len() + self.wants.iter().filter(|want| want.role != Role::Shared).count();
        for (time, circuit) in idle {
            if left <= limit || time < MIN_IDLE_GRACE {
                break;
            }
            circuit.destroy();
            left -= 1;
        }
        self.used.retain(|used| !used.exit.circuit.has_ended());
        left
    }

    /// Retires the circuits that have been in use for long enough, and those that take no new
    /// streams, for example because their guard does not answer.
    fn retire_expired(&mut self) {
        let date = clock::now();
        for used in &mut self.used {
            let (since, since_date) = used.first_used;
            let age = Duration::try_from(date.duration_since(since_date)).unwrap_or_default().max(since.elapsed());
            if age >= MAX_AGE || !used.exit.circuit.accepts_streams() {
                used.retire();
            }
        }
        self.used.retain(|used| !used.exit.circuit.has_ended());
    }

    /// Forgets what no call waits for any more. But a circuit for an unusual port remains wanted
    /// while one is being built: it counts, and is kept for a while in case the application tries
    /// again. Without one, as when there is no network, the budget gets back what was taken.
    fn forget_abandoned(&mut self) {
        let is_over =
            |want: &mut Want| !want.is_awaited() && (want.port.is_none() || self.stock.building(want.port) == 0);
        for want in self.wants.extract_if(.., is_over) {
            if let Some(limit) = want.budget {
                self.budgets.of(limit).give_back();
            }
        }
    }

    /// Returns the port to build another circuit for now, if one is needed.
    pub(super) fn next_build(&mut self) -> Option<Option<u16>> {
        let extra = self.wants.iter().filter(|want| want.role != Role::Shared && want.is_awaited());
        let ports: Vec<_> = extra.map(|want| want.port).collect();
        self.stock.next_build(&ports, self.size.saturating_sub(self.count_shared()), self.is_awaited())
    }

    /// Reports whether any call waits for a circuit.
    fn is_awaited(&self) -> bool {
        self.wants.iter().any(Want::is_awaited)
    }

    pub(super) fn build_started(&mut self, id: Id, port: Option<u16>) {
        self.stock.build_started(id, port);
    }

    /// Hands the circuit to the first call that waits for one like it, or else to one that has
    /// given up. If there is none, it is kept ready if it was built for the web. One for another
    /// port is for nobody else: whoever asked for that has chosen the exit, if few allow the port.
    pub(super) fn build_ended(&mut self, id: Id, result: Result<(Arc<Circuit>, Allows)>) {
        self.forget_abandoned();
        let Some((exit, port)) = self.stock.build_ended(id, result, self.is_awaited()) else { return };
        let is_good = |want: &Want| port.is_none() && want.is_awaited() && exit.serves(want.port);
        let wants = self.wants.iter().enumerate().filter(|(_, want)| want.port == port || is_good(want));
        if let Some((i, _)) = wants.min_by_key(|(_, want)| (!want.is_awaited(), want.port != port)) {
            let want = self.wants.remove(i);
            self.put_to_use(want, exit);
        } else if port.is_none() {
            self.stock.put(exit);
        }
    }

    pub(super) fn retry_at(&self) -> Instant {
        self.stock.retry_at(self.is_awaited())
    }

    pub(super) fn why_none(&self, port: Option<u16>) -> Error {
        self.stock.why_none(unusual(port))
    }

    /// Closes and forgets what is due.
    pub(super) fn tidy(&mut self) {
        self.stock.tidy();
        self.retire_expired();
        for used in &self.used {
            if used.role == Role::Retired && used.idle() >= Some(IDLE_GRACE) {
                used.exit.circuit.destroy();
            }
        }
        self.trim(self.max_extra);
        self.forget_abandoned();
        self.given_up.0.retain(|_, at| at.elapsed() < MAX_AGE);
    }

    /// See [`Outcome`].
    pub(super) fn report(&mut self, request: &Request, circuit: &Arc<Circuit>, outcome: Outcome) {
        let is_it = |used: &Used| used.role != Role::Retired && Arc::ptr_eq(&used.exit.circuit, circuit);
        let Some(i) = self.used.iter().position(is_it) else { return };
        let key = Key::from(request);
        let used = &mut self.used[i];
        match outcome {
            Outcome::Refused => used.note(request, Trouble::Refused),
            Outcome::Broken => used.retire(),
            Outcome::Answered => {
                used.answered = Some(Instant::now());
                used.forget_silence(request);
            }
            Outcome::Opened => {
                used.answered = Some(Instant::now());
                used.forget_silence(request);
                // Its exit works. So names that neither it nor another one could resolve count against
                // nobody.
                let names: HashSet<_> = used.unresolved.keys().cloned().collect();
                for used in &mut self.used {
                    used.unresolved.retain(|name, elsewhere| *elsewhere || !names.contains(name));
                }
                // Exits that did not answer for the same destination, nor for any other since, are
                // to blame for that.
                for other in self.used.iter_mut().filter(|used| used.keys.contains_key(&key)) {
                    let since = other.moved_since(request);
                    if since.is_some() && since > other.answered && self.given_up.allow(request) {
                        other.retire();
                    }
                }
            }
            Outcome::Unanswered { since } => {
                if since.elapsed() < MIN_SILENCE {
                    return;
                }
                let ports = used.trouble.entry(request.host.clone()).or_default();
                let trouble = ports.entry(request.port).or_insert(Trouble::Silent { since, moved: false });
                if let Trouble::Silent { since: first, moved } = trouble {
                    *first = since.min(*first);
                    *moved |= first.elapsed() >= MAX_SILENCE;
                }
                let own = self.used.iter_mut().filter(|used| used.keys.contains_key(&key));
                let mut moved: Vec<_> = own.filter(|used| used.moved_since(request).is_some()).collect();
                if moved.len() >= MAX_MOVES {
                    // Do not build more circuits for it. It can use the same ones again.
                    moved.iter_mut().for_each(|used| used.forget_silence(request));
                }
                // All of the hosts may be dead.
                if self.used[i].is_silent() && self.given_up.allow(request) {
                    self.used[i].retire();
                }
            }
            Outcome::Unresolved { elsewhere } => {
                if elsewhere {
                    used.note(request, Trouble::Refused);
                }
                *used.unresolved.entry(request.host.clone()).or_default() |= elsewhere;
                if used.unresolved.len() >= MAX_UNRESOLVED && self.given_up.allow(request) {
                    used.retire();
                }
            }
        }
    }

    /// Ends all circuits.
    pub(super) fn close(&mut self) {
        self.stock.close();
        for used in self.used.drain(..) {
            used.exit.circuit.destroy(); // Its streams would keep it
        }
    }
}
