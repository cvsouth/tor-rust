//! The first relays of circuits.

mod bridges;
mod file;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::info;

use self::file::File;
use super::choose;
use crate::directory::{Consensus, Position, Relay};
use crate::error::into_error;
use crate::internal::clock;
use crate::link;

// The values that guard-spec suggests, unless noted.

/// `N_PRIMARY_GUARDS`
const PRIMARY_GUARDS: usize = 3;
/// `MIN_FILTERED_SAMPLE`
const MIN_SAMPLE: usize = 20;
/// `MAX_SAMPLE_SIZE`
const MAX_SAMPLE: usize = 60;
/// `MAX_SAMPLE_THRESHOLD`, of all guards
const MAX_SAMPLE_PERCENT: usize = 20;
/// `GUARD_LIFETIME`
const SAMPLED_LIFETIME: SignedDuration = SignedDuration::from_hours(120 * 24);
/// `GUARD_CONFIRMED_MIN_LIFETIME`
const USED_LIFETIME: SignedDuration = SignedDuration::from_hours(60 * 24);
/// `REMOVE_UNLISTED_GUARDS_AFTER`
const UNLISTED_LIMIT: SignedDuration = SignedDuration::from_hours(20 * 24);

/// How often to retry the known guards while nothing shows that the network is up. This is not in
/// the specification. It lets the client recover soon after an outage.
const OUTAGE_RETRY: Duration = Duration::from_secs(10);
/// The same for a bridge that has just begun to fail; the wait grows to the one above. Lyrebird
/// fails to connect now and then. C Tor tries again after a second too.
const BRIDGE_RETRY: Duration = Duration::from_secs(1);
/// How long the guards ahead must have been failing before the client contacts a guard that it has
/// not used. It doubles for each such guard, and for each guard ahead after the first three, used
/// or not: otherwise letting every new guard work for a moment would keep the delay short. The
/// specification has no delay.
const NEW_GUARD_DELAY: Duration = Duration::from_secs(30);
/// A guard has failed if a new link to it goes silent this soon after the last one did, not
/// counting the time that the client then stayed away from it. This is not in the specification:
/// there, a guard that creates circuits works.
const SILENT_AGAIN: Duration = Duration::from_secs(2 * 60);
/// The longest wait before trying such a guard again. It is short, as a bad connection of the
/// client looks the same. C Tor starts with this for its primary guards.
const MAX_SILENT_DELAY: Duration = Duration::from_secs(10 * 60);

/// Every guard has failed recently. It is too early to try one of them again, or to turn to a new
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no entry guard to try yet")]
pub struct NoGuard;

into_error!(NoGuard);

/// The first relay of a circuit, which is the only one that the client connects to itself, and
/// the address to do that at. [`Guards`] chooses that too, as a relay can have several addresses,
/// of which the client may only reach some.
///
/// It is not to be logged, as it can be a secret bridge.
#[derive(Clone)]
pub struct FirstHop {
    /// The relay. If it is a bridge, only its address is known here.
    pub relay: Relay,
    /// The address to connect to.
    pub addr: SocketAddr,
}

/// Chooses the first hop of circuits. That relay sees the client's address, so a client that
/// keeps drawing new ones soon connects to a hostile one. This keeps to the same few instead, in
/// a fixed order and across restarts. It is a reduced version of
/// [guard-spec](https://spec.torproject.org/guard-spec/index.html).
///
/// The client is meant to use the first guard that works. It knows the first three guards and
/// those that it has used before, and tries them freely. Only while all of them fail does it turn
/// to new guards, ever more slowly. Otherwise anyone able to make connections fail could walk the
/// client through guards until it reaches theirs.
pub struct Guards {
    over_ipv6: Box<dyn Fn() -> bool + Send + Sync>,
    dir: Option<PathBuf>,
    state: Mutex<State>,
}

struct State {
    source: Source,
    /// In order of preference: used guards first, then as sampled.
    sample: Vec<Guard>,
    /// The date of the latest consensus that [`Guards::select`] was given.
    valid_after: Timestamp,
    file: Option<File>,
}

/// What the client chooses from.
enum Source {
    /// The relays that the consensus lists as guards.
    Consensus {
        /// Whether to connect over IPv6, as there is no IPv4.
        over_ipv6: bool,
    },
    /// The bridges that the user has set, by [`bridges::id`]. All that is known of them here is
    /// their address.
    Bridges(HashMap<[u8; 20], Relay>),
}

/// A guard in the sample. Its dates are moved back at random, so that nobody can tell when it will
/// expire from seeing when the client started to use it.
#[derive(Default, Serialize, Deserialize)]
struct Guard {
    /// The SHA-1 of its RSA identity key, or [`bridges::id`].
    #[serde(serialize_with = "file::to_hex", deserialize_with = "file::from_hex")]
    identity: [u8; 20],
    #[serde(default)]
    sampled_on: Timestamp,
    /// When it was first used.
    #[serde(skip_serializing_if = "Option::is_none")]
    used_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unlisted_since: Option<Timestamp>,
    /// How long to try others first. This is only set for a bridge that is failing while another
    /// one works.
    #[serde(
        default,
        skip_serializing_if = "Duration::is_zero",
        serialize_with = "file::to_nanos",
        deserialize_with = "file::from_nanos"
    )]
    leave_alone: Duration,
    /// Whether it is a bridge that does not get through to other relays.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dead_end: bool,

    /// What the current consensus says about it, if it is listed there as a guard.
    #[serde(skip)]
    relay: Option<Relay>,
    #[serde(skip)]
    outcome: Outcome,
    #[serde(skip)]
    silence: Option<Silence>,
    #[serde(skip)]
    extends: bridges::Extends,
}

/// What happened when the client last used a guard.
#[derive(Default)]
enum Outcome {
    /// It has not, or not since there is something new about the guard.
    #[default]
    Unknown,
    Worked(Instant),
    Failed(Failure),
}

#[derive(Clone, Copy)]
struct Failure {
    kind: Kind,
    /// When the guard first failed since it last worked.
    since: Instant,
    /// When it last did.
    at: Instant,
    /// How long to leave it alone from then on.
    delay: Duration,
    /// Whether this is its own fault; see [`State::last_success`].
    own: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// There was no connection, or no circuit was created on it.
    NoCircuit,
    /// A new link went silent again.
    Silent,
    /// It is a bridge that does not get through to other relays.
    DeadEnd,
}

/// When a link to a guard last went silent.
#[derive(Clone, Copy)]
struct Silence {
    at: Instant,
    date: Timestamp,
    /// How long the guard was left alone then, if that was a failure. A success does not reset
    /// this.
    delay: Duration,
}

impl Guards {
    /// Reads the guards that the client has used before from a directory, where they are also
    /// saved. The directory is created when there is something to save. With `None`, they are only
    /// kept in memory, so each start has the client use new ones.
    pub fn new(dir: Option<PathBuf>) -> Guards {
        Guards::open(dir, "guards.json", MAX_SAMPLE, Source::Consensus { over_ipv6: false })
    }

    fn open(dir: Option<PathBuf>, name: &'static str, limit: usize, source: Source) -> Guards {
        let (file, sample) = dir.as_ref().map(|dir| File::open(dir, name, limit)).unwrap_or_default();
        let state = State { source, sample, valid_after: Timestamp::default(), file };
        Guards { over_ipv6: Box::new(|| false), dir, state: Mutex::new(state) }
    }

    /// Has the client connect over IPv6 when `over_ipv6` returns true, which is meant for networks
    /// without IPv4. It makes no difference for bridges.
    ///
    /// - If there is a route for IPv4, the client should use the IPv4 addresses, as C Tor does.
    ///   This is also so if there is IPv6 as well, and if nothing answers over IPv4. Otherwise it
    ///   would connect past a VPN that only carries IPv4 while that is down.
    /// - Over IPv6, the guards and their order stay the same. The client only passes over those
    ///   without an IPv6 address, about a third. They have not failed, and keep their place.
    /// - A change from one to the other means that this is another network, so what happened to
    ///   connections before is forgotten. The client returns to its usual guard at once.
    ///
    /// A client that moves between networks with and without IPv4 therefore uses one guard, or two
    /// if the first one has no IPv6 address. Whoever runs a network can take IPv4 away, but that
    /// only lets the client connect freely to three more guards at most: the first three that have
    /// an IPv6 address. To reach any others takes as long as with IPv4.
    pub fn with_ipv6(self, over_ipv6: impl Fn() -> bool + Send + Sync + 'static) -> Guards {
        Guards { over_ipv6: Box::new(over_ipv6), ..self }
    }

    /// Returns the guard for a new circuit. Report with [`Guards::succeeded`] or
    /// [`Guards::failed`] whether it creates one, and choose the other relays so that they suit
    /// this one.
    pub fn select(&self, consensus: &Consensus) -> Result<FirstHop, NoGuard> {
        let mut state = self.state.lock().unwrap();
        state.check_version((self.over_ipv6)());
        state.update(consensus);
        state.save();
        state.due().next().ok_or(NoGuard)
    }

    /// Reports that a connection to the guard could not be made, or that it did not create a
    /// circuit. The attempt began at the given time: attempts at the same time fail for the same
    /// reason, so only the first of these failures counts.
    pub fn failed(&self, hop: &FirstHop, began: Instant) {
        let mut state = self.state.lock().unwrap();
        let Some(i) = state.find(Some(hop.relay.rsa_id), hop.addr) else { return };
        let (delay, waited) = match state.sample[i].failure() {
            Some(last) if began <= last.at => return,
            // A client that makes few circuits has left the guard alone for longer than it had
            // to. If the wait did not grow from there, it would try a dead guard nearly every
            // time.
            Some(last) if !last.delay.is_zero() => (last.delay, last.delay.max(last.at.elapsed())),
            _ => (Duration::ZERO, Duration::ZERO),
        };
        state.fail(i, Kind::NoCircuit, delay, waited);
    }

    /// Reports that a link to a guard, opened at the given time, has gone silent: the guard no
    /// longer answers, although the connection is open. Once, that says nothing about the guard,
    /// as the connection can have died while the computer was suspended. But it is a failure if the
    /// next link soon goes silent too, even if the guard created circuits on it. This is meant for
    /// [`Links::on_silent`](link::Links::on_silent).
    pub fn silent(&self, relay: &link::Relay, opened: Instant) {
        let mut state = self.state.lock().unwrap();
        let Some(i) = state.find(relay.rsa_id, relay.addr) else { return };
        let guard = &mut state.sample[i];
        let mut silence = Silence { at: Instant::now(), date: clock::now(), delay: Duration::ZERO };
        let again = guard.silence.filter(|last| {
            // An Instant stands still while the computer is suspended. By that clock, links that
            // died in different suspends could all have gone silent soon after each other.
            let by_date = Duration::try_from(silence.date.duration_since(last.date)).unwrap_or_default();
            opened >= last.at && by_date.max(last.at.elapsed()) < last.delay + SILENT_AGAIN
        });
        if let Some(last) = again {
            let delay = guard.failure().map_or(Duration::ZERO, |failure| failure.delay).max(last.delay);
            silence.delay = state.fail(i, Kind::Silent, delay, delay);
            let retry_in = Duration::from_secs(silence.delay.as_secs());
            info!(?retry_in, "guard went silent again on a new link, trying others first");
        }
        state.sample[i].silence = Some(silence);
    }

    /// Reports that the guard created a circuit. If the result is false, drop that circuit and
    /// select a guard again: a guard that the client would rather use may only have failed because
    /// the network was down.
    #[must_use]
    pub fn succeeded(&self, hop: &FirstHop) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(i) = state.find(Some(hop.relay.rsa_id), hop.addr) else { return true };
        if state.sample[i].dead_end {
            return true; // This says nothing new. `extended` tells when it is of use again
        }
        state.sample[i].outcome = Outcome::Worked(Instant::now());
        state.sample[i].leave_alone = Duration::ZERO;

        let is_known = state.is_known(i);
        let mut may_work = false;
        for ahead in 0..i {
            if state.is_known(ahead)
                && let Outcome::Failed(failure) = &mut state.sample[ahead].outcome
                && !failure.own
            {
                may_work = true;
                // One that went silent creates circuits, so trying it at once would show nothing.
                // It can wait, unless the client would have to use a new guard.
                if failure.kind != Kind::Silent || !is_known {
                    failure.delay = Duration::ZERO;
                }
            }
        }
        if may_work && !is_known {
            return false;
        }

        if state.sample[i].used_on.is_none() {
            // Move it behind the guards that were used before it.
            let place = state.sample.iter().take_while(|guard| guard.used_on.is_some()).count();
            state.sample[place..=i].rotate_right(1);
            state.sample[place].used_on = Some(random_past(SAMPLED_LIFETIME / 10));
        }
        state.save();
        true
    }
}

impl Guard {
    fn new(identity: [u8; 20], relay: Relay) -> Guard {
        let sampled_on = random_past(SAMPLED_LIFETIME / 10);
        Guard { identity, sampled_on, relay: Some(relay), ..Guard::default() }
    }

    fn failure(&self) -> Option<Failure> {
        match self.outcome {
            Outcome::Failed(failure) => Some(failure),
            _ => None,
        }
    }
}

impl Source {
    fn is_bridges(&self) -> bool {
        matches!(self, Source::Bridges(_))
    }

    /// Returns the address of a relay for the version of IP in use, if it has one. A bridge has
    /// one address, whichever version that is for.
    fn addr(&self, relay: &Relay) -> Option<SocketAddr> {
        match (self, relay.ipv6) {
            (Source::Consensus { over_ipv6: false }, _) | (Source::Bridges(_), None) => Some(relay.ipv4.into()),
            (_, ipv6) => ipv6.map(SocketAddr::V6),
        }
    }
}

impl State {
    /// Finds out which version of IP to use now. For bridges it makes no difference.
    fn check_version(&mut self, now_over_ipv6: bool) {
        match &mut self.source {
            Source::Consensus { over_ipv6 } if *over_ipv6 != now_over_ipv6 => *over_ipv6 = now_over_ipv6,
            _ => return,
        }
        for guard in &mut self.sample {
            (guard.outcome, guard.silence) = (Outcome::Unknown, None);
        }
        if now_over_ipv6 {
            info!("there is no IPv4 network connection, so connecting to entry guards over IPv6");
        } else {
            info!("connecting to entry guards over IPv4 again");
        }
    }

    /// Finds the guard that a report about a connection to that address is about. There is none if
    /// it is not of the version of IP in use, as the report is about the network that the client
    /// was on before.
    fn find(&self, rsa_id: Option<[u8; 20]>, addr: SocketAddr) -> Option<usize> {
        let identity = match self.source {
            Source::Consensus { over_ipv6 } => rsa_id.filter(|_| addr.is_ipv6() == over_ipv6)?,
            Source::Bridges(_) => bridges::id(addr),
        };
        self.sample.iter().position(|guard| guard.identity == identity)
    }

    /// Goes through the places in the sample of the guards that are listed, with an address for the
    /// version of IP in use. With each comes whether the client may contact it at any time: it has
    /// used it before, or it is one of the first of these guards, or it is a bridge.
    fn reachable(&self) -> impl Iterator<Item = (usize, bool)> {
        let addr = |guard: &Guard| self.source.addr(guard.relay.as_ref()?);
        let reachable = self.sample.iter().enumerate().filter(move |(_, guard)| addr(guard).is_some());
        reachable.enumerate().map(|(place, (i, guard))| {
            (i, place < PRIMARY_GUARDS || guard.used_on.is_some() || self.source.is_bridges())
        })
    }

    fn is_known(&self, i: usize) -> bool {
        self.reachable().any(|(guard, known)| guard == i && known)
    }

    /// Returns the places of the guards that the client may contact now, in order of preference.
    fn candidates(&self) -> Vec<usize> {
        let mut candidates = Vec::new();
        let mut last_failing = None; // When the last of the guards ahead began to fail
        let mut new_guards = true;
        let mut delay = NEW_GUARD_DELAY;
        for (i, known) in self.reachable() {
            let guard = &self.sample[i];
            let has_microdesc = guard.relay.as_ref().is_some_and(|relay| relay.microdesc.is_some());
            if !has_microdesc && !self.source.is_bridges() {
                // Its microdescriptor is missing. If the client knows the guard, that is no reason
                // to turn to a new one.
                new_guards &= !known;
                continue;
            }
            if !known && !(new_guards && last_failing.is_some_and(|since: Instant| since.elapsed() >= delay)) {
                break;
            }
            candidates.push(i);
            if !known || candidates.len() > PRIMARY_GUARDS {
                delay = delay.saturating_mul(2);
            }
            last_failing = last_failing.max(guard.failure().map(|failure| failure.since));
        }
        candidates
    }

    /// Returns when one of the candidates last worked and has not failed since. If there is one,
    /// the network counts as up, and the failure of another guard as its own. Otherwise the network
    /// may be down. It does not matter how long ago the guard worked, as the client may make few
    /// circuits: if the network has gone down, the client turns to that guard next, and it fails
    /// too. This is why others than the candidates do not count.
    fn last_success(&self, candidates: &[usize]) -> Option<Instant> {
        let worked = candidates.iter().filter_map(|i| match self.sample[*i].outcome {
            Outcome::Worked(at) => Some(at),
            _ => None,
        });
        worked.max()
    }

    /// Goes through the guards that the client may connect to now, in the order in which to try
    /// them.
    fn due(&self) -> impl Iterator<Item = FirstHop> {
        let mut due = self.candidates();
        let last_worked = self.last_success(&due);
        due.retain(|i| self.is_due(*i, last_worked));
        if last_worked.is_none() {
            // Take turns while nothing works. Always starting with the first guard would leave no
            // time for the others if connecting to it takes long to fail.
            due.sort_by_key(|i| self.sample[*i].failure().map(|failure| failure.at));
        }
        due.into_iter().filter_map(|i| {
            let relay = self.sample[i].relay.clone()?;
            Some(FirstHop { addr: self.source.addr(&relay)?, relay })
        })
    }

    /// Reports whether it is time to try a guard. If it did not fail, it is.
    fn is_due(&self, i: usize, last_worked: Option<Instant>) -> bool {
        let Some(failure) = self.sample[i].failure() else { return true };
        let mut delay = failure.delay;
        if let Some(last_worked) = last_worked {
            // Failing can take longer than the delay. Use a guard that works before trying this
            // one again.
            return failure.at.elapsed() >= delay && last_worked >= failure.at;
        }
        if self.is_known(i) {
            delay = delay.min(OUTAGE_RETRY);
        }
        if self.source.is_bridges() {
            delay = delay.min(BRIDGE_RETRY.max((failure.at - failure.since) / 2));
        }
        failure.at.elapsed() >= delay
    }

    /// Notes a failure of a guard, which the client had to leave alone for the time `delay` because
    /// of earlier ones, and did so for the time `waited`. It returns the new delay.
    fn fail(&mut self, i: usize, kind: Kind, delay: Duration, waited: Duration) -> Duration {
        let now = Instant::now();
        let since = self.sample[i].failure().map_or(now, |failure| failure.since);
        let mut failure = Failure { kind, since, at: now, delay, own: false };
        // First of all, this guard no longer counts as one that works.
        self.sample[i].outcome = Outcome::Failed(failure);
        let network_was_up = self.last_success(&self.candidates()).is_some();
        // During an outage, failures say nothing about the guard and must not add up.
        if network_was_up || delay.is_zero() {
            failure.delay = next_delay(waited, self.is_known(i));
        }
        if kind == Kind::Silent {
            failure.delay = failure.delay.min(MAX_SILENT_DELAY);
        }
        // If it was not a dead end's own fault, a success of another one would end the wait.
        failure.own = network_was_up || kind == Kind::DeadEnd;
        self.sample[i].outcome = Outcome::Failed(failure);
        if failure.own && self.source.is_bridges() {
            self.sample[i].leave_alone = failure.delay;
        }
        failure.delay
    }

    /// Applies the consensus to the sample: it notes which guards are listed, drops those that are
    /// too old, and adds new ones if few are left.
    fn update(&mut self, consensus: &Consensus) {
        // A circuit that was begun before the consensus was replaced must not bring the old one
        // back.
        if consensus.valid_after < self.valid_after {
            return;
        }
        self.valid_after = consensus.valid_after;

        let (source, sample) = (&self.source, &mut self.sample);
        let guards = consensus.relays.iter().filter(|relay| can_be_guard(relay));
        let listed: HashMap<[u8; 20], &Relay> = match source {
            Source::Consensus { .. } => guards.map(|relay| (relay.rsa_id, relay)).collect(),
            Source::Bridges(bridges) => bridges.iter().map(|(id, relay)| (*id, relay)).collect(),
        };
        // What it takes to connect to a relay and to create a circuit there.
        let contact = |relay: &Relay| {
            let ntor_key = relay.microdesc.as_ref().map(|microdesc| microdesc.ntor_key);
            (source.addr(relay), relay.ed25519_id(), ntor_key)
        };
        for guard in &mut *sample {
            let relay = listed.get(&guard.identity).copied();
            let is_new = relay.is_some() && relay.map(contact) != guard.relay.as_ref().map(contact);
            if is_new && guard.failure().is_some() {
                // It is back, or has another address or key, so it may well work now.
                guard.outcome = Outcome::Unknown;
            }
            guard.relay = relay.cloned();
        }
        // An outdated consensus, or a wrong clock, must not make the client drop guards.
        if (consensus.valid_after..consensus.valid_until).contains(&clock::now()) {
            drop_old(sample);
        }
        match source {
            Source::Consensus { .. } => add_guards(sample, consensus, listed.len()),
            Source::Bridges(bridges) => bridges::add(sample, bridges),
        }
    }

    fn save(&mut self) {
        if let Some(file) = &mut self.file {
            file.save(&self.sample);
        }
    }
}

/// Drops the guards that are too old, or have not been listed for too long.
fn drop_old(sample: &mut Vec<Guard>) {
    let now = clock::now();
    for guard in &mut *sample {
        // The clock may have been ahead when a date was set.
        guard.sampled_on = guard.sampled_on.min(now);
        guard.used_on = guard.used_on.min(Some(now));
        guard.unlisted_since = match guard.relay {
            Some(_) => None,
            None => Some(guard.unlisted_since.map_or_else(|| random_past(UNLISTED_LIMIT / 5), |date| date.min(now))),
        };
    }
    sample.retain(|guard| {
        let is_older = |date: Timestamp, limit| now.duration_since(date) > limit;
        let is_old = match guard.used_on {
            Some(date) => is_older(date, USED_LIFETIME),
            None => is_older(guard.sampled_on, SAMPLED_LIFETIME),
        };
        !is_old && !guard.unlisted_since.is_some_and(|date| is_older(date, UNLISTED_LIMIT))
    });
}

/// Adds guards to the sample until enough of its guards are listed, given how many the consensus
/// lists. Unlike in the specification, guards that fail count as well, so failures never add new
/// guards.
fn add_guards(sample: &mut Vec<Guard>, consensus: &Consensus, all: usize) {
    let limit = (all * MAX_SAMPLE_PERCENT / 100).clamp(MIN_SAMPLE, MAX_SAMPLE);
    while sample.len() < limit && sample.iter().filter(|guard| guard.relay.is_some()).count() < MIN_SAMPLE {
        let is_new = |relay: &Relay| sample.iter().all(|guard| guard.identity != relay.rsa_id);
        let guard = choose(consensus, Position::Guard, |relay| can_be_guard(relay) && is_new(relay));
        let Some(guard) = guard else { return };
        sample.push(Guard::new(guard.rsa_id, guard.clone()));
    }
}

/// Reports whether the consensus lists the relay as a guard, and it is not known to lack the
/// Ed25519 identity that authenticates the link to it.
fn can_be_guard(relay: &Relay) -> bool {
    let flags = relay.flags;
    relay.may_be_guard() && flags.running && flags.valid && flags.stable && flags.v2_dir
}

/// Returns how long to wait for the next retry, using the "decorrelated jitter" algorithm of
/// dir-spec with the values of guard-spec.
fn next_delay(waited: Duration, known: bool) -> Duration {
    let (base, limit) = match known {
        true => (Duration::from_secs(30), Duration::from_secs(6 * 60 * 60)), // PRIMARY_GUARDS_RETRY_SCHED
        false => (Duration::from_secs(10 * 60), Duration::from_secs(36 * 60 * 60)), // GUARDS_RETRY_SCHED
    };
    rand::rng().random_range(base..=base.max(3 * waited)).min(limit)
}

/// Returns a random date up to `limit` ago.
fn random_past(limit: SignedDuration) -> Timestamp {
    let now = clock::now();
    let secs = rand::rng().random_range(0..limit.as_secs());
    now - SignedDuration::new(secs, now.subsec_nanosecond())
}
