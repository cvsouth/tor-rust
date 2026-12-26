//! What a client knows about onion services, and which streams share it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

use super::client::BEGIN_TIMEOUT;
use super::intro_point::IntroPoint;
use super::service::Service;
use super::stream::SharedCircuit;
use crate::error::{Error, Result};

/// How long after its last new stream a circuit is given more, and stays open without any. As in C Tor
/// (`MaxCircuitDirtiness`), each stream starts this time again, because a rendezvous is expensive for the
/// service and the network too.
const CIRCUIT_REUSE: Duration = Duration::from_secs(10 * 60);

/// How many services without open streams are remembered. How many have open streams is up to the callers.
const MAX_UNUSED: usize = 64;

/// How long an attempt to connect goes on when nobody waits for it any more. Those who give up often try again
/// at once, as a browser does when the user reloads a page, and need not start from the beginning then. In this
/// time, an attempt hardly begins more circuits than the three of its start. There can be [`MAX_UNUSED`] such
/// attempts.
const ATTEMPT_GRACE: Duration = Duration::from_secs(2);

/// The isolation token of a stream, if it has one. It can have a password in it.
pub(super) type Isolation = Option<Arc<str>>;

/// Says which streams share what a client knows about a service. That includes the descriptor: a service could
/// give each client that fetches it a different one, and so recognize streams that share it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Key {
    /// The public key in the address of the service.
    pub(super) service: [u8; 32],
    pub(super) isolation: Isolation,
}

/// What a descriptor says.
pub(super) struct Known {
    /// The descriptor is good until the next time period, in which the service has other keys.
    pub(super) service: Service,
    pub(super) revision: u64,
    pub(super) points: Vec<IntroPoint>,
}

/// What an attempt to connect to a service has led to.
pub(super) type Outcome = Result<Arc<SharedCircuit>>;

/// Begins an attempt, which ends when the result is dropped. It gets its ID and the descriptor to begin with.
pub(super) type Begin = dyn Fn(&Key, u64, Option<Arc<Known>>) -> AbortOnDropHandle<()> + Send + Sync;

#[derive(Default)]
pub(super) struct Services {
    services: HashMap<Key, Entry>,
    /// The ID of the newest attempt.
    newest: u64,
}

struct Entry {
    /// For the next attempt to begin with. It gets no second one, even if the first is given up early: nobody
    /// knows then whether its introduction points are slow or gone. Fetching a good descriptor again usually
    /// takes a second. But with one whose introduction points are gone, callers with little patience would never
    /// get to the service.
    known: Option<Arc<Known>>,
    /// New streams go on this.
    current: Option<Current>,
    /// When one was last put on it.
    last_use: Instant,
}

/// The circuit to a service, or the attempt to get one.
struct Current {
    /// That of the attempt.
    id: u64,
    /// Gets the outcome when the attempt is over.
    outcome: watch::Sender<Option<Outcome>>,
    /// Why the last step of the attempt failed, if one did.
    failure: Option<Error>,
    /// How many streams are open or wait for the circuit.
    streams: usize,
    /// When one of them last ended.
    left: Instant,
    /// When a caller first left without the answer of the service, if there has been none since.
    unanswered: Option<Instant>,
    _attempt: AbortOnDropHandle<()>,
}

impl Current {
    fn circuit(&self) -> Option<Arc<SharedCircuit>> {
        self.outcome.borrow().as_ref()?.as_ref().ok().cloned()
    }
}

impl Services {
    /// Adds a stream to the circuit to a service, or to the attempt to get one, which begins if there is none.
    /// Returns the ID of that, and what gets the outcome. Call [`Services::leave`] when the stream ends.
    pub(super) fn join(&mut self, key: &Key, begin: &Begin) -> (u64, watch::Receiver<Option<Outcome>>) {
        let now = Instant::now();
        let new = || Entry { known: None, current: None, last_use: now };
        let entry = self.services.entry(key.clone()).or_insert_with(new);
        let is_old = now - entry.last_use >= CIRCUIT_REUSE;
        if let Some(circuit) = entry.current.as_ref().and_then(Current::circuit)
            && (is_old || !circuit.accepts_streams())
        {
            entry.current = None; // It gets no more streams. Those that it has go on.
        }
        entry.last_use = now;
        let current = entry.current.get_or_insert_with(|| {
            self.newest += 1;
            Current {
                id: self.newest,
                outcome: watch::Sender::new(None),
                failure: None,
                streams: 0,
                left: now,
                unanswered: None,
                _attempt: begin(key, self.newest, entry.known.take()),
            }
        });
        current.streams += 1;
        (current.id, current.outcome.subscribe())
    }

    /// Returns the entry of a service if the attempt with that ID, or the circuit that came of it, still gets
    /// the new streams.
    fn entry(&mut self, key: &Key, id: u64) -> Option<&mut Entry> {
        self.services.get_mut(key).filter(|entry| entry.current.as_ref().is_some_and(|current| current.id == id))
    }

    fn current(&mut self, key: &Key, id: u64) -> Option<&mut Current> {
        self.entry(key, id)?.current.as_mut()
    }

    /// Has the next attempt to connect to the service begin with this descriptor. The attempt with that ID has
    /// just fetched it, or got to the service with it.
    pub(super) fn keep(&mut self, key: &Key, id: u64, known: Arc<Known>) {
        if let Some(entry) = self.entry(key, id) {
            entry.known = Some(known);
        }
    }

    /// Notes why a step of an attempt failed.
    pub(super) fn failed(&mut self, key: &Key, id: u64, error: Error) {
        if let Some(current) = self.current(key, id) {
            current.failure = Some(error);
        }
    }

    /// Returns why the last step of an attempt failed, if one did.
    pub(super) fn failure(&mut self, key: &Key, id: u64) -> Option<Error> {
        self.current(key, id)?.failure.clone()
    }

    /// Gives the outcome of an attempt to all who wait for it.
    pub(super) fn end(&mut self, key: &Key, id: u64, outcome: Outcome) {
        let has_failed = outcome.is_err();
        let Some(current) = self.current(key, id) else { return };
        current.outcome.send_replace(Some(outcome));
        if has_failed {
            self.services.remove(key);
        }
    }

    /// Notes that the service has answered a stream.
    pub(super) fn answered(&mut self, key: &Key, id: u64) {
        if let Some(current) = self.current(key, id) {
            current.unanswered = None;
        }
    }

    /// Notes that a stream has ended, or that a caller does not wait for one any more. `unanswered` is whether
    /// it had asked the service for one and got no answer. When callers have done that for some time, the
    /// circuit seems to be dead. Each of them alone may have left too soon to tell.
    pub(super) fn leave(&mut self, key: &Key, id: u64, unanswered: bool) {
        let Some(current) = self.current(key, id) else { return };
        let now = Instant::now();
        current.streams -= 1;
        current.left = now;
        if unanswered && now - *current.unanswered.get_or_insert(now) >= BEGIN_TIMEOUT {
            self.retire(key, id);
        }
    }

    /// Gives a circuit no new streams.
    pub(super) fn retire(&mut self, key: &Key, id: u64) {
        if let Some(entry) = self.entry(key, id) {
            entry.current = None;
        }
    }

    /// Forgets what is not needed any more. Returns when to call this again, if nothing happens before.
    pub(super) fn tidy(&mut self) -> Option<Instant> {
        let now = Instant::now();
        let mut next = None;
        self.services.retain(|_, entry| {
            let unused = entry.current.as_ref().filter(|current| current.streams == 0);
            let end = unused.map(|current| match current.circuit() {
                Some(_) => entry.last_use + CIRCUIT_REUSE,
                None => current.left + ATTEMPT_GRACE,
            });
            if end.is_some_and(|end| end <= now) {
                entry.current = None;
            } else {
                next = next.into_iter().chain(end).min();
            }
            entry.current.is_some() || entry.known.is_some()
        });

        // Attempts that nobody waits for have a limit of their own, so that they do not take the place of others.
        for connecting in [false, true] {
            let is_unused = |entry: &Entry| match &entry.current {
                Some(current) => current.streams == 0 && current.circuit().is_none() == connecting,
                None => !connecting,
            };
            let unused = self.services.iter().filter(|(_, entry)| is_unused(entry));
            let mut unused: Vec<_> = unused.map(|(key, entry)| (entry.last_use, key.clone())).collect();
            unused.sort_by_key(|(last_use, _)| *last_use);
            for (_, key) in &unused[..unused.len().saturating_sub(MAX_UNUSED)] {
                self.services.remove(key);
            }
        }
        next
    }

    /// Ends all attempts, and the circuits that no stream uses.
    pub(super) fn clear(&mut self) {
        self.services.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use tokio::time::advance;

    use super::super::stream::Lingering;
    use super::super::testing::TestService;
    use super::*;
    use crate::circuit::testing::build;
    use crate::directory::testing::consensus;

    fn key(name: &str, n: usize) -> Key {
        Key { service: [1; 32], isolation: Some(format!("{name} {n}").into()) }
    }

    /// Begins an attempt that does nothing.
    fn begin(_: &Key, _: u64, _: Option<Arc<Known>>) -> AbortOnDropHandle<()> {
        AbortOnDropHandle::new(tokio::spawn(pending()))
    }

    /// Only services that nobody uses are forgotten when there are too many of them, whether there is a circuit or only
    /// the descriptor, and attempts that nobody waits for do not take their places.
    #[tokio::test(start_paused = true)]
    async fn limits() {
        let (setup, _relays) = build(1).await;
        let circuit = Arc::new(SharedCircuit::new(setup.finish(), Arc::new(Lingering::new())));
        let service = TestService::new([]).service(&consensus(Vec::new()));
        let descriptor = Arc::new(Known { service, revision: 1, points: Vec::new() });
        let mut services = Services::default();
        let start = Instant::now();
        const KINDS: [(&str, bool, bool); 4] =
            [("in use", true, false), ("unused", true, true), ("waited for", false, false), ("abandoned", false, true)];
        for n in 0..MAX_UNUSED + 5 {
            for (name, is_connected, is_left) in KINDS {
                let key = key(name, n);
                let (id, _) = services.join(&key, &begin);
                if is_connected {
                    services.end(&key, id, Ok(circuit.clone()));
                }
                if is_left {
                    services.leave(&key, id, false);
                }
            }
            let key = key("known", n);
            let (id, _) = services.join(&key, &begin);
            services.keep(&key, id, descriptor.clone());
            services.retire(&key, id);
            advance(Duration::from_millis(1)).await;
        }
        let left = |services: &Services| {
            let left = |name| (0..MAX_UNUSED + 5).filter(|n| services.services.contains_key(&key(name, *n))).collect();
            ["in use", "waited for", "unused", "known", "abandoned"].map(|name| -> Vec<_> { left(name) })
        };
        // Those with a circuit or a descriptor that nobody uses are 64 together.
        let (all, half, last, none) = (Vec::from_iter(0..69), Vec::from_iter(37..69), Vec::from_iter(5..69), vec![]);
        let expected = |unused: &Vec<_>, abandoned: &Vec<_>| [&all, &all, unused, &half, abandoned].map(Vec::clone);
        assert_eq!(services.tidy(), Some(start + ATTEMPT_GRACE));
        assert_eq!(left(&services), expected(&half, &last));
        advance(ATTEMPT_GRACE).await;
        services.tidy();
        assert_eq!(left(&services), expected(&half, &none));
        advance(CIRCUIT_REUSE).await;
        assert_eq!(services.tidy(), None);
        assert_eq!(left(&services), expected(&none, &none));
    }
}
