//! The circuits that nobody has used yet, and the builds of more.

use std::collections::HashMap;
use std::iter;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use tokio::task::Id;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::Allows;
use crate::circuit::Circuit;
use crate::error::{Error, Result, bail};
use crate::internal::warnlimit::WarnLimit;

/// How many circuits are built at the same time. C Tor allows 32. A build can take several
/// attempts, and guards may refuse a client that has them create more than about 60 at once.
const MAX_BUILDS: usize = 16;
/// The limit for a port other than the web's. If no exit for it answers, there is still room to
/// build circuits for others.
const MAX_PORT_BUILDS: usize = MAX_BUILDS / 2;

/// After a failed build, only one is started at a time, with a wait before each that doubles until
/// one succeeds. Ports for which builds fail take turns, and builds for the others go on.
const MIN_RETRY_WAIT: Duration = Duration::from_millis(500);
const MAX_RETRY_WAIT: Duration = Duration::from_secs(5);
/// The limit for that wait while nobody waits for a circuit, so that a client without a network
/// does not keep trying for nothing.
const MAX_IDLE_RETRY_WAIT: Duration = Duration::from_secs(60);

/// For how long after the last use circuits are kept ready. It is up to twice that, at random, so
/// that the end does not show when the last use was. C Tor does the same
/// (`nf_conntimeout_clients`).
const READY_TIME: Duration = Duration::from_secs(30 * 60);
/// How many to keep ready even if all that streams without isolation share are in use. Those are
/// of no help to a stream that asks for isolation.
const SPARE: usize = 1;

/// A circuit, and what its exit allows.
pub(super) struct Exit {
    pub(super) circuit: Arc<Circuit>,
    allows: Allows,
}

impl Exit {
    /// Reports whether new streams to the port can go on the circuit, or to both web ports if
    /// that is `None`.
    pub(super) fn serves(&self, port: Option<u16>) -> bool {
        let allowed = match port {
            Some(port) => (self.allows)(port),
            None => (self.allows)(80) && (self.allows)(443),
        };
        allowed && self.circuit.accepts_streams()
    }
}

/// A circuit that nobody has used yet.
struct Ready {
    exit: Exit,
    expires: Instant,
}

/// Why the last build for a port failed.
struct Failure {
    err: Error,
    /// When a build was last tried.
    tried: Instant,
}

pub(super) struct Stock {
    /// All of these were built for the web.
    ready: Vec<Ready>,
    /// What the builds in progress are for.
    building: HashMap<Id, Option<u16>>,
    /// The ports for which the last build failed.
    failed: HashMap<Option<u16>, Failure>,
    /// How long to wait between builds after a failure, and when the wait began.
    retry_wait: Duration,
    retried: Instant,
    /// Until when circuits are kept ready, and how long after the last use that is.
    ready_until: Instant,
    ready_for: Duration,
    warnings: WarnLimit,
    /// Whether there was a warning since the last build that succeeded after a failure.
    warned: bool,
}

impl Stock {
    pub(super) fn new() -> Stock {
        let now = Instant::now();
        let mut stock = Stock {
            ready: Vec::new(),
            building: HashMap::new(),
            failed: HashMap::new(),
            retry_wait: Duration::ZERO,
            retried: now,
            ready_until: now,
            ready_for: Duration::ZERO,
            warnings: WarnLimit::default(),
            warned: false,
        };
        stock.note_use();
        stock
    }

    /// Has circuits kept ready from now on, for some time: see [`READY_TIME`]. Those that have
    /// ended in the meantime are replaced.
    pub(super) fn note_use(&mut self) {
        self.ready.retain(|ready| ready.exit.circuit.accepts_streams());
        let now = Instant::now();
        if now >= self.ready_until {
            self.ready_for = READY_TIME + rand::rng().random_range(Duration::ZERO..READY_TIME);
        }
        self.ready_until = now + self.ready_for;
    }

    /// Takes a circuit for a stream to the port, the newest one there is.
    pub(super) fn take(&mut self, port: Option<u16>) -> Option<Exit> {
        let i = self.ready.iter().rposition(|ready| ready.exit.serves(port))?;
        Some(self.ready.remove(i).exit)
    }

    /// Keeps a circuit that was built for the web.
    pub(super) fn put(&mut self, exit: Exit) {
        // As in C Tor, it is not replaced while there still is to be one, and not all are closed at
        // the same time.
        let left = self.ready_until.saturating_duration_since(Instant::now());
        let expires = Instant::now() + left + rand::rng().random_range(Duration::ZERO..=left / 20);
        self.ready.push(Ready { exit, expires });
    }

    /// Returns how many builds for the port are in progress.
    pub(super) fn building(&self, port: Option<u16>) -> usize {
        self.building.values().filter(|building| **building == port).count()
    }

    /// Returns the port to start a build for now, if there is one. `wanted` has the ports of the
    /// circuits that calls wait for on top of those that are shared, and `free` is how many more
    /// of these there can be. `awaited` is whether any call waits.
    pub(super) fn next_build(&mut self, wanted: &[Option<u16>], free: usize, awaited: bool) -> Option<Option<u16>> {
        if self.building.len() >= MAX_BUILDS {
            return None;
        }
        let now = Instant::now();
        let is_used = awaited || now < self.ready_until;
        let kept = if is_used { free.max(SPARE) } else { 0 };
        let is_lacking = |port: &Option<u16>| {
            let wanted = wanted.iter().filter(|wanted| *wanted == port).count();
            match port {
                None => self.building(None) + self.ready.len() < wanted + kept,
                // None is ready, or a call would have taken it.
                Some(_) => self.building(*port) < wanted.min(MAX_PORT_BUILDS),
            }
        };
        let lacking: Vec<_> = iter::once(None).chain(wanted.iter().copied()).filter(is_lacking).collect();
        if let Some(port) = lacking.iter().find(|port| !self.failed.contains_key(port)) {
            return Some(*port);
        }
        let port = lacking.into_iter().min_by_key(|port| self.failed.get(port).map(|failure| failure.tried))?;
        if now < self.retry_at(awaited) {
            return None;
        }
        self.delay_retry();
        if let Some(failure) = self.failed.get_mut(&port) {
            failure.tried = now;
        }
        Some(port)
    }

    pub(super) fn build_started(&mut self, id: Id, port: Option<u16>) {
        self.building.insert(id, port);
    }

    /// Notes the end of a build. Returns the circuit, if there is one, and what it was built for.
    pub(super) fn build_ended(
        &mut self,
        id: Id,
        result: Result<(Arc<Circuit>, Allows)>,
        awaited: bool,
    ) -> Option<(Exit, Option<u16>)> {
        let port = self.building.remove(&id)?;
        let result = result.and_then(|(circuit, allows)| {
            let exit = Exit { circuit, allows };
            if !exit.serves(port) {
                bail!("the circuit takes no streams, or its exit does not allow the port");
            }
            Ok(exit)
        });
        match result {
            Ok(exit) => {
                if self.failed.remove(&port).is_some() {
                    self.retry_wait = Duration::ZERO; // The network is back, so do not keep others waiting
                    if std::mem::take(&mut self.warned) {
                        info!("pool: circuits can be built again");
                    }
                }
                Some((exit, port))
            }
            Err(err) => {
                if self.warnings.allow("build failed") {
                    self.warned = true;
                    warn!(%err, "pool: build failed");
                } else {
                    debug!(%err, "pool: build failed");
                }
                let now = Instant::now();
                let tried = self.failed.get(&port).map(|failure| failure.tried);
                if tried.is_none() && now >= self.retry_at(awaited) {
                    self.retry_wait = Duration::ZERO;
                    self.delay_retry();
                }
                self.failed.insert(port, Failure { err, tried: tried.unwrap_or(now) });
                None
            }
        }
    }

    /// Starts the wait before the next build, which is twice as long as the last one.
    fn delay_retry(&mut self) {
        self.retry_wait = (2 * self.retry_wait).clamp(MIN_RETRY_WAIT, MAX_IDLE_RETRY_WAIT);
        self.retried = Instant::now();
    }

    /// Returns when that wait is over.
    pub(super) fn retry_at(&self, awaited: bool) -> Instant {
        self.retried + self.retry_wait.min(if awaited { MAX_RETRY_WAIT } else { MAX_IDLE_RETRY_WAIT })
    }

    /// Returns why a call has waited in vain for a circuit for the port.
    pub(super) fn why_none(&self, port: Option<u16>) -> Error {
        match self.failed.get(&port) {
            Some(failure) => failure.err.clone().context("the last build failed"),
            None => Error::msg(format!("builds in progress: {}", self.building(port))),
        }
    }

    /// Closes the circuits that are of no use any more.
    pub(super) fn tidy(&mut self) {
        let now = Instant::now();
        self.ready.retain(|ready| now < ready.expires && ready.exit.circuit.accepts_streams());
        self.failed.retain(|_, failure| failure.tried.elapsed() < READY_TIME);
    }

    pub(super) fn close(&mut self) {
        self.ready.clear();
    }
}
