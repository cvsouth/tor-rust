//! Connects to onion services.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};
use tokio_util::task::AbortOnDropHandle;
use tracing::debug;
use x25519_dalek::StaticSecret;

use super::address::decode_address;
use super::attempt::Attempt;
use super::queue::Queue;
use super::services::{Begin, Key, Services};
use super::stream::{Lingering, SharedCircuit, Stream};
use crate::circuit::Setup;
use crate::descriptor::RelayInfo;
use crate::directory::Consensus;
use crate::error::{Context as _, Error, Result};
use crate::stream::{self, EndError};

/// How long a call of [`Client::connect`] can take, and one attempt to connect to a service. The proxy allows 2
/// minutes, so it can still tell the application of the failure.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(110);
/// How long a circuit can be without an answer from the service before it counts as dead.
pub(super) const BEGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Marks an error of a [`Builder`] that did not get past the first relay, for example because the
/// computer is offline. The client then builds the circuit again until that works or the time for the
/// connection is up, and does not blame the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("cannot enter the Tor network")]
pub struct NoEntry;

/// A circuit for onion services.
pub struct Built {
    /// It is not finished, so that it can be extended to a target later.
    pub circuit: Setup,
    /// The last relay of the circuit.
    pub last_hop: RelayInfo,
    /// The RSA identities of the relays after the first. The circuit is not extended to one of these:
    /// relays do not extend one to themselves or to the relay before them.
    pub path: Vec<[u8; 20]>,
}

/// Builds the circuits for onion services.
pub trait Builder: Send + Sync + 'static {
    /// Builds a circuit to the target, or one to a random relay that can be the rendezvous point if
    /// there is none. The first attempt to reach a target uses `begun`, which is a circuit that was
    /// built without one, if there is any.
    ///
    /// No new attempts begin when the result is dropped. The error should have [`NoEntry`] in it if it
    /// says nothing about the target. It must not name the target, because it gets into logs, and that
    /// would show which service was visited.
    fn build(&self, begun: Option<Built>, target: Option<&RelayInfo>) -> impl Future<Output = Result<Built>> + Send;

    /// Returns the consensus in use, when that is recent enough for onion services.
    fn consensus(&self) -> impl Future<Output = Arc<Consensus>> + Send;

    /// Reports whether the guard may count another connection of this client, as
    /// [`Links::may_be_second`](crate::link::Links::may_be_second) does.
    fn may_be_second_link(&self) -> bool;

    /// Returns the user's key for a service with client authorization.
    fn client_key(&self, _service: &[u8; 32]) -> Option<StaticSecret> {
        None
    }
}

/// The time for a call or an attempt is up.
#[derive(Debug, thiserror::Error)]
#[error("gave up after {:?}", CONNECT_TIMEOUT)]
struct TimeUp;

/// Connects to onion services.
///
/// It keeps the descriptor and the circuit of a service for the next connections to it, in memory only. Streams
/// to the same service share a circuit if they have the same isolation token. Those with different tokens share
/// nothing that would let the service link them.
///
/// When the client is dropped, streams that are open go on, and a circuit ends with its last stream. But if a
/// stream was dropped before the service had ended it, the circuit stays open until 2 minutes after that,
/// because the service may not have received all of an upload yet. If the program ends sooner, that can be lost.
pub struct Client {
    pub(super) shared: Arc<Shared>,
    begin: Box<Begin>,
    _upkeep: AbortOnDropHandle<()>,
}

/// What a client shares with its attempts to connect and its streams.
pub(super) struct Shared {
    state: Mutex<State>,
    /// Tells the task of the client to look at the state.
    changed: Notify,
}

pub(super) struct State {
    pub(super) services: Services,
    pub(super) queue: Queue,
}

impl Client {
    /// Returns a client that has the builder build its circuits. This has to be called in a tokio runtime.
    pub fn new(builder: impl Builder) -> Client {
        let state = State { services: Services::default(), queue: Queue::new() };
        let shared = Arc::new(Shared { state: Mutex::new(state), changed: Notify::new() });
        let (builder, lingering) = (Arc::new(builder), Arc::new(Lingering::new()));
        let upkeep = AbortOnDropHandle::new(tokio::spawn(shared.clone().keep_up(builder.clone())));
        let begin = {
            let shared = shared.clone();
            move |key: &Key, id, known| {
                let attempt = Attempt::new(shared.clone(), builder.clone(), key.clone(), id);
                AbortOnDropHandle::new(tokio::spawn(attempt.run(known, lingering.clone())))
            }
        };
        Client { shared, begin: Box::new(begin), _upkeep: upkeep }
    }

    /// Opens a stream to a port of an onion service.
    ///
    /// That can take up to 110 seconds. The future can be dropped at any time. The attempt to get to the service
    /// then ends too, unless others wait for it, or ask for the same service within 2 seconds.
    ///
    /// The error has a [`NeedsClientKey`](super::NeedsClientKey) or a [`WrongClientKey`](super::WrongClientKey)
    /// in it if the service only lets in other clients, and an [`EndError`] if it refuses the stream, for
    /// example because it has nothing at that port. It does not say which service it is about.
    pub async fn connect(&self, address: &str, port: u16, isolation: Option<&str>) -> Result<Stream> {
        let service = decode_address(address).context("decode .onion address")?;
        let key = Key { service, isolation: isolation.map(Arc::from) };
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut is_retry = false;
        loop {
            let (mut user, circuit) = self.circuit(&key, deadline).await?;
            debug!(port, "opening stream to onion service");
            // The circuit may be dead without a sign of it, so the first try ends in time for another one. That
            // one goes on for as long as there is time, as in C Tor: the server behind the service may be slow.
            let until = if is_retry { deadline } else { deadline.min(Instant::now() + BEGIN_TIMEOUT) };
            let err = match user.begin(&circuit, port, until).await {
                Ok(stream) => return Ok(Stream::new(stream, circuit, user)),
                Err(err) => err,
            };
            let is_over = err.is::<EndError>() || Instant::now() >= deadline;
            if !is_over {
                // The circuit is dead, or the service or the link is silent.
                self.shared.update(|state| state.services.retire(&key, user.id));
            }
            if is_over || is_retry {
                return Err(err.context("stream begin"));
            }
            is_retry = true;
        }
    }

    /// Returns the circuit to a service for one more stream. If there is none, all calls wait for the same new
    /// one.
    async fn circuit(&self, key: &Key, deadline: Instant) -> Result<(User, Arc<SharedCircuit>)> {
        loop {
            let (id, mut outcome) = self.shared.update(|state| state.services.join(key, &*self.begin));
            let user = User { shared: self.shared.clone(), key: key.clone(), id, is_unanswered: false };
            let outcome = match timeout_at(deadline, outcome.wait_for(Option::is_some)).await {
                Ok(Ok(outcome)) => outcome.clone(),
                _ => None,
            };
            match outcome {
                Some(Ok(circuit)) => return Ok((user, circuit)),
                // That attempt had begun before this call, which has time for another one.
                Some(Err(err)) if err.is::<TimeUp>() && Instant::now() < deadline => {}
                Some(Err(err)) => return Err(err),
                None => return Err(self.shared.time_up(key, id)),
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shared.update(|state| state.services.clear());
    }
}

impl Shared {
    pub(super) fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let result = change(&mut self.state.lock().unwrap());
        self.changed.notify_one();
        result
    }

    /// Returns the error for an attempt that takes too long. It says what the attempt waits for, or what has
    /// failed last.
    pub(super) fn time_up(&self, key: &Key, id: u64) -> Error {
        let State { services, queue } = &mut *self.state.lock().unwrap();
        match queue.why_waiting(id).or_else(|| services.failure(key, id)) {
            Some(reason) => reason.marked(TimeUp),
            None => Error::new(TimeUp),
        }
    }

    /// Lets builds begin when they may, and forgets what is not needed any more.
    async fn keep_up(self: Arc<Self>, builder: Arc<impl Builder>) {
        loop {
            let limited = builder.may_be_second_link();
            let next = {
                let State { services, queue } = &mut *self.state.lock().unwrap();
                services.tidy().into_iter().chain(queue.next(limited)).min()
            };
            let changed = self.changed.notified();
            match next {
                Some(next) => _ = timeout_at(next, changed).await,
                None => changed.await,
            }
        }
    }
}

/// A stream to a service, or a caller that waits for one. The client hears of its end when this is dropped.
pub(super) struct User {
    shared: Arc<Shared>,
    key: Key,
    /// That of the attempt to connect to the service.
    id: u64,
    /// It has asked the service for a stream, and there is no answer yet.
    is_unanswered: bool,
}

impl User {
    /// Asks the service for a stream to a port.
    async fn begin(&mut self, circuit: &SharedCircuit, port: u16, until: Instant) -> Result<stream::Stream> {
        self.is_unanswered = true;
        let result = timeout_at(until, circuit.begin(port, CONNECT_TIMEOUT)).await;
        let result = result.unwrap_or_else(|_| Err(Error::msg("the onion service does not answer")));
        if result.as_ref().err().is_none_or(Error::is::<EndError>) {
            self.is_unanswered = false;
            self.shared.update(|state| state.services.answered(&self.key, self.id));
        }
        result
    }
}

impl Drop for User {
    fn drop(&mut self) {
        self.shared.update(|state| state.services.leave(&self.key, self.id, self.is_unanswered));
    }
}
