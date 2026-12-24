//! Keeps circuits ready, and decides which streams share one.
//!
//! A [`Pool`] has a [`Builder`] build the circuits, and [`Pool::assign`] returns the one to open
//! a stream on.

mod state;
mod stock;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::task::AbortOnDropHandle;

use crate::circuit::Circuit;
use crate::error::{Error, Result, into_error};
use state::{Pick, State};

/// How long to wait for a circuit, if there is no reason for another limit.
pub const ASSIGN_TIMEOUT: Duration = Duration::from_secs(90);

/// How many circuits the streams that have not asked for isolation share.
const SIZE: usize = 3;
/// How many other circuits there may be without a stream on them, such as those of isolated
/// sessions. If there are more, the one that was unused for longest is closed. Those with streams
/// do not count: there are no more of them than streams, and streams are never cut.
const MAX_EXTRA: usize = 64;

/// How long a stream to another host waits for a circuit of its own before it shares one.
const SHARE_AFTER: Duration = Duration::from_secs(30);
/// How often a call that waits for one of the limits looks again.
const LIMIT_RETRY: Duration = Duration::from_secs(1);
/// How often to look for circuits that are due to be closed or replaced. A ready one that has
/// ended is only replaced then, or when the next call comes: a relay that ends all that go
/// through it could otherwise have the client build one after the other.
const TIDY_INTERVAL: Duration = Duration::from_secs(5);

/// No exit relay allows the destination port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no exit relay allows the destination port")]
pub struct NoExit;

into_error!(NoExit);

/// Tells whether an exit relay allows a port.
pub type Allows = Box<dyn Fn(u16) -> bool + Send + Sync>;

/// Builds the circuits of a [`Pool`].
pub trait Builder: Send + Sync + 'static {
    /// Builds a circuit whose exit allows the port, or both 80 and 443 if that is `None`. The
    /// result also has what tells which ports the exit allows.
    ///
    /// This runs several times at once. There is no limit for how long it takes, and after an
    /// error it is called again.
    fn build(&self, port: Option<u16>) -> impl Future<Output = Result<(Arc<Circuit>, Allows)>> + Send;

    /// Reports whether there is any exit that allows the port. The pool does not ask for the web
    /// ports, 80 and 443.
    fn has_exit(&self, port: u16) -> bool;
}

/// Describes a stream that needs a circuit.
#[derive(Clone, Default)]
pub struct Request {
    /// The destination, a name or an address.
    pub host: String,
    /// The port of the destination, or `None` if there is none, as for looking up a name.
    pub port: Option<u16>,
    /// Keeps the stream apart from all streams with another value or none: they never share a
    /// circuit. Streams with the same value share one, whatever their host, if its exit takes
    /// them all.
    pub isolation: Option<String>,
    /// Circuits that the stream has been tried on already.
    pub avoid: Vec<Arc<Circuit>>,
}

/// Keeps a few circuits ready, and assigns streams to circuits.
///
/// Streams that ask for isolation get a circuit of their own, or an error. For the others, the
/// same host reuses the same circuit, and different hosts share up to three.
///
/// A circuit gets no new streams once 10 minutes have passed since the first one, so that no exit
/// sees all that somebody does. C Tor does the same. The circuit ends some time after its last
/// stream.
///
/// The pool replaces circuits until it has not been used for half an hour to an hour. The next
/// call after that has to wait for one.
///
/// When the pool is dropped, all its circuits end, also those with streams.
pub struct Pool {
    shared: Arc<Shared>,
    has_exit: Box<dyn Fn(u16) -> bool + Send + Sync>,
    _upkeep: AbortOnDropHandle<()>,
}

struct Shared {
    state: Mutex<State>,
    /// Tells the task that there may be something to build.
    changed: Notify,
}

/// What became of a stream, for [`Pool::report`].
#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    /// It was opened.
    Opened,
    /// The exit has answered, but the stream was not opened.
    Answered,
    /// The exit had not answered when the caller stopped waiting, which it began to do at the
    /// given time. That can be the fault of the destination or, if it waited only briefly, of
    /// nobody. Once a destination has been without an answer for 10 seconds, streams to it go on
    /// another circuit. After several hosts without any answer in between, the circuit gets no
    /// new streams at all.
    Unanswered { since: Instant },
    /// The exit does not connect to the destination. Streams to it go on another circuit from
    /// now on.
    Refused,
    /// The exit could not resolve the name of the host. If another one could (`elsewhere`),
    /// streams to the destination go on another circuit from now on. Otherwise there may be no
    /// such name. After too many different names, the circuit gets no new streams at all.
    Unresolved { elsewhere: bool },
    /// The circuit does not respond. It gets no new streams.
    Broken,
}

impl Pool {
    /// Returns a pool, which begins to build circuits at once. This has to be called in a tokio
    /// runtime.
    pub fn new(builder: impl Builder) -> Pool {
        Pool::with_limits(builder, SIZE, MAX_EXTRA)
    }

    /// Returns a pool with other limits than [`SIZE`] and [`MAX_EXTRA`].
    pub(crate) fn with_limits(builder: impl Builder, size: usize, max_extra: usize) -> Pool {
        let shared = Arc::new(Shared { state: Mutex::new(State::new(size, max_extra)), changed: Notify::new() });
        let builder = Arc::new(builder);
        let upkeep = AbortOnDropHandle::new(tokio::spawn(shared.clone().keep_up(builder.clone())));
        Pool { shared, has_exit: Box::new(move |port| builder.has_exit(port)), _upkeep: upkeep }
    }

    /// Returns the circuit for a new stream. Open the stream right away, because a circuit
    /// without streams can be closed after a few seconds.
    ///
    /// If there is no circuit yet, this waits for up to `limit`. The future can be dropped at any
    /// time. If a circuit is still built for it, that is there for the next call.
    ///
    /// The error has [`NoExit`] in it if no exit allows the port.
    pub async fn assign(&self, request: &Request, limit: Duration) -> Result<Arc<Circuit>> {
        let has_exit = state::unusual(request.port).is_none_or(|port| (self.has_exit)(port));
        let start = Instant::now();
        let share_at = start + SHARE_AFTER;
        let mut wanted = None; // The last one is kept while picking again, so that the call keeps its place
        loop {
            let left = limit.saturating_sub(start.elapsed());
            let share = left.is_zero() || Instant::now() >= share_at;
            let why = match self.update(|state| state.pick(request, has_exit, share))? {
                Pick::Circuit(circuit) => return Ok(circuit),
                Pick::Wait(want) if !left.is_zero() => {
                    tokio::select! {
                        _ = wanted.insert(want).changed() => {}
                        () = sleep(left) => {}
                        () = sleep_until(share_at), if !share => {}
                    }
                    continue;
                }
                Pick::Later(_) if !left.is_zero() => {
                    sleep(left.min(LIMIT_RETRY)).await;
                    continue;
                }
                Pick::Wait(_) => self.update(|state| state.why_none(request.port)),
                Pick::Later(limit) => Error::msg(limit),
            };
            return Err(why.context("no circuits available"));
        }
    }

    /// Notes what became of a stream for `request` on the circuit. Later streams get other
    /// circuits if that is the fault of the exit.
    pub(crate) fn report(&self, request: &Request, circuit: &Arc<Circuit>, outcome: Outcome) {
        self.update(|state| state.report(request, circuit, outcome));
    }

    fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let result = change(&mut self.shared.state.lock().unwrap());
        self.shared.changed.notify_one();
        result
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.shared.state.lock().unwrap().close();
    }
}

impl Shared {
    /// Builds circuits, and closes those that are not needed any more.
    async fn keep_up(self: Arc<Self>, builder: Arc<impl Builder>) {
        let mut builds = JoinSet::new();
        let mut tidy_at = Instant::now();
        loop {
            let retry_at = {
                let mut state = self.state.lock().unwrap();
                while let Some(port) = state.next_build() {
                    let builder = builder.clone();
                    let build = builds.spawn(async move { builder.build(port).await });
                    state.build_started(build.id(), port);
                }
                state.retry_at()
            };
            tokio::select! {
                Some(result) = builds.join_next_with_id() => {
                    let (id, result) = result.unwrap_or_else(|panic| (panic.id(), Err(Error::new(panic))));
                    self.state.lock().unwrap().build_ended(id, result);
                }
                () = self.changed.notified() => {}
                () = sleep_until(retry_at), if retry_at > Instant::now() => {}
                () = sleep_until(tidy_at) => {
                    self.state.lock().unwrap().tidy();
                    tidy_at = Instant::now() + TIDY_INTERVAL;
                }
            }
        }
    }
}
