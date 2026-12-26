//! Streams to onion services, and the circuits that they share.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until};

use super::client::User;
use crate::circuit::Circuit;
use crate::error::{Result, find_in};
use crate::stream::{self, EndError};

/// How long the circuit of a stream that a caller has closed stays open. Relays drop what is still queued on a
/// circuit when it is closed, so the service could miss the end of what the application sent. Up to 500 cells,
/// or 250 kB, can be on their way.
const CIRCUIT_LINGER: Duration = Duration::from_secs(2 * 60);
/// How many circuits can stay open only for that before the oldest is closed early.
const MAX_LINGERING: usize = 64;

/// A connection to a port of an onion service. It ends when this is dropped.
///
/// Reading and writing are as for [`stream::Stream`], except that reading also reports the end of the data if the
/// service gives the reason [`MISC`](EndError::MISC). Services that run Arti give it when the destination closes
/// the connection normally, but after a reset too, so data that was cut off cannot be told apart from all of it.
pub struct Stream {
    inner: stream::Stream,
    circuit: Arc<SharedCircuit>,
    _user: User,
    /// Reading has come to an end, so the service takes no more data.
    has_ended: bool,
}

impl Stream {
    pub(super) fn new(inner: stream::Stream, circuit: Arc<SharedCircuit>, user: User) -> Stream {
        Stream { inner, circuit, _user: user, has_ended: false }
    }
}

impl AsyncRead for Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.remaining();
        let result = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        self.has_ended |= result.is_err() || (before > 0 && buf.remaining() == before);
        Poll::Ready(match result {
            Err(err) if find_in::<EndError>(&err).is_some_and(|end| end.reason == EndError::MISC) => Ok(()),
            result => result,
        })
    }
}

impl AsyncWrite for Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.has_ended {
            *self.circuit.linger_until.lock().unwrap() = Some(Instant::now() + CIRCUIT_LINGER);
        }
    }
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

/// The circuit to a service. When the last one who uses it drops this, the circuit ends, or it lingers.
pub(super) struct SharedCircuit {
    circuit: Arc<Circuit>,
    /// Until then, the service may not have got all data of a stream that was closed.
    linger_until: Mutex<Option<Instant>>,
    lingering: Arc<Lingering>,
}

impl SharedCircuit {
    pub(super) fn new(circuit: Arc<Circuit>, lingering: Arc<Lingering>) -> SharedCircuit {
        SharedCircuit { circuit, linger_until: Mutex::new(None), lingering }
    }

    pub(super) fn accepts_streams(&self) -> bool {
        self.circuit.accepts_streams()
    }

    /// Opens a stream to a port of the service. The host is left empty: services look only at the port
    /// (rend-spec).
    pub(super) async fn begin(&self, port: u16, limit: Duration) -> Result<stream::Stream> {
        stream::Stream::begin(&self.circuit, &format!(":{port}"), limit).await
    }
}

impl Drop for SharedCircuit {
    fn drop(&mut self) {
        let until = self.linger_until.get_mut().unwrap().filter(|until| *until > Instant::now());
        if let Some(until) = until {
            self.lingering.add(self.circuit.clone(), until);
        }
    }
}

/// The circuits that stay open although nobody uses them any more.
pub(super) struct Lingering {
    runtime: Handle,
    /// One for each circuit, the oldest first.
    tasks: Mutex<VecDeque<AbortHandle>>,
}

impl Lingering {
    /// This has to be called in a tokio runtime.
    pub(super) fn new() -> Lingering {
        Lingering { runtime: Handle::current(), tasks: Mutex::default() }
    }

    /// Ends the circuit at that time, or as soon as there are too many others.
    fn add(&self, circuit: Arc<Circuit>, until: Instant) {
        let linger = async move {
            tokio::select! {
                () = sleep_until(until) => {}
                () = circuit.ended() => {}
            }
        };
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push_back(self.runtime.spawn(linger).abort_handle());
        if tasks.len() > MAX_LINGERING
            && let Some(oldest) = tasks.pop_front()
        {
            oldest.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::testing::Relays;
    use crate::link::testing::{FakeRelay, settle};

    /// Of more than 64 circuits that linger, the oldest end early. Those that wait for no data end at once.
    #[tokio::test(start_paused = true)]
    async fn limit_of_lingering_circuits() {
        let (link, from, to) = FakeRelay::new().link().await;
        let (link, mut relays) = (link.into(), Relays::new(from, to));
        let mut circuits = Vec::new();
        for _ in 0..75 {
            circuits.push(relays.add_circuit(&link, 1).await.finish());
        }
        let all: Vec<_> = circuits.iter().map(Arc::downgrade).collect();
        let open = || -> Vec<_> { (0..75).filter(|n| all[*n].strong_count() > 0).collect() };

        let lingering = Arc::new(Lingering::new());
        for (n, circuit) in circuits.into_iter().enumerate() {
            let shared = SharedCircuit::new(circuit, lingering.clone());
            let time = [Some(CIRCUIT_LINGER), Some(Duration::ZERO), None][n.saturating_sub(59) % 3];
            *shared.linger_until.lock().unwrap() = time.map(|time| Instant::now() + time);
        }
        settle().await;
        assert_eq!(open(), Vec::from_iter((1..60).chain([62, 65, 68, 71, 74])));
        sleep_until(Instant::now() + CIRCUIT_LINGER).await;
        settle().await;
        assert!(open().is_empty());
    }
}
