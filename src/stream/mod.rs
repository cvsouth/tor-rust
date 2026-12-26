//! Opens connections through a circuit, to destinations on the internet or to the directory
//! server of the circuit's last relay.

mod resolve;
#[cfg(test)]
mod tests;

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::time::{Instant, Sleep, sleep, timeout};
use tokio_util::sync::{PollSemaphore, WaitForCancellationFutureOwned};

pub use resolve::{NotFound, resolve, resolve_ptr};

use crate::circuit::relay::{self, RelayCell};
use crate::circuit::{Circuit, MAX_DATA_LEN, NoAnswer, STREAM_SENDME_EVERY, StreamWindow};
use crate::error::{Context as _, Error, Result, bail, into_error};
use crate::link::{BulkWaiter, Sent, Silent};
use crate::onion::is_onion_address;

/// How long to wait for the relay to open a stream or to resolve a name, if there is no reason
/// for another limit.
pub const BEGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// How many cells a write hands to the link at once. They make a TLS record of about 4 kB, like
/// those of C Tor. Whatever else is to be sent on the link waits for all of them, so there
/// should not be more.
const MAX_CELLS_PER_WRITE: usize = 8;

/// The relay did not open the stream, or ended it for any reason other than that the destination
/// has closed it normally. Data may be missing then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("stream ended early: RELAY_END reason={reason} ({})", self.name())]
pub struct EndError {
    /// The reason that the relay gives (tor-spec, "Closing streams").
    pub reason: u8,
}

into_error!(EndError);

#[allow(missing_docs)] // They are those of tor-spec
impl EndError {
    /// The reason that relays give when they have no better one, and the only one that clients
    /// give.
    pub const MISC: u8 = 1;
    pub const RESOLVE_FAILED: u8 = 2;
    pub const CONNECT_REFUSED: u8 = 3;
    pub const EXIT_POLICY: u8 = 4;
    pub const DESTROY: u8 = 5;
    pub const DONE: u8 = 6;
    pub const TIMEOUT: u8 = 7;
    pub const NO_ROUTE: u8 = 8;
    pub const HIBERNATING: u8 = 9;
    pub const INTERNAL: u8 = 10;
    pub const RESOURCE_LIMIT: u8 = 11;
    pub const CONN_RESET: u8 = 12;
    pub const TOR_PROTOCOL: u8 = 13;
    pub const NOT_DIRECTORY: u8 = 14;

    fn name(&self) -> &'static str {
        const NAMES: [&str; 15] = [
            "none",
            "MISC",
            "RESOLVEFAILED",
            "CONNECTREFUSED",
            "EXITPOLICY",
            "DESTROY",
            "DONE",
            "TIMEOUT",
            "NOROUTE",
            "HIBERNATING",
            "INTERNAL",
            "RESOURCELIMIT",
            "CONNRESET",
            "TORPROTOCOL",
            "NOTDIRECTORY",
        ];
        NAMES.get(usize::from(self.reason)).unwrap_or(&"unknown")
    }

    /// Reads END. Without a reason, it counts as MISC.
    fn from_message(end: &RelayCell) -> EndError {
        EndError { reason: end.data().first().copied().unwrap_or(EndError::MISC) }
    }
}

/// A connection through a circuit. It ends when this is dropped.
///
/// Reading only reports the end of the data if the relay has reported that the destination
/// closed the connection normally. If the stream or its circuit ended in any other way, there is
/// an error of the kind [`UnexpectedEof`](io::ErrorKind::UnexpectedEof), because data may be
/// missing. It has an [`EndError`] in it if the relay gave another reason.
///
/// Writing waits while the relay has not acknowledged what was sent before. There is no time
/// limit on that, because the receiver may just be slow. Once the relay has ended the stream, or
/// the circuit has ended, there is an error of the kind [`BrokenPipe`](io::ErrorKind::BrokenPipe).
/// Data that arrived before that can still be read.
///
/// Tor cannot close a stream in one direction only, so shutting it down only waits until
/// everything was sent.
pub struct Stream {
    id: u16,
    circuit: Arc<Circuit>,

    cells: mpsc::Receiver<RelayCell>,
    /// What it takes to wait for CONNECTED; `None` when that has arrived.
    connecting: Option<Connecting>,
    /// A DATA cell, and how much of it was read already.
    current: Option<(RelayCell, usize)>,
    /// How many DATA cells were taken from the queue since the last SENDME.
    received: usize,
    /// How the stream has ended for the reader.
    end: Option<End>,

    window: Arc<StreamWindow>,
    ended: Pin<Box<WaitForCancellationFutureOwned>>,
    stream_window: PollSemaphore,
    circuit_window: PollSemaphore,
    /// What the next write has taken from both.
    taken: Taken,
    bulk: BulkWaiter,
    /// The last write.
    sending: Option<Sent>,
}

#[derive(Default)]
struct Connecting {
    /// How long to wait. It begins when somebody waits.
    limit: Duration,
    /// How much of that it took to send the request.
    used: Duration,
    waiting: Option<Pin<Box<Sleep>>>,
    silent: Option<Pin<Box<WaitForCancellationFutureOwned>>>,
}

#[derive(Default)]
struct Taken {
    stream: Option<OwnedSemaphorePermit>,
    circuit: Option<OwnedSemaphorePermit>,
}

#[derive(Clone)]
enum End {
    Done,
    /// The kind of the error, and the error.
    Failed(io::ErrorKind, Error),
}

impl End {
    fn result(&self) -> io::Result<()> {
        match self {
            End::Done => Ok(()),
            End::Failed(kind, err) => Err(io::Error::new(*kind, err.clone())),
        }
    }
}

impl Stream {
    /// Opens a stream to a target, `host:port`, through the circuit. If the relay does not
    /// answer within `limit`, the error has [`NoAnswer`] in it, and if it refuses, an
    /// [`EndError`].
    ///
    /// The circuit's last relay learns the target. Names that end in `.onion` are refused, which
    /// no relay must learn: use the `onion` module for those. Other targets go to the relay as
    /// they are, also names and addresses of a local network.
    pub async fn begin(circuit: &Arc<Circuit>, target: &str, limit: Duration) -> Result<Stream> {
        if target.contains('\0') {
            bail!("target contains a NUL"); // The relay would only read up to it
        }
        if is_onion_address(target) {
            bail!("target is a .onion name, which an exit relay must not learn");
        }
        let flags = begin_flags(circuit, target);
        let mut body = [target.as_bytes(), &[0]].concat();
        if flags != 0 {
            body.extend(flags.to_be_bytes());
        }
        Stream::open(circuit, relay::BEGIN, &body, limit).await
    }

    /// Opens a stream to the directory server of the circuit's last relay.
    pub async fn begin_dir(circuit: &Arc<Circuit>, limit: Duration) -> Result<Stream> {
        Stream::open(circuit, relay::BEGIN_DIR, &[], limit).await
    }

    /// Does the same as [`Stream::begin_dir`], but does not wait for the answer: the first read
    /// does. So the request can go out right behind BEGIN_DIR, which saves a round trip. C Tor
    /// does the same for its directory requests.
    pub async fn begin_dir_early(circuit: &Arc<Circuit>) -> Result<Stream> {
        Stream::request(circuit, relay::BEGIN_DIR, &[], BEGIN_TIMEOUT).await
    }

    async fn open(circuit: &Arc<Circuit>, command: u8, body: &[u8], limit: Duration) -> Result<Stream> {
        let mut stream = Stream::request(circuit, command, body, limit).await?;
        std::future::poll_fn(|cx| stream.poll_connected(cx)).await?;
        Ok(stream)
    }

    /// Sends the relay a command with a new stream ID. The answer arrives on the stream. `limit`
    /// is for both, as an upload can block the line to the relay for long. If this or the result is
    /// dropped, the relay is told to end the stream: it may still be connecting, and would keep the
    /// stream open for nobody.
    async fn request(circuit: &Arc<Circuit>, command: u8, body: &[u8], limit: Duration) -> Result<Stream> {
        if body.len() > MAX_DATA_LEN {
            bail!("the target is too long");
        }
        let parts = circuit.open_stream().context("open stream")?;
        let silent = circuit.silent().map(|silent| Box::pin(silent.clone().cancelled_owned()));
        let mut stream = Stream {
            id: parts.id,
            circuit: circuit.clone(),
            cells: parts.cells,
            connecting: Some(Connecting { limit, silent, ..Connecting::default() }),
            current: None,
            received: 0,
            end: None,
            ended: Box::pin(parts.window.ended.clone().cancelled_owned()),
            stream_window: PollSemaphore::new(parts.window.free.clone()),
            circuit_window: PollSemaphore::new(circuit.window().clone()),
            window: parts.window,
            taken: Taken::default(),
            bulk: BulkWaiter::default(),
            sending: None,
        };
        let start = Instant::now();
        let sent = timeout(limit, circuit.request(command, stream.id, body)).await;
        let sent = sent.unwrap_or_else(|_| Err(too_late(limit)));
        sent.map_err(|err| if err.is::<Silent>() { err.marked(NoAnswer) } else { err })
            .with_context(|| format!("send relay command {command}"))?;
        if let Some(connecting) = &mut stream.connecting {
            connecting.used = start.elapsed();
        }
        Ok(stream)
    }

    /// The circuit that it is on.
    pub fn circuit(&self) -> &Arc<Circuit> {
        &self.circuit
    }

    /// Waits for the first cell on the stream.
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<Result<RelayCell>> {
        if let Poll::Ready(cell) = self.cells.poll_recv(cx) {
            return Poll::Ready(cell.ok_or_else(|| Error::msg("the circuit has ended")));
        }
        let connecting = self.connecting.get_or_insert_default();
        if let Some(silent) = &mut connecting.silent
            && silent.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(Error::new(Silent).marked(NoAnswer)));
        }
        let Connecting { limit, used, waiting, .. } = connecting;
        ready!(waiting.get_or_insert_with(|| Box::pin(sleep(limit.saturating_sub(*used)))).as_mut().poll(cx));
        Poll::Ready(Err(too_late(*limit)))
    }

    /// Waits for CONNECTED, or for END.
    fn poll_connected(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let answer = ready!(self.poll_answer(cx)).context("wait for CONNECTED")?;
        Poll::Ready(match answer.command() {
            relay::CONNECTED => {
                self.connecting = None;
                Ok(())
            }
            relay::END => Err(Error::new(EndError::from_message(&answer)).context("stream rejected")),
            command => Err(Error::msg(format!("unexpected relay command {command} while waiting for CONNECTED"))),
        })
    }

    /// Notes that a DATA cell was taken from the queue.
    fn count_received(&mut self, cell: &RelayCell) {
        self.received += 1;
        // If the relay has ended the stream, it has already sent everything it is going to send.
        if self.received == STREAM_SENDME_EVERY {
            self.received = 0;
            if !self.window.ended.is_cancelled() {
                // If this fails, the circuit has ended, which the reader hears of later. Nobody
                // has to wait until it is sent.
                let _ = self.circuit.send(relay::SENDME, self.id, &cell.sendme());
            }
        }
    }

    /// Notes how the stream has ended, from the cell after the last DATA.
    fn note_end(&mut self, cell: Option<RelayCell>) {
        let failed = |err| End::Failed(io::ErrorKind::UnexpectedEof, err);
        self.end = Some(match cell {
            None => failed(Error::msg("the circuit has ended before the stream")),
            Some(cell) if cell.command() == relay::END => match EndError::from_message(&cell) {
                EndError { reason: EndError::DONE } => End::Done,
                end => failed(end.into()),
            },
            Some(cell) => End::Failed(
                io::ErrorKind::InvalidData,
                Error::msg(format!("unexpected relay command {}", cell.command())),
            ),
        });
    }

    /// Waits for the last write.
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(sending) = &mut self.sending {
            let result = ready!(Pin::new(sending).poll(cx));
            self.sending = None;
            result.map_err(|err| broken_pipe(err.context("send DATA")))?;
        }
        Poll::Ready(Ok(()))
    }

    /// Takes room for one cell from both windows, and for more if there is some right away, up to
    /// `wanted`. Returns how much it has.
    fn poll_windows(&mut self, wanted: usize, cx: &mut Context<'_>) -> Poll<usize> {
        const OPEN: &str = "windows are never closed";
        let Taken { stream, circuit } = &mut self.taken;
        let stream = match stream {
            Some(permit) => permit,
            None => stream.insert(ready!(self.stream_window.poll_acquire(cx)).expect(OPEN)),
        };
        let circuit = match circuit {
            Some(permit) => permit,
            None => circuit.insert(ready!(self.circuit_window.poll_acquire(cx)).expect(OPEN)),
        };
        while circuit.num_permits() < wanted {
            let more = self.window.free.clone().try_acquire_owned().ok();
            let Some((more, too)) = more.zip(self.circuit.window().clone().try_acquire_owned().ok()) else { break };
            stream.merge(more);
            circuit.merge(too);
        }
        Poll::Ready(circuit.num_permits())
    }
}

fn too_late(limit: Duration) -> Error {
    Error::msg(format!("the limit was {limit:?}")).marked(NoAnswer)
}

fn broken_pipe(err: Error) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, err)
}

impl AsyncRead for Stream {
    /// Waits for data only if there is none. Otherwise it returns what has arrived, as far as
    /// there is room, but not always all of it.
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        while buf.remaining() > 0 {
            if let Some((cell, read)) = &mut this.current {
                let rest = &cell.data()[*read..];
                let len = rest.len().min(buf.remaining());
                buf.put_slice(&rest[..len]);
                *read += len;
                if len == rest.len() {
                    this.current = None;
                }
                continue;
            }
            let has_data = buf.filled().len() > before;
            // If a SENDME is due for the next cell, it must not be taken yet. That would tell the
            // relay that the caller is done with the data before it, and to send more.
            if has_data && (this.end.is_some() || this.received == STREAM_SENDME_EVERY - 1) {
                break;
            }
            if let Some(end) = &this.end {
                return Poll::Ready(end.result());
            }
            if this.connecting.is_some() {
                if let Err(err) = ready!(this.poll_connected(cx)) {
                    this.end = Some(End::Failed(io::ErrorKind::UnexpectedEof, err));
                }
                continue;
            }
            match this.cells.poll_recv(cx) {
                Poll::Ready(Some(cell)) if cell.command() == relay::DATA => {
                    this.count_received(&cell);
                    this.current = Some((cell, 0));
                }
                Poll::Ready(cell) => this.note_end(cell),
                Poll::Pending if has_data => break,
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    /// Takes as much as makes up to 8 cells. Cells that can be sent right away go to the link
    /// together, but this never waits in order to fill more of them.
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(broken_pipe(Error::msg(
                "the relay has ended the stream, or the circuit has ended",
            ))));
        }
        ready!(this.poll_sent(cx))?;
        let wanted = data.len().div_ceil(MAX_DATA_LEN).min(MAX_CELLS_PER_WRITE);
        let cells = ready!(this.poll_windows(wanted, cx)).min(wanted);
        let bulk = match cells {
            1 => None,
            _ => Some(ready!(this.bulk.poll(this.circuit.bulk(), cx))),
        };

        let len = data.len().min(cells * MAX_DATA_LEN);
        // This comes first, as the relay can acknowledge them at once.
        *this.window.unacknowledged.lock().unwrap() += cells;
        for permits in [&mut this.taken.stream, &mut this.taken.circuit] {
            permits.as_mut().and_then(|permits| permits.split(cells)).expect("there are as many").forget();
            permits.take_if(|permits| permits.num_permits() == 0);
        }
        this.sending = Some(this.circuit.send_data(this.id, &data[..len], bulk).map_err(broken_pipe)?);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_sent(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_sent(cx)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.circuit.close_stream(self.id, &[EndError::MISC]);
    }
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Stream({} on {:?})", self.id, self.circuit)
    }
}

/// Lets the exit use an IPv6 address if the target is a host name (tor-spec, "Opening streams").
/// Without it, names that have no other address do not work.
const IPV6_OK: u32 = 1;
const IPV4_NOT_OK: u32 = 2;

/// Returns the flags for BEGIN. Every exit sees them, so they are the ones that C Tor sends with
/// its default settings.
fn begin_flags(circuit: &Circuit, target: &str) -> u32 {
    let Some((host, port)) = target.rsplit_once(':').filter(|(host, _)| !host.is_empty()) else {
        return 0; // An onion service, which only gets the port
    };
    let mut flags = match host.trim_matches(['[', ']']).parse() {
        Ok(IpAddr::V4(_)) => return 0,
        Ok(IpAddr::V6(_)) => IPV4_NOT_OK,
        Err(_) => 0,
    };
    if port.parse().is_ok_and(|port| circuit.exit_allows_ipv6(port)) {
        flags |= IPV6_OK;
    }
    flags
}
