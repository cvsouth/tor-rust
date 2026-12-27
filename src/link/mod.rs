//! Makes TLS connections to relays and carries the cells of circuits over them. Use [`Links`]
//! for connections to entry guards: it shares the connection between circuits. Every link
//! makes sure of the relay's identity.

mod bulk;
mod certs;
mod conn;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz;
mod links;
mod padding;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
mod tls;
mod watch;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub(crate) use bulk::{Bulk, BulkPermit, BulkWaiter};
pub use conn::Io;
pub use links::{Links, Share};

use crate::cell::{self, Cell};
use crate::error::{Context as _, Error, Result, bail};
use crate::internal::{BoxFuture, clock, outgoing};
use conn::Conn;
use padding::Padding;
use watch::{OnSilent, Watch};

/// How many cells can wait for a circuit to read them. A relay may send 1000 DATA cells before
/// it needs a circuit-level SENDME, which the circuit only sends as it reads. The rest is room
/// for the other cells of its streams. So a relay that keeps to the protocol never fills the
/// queue.
const CIRCUIT_QUEUE_LEN: usize = 1500;

/// How long to wait for a TCP connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the whole handshake may take after the connection was accepted.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a relay may send nothing at all during the handshake, where each step needs an
/// answer. The time that it took to connect is added, as an answer takes that long too: it can
/// be seconds on a slow line that is busy.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one write to a relay may take before the link is treated as dead. A write only
/// waits while the system holds as much as it may (see [`conn::limit_unsent`]), and it goes on
/// once part of that has been sent. So this is a limit on making no progress at all, not on how
/// long a transfer takes. It leaves uploads time for outages that TCP recovers from. If somebody
/// waits for an answer meanwhile, the link is closed earlier (see [`watch::DEAD_AFTER`]).
const WRITE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How long a link that was closed goes on writing what was to be sent before.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// What a link leads to. Circuits only share a link if all of it is equal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Relay {
    /// The address and OR port.
    pub addr: SocketAddr,
    /// The SHA-1 of the RSA identity key. The relay has to prove that it has it if
    /// `ed25519_id` is not known.
    pub rsa_id: Option<[u8; 20]>,
    /// The Ed25519 identity key. If it is known, the relay has to prove that it has it.
    pub ed25519_id: Option<[u8; 32]>,
    /// Accepts whoever answers at `addr` if neither of them is known, for a bridge that the user
    /// knows only the address of. The link says who it was.
    pub any_identity: bool,
    /// How long the handshake may take when there is a connection; `None` for 30 seconds. A
    /// pluggable transport can say much too early that there is one.
    pub handshake_timeout: Option<Duration>,
}

/// Opens a connection to a relay at an address.
type Dial = dyn Fn(SocketAddr) -> BoxFuture<io::Result<Box<dyn Io>>> + Send + Sync;

fn dial_tcp(addr: SocketAddr) -> BoxFuture<io::Result<Box<dyn Io>>> {
    Box::pin(async move {
        let stream = outgoing::tcp(addr, CONNECT_TIMEOUT).await?;
        Ok(Box::new(conn::limit_unsent(stream)) as Box<dyn Io>)
    })
}

/// The link has not delivered anything for some time although it should have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("nothing arrives from the guard")]
pub struct Silent;

/// A connection to a relay. It closes when this is dropped.
#[derive(Debug)]
pub struct Link {
    channel: Arc<Channel>,
}

/// What is known about the relay of a link after the handshake.
#[derive(Debug, Clone)]
struct Info {
    addr: SocketAddr,
    version: u16,
    ed25519_id: [u8; 32],
    rsa_id: Option<[u8; 20]>,
}

/// What a link gets from the [`Links`] that it belongs to.
#[derive(Default)]
struct Options {
    /// Has the link notice when it has died.
    watch: Option<OnSilent>,
    padding: Arc<Mutex<padding::Params>>,
}

/// The part of a link that its tasks and circuits share. It does not keep the link open.
pub(crate) struct Channel {
    info: Info,
    /// The circuits on the link. `None` when it has ended.
    circuits: Mutex<Option<HashMap<u32, CircuitEntry>>>,
    queue: mpsc::UnboundedSender<Request>,
    /// How many requests are in the queue or being written.
    queued: AtomicUsize,
    bulk: Arc<Bulk>,
    /// Cancelled when the link is closed or has died.
    done: CancellationToken,
    /// Whether the link ended, or went silent, without the relay being told.
    lost: AtomicBool,
    watch: Option<Watch>,
    padding: Padding,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.info.fmt(f)
    }
}

/// Cells to be written at once.
struct Request {
    cells: Vec<u8>,
    sent: Option<oneshot::Sender<Result<()>>>,
    /// It is given back when the cells were written.
    _bulk: Option<BulkPermit>,
}

impl Link {
    /// Connects to a relay and performs the handshake. It fails if another relay answers.
    pub async fn connect(relay: &Relay) -> Result<Link> {
        Link::open(relay, &dial_tcp, Options::default()).await
    }

    /// Connects with `dial` and performs the handshake.
    async fn open(relay: &Relay, dial: &Dial, options: Options) -> Result<Link> {
        relay.check_known()?; // Without telling anybody that we are there
        debug!(addr = %relay.addr, "connecting");
        let began = Instant::now();
        let io = dial(relay.addr).await.context("tcp dial")?;
        let answer = relay.handshake_timeout.unwrap_or(ANSWER_TIMEOUT + began.elapsed());
        let (conn, in_handshake) = Conn::new(io, answer);
        let limit = relay.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT);
        let result = timeout(limit, handshake(conn, relay, options)).await;
        in_handshake.store(false, Ordering::Relaxed);
        result.unwrap_or_else(|_| bail!("the handshake took longer than {limit:?}"))
    }

    /// Starts a link after the handshake.
    fn start<R, W>(from: cell::Reader<R>, to: W, info: Info, options: Options) -> Link
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (queue, requests) = mpsc::unbounded_channel();
        let channel = Arc::new(Channel {
            padding: Padding::new(info.version, options.padding),
            info,
            circuits: Mutex::new(Some(HashMap::new())),
            queue,
            queued: AtomicUsize::new(0),
            bulk: Arc::default(),
            done: CancellationToken::new(),
            lost: AtomicBool::new(false),
            watch: options.watch.map(Watch::new),
        });
        tokio::spawn(channel.clone().read(from));
        tokio::spawn(channel.clone().write(to, requests));
        tokio::spawn(channel.clone().run_timers());
        Link { channel }
    }

    /// The Ed25519 identity, which the relay has proved.
    pub fn ed25519_id(&self) -> [u8; 32] {
        self.channel.info.ed25519_id
    }

    /// The RSA identity, if the relay has proved it.
    pub fn rsa_id(&self) -> Option<[u8; 20]> {
        self.channel.info.rsa_id
    }

    /// The address and OR port that it is connected to.
    pub fn addr(&self) -> SocketAddr {
        self.channel.info.addr
    }

    /// Closes the connection, with all circuits on it.
    pub fn close(&self) {
        self.channel.done.cancel();
    }

    /// Reports whether the link was closed or has died.
    pub fn is_closed(&self) -> bool {
        self.channel.done.is_cancelled()
    }

    /// Returns when the link was closed or has died.
    pub async fn closed(&self) {
        self.channel.done.cancelled().await;
    }

    /// What the circuits use of the link.
    pub(crate) fn channel(&self) -> &Arc<Channel> {
        &self.channel
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.close();
    }
}

/// Completes when the cells were sent, or with an error if the link has ended before that.
pub(crate) struct Sent(oneshot::Receiver<Result<()>>);

impl Future for Sent {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(ready!(Pin::new(&mut self.0).poll(cx)).unwrap_or_else(|_| bail!("the link is closed")))
    }
}

struct CircuitEntry {
    cells: mpsc::Sender<Cell>,
    overflowed: Arc<AtomicBool>,
}

/// The ID of a circuit on a link. The link has no circuit with this ID any more when it is
/// dropped.
pub(crate) struct CircuitId {
    id: u32,
    channel: Arc<Channel>,
}

impl CircuitId {
    pub(crate) fn get(&self) -> u32 {
        self.id
    }
}

impl Drop for CircuitId {
    fn drop(&mut self) {
        if let Some(circuits) = &mut *self.channel.circuits.lock().unwrap() {
            circuits.remove(&self.id);
        }
    }
}

/// The cells that arrive for a circuit.
pub(crate) struct CircuitCells {
    cells: mpsc::Receiver<Cell>,
    overflowed: Arc<AtomicBool>,
}

impl CircuitCells {
    /// Returns the next cell. Cells that had arrived when the link died are still returned,
    /// before `None`. It can be dropped without losing one.
    pub(crate) async fn recv(&mut self) -> Option<Cell> {
        let cell = self.cells.recv().await?;
        // The relay does not keep to the protocol, and what came after these cells is lost.
        (!self.overflowed.load(Ordering::Relaxed)).then_some(cell)
    }
}

impl Channel {
    /// Reports whether the link was closed or has died.
    pub(crate) fn is_closed(&self) -> bool {
        self.done.is_cancelled()
    }

    /// Cancelled once the link has not delivered anything for some time although it should
    /// have. It must not be given new streams then. It is `None` if the link is not watched, as
    /// one that does not belong to [`Links`].
    pub(crate) fn silent(&self) -> Option<&CancellationToken> {
        self.watch.as_ref().map(|watch| &watch.silent)
    }

    /// Gives a new circuit an ID, and the cells that arrive for it.
    pub(crate) fn register(self: &Arc<Self>) -> Result<(CircuitId, CircuitCells)> {
        let (sender, cells) = mpsc::channel(CIRCUIT_QUEUE_LEN);
        let overflowed = Arc::new(AtomicBool::new(false));
        let mut circuits = self.circuits.lock().unwrap();
        let Some(circuits) = circuits.as_mut().filter(|_| !self.done.is_cancelled()) else {
            bail!("the link is closed");
        };
        loop {
            // The highest bit says that this end has chosen it.
            if let Entry::Vacant(entry) = circuits.entry(rand::random::<u32>() | 1 << 31) {
                let id = CircuitId { id: *entry.key(), channel: self.clone() };
                entry.insert(CircuitEntry { cells: sender, overflowed: overflowed.clone() });
                return Ok((id, CircuitCells { cells, overflowed }));
            }
        }
    }

    /// The number of circuits.
    #[cfg(test)]
    pub(crate) fn circuits_for_test(&self) -> usize {
        self.circuits.lock().unwrap().as_ref().map_or(0, HashMap::len)
    }

    fn enqueue(&self, request: Request) {
        self.queued.fetch_add(1, Ordering::Relaxed);
        // If this fails, the link has ended, and the request is dropped, which its sender sees.
        let _ = self.queue.send(request);
    }

    /// Sends cells, one after the other in `cells`. They share a TLS record and a system call.
    /// Cells are sent in the order of the calls, whether anybody waits for the result or not.
    /// Several cells need the permit from [`Channel::bulk`].
    pub(crate) fn send(&self, cells: Vec<u8>, bulk: Option<BulkPermit>) -> Sent {
        let (sent, result) = oneshot::channel();
        self.enqueue(Request { cells, sent: Some(sent), _bulk: bulk });
        Sent(result)
    }

    /// The permit for those who send several cells at once.
    pub(crate) fn bulk(&self) -> &Arc<Bulk> {
        &self.bulk
    }

    /// Has the link padded from now on until it is closed. To be called when a circuit on the
    /// link is extended: links that only serve to ask the relay itself for directory documents
    /// are not padded.
    pub(crate) fn start_padding(&self) {
        self.padding.start();
    }

    /// Sends a cell that nobody waits for.
    pub(crate) fn notify(&self, cell: Cell) {
        self.enqueue(Request { cells: cell.into_bytes(), sent: None, _bulk: None });
    }

    /// Notes the error that ends the link, and ends it. Unless one side has closed the link, the
    /// relay may not know that it has ended.
    fn end(&self, err: &Error) {
        let closed_by_relay = err.find::<io::Error>().is_some_and(|err| err.kind() == io::ErrorKind::UnexpectedEof);
        if !self.done.is_cancelled() && !closed_by_relay {
            self.lost.store(true, Ordering::Relaxed);
        }
        self.done.cancel();
    }

    /// Reads cells and hands them to their circuits. It never waits for a circuit, because that
    /// would hold up all others on the link.
    async fn read(self: Arc<Self>, mut from: cell::Reader<impl AsyncRead + Unpin>) {
        loop {
            let result = tokio::select! {
                biased;
                () = self.done.cancelled() => break,
                result = from.cell() => result,
            };
            match result {
                Ok(cell) => self.received(cell),
                Err(err) => {
                    debug!(addr = %self.info.addr, %err, "link read loop exiting");
                    self.end(&err);
                    break;
                }
            }
        }
        // The circuits hear that there will be no more cells.
        self.circuits.lock().unwrap().take();
    }

    fn received(&self, cell: Cell) {
        self.heard();
        let command = cell.command();
        self.padding.received(command);
        if matches!(command, cell::PADDING | cell::VPADDING) {
            return;
        }
        let id = cell.circuit();
        let mut circuits = self.circuits.lock().unwrap();
        let Some(circuits) = circuits.as_mut() else { return };
        let Some(circuit) = circuits.get(&id) else {
            debug!(circuit = format_args!("{id:#010x}"), command, "discarding cell for unknown circuit");
            return;
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = circuit.cells.try_send(cell) {
            warn!(
                circuit = format_args!("{id:#010x}"),
                "closing circuit: relay sent more than the circuit window allows"
            );
            circuit.overflowed.store(true, Ordering::Relaxed);
            circuits.remove(&id);
        }
    }

    /// Writes what is in the queue.
    async fn write(self: Arc<Self>, mut to: impl AsyncWrite + Unpin, mut requests: mpsc::UnboundedReceiver<Request>) {
        let closed = async {
            self.done.cancelled().await;
            sleep(CLOSE_TIMEOUT).await;
        };
        let write_all = async {
            loop {
                let request = tokio::select! {
                    biased;
                    request = requests.recv() => request.expect("self has a sender"),
                    () = self.done.cancelled() => break,
                };
                let written = timeout(WRITE_TIMEOUT, async {
                    to.write_all(&request.cells).await?;
                    to.flush().await
                });
                let result = written.await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())).context("write");
                if let Err(err) = &result {
                    // This comes before the sender hears of it, who may look for another link at
                    // once.
                    self.end(err);
                }
                let failed = result.is_err();
                self.queued.fetch_sub(1, Ordering::Relaxed);
                if let Some(sent) = request.sent {
                    let _ = sent.send(result);
                }
                if failed {
                    return;
                }
                self.padding.sent();
            }
            let _ = to.shutdown().await; // Tells the relay
        };
        tokio::select! {
            () = write_all => {}
            () = closed => {}
        }
    }

    /// Does what is to be done at some time.
    async fn run_timers(self: Arc<Self>) {
        let watch = async {
            let Some(watch) = &self.watch else { return std::future::pending().await };
            let quiet = sleep(watch::QUIET_AFTER);
            tokio::pin!(quiet);
            loop {
                tokio::select! {
                    () = watch.alarm.wait() => self.take_step(watch),
                    () = &mut quiet => quiet.as_mut().reset(Instant::now() + self.check_quiet(watch)),
                }
            }
        };
        let pad = async {
            loop {
                self.padding.alarm.wait().await;
                // If the connection is so slow that another cell is still waiting to be written,
                // that one will start the wait again.
                if self.queued.load(Ordering::Relaxed) == 0 {
                    self.notify(Cell::new(0, cell::PADDING));
                }
            }
        };
        tokio::select! {
            () = self.done.cancelled() => {}
            () = watch => {}
            () = pad => {}
        }
    }
}

/// Performs the handshake on a connection to the relay.
async fn handshake(conn: Conn, relay: &Relay, options: Options) -> Result<Link> {
    let (tls, tls_cert) = tls::connect(conn).await?;
    let (from, mut to) = split(tls);
    let mut from = cell::Reader::new(from);
    match exchange_cells(&mut from, &mut to, &tls_cert, relay).await {
        Ok(info) => {
            debug!("handshake complete");
            Ok(Link::start(from, to, info, options))
        }
        Err(err) => {
            let _ = timeout(CLOSE_TIMEOUT, to.shutdown()).await;
            Err(err)
        }
    }
}

/// Exchanges the cells of the handshake (tor-spec, "Negotiating and initializing channels").
async fn exchange_cells(
    from: &mut cell::Reader<impl AsyncRead + Unpin>,
    to: &mut (impl AsyncWrite + Unpin),
    tls_cert: &[u8],
    relay: &Relay,
) -> Result<Info> {
    send(to, &cell::versions_cell(&[4, 5])).await.context("send VERSIONS")?;
    let versions = from.versions().await.context("read VERSIONS")?;
    let version = negotiate_version(&versions)
        .ok_or_else(|| Error::msg(format!("the relay offers no known version of the link protocol: {versions:?}")))?;
    debug!(version, "version negotiated");

    let certs = expect_cell(from, cell::CERTS).await.context("read CERTS")?;
    let proved = certs::proved_identities(certs.payload(), tls_cert, clock::now()).context("validate CERTS")?;
    relay.check(&proved)?;
    debug!("certs validated"); // Who it is is not logged: it can be a bridge, which is a secret

    expect_cell(from, cell::AUTH_CHALLENGE).await.context("read AUTH_CHALLENGE")?;
    // Its content is not logged: it has our own address.
    expect_cell(from, cell::NETINFO).await.context("read NETINFO")?;
    debug!("received NETINFO");
    send(to, netinfo(relay.addr.ip()).as_bytes()).await.context("send NETINFO")?;

    Ok(Info { addr: relay.addr, version, ed25519_id: proved.ed25519, rsa_id: proved.rsa.ok() })
}

async fn send(to: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    to.write_all(bytes).await?;
    to.flush().await
}

/// Returns the best version of the link protocol that both sides know.
fn negotiate_version(offered: &[u16]) -> Option<u16> {
    offered.iter().copied().filter(|version| matches!(version, 4 | 5)).max()
}

/// Reads the next cell that is not PADDING, which must have the given command.
async fn expect_cell(from: &mut cell::Reader<impl AsyncRead + Unpin>, expected: u8) -> Result<Cell> {
    for _ in 0..100 {
        let cell = from.cell().await?;
        match cell.command() {
            cell::PADDING | cell::VPADDING => {}
            command if command != expected => bail!("expected command {expected}, got {command}"),
            _ => return Ok(cell),
        }
    }
    bail!("too much padding before command {expected}")
}

/// Returns the NETINFO cell of a client. Like that of C Tor, it has no time and no address of
/// its own, as they would help to recognize it, but the address of the relay.
fn netinfo(relay: IpAddr) -> Cell {
    let mut cell = Cell::new(0, cell::NETINFO);
    let (kind, addr) = match relay.to_canonical() {
        IpAddr::V4(ip) => (4, ip.octets().to_vec()),
        IpAddr::V6(ip) => (6, ip.octets().to_vec()),
    };
    let payload = &mut cell.payload_mut()[4..];
    payload[0] = kind;
    payload[1] = addr.len() as u8;
    payload[2..2 + addr.len()].copy_from_slice(&addr);
    cell
}
