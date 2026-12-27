//! Builds circuits through relays, and encrypts and decrypts what is sent through them.
//!
//! [`Setup`] builds a circuit, hop by hop. When that is done, it becomes a [`Circuit`], which
//! has [streams](crate::stream).

mod crypto;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz;
pub(crate) mod relay;
mod setup;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub(crate) use crypto::ServiceKeys;
pub use relay::MAX_DATA_LEN;
pub(crate) use setup::link_specifiers;
pub use setup::{CREATE_TIMEOUT, Setup};

use crate::cell::{self, Cell};
use crate::error::{Context as _, Result, bail, into_error};
use crate::link::{Bulk, BulkPermit, Channel, CircuitCells, CircuitId, Sent, Share, Silent};
use crypto::{Backward, Forward, SENDME_EVERY};
use relay::RelayCell;

/// How many DATA cells can be sent before the relay has to acknowledge the first of them.
const CIRCUIT_WINDOW: usize = 1000;
/// The same for one stream, and after how many the relay sends a SENDME for it.
pub(crate) const STREAM_WINDOW: usize = 500;
pub(crate) const STREAM_SENDME_EVERY: usize = 50;

/// How many cells can wait for a stream to read them: CONNECTED, the 500 DATA cells of a full
/// window and END. Only reading makes the relay's window grow again, so a relay that keeps to it
/// can never overflow the queue.
const STREAM_QUEUE_LEN: usize = STREAM_WINDOW + 2;

/// How long the last relay can leave all DATA that the window allows without a SENDME, until the
/// circuit gets no new streams. They could send nothing. A relay that works sends one for each
/// 50 kB, so this only is too short for an uplink that takes minutes for that.
const WINDOW_STALL: Duration = Duration::from_secs(2 * 60);

/// Nothing came back on a circuit. This need not be the fault of the relay that was asked: the
/// link to the guard may have failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no answer")]
pub struct NoAnswer;

/// The circuit was ended by a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("circuit destroyed by relay (reason={reason})")]
pub struct Destroyed {
    /// The reason that the relay gives (tor-spec, "Tearing down circuits").
    pub reason: u8,
}

into_error!(Silent);

impl Destroyed {
    /// The reason with which a relay passes on that the next one has ended the circuit.
    const FURTHER_ON: u8 = 11;

    /// Reports whether the first relay has ended the circuit, and not because the next one did.
    pub fn by_first_relay(&self) -> bool {
        self.reason != Destroyed::FURTHER_ON
    }
}

/// A circuit as its link knows it. When this is dropped, the relay is told that the circuit has
/// ended, unless it has said so itself. Then the ID can be used again, and the share in the link
/// is given up.
struct OnLink {
    id: CircuitId,
    share: Share,
    ended_by_relay: bool,
}

impl Drop for OnLink {
    fn drop(&mut self) {
        if !self.ended_by_relay {
            // As the payload is all zeros, it gives no reason.
            self.share.link().channel().notify(Cell::new(self.id.get(), cell::DESTROY));
        }
    }
}

impl std::fmt::Display for OnLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#010x}", self.id.get())
    }
}

#[derive(Default)]
struct Options {
    superseded: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    exit_allows_ipv6: Option<Box<dyn Fn(u16) -> bool + Send + Sync>>,
}

/// Returns when a link has not delivered anything for some time although it should have.
async fn silent(channel: &Channel) {
    match channel.silent() {
        Some(silent) => silent.cancelled().await,
        None => std::future::pending().await,
    }
}

/// A complete circuit. It ends when this is dropped, or with [`Circuit::destroy`]. Its streams
/// keep it.
pub struct Circuit {
    shared: Arc<Shared>,
}

/// The part of a circuit that its task shares.
struct Shared {
    /// For log messages.
    id: String,
    channel: Arc<Channel>,
    /// `None` when the circuit has ended.
    sender: Mutex<Option<Sender>>,
    /// The same.
    streams: Mutex<Option<Streams>>,
    /// The DATA cells that may be sent on all streams together.
    window: Arc<Semaphore>,
    /// When the last of them was taken.
    window_used_up: Mutex<Option<Instant>>,
    /// Cancelled when the circuit has ended.
    ended: CancellationToken,
    /// The number of hops.
    hops: usize,
    last_addr: SocketAddr,
    options: Options,
}

/// What it takes to send on a circuit.
struct Sender {
    forward: Forward,
    on_link: OnLink,
}

struct Streams {
    table: HashMap<u16, StreamEntry>,
    /// Where the search for a free ID begins.
    next_id: u16,
    /// When the last one was closed, or when the circuit was built if there was none.
    unused_since: Instant,
}

/// The circuit's end of a stream.
struct StreamEntry {
    /// `None` when the relay has ended the stream.
    cells: Option<mpsc::Sender<RelayCell>>,
    window: Arc<StreamWindow>,
}

/// The DATA cells that may be sent on a stream.
pub(crate) struct StreamWindow {
    pub(crate) free: Arc<Semaphore>,
    /// How many were sent that the relay has not acknowledged yet.
    pub(crate) unacknowledged: Mutex<usize>,
    /// Cancelled when the relay has ended the stream, or when the circuit has ended.
    pub(crate) ended: CancellationToken,
}

impl StreamWindow {
    fn new() -> StreamWindow {
        StreamWindow {
            free: Arc::new(Semaphore::new(STREAM_WINDOW)),
            unacknowledged: Mutex::new(0),
            ended: CancellationToken::new(),
        }
    }

    /// Handles a SENDME. This does not depend on somebody reading from the stream.
    fn acknowledged(&self) -> Result<()> {
        let mut unacknowledged = self.unacknowledged.lock().unwrap();
        if *unacknowledged < STREAM_SENDME_EVERY {
            bail!("SENDME for DATA that was not sent");
        }
        *unacknowledged -= STREAM_SENDME_EVERY;
        self.free.add_permits(STREAM_SENDME_EVERY);
        Ok(())
    }
}

impl StreamEntry {
    /// Notes that the relay sends nothing more, and takes nothing more.
    fn end(&mut self) {
        self.cells = None;
        self.window.ended.cancel();
    }

    /// Hands a message to the stream. It never waits, because all streams of the circuit would
    /// have to wait too. An error means that the circuit must be closed.
    fn deliver(&mut self, message: RelayCell) -> Result<()> {
        let command = message.command();
        match (command, &self.cells) {
            (_, None) => debug!(command, "discarding cell for closed stream"),
            (relay::SENDME, _) => self.window.acknowledged()?,
            (relay::DATA | relay::CONNECTED | relay::END | relay::RESOLVED, Some(cells)) => {
                if let Err(TrySendError::Full(_)) = cells.try_send(message) {
                    bail!("relay sent more than the stream window allows");
                }
                if matches!(command, relay::END | relay::RESOLVED) {
                    self.end(); // No stream is open after either
                }
            }
            // This must be ignored if we do not understand it (tor-spec, "Relay cells").
            _ => debug!(command, "ignoring relay command"),
        }
        Ok(())
    }
}

impl Drop for StreamEntry {
    fn drop(&mut self) {
        self.end();
    }
}

/// What a new stream gets.
pub(crate) struct StreamParts {
    pub(crate) id: u16,
    /// The cells that arrive for it: CONNECTED, DATA, END and RESOLVED. After END or RESOLVED
    /// there are no more, nor after the end of the circuit. Those that had arrived before are
    /// still there.
    pub(crate) cells: mpsc::Receiver<RelayCell>,
    pub(crate) window: Arc<StreamWindow>,
}

impl Circuit {
    /// Has a task read the cells of a circuit that was built.
    fn start(setup: Setup) -> Circuit {
        let Setup { channel, cells, on_link, forward, backward, last_addr, options } = setup;
        let shared = Arc::new(Shared {
            id: on_link.as_ref().map(OnLink::to_string).unwrap_or_default(),
            channel,
            streams: Mutex::new(on_link.is_some().then(|| Streams {
                table: HashMap::new(),
                // A fixed ID to start with, or one counter for all circuits, would let relays
                // recognize circuits of the same client.
                next_id: rand::random(),
                unused_since: Instant::now(),
            })),
            window: Arc::new(Semaphore::new(CIRCUIT_WINDOW)),
            window_used_up: Mutex::new(None),
            ended: CancellationToken::new(),
            hops: backward.hops(),
            sender: Mutex::new(on_link.map(|on_link| Sender { forward, on_link })),
            last_addr,
            options,
        });
        if shared.sender.lock().unwrap().is_none() {
            shared.ended.cancel();
        }
        tokio::spawn(shared.clone().read(cells, backward));
        Circuit { shared }
    }

    /// Ends the circuit, with all its streams.
    pub fn destroy(&self) {
        self.shared.end(false);
    }

    /// Reports whether the circuit has ended.
    pub fn has_ended(&self) -> bool {
        self.shared.ended.is_cancelled()
    }

    /// Returns when the circuit has ended.
    pub async fn ended(&self) {
        self.shared.ended.cancelled().await;
    }

    /// Reports whether new streams can be opened on the circuit. When it has not ended yet but
    /// its link has gone silent, or the last relay has stopped acknowledging what was sent, only
    /// the streams it has go on. So it is if other circuits are to be used instead (see
    /// [`Setup::set_superseded`]).
    pub fn accepts_streams(&self) -> bool {
        let shared = &*self.shared;
        if shared.options.superseded.as_ref().is_some_and(|superseded| superseded())
            || shared.ended.is_cancelled()
            || shared.channel.is_closed() // The circuits hear of it one after the other
            || self.is_silent()
        {
            return false;
        }
        let stalled = |since: Instant| since.elapsed() >= WINDOW_STALL;
        shared.window.available_permits() > 0 || !shared.window_used_up.lock().unwrap().is_some_and(stalled)
    }

    /// Returns since when the circuit has had no streams. It is `None` if there are some, or if
    /// the circuit has ended.
    pub(crate) fn unused_since(&self) -> Option<Instant> {
        let streams = self.shared.streams.lock().unwrap();
        streams.as_ref().filter(|streams| streams.table.is_empty()).map(|streams| streams.unused_since)
    }

    /// The number of hops.
    pub fn hops(&self) -> usize {
        self.shared.hops
    }

    /// The address and OR port of the last relay.
    pub fn last_addr(&self) -> SocketAddr {
        self.shared.last_addr
    }

    /// Reports whether the last relay's exit policy allows a port at IPv6 addresses.
    pub(crate) fn exit_allows_ipv6(&self, port: u16) -> bool {
        self.shared.options.exit_allows_ipv6.as_ref().is_none_or(|allows| allows(port))
    }

    fn is_silent(&self) -> bool {
        self.silent().is_some_and(CancellationToken::is_cancelled)
    }

    /// Cancelled when the link of the circuit has gone silent. It is `None` if nobody watches it.
    pub(crate) fn silent(&self) -> Option<&CancellationToken> {
        self.shared.channel.silent()
    }

    /// The DATA cells that may be sent on all streams together.
    pub(crate) fn window(&self) -> &Arc<Semaphore> {
        &self.shared.window
    }

    /// The permit for those who send several cells at once.
    pub(crate) fn bulk(&self) -> &Arc<Bulk> {
        self.shared.channel.bulk()
    }

    /// Registers a stream under an ID that is not in use on this circuit.
    pub(crate) fn open_stream(&self) -> Result<StreamParts> {
        let mut streams = self.shared.streams.lock().unwrap();
        let Some(streams) = &mut *streams else { bail!("the circuit has ended") };
        if self.is_silent() {
            return Err(Silent.into());
        }
        for _ in 0..=u16::MAX {
            let id = streams.next_id;
            streams.next_id = id.wrapping_add(1);
            if id == 0 || streams.table.contains_key(&id) {
                continue;
            }
            let (sender, cells) = mpsc::channel(STREAM_QUEUE_LEN);
            let window = Arc::new(StreamWindow::new());
            streams.table.insert(id, StreamEntry { cells: Some(sender), window: window.clone() });
            return Ok(StreamParts { id, cells, window });
        }
        bail!("all stream IDs are in use")
    }

    /// Frees the ID of a stream. Unless the relay has ended the stream, it is told to with
    /// `end`, the body of END.
    pub(crate) fn close_stream(&self, id: u16, end: &[u8]) {
        let entry = self.shared.streams.lock().unwrap().as_mut().and_then(|streams| {
            streams.unused_since = Instant::now(); // which only matters if it was the last one
            streams.table.remove(&id)
        });
        if entry.is_some_and(|entry| entry.cells.is_some()) {
            let _ = self.shared.send(relay::END, id, end);
        }
    }

    /// Sends a message to the last relay. Messages are sent in the order of the calls, whether
    /// anybody waits for the result or not.
    pub(crate) fn send(&self, command: u8, stream: u16, data: &[u8]) -> Result<Sent> {
        self.shared.send(command, stream, data)
    }

    /// Sends a message that has to be answered, and waits until it was sent. That fails once the
    /// link is silent or the circuit has ended.
    pub(crate) async fn request(&self, command: u8, stream: u16, data: &[u8]) -> Result<()> {
        self.shared.channel.expect_answer();
        let sent = self.shared.send(command, stream, data)?;
        tokio::select! {
            biased;
            result = setup::requested(&self.shared.channel, sent) => result,
            () = self.ended() => bail!("the circuit has ended"),
        }
    }

    /// Sends data on a stream, in as many DATA cells as it needs. They are written at once, with
    /// no other cell of the link between them, so there should not be many. If there are more
    /// than one, that takes the permit from [`Circuit::bulk`]. The caller must have taken them
    /// all from the windows of the circuit and the stream.
    pub(crate) fn send_data(&self, stream: u16, data: &[u8], bulk: Option<BulkPermit>) -> Result<Sent> {
        let mut cells = Vec::with_capacity(data.len().div_ceil(MAX_DATA_LEN) * cell::CELL_LEN);
        let mut sender = self.shared.sender.lock().unwrap();
        let Some(Sender { forward, on_link }) = &mut *sender else { bail!("the circuit has ended") };
        for data in data.chunks(MAX_DATA_LEN) {
            cells.extend_from_slice(forward.encrypt(on_link.id.get(), relay::DATA, stream, data).as_bytes());
        }
        if self.shared.window.available_permits() == 0 {
            *self.shared.window_used_up.lock().unwrap() = Some(Instant::now());
        }
        Ok(self.shared.channel.send(cells, bulk))
    }
}

impl Drop for Circuit {
    fn drop(&mut self) {
        self.destroy();
    }
}

impl std::fmt::Debug for Circuit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Circuit({})", self.shared.id)
    }
}

impl Shared {
    fn send(&self, command: u8, stream: u16, data: &[u8]) -> Result<Sent> {
        // The cell must be on its way before another one is encrypted.
        let mut sender = self.sender.lock().unwrap();
        let Some(Sender { forward, on_link }) = &mut *sender else { bail!("the circuit has ended") };
        let cell = forward.encrypt(on_link.id.get(), command, stream, data);
        Ok(self.channel.send(cell.into_bytes(), None))
    }

    /// Ends the circuit.
    fn end(&self, by_relay: bool) {
        self.ended.cancel();
        self.streams.lock().unwrap().take();
        if let Some(mut sender) = self.sender.lock().unwrap().take() {
            sender.on_link.ended_by_relay = by_relay;
        }
    }

    /// Reads cells and hands them to the streams. However it ends, the circuit ends with it:
    /// nobody reads its cells any more.
    async fn read(self: Arc<Self>, mut cells: CircuitCells, mut backward: Backward) {
        let mut data_received = 0;
        let read = async {
            loop {
                let Some(cell) = cells.recv().await else { bail!("the link is closed") };
                if cell.command() == cell::PADDING {
                    continue;
                }
                let message = setup::open_cell(cell, &mut backward)?;
                if let Err(err) = self.received(message, &mut data_received).await {
                    warn!(circuit = self.id, %err, "closing circuit");
                    return Err(err);
                }
            }
        };
        let result: Result<()> = tokio::select! {
            biased;
            () = self.ended.cancelled() => return, // What is still in the queue is dropped
            result = read => result,
        };
        if let Err(err) = result {
            debug!(circuit = self.id, %err, "circuit ends");
            self.end(err.is::<Destroyed>());
        }
    }

    /// Handles a message. If there is an error, the circuit must be closed.
    async fn received(&self, message: RelayCell, data_received: &mut usize) -> Result<()> {
        // Every hop shares keys with us, so any of them can make a cell that decrypts correctly.
        // Only the last one has any business sending cells for streams or acknowledging DATA. A
        // cell from another hop is an attempt to inject data.
        let (command, stream, last) = (message.command(), message.stream(), self.hops - 1);
        if message.hop != last && (stream != 0 || command == relay::SENDME) {
            bail!("relay command {command} on stream {stream} came from hop {}, expected hop {last}", message.hop);
        }
        if stream == 0 {
            match command {
                relay::SENDME => self.acknowledged(message.data())?,
                _ => debug!(circuit = self.id, command, "ignoring message about the circuit"),
            }
            return Ok(());
        }

        let mut sendme = None;
        if command == relay::DATA {
            *data_received += 1;
            if data_received.is_multiple_of(SENDME_EVERY) {
                sendme = Some(message.sendme());
            }
        }
        match self.streams.lock().unwrap().as_mut().and_then(|streams| streams.table.get_mut(&stream)) {
            Some(entry) => entry.deliver(message).with_context(|| format!("stream {stream}"))?,
            // For a while after a stream was closed, cells that were on their way still arrive.
            None => debug!(stream, command, "discarding cell for unknown stream"),
        }
        if let Some(body) = sendme {
            // This waits until it was sent. A relay that takes no cells, but goes on sending them,
            // could otherwise have us keep more and more SENDMEs.
            self.send(relay::SENDME, 0, &body)?.await.context("send circuit SENDME")?;
        }
        Ok(())
    }

    fn acknowledged(&self, body: &[u8]) -> Result<()> {
        if let Some(sender) = &mut *self.sender.lock().unwrap() {
            sender.forward.acknowledged(body)?;
            self.window.add_permits(SENDME_EVERY);
        }
        Ok(())
    }
}
