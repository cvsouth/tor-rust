//! A relay for tests, as far as links are concerned.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use jiff::ToSpan;
use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf, duplex, split,
};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, sleep_until};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::certs::testing::{CROSS_CERT_CONTEXT, certs_payload, cross_cert, rsa_id, rsa_identity_cert};
use super::{Io, Link, Links, Options, Relay, Share};
use crate::cell::testing::var_cell;
use crate::cell::{self, Cell};
use crate::error::Result;
use crate::internal::BoxFuture;
use crate::internal::clock;
use crate::internal::rsa_key::testing::{private_key, public_der};
use crate::internal::torcert::testing::{build, build_with_key};

pub(crate) const ADDR: &str = "192.0.2.1:443";

/// What a relay needs for its side of the handshake.
pub(crate) struct FakeRelay {
    pub(crate) identity: [u8; 32],
    pub(crate) identity_key: SigningKey,
    /// The RSA identity, if it proves one.
    pub(crate) rsa_id: Option<[u8; 20]>,
    pub(crate) tls: TlsAcceptor,
    /// The certificates in its CERTS cell.
    pub(super) certs: Vec<(u8, Vec<u8>)>,
    /// What it sends in the handshake.
    pub(super) cells: Vec<Vec<u8>>,
}

impl FakeRelay {
    pub(crate) fn new() -> FakeRelay {
        let cert = rcgen::generate_simple_self_signed(vec!["www.example.net".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        FakeRelay::with_tls(config, cert.cert.der())
    }

    /// Returns a relay that proves its identity for the given certificate.
    pub(super) fn with_tls(config: ServerConfig, cert: &[u8]) -> FakeRelay {
        let identity = SigningKey::from_bytes(&rand::random());
        let signing = SigningKey::from_bytes(&rand::random());
        let expires = clock::now() + 1000.hours();
        let tls_hash = Sha256::digest(cert).into();
        let mut relay = FakeRelay {
            identity: identity.verifying_key().to_bytes(),
            rsa_id: None,
            tls: TlsAcceptor::from(Arc::new(config)),
            certs: vec![
                (4, build_with_key(4, 1, signing.verifying_key().as_bytes(), expires, &identity)),
                (5, build(5, 3, &tls_hash, expires, &[], &signing)),
            ],
            cells: Vec::new(),
            identity_key: identity,
        };
        relay.build_cells();
        relay
    }

    /// Has the relay prove an RSA identity too, that of [`private_key`] with this number.
    pub(crate) fn with_rsa_identity(mut self, number: usize) -> FakeRelay {
        let key = private_key(number);
        let now = clock::now();
        self.rsa_id = Some(rsa_id(&key));
        self.certs.push((2, rsa_identity_cert(&public_der(&key), &key, now - 1.hour(), now + 1000.hours())));
        self.certs.push((7, cross_cert(&self.identity, now + 1000.hours(), CROSS_CERT_CONTEXT, &key)));
        self.build_cells();
        self
    }

    /// Puts its certificates into the cells.
    pub(super) fn build_cells(&mut self) {
        self.cells = vec![
            cell::versions_cell(&[3, 4, 5]),
            var_cell(0, cell::CERTS, &certs_payload(&self.certs)).into_bytes(),
            var_cell(0, cell::AUTH_CHALLENGE, &[0; 34]).into_bytes(),
            Cell::new(0, cell::NETINFO).into_bytes(),
        ];
    }

    /// Returns what a client looks for that knows the relay.
    pub(crate) fn relay(&self) -> Relay {
        let addr = ADDR.parse().unwrap();
        Relay { addr, rsa_id: None, ed25519_id: Some(self.identity), any_identity: false, handshake_timeout: None }
    }

    /// Does the relay's side of the handshake. The last result is the client's NETINFO.
    pub(crate) async fn accept<S: Io>(&self, io: S) -> Result<(RelayReader<S>, RelayWriter<S>, Cell)> {
        let (from, mut to) = split(self.tls.accept(io).await?);
        let mut from = cell::Reader::new(from);
        from.versions().await?;
        for cell in &self.cells {
            to.write_all(cell).await?;
        }
        to.flush().await?;
        let netinfo = from.cell().await?;
        assert_eq!(netinfo.command(), cell::NETINFO);
        Ok((from, to, netinfo))
    }

    /// Returns a link to this relay, and the relay's end of it.
    pub(crate) async fn link(&self) -> (Link, RelayReader, RelayWriter) {
        self.link_with(ADDR.parse().unwrap(), Options::default()).await
    }

    /// Returns the same for a relay at another address.
    pub(crate) async fn link_at(&self, addr: SocketAddr) -> (Link, RelayReader, RelayWriter) {
        self.link_with(addr, Options::default()).await
    }

    /// Returns the same for a link that notices when nothing arrives any more.
    pub(crate) async fn watched_link(&self) -> (Link, RelayReader, RelayWriter) {
        self.link_with(ADDR.parse().unwrap(), Options { watch: Some(Box::new(|| {})), ..Options::default() }).await
    }

    async fn link_with(&self, addr: SocketAddr, options: Options) -> (Link, RelayReader, RelayWriter) {
        let (client, relay) = duplex(64 << 10);
        let client = Mutex::new(Some(client));
        let dial = move |_| -> BoxFuture<io::Result<Box<dyn Io>>> {
            let client = client.lock().unwrap().take().unwrap();
            Box::pin(async { Ok(Box::new(client) as Box<dyn Io>) })
        };
        let want = Relay { addr, ..self.relay() };
        let (link, accepted) = tokio::join!(Link::open(&want, &dial, options), self.accept(relay));
        let (from, to, _) = accepted.unwrap();
        (link.unwrap(), from, to)
    }
}

pub(crate) type RelayReader<S = DuplexStream> = cell::Reader<ReadHalf<TlsStream<S>>>;
pub(crate) type RelayWriter<S = DuplexStream> = WriteHalf<TlsStream<S>>;

/// Sends a cell from the relay's end.
pub(crate) async fn send_cell(to: &mut (impl AsyncWrite + Unpin), cell: &Cell) -> io::Result<()> {
    to.write_all(cell.as_bytes()).await?;
    to.flush().await
}

/// Waits until all tasks have done what there is to do. With the paused clock, that takes one
/// millisecond.
pub(crate) async fn settle() {
    sleep(Duration::from_millis(1)).await;
}

/// A connection to a relay on which bytes take time.
#[derive(Clone, Copy, Default)]
pub(crate) struct Line {
    /// In each direction.
    pub(crate) delay: Duration,
    /// Bytes per second in each direction; unlimited if 0.
    pub(crate) rate: u32,
    /// How long the line is busy with other data before it sends ours.
    pub(crate) queue: Duration,
}

impl Line {
    /// Returns both ends of the line: that of the client, and that of the relay.
    pub(crate) fn connect(self) -> (DuplexStream, DuplexStream) {
        let (client, near) = duplex(64 << 10);
        let (far, relay) = duplex(64 << 10);
        let ((from_client, to_client), (from_relay, to_relay)) = (split(near), split(far));
        tokio::spawn(self.carry(from_client, to_relay, self.queue));
        tokio::spawn(self.carry(from_relay, to_client, Duration::ZERO));
        (client, relay)
    }

    /// Passes on what arrives at one end, until that is closed.
    async fn carry(self, mut from: ReadHalf<DuplexStream>, mut to: WriteHalf<DuplexStream>, queue: Duration) {
        let (packets, mut arriving) = mpsc::unbounded_channel::<(Vec<u8>, Instant)>();
        let deliver = async {
            while let Some((data, due)) = arriving.recv().await {
                sleep_until(due).await;
                if to.write_all(&data).await.is_err() {
                    return;
                }
            }
            let _ = to.shutdown().await;
        };
        let take = async move {
            let mut free = Instant::now();
            loop {
                let mut data = vec![0; 1400];
                let Ok(len @ 1..) = from.read(&mut data).await else { return };
                data.truncate(len);
                free = free.max(Instant::now() + queue);
                if let Some(time) = (Duration::from_secs(1) * len as u32).checked_div(self.rate) {
                    free += time;
                }
                let _ = packets.send((data, free + self.delay));
            }
        };
        tokio::join!(deliver, take);
    }
}

/// A connection that fails when it is told to.
struct Breakable<S> {
    io: S,
    broken: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<S> Breakable<S> {
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        match self.broken.as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::ErrorKind::ConnectionReset.into()),
            Poll::Pending => Ok(()),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Breakable<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Breakable<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// How often the relays of [`Net`] send padding, whatever else they send.
pub(super) const PAD_AFTER: Duration = Duration::from_millis(9500);

/// [`Links`] to a relay that accepts every connection, and then only sends padding.
pub(super) struct Net {
    pub(super) links: Links,
    pub(super) relay: Relay,
    pub(super) shared: Arc<NetShared>,
}

#[derive(Default)]
pub(super) struct NetShared {
    /// How long a handshake takes.
    pub(super) handshake: Mutex<Duration>,
    /// Makes handshakes fail.
    pub(super) refuse: AtomicBool,
    pub(super) dialed: AtomicUsize,
    /// The relay's ends of the links, until a test takes them.
    ends: Mutex<Vec<End>>,
}

/// The relay's end of a link.
pub(super) struct End {
    /// What has arrived after the handshake.
    pub(super) cells: mpsc::UnboundedReceiver<Cell>,
    control: mpsc::UnboundedSender<Control>,
    broken: CancellationToken,
}

enum Control {
    Send(Cell),
    StopPadding,
    /// Creates the circuits that it is asked for from now on.
    Answer,
    StopReading,
    Close,
}

impl Net {
    pub(super) fn new() -> Net {
        let relay = Arc::new(FakeRelay::new());
        let shared = Arc::new(NetShared::default());
        let want = relay.relay();
        let links = Links::new().with_dial({
            let shared = shared.clone();
            move |_| shared.clone().accept(relay.clone())
        });
        Net { links, relay: want, shared }
    }

    pub(super) async fn get(&self) -> Share {
        self.links.get(&self.relay).await.unwrap()
    }

    /// How many links there were.
    pub(super) fn dialed(&self) -> usize {
        self.shared.dialed.load(Ordering::Relaxed)
    }

    /// Takes the relay's end of the newest link.
    pub(super) fn end(&self) -> End {
        self.shared.ends.lock().unwrap().pop().unwrap()
    }
}

impl NetShared {
    async fn accept(self: Arc<Self>, relay: Arc<FakeRelay>) -> io::Result<Breakable<DuplexStream>> {
        self.dialed.fetch_add(1, Ordering::Relaxed);
        let takes = *self.handshake.lock().unwrap();
        sleep(takes).await;
        if self.refuse.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::HostUnreachable.into());
        }
        let (client, server) = duplex(64 << 10);
        let (arrived, cells) = mpsc::unbounded_channel();
        let (control, orders) = mpsc::unbounded_channel();
        let broken = CancellationToken::new();
        let client = Breakable { io: client, broken: Box::pin(broken.clone().cancelled_owned()) };
        self.ends.lock().unwrap().push(End { cells, control, broken });
        tokio::spawn(async move {
            // A relay that proves another identity is left before the end of the handshake.
            if let Ok((from, to, _)) = relay.accept(server).await {
                serve(from, to, arrived, orders).await;
            }
        });
        Ok(client)
    }
}

async fn serve(
    mut from: RelayReader,
    mut to: RelayWriter,
    arrived: mpsc::UnboundedSender<Cell>,
    mut orders: mpsc::UnboundedReceiver<Control>,
) {
    let (mut answers, mut reads, mut pad_at) = (false, true, Some(Instant::now() + PAD_AFTER));
    loop {
        let pad = async {
            match pad_at {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let cell = tokio::select! {
            cell = from.cell(), if reads => {
                let Ok(cell) = cell else { return };
                let (id, command) = (cell.circuit(), cell.command());
                let _ = arrived.send(cell);
                if !answers || command != cell::CREATE_FAST {
                    continue;
                }
                Cell::new(id, cell::CREATED_FAST)
            }
            Some(order) = orders.recv() => match order {
                Control::Send(cell) => cell,
                Control::StopPadding => { pad_at = None; continue }
                Control::Answer => { answers = true; continue }
                Control::StopReading => { reads = false; continue }
                Control::Close => { let _ = to.shutdown().await; return }
            },
            () = pad => {
                pad_at = Some(Instant::now() + PAD_AFTER);
                Cell::new(0, cell::PADDING)
            }
        };
        if send_cell(&mut to, &cell).await.is_err() {
            return;
        }
    }
}

impl End {
    fn order(&self, order: Control) {
        let _ = self.control.send(order);
    }

    pub(super) fn send(&self, cell: Cell) {
        self.order(Control::Send(cell));
    }

    pub(super) fn send_padding(&self) {
        self.send(Cell::new(0, cell::PADDING));
    }

    pub(super) fn stop_padding(&self) {
        self.order(Control::StopPadding);
    }

    pub(super) fn answer(&self) {
        self.order(Control::Answer);
    }

    pub(super) fn stop_reading(&self) {
        self.order(Control::StopReading);
    }

    pub(super) fn close(&self) {
        self.order(Control::Close);
    }

    /// Has the connection fail, of which the relay is not told.
    pub(super) fn break_connection(&self) {
        self.broken.cancel();
    }

    /// Returns the cells that have arrived since the last call.
    pub(super) fn arrived(&mut self) -> Vec<Cell> {
        std::iter::from_fn(|| self.cells.try_recv().ok()).collect()
    }

    /// Returns the commands of these cells.
    pub(super) fn commands(&mut self) -> Vec<u8> {
        self.arrived().iter().map(Cell::command).collect()
    }
}
