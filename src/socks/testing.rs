//! Exit relays, onion services and applications for tests.

use std::fmt::{Debug, Write};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncReadExt, DuplexStream, ReadBuf, duplex};
use tokio::sync::mpsc;
use tokio::task::coop::consume_budget;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tracing::field::Field;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Metadata, Subscriber};

use super::*;
use crate::circpool::{Allows, Builder};
use crate::circuit::testing::{self, Relays};
use crate::circuit::{Circuit, MAX_DATA_LEN, Setup, relay};
use crate::internal::testing::listen;
use crate::link::Share;
use crate::link::testing::FakeRelay;
use crate::ntor;

pub(super) const SECOND: Duration = Duration::from_secs(1);
/// Longer than any test.
pub(super) const NEVER: Duration = Duration::from_secs(24 * 60 * 60);

/// What an exit does when it is asked for something.
#[derive(Clone, Debug)]
pub(super) enum Act {
    Connect,
    /// It connects, but only after [`LATE`].
    ConnectLate,
    /// It ends the stream, with a reason.
    End(u8),
    /// It answers RESOLVE with this body.
    Resolved(Vec<u8>),
    NoAnswer,
    /// It answers something that is neither yes nor no. The circuit goes on after it.
    Nonsense,
    Destroy,
}

pub(super) const LATE: Duration = Duration::from_secs(12);

/// How long a build takes, and which ports the exit allows; `None` for all.
pub(super) type Plan = (Duration, Option<Vec<u16>>);

/// Exit relays, which are numbered in the order of building, beginning with 1. They answer `GET`
/// and a line feed with [`RESPONSE`], and end the stream. After `RESET` and a line feed, they say that
/// the destination has reset the connection.
#[derive(Clone)]
pub(super) struct Exits(Arc<Network>);

pub(super) const RESPONSE: &[u8] = b"the response";

/// What an exit with a number does when it is asked for something.
type DecideAct = dyn Fn(usize, &str) -> Act + Send + Sync;
/// What a test decides about an exit with a number.
type Decide<What, T> = Box<dyn Fn(usize, What) -> T + Send + Sync>;

struct Network {
    act: Box<DecideAct>,
    plan: Decide<Option<u16>, Plan>,
    allows_ipv6: Decide<u16, bool>,
    link: Share,
    news: mpsc::UnboundedSender<News>,
    started: AtomicUsize,
    built: AtomicUsize,
    log: Mutex<Vec<(usize, String)>>,
    received: Mutex<Vec<u8>>,
    ended: AtomicUsize,
}

/// What the task of the exits hears of.
enum News {
    Built { circuit: u32, exit: usize },
    Connected { circuit: u32, stream: u16 },
}

impl Exits {
    /// Has the exits do what a function says, given the number of the exit and what it is asked
    /// for: a host with a port, or only a name.
    pub(super) async fn new(act: impl Fn(usize, &str) -> Act + Send + Sync + 'static) -> Exits {
        Exits::planned(act, |_, _| (Duration::ZERO, None), |_, _| true).await
    }

    /// Does the same for circuits that are built as another function says, given the number of the
    /// build and the port. The third one says whether an exit allows a port at IPv6 addresses.
    pub(super) async fn planned(
        act: impl Fn(usize, &str) -> Act + Send + Sync + 'static,
        plan: impl Fn(usize, Option<u16>) -> Plan + Send + Sync + 'static,
        allows_ipv6: impl Fn(usize, u16) -> bool + Send + Sync + 'static,
    ) -> Exits {
        let (link, from, to) = FakeRelay::new().link().await;
        let (news, heard) = mpsc::unbounded_channel();
        let network = Arc::new(Network {
            act: Box::new(act),
            plan: Box::new(plan),
            allows_ipv6: Box::new(allows_ipv6),
            link: link.into(),
            news,
            started: AtomicUsize::new(0),
            built: AtomicUsize::new(0),
            log: Mutex::default(),
            received: Mutex::default(),
            ended: AtomicUsize::new(0),
        });
        tokio::spawn(network.clone().run(Relays::new(from, to), heard));
        Exits(network)
    }

    pub(super) fn pool(&self, size: usize) -> Pool {
        Pool::with_limits(self.clone(), size, 64)
    }

    /// Returns the exits that were asked for something, in order.
    pub(super) fn asked(&self, what: &str) -> Vec<usize> {
        self.all_asked().into_iter().filter(|(_, asked)| asked == what).map(|(exit, _)| exit).collect()
    }

    /// Returns all that exits were asked for.
    pub(super) fn all_asked(&self) -> Vec<(usize, String)> {
        self.0.log.lock().unwrap().clone()
    }

    /// Forgets what exits were asked for, and returns it.
    pub(super) fn take_asked(&self) -> Vec<(usize, String)> {
        std::mem::take(&mut self.0.log.lock().unwrap())
    }

    /// Returns how many circuits there have been.
    pub(super) fn built(&self) -> usize {
        self.0.built.load(Relaxed)
    }

    /// Returns all data that has arrived.
    pub(super) fn received(&self) -> Vec<u8> {
        self.0.received.lock().unwrap().clone()
    }

    /// Returns how many streams the client has ended.
    pub(super) fn ended(&self) -> usize {
        self.0.ended.load(Relaxed)
    }
}

impl Network {
    async fn run(self: Arc<Self>, mut relays: Relays, mut heard: mpsc::UnboundedReceiver<News>) {
        let mut exits = std::collections::HashMap::new();
        loop {
            let event = tokio::select! {
                biased; // so that a circuit is known before it is used
                Some(news) = heard.recv() => {
                    match news {
                        News::Built { circuit, exit } => {
                            relays.add(circuit, &ntor::Keys::from_bytes(&[0; 72]));
                            exits.insert(circuit, exit);
                        }
                        News::Connected { circuit, stream } => {
                            relays.circuit = circuit;
                            relays.answer(relay::CONNECTED, stream, &[]);
                        }
                    }
                    continue;
                }
                event = relays.next() => event,
            };
            let message = match event {
                testing::Event::Message(message) => message,
                testing::Event::Closed => return,
                _ => continue,
            };
            relays.circuit = message.circuit;
            match message.command {
                relay::BEGIN | relay::RESOLVE => {
                    let end = message.data.iter().position(|byte| *byte == 0).unwrap();
                    let what = String::from_utf8(message.data[..end].to_vec()).unwrap();
                    let exit = exits[&message.circuit];
                    self.log.lock().unwrap().push((exit, what.clone()));
                    self.act(&mut relays, message.stream, (self.act)(exit, &what));
                }
                relay::DATA => {
                    let mut received = self.received.lock().unwrap();
                    received.extend(&message.data);
                    let reason = match &received[..] {
                        [.., b'G', b'E', b'T', b'\n'] => EndError::DONE,
                        [.., b'R', b'E', b'S', b'E', b'T', b'\n'] => EndError::CONN_RESET,
                        _ => continue,
                    };
                    relays.answer(relay::DATA, message.stream, RESPONSE);
                    relays.answer(relay::END, message.stream, &[reason]);
                }
                relay::END => _ = self.ended.fetch_add(1, Relaxed),
                _ => {}
            }
        }
    }

    fn act(&self, relays: &mut Relays, stream: u16, act: Act) {
        match act {
            Act::Connect => _ = relays.answer(relay::CONNECTED, stream, &[]),
            Act::ConnectLate => {
                let (news, circuit) = (self.news.clone(), relays.circuit);
                tokio::spawn(async move {
                    sleep(LATE).await;
                    let _ = news.send(News::Connected { circuit, stream });
                });
            }
            Act::End(reason) => _ = relays.answer(relay::END, stream, &[reason]),
            Act::Resolved(body) => _ = relays.answer(relay::RESOLVED, stream, &body),
            Act::NoAnswer => {}
            Act::Nonsense => _ = relays.answer(relay::DATA, stream, b"nonsense"),
            Act::Destroy => relays.destroy(1),
        }
    }
}

impl Builder for Exits {
    async fn build(&self, port: Option<u16>) -> Result<(Arc<Circuit>, Allows)> {
        let (takes, allows) = (self.0.plan)(self.0.started.fetch_add(1, Relaxed) + 1, port);
        sleep(takes).await;
        let (mut setup, circuit) = Setup::unanswered(&self.0.link);
        let exit = self.0.built.fetch_add(1, Relaxed) + 1;
        let network = self.0.clone();
        setup.set_exit_allows_ipv6(move |port| (network.allows_ipv6)(exit, port));
        self.0.news.send(News::Built { circuit, exit }).map_err(|_| Error::msg("the test is over"))?;
        Ok((setup.finish(), Box::new(move |port| allows.as_ref().is_none_or(|ports| ports.contains(&port)))))
    }

    fn has_exit(&self, port: u16) -> bool {
        port != 25
    }
}

/// Returns the body of RESOLVED with these addresses, or with an error if there are none.
pub(super) fn resolved(addrs: &[&str]) -> Act {
    let mut body = Vec::new();
    for addr in addrs {
        let (kind, ip) = match addr.parse().unwrap() {
            IpAddr::V4(ip) => (4, ip.octets().to_vec()),
            IpAddr::V6(ip) => (6, ip.octets().to_vec()),
        };
        body.extend([kind, ip.len() as u8]);
        body.extend(ip);
        body.extend([0, 0, 0, 60]);
    }
    if body.is_empty() {
        body = vec![0xF1, 0, 0, 0, 0, 0];
    }
    Act::Resolved(body)
}

/// A builder that never gets a circuit done, for tests that need none.
pub(super) struct NoCircuits;

impl Builder for NoCircuits {
    async fn build(&self, _: Option<u16>) -> Result<(Arc<Circuit>, Allows)> {
        std::future::pending().await
    }

    fn has_exit(&self, _: u16) -> bool {
        true
    }
}

/// Onion services, to which a function connects. It gets the name, the port and the isolation.
pub(super) struct Services<F>(pub(super) F);

impl<F> Onions for Services<F>
where
    F: Fn(String, u16, Option<String>) -> BoxFuture<Result<Box<dyn Duplex>>> + Send + Sync + 'static,
{
    type Stream = Box<dyn Duplex>;

    async fn connect(&self, address: &str, port: u16, isolation: Option<&str>) -> Result<Box<dyn Duplex>> {
        (self.0)(address.to_owned(), port, isolation.map(str::to_owned)).await
    }
}

/// Returns a server that has a function connect to onion services. It gets the name.
pub(super) fn with_sites(connect: impl Fn(&str) -> Box<dyn Duplex> + Send + Sync + 'static) -> Server {
    let services = Services(move |name: String, _, _| {
        let site = connect(&name);
        Box::pin(async { Ok(site) }) as BoxFuture<_>
    });
    Server::new(Pool::new(NoCircuits)).with_onions(services)
}

/// A site that takes data slowly, or not at all.
pub(super) struct SlowSite {
    /// How long it needs for each piece; `None` if it takes nothing.
    each: Option<Duration>,
    busy: Option<Pin<Box<Sleep>>>,
    /// What it sends, before anything else happens.
    response: Vec<u8>,
    closes: Pin<Box<WaitForCancellationFutureOwned>>,
    seen: Arc<Seen>,
}

/// What a [`SlowSite`] has seen.
#[derive(Default)]
pub(super) struct Seen {
    /// The number of bytes that it has taken, and in how many pieces.
    pub(super) taken: AtomicUsize,
    pub(super) pieces: AtomicUsize,
    /// Cancelled when the server has ended the connection.
    pub(super) ended: CancellationToken,
    /// Has the site close it when this is cancelled.
    pub(super) closes: CancellationToken,
}

impl SlowSite {
    pub(super) fn open(each: Option<Duration>, response: &[u8]) -> (Box<dyn Duplex>, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        (SlowSite::with(each, response, seen.clone()), seen)
    }

    pub(super) fn with(each: Option<Duration>, response: &[u8], seen: Arc<Seen>) -> Box<dyn Duplex> {
        let closes = Box::pin(seen.closes.clone().cancelled_owned());
        Box::new(SlowSite { each, busy: None, response: response.to_vec(), closes, seen })
    }
}

impl Seen {
    pub(super) fn taken(&self) -> usize {
        self.taken.load(Relaxed)
    }

    pub(super) fn is_ended(&self) -> bool {
        self.ended.is_cancelled()
    }
}

impl AsyncRead for SlowSite {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.response.is_empty() {
            ready!(self.closes.as_mut().poll(cx));
        }
        let len = self.response.len().min(buf.remaining());
        buf.put_slice(&self.response[..len]);
        self.response.drain(..len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SlowSite {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.closes.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Some(each) = self.each else { return Poll::Pending };
        ready!(self.busy.get_or_insert_with(|| Box::pin(sleep(each))).as_mut().poll(cx));
        self.busy = None;
        let len = data.len().min(8 * MAX_DATA_LEN);
        self.seen.taken.fetch_add(len, Relaxed);
        self.seen.pieces.fetch_add(1, Relaxed);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for SlowSite {
    fn drop(&mut self) {
        self.seen.ended.cancel();
    }
}

/// The connection of an application that has much to send, and never reads.
pub(super) struct BusyApp {
    request: Vec<u8>,
    /// How much it has sent, and how much it sends in all.
    sent: usize,
    size: usize,
    /// It sends no more than this until the token is cancelled.
    pause: Option<(usize, Pin<Box<WaitForCancellationFutureOwned>>)>,
    /// How much can be written to it before it resets the connection.
    takes: usize,
}

impl BusyApp {
    /// It asks for a connection to a site, and closes that after `size` bytes.
    pub(super) fn new(login: Login, site: &str, size: usize) -> BusyApp {
        BusyApp { request: socks5(login, 1, &name(site), 80).0, sent: 0, size, pause: None, takes: usize::MAX }
    }

    /// It resets the connection when it gets anything after the reply.
    pub(super) fn resetting(mut self) -> BusyApp {
        self.takes = 12;
        self
    }

    pub(super) fn pausing(mut self, after: usize, until: &CancellationToken) -> BusyApp {
        self.pause = Some((after, Box::pin(until.clone().cancelled_owned())));
        self
    }
}

impl AsyncRead for BusyApp {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        // As it nearly always has something, others would get no time without this.
        ready!(pin!(consume_budget()).poll(cx));
        if !self.request.is_empty() {
            buf.put_slice(&std::mem::take(&mut self.request));
            return Poll::Ready(Ok(()));
        }
        let mut most = self.size;
        if let Some((after, until)) = &mut self.pause
            && until.as_mut().poll(cx).is_pending()
        {
            most = most.min(*after);
            if most == self.sent {
                return Poll::Pending;
            }
        }
        let len = buf.remaining().min(most - self.sent);
        buf.initialize_unfilled_to(len);
        buf.advance(len);
        self.sent += len;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BusyApp {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let Some(takes) = self.takes.checked_sub(data.len()) else {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        };
        self.takes = takes;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// The application closes its side too.
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        (self.size, self.pause) = (self.sent, None);
        Poll::Ready(Ok(()))
    }
}

/// How an application authenticates itself with SOCKS5: with a username and a password, or not at
/// all.
pub(super) type Login = Option<(&'static str, &'static str)>;

/// Returns all that an application sends for a request with SOCKS5, and the length of the answers
/// before the last. The address has its type in front of it.
pub(super) fn socks5(login: Login, command: u8, address: &[u8], port: u16) -> (Vec<u8>, usize) {
    let (mut request, answers) = match login {
        None => (vec![5, 1, 0], 2),
        Some((username, password)) => {
            let mut request = vec![5, 2, 0, 2, 1];
            for field in [username, password] {
                request.push(field.len() as u8);
                request.extend(field.as_bytes());
            }
            (request, 4)
        }
    };
    request.extend([5, command, 0]);
    request.extend(address);
    request.extend(port.to_be_bytes());
    (request, answers)
}

/// Returns a request with SOCKS4 to connect to a name on port 80, or to do something else with it.
pub(super) fn socks4(command: u8, user: &str, name: &str) -> Vec<u8> {
    [&[4, command, 0, 80, 0, 0, 0, 1][..], user.as_bytes(), &[0], name.as_bytes(), &[0]].concat()
}

/// Reads a request as from an application that sends nothing more. Returns it, all that is answered,
/// and what is left to read.
pub(super) async fn read_request(sent: &[u8]) -> (Result<Request>, Vec<u8>, Vec<u8>) {
    let mut conn = BufReader::new(tokio::io::join(sent, Vec::new()));
    let result = request::read(&mut conn).await;
    let mut rest = conn.buffer().to_vec();
    let (unread, mut answer) = conn.into_inner().into_inner();
    rest.extend(unread);
    let result = result.map_err(|NoRequest { err, answer: last }| {
        answer.extend(last);
        err
    });
    (result, answer, rest)
}

/// Returns a name as it is in a request.
pub(super) fn name(name: &str) -> Vec<u8> {
    [&[3, name.len() as u8], name.as_bytes()].concat()
}

impl Server {
    /// Returns the application's end of a new connection, which holds as much as one between
    /// programs on a computer.
    pub(super) fn open(&self) -> DuplexStream {
        self.open_with(64 << 10)
    }

    /// Does the same for a connection that holds `size` bytes in each direction.
    pub(super) fn open_with(&self, size: usize) -> DuplexStream {
        let (app, conn) = duplex(size);
        self.accept(conn, None);
        app
    }

    /// Serves a connection as [`Server::serve`] does, without a listener.
    pub(super) fn accept(&self, conn: impl Duplex + 'static, ends: Option<sockets::Ends>) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let place = inner.places.take(ends).await;
            inner.handle(conn, place).await;
        });
    }

    /// Has an application ask for a connection. Returns that and the reply.
    pub(super) async fn connect(&self, login: Login, host: &str, port: u16) -> (DuplexStream, u8) {
        let mut app = self.open();
        let (request, before) = socks5(login, 1, &name(host), port);
        app.write_all(&request).await.unwrap();
        let mut answer = vec![0; before + 10];
        app.read_exact(&mut answer).await.expect("there is no reply");
        (app, answer[before + 1])
    }

    /// Sends a request, and returns all that is answered.
    pub(super) async fn answers(&self, request: &[u8]) -> Vec<u8> {
        let mut app = self.open();
        app.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        app.read_to_end(&mut answer).await.unwrap();
        answer
    }

    /// Asks for the address of a name, or for something else with another command, and returns the
    /// reply.
    pub(super) async fn ask(&self, login: Login, command: u8, address: &[u8]) -> Vec<u8> {
        let (request, before) = socks5(login, command, address, 0);
        self.answers(&request).await.split_off(before)
    }

    /// Returns the server with another limit on connections, and another table of the system's
    /// sockets, or none.
    pub(super) fn with_places(mut self, limit: usize, socket_table: &str) -> Server {
        let mut places = Places::new(limit);
        places.socket_table = socket_table.to_owned();
        Arc::make_mut(&mut self.inner).places = Arc::new(places);
        self
    }
}

/// What was logged on a thread, with a line for each event.
#[derive(Clone, Default)]
pub(super) struct Log(Arc<Mutex<String>>);

impl Log {
    /// Collects what the server logs on this thread until the guard is dropped.
    pub(super) fn collect() -> (Log, DefaultGuard) {
        let log = Log::default();
        (log.clone(), listen(log))
    }

    pub(super) fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }

    /// Returns the lines that begin with this level.
    pub(super) fn lines(&self, level: &str) -> Vec<String> {
        self.text().lines().filter(|line| line.starts_with(level)).map(str::to_owned).collect()
    }
}

impl Subscriber for Log {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && metadata.target().starts_with("tor_rust::socks")
    }

    fn event(&self, event: &Event<'_>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut |field: &Field, value: &dyn Debug| match field.name() {
            "message" => write!(line, " {value:?}").unwrap(),
            name => write!(line, " {name}={value:?}").unwrap(),
        });
        *self.0.lock().unwrap() += &(line + "\n");
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Waits as long as something takes, and returns how long that was.
pub(super) async fn time<T>(work: impl Future<Output = T>) -> (T, Duration) {
    let start = Instant::now();
    let result = timeout(NEVER, work).await.expect("it takes forever");
    (result, start.elapsed())
}

/// Lets everything run that does not wait for the time.
pub(super) async fn settle() {
    sleep(Duration::from_millis(1)).await;
}
