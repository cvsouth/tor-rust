//! A proxy that sends connections through Tor. It speaks SOCKS5, SOCKS4 and SOCKS4a, and is also an
//! HTTP proxy.
//!
//! The commands of SOCKS are CONNECT and RESOLVE, Tor's extension that looks up a name. There is no
//! authentication: usernames and passwords, the user IDs of SOCKS4 and the credentials for an HTTP
//! proxy choose which connections may share a circuit.
//!
//! For applications that look names up themselves, there is also a DNS server.

mod dns;
mod dns_message;
mod exits;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz;
mod host;
mod http;
mod refusal;
mod request;
mod room;
mod sockets;
mod socks4;
mod socks5;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod upload;

use std::collections::HashSet;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, copy, sink, split};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::{debug, error, info, warn};

use crate::circpool::{self, Pool};
use crate::circuit::Circuit;
use crate::error::{Error, Result, bail};
use crate::internal::BoxFuture;
use crate::internal::outgoing;
use crate::internal::warnlimit::WarnLimit;
use crate::onion::{self, NeedsClientKey, WrongClientKey};
use crate::stream::{self, EndError, Stream};
use exits::Failed;
use host::{Host, check_addr};
use refusal::Refusal;
use request::{Command, NoRequest, Protocol, Reply, Request};
use room::{Place, Places};
use sockets::Ends;
use upload::{Owner, Upload, read_chunk};

/// How many connections the server handles at once. One that waits for data takes about 10 kB, and one
/// whose upload has to wait up to 100 kB more. While all places are taken, all together can take
/// another 64 MB, see [`upload`].
const MAX_CONNECTIONS: usize = 1024;
/// How long it can take to receive a request, and to connect to an onion service.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// How long an application gets to close its side after it has got everything.
const LINGER_TIMEOUT: Duration = Duration::from_secs(5);
/// How many addresses the server remembers that it has looked up.
const MAX_LOOKED_UP: usize = 1000;

/// Connects a [`Server`] to onion services.
pub trait Onions: Send + Sync + 'static {
    /// A connection to one. It ends when this is dropped.
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    /// Connects to a port of the onion service with this address. Connections that differ in
    /// `isolation` must not share circuits.
    ///
    /// The server drops the future if the application closes its connection meanwhile, or after two
    /// minutes. If the error has [`NeedsClientKey`] or [`WrongClientKey`] in it, the server can tell
    /// the application, see [`Server::with_extended_errors`].
    fn connect(
        &self,
        address: &str,
        port: u16,
        isolation: Option<&str>,
    ) -> impl Future<Output = Result<Self::Stream>> + Send;
}

impl Onions for onion::Client {
    type Stream = onion::Stream;

    async fn connect(&self, address: &str, port: u16, isolation: Option<&str>) -> Result<onion::Stream> {
        onion::Client::connect(self, address, port, isolation).await
    }
}

/// A connection, of whatever type.
trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

/// See [`Onions::connect`].
type ConnectOnion = dyn Fn(String, u16, Option<String>) -> BoxFuture<Result<Box<dyn Duplex>>> + Send + Sync;

/// A SOCKS and HTTP proxy that sends connections through Tor. It can be a DNS server too.
///
/// It can listen at several addresses at once. All of them share its limits: it handles up to 1024
/// connections and 512 DNS questions at the same time. While there are more connections, new ones
/// wait until another ends.
pub struct Server {
    inner: Arc<Inner>,
}

#[derive(Clone)]
struct Inner {
    pool: Arc<Pool>,
    onions: Option<Arc<ConnectOnion>>,
    extended_errors: bool,
    ready: Option<Arc<dyn Fn() -> BoxFuture<Result<()>> + Send + Sync>>,
    places: Arc<Places>,
    /// One for each question that can wait for an answer.
    questions: Arc<Semaphore>,
    notes: Arc<Notes>,
}

#[derive(Default)]
struct Notes {
    warnings: WarnLimit,
    /// The addresses that were lately looked up through Tor. They only decide about a warning, so
    /// it is no problem if some are forgotten.
    looked_up: Mutex<HashSet<IpAddr>>,
}

/// What an application gets for a request.
enum Opened {
    Stream(Box<dyn Duplex>),
    Addr(IpAddr),
}

impl Server {
    /// Returns a server that opens streams on the circuits of a pool.
    pub fn new(pool: Pool) -> Server {
        let inner = Inner {
            pool: Arc::new(pool),
            onions: None,
            extended_errors: false,
            ready: None,
            places: Arc::new(Places::new(MAX_CONNECTIONS)),
            questions: Arc::new(Semaphore::new(dns::MAX_QUESTIONS)),
            notes: Arc::default(),
        };
        Server { inner: Arc::new(inner) }
    }

    /// Also connects to onion services. Otherwise requests for them fail.
    pub fn with_onions(mut self, onions: impl Onions) -> Server {
        let onions = Arc::new(onions);
        Arc::make_mut(&mut self.inner).onions = Some(Arc::new(move |address, port, isolation| {
            let onions = onions.clone();
            Box::pin(async move {
                let stream = onions.connect(&address, port, isolation.as_deref()).await?;
                Ok(Box::new(stream) as Box<dyn Duplex>)
            })
        }));
        self
    }

    /// Has the server reply with 0xF4 if an onion service needs a client key and there is none, and
    /// with 0xF5 if the service does not accept it, as C Tor does with `ExtendedErrors`. Otherwise
    /// both are general failures.
    pub fn with_extended_errors(mut self) -> Server {
        Arc::make_mut(&mut self.inner).extended_errors = true;
        self
    }

    /// Has the server call this for each request before it acts on it. It can hold the request while
    /// Tor cannot be used yet. If it returns an error, the application is told that the request has
    /// timed out.
    pub fn with_ready<F>(mut self, ready: impl Fn() -> F + Send + Sync + 'static) -> Server
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        Arc::make_mut(&mut self.inner).ready = Some(Arc::new(move || Box::pin(ready())));
        self
    }

    /// Serves the connections that arrive at a listener, which must have a loopback address. It only
    /// returns if there is something wrong with that. When the future is dropped, all its
    /// connections end.
    pub async fn serve(&self, listener: TcpListener) -> Result<Infallible> {
        let addr = check_loopback("SOCKS5 server", listener.local_addr()?)?;
        info!(%addr, "SOCKS5 server listening");
        let listener = &listener;
        let accept = || async move {
            let (conn, app) = listener.accept().await?;
            let _ = outgoing::set_options(&conn); // It works without too
            let ends = conn.local_addr().ok().map(|here| (app, here));
            Ok((conn, ends))
        };
        self.serve_all(accept).await
    }

    /// Serves the connections that a function accepts, for ever.
    async fn serve_all<F, C>(&self, accept: impl Fn() -> F) -> Result<Infallible>
    where
        F: Future<Output = io::Result<(C, Option<Ends>)>>,
        C: Duplex + 'static,
    {
        const REASON: &str = "cannot accept connections, trying again";
        let mut connections = JoinSet::new();
        let mut wait = Duration::ZERO;
        loop {
            let accepted = tokio::select! {
                accepted = accept() => accepted,
                Some(_) = connections.join_next() => continue,
            };
            match accepted {
                Ok((conn, ends)) => {
                    wait = Duration::ZERO;
                    let place = self.inner.places.take(ends).await;
                    connections.spawn(self.inner.clone().handle(conn, place));
                }
                // Too many open files, for one. That can pass, as can all other errors of a listener
                // that is there.
                Err(err) => {
                    wait = (2 * wait).clamp(Duration::from_millis(5), Duration::from_secs(1));
                    if self.inner.notes.warnings.allow(REASON) {
                        warn!(error = %err, retry_in = ?wait, "{REASON}");
                    } else {
                        debug!(error = %err, retry_in = ?wait, "{REASON}");
                    }
                    sleep(wait).await;
                }
            }
        }
    }

    /// Answers the DNS questions that arrive at a socket, which must have a loopback address. Only
    /// the lookups go through Tor, not the connections that programs make afterwards. It only
    /// returns if there is something wrong with the address.
    pub async fn serve_dns(&self, socket: UdpSocket) -> Result<Infallible> {
        let addr = check_loopback("DNS server", socket.local_addr()?)?;
        info!(%addr, "DNS server listening");
        dns::serve(&self.inner, socket).await
    }
}

/// Prevents that other computers can use the server by accident.
fn check_loopback(server: &str, addr: SocketAddr) -> Result<SocketAddr> {
    if !addr.ip().to_canonical().is_loopback() {
        bail!("{server} must bind to loopback address, got {}", addr.ip());
    }
    Ok(addr)
}

impl Inner {
    /// Serves the connection of an application, until it ends or another one needs its place.
    async fn handle(self: Arc<Self>, conn: impl Duplex, place: Arc<Place>) {
        place.end.run_until_cancelled(self.serve_one(conn, &place)).await;
    }

    async fn serve_one(&self, conn: impl Duplex, place: &Place) {
        let mut conn = BufReader::new(conn);
        let request = match timeout(REQUEST_TIMEOUT, request::read(&mut conn)).await {
            Ok(Ok(request)) => request,
            Ok(Err(NoRequest { err, answer })) => {
                self.log_no_request("request failed", &err);
                if !answer.is_empty() {
                    finish(&mut conn, &answer).await;
                }
                return;
            }
            Err(_) => return debug!(error = "it was not complete in time", "request failed"),
        };
        if request.by_address && request.command == Command::Connect {
            self.warn_about_address(&request.host);
        }

        let (protocol, first, left) = match &request.protocol {
            Protocol::HttpForward { head, body } => (&request.protocol, head.clone(), Some(*body)),
            protocol => (protocol, Vec::new(), None),
        };
        let owner = Owner { isolation: request.isolation.clone(), host: request.host.to_string() };
        let upload = place.begin_upload(owner, first, left);
        upload.add(conn.buffer().to_vec());
        let mut app = conn.into_inner();

        let opened = tokio::select! {
            biased;
            opened = self.open(&request) => opened,
            () = upload.read_until_gone(&mut app) => {
                return debug!(error = "the application has closed the connection", "request failed");
            }
        };
        match opened {
            Ok(Opened::Stream(site)) => {
                let answer = protocol.answer(Reply::Success, None);
                let forward = matches!(protocol, Protocol::HttpForward { .. });
                if let Err(err) = relay(&mut app, site, upload, &answer, forward).await {
                    debug!(error = %err, "stream ended early");
                }
                finish(&mut app, &[]).await;
            }
            Ok(Opened::Addr(addr)) => finish(&mut app, &protocol.answer(Reply::Success, Some(addr))).await,
            Err(reply) => finish(&mut app, &protocol.answer(reply, None)).await,
        }
    }

    /// Does what an application asks for.
    async fn open(&self, request: &Request) -> Result<Opened, Reply> {
        if let Some(ready) = &self.ready
            && let Err(err) = ready().await
        {
            debug!(error = %err, "request not served");
            return Err(Reply::Expired);
        }
        let (what, opened) = match (request.command, &request.host) {
            // Such a name must never reach an exit relay, which would learn it.
            (Command::Connect, Host::Onion(name)) => {
                debug!(".onion CONNECT");
                ("onion connect failed", self.connect_onion(name, request).await)
            }
            (Command::Resolve, Host::Onion(_)) => {
                self.log_no_request("resolve failed", &Refusal::OnionLookup.into());
                return Err(Reply::HostUnreachable);
            }
            (Command::Connect, _) => {
                debug!("CONNECT");
                ("connect failed", self.connect(request).await)
            }
            (Command::Resolve, _) => {
                debug!("RESOLVE");
                ("resolve failed", self.resolve(request).await)
            }
        };
        opened.map_err(|Failed { reply, err }| {
            // As applications can repeat such a request all the time, it is only an error once a
            // minute for each reply.
            if self.notes.warnings.allow(&format!("{what}: {reply:?}")) {
                error!(error = %err, "{what}");
            } else {
                debug!(error = %err, "{what}");
            }
            reply
        })
    }

    async fn connect(&self, request: &Request) -> Result<Opened, Failed> {
        let target = &format!("{}:{}", request.host, request.port);
        let request = circpool::Request {
            host: request.host.to_string(),
            port: Some(request.port),
            isolation: request.isolation.clone(),
            avoid: Vec::new(),
        };
        let begin = |circuit: Arc<Circuit>, limit| async move { Stream::begin(&circuit, target, limit).await };
        let stream = exits::ask(&self.pool, request, begin).await?;
        Ok(Opened::Stream(Box::new(stream)))
    }

    async fn connect_onion(&self, name: &str, request: &Request) -> Result<Opened, Failed> {
        let Some(connect) = &self.onions else {
            return Err(Failed::new(Error::msg("the server does not connect to onion services")));
        };
        let connecting = connect(name.to_owned(), request.port, request.isolation.clone());
        let result = timeout(REQUEST_TIMEOUT, connecting).await;
        let err = match result.unwrap_or_else(|_| Err(Error::msg("it took too long"))) {
            Ok(stream) => return Ok(Opened::Stream(stream)),
            Err(err) => err,
        };
        let reply = if err.is::<WrongClientKey>() {
            Reply::WrongClientKey
        } else if err.is::<NeedsClientKey>() {
            Reply::NeedsClientKey
        } else {
            return Err(Failed::new(err));
        };
        Err(Failed { reply: if self.extended_errors { reply } else { Reply::Failure }, err })
    }

    /// Looks up the address of a name, for applications such as torsocks.
    async fn resolve(&self, request: &Request) -> Result<Opened, Failed> {
        let addr = match &request.host {
            Host::Addr(addr) => *addr, // torsocks also asks for the addresses of addresses
            host => {
                let name = &host.to_string();
                let isolation = request.isolation.clone();
                let request = circpool::Request { host: name.clone(), isolation, ..Default::default() };
                let found = exits::ask(&self.pool, request, |circuit, limit| async move {
                    external(stream::resolve(&circuit, name, limit).await?)
                });
                found.await?[0]
            }
        };
        self.notes.add_looked_up(addr);
        Ok(Opened::Addr(addr))
    }

    /// Logs why a connection ended without a request that the server accepts. Applications can
    /// repeat a refused request for ever, so each reason is only a warning once a minute.
    fn log_no_request(&self, message: &str, err: &Error) {
        debug!(error = %err, "{message}");
        if let Some(reason) = err.find::<Refusal>().map(Refusal::to_string)
            && self.notes.warnings.allow(&reason)
        {
            warn!(reason, "refused a request");
        }
    }

    /// If an application wants to connect to an address, it often has asked a DNS server for it,
    /// without Tor. The user should know, so there is a warning, as in C Tor. Applications such as
    /// torsocks look names up through Tor first, which is fine.
    fn warn_about_address(&self, host: &Host) {
        const REASON: &str = "an application gives an IP address, not a name: if it has looked up the name itself, \
                              your DNS server knows it. Set it to send names to the proxy, with SOCKS5 or SOCKS4a";
        let Host::Addr(addr) = host else { return };
        if !self.notes.looked_up.lock().unwrap().contains(addr) && self.notes.warnings.allow(REASON) {
            warn!("{REASON}");
        }
    }
}

impl Notes {
    fn add_looked_up(&self, addr: IpAddr) {
        let mut looked_up = self.looked_up.lock().unwrap();
        if looked_up.len() >= MAX_LOOKED_UP {
            looked_up.clear();
        }
        looked_up.insert(addr);
    }
}

/// Returns the addresses that are on the Internet, or an error if there are none. An exit relay must
/// not be able to lead applications to a computer in the user's own network.
fn external(addrs: Vec<IpAddr>) -> Result<Vec<IpAddr>> {
    let found: Vec<_> = addrs.into_iter().filter_map(|addr| check_addr(addr).ok()).collect();
    if found.is_empty() {
        return Err(Error::from(EndError { reason: EndError::RESOLVE_FAILED }).marked(Refusal::InternalHost));
    }
    Ok(found)
}

/// Copies data in both directions until one side closes, and ends the stream then. The error is why
/// the destination may have sent more than has arrived.
async fn relay(
    app: &mut impl Duplex,
    site: Box<dyn Duplex>,
    upload: &Upload,
    answer: &[u8],
    forward: bool,
) -> Result<()> {
    let (mut from_app, to_app) = split(app);
    let (mut from_site, mut to_site) = split(site);
    let mut download = Download { app: Some(to_app), upload };
    tokio::select! {
        result = async {
            download.send(answer).await;
            if forward {
                download.pass_on_answer(&mut from_site).await?;
            }
            download.pass_on(&mut from_site).await
        } => result,
        // Tor streams cannot be closed in one direction only, so this ends the stream, as in C Tor.
        _ = async { tokio::join!(upload.read(&mut from_app), upload.send(&mut to_site)) } => Ok(()),
        () = upload.is_stuck() => Ok(()),
    }
}

/// What an application gets.
struct Download<'a, W> {
    /// It is `None` once that has failed. The application is gone then, but an upload may still be on
    /// its way. So what arrives is still read, which keeps the stream open, but discarded.
    app: Option<W>,
    upload: &'a Upload,
}

impl<W: AsyncWrite + Unpin> Download<'_, W> {
    async fn send(&mut self, data: &[u8]) {
        if let Some(app) = &mut self.app
            && app.write_all(data).await.is_err()
        {
            self.app = None;
            self.upload.gone.cancel();
        }
    }

    /// Passes on what the site sends, up to its end.
    async fn pass_on(&mut self, site: &mut (impl AsyncRead + Unpin)) -> Result<()> {
        loop {
            let chunk = read_chunk(site, upload::CHUNK).await?;
            if chunk.is_empty() {
                return Ok(());
            }
            self.send(&chunk).await;
        }
    }

    /// Passes on the head of the site's answer to an ordinary HTTP request, which is all that has to
    /// be changed.
    async fn pass_on_answer(&mut self, site: &mut (impl AsyncRead + Unpin)) -> Result<()> {
        let mut site = BufReader::new(site);
        loop {
            match http::read_answer_head(&mut site).await {
                Ok((head, last)) => {
                    self.send(&head).await;
                    if last {
                        break;
                    }
                }
                Err(err) => {
                    self.send(&http::no_valid_answer()).await;
                    return Err(err);
                }
            }
        }
        self.send(site.buffer()).await;
        Ok(())
    }
}

/// Sends an application the last there is for it, and waits for it to close its side. If that were
/// closed while it is still sending, that could destroy what it has not read yet.
async fn finish(app: &mut (impl AsyncRead + AsyncWrite + Unpin), last: &[u8]) {
    let finish = async {
        app.write_all(last).await?;
        app.shutdown().await?;
        copy(app, &mut sink()).await?;
        io::Result::Ok(())
    };
    let _ = timeout(LINGER_TIMEOUT, finish).await;
}
