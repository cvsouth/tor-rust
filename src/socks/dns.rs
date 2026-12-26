//! Answers DNS questions, like C Tor's `DNSPort`, for programs that look names up themselves. An
//! exit relay looks them up, as for RESOLVE. Exits only find the addresses of names and the names of
//! addresses, so other questions have no answer.
//!
//! What is not a DNS question is ignored. A web page can make a browser send UDP packets to any
//! port, such as those of WebRTC and HTTP/3, but none that is a DNS question.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout_at};
use tracing::{debug, warn};

use super::dns_message::{A, AAAA, Answer, Code, HTTPS, INTERNET, PTR, Question, SVCB, reverse_network};
use super::exits::{self, DNS_ISOLATION, Failed};
use super::host::{Host, check_addr, ends_in};
use super::refusal::Refusal;
use super::{Inner, external};
use crate::circpool::Request;
use crate::circuit::Circuit;
use crate::error::{Error, Result};
use crate::stream::{self, EndError, NotFound};

// A question has no connection that ends and gives its place back. So there is a limit of its own,
// which takes no places from connections.

/// How many questions can wait for an answer.
pub(super) const MAX_QUESTIONS: usize = 512;
/// How long a lookup can take. Programs give up sooner, but often ask again.
const LOOKUP_WINDOW: Duration = Duration::from_secs(30);
/// How long a lookup goes on at least. If there are too many questions then, a new one takes the
/// place of the oldest lookup, so that names which cannot be looked up do not block the server.
/// Before that, new ones are ignored. A web page cannot cause that: with names that get no answer,
/// it had Chrome ask 768 questions in [`LOOKUP_WINDOW`], but only 230 in this time.
const SETTLED_AFTER: Duration = Duration::from_secs(5);

/// The domains that are not for the Internet: RFC 6762, RFC 6761, RFC 8375 and ICANN's decision on
/// `.internal`.
const INTERNAL_DOMAINS: [&str; 4] = ["local", "localhost", "home.arpa", "internal"];

/// Why an exit is not asked for the answer to a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum NotAsked {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("something follows the name of an onion service, such as a search domain")]
    OnionInside,
    #[error("only A, AAAA and PTR are supported, and PTR only for addresses")]
    Unsupported,
    /// Browsers ask for the HTTPS record of each site next to its address. They do well without
    /// one. But if they hear that this is not supported, they ask the next DNS server.
    #[error("exits cannot look up HTTPS records")]
    NoRecord,
}

impl NotAsked {
    fn code(self) -> Code {
        match self {
            NotAsked::NoRecord => Code::Success,
            NotAsked::Unsupported => Code::Unsupported,
            NotAsked::Refused(Refusal::BadHost) => Code::BadFormat,
            // The name is internal or that of an onion service. C Tor answers that it has failed.
            // But then programs ask the next DNS server, which must not learn a .onion name
            // (RFC 7686).
            NotAsked::Refused(_) | NotAsked::OnionInside => Code::NoName,
        }
    }
}

/// What an exit is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Lookup {
    AddrsOf(String),
    NameOf(IpAddr),
}

impl Lookup {
    /// Returns what an exit has to be asked for to answer a question.
    pub(super) fn new(question: &Question) -> Result<Lookup, NotAsked> {
        check_ending(&question.name)?;
        if !question.is_ordinary() || question.class != INTERNET {
            return Err(NotAsked::Unsupported);
        }
        match question.kind {
            A | AAAA => {
                let name = check_name(&question.name)?;
                if !name.contains('.') {
                    return Err(Refusal::InternalHost.into()); // Such as "printer"
                }
                Ok(Lookup::AddrsOf(name))
            }
            PTR => match reverse_network(&question.name) {
                Some((network, true)) => Ok(Lookup::NameOf(check_addr(network.0)?)),
                _ => Err(NotAsked::Unsupported),
            },
            SVCB | HTTPS => Err(NotAsked::NoRecord),
            _ => Err(NotAsked::Unsupported),
        }
    }
}

/// Returns an error if a name only has a meaning in Tor or in the user's own network. That does not
/// depend on what is asked about it, nor on what is in front of the ending: neither an exit nor
/// another DNS server must learn the name.
fn check_ending(name: &str) -> Result<(), NotAsked> {
    if ends_in(name, &["onion"]) {
        return Err(Refusal::OnionLookup.into());
    }
    if has_onion_inside(name) {
        return Err(NotAsked::OnionInside);
    }
    let is_internal = reverse_network(name).is_some_and(|(network, _)| network.is_internal());
    if is_internal || ends_in(name, &INTERNAL_DOMAINS) {
        return Err(Refusal::InternalHost.into());
    }
    Ok(())
}

/// Reports whether a name has the address of an onion service in it, but not at the end. The system
/// makes such names when it adds a search domain, like `fritz.box`, to a `.onion` name that it could
/// not look up. The exit relay would learn the address. It does not do that with the names that
/// applications send to the proxy, so there they are allowed: some gateways have such names.
fn has_onion_inside(name: &str) -> bool {
    let is_address =
        |label: &str| label.len() == 56 && label.bytes().all(|c| c.is_ascii_alphabetic() || matches!(c, b'2'..=b'7'));
    let labels: Vec<_> = name.split('.').collect();
    labels.windows(2).any(|pair| is_address(pair[0]) && pair[1].eq_ignore_ascii_case("onion"))
}

/// Does the same as [`Host::parse`] for a name in DNS, where it cannot be an address.
fn check_name(name: &str) -> Result<String, NotAsked> {
    if name.contains('\0') {
        return Err(Refusal::BadHost.into()); // One at the end would be left out
    }
    match Host::parse(name.as_bytes())? {
        Host::Addr(_) => Err(Refusal::BadHost.into()),
        Host::Name(name) | Host::Onion(name) => {
            check_ending(&name)?;
            Ok(name.trim_end_matches('.').to_owned())
        }
    }
}

/// Answers the questions that arrive at a socket.
pub(super) async fn serve(inner: &Arc<Inner>, socket: UdpSocket) -> Result<Infallible> {
    let mut questions = Questions::new(inner.clone());
    let mut message = vec![0; 1 << 16]; // On Windows, a packet that does not fit is an error
    loop {
        let answers = tokio::select! {
            received = socket.recv_from(&mut message) => match received {
                Ok((len, from)) => Vec::from_iter(questions.add(&message[..len], from)),
                Err(err) => {
                    inner.warn_dns("cannot receive a DNS question, trying again", &err);
                    sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
            answers = questions.answers() => answers,
        };
        for (answer, to) in answers {
            let _ = socket.send_to(&answer, to).await; // Can fail if the program has given up
        }
    }
}

/// The questions that wait for an answer.
pub(super) struct Questions {
    inner: Arc<Inner>,
    running: HashMap<Lookup, Progress>,
    lookups: JoinSet<(Lookup, Answer)>,
}

struct Progress {
    begun: Instant,
    task: AbortHandle,
    /// Who waits for it.
    askers: Vec<Asker>,
}

/// An application that has asked a question.
struct Asker {
    question: Question,
    from: SocketAddr,
    _place: OwnedSemaphorePermit,
}

impl Questions {
    pub(super) fn new(inner: Arc<Inner>) -> Questions {
        Questions { inner, running: HashMap::new(), lookups: JoinSet::new() }
    }

    /// Returns the answer to a message and where it goes, or begins the lookup that it needs.
    pub(super) fn add(&mut self, message: &[u8], from: SocketAddr) -> Option<(Vec<u8>, SocketAddr)> {
        let question = Question::parse(message).filter(|_| from.ip().to_canonical().is_loopback())?;
        let lookup = match Lookup::new(&question) {
            Ok(lookup) => lookup,
            Err(why) => {
                match why {
                    // The user can do something about it.
                    NotAsked::Refused(refusal @ Refusal::OnionLookup) => {
                        self.inner.log_no_request("DNS question refused", &refusal.into());
                    }
                    _ => debug!(error = %why, "DNS question refused"),
                }
                return Some((question.answer(&Answer::Nothing(why.code())), from));
            }
        };

        let is_same = |asker: &Asker| asker.question == question && asker.from == from;
        if self.running.get(&lookup).is_some_and(|progress| progress.askers.iter().any(is_same)) {
            return None; // A program asks again if it has to wait
        }
        let place = self.place()?;
        let progress = self.running.entry(lookup).or_insert_with_key(|lookup| {
            let (inner, lookup) = (self.inner.clone(), lookup.clone());
            let task = self.lookups.spawn(async move {
                let answer = inner.look_up(&lookup).await;
                (lookup, answer)
            });
            Progress { begun: Instant::now(), task, askers: Vec::new() }
        });
        progress.askers.push(Asker { question, from, _place: place });
        None
    }

    /// Takes a place for a question. If there is none, this gives up the oldest lookup, unless it
    /// has just begun.
    fn place(&mut self) -> Option<OwnedSemaphorePermit> {
        let free = &self.inner.questions;
        if let Ok(place) = free.clone().try_acquire_owned() {
            return Some(place);
        }
        self.inner.warn_dns("too many DNS questions at once: some get no answer", &format!("limit {MAX_QUESTIONS}"));
        let (oldest, progress) = self.running.iter().min_by_key(|(_, progress)| progress.begun)?;
        if progress.begun.elapsed() < SETTLED_AFTER {
            return None;
        }
        progress.task.abort();
        let oldest = oldest.clone();
        self.running.remove(&oldest);
        free.clone().try_acquire_owned().ok()
    }

    /// Waits until a lookup has ended, and returns the answers to all who wait for it.
    pub(super) async fn answers(&mut self) -> Vec<(Vec<u8>, SocketAddr)> {
        loop {
            let Some(ended) = self.lookups.join_next_with_id().await else { std::future::pending().await };
            // One that was given up can have ended just before.
            let is = |id| move |_: &Lookup, progress: &mut Progress| progress.task.id() == id;
            let (id, answer) = match ended {
                Ok((id, (_, answer))) => (id, answer),
                Err(err) => (err.id(), Answer::Nothing(Code::Failure)),
            };
            if let Some((_, progress)) = self.running.extract_if(is(id)).next() {
                let answers = progress.askers.iter().map(|asker| (asker.question.answer(&answer), asker.from));
                return answers.collect();
            }
        }
    }
}

impl Inner {
    /// Logs something that can happen all the time.
    fn warn_dns(&self, message: &str, error: &dyn std::fmt::Display) {
        if self.notes.warnings.allow(message) {
            warn!(%error, "{message}");
        } else {
            debug!(%error, "{message}");
        }
    }

    /// Has an exit look something up.
    pub(super) async fn look_up(&self, lookup: &Lookup) -> Answer {
        let until = Instant::now() + LOOKUP_WINDOW;
        let result = async {
            if let Some(ready) = &self.ready {
                let ready = timeout_at(until, ready()).await;
                ready.map_err(|_| Error::msg(format!("the client was not ready within {LOOKUP_WINDOW:?}")))??;
            }
            debug!("DNS lookup");
            match lookup {
                Lookup::AddrsOf(name) => self.look_up_addrs(name, until).await,
                Lookup::NameOf(addr) => self.look_up_name(*addr, until).await,
            }
        };
        result.await.unwrap_or_else(|err| {
            self.warn_dns("DNS lookup failed", &err);
            Answer::Nothing(Code::Failure)
        })
    }

    async fn look_up_addrs(&self, name: &str, until: Instant) -> Result<Answer> {
        let found = &Mutex::new(Vec::new());
        let result = self.ask(name.to_owned(), until, |circuit, limit| async move {
            let addrs = match stream::resolve(&circuit, name, limit).await {
                // Programs ask for many names that do not exist. As in C Tor, one exit is enough to
                // say so.
                Err(err) if err.is::<NotFound>() => Vec::new(),
                addrs => external(addrs?)?,
            };
            let mut found = found.lock().unwrap();
            found.extend(addrs);
            if !found.is_empty() && !found.iter().any(IpAddr::is_ipv4) {
                // Nearly every name has an IPv4 address. If an exit has failed to look it up, but
                // has found an IPv6 address, it does not say so.
                return Err(Error::from(EndError { reason: EndError::RESOLVE_FAILED }).context("no IPv4 address"));
            }
            Ok(())
        });
        let result = result.await;
        let found = std::mem::take(&mut *found.lock().unwrap());
        if found.is_empty() {
            return result.map(|()| Answer::Nothing(Code::NoName));
        }
        found.iter().for_each(|addr| self.notes.add_looked_up(*addr));
        Ok(Answer::Addrs(found)) // Several exits may have found no IPv4 address
    }

    async fn look_up_name(&self, addr: IpAddr, until: Instant) -> Result<Answer> {
        let asked = self.ask(addr.to_string(), until, |circuit, limit| async move {
            match stream::resolve_ptr(&circuit, addr, limit).await {
                Err(err) if err.is::<NotFound>() => Ok(Answer::Nothing(Code::NoName)),
                // The owner of an address can give it any name, such as localhost.
                name => Ok(check_name(&name?).map_or(Answer::Nothing(Code::NoName), Answer::Name)),
            }
        });
        asked.await
    }

    async fn ask<T, F: Future<Output = Result<T>>>(
        &self,
        host: String,
        until: Instant,
        ask: impl Fn(Arc<Circuit>, Duration) -> F,
    ) -> Result<T> {
        let request = Request { host, isolation: Some(DNS_ISOLATION.to_owned()), ..Default::default() };
        match timeout_at(until, exits::ask(&self.pool, request, ask)).await {
            Ok(result) => result.map_err(|Failed { err, .. }| err),
            Err(_) => Err(Error::msg(format!("no answer within {LOOKUP_WINDOW:?}"))),
        }
    }
}
