//! The servers that the client gets directory documents from.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rand::seq::SliceRandom;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use super::NotConnected;
use crate::circuit::Circuit;
use crate::directory::{AUTHORITIES, bootstrap_circuit};
use crate::error::Result;
use crate::internal::BoxFuture;

/// How long the client waits for a directory authority to answer before it also tries the next one.
const AUTHORITY_PATIENCE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// Directory caches are asked over ordinary circuits. The network currently has them refuse any
    /// request after the first on a circuit that comes from another relay (`DoSBeginDirLimitEnabled`
    /// in the consensus).
    Cache,
    Authority,
    /// A bridge of the user.
    Bridge,
}

/// A server for directory documents. What it sends is verified in the same way for all kinds.
pub(super) struct DirServer {
    pub(super) name: String,
    pub(super) kind: Kind,
    /// Builds a circuit to it.
    connect: Arc<dyn Fn() -> BoxFuture<Result<Arc<Circuit>>> + Send + Sync>,
    /// The first circuit, or why there is none, if that is known already.
    connected: Option<Result<Arc<Circuit>>>,
}

impl DirServer {
    pub(super) fn new<F>(name: String, kind: Kind, connect: impl Fn() -> F + Send + Sync + 'static) -> DirServer
    where
        F: Future<Output = Result<Arc<Circuit>>> + Send + 'static,
    {
        DirServer { name, kind, connect: Arc::new(move || Box::pin(connect())), connected: None }
    }

    /// Returns a circuit for a request, which is to be dropped after that. A cache takes only one
    /// request on each.
    pub(super) async fn circuit(&mut self) -> Result<Arc<Circuit>> {
        let connected = match self.connected.take() {
            Some(connected) => connected,
            None => (self.connect)().await,
        };
        connected.map_err(|err| err.marked(NotConnected))
    }
}

/// Goes through servers in order, for a loop that asks each until one gives it what it wants. The
/// directory authorities, which come last, are returned in the order in which they accept a circuit
/// or fail to. Normally that is the first one, and no other is contacted. But one that is overloaded or
/// blocked may not answer at all, so each time [`AUTHORITY_PATIENCE`] passes the next one is tried as
/// well.
pub(super) struct InTurn {
    left: VecDeque<DirServer>,
    /// Those that the client is connecting to. It stops when this is dropped.
    connecting: JoinSet<DirServer>,
    /// When it is time to try the next authority.
    next: Instant,
}

impl InTurn {
    pub(super) fn new(servers: Vec<DirServer>) -> InTurn {
        InTurn { left: servers.into(), connecting: JoinSet::new(), next: Instant::now() }
    }

    pub(super) async fn next(&mut self) -> Option<DirServer> {
        if let Some(server) = self.left.pop_front_if(|server| server.kind != Kind::Authority) {
            return Some(server);
        }
        loop {
            if self.next <= Instant::now()
                && let Some(mut server) = self.left.pop_front()
            {
                self.connecting.spawn(async {
                    server.connected = Some((server.connect)().await);
                    server
                });
                self.next = Instant::now() + AUTHORITY_PATIENCE;
            }
            tokio::select! {
                connected = self.connecting.join_next() => {
                    self.next = Instant::now(); // If this one is not good enough
                    return connected.map(|server| server.expect("connecting does not panic"));
                }
                () = sleep_until(self.next), if !self.left.is_empty() => {}
            }
        }
    }
}

/// Returns the directory authorities in random order, to be asked over a direct connection. Over IPv6
/// these are only the few that have an address for it.
pub(super) fn directory_authorities(over_ipv6: bool) -> Vec<DirServer> {
    let mut authorities: Vec<_> =
        AUTHORITIES.iter().filter(|authority| !over_ipv6 || authority.ipv6.is_some()).collect();
    authorities.shuffle(&mut rand::rng());
    let server = |authority: &'static _| {
        let connect = move || bootstrap_circuit(authority, over_ipv6);
        DirServer::new(format!("authority {}", authority.nickname), Kind::Authority, connect)
    };
    authorities.into_iter().map(server).collect()
}

#[cfg(test)]
pub(super) mod testing {
    use super::*;
    use crate::error::Error;

    /// Returns servers that are only good for their names, which tell of what kind they are: an
    /// authority begins with "authority", and a bridge with "bridge".
    pub(crate) fn servers(names: &[&str]) -> Vec<DirServer> {
        let server = |name: &&str| {
            let kind = match name.split(' ').next() {
                Some("authority") => Kind::Authority,
                Some("bridge") => Kind::Bridge,
                _ => Kind::Cache,
            };
            DirServer::new(name.to_string(), kind, async || Err(Error::msg("not there")))
        };
        names.iter().map(server).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::time::sleep;

    use super::testing::servers;
    use super::*;
    use crate::circuit::testing::build;
    use crate::error::Error;

    const SECOND: Duration = Duration::from_secs(1);

    /// An authority that does not answer only holds the client up for a few seconds, no more
    /// authorities are contacted than needed, and connections that are not used are closed.
    #[tokio::test(start_paused = true)]
    async fn authorities_overlap() {
        let good = (SECOND, true);
        let (silent, slow, refuses) = ((30 * SECOND, false), (20 * SECOND, true), (Duration::ZERO, false));
        for (name, answers, contacted, took, returned) in [
            ("normal", &[good, good, good][..], 1, SECOND, "0"),
            ("first refuses", &[refuses, good, good], 2, SECOND, "01"),
            ("first is silent", &[silent, good, good], 2, AUTHORITY_PATIENCE + SECOND, "1"),
            ("first is slow", &[slow, good, good], 2, AUTHORITY_PATIENCE + SECOND, "1"),
            ("silent, then refuses", &[silent, refuses, good, good], 3, AUTHORITY_PATIENCE + SECOND, "12"),
            (
                "only the last is good",
                &[silent, silent, silent, silent, silent, silent, good],
                7,
                6 * AUTHORITY_PATIENCE + SECOND,
                "6",
            ),
            ("slow is the best", &[silent, slow, silent], 3, AUTHORITY_PATIENCE + 20 * SECOND, "1"),
            ("all silent", &[silent, silent, silent], 3, 2 * AUTHORITY_PATIENCE + 30 * SECOND, "012"),
        ] {
            let count = Arc::new(AtomicUsize::new(0));
            let circuits = Arc::new(Mutex::new(Vec::new()));
            let servers = answers.iter().enumerate().map(|(i, &(after, works))| {
                let (count, circuits) = (count.clone(), circuits.clone());
                DirServer::new(i.to_string(), Kind::Authority, move || {
                    let (count, circuits) = (count.clone(), circuits.clone());
                    async move {
                        count.fetch_add(1, Ordering::Relaxed);
                        sleep(after).await;
                        if !works {
                            return Err(Error::msg("no answer"));
                        }
                        let circuit = build(1).await.0.finish();
                        circuits.lock().unwrap().push(Arc::downgrade(&circuit));
                        Ok(circuit)
                    }
                })
            });
            let (start, mut got, mut servers) = (Instant::now(), String::new(), InTurn::new(servers.collect()));
            while let Some(mut server) = servers.next().await {
                got += &server.name;
                match server.circuit().await {
                    Ok(_) => break,
                    Err(err) => assert!(err.is::<NotConnected>()),
                }
            }
            assert_eq!((got.as_str(), start.elapsed()), (returned, took), "{name}");
            assert_eq!(count.load(Ordering::Relaxed), contacted, "{name}");
            drop(servers);
            sleep(60 * SECOND).await; // Until the others have answered
            assert!(circuits.lock().unwrap().iter().all(|circuit| circuit.upgrade().is_none()), "{name}: one is open");
        }
    }

    /// Directory caches are asked strictly one after another, and before the authorities.
    #[tokio::test(start_paused = true)]
    async fn caches_do_not_overlap() {
        let names = ["cache 1", "cache 2", "bridge 1", "authority"];
        let mut servers = InTurn::new(servers(&names));
        for name in names {
            let server = servers.next().await.unwrap();
            assert_eq!((&*server.name, server.connected.is_some()), (name, server.kind == Kind::Authority));
            sleep(60 * SECOND).await;
        }
        assert!(servers.next().await.is_none());
    }

    /// Which authorities a client without IPv4 asks, and at which address it asks them.
    #[tokio::test]
    async fn authorities_over_ipv6() {
        let names = |over_ipv6| {
            let servers = directory_authorities(over_ipv6);
            assert!(servers.iter().all(|server| server.kind == Kind::Authority));
            let mut names: Vec<_> = servers.into_iter().map(|server| server.name).collect();
            names.sort();
            names
        };
        let want = ["authority dannenberg", "authority gabelmoo", "authority maatuska", "authority tor26"];
        assert_eq!(names(true), want);
        assert_eq!(names(false).len(), AUTHORITIES.len());

        // The connections of a test go nowhere else.
        let connected = Arc::new(Mutex::new(Vec::new()));
        let to = connected.clone();
        let _replaced = crate::internal::outgoing::replace(Arc::new(move |addr, _| {
            to.lock().unwrap().push(addr);
            Box::pin(async { Err(std::io::ErrorKind::ConnectionRefused.into()) })
        }));
        for over_ipv6 in [false, true] {
            let mut server = directory_authorities(over_ipv6).pop().unwrap();
            assert!(server.circuit().await.is_err());
            assert_eq!(connected.lock().unwrap().pop().unwrap().is_ipv6(), over_ipv6);
        }
    }
}
