//! Gets the consensus and the microdescriptors of its relays.

use std::sync::Arc;

use tracing::{info, warn};

use super::NotConnected;
use super::builder::Builder;
use super::clock::{ClockError, local, warn_about};
use super::dirserver::{DirServer, InTurn, Kind};
use super::log::say;
use super::refresh::missing;
use crate::directory::{
    self, BadDiff, Cache, Consensus, KeyCert, MICRODESCS_PER_REQUEST, Relay, copy_microdescs, fetch_key_certs,
};
use crate::error::{Context as _, Error, Result, bail};

/// How many directory caches are asked for a document before the client gives up or turns to the
/// directory authorities.
pub(super) const MAX_CACHES: usize = 3;

/// How many directories have to send an expired consensus before the client stops asking others. A
/// single one could be out of date.
const MAX_EXPIRED: usize = 2;

/// A verified consensus, and the certificates that it was verified with.
type Verified = (Consensus, Vec<KeyCert>);

impl Builder {
    /// Gets a consensus with enough microdescriptors to build circuits. It is valid now, unless the
    /// directories have no such consensus, or the clock is wrong. This starts from the one in the
    /// cache, which can have expired. What is missing is fetched: from directory caches if circuits to
    /// them can be built with what there is, and otherwise, as on the first start, from the directory
    /// authorities.
    pub(super) async fn bootstrap(self: &Arc<Self>, cached: Option<Consensus>) -> Result<()> {
        if let Some(cached) = &cached {
            self.set_first_consensus(cached);
        }
        let consensus = match cached {
            Some(mut cached) if cached.check_time().is_ok() => {
                self.populate(&mut cached).await?;
                cached.into()
            }
            _ => self.fetch_consensus().await?,
        };
        warn_about(&consensus);
        self.set_consensus(consensus);
        Ok(())
    }

    /// Lets a builder that has no consensus yet build circuits from this one, if it has enough
    /// microdescriptors for that. With them the client can reach directory caches while it is still
    /// starting.
    fn set_first_consensus(&self, consensus: &Consensus) {
        if self.consensus().relays.is_empty() && has_enough(consensus) {
            self.set_consensus(consensus.clone());
        }
    }

    /// Fetches a consensus that is newer than the one that the builder has, if any, and those of its
    /// microdescriptors that are neither cached nor in that one. If there is no newer one, this
    /// returns the one that the builder has.
    pub(super) async fn fetch_consensus(self: &Arc<Self>) -> Result<Arc<Consensus>> {
        let current = self.consensus();
        let fetch = async |server: &mut DirServer, held: &Consensus| {
            fetch_verified(server, held, self.cache.load_key_certs()).await
        };
        let newer = fetch_newer(self.consensus_servers(), fetch, &current, &self.cache).await?;
        let Some(mut consensus) = newer else { return Ok(current) };
        load_microdescs(&mut consensus, &current, &self.cache);
        self.populate(&mut consensus).await?;
        Ok(consensus.into())
    }

    /// Fetches the microdescriptors that the consensus still lacks and caches them. It fails if too
    /// few are available to build circuits safely.
    async fn populate(self: &Arc<Self>, consensus: &mut Consensus) -> Result<()> {
        let caches = |consensus: &Consensus| {
            self.set_first_consensus(consensus);
            self.caches_for(consensus, MAX_CACHES)
        };
        let result = fetch_missing(fetch_microdescs, caches, || self.direct_servers(), consensus).await;
        say!("  {} relays with ntor keys", consensus.relays.len() - missing(&consensus.relays));
        self.save_microdescs(consensus);
        result
    }

    /// Asks one more directory cache for the microdescriptors that are still missing.
    pub(super) async fn fetch_rest(self: &Arc<Self>, consensus: &mut Consensus) {
        ask(&fetch_microdescs, self.caches_for(consensus, 1), consensus, |_| false).await;
        self.save_microdescs(consensus);
    }

    fn save_microdescs(&self, consensus: &Consensus) {
        if let Err(err) = self.cache.save_microdescs(&consensus.relays) {
            warn!(error = %err, "failed to cache microdescriptors");
        }
    }

    /// Returns the directory caches to ask for the microdescriptors that the consensus lacks: `n` of
    /// them, and more if one request each is not enough.
    fn caches_for(self: &Arc<Self>, consensus: &Consensus, n: usize) -> Vec<DirServer> {
        self.directory_caches(n + missing(&consensus.relays) / MICRODESCS_PER_REQUEST)
    }
}

/// Returns the cached consensus with its cached microdescriptors, if there is one. It need not be
/// valid now, as long as it is good enough to build circuits from.
pub(super) fn load(cache: &Cache) -> Option<Consensus> {
    let mut consensus = cache.load_consensus(&cache.load_key_certs())?;
    say!("Loaded consensus and key certs from cache, valid until {}", local(consensus.valid_until));
    load_microdescs(&mut consensus, &Consensus::default(), cache);
    Some(consensus)
}

/// Reduces the consensus to its useful relays and fills in their microdescriptors from the cache and
/// from the current consensus. Without the latter, a client that cannot write to its cache would
/// download all of them again at each refresh.
fn load_microdescs(consensus: &mut Consensus, current: &Consensus, cache: &Cache) {
    consensus.relays.retain(|Relay { flags, .. }| {
        flags.running && flags.valid && (flags.guard || flags.exit || flags.fast || flags.hs_dir)
    });
    say!("  {} relays with useful flags", consensus.relays.len());
    cache.load_microdescs(&mut consensus.relays);
    copy_microdescs(&mut consensus.relays, &current.relays);
}

/// Asks each of the servers in turn, using `fetch`, until one supplies a consensus. It must be newer
/// than the current one, so that a server that sends an old one has no effect.
///
/// A consensus that has expired is only used if two servers sent one, or if nobody has a better one.
/// Then either this computer's clock is fast, or the authorities have not made a new one, and asking
/// the others would only repeat the download. If that consensus is no newer than the current one, the
/// result is `None`: the current one is the best there is. With bridges, all servers are asked before
/// that: all but one can be out of date, if they are cut off from the network, and the client may only
/// reach directory caches through that one.
///
/// Each server is told which consensus the client has, so that it only sends what is new. If it says
/// that nothing is, that counts as sending the consensus again: it is a claim that nobody can check in
/// either case. After a diff that does not fit, the others are asked for the whole consensus, so that
/// bad diffs cannot keep the client on an old one.
async fn fetch_newer(
    servers: Vec<DirServer>,
    fetch: impl AsyncFn(&mut DirServer, &Consensus) -> Result<Option<Verified>>,
    current: &Consensus,
    cache: &Cache,
) -> Result<Option<Consensus>> {
    say!("Fetching consensus...");
    let bridges = servers.iter().any(|server| server.kind == Kind::Bridge);
    let max_expired = if bridges { servers.len() } else { MAX_EXPIRED };
    let none = Consensus::default();
    let mut best: Option<Verified> = None; // Newer than the current one
    let (mut bad_diff, mut expired, mut reached) = (false, 0, false);
    let mut servers = InTurn::new(servers);
    while let Some(mut server) = servers.next().await {
        let newest = best.as_ref().map_or(current, |(consensus, _)| consensus);
        let held = if bad_diff { &none } else { newest };
        let answer = match fetch(&mut server, held).await {
            Ok(answer) => answer,
            Err(err) => {
                bad_diff |= err.is::<BadDiff>();
                reached |= !err.is::<NotConnected>();
                warn!(directory = server.name, error = %err, "consensus fetch failed");
                continue;
            }
        };
        reached = true;
        let sent = answer.as_ref().map_or(held, |(consensus, _)| consensus);
        let (is_newer, valid_until) = (sent.valid_after > newest.valid_after, sent.valid_until);
        let problem = ClockError::check(sent).err();
        if is_newer {
            (best, bad_diff) = (answer, false);
            if problem.as_ref().is_none_or(ClockError::is_slow) {
                break; // There is no newer one
            }
        }
        let message = "the consensus has expired, or is not newer than the one in use";
        warn!(directory = server.name, %valid_until, "{message}");
        expired += usize::from(problem.is_some());
        if expired == max_expired {
            break;
        }
    }

    let problem =
        |consensus: &Consensus| ClockError::check(consensus).err().filter(|_| !consensus.is_reasonably_live());
    match best {
        Some((consensus, certs)) => match problem(&consensus) {
            Some(problem) => Err(problem.into()),
            None => Ok(Some(save(cache, consensus, &certs))),
        },
        None if expired == 0 || current.check_time().is_ok() => {
            let err = "no directory supplied a valid new consensus";
            Err(if reached { Error::msg(err) } else { Error::new(NotConnected).context(err) })
        }
        None => problem(current).map_or(Ok(None), |problem| Err(problem.into())),
    }
}

/// Saves a new consensus and its certificates. Returns the consensus to use, which is the cached one
/// if that is newer.
fn save(cache: &Cache, consensus: Consensus, certs: &[KeyCert]) -> Consensus {
    if let Err(err) = cache.save_key_certs(certs) {
        warn!(error = %err, "failed to cache key certs");
    }
    match cache.save_consensus(&consensus, certs) {
        Ok(newer) => newer.unwrap_or(consensus),
        Err(err) => {
            warn!(error = %err, "failed to cache consensus");
            consensus
        }
    }
}

/// Fetches a consensus that is newer than the one held, and verifies it with these certificates, which
/// come from the cache, or with new ones if that fails. It returns `None` if the server says that it
/// has no newer one.
async fn fetch_verified(server: &mut DirServer, held: &Consensus, certs: Vec<KeyCert>) -> Result<Option<Verified>> {
    let circuit = server.circuit().await?;
    let document = directory::fetch_newer_consensus(&circuit, held).await.context("fetch consensus")?;
    let Some(document) = document else { return Ok(None) };
    say!("  Fetched consensus from directory {} ({} bytes in full)", server.name, document.len());
    let verified = match Consensus::verify(document.clone(), &certs) {
        Ok(consensus) => (consensus, certs),
        Err(_) => {
            let circuit = if server.kind == Kind::Cache { server.circuit().await? } else { circuit };
            let certs = fetch_key_certs(&circuit).await?;
            say!("  Fetched {} authority key certificates", certs.len());
            (Consensus::verify(document, &certs)?, certs)
        }
    };
    say!("  Consensus cryptographically verified (≥5 RSA signatures)");
    say!("  Parsed: {} relays, valid until {}", verified.0.relays.len(), local(verified.0.valid_until));
    Ok(Some(verified))
}

/// Tells whether the client has the microdescriptors for enough paths.
fn has_enough(consensus: &Consensus) -> bool {
    consensus.path_fraction() >= consensus.min_path_fraction()
}

/// Asks the directory caches, using `fetch`, for the microdescriptors that the consensus still lacks. It
/// asks the servers from `direct` only while the client is not able to build most paths. As that leaves
/// room for one of them to hold back relays of its choice, it then asks the caches for the rest.
async fn fetch_missing(
    fetch: impl AsyncFn(&mut DirServer, &mut [Relay]) -> Result<()>,
    caches: impl Fn(&Consensus) -> Vec<DirServer>,
    direct: impl Fn() -> Vec<DirServer>,
    consensus: &mut Consensus,
) -> Result<()> {
    let missing = missing(&consensus.relays);
    if missing > 0 {
        say!("  Fetching microdescriptors for {missing} relays...");
        ask(&fetch, caches(consensus), consensus, |_| false).await;
    }
    if !has_enough(consensus) {
        ask(&fetch, direct(), consensus, has_enough).await;
        ask(&fetch, caches(consensus), consensus, |_| false).await;
    }
    if !has_enough(consensus) {
        let (have, need) = (consensus.path_fraction() * 100.0, consensus.min_path_fraction() * 100.0);
        bail!("have the microdescriptors for {have:.0}% of paths, need {need:.0}%");
    }
    Ok(())
}

/// Asks each of the servers in turn, using `fetch`, for the microdescriptors that the consensus lacks,
/// until it has them all or `enough` returns true.
async fn ask(
    fetch: &impl AsyncFn(&mut DirServer, &mut [Relay]) -> Result<()>,
    servers: Vec<DirServer>,
    consensus: &mut Consensus,
    enough: impl Fn(&Consensus) -> bool,
) {
    let mut servers = InTurn::new(servers);
    while missing(&consensus.relays) > 0 && !enough(consensus) {
        let Some(mut server) = servers.next().await else { return };
        let result = fetch(&mut server, &mut consensus.relays).await;
        let still_missing = missing(&consensus.relays);
        match result {
            Ok(()) => info!(directory = server.name, still_missing, "fetched microdescriptors"),
            // The client can do without the rest, such as relays too new for this cache.
            Err(err) if has_enough(consensus) => {
                info!(directory = server.name, error = %err, "microdescriptor fetch failed");
            }
            Err(err) => warn!(directory = server.name, error = %err, "microdescriptor fetch failed"),
        }
    }
}

/// Fetches the microdescriptors that the relays lack, or as many of them as fit in one request if the
/// server takes no more than that.
async fn fetch_microdescs(server: &mut DirServer, relays: &mut [Relay]) -> Result<()> {
    let circuit = server.circuit().await?;
    let max = if server.kind == Kind::Cache { MICRODESCS_PER_REQUEST } else { usize::MAX };
    directory::fetch_microdescs(&circuit, up_to_missing(relays, max)).await
}

/// Returns the relays up to the nth one without a microdescriptor.
fn up_to_missing(relays: &mut [Relay], n: usize) -> &mut [Relay] {
    let mut missing = relays.iter().enumerate().filter(|(_, relay)| relay.microdesc.is_none());
    let last = missing.nth(n - 1).map_or(relays.len(), |(at, _)| at + 1);
    &mut relays[..last]
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Mutex;
    use std::time::Duration;

    use jiff::{SignedDuration, Timestamp};
    use tokio::time::{Instant, sleep};

    use super::super::dirserver::testing::servers;
    use super::super::log::testing::Logs;
    use super::super::refresh::testing::*;
    use super::*;
    use crate::directory::AUTHORITIES;
    use crate::directory::testing::{Requests, consensus, directory, key_certs, ok, relay, signed};
    use crate::internal::clock::fake;
    use crate::internal::outgoing;

    // The consensus

    /// Returns a consensus with the usual lifetimes that the authorities have signed.
    fn signed_consensus(valid_after: Timestamp) -> Consensus {
        let time = |time: Timestamp| time.strftime("%Y-%m-%d %H:%M:%S");
        let (valid_after, fresh, valid) = (time(valid_after), time(valid_after + HOUR), time(valid_after + 3 * HOUR));
        let times = format!("valid-after {valid_after}\nfresh-until {fresh}\nvalid-until {valid}\n");
        Consensus::verify(signed(&format!("network-status-version 3 microdesc\n{times}"), 5), &key_certs()).unwrap()
    }

    /// A server that sends an old or expired consensus has no effect: the next one is asked, and
    /// nothing older than what the client has is used or cached.
    ///
    /// The client uses a consensus that is not valid according to its clock if there is no better
    /// one. No single server can make it do so, and it does not download the same consensus from every
    /// server.
    #[tokio::test(start_paused = true)]
    async fn finds_newer_consensus() {
        let _clock = fake::set(midnight());
        // The names say how many hours from now each consensus becomes valid, and it is for 3 hours.
        let consensus = |name: &str| {
            signed_consensus(midnight() + SignedDuration::from_secs_f64(name.parse::<f64>().unwrap() * 3600.0))
        };
        let (slow, fast) = (Err("clock is slow"), Err("clock seems to be fast"));
        let (current, none) = (Ok(""), Err("no directory supplied a valid new consensus"));
        for (name, held, sent, asked, want) in [
            ("newer one", "-2", &["down", "forged", "-4", "-2.5", "-2", "-1", "-1"][..], 6, Ok("-1")),
            ("nothing newer", "-2", &["down", "forged", "-4", "-2.5", "-2"], 5, none),
            ("none in use", "", &["forged", "-4", "-2.5", "-1"], 3, Ok("-2.5")),
            ("all send something else", "", &["down", "forged", "forged"], 3, none),
            ("slow clock", "", &["forged", "6", "-1"], 2, Ok("6")),
            ("slow clock, nothing newer", "6", &["6", "6", "-1"], 2, current),
            ("slow clock, nothing newer, says the server", "6", &["304", "304", "-1"], 2, current),
            ("very slow clock", "", &["30", "-1"], 1, slow),
            ("fast clock", "", &["-9", "forged", "-8", "-1"], 3, Ok("-8")),
            ("fast clock, the first is newer", "", &["-8", "-9", "-1"], 2, Ok("-8")),
            ("fast clock, newer than the current one", "-9", &["-8", "-8", "-1"], 2, Ok("-8")),
            ("fast clock, nothing newer", "-8", &["-9", "-8", "-1"], 2, current),
            ("fast clock, nothing newer, says the server", "-8", &["304", "304", "-1"], 2, current),
            ("fast clock, the second agrees with the first", "", &["-8", "304", "-1"], 2, Ok("-8")),
            ("one server says there is nothing newer", "-8", &["304", "-1"], 2, Ok("-1")),
            ("only one server answers, and has nothing newer", "-8", &["304", "forged"], 2, current),
            ("very fast clock", "", &["-40", "-40", "-1"], 2, fast),
            ("very fast clock, nothing newer", "-40", &["-40", "-40", "-1"], 2, fast),
            ("one server out of date", "", &["-8", "-1"], 2, Ok("-1")),
            ("only one server answers", "", &["forged", "-8", "forged"], 3, Ok("-8")),
            ("no server answers", "-8", &["forged", "forged"], 2, none),
            ("current one is valid", "-1", &["-8", "-8", "-1"], 2, none),
            ("current one is valid, nothing newer", "-1", &["304", "304", "304"], 3, none),
            ("bridges out of date", "-8", &["bridge -8", "bridge -8", "cache -1"], 3, Ok("-1")),
            ("all bridges out of date", "-8", &["bridge -8", "bridge -8", "cache -8"], 3, current),
        ] {
            let count = Cell::new(0);
            let fetch = async |server: &mut DirServer, _: &Consensus| {
                count.set(count.get() + 1);
                match server.name.split(' ').next_back().unwrap() {
                    "304" => Ok(None),
                    "forged" => Err(Error::msg("not enough signatures")),
                    "down" => server.circuit().await.map(|_| None),
                    hours => Ok(Some((consensus(hours), key_certs()))),
                }
            };
            let dir = tempfile::tempdir().unwrap();
            let cache = Cache::new(Some(dir.path().to_path_buf()));
            let current = if held.is_empty() { Consensus::default() } else { consensus(held) };
            let got = fetch_newer(servers(sent), fetch, &current, &cache).await;
            match (&got, want) {
                (Ok(Some(got)), Ok(want)) => assert_eq!(got.valid_after, consensus(want).valid_after, "{name}"),
                (Ok(None), Ok("")) => {}
                (Err(err), Err(want)) => assert!(err.to_string().contains(want), "{name}: {err}"),
                _ => panic!("{name}: got {got:?}, want {want:?}"),
            }
            assert_eq!(count.get(), asked, "{name}");
            let cached = cache.load_consensus(&key_certs()).map(|consensus| consensus.valid_after);
            assert_eq!(cached, got.ok().flatten().map(|got| got.valid_after), "{name}");
        }
    }

    /// If no server could be reached, the error says so.
    #[tokio::test]
    async fn reaches_no_directory() {
        let fetch = async |server: &mut DirServer, _: &Consensus| match server.name.as_str() {
            "up" => bail!("bad answer"),
            _ => server.circuit().await.map(|_| None),
        };
        for (names, reached) in [(&["down", "down"][..], false), (&["down", "up", "down"], true)] {
            let err = fetch_newer(servers(names), fetch, &latest(), &Cache::new(None)).await.unwrap_err();
            assert_eq!(err.is::<NotConnected>(), !reached, "{names:?}: {err}");
            assert!(err.to_string().starts_with("no directory supplied"), "{err}");
        }
    }

    /// Each server is told about the newest consensus that the client has got so far. After a diff
    /// that does not fit, the next one is asked for the whole consensus.
    #[tokio::test(start_paused = true)]
    async fn tells_servers_what_it_has() {
        let _clock = fake::set(midnight());
        let [current, newer, newest] = [-6, -5, -1].map(|hours| midnight() + SignedDuration::from_hours(hours));
        let send = |valid_after| Ok(Some((signed_consensus(valid_after), key_certs())));
        let bad_diff = || Err(Error::from(BadDiff("test")).context("fetch"));
        let nothing = Consensus::default().valid_after;
        let answers = [
            (current, Err(Error::msg("unreachable"))),
            (current, bad_diff()),
            (nothing, Err(Error::msg("unreachable"))),
            (nothing, send(newer)),
            (newer, bad_diff()),
            (nothing, send(newest)),
        ];
        let servers = servers(&["0", "1", "2", "3", "4", "5"]);
        let answers = RefCell::new(VecDeque::from(answers));
        let fetch = async |server: &mut DirServer, held: &Consensus| {
            let (want, answer) = answers.borrow_mut().pop_front().unwrap();
            assert_eq!(held.valid_after, want, "server {}", server.name);
            answer
        };
        let got = fetch_newer(servers, fetch, &signed_consensus(current), &Cache::new(None)).await;
        assert_eq!(got.unwrap().unwrap().valid_after, newest);
        assert!(answers.borrow().is_empty());
    }

    /// Both the consensus and the microdescriptors are soon fetched from the next authority if one is
    /// silent.
    #[tokio::test(start_paused = true)]
    async fn silent_authority() {
        let authority = |name: &str, silent: bool| {
            DirServer::new(name.into(), Kind::Authority, move || async move {
                sleep(if silent { MINUTE } else { Duration::ZERO }).await;
                Err(Error::msg("not used, as the test only pretends to fetch"))
            })
        };
        let servers = || vec![authority("silent", true), authority("good", false)];
        let start = Instant::now();
        let fetch = async |_: &mut DirServer, _: &Consensus| Ok(Some((latest(), Vec::new())));
        fetch_newer(servers(), fetch, &Consensus::default(), &Cache::new(None)).await.unwrap().unwrap();
        assert_eq!(start.elapsed().as_secs(), 3);
        ask(&supplying(&[("good", 3)]), servers(), &mut network(3, 0), |_| false).await;
        assert_eq!(start.elapsed().as_secs(), 6);
    }

    /// Certificates are only fetched if those at hand do not verify the consensus, and on a circuit of
    /// their own only if the server requires that.
    #[tokio::test(start_paused = true)]
    async fn fetches_certificates_if_needed() {
        let now = "2026-12-24T00:00:00Z".parse().unwrap(); // When the real one is valid
        let _clock = fake::set(now);
        let current = signed_consensus(now - 2 * HOUR);
        let latest = signed("network-status-version 3 microdesc\nvalid-after 2026-12-24 00:00:00\n", 9);
        for (kind, certs, circuits, requests) in [
            (Kind::Cache, 5, 1, &["consensus"][..]),
            (Kind::Cache, 4, 2, &["consensus", "certificates"]),
            (Kind::Authority, 5, 1, &["consensus"]),
            (Kind::Authority, 4, 1, &["consensus", "certificates"]),
        ] {
            let asked = Arc::new(Mutex::new(Vec::<Requests>::new()));
            let (circuits_made, document) = (asked.clone(), latest.clone());
            let mut server = DirServer::new("test".into(), kind, move || {
                let (circuits_made, document) = (circuits_made.clone(), document.clone());
                async move {
                    let answer = move |request: &str| match request.contains(" /tor/keys/all ") {
                        true => ok(include_bytes!("../../testdata/keycert.txt")), // Of one authority
                        false => ok(&document),
                    };
                    let (circuit, requests) = directory(1, answer).await;
                    circuits_made.lock().unwrap().push(requests);
                    Ok(circuit)
                }
            });
            let result = fetch_verified(&mut server, &current, key_certs()[..certs].to_vec()).await;
            match result {
                Ok(verified) => {
                    let (consensus, used) = verified.unwrap();
                    assert_eq!((consensus.valid_after, used.len()), (now, certs));
                    assert_eq!(certs, 5);
                }
                Err(err) => assert!(err.to_string().contains(" 0 valid signatures"), "{err}"), // Not 4 any more
            }
            let asked = asked.lock().unwrap();
            let got: Vec<_> = asked.iter().flat_map(|requests| requests.lock().unwrap().clone()).collect();
            assert_eq!((asked.len(), got.len()), (circuits, requests.len()));
            assert!(got[0].contains("/consensus-microdesc ") && got[0].contains("X-Or-Diff-From-Consensus: "));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn server_has_nothing_newer() {
        let mut server = DirServer::new("test".into(), Kind::Cache, async || {
            let not_modified = vec![(Duration::ZERO, b"HTTP/1.0 304 Not modified\r\n\r\n".to_vec())];
            Ok(directory(1, move |_| not_modified.clone()).await.0)
        });
        let result = fetch_verified(&mut server, &signed_consensus(midnight()), key_certs()).await;
        assert!(result.unwrap().is_none());
    }

    /// The client asks the authorities if nothing is in its cache that it can use.
    #[tokio::test]
    async fn asks_authorities_at_first_start() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("consensus.json"), "{}").unwrap();
        let cache = Cache::new(Some(dir.path().to_path_buf()));
        let (connected, mut expired) = (Arc::new(Mutex::new(Vec::new())), consensus(Vec::new()));
        expired.valid_until = expired.valid_after;
        let addrs = connected.clone();
        let _replaced = outgoing::replace(Arc::new(move |addr, _| {
            addrs.lock().unwrap().push(addr);
            Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
        }));
        assert!(load(&cache).is_none());
        for cached in [None, Some(expired)] {
            let builder = Arc::new(Builder::new(Some(dir.path().to_path_buf()), routes(|| true)));
            let err = builder.bootstrap(cached).await.unwrap_err();
            assert!(err.is::<NotConnected>(), "{err}");
            assert!(builder.consensus().relays.is_empty());
            let mut addrs = std::mem::take(&mut *connected.lock().unwrap());
            let mut want: Vec<_> = AUTHORITIES.iter().map(|authority| authority.ipv4.into()).collect();
            addrs.sort();
            want.sort();
            assert_eq!(addrs, want);
        }
    }

    // Microdescriptors

    /// Returns a consensus of which only the first relays have their microdescriptors. Each group of
    /// three is a guard, a middle relay and an exit.
    fn network(relays: usize, known: usize) -> Consensus {
        let mut relays: Vec<_> = (0..relays).map(numbered).collect();
        relays[known..].iter_mut().for_each(|relay| relay.microdesc = None);
        consensus(relays)
    }

    fn numbered(number: usize) -> Relay {
        relay(number as u16, ["Guard", "", "Exit"][number % 3])
    }

    /// Returns what pretends to fetch microdescriptors. Each server knows those of that many relays, the
    /// first ones. Others are down.
    fn supplying(known: &[(&str, usize)]) -> impl AsyncFn(&mut DirServer, &mut [Relay]) -> Result<()> {
        async |server: &mut DirServer, relays: &mut [Relay]| {
            let known = known.iter().find(|(name, _)| *name == server.name);
            let Some((_, known)) = known else { bail!("unreachable") };
            (0..*known).for_each(|i| relays[i] = numbered(i));
            Ok(())
        }
    }

    /// The client asks caches before authorities. It only turns to the authorities if it could not
    /// build circuits otherwise, and no single server can keep relays from it.
    #[tokio::test]
    async fn fetches_missing_microdescriptors() {
        let (caches, authorities) = (["cache 1", "cache 2", "cache 3"], ["authority 1", "authority 2", "authority 3"]);
        for (name, known, supplied, first_start, want) in [
            ("nothing missing", 300, &[][..], false, ""),
            ("one cache has them all", 200, &[("cache 1", 300)], false, "c1"),
            ("one cache holds some back", 200, &[("cache 1", 290), ("cache 2", 300)], false, "c1 c2"),
            ("caches down, enough known", 290, &[], false, "c1 c2 c3"),
            ("caches down, too few known", 100, &[("authority 2", 300)], false, "c1 c2 c3 a1 a2"),
            ("first start", 0, &[("authority 1", 300), ("cache 1", 300)], true, "a1"),
            (
                "first start, authority holds some back",
                0,
                &[("authority 1", 290), ("cache 1", 290), ("cache 2", 300)],
                true,
                "a1 c1 c2",
            ),
            // One that supplies only the relays of its choice does not decide the client's paths.
            ("first start, only one path", 0, &[("authority 1", 3), ("authority 3", 297)], true, "a1 a2 a3 c1 c2 c3"),
        ] {
            let (asked, mut consensus) = (RefCell::new(Vec::new()), network(300, known));
            let supply = supplying(supplied);
            let fetch = async |server: &mut DirServer, relays: &mut [Relay]| {
                asked.borrow_mut().push(server.name.replace("ache ", "").replace("uthority ", ""));
                supply(server, relays).await
            };
            let reachable = |consensus: &Consensus| match first_start && !has_enough(consensus) {
                true => Vec::new(),
                false => servers(&caches),
            };
            fetch_missing(fetch, reachable, || servers(&authorities), &mut consensus).await.unwrap();
            assert_eq!(asked.borrow().join(" "), want, "{name}");
        }
    }

    /// The client does not go on to build circuits when all servers together supply too few relays.
    #[tokio::test]
    async fn too_few_microdescriptors() {
        for (supplied, percent) in [(0, 0), (3, 0), (150, 12)] {
            let known: Vec<_> = ["authority 1", "authority 2"].map(|name| (name, supplied)).into();
            let asked = Cell::new(0);
            let supply = supplying(if supplied == 0 { &[] } else { &known });
            let fetch = async |server: &mut DirServer, relays: &mut [Relay]| {
                asked.set(asked.get() + 1);
                supply(server, relays).await
            };
            let direct = || servers(&["authority 1", "authority 2"]);
            let err = fetch_missing(fetch, |_| Vec::new(), direct, &mut network(300, 0)).await.unwrap_err();
            let want = format!("have the microdescriptors for {percent}% of paths, need 60%");
            assert_eq!((err.to_string(), asked.get()), (want, 2));
        }
    }

    /// The client goes by the fraction of paths that the consensus asks for.
    #[tokio::test]
    async fn fraction_of_paths_from_consensus() {
        for (percent, works) in [(25, true), (90, false)] {
            let mut consensus = network(300, 270); // 73% of paths
            consensus.params.insert("min_paths_for_circs_pct".into(), percent);
            let result = fetch_missing(supplying(&[]), |_| Vec::new(), Vec::new, &mut consensus).await;
            assert_eq!(result.is_ok(), works, "{percent}%");
        }
    }

    /// A server without the microdescriptors is only worth a warning if the client cannot do without
    /// them.
    #[tokio::test]
    async fn warns_of_missing_microdescriptors() {
        for known in [0, 297] {
            let mut logs = Logs::new();
            ask(&supplying(&[]), servers(&["cache"]), &mut network(300, known), |_| false).await;
            assert!(logs.debug().contains("unreachable"));
            assert_eq!(logs.normal().contains("level=WARN"), known == 0, "{known} of 300: {}", logs.normal());
        }
    }

    /// The client downloads only the microdescriptors that are new in a consensus. It keeps those of the
    /// consensus that it has, even if it cannot write to its cache.
    #[test]
    fn loads_microdescriptors() {
        let dir = tempfile::tempdir().unwrap();
        let full = Cache::new(Some(dir.path().to_path_buf()));
        full.save_microdescs(&[numbered(1)]).unwrap();
        let mut current = consensus(vec![numbered(2), numbered(3)]);
        current.relays[1].microdesc = None;
        for (name, current, cache, want) in [
            ("no cache", &current, &Cache::new(None), vec![1, 3, 4]),
            ("cache of another client", &current, &full, vec![3, 4]),
            ("start", &Consensus::default(), &full, vec![2, 3, 4]),
        ] {
            let mut next = network(5, 0);
            next.relays.remove(0);
            load_microdescs(&mut next, current, cache);
            let missing: Vec<_> = next.relays.iter().filter(|relay| relay.microdesc.is_none()).collect();
            let missing: Vec<_> = missing.iter().map(|relay| relay.nickname.clone()).collect();
            assert_eq!(missing, want.iter().map(|i| format!("relay{i}")).collect::<Vec<_>>(), "{name}");
        }
    }

    /// Only relays that the client can use for something are kept.
    #[test]
    fn useful_relays() {
        let mut relays: Vec<_> = (0..8).map(|i| relay(i, "")).collect();
        for relay in &mut relays {
            relay.flags.fast = false;
        }
        relays[0].flags.guard = true;
        relays[1].flags.exit = true;
        relays[2].flags.fast = true;
        relays[3].flags.hs_dir = true;
        relays[4].flags.guard = true;
        relays[4].flags.running = false;
        relays[5].flags.guard = true;
        relays[5].flags.valid = false;
        let mut consensus = consensus(relays);
        load_microdescs(&mut consensus, &Consensus::default(), &Cache::new(None));
        let names: Vec<_> = consensus.relays.iter().map(|relay| relay.nickname.as_str()).collect();
        assert_eq!(names, ["relay0", "relay1", "relay2", "relay3"]);
    }

    /// A request to a cache is cut to what it takes.
    #[test]
    fn cuts_request() {
        let mut relays = network(5, 5).relays;
        for i in [0, 2, 4] {
            relays[i].microdesc = None;
        }
        for (n, want) in [(1, 1), (2, 3), (3, 5), (4, 5)] {
            assert_eq!(up_to_missing(&mut relays, n).len(), want, "up to {n} missing");
        }
    }

    /// A cache would refuse a second request on the same circuit. The authorities take them all.
    #[tokio::test(start_paused = true)]
    async fn asks_cache_once() {
        for (kind, want) in [(Kind::Cache, &[500][..]), (Kind::Authority, &[500, 500, 100])] {
            let (circuit, requests) = directory(3, |_| ok(b"")).await;
            let mut server = DirServer::new("test".into(), kind, move || {
                let circuit = circuit.clone();
                async { Ok(circuit) }
            });
            fetch_microdescs(&mut server, &mut network(1200, 100).relays).await.unwrap_err();
            let asked: Vec<_> =
                requests.lock().unwrap().iter().map(|request| request.matches('-').count() + 1).collect();
            assert_eq!(asked, want, "{kind:?}");
        }
    }
}
