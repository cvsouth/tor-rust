//! One attempt to connect to a service: it gets the descriptor, and meets the service at a rendezvous point.

use std::future::pending;
use std::pin::pin;
use std::slice::Iter;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64_NOPAD;
use rand::seq::SliceRandom;
use tokio::time::{sleep, timeout};
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, warn};

use super::builds::{Builds, Prepared};
use super::client::{Builder, Built, CONNECT_TIMEOUT, Shared};
use super::descriptor::{Descriptor, NeedsClientKey, WrongClientKey};
use super::intro_point::IntroPoint;
use super::introduction::Introduction;
use super::service::Service;
use super::services::{Key, Known};
use super::stream::{Lingering, SharedCircuit};
use crate::circuit::relay;
use crate::circuit::{Circuit, Setup};
use crate::descriptor::RelayInfo;
use crate::directory::{self, Consensus};
use crate::error::{Context as _, Error, Result, bail};

// How long to wait in each step for the relay or the service, so that a silent one cannot hold up the attempt.

const DESCRIPTOR_TIMEOUT: Duration = Duration::from_secs(30);
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(30);
const INTRODUCE_ACK_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the service gets to build a circuit to the rendezvous point after an introduction, before the next
/// introduction point is tried. Of 90 answers from live services, the slowest took 18 seconds. C Tor waits 3
/// times the circuit build timeout that it has learned, plus 1 second.
const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(20);

/// How many introductions are tried. The service writes the list of introduction points, so the list must not
/// decide what a connection costs.
const MAX_INTRODUCTIONS: usize = 6;

pub(super) struct Attempt<B> {
    builds: Arc<Builds<B>>,
    prepared: Prepared,
}

impl<B: Builder> Attempt<B> {
    pub(super) fn new(shared: Arc<Shared>, builder: Arc<B>, key: Key, id: u64) -> Attempt<B> {
        Attempt { builds: Arc::new(Builds::new(shared, builder, key, id)), prepared: Prepared::new() }
    }

    /// Connects to the service, and tells all who wait for that. It begins with the descriptor `known`, if there
    /// is one from an earlier attempt.
    pub(super) async fn run(self, known: Option<Arc<Known>>, lingering: Arc<Lingering>) {
        let builds = self.builds.clone();
        let attempt = Arc::new(self);
        let outcome = {
            let mut connect = pin!(attempt.connect(known));
            tokio::select! {
                biased;
                outcome = &mut connect => outcome,
                () = sleep(CONNECT_TIMEOUT) => Err(builds.shared.time_up(&builds.key, builds.id)),
            }
        };
        let outcome = outcome.map(|circuit| Arc::new(SharedCircuit::new(circuit, lingering)));
        builds.shared.update(|state| state.services.end(&builds.key, builds.id, outcome));
    }

    async fn connect(self: &Arc<Self>, mut known: Option<Arc<Known>>) -> Result<Arc<Circuit>> {
        let mut consensus = self.builds.builder.consensus().await;
        loop {
            let service = Service::new(&self.builds.key.service, &consensus)?;
            let blinded_key = service.blinded_key;
            let err = match self.connect_with(&consensus, service, known.take()).await {
                Ok(circuit) => return Ok(circuit),
                Err(err) => self.failed(err),
            };
            // If the computer was suspended or offline for so long that the consensus was out of date, there is a
            // new one now, with other HSDirs for the service.
            consensus = self.builds.builder.consensus().await;
            if Service::new(&self.builds.key.service, &consensus)?.blinded_key == blinded_key {
                return Err(err);
            }
        }
    }

    /// Connects to the service in the time period of the consensus.
    async fn connect_with(
        self: &Arc<Self>,
        consensus: &Consensus,
        service: Service,
        known: Option<Arc<Known>>,
    ) -> Result<Arc<Circuit>> {
        let (mut attempts, mut min_revision) = (MAX_INTRODUCTIONS, 0);
        // A descriptor is good until the next time period, in which the service has another blinded key. The
        // service may have replaced it before, though. Half of the attempts find out.
        if let Some(known) = known.filter(|known| known.service.blinded_key == service.blinded_key) {
            attempts /= 2;
            if let Ok(circuit) = self.meet(&known, attempts).await {
                self.keep(known);
                return Ok(circuit);
            }
            debug!("fetching the descriptor again");
            min_revision = known.revision;
        }

        // Logs must not record which services were visited. That rules out the address, and also the relays:
        // only one service, or a few, use a given introduction point.
        debug!("resolving onion service");
        self.prepared.fill(&self.builds).await;
        let known = Arc::new(self.resolve(consensus, service, min_revision).await.context("resolve onion service")?);
        debug!(intro_points = known.points.len(), "resolved onion service");
        self.keep(known.clone()); // Now, in case nobody waits for the rest
        self.meet(&known, attempts).await
    }

    fn keep(&self, known: Arc<Known>) {
        let Builds { shared, key, id, .. } = &*self.builds;
        shared.update(|state| state.services.keep(key, *id, known));
    }

    /// Notes why a step failed.
    fn failed(&self, err: Error) -> Error {
        self.builds.failed(&err);
        err
    }

    /// Builds a circuit to the target, or one to a random relay that can be the rendezvous point if there is
    /// none.
    async fn circuit(&self, target: Option<&RelayInfo>) -> Result<Built> {
        match (self.prepared.take(target).await, target) {
            (Some(built), None) => Ok(built),
            (begun, _) => self.builds.build(begun, target).await,
        }
    }

    /// Fetches the descriptor of the service. The client has seen the one with `min_revision`, so an older one is
    /// out of date.
    async fn resolve(&self, consensus: &Consensus, service: Service, min_revision: u64) -> Result<Known> {
        let mut hs_dirs = service.hs_dirs(consensus)?;
        hs_dirs.shuffle(&mut rand::rng()); // So that no one is always the first to answer
        let (mut hs_dirs, max) = (hs_dirs.iter(), max_descriptor(consensus));
        let (mut revision, mut points) = self.ask(&mut hs_dirs, &service, max, min_revision).await?;
        if points.is_err() {
            // This can be an old descriptor, from before the owner let this client in: an HSDir may have missed
            // the new one, or keep it to itself. So the client also asks the next HSDir that has one, and the
            // newer of the two counts. C Tor asks only one HSDir, but not the same one again within 15 minutes,
            // so its next attempt finds out. Whether the client has a key must make no difference here, as the
            // service may see how many HSDirs are asked.
            let second = self.ask(&mut hs_dirs, &service, max, min_revision).await;
            if let Ok((newer, Ok(others))) = second
                && newer >= revision
            {
                (revision, points) = (newer, Ok(others));
            }
        }
        Ok(Known { service, revision, points: points? })
    }

    /// Asks the HSDirs in turn until one has a descriptor of the service. They are not trusted: a bad answer is
    /// treated like none. The result has the revision of the descriptor, and either the introduction points or
    /// the error that says that it does not let this client in.
    async fn ask(
        &self,
        hs_dirs: &mut Iter<'_, RelayInfo>,
        service: &Service,
        max: usize,
        min_revision: u64,
    ) -> Result<(u64, Result<Vec<IntroPoint>>)> {
        let mut last = Error::msg("there is none left");
        for hs_dir in hs_dirs {
            let answer = async {
                let document = self.fetch(hs_dir, service, max).await?;
                let descriptor = Descriptor::verify(&document, service)?;
                if descriptor.revision < min_revision {
                    bail!("the descriptor is out of date");
                }
                match descriptor.open(|| self.builds.builder.client_key(&self.builds.key.service)) {
                    Err(err) if !err.is::<NeedsClientKey>() && !err.is::<WrongClientKey>() => Err(err),
                    points => Ok((descriptor.revision, points)),
                }
            };
            match answer.await {
                Ok(answer) => return Ok(answer),
                Err(err) => last = self.failed(err),
            }
        }
        Err(last.context("failed to fetch descriptor from all HSDirs"))
    }

    async fn fetch(&self, hs_dir: &RelayInfo, service: &Service, max: usize) -> Result<Vec<u8>> {
        let built = self.circuit(Some(hs_dir)).await.context("build circuit to HSDir")?;
        let key = BASE64_NOPAD.encode(&service.blinded_key);
        let (circuit, path) = (built.circuit.finish(), format!("/tor/hs/3/{key}"));
        // The error has the path in it. Callers log errors, and the key shows which service was looked up.
        let hide = |err: Error| Error::msg(err.to_string().replace(&key, "<blinded key>"));
        within(DESCRIPTOR_TIMEOUT, directory::fetch(&circuit, &path, max)).await.map_err(hide)
    }

    /// Introduces the client to the service through its introduction points, in random order, until one of up to
    /// that many attempts succeeds. Returns the circuit to the service.
    async fn meet(self: &Arc<Self>, known: &Known, attempts: usize) -> Result<Arc<Circuit>> {
        let mut points: Vec<_> = known.points.iter().collect();
        points.shuffle(&mut rand::rng());
        // What is left from the last attempt: a rendezvous, and a circuit to the last of the points.
        let (mut rendezvous, mut intro) = (None, None);
        let mut last = Error::msg("there are none");
        for attempt in 1..=attempts {
            let Some(point) = points.last() else { break };
            // Like C Tor, build both circuits at the same time.
            let begin = || AbortOnDropHandle::new(tokio::spawn(self.clone().establish()));
            let waiting = rendezvous.take().unwrap_or_else(begin);
            let built = match intro.take() {
                Some(circuit) => Ok(circuit),
                None => {
                    debug!(attempt, "building intro circuit");
                    let built = self.circuit(Some(&point.relay)).await;
                    built.map(|built| built.circuit).context("build intro circuit")
                }
            };
            let result = match built {
                Ok(circuit) => match waiting.await.unwrap_or_else(|err| Err(Error::new(err))) {
                    // The service may see the cookie now, and it drops an introduction that repeats one as a
                    // replay. So there is another rendezvous for the next.
                    Ok(met) => met.introduce(circuit, point, &known.service.subcredential).await,
                    Err(err) => {
                        warn!(error = %err, "rendezvous point failed");
                        last = self.failed(err);
                        intro = Some(circuit);
                        continue;
                    }
                },
                Err(err) => {
                    rendezvous = Some(waiting);
                    Err(err)
                }
            };
            match result {
                Ok(circuit) => return Ok(circuit),
                Err(err) => {
                    warn!(attempt, error = %err, "intro point failed");
                    last = self.failed(err);
                    points.pop();
                }
            }
        }
        Err(last.context("all introduction points failed"))
    }

    /// Builds a circuit to a random relay, and has that relay wait for the service.
    async fn establish(self: Arc<Self>) -> Result<Rendezvous> {
        debug!("building rendezvous circuit");
        let built = self.circuit(None).await.context("build rendezvous circuit")?;
        let Built { mut circuit, last_hop: relay, .. } = built;
        let cookie: [u8; 20] = rand::random();
        debug!("sending ESTABLISH_RENDEZVOUS");
        circuit.send(relay::ESTABLISH_RENDEZVOUS, &cookie).await.context("send ESTABLISH_RENDEZVOUS")?;
        let established = within(ESTABLISH_TIMEOUT, circuit.receive(relay::RENDEZVOUS_ESTABLISHED));
        established.await.context("receive RENDEZVOUS_ESTABLISHED")?;
        debug!("rendezvous established");
        Ok(Rendezvous { circuit, relay, cookie })
    }
}

/// Returns how many bytes a descriptor can have. Services do not publish longer ones, and C Tor takes none.
fn max_descriptor(consensus: &Consensus) -> usize {
    let max = consensus.params.get("HSV3MaxDescriptorSize").copied().unwrap_or(50_000);
    max.clamp(1, i32::MAX.into()) as usize - 1
}

/// A circuit whose last relay waits for the service.
struct Rendezvous {
    circuit: Setup,
    relay: RelayInfo,
    /// The service names it to the relay.
    cookie: [u8; 20],
}

impl Rendezvous {
    /// Has the service come to the relay, by way of a circuit to an introduction point. Returns the circuit to
    /// the service.
    async fn introduce(
        mut self,
        mut intro: Setup,
        point: &IntroPoint,
        subcredential: &[u8; 32],
    ) -> Result<Arc<Circuit>> {
        let introduction = Introduction::new(point)?;
        debug!("sending INTRODUCE1");
        let message = introduction.message(subcredential, &self.cookie, &self.relay);
        intro.send(relay::INTRODUCE1, &message).await.context("send INTRODUCE1")?;
        let give_up = async {
            let ack = within(INTRODUCE_ACK_TIMEOUT, intro.receive(relay::INTRODUCE_ACK)).await;
            check_ack(ack.context("receive INTRODUCE_ACK")?.data())?;
            debug!("INTRODUCE_ACK received (success)");
            drop(intro);
            debug!("waiting for RENDEZVOUS2");
            within(RENDEZVOUS_TIMEOUT, pending()).await.context("receive RENDEZVOUS2")
        };
        // The answer of the service can come before that of the introduction point. As in C Tor, it is good then.
        let answer = tokio::select! {
            biased;
            answer = self.circuit.receive(relay::RENDEZVOUS2) => answer.context("receive RENDEZVOUS2"),
            error = give_up => error,
        }?;
        debug!("RENDEZVOUS2 received");
        let keys = introduction.finish(answer.data()).context("complete rendezvous")?;
        self.circuit.add_service(&keys);
        debug!("onion service virtual hop added");
        Ok(self.circuit.finish())
    }
}

/// Fails if the introduction point has not passed INTRODUCE1 on to the service. As in C Tor, a malformed answer
/// is no success either.
fn check_ack(ack: &[u8]) -> Result<()> {
    match ack.split_first_chunk() {
        Some((&[0, 0], rest)) if skip_extensions(rest).is_some() => Ok(()),
        Some((&[0, 0], _)) | None => bail!("INTRODUCE_ACK is malformed"),
        Some((&status, _)) => bail!("INTRODUCE_ACK status={} (non-zero)", u16::from_be_bytes(status)),
    }
}

/// Returns what comes after the number of extensions and the extensions, if they are complete.
fn skip_extensions(data: &[u8]) -> Option<&[u8]> {
    let (count, mut rest) = data.split_first()?;
    for _ in 0..*count {
        let (&[_, len], after) = rest.split_first_chunk()?;
        rest = after.get(usize::from(len)..)?;
    }
    Some(rest)
}

/// Limits how long to wait for something.
async fn within<T>(limit: Duration, wait: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(limit, wait).await.unwrap_or_else(|_| Err(Error::msg(format!("no answer within {limit:?}"))))
}
