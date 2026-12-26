//! Builds the circuits of the client.

use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::attempts::{self, Attempts, CIRCUITS, FAILURES, SLOW};
use super::bootstrap::MAX_CACHES;
use super::bridges::Bridges;
use super::clock::ClockError;
use super::dirserver::{DirServer, Kind, directory_authorities};
use super::log::hide_relays;
use super::routes::RouteWatch;
use crate::circuit::{CREATE_TIMEOUT, Destroyed, NoAnswer, Setup};
use crate::descriptor::RelayInfo;
use crate::directory::{Cache, Consensus, Relay};
use crate::error::{Context as _, Error, Result, bail};
use crate::internal::warnlimit::WarnLimit;
use crate::link::{self, Links, Share};
use crate::onion::{Built, NoEntry};
use crate::pathselect::{FirstHop, Guards, NoGuard, Vanguards, select_dir_cache, select_middle};

/// How long to wait for the guard to create a circuit on a link that was open before. It is short
/// because that may have died unnoticed, and the next attempt uses a new one. But it is longer than it
/// takes until the link counts as silent, so that the guard has been blamed for that by then.
pub(super) const REUSED_LINK_TIMEOUT: Duration = Duration::from_secs(12);

/// What the client needs to build circuits.
pub(super) struct Builder {
    /// The one in use. It is an empty one, which is too old for anything, until the client has one.
    consensus: RwLock<Arc<Consensus>>,
    pub(super) routes: RouteWatch,
    pub(super) cache: Cache,
    pub(super) guards: Arc<Guards>,
    /// They take the place of guards if there are any.
    pub(super) bridges: Option<Bridges>,
    pub(super) vanguards: Vanguards,
    /// Those to guards.
    pub(super) links: Links,
    warnings: WarnLimit,
}

/// A circuit that a guard has created, and the relays that it is still to be extended to.
struct Begun {
    setup: Setup,
    guard: FirstHop,
    others: [Relay; 2],
}

impl Builder {
    /// `dir` is where the client keeps documents and what it knows of its guards.
    pub(super) fn new(dir: Option<PathBuf>, routes: RouteWatch) -> Builder {
        let look = routes.clone();
        let guards = Guards::new(dir.clone()).with_ipv6(move || look.look().over_ipv6);
        Builder::with_guards(dir, routes, guards, None)
    }

    pub(super) fn with_guards(
        dir: Option<PathBuf>,
        routes: RouteWatch,
        guards: Guards,
        bridges: Option<Bridges>,
    ) -> Builder {
        let guards = Arc::new(guards);
        let blamed = guards.clone();
        Builder {
            consensus: RwLock::default(),
            routes,
            cache: Cache::new(dir),
            guards,
            bridges,
            vanguards: Vanguards::default(),
            links: Links::new().on_silent(move |relay, opened| blamed.silent(relay, opened)),
            warnings: WarnLimit::default(),
        }
    }

    /// Returns the consensus in use. It can be replaced at any time, so use the same one for all of
    /// a path.
    pub(super) fn consensus(&self) -> Arc<Consensus> {
        self.consensus.read().unwrap().clone()
    }

    pub(super) fn set_consensus(&self, consensus: impl Into<Arc<Consensus>>) {
        let consensus = consensus.into();
        self.links.set_params(&consensus.params);
        *self.consensus.write().unwrap() = consensus;
    }

    /// Fails if the consensus is too old to build circuits from.
    fn check_consensus(&self) -> Result<()> {
        let consensus = self.consensus();
        if consensus.is_reasonably_live() { Ok(()) } else { Ok(ClockError::check(&consensus)?) }
    }

    /// Returns the servers to ask for a new consensus, in order. The authorities are few, so they are
    /// only asked if the client has no consensus or if the caches did not replace it before it expired.
    pub(super) fn consensus_servers(self: &Arc<Self>) -> Vec<DirServer> {
        let mut servers = self.directory_caches(MAX_CACHES);
        if self.consensus().check_time().is_err() {
            servers.extend(self.direct_servers());
        }
        servers
    }

    /// Returns the servers that the client can ask without a circuit to others: the directory
    /// authorities or, as in C Tor, the bridges instead.
    pub(super) fn direct_servers(self: &Arc<Self>) -> Vec<DirServer> {
        match &self.bridges {
            Some(_) => self.due_bridges(),
            None => directory_authorities(self.routes.look().over_ipv6),
        }
    }

    /// Returns `n` random directory caches, to be asked over ordinary circuits. There are none if the
    /// consensus is not good enough for that.
    pub(super) fn directory_caches(self: &Arc<Self>, n: usize) -> Vec<DirServer> {
        let consensus = self.consensus();
        if !consensus.is_reasonably_live() {
            return Vec::new();
        }
        if let Err(err) = select_dir_cache(&consensus, None) {
            warn!(error = %err, "cannot use directory caches");
            return Vec::new();
        }
        let server = |_| {
            let builder = self.clone();
            DirServer::new("cache".to_string(), Kind::Cache, move || {
                let builder = builder.clone();
                async move { Ok(builder.build_ordinary(FAILURES, select_dir_cache).await?.0.finish()) }
            })
        };
        (0..n).map(server).collect()
    }

    /// Builds a circuit of three relays that has nothing to do with onion services. `select` selects
    /// the last one, which is part of the result, for each attempt. It gets the guard, which it has to
    /// suit: otherwise the client would use another guard for each last relay that is near the first
    /// one.
    pub(super) async fn build_ordinary(
        self: &Arc<Self>,
        circuits: usize,
        select: impl for<'a> Fn(&'a Consensus, Option<&Relay>) -> Result<&'a Relay> + Clone + Send + 'static,
    ) -> Result<(Setup, Relay)> {
        let select = move |consensus: &Consensus, guard: &Relay| {
            let last = select(consensus, Some(guard)).context("select last hop")?;
            let middle = select_middle(consensus, guard, last).context("select middle")?;
            Ok([middle.clone(), last.clone()])
        };
        let (setup, [_, last]) = self.build(Attempts::new(circuits), select).await?;
        Ok((setup, last))
    }

    /// Does what [`onion::Builder::build`](crate::onion::Builder::build) says. The circuits have the
    /// paths that vanguards-lite has for clients: guard, second-layer relay, rendezvous point; or
    /// guard, second-layer relay, middle, target.
    pub(super) async fn build_for_onion(
        self: &Arc<Self>,
        mut begun: Option<Built>,
        target: Option<&RelayInfo>,
    ) -> Result<Built> {
        let Some(target) = target else {
            return self.build_to_random(Attempts::new(CIRCUITS), None).await;
        };
        self.check_consensus().map_err(|err| err.marked(NoEntry))?;
        // The part that the target has no influence on is built first, with attempts of its own. Those
        // run in tasks, so they have to be told when nobody needs the circuit any more.
        let needed = CancellationToken::new();
        let _ended = needed.clone().drop_guard();
        let begin = || {
            let (begun, builder, needed, target) = (begun.take(), self.clone(), needed.clone(), target.rsa_id);
            async move {
                if let Some(begun) = begun {
                    return Ok(begun);
                }
                let build = builder.build_to_random(Attempts::before_target(), Some(target));
                needed.run_until_cancelled(build).await.unwrap_or_else(|| Err(Error::msg("it is no longer needed")))
            }
        };
        let (builder, target) = (self.clone(), target.clone());
        let extend = async move |mut built: Built| {
            let hop = built.circuit.hops() + 1;
            let by_ed25519_id = builder.consensus().extend_by_ed25519_id();
            let extended = built.circuit.extend(&target, by_ed25519_id).await;
            extended.with_context(|| format!("extend to hop {hop}"))?;
            debug!(hops = hop, "circuit built");
            built.path.push(target.rsa_id);
            built.last_hop = target;
            Ok(built)
        };
        attempts::build(Attempts::to_target(), begin, extend, |err| self.warn_of(err)).await
    }

    /// Builds a circuit over a second-layer relay to a random one that can be the rendezvous point, or
    /// go before the target. The guard does not depend on the target. A service could otherwise find
    /// out which guard it is.
    async fn build_to_random(self: &Arc<Self>, attempts: Attempts, target: Option<[u8; 20]>) -> Result<Built> {
        let builder = self.clone();
        let select = move |consensus: &Consensus, guard: &Relay| {
            let selected = builder.vanguards.select(consensus, &guard.rsa_id, target.as_ref());
            selected.context("select relays after the guard")
        };
        let (circuit, others) = self.build(attempts, select).await?;
        let last_hop = info(&others[1])?;
        Ok(Built { circuit, last_hop, path: others.map(|relay| relay.rsa_id).into() })
    }

    /// Builds a circuit of a guard and the two relays that `select` selects after it, for each
    /// attempt. The error has [`NoEntry`] in it if no guard created a circuit.
    async fn build(
        self: &Arc<Self>,
        attempts: Attempts,
        select: impl Fn(&Consensus, &Relay) -> Result<[Relay; 2]> + Clone + Send + 'static,
    ) -> Result<(Setup, [Relay; 2])> {
        self.check_consensus().map_err(|err| err.marked(NoEntry))?;
        let begin = || {
            let (builder, select) = (self.clone(), select.clone());
            async move { builder.begin(select).await.map_err(|err| err.marked(NoEntry)) }
        };
        let builder = self.clone();
        let complete = async move |begun| builder.complete(begun).await;
        attempts::build(attempts, begin, complete, |err| self.warn_of(err)).await
    }

    /// Logs why an attempt failed. Without a network connection there can be many of these, so after
    /// the first one a reason is only a warning once a minute.
    fn warn_of(&self, err: &Error) {
        if err.is::<NoGuard>() {
            return;
        }
        let err = self.with_advice(err.clone());
        if self.warnings.allow(&hide_relays(&err.to_string())) {
            warn!(error = %err, "circuit build attempt failed"); // The same for all relays
        } else {
            debug!(error = %err, "circuit build attempt failed");
        }
    }

    /// Adds to an error what the user can do about it.
    pub(super) fn with_advice(&self, err: Error) -> Error {
        match &self.bridges {
            Some(bridges) => bridges.with_advice(&self.guards, err),
            None => self.routes.with_advice(err),
        }
    }

    /// Selects a path, and has its guard create a circuit. Only this step says anything about the
    /// guard: the other relays can fail too.
    async fn begin(
        self: &Arc<Self>,
        select: impl Fn(&Consensus, &Relay) -> Result<[Relay; 2]> + Send,
    ) -> Result<Begun> {
        let consensus = self.consensus();
        let guard = self.select_first_hop(&consensus).await.context("select path: select guard")?;
        let others = select(&consensus, &guard.relay).context("select path")?;
        let mut setup = self.create(&guard).await?.0;
        if !self.guards.succeeded(&guard) {
            bail!("a guard that was used before may work again");
        }
        if self.bridges.is_some() {
            let (guards, guard) = (self.guards.clone(), guard.clone());
            setup.set_superseded(move || guards.superseded(&guard));
        }
        Ok(Begun { setup, guard, others })
    }

    /// Selects the guard for a new circuit or, if the user has set any, a bridge. If the client does
    /// not have the descriptor of that yet, it first gets it.
    pub(super) async fn select_first_hop(self: &Arc<Self>, consensus: &Consensus) -> Result<FirstHop> {
        let hop = self.guards.select(consensus)?;
        match &self.bridges {
            Some(_) => self.describe(hop).await,
            None => Ok(hop),
        }
    }

    /// Creates a circuit to the guard or bridge. The result also has its share of the link.
    pub(super) async fn create(&self, guard: &FirstHop) -> Result<(Setup, Share)> {
        let began = Instant::now();
        let bridge = self.bridges.as_ref().and_then(|bridges| bridges.get(guard.addr));
        let share = match bridge {
            Some(bridge) => bridge.open_link(&self.links).await,
            None => {
                let relay = link::Relay {
                    addr: guard.addr,
                    rsa_id: Some(guard.relay.rsa_id),
                    ed25519_id: guard.relay.ed25519_id(),
                    any_identity: false,
                    handshake_timeout: None,
                };
                self.links.get(&relay).await
            }
        };
        let share = share.inspect_err(|_| self.guards.failed(guard, began)).context("guard handshake")?;

        let limit = if share.is_reused() { REUSED_LINK_TIMEOUT } else { CREATE_TIMEOUT };
        let created = match guard.relay.info() {
            Some(relay) => Setup::create(share.clone(), &relay, limit).await,
            None => Setup::create_fast(share.clone(), limit).await, // A bridge without a descriptor
        };
        match created {
            Ok(setup) => {
                share.created();
                if let Some(bridge) = bridge {
                    bridge.created(&guard.relay);
                }
                Ok((setup, share))
            }
            Err(err) => {
                if share.create_failed() && !bridge.is_some_and(|bridge| bridge.refused(&guard.relay)) {
                    self.guards.failed(guard, began);
                }
                Err(err.context("circuit create"))
            }
        }
    }

    /// Extends a circuit to the relays after the guard.
    async fn complete(&self, begun: Begun) -> Result<(Setup, [Relay; 2])> {
        let Begun { mut setup, guard, others } = begun;
        let (second, third) = (info(&others[0])?, info(&others[1])?);
        self.extend_to_second(&mut setup, &guard, &second).await.context("extend to hop 2")?;
        setup.extend(&third, self.consensus().extend_by_ed25519_id()).await.context("extend to hop 3")?;
        debug!(hops = 3, "circuit built");
        Ok((setup, others))
    }

    /// Extends a circuit from the guard to its second relay. Others are preferred to a second relay
    /// that is slow until it answers, and to one that has failed for some time.
    ///
    /// Somebody on the way to the guard can stop all circuits that do not go over a relay of theirs. If
    /// the others counted as failed then, the client would soon use only that one. So a relay that does
    /// not answer has only failed if it certainly had time to.
    ///
    /// Either relay can be the reason, so a bridge that does this with many others has failed too.
    async fn extend_to_second(&self, setup: &mut Setup, guard: &FirstHop, second: &RelayInfo) -> Result<()> {
        let began = Instant::now();
        self.guards.extending(guard);
        let had_time = setup.had_time();
        let mut extend = pin!(setup.extend(second, self.consensus().extend_by_ed25519_id()));
        let (result, had_time) = match timeout(SLOW, &mut extend).await {
            Ok(result) => (result, false),
            Err(_) => {
                let _slow = self.vanguards.slow(&second.rsa_id);
                tokio::select! {
                    biased;
                    result = &mut extend => (result, false),
                    had_time = had_time => (extend.await, had_time),
                }
            }
        };
        let Err(err) = &result else {
            self.guards.extended(guard);
            return Ok(());
        };
        let unanswered = err.is::<NoAnswer>();
        if !unanswered || had_time {
            self.vanguards.failed(&second.rsa_id);
        }
        if unanswered && had_time || err.find::<Destroyed>().is_some_and(Destroyed::by_first_relay) {
            self.guards.cannot_extend(guard, &second.rsa_id, began);
        }
        result
    }
}

/// Returns what it takes to extend a circuit to a relay that was selected for that.
fn info(relay: &Relay) -> Result<RelayInfo> {
    relay.info().ok_or_else(|| Error::msg("the client does not have the keys of a relay on the path"))
}
