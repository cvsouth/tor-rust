//! Gives the circuit pool and the onion service client their circuits.

use std::sync::Arc;

use x25519_dalek::StaticSecret;

use super::attempts::CIRCUITS;
use super::builder::Builder;
use super::onion_keys::OnionKeys;
use super::requests::Requests;
use crate::circpool::{self, Allows};
use crate::circuit::Circuit;
use crate::descriptor::RelayInfo;
use crate::directory::Consensus;
use crate::error::Result;
use crate::onion::{self, Built};
use crate::pathselect::{select_exit, select_exit_for_port, suits_port};
use crate::socks;

/// Builds ordinary circuits. They wait until the client has what it needs for that.
pub(super) struct PoolBuilder {
    pub(super) builder: Arc<Builder>,
    pub(super) requests: Arc<Requests>,
}

impl circpool::Builder for PoolBuilder {
    async fn build(&self, port: Option<u16>) -> Result<(Arc<Circuit>, Allows)> {
        self.requests.started.wait().await;
        self.requests.fresh_consensus(&self.builder, false).await;
        let built = self.builder.build_ordinary(CIRCUITS, move |consensus, guard| match port {
            Some(port) => select_exit_for_port(consensus, port, guard),
            None => select_exit(consensus, guard),
        });
        let (mut circuit, exit) = built.await?;
        let policy = exit.clone();
        circuit.set_exit_allows_ipv6(move |port| policy.allows_ipv6_port(port));
        // If only unstable exits allow the port, one of them has to do for it.
        let allows = move |other| port == Some(other) || suits_port(&exit, other);
        Ok((circuit.finish(), Box::new(allows)))
    }

    fn has_exit(&self, port: u16) -> bool {
        select_exit_for_port(&self.builder.consensus(), port, None).is_ok()
    }
}

/// Builds circuits for onion services.
pub(super) struct OnionBuilder {
    pub(super) builder: Arc<Builder>,
    pub(super) requests: Arc<Requests>,
    pub(super) keys: Arc<OnionKeys>,
}

impl onion::Builder for OnionBuilder {
    async fn build(&self, begun: Option<Built>, target: Option<&RelayInfo>) -> Result<Built> {
        self.builder.build_for_onion(begun, target).await
    }

    async fn consensus(&self) -> Arc<Consensus> {
        self.requests.fresh_consensus(&self.builder, true).await
    }

    fn may_be_second_link(&self) -> bool {
        self.builder.links.may_be_second()
    }

    fn client_key(&self, service: &[u8; 32]) -> Option<StaticSecret> {
        self.keys.find(service)
    }
}

/// Connects applications to onion services.
pub(super) struct Onions {
    pub(super) client: onion::Client,
    pub(super) keys: Arc<OnionKeys>,
}

impl socks::Onions for Onions {
    type Stream = onion::Stream;

    async fn connect(&self, address: &str, port: u16, isolation: Option<&str>) -> Result<onion::Stream> {
        self.client.connect(address, port, isolation).await.map_err(|err| self.keys.explain(err))
    }
}
