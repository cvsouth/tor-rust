//! Tests of the client in a [`Network`].

mod bridges;
mod builds;
mod dead_ends;
mod directories;
mod first_hop;
mod onion;
mod paths;
mod program;
mod second_relay;
mod stalling;
#[cfg(unix)]
mod transports;

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::adapters::PoolBuilder;
use super::builder::Builder;
use super::requests::Requests;
use super::testing::{Network, Reaction, What};
use crate::circuit::Circuit;
use crate::descriptor::RelayInfo;
use crate::directory::{Consensus, Microdesc, Relay};
use crate::error::Result;
use crate::link::testing::settle;
use crate::onion::Built;
use crate::stream::Stream;

const SECOND: Duration = Duration::from_secs(1);

/// The flags of a network with one guard, and with relays enough for all kinds of circuits. The last
/// one is not in the consensus. An onion service may still have it.
const SMALL: [&str; 10] = ["Guard", "", "", "", "", "", "", "Exit", "Exit", ""];
/// The place of the last one.
const TARGET: usize = SMALL.len() - 1;

/// Returns a small network and a client in it.
fn start() -> (Arc<Network>, Arc<Builder>) {
    let mut network = Network::new(&SMALL);
    network.listed = TARGET;
    let network = Arc::new(network);
    let client = network.client(None);
    (network, client)
}

fn microdesc(relay: &mut Relay) -> &mut Microdesc {
    Arc::make_mut(relay.microdesc.as_mut().unwrap())
}

/// Returns what builds circuits for a pool. The client has started.
fn pool_builder(client: &Arc<Builder>) -> PoolBuilder {
    let requests = Arc::new(Requests::default());
    requests.started.set(()).unwrap();
    PoolBuilder { builder: client.clone(), requests }
}

/// Builds a circuit as for a rendezvous point.
fn build(client: &Arc<Builder>) -> impl Future<Output = Result<Arc<Circuit>>> + Send + use<> {
    let client = client.clone();
    async move { Ok(client.build_for_onion(None, None).await?.circuit.finish()) }
}

/// Builds a circuit to a relay of an onion service.
async fn build_to(client: &Arc<Builder>, target: &RelayInfo) -> Result<Built> {
    client.build_for_onion(None, Some(target)).await
}

/// Does the same thing several times at once.
async fn at_once<T: Send + 'static>(n: usize, act: impl Fn() -> BoxedFuture<T>) -> Vec<T> {
    (0..n).map(|_| act()).collect::<JoinSet<_>>().join_all().await
}

type BoxedFuture<T> = crate::internal::BoxFuture<T>;

/// Sends data on a new stream, and checks that it comes back.
async fn echo(circuit: &Arc<Circuit>) -> Result<()> {
    let mut stream = Stream::begin(circuit, "example.com:80", 10 * SECOND).await?;
    let sent: [u8; 2000] = rand::random();
    let mut received = [0; 2000];
    stream.write_all(&sent).await?;
    stream.read_exact(&mut received).await?;
    assert!(received == sent);
    Ok(())
}
