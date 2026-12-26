//! Tests of the client in a [`Network`].

mod connecting;
mod leaving;
mod network;
mod outages;
mod secrets;
mod sharing;
mod streams;

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use x25519_dalek::{PublicKey, StaticSecret};

use self::network::{Ask, Network, Reaction, SILENCE, USUAL, not_found, now, serve};
use super::*;
use crate::circuit::relay;
use crate::descriptor::RelayInfo;
use crate::error::{Error, Result};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

/// The first byte of the addresses of HSDirs.
const HS_DIR: u8 = 10;
/// That of introduction points.
const INTRO: u8 = 192;

/// The relay command DROP.
const PADDING: u8 = 10;

/// Returns the first byte of the target's address.
fn kind(target: Option<&RelayInfo>) -> Option<u8> {
    target.map(|target| target.addr.ip().octets()[0])
}

/// The outcome of a build that takes no longer than usual.
const WORKS: (Duration, Result<()>) = (Duration::ZERO, Ok(()));

fn down() -> (Duration, Result<()>) {
    (Duration::ZERO, Err(Error::msg("the relay is down")))
}

/// The outcome of a build while the computer is offline.
fn offline() -> (Duration, Result<()>) {
    (Duration::ZERO, Err(Error::msg("no network").marked(NoEntry)))
}

/// What a relay or the service does that needs that many seconds.
fn late(seconds: u64) -> Reaction {
    Reaction::After(vec![(Duration::from_secs(seconds), PADDING, Vec::new())])
}

/// A client in a network.
struct Test {
    network: Arc<Network>,
    client: Arc<Client>,
    /// How many tasks there were before the client.
    tasks: usize,
}

impl Test {
    /// The service has that many introduction points.
    async fn new(intro_points: u8) -> Test {
        let network = Network::new(intro_points).await;
        let tasks = tasks();
        Test { client: Arc::new(Client::new(network.clone())), network, tasks }
    }

    /// Opens a stream to the service. If the isolation token is empty, there is none.
    fn connect(&self, isolation: &str) -> impl Future<Output = Result<Stream>> + Send + use<> {
        let (client, address) = (self.client.clone(), self.network.state().service.address());
        let isolation = (!isolation.is_empty()).then(|| isolation.to_string());
        async move { client.connect(&address, 80, isolation.as_deref()).await }
    }

    /// Checks that the client can connect, and how long that takes.
    async fn visit(&self, isolation: &str) -> Duration {
        let start = Instant::now();
        let mut stream = self.connect(isolation).await.unwrap();
        let took = start.elapsed();
        echo(&mut stream).await;
        took
    }

    /// Checks that the client cannot connect. Returns the error, and how long that takes.
    async fn fail(&self, isolation: &str) -> (Error, Duration) {
        let start = Instant::now();
        let err = self.connect(isolation).await.unwrap_err();
        (err, start.elapsed())
    }

    /// Waits for a stream for that time only.
    async fn leave(&self, isolation: &str, after: Duration) {
        assert!(timeout(after, self.connect(isolation)).await.is_err());
    }

    /// Checks that nothing is left of the client when it is dropped, other than circuits that linger.
    async fn end(self) {
        drop(self.client);
        sleep(2 * MINUTE).await;
        assert_eq!(self.network.open().await, 0, "circuits are still open");
        assert_eq!(tasks(), self.tasks, "tasks are left, or the network failed");
    }
}

fn tasks() -> usize {
    Handle::current().metrics().num_alive_tasks()
}

/// Sends data, and checks that the service returns it.
async fn echo(stream: &mut Stream) {
    let sent: [u8; 1000] = rand::random();
    let mut received = [0; 1000];
    stream.write_all(&sent).await.unwrap();
    stream.read_exact(&mut received).await.unwrap();
    assert!(received == sent);
}
