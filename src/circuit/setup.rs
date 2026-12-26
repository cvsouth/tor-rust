//! Builds circuits.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use sha1::{Digest as _, Sha1};
use subtle::ConstantTimeEq;
use tokio::time::{sleep, timeout};
use tracing::debug;
use zeroize::Zeroizing;

use super::crypto::{Backward, Forward, Layer, ServiceKeys};
use super::relay::{self, RelayCell};
use super::{Circuit, Destroyed, NoAnswer, OnLink, silent};
use crate::cell::{self, Cell};
use crate::descriptor::RelayInfo;
use crate::error::{Context as _, Error, Result, bail};
use crate::link::{Channel, CircuitCells, Sent, Share, Silent};
use crate::ntor;

/// How long to wait for a relay to create a circuit, or to extend it to another one.
pub const CREATE_TIMEOUT: Duration = Duration::from_secs(30);

/// The type of the ntor handshake.
const HTYPE_NTOR: u16 = 2;

/// A circuit that is being built: hops can be added to it, but it has no streams yet. It ends
/// when this is dropped.
pub struct Setup {
    pub(super) channel: Arc<Channel>,
    pub(super) cells: CircuitCells,
    /// `None` when the circuit has ended.
    pub(super) on_link: Option<OnLink>,
    pub(super) forward: Forward,
    pub(super) backward: Backward,
    /// The address and OR port of the last relay.
    pub(super) last_addr: SocketAddr,
    pub(super) options: super::Options,
}

impl Setup {
    /// Has the relay at the other end of the link create a circuit with one hop. That can take
    /// up to `limit`.
    pub async fn create(share: Share, relay: &RelayInfo, limit: Duration) -> Result<Setup> {
        let handshake = ntor::Handshake::new(relay.rsa_id, relay.ntor_key);
        let request = handshake_body(&handshake);
        Setup::begin(share, limit, cell::CREATE2, &request, cell::CREATED2, |reply| finish_ntor(handshake, reply)).await
    }

    /// Does the same as [`Setup::create`] for a relay whose onion key is not known. That is how
    /// to get the first documents from a directory authority, or the descriptor of a bridge.
    /// Like C Tor, use it for nothing else, and do not extend the circuit.
    ///
    /// The handshake, CREATE_FAST, proves nothing about the relay and protects nothing: only the
    /// link does, which has made sure of the relay's identity.
    pub async fn create_fast(share: Share, limit: Duration) -> Result<Setup> {
        let mut x = Zeroizing::new([0; 20]);
        rand::rng().fill(&mut x[..]);
        Setup::begin(share, limit, cell::CREATE_FAST, &x[..], cell::CREATED_FAST, |reply| fast_keys(&x, reply)).await
    }

    /// Has the relay create a circuit. `finish` gets the payload of its answer.
    async fn begin(
        share: Share,
        limit: Duration,
        command: u8,
        body: &[u8],
        answer: u8,
        finish: impl FnOnce(&[u8]) -> Result<ntor::Keys>,
    ) -> Result<Setup> {
        let channel = share.link().channel().clone();
        let last_addr = share.link().addr();
        let (id, mut cells) = channel.register()?;
        let mut create = Cell::new(id.get(), command);
        create.payload_mut()[..body.len()].copy_from_slice(body);
        let mut on_link = OnLink { id, share, ended_by_relay: false };

        debug!(circuit = %on_link, command, "sending CREATE");
        channel.expect_answer();
        requested(&channel, channel.send(create.into_bytes(), None)).await.context("send CREATE")?;
        let reply = timeout(limit, next_cell(&channel, &mut cells)).await.unwrap_or_else(|_| Err(no_answer()));
        let reply = reply.context("wait for CREATED")?;
        let keys = match reply.command() {
            command if command == answer => finish(reply.payload())?,
            cell::DESTROY => {
                on_link.ended_by_relay = true;
                return Err(Error::new(Destroyed { reason: reply.payload()[0] }));
            }
            command => bail!("expected cell command {answer}, got {command}"),
        };
        debug!("circuit handshake complete");
        let (forward, backward) = Layer::pair(&keys);
        Ok(Setup {
            channel,
            cells,
            on_link: Some(on_link),
            forward: Forward::new(forward),
            backward: Backward::new(backward),
            last_addr,
            options: super::Options::default(),
        })
    }

    /// Extends the circuit to another relay, at its IPv4 address. That can take up to 30
    /// seconds, or longer if the line to the guard is busy.
    ///
    /// Relays accept only 8 RELAY_EARLY cells, of which an extension takes one, and the first
    /// cells of a circuit use them up. So extend a circuit before you send anything else.
    ///
    /// `by_ed25519_id` has the relay before it make sure of the new one's Ed25519 identity too,
    /// if that is known. Set it to what the consensus says: a client that differs from the
    /// others stands out.
    ///
    /// The error has [`Destroyed`] in it if a relay has ended the circuit, and [`NoAnswer`] if
    /// nothing came back on it.
    pub async fn extend(&mut self, relay: &RelayInfo, by_ed25519_id: bool) -> Result<()> {
        if !self.forward.can_extend() {
            bail!("the circuit has no RELAY_EARLY cell left");
        }
        let handshake = ntor::Handshake::new(relay.rsa_id, relay.ntor_key);
        let mut body = link_specifiers(relay, by_ed25519_id);
        body.extend(handshake_body(&handshake));

        self.channel.start_padding();
        self.send(relay::EXTEND2, &body).await.map_err(|err| err.marked(NoAnswer).context("send EXTEND2"))?;
        debug!(to = %relay.addr.ip(), "sent EXTEND2");
        let reply = timeout(CREATE_TIMEOUT, self.receive(relay::EXTENDED2)).await.unwrap_or_else(|_| Err(no_answer()));
        let reply = reply.context("wait for EXTENDED2")?;
        let (forward, backward) = Layer::pair(&finish_ntor(handshake, reply.data())?);
        self.push(forward, backward);
        self.last_addr = relay.addr.into();
        debug!(hops = self.hops(), "circuit extended");
        Ok(())
    }

    /// Adds an onion service as the last hop.
    pub(crate) fn add_service(&mut self, keys: &ServiceKeys) {
        let (forward, backward) = Layer::service_pair(keys);
        self.push(forward, backward);
    }

    fn push(&mut self, forward: Layer, backward: Layer) {
        self.forward.push(forward);
        self.backward.push(backward);
    }

    /// The number of hops.
    pub fn hops(&self) -> usize {
        self.backward.hops()
    }

    /// Sends a message to the last hop that has to be answered.
    pub(crate) async fn send(&mut self, command: u8, data: &[u8]) -> Result<()> {
        let Some(on_link) = &self.on_link else { bail!("the circuit has ended") };
        self.channel.expect_answer();
        let cell = self.forward.encrypt(on_link.id.get(), command, 0, data);
        requested(&self.channel, self.channel.send(cell.into_bytes(), None)).await
    }

    /// Waits for a message from the last hop. If there is an error, the circuit ends. It can be
    /// dropped without losing a message.
    ///
    /// Everything that is waited for while a circuit is being built is sent by the hop that is
    /// the last one at that moment, so an answer from another one is against the protocol. But all
    /// of them can send padding, and messages that this client does not know (tor-spec, "Relay
    /// cells").
    pub(crate) async fn receive(&mut self, command: u8) -> Result<RelayCell> {
        let last = self.backward.hops() - 1;
        let result = async {
            loop {
                let cell = next_cell(&self.channel, &mut self.cells).await?;
                let message = open_cell(cell, &mut self.backward)?;
                match message.command() {
                    found if found == command && message.hop == last => return Ok(message),
                    // C Tor closes the circuit too if one of these comes at the wrong time.
                    found @ (relay::SENDME
                    | relay::EXTENDED2
                    | relay::RENDEZVOUS_ESTABLISHED
                    | relay::INTRODUCE_ACK
                    | relay::RENDEZVOUS2) => {
                        bail!("got relay command {found} from hop {}, expected {command} from hop {last}", message.hop)
                    }
                    found => debug!(command = found, "ignoring relay command"),
                }
            }
        };
        let result = result.await;
        if let Err(err) = &result
            && let Some(mut on_link) = self.on_link.take()
        {
            on_link.ended_by_relay = err.is::<Destroyed>();
        }
        result
    }

    /// Finds out whether the first relay had time to answer, which takes 10 seconds. See
    /// [`Channel::had_time`].
    pub(crate) fn had_time(&self) -> impl Future<Output = bool> + Send + use<> {
        let channel = self.channel.clone();
        async move { channel.had_time().await }
    }

    /// Has [`Circuit::accepts_streams`] return false as soon as the function returns true.
    pub fn set_superseded(&mut self, superseded: impl Fn() -> bool + Send + Sync + 'static) {
        self.options.superseded = Some(Box::new(superseded));
    }

    /// Tells whether the last relay's exit policy allows a port at IPv6 addresses. As in C Tor,
    /// streams let the relay use one for a host name only then. Without this the answer is
    /// taken to be yes, which is right for most exits.
    pub fn set_exit_allows_ipv6(&mut self, allows: impl Fn(u16) -> bool + Send + Sync + 'static) {
        self.options.exit_allows_ipv6 = Some(Box::new(allows));
    }

    /// Completes the circuit, for streams.
    pub fn finish(self) -> Arc<Circuit> {
        Arc::new(Circuit::start(self))
    }
}

/// Returns the next cell of a circuit that is not padding.
async fn next_cell(channel: &Channel, cells: &mut CircuitCells) -> Result<Cell> {
    loop {
        let cell = tokio::select! {
            biased;
            cell = cells.recv() => cell,
            () = silent(channel) => return Err(Error::new(Silent).marked(NoAnswer)),
        };
        match cell {
            Some(cell) if cell.command() == cell::PADDING => {}
            Some(cell) => return Ok(cell),
            None => return Err(Error::msg("the link is closed").marked(NoAnswer)),
        }
    }
}

fn no_answer() -> Error {
    Error::msg("the time is over").marked(NoAnswer)
}

/// Decrypts a cell. It fails if the cell ends the circuit.
pub(super) fn open_cell(cell: Cell, backward: &mut Backward) -> Result<RelayCell> {
    match cell.command() {
        cell::RELAY => {
            let message = backward.decrypt(cell)?;
            if message.command() == relay::TRUNCATED {
                // The part of the circuit behind that hop is gone (tor-spec, "Tearing down circuits").
                bail!("circuit truncated at hop {}", message.hop);
            }
            Ok(message)
        }
        cell::DESTROY => Err(Error::new(Destroyed { reason: cell.payload()[0] })),
        // Only clients send RELAY_EARLY, so one that arrives is a relay marking the circuit for
        // another relay to see (tor-spec, "Relay cells").
        cell::RELAY_EARLY => bail!("inbound RELAY_EARLY cell"),
        command => bail!("unexpected cell command {command} on circuit"),
    }
}

/// Waits until a cell that has to be answered was sent. While an upload is waiting for a
/// connection that has died, that would take minutes. So this fails once the link is silent, as
/// it does for those who wait for an answer. The cell may still be sent after that.
pub(super) async fn requested(channel: &Arc<Channel>, mut sent: Sent) -> Result<()> {
    loop {
        tokio::select! {
            biased;
            result = &mut sent => return result,
            () = silent(channel) => return Err(Silent.into()),
            // The link takes any cell that arrives for the answer, also one that was on its way
            // when the connection died.
            () = sleep(Duration::from_secs(1)) => channel.expect_answer(),
        }
    }
}

/// Returns the type, the length and the client's part of a handshake.
fn handshake_body(handshake: &ntor::Handshake) -> Vec<u8> {
    let data = handshake.client_data();
    [&HTYPE_NTOR.to_be_bytes()[..], &(data.len() as u16).to_be_bytes(), &data].concat()
}

/// Reads the relay's part of a handshake from the body of CREATED2 or EXTENDED2.
fn finish_ntor(handshake: ntor::Handshake, body: &[u8]) -> Result<ntor::Keys> {
    match body.split_first_chunk() {
        Some((&len, data)) if u16::from_be_bytes(len) as usize == ntor::SERVER_LEN => match data.first_chunk() {
            Some(answer) => handshake.complete(answer),
            None => bail!("the answer of the relay is too short"),
        },
        _ => bail!("the answer of the relay has a wrong length"),
    }
}

/// Derives the keys from the client's random bytes and the payload of a CREATED_FAST cell, which
/// has those of the relay, and a hash of both (tor-spec, "CREATE_FAST/CREATED_FAST cells").
fn fast_keys(x: &[u8; 20], reply: &[u8]) -> Result<ntor::Keys> {
    let (y, hash) = reply[..40].split_at(20);
    let output = kdf_tor(&Zeroizing::new([x, y].concat()));
    if output[..20].ct_ne(hash).into() {
        bail!("CREATED_FAST has a wrong hash");
    }
    Ok(ntor::Keys::from_bytes(&output[20..]))
}

/// Returns the first 100 bytes of what KDF-TOR in tor-spec makes from the secret. A circuit needs
/// 92.
pub(super) fn kdf_tor(secret: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(100));
    for i in 0..5 {
        output.extend(Sha1::new().chain_update(secret).chain_update([i]).finalize());
    }
    output
}

/// Returns the link specifiers of EXTEND2, with their number. They and their order are those of
/// a C Tor client. That includes no IPv6 address: only relays send one.
pub(crate) fn link_specifiers(relay: &RelayInfo, by_ed25519_id: bool) -> Vec<u8> {
    let ed25519_id = relay.ed25519_id.filter(|_| by_ed25519_id);
    let mut body = vec![2 + u8::from(ed25519_id.is_some())];
    body.extend([0, 6]); // IPv4 address and port
    body.extend(relay.addr.ip().octets());
    body.extend(relay.addr.port().to_be_bytes());
    body.extend([2, 20]); // RSA identity
    body.extend(relay.rsa_id);
    if let Some(id) = ed25519_id {
        body.extend([3, 32]);
        body.extend(id);
    }
    body
}
