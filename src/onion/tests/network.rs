//! A Tor network with one onion service.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use data_encoding::BASE64_NOPAD;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until};
use x25519_dalek::{PublicKey, StaticSecret};

use super::super::testing::{TestIntroPoint, TestService, relay as intro_relay};
use super::super::{Builder, Built};
use crate::circuit::relay;
use crate::circuit::testing::{Event, Message, Relays};
use crate::circuit::{CREATE_TIMEOUT, MAX_DATA_LEN, ServiceKeys, Setup};
use crate::descriptor::RelayInfo;
use crate::directory::Consensus;
use crate::directory::testing::{consensus, relay as hs_dir};
use crate::error::Result;
use crate::link::Share;
use crate::link::testing::{FakeRelay, settle};

/// What the client asks a relay or the service for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Ask {
    /// The descriptor of the service. This is for HSDirs.
    Descriptor,
    /// To be the rendezvous point.
    Rendezvous,
    /// To tell the service about the client. This is for introduction points.
    Introduction,
    /// To come to the rendezvous point. This is for the service, like those that follow.
    Visit,
    Stream,
    /// To do something with data.
    Data,
}

/// Messages on a circuit, each some time after the one before.
pub(super) type Messages = Vec<(Duration, u8, Vec<u8>)>;

/// What happens when the client asks for something.
pub(super) enum Reaction {
    /// The usual, but these messages come first.
    After(Messages),
    /// Only these messages come.
    Only(Messages),
    /// The circuit ends.
    Destroy,
}

pub(super) const USUAL: Reaction = Reaction::After(Vec::new());
pub(super) const SILENCE: Reaction = Reaction::Only(Vec::new());

/// Returns a message that comes at once.
pub(super) fn now(command: u8, data: &[u8]) -> (Duration, u8, Vec<u8>) {
    (Duration::ZERO, command, data.to_vec())
}

/// Returns what an HSDir sends that has this descriptor.
pub(super) fn serve(descriptor: &str) -> Messages {
    respond(&format!("HTTP/1.0 200 OK\r\n\r\n{descriptor}"))
}

pub(super) fn not_found() -> Messages {
    respond("HTTP/1.0 404 Not found\r\n\r\n")
}

fn respond(response: &str) -> Messages {
    let data = response.as_bytes().chunks(MAX_DATA_LEN).map(|data| now(relay::DATA, data));
    data.chain([now(relay::END, &[6])]).collect()
}

/// How long a build takes in addition to the usual time, and whether it works. It gets the target.
type Build = dyn FnMut(Option<&RelayInfo>) -> (Duration, Result<()>) + Send;

/// What happens when the client asks for something for the nth time, from 1.
type React = dyn FnMut(Ask, usize) -> Reaction + Send;

/// A guard with a link to the client. All circuits go to their targets from there. That relay is also the
/// rendezvous point.
pub(super) struct Network {
    /// That of all relays.
    onion_key: StaticSecret,
    link: Share,
    commands: mpsc::UnboundedSender<Command>,
    state: Mutex<State>,
}

pub(super) struct State {
    pub(super) service: TestService,
    pub(super) consensus: Arc<Consensus>,
    /// Those who ask for the consensus wait until then.
    pub(super) consensus_at: Instant,
    pub(super) client_key: Option<StaticSecret>,
    /// Whether the guard may count two connections of the client.
    pub(super) is_limited: bool,
    /// How long it takes to build a circuit as far as it does not depend on the target, and to extend it to that.
    pub(super) times: (Duration, Duration),
    /// The RSA identities of the relays between the guard and the target.
    pub(super) path: Vec<[u8; 20]>,
    /// So many of the first circuits get no new streams.
    superseded: usize,
    build: Box<Build>,
    react: Box<React>,

    // What has happened
    asked: HashMap<Ask, usize>,
    /// How many circuits the client has begun.
    circuits: usize,
    /// How many builds the client waits for.
    building: usize,
    /// The targets for which it has asked its builder.
    pub(super) targets: Vec<SocketAddrV4>,
    /// Those that neither side has ended.
    open: HashSet<u32>,
    /// What the client has said in its introductions.
    pub(super) introduced: Vec<Vec<u8>>,
    /// The bodies of the BEGIN messages.
    pub(super) begins: Vec<Vec<u8>>,
}

enum Command {
    Send { circuit: u32, stream: u16, command: u8, data: Vec<u8> },
    DestroyCircuits,
}

impl Network {
    /// Returns a network in which nothing takes any time. The service has that many introduction points.
    pub(super) async fn new(intro_points: u8) -> Arc<Network> {
        let (link, from, to) = FakeRelay::new().link().await;
        let (commands, received) = mpsc::unbounded_channel();
        let onion_key = StaticSecret::random();
        let ntor_key = PublicKey::from(&onion_key).to_bytes();
        let hs_dirs = (1..=12).map(|number| {
            let mut relay = hs_dir(number, "HSDir");
            Arc::make_mut(relay.microdesc.as_mut().unwrap()).ntor_key = ntor_key;
            relay
        });
        let state = State {
            service: TestService::new((1..=intro_points).map(|number| RelayInfo { ntor_key, ..intro_relay(number) })),
            consensus: Arc::new(consensus(hs_dirs.collect())),
            consensus_at: Instant::now(),
            client_key: None,
            is_limited: false,
            times: (Duration::ZERO, Duration::ZERO),
            path: Vec::new(),
            superseded: 0,
            build: Box::new(|_| (Duration::ZERO, Ok(()))),
            react: Box::new(|_, _| USUAL),
            asked: HashMap::new(),
            circuits: 0,
            building: 0,
            targets: Vec::new(),
            open: HashSet::new(),
            introduced: Vec::new(),
            begins: Vec::new(),
        };
        let network = Arc::new(Network { onion_key, link: link.into(), commands, state: Mutex::new(state) });
        let relays = Relays::new(from, to);
        let server = Server {
            network: network.clone(),
            relays,
            targets: HashMap::new(),
            waiting: HashMap::new(),
            keys: HashMap::new(),
            later: HashMap::new(),
        };
        tokio::spawn(server.run(received));
        network
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Has builds take more time, or fail.
    pub(super) fn builds(&self, build: impl FnMut(Option<&RelayInfo>) -> (Duration, Result<()>) + Send + 'static) {
        self.state().build = Box::new(build);
    }

    /// Says what happens when the client asks for something.
    pub(super) fn react(&self, react: impl FnMut(Ask, usize) -> Reaction + Send + 'static) {
        self.state().react = Box::new(react);
    }

    /// Returns how often the client has asked for something.
    pub(super) fn asked(&self, ask: Ask) -> usize {
        self.state().asked.get(&ask).copied().unwrap_or_default()
    }

    /// Returns how many introductions the client has asked for, and how many HSDirs it has asked.
    pub(super) fn visits(&self) -> (usize, usize) {
        (self.asked(Ask::Introduction), self.asked(Ask::Descriptor))
    }

    /// Returns how many circuits the client has begun.
    pub(super) fn circuits(&self) -> usize {
        self.state().circuits
    }

    /// Returns how many builds the client waits for.
    pub(super) fn building(&self) -> usize {
        self.state().building
    }

    /// Has the client put no new streams on the circuits that there are.
    pub(super) fn supersede(&self) {
        let state = &mut *self.state();
        state.superseded = state.circuits;
    }

    /// Returns how many circuits are open once there is nothing more to do at the moment.
    pub(super) async fn open(&self) -> usize {
        settle().await;
        self.state().open.len()
    }

    /// Has the guard end all circuits.
    pub(super) async fn destroy_circuits(&self) {
        let _ = self.commands.send(Command::DestroyCircuits);
        settle().await;
    }

    /// Returns another introduction point.
    pub(super) fn intro_point(&self, number: u8) -> TestIntroPoint {
        let ntor_key = PublicKey::from(&self.onion_key).to_bytes();
        TestIntroPoint::new(RelayInfo { ntor_key, ..intro_relay(number) })
    }

    /// Returns what clients learn about the rendezvous point.
    pub(super) fn rendezvous_point(&self) -> RelayInfo {
        RelayInfo {
            rsa_id: [9; 20],
            ed25519_id: Some([99; 32]),
            ntor_key: PublicKey::from(&self.onion_key).to_bytes(),
            addr: "198.51.100.9:9001".parse().unwrap(),
            ipv6: Some("[2001:db8::9]:9009".parse().unwrap()),
        }
    }
}

/// A build that the client waits for.
struct Building(Arc<Network>);

impl Drop for Building {
    fn drop(&mut self) {
        self.0.state().building -= 1;
    }
}

impl Builder for Arc<Network> {
    async fn build(&self, begun: Option<Built>, target: Option<&RelayInfo>) -> Result<Built> {
        let _building = Building(self.clone());
        let (time, result, number) = {
            let state = &mut *self.state();
            state.building += 1;
            let (more, result) = (state.build)(target);
            let first = if begun.is_none() { state.times.0 } else { Duration::ZERO };
            let last = if target.is_some() { state.times.1 } else { Duration::ZERO };
            state.circuits += usize::from(begun.is_none());
            state.targets.extend(target.map(|target| target.addr));
            (first + last + more, result, state.circuits)
        };
        if !time.is_zero() {
            sleep(time).await;
        }
        result?;
        let mut built = match begun {
            Some(built) => {
                let is_on_path = target.is_some_and(|target| built.path.contains(&target.rsa_id));
                assert!(!is_on_path, "a circuit is extended to a relay that is on it");
                built
            }
            None => {
                let mut circuit = Setup::create_fast(self.link.clone(), CREATE_TIMEOUT).await?;
                let network = self.clone();
                circuit.set_superseded(move || number <= network.state().superseded);
                Built { circuit, last_hop: self.rendezvous_point(), path: self.state().path.clone() }
            }
        };
        if let Some(target) = target {
            built.circuit.extend(target, true).await?;
            built.last_hop = target.clone();
        }
        Ok(built)
    }

    async fn consensus(&self) -> Arc<Consensus> {
        let at = self.state().consensus_at;
        if at > Instant::now() {
            sleep_until(at).await;
        }
        self.state().consensus.clone()
    }

    fn may_be_second_link(&self) -> bool {
        self.state().is_limited
    }

    fn client_key(&self, service: &[u8; 32]) -> Option<StaticSecret> {
        let state = self.state();
        assert_eq!(super::super::decode_address(&state.service.address()).unwrap(), *service);
        state.client_key.clone()
    }
}

/// All relays, and the service.
struct Server {
    network: Arc<Network>,
    relays: Relays,
    /// Where circuits end that were extended.
    targets: HashMap<u32, SocketAddrV4>,
    /// The circuits on which clients wait for the service, by their cookies.
    waiting: HashMap<Vec<u8>, u32>,
    /// What the service and the client have on a circuit after RENDEZVOUS2.
    keys: HashMap<u32, ServiceKeys>,
    /// The messages that are still to come on a circuit.
    later: HashMap<u32, JoinSet<()>>,
}

impl Server {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        loop {
            tokio::select! {
                biased;
                event = self.relays.next() => match event {
                    Event::Create(create) => {
                        self.network.state().open.insert(create.circuit());
                        self.relays.created(&create, &self.network.onion_key);
                    }
                    Event::Message(message) => self.receive(message),
                    Event::Destroy(circuit) => self.ended(circuit),
                    Event::Closed => return,
                },
                Some(command) = commands.recv() => match command {
                    Command::Send { circuit, stream, command, data } => self.send(circuit, stream, command, &data),
                    Command::DestroyCircuits => {
                        let open: Vec<_> = self.network.state().open.iter().copied().collect();
                        open.into_iter().for_each(|circuit| self.destroy(circuit));
                    }
                },
            }
        }
    }

    fn receive(&mut self, message: Message) {
        let network = self.network.clone();
        let (circuit, stream) = (message.circuit, message.stream);
        if !network.state().open.contains(&circuit) {
            return; // It was sent before the client heard of the end
        }
        self.relays.circuit = circuit;
        assert_eq!(message.hop + 1, self.relays.hops(), "a message is for a relay before the last one");
        match message.command {
            relay::EXTEND2 => {
                let [_, 0, 6, a, b, c, d, high, low, ..] = message.data[..] else { panic!("the first is not IPv4") };
                let port = u16::from_be_bytes([high, low]);
                self.targets.insert(circuit, SocketAddrV4::new([a, b, c, d].into(), port));
                self.relays.extended(&message, &network.onion_key);
            }
            relay::BEGIN_DIR => self.send(circuit, stream, relay::CONNECTED, b""),
            relay::DATA if self.targets.contains_key(&circuit) => {
                let usual = {
                    let State { service, consensus, .. } = &*network.state();
                    let key = BASE64_NOPAD.encode(&service.service(consensus).blinded_key);
                    match message.data.starts_with(format!("GET /tor/hs/3/{key} HTTP/1.0\r\n").as_bytes()) {
                        true => serve(&service.descriptor(consensus)),
                        false => not_found(),
                    }
                };
                self.react(Ask::Descriptor, circuit, stream, usual);
            }
            relay::ESTABLISH_RENDEZVOUS => {
                assert_eq!(message.data.len(), 20);
                self.waiting.insert(message.data, circuit);
                self.react(Ask::Rendezvous, circuit, 0, vec![now(relay::RENDEZVOUS_ESTABLISHED, b"")]);
            }
            relay::INTRODUCE1 => {
                let introduced = {
                    let state = &mut *network.state();
                    let point = state.service.intro_points.iter().find(|point| point.auth_key == message.data[23..55]);
                    assert_eq!(point.unwrap().relay.addr, self.targets[&circuit], "the key is that of another relay");
                    let introduced = state.service.introduce(&state.consensus, &message.data);
                    state.introduced.push(introduced.text.clone());
                    introduced
                };
                let was_told = self.react(Ask::Introduction, circuit, 0, vec![now(relay::INTRODUCE_ACK, &[0; 3])]);
                // The service drops an introduction that repeats a cookie, as a replay.
                if let Some(waiting) = self.waiting.remove(&introduced.text[..20])
                    && was_told
                {
                    self.keys.insert(waiting, introduced.keys);
                    self.react(Ask::Visit, waiting, 0, vec![now(relay::RENDEZVOUS2, &introduced.answer)]);
                }
            }
            relay::BEGIN => {
                network.state().begins.push(message.data);
                self.react(Ask::Stream, circuit, stream, vec![now(relay::CONNECTED, b"")]);
            }
            relay::DATA => _ = self.react(Ask::Data, circuit, stream, vec![now(relay::DATA, &message.data)]),
            relay::SENDME | relay::END => {}
            command => panic!("the client has sent relay command {command}"),
        }
    }

    /// Does what the test says, which can be the usual. Reports whether it was that.
    fn react(&mut self, ask: Ask, circuit: u32, stream: u16, usual: Messages) -> bool {
        let reaction = {
            let State { react, asked, .. } = &mut *self.network.state();
            let count = asked.entry(ask).or_default();
            *count += 1;
            react(ask, *count)
        };
        let (messages, is_usual) = match reaction {
            Reaction::After(mut messages) => {
                messages.extend(usual);
                (messages, true)
            }
            Reaction::Only(messages) => (messages, false),
            Reaction::Destroy => {
                self.destroy(circuit);
                return false;
            }
        };
        let mut messages = messages.into_iter().peekable();
        while let Some((_, command, data)) = messages.next_if(|(time, ..)| time.is_zero()) {
            self.send(circuit, stream, command, &data);
        }
        if messages.peek().is_some() {
            let commands = self.network.commands.clone();
            self.later.entry(circuit).or_default().spawn(async move {
                for (time, command, data) in messages {
                    sleep(time).await;
                    let _ = commands.send(Command::Send { circuit, stream, command, data });
                }
            });
        }
        is_usual
    }

    /// Sends a message from the last hop of a circuit, if that is still open.
    fn send(&mut self, circuit: u32, stream: u16, command: u8, data: &[u8]) {
        if !self.network.state().open.contains(&circuit) {
            return;
        }
        self.relays.circuit = circuit;
        self.relays.answer(command, stream, data);
        if command == relay::RENDEZVOUS2
            && let Some(keys) = self.keys.remove(&circuit)
        {
            self.relays.add_service(&keys);
        }
    }

    fn destroy(&mut self, circuit: u32) {
        self.ended(circuit);
        self.relays.circuit = circuit;
        self.relays.destroy(1);
    }

    fn ended(&mut self, circuit: u32) {
        self.network.state().open.remove(&circuit);
        self.later.remove(&circuit);
    }
}
