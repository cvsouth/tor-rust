//! A Tor network, for tests of the client. The test plays all of its relays, and says what they do.

use std::collections::{BTreeMap, HashMap};
use std::net::{SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{fs, io};

use data_encoding::BASE64_NOPAD;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};
use tokio::io::{DuplexStream, copy_bidirectional};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, sleep_until};
use x25519_dalek::{PublicKey, StaticSecret};

use super::builder::Builder;
use super::refresh::testing::{hourly, routes};
use crate::bridge;
use crate::cell::{self, Cell};
use crate::circuit::testing::{Event, Message, Relays};
use crate::circuit::{MAX_DATA_LEN, relay};
use crate::descriptor::testing::TestDescriptor;
use crate::directory::testing::{
    Answer, KEY_CERTS, consensus, consensus_document, key_certs, microdesc_document, ok, relay as listed, spare_guards,
};
use crate::directory::{Consensus, Relay};
use crate::internal::BoxFuture;
use crate::internal::rsa_key::testing::private_key;
use crate::link::testing::{FakeRelay, Line, settle};

/// The relays that clients connect to also play the parts of the others that they extend their
/// circuits to. They do what [`Network::script`] says, and note all that clients do.
pub(super) struct Network {
    /// In the same order as the flags that [`Network::new`] was given.
    pub(super) relays: Vec<Relay>,
    /// How many of these are in the consensus.
    pub(super) listed: usize,
    /// Those that clients connect to, by their place.
    entries: HashMap<usize, FakeRelay>,
    /// Further addresses of these.
    pub(super) addresses: Mutex<HashMap<SocketAddr, usize>>,
    /// Where clients tried to connect to, although they may not.
    pub(super) strays: Mutex<Vec<SocketAddr>>,
    pub(super) onion_keys: Mutex<Vec<StaticSecret>>,
    /// How long bytes take.
    pub(super) line: Mutex<Line>,
    /// How often the relays send padding, if at all.
    pub(super) pad_every: Mutex<Option<Duration>>,
    /// Answers directory requests. It gets the place of the relay, and the path of the document.
    pub(super) directory: Mutex<Box<Directory>>,
    /// The consensus that the relays have.
    pub(super) published: Mutex<Vec<u8>>,
    /// Changes the descriptors of bridges.
    pub(super) describe: Mutex<Box<Describe>>,
    links: AtomicUsize,
    /// Closes the links that there are.
    restart: Notify,
    /// How many cells with padding clients have sent.
    pub(super) padding: Arc<AtomicUsize>,
    script: Mutex<Box<Script>>,
    acts: Mutex<Vec<Act>>,
}

type Directory = dyn FnMut(&Network, usize, &str) -> Answer + Send;
type Describe = dyn Fn(usize, &mut TestDescriptor) + Send;
type Script = dyn FnMut(&Act) -> Reaction + Send;

/// Something that a client has done.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Act {
    pub(super) at: Instant,
    /// Which link of the network it was on. The first one is 0.
    pub(super) link: usize,
    pub(super) circuit: u32,
    /// The places of the relays that are on the circuit so far, or only that of the first one.
    pub(super) path: Vec<usize>,
    pub(super) what: What,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum What {
    /// It connects to this address.
    Connect(SocketAddr),
    /// It has sent CREATE_FAST or CREATE2.
    Create(u8),
    /// It wants the last relay to extend the circuit to the one at this place. This is what it says about
    /// that.
    Extend(usize, Vec<u8>),
    /// It has asked the directory server of the last relay for something.
    Request(String),
    /// It has sent another message with this command.
    Message(u8, Vec<u8>),
    Destroy,
    /// It has closed the link.
    Close,
}

/// What the network does then.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Reaction {
    /// What a relay is meant to do.
    Answer,
    /// The same after some time.
    After(Duration),
    Ignore,
    /// The first relay refuses the connection, or ends the circuit.
    Refuse,
    /// The first relay ends the circuit because the next one did.
    RefusedByNext,
    /// The first relay cuts the circuit because the next one ended it.
    TruncatedByNext,
    /// The first relay closes the connection.
    HangUp,
    /// The first relay reads nothing more, and only sends padding from now on.
    Deaf,
    /// The first relay neither reads nor sends anything more.
    Silent,
}

impl Act {
    /// The relay that the client is connected to.
    pub(super) fn entry(&self) -> usize {
        self.path[0]
    }

    /// Whether it is a circuit of the client, and not a test of the link.
    pub(super) fn is_create(&self) -> bool {
        self.what == What::Create(cell::CREATE2)
    }

    /// The path that the circuit is to have, if it is to be extended.
    pub(super) fn extends_along(&self) -> Option<Vec<usize>> {
        self.extends_to().map(|(to, _)| [&self.path[..], &[to]].concat())
    }

    /// The relay that the circuit is to be extended to, and which hop that is.
    pub(super) fn extends_to(&self) -> Option<(usize, usize)> {
        match self.what {
            What::Extend(to, _) => Some((to, self.path.len() + 1)),
            _ => None,
        }
    }
}

/// What a relay is still going to do on a link.
enum Later {
    Answer(Event),
    Send { circuit: u32, stream: u16, command: u8, data: Vec<u8> },
}

/// What the last relay of a circuit does with a stream.
enum Stream {
    Echo,
    /// It is to answer the request. This is the part of it that has arrived.
    Directory(String),
}

/// The path of the document in which a bridge describes itself.
pub(super) const DESCRIPTOR: &str = "/tor/server/authority.z";

impl Network {
    /// Returns a network of relays with these flags. Clients can connect to those that are guards.
    pub(super) fn new(flags: &[&str]) -> Network {
        let mut relays: Vec<_> = flags.iter().enumerate().map(|(i, flags)| listed(i as u16 + 1, flags)).collect();
        let onion_keys: Vec<_> = relays.iter().map(|_| StaticSecret::random()).collect();
        let mut entries = HashMap::new();
        for (i, relay) in relays.iter_mut().enumerate() {
            let microdesc = Arc::make_mut(relay.microdesc.as_mut().unwrap());
            microdesc.ntor_key = PublicKey::from(&onion_keys[i]).to_bytes();
            if relay.flags.guard {
                let entry = FakeRelay::new();
                microdesc.ed25519_id = Some(entry.identity);
                entries.insert(i, entry);
            }
        }
        Network {
            listed: relays.len(),
            relays,
            entries,
            addresses: Mutex::default(),
            strays: Mutex::default(),
            onion_keys: Mutex::new(onion_keys),
            line: Mutex::default(),
            pad_every: Mutex::default(),
            directory: Mutex::new(Box::new(|network, place, path| ok(&network.document(place, path)))),
            published: Mutex::default(),
            describe: Mutex::new(Box::new(|_, _| {})),
            links: AtomicUsize::new(0),
            restart: Notify::new(),
            padding: Arc::default(),
            script: Mutex::new(Box::new(|_| Reaction::Answer)),
            acts: Mutex::default(),
        }
    }

    /// Returns a network in which clients can only connect to that many bridges. These come after the
    /// relays in the consensus.
    pub(super) fn with_bridges(flags: &[&str], bridges: usize) -> Network {
        let mut network = Network::new(flags);
        network.entries.clear();
        for i in 0..bridges {
            let entry = FakeRelay::new().with_rsa_identity(i);
            let onion_key = StaticSecret::random();
            let mut relay = listed((flags.len() + i) as u16 + 1, "");
            relay.rsa_id = entry.rsa_id.unwrap();
            relay.ipv4 = SocketAddrV4::new([192, 0, 2, 71 + i as u8].into(), 443);
            let microdesc = Arc::make_mut(relay.microdesc.as_mut().unwrap());
            (microdesc.ed25519_id, microdesc.ntor_key) = (Some(entry.identity), PublicKey::from(&onion_key).to_bytes());
            network.entries.insert(network.relays.len(), entry);
            network.relays.push(relay);
            network.onion_keys.lock().unwrap().push(onion_key);
        }
        network
    }

    /// Returns the bridge lines.
    pub(super) fn lines(&self) -> Vec<bridge::Line> {
        let line = |relay: &Relay| bridge::Line {
            transport: None,
            addr: relay.ipv4.into(),
            rsa_id: Some(relay.rsa_id),
            args: Vec::new(),
        };
        self.relays[self.listed..].iter().map(line).collect()
    }

    /// Returns a consensus with the relays that is fresh for an hour from then on, and valid for three.
    pub(super) fn consensus_from(&self, valid_after: Timestamp) -> Consensus {
        let mut consensus = hourly(valid_after);
        consensus.relays = self.relays[..self.listed].to_vec();
        spare_guards(&mut consensus);
        consensus
    }

    /// Returns the same as a client has it that has read it from its document, and has all microdescriptors.
    pub(super) fn known_consensus_from(&self, valid_after: Timestamp) -> Consensus {
        let document = consensus_document(&self.consensus_from(valid_after));
        let mut consensus = Consensus::verify(document, &key_certs()).unwrap();
        for (relay, known) in consensus.relays.iter_mut().zip(&self.relays) {
            relay.microdesc = known.microdesc.clone();
        }
        consensus
    }

    /// Has the relays serve a consensus from now on.
    pub(super) fn publish(&self, consensus: &Consensus) {
        *self.published.lock().unwrap() = consensus_document(consensus);
    }

    /// Returns the document that a relay should have at a path.
    pub(super) fn document(&self, place: usize, path: &str) -> Vec<u8> {
        match path {
            DESCRIPTOR => self.descriptor(place).into(),
            "/tor/status-vote/current/consensus-microdesc" => self.published.lock().unwrap().clone(),
            "/tor/keys/all" => KEY_CERTS.into(),
            _ => {
                let digests = path.strip_prefix("/tor/micro/d/").expect("a path that relays know");
                let microdescs = self.relays.iter().map(|relay| microdesc_document(relay.microdesc.as_ref().unwrap()));
                let is_wanted = |text: &String| {
                    digests.split('-').any(|digest| digest == BASE64_NOPAD.encode(&Sha256::digest(text)))
                };
                microdescs.filter(is_wanted).collect::<String>().into()
            }
        }
    }

    /// Returns what a bridge says about itself. Its address there is not the one that clients have.
    fn descriptor(&self, place: usize) -> String {
        let mut descriptor = TestDescriptor {
            rsa: private_key(place - self.listed),
            ntor_key: PublicKey::from(&self.onion_keys.lock().unwrap()[place]).to_bytes(),
            router: "router bridge 10.99.0.1 9001 0 0\n".into(),
            ..TestDescriptor::of(self.entries[&place].identity_key.clone())
        };
        (self.describe.lock().unwrap())(place, &mut descriptor);
        descriptor.text()
    }

    /// Has the relays do what the function returns for each act from now on. Otherwise they do what
    /// they are meant to.
    pub(super) fn script(&self, script: impl FnMut(&Act) -> Reaction + Send + 'static) {
        *self.script.lock().unwrap() = Box::new(script);
    }

    /// Returns what clients have done since the last call.
    pub(super) fn take(&self) -> Vec<Act> {
        std::mem::take(&mut self.acts.lock().unwrap())
    }

    /// Returns the paths of the circuits that clients have extended, or tried to, since the last call of this
    /// function or [`Network::take`].
    pub(super) fn take_paths(&self) -> Vec<Vec<usize>> {
        let mut paths = BTreeMap::new();
        for act in self.take() {
            if let Some(path) = act.extends_along() {
                paths.insert((act.link, act.circuit), path); // Replaces a shorter one
            }
        }
        paths.into_values().collect()
    }

    /// Returns how many of the things that clients have done since [`Network::take`] are of a kind.
    pub(super) fn count(&self, is: impl Fn(&Act) -> bool) -> usize {
        self.acts.lock().unwrap().iter().filter(|act| is(act)).count()
    }

    /// Closes all links, as when their relays start again.
    pub(super) async fn restart(&self) {
        self.restart.notify_waiters();
        settle().await;
    }

    /// Returns how many connections there were so far.
    pub(super) fn connections(&self) -> usize {
        self.links.load(Ordering::Relaxed)
    }

    /// Returns a consensus with the relays that is valid now. Clients use guards as nothing else, so if one
    /// changes its guard, that is noticed.
    pub(super) fn consensus(&self) -> Consensus {
        let mut consensus = consensus(self.relays[..self.listed].to_vec());
        spare_guards(&mut consensus);
        consensus
    }

    /// Returns a client that uses this network. `dir` is where it keeps its files.
    pub(super) fn client(self: &Arc<Self>, dir: Option<&Path>) -> Arc<Builder> {
        let mut builder = Builder::new(dir.map(Path::to_path_buf), routes(|| true));
        self.serve(&mut builder);
        builder.set_consensus(self.consensus());
        Arc::new(builder)
    }

    /// Has the client connect to this network.
    pub(super) fn serve(self: &Arc<Self>, builder: &mut Builder) {
        let network = self.clone();
        let links = std::mem::take(&mut builder.links);
        builder.links = links.with_dial(move |addr| network.clone().connect(addr));
    }

    /// Notes what a client has done, and returns what the script says about it.
    fn react(&self, link: usize, circuit: u32, path: &[usize], what: What) -> Reaction {
        let act = Act { at: Instant::now(), link, circuit, path: path.to_vec(), what };
        self.acts.lock().unwrap().push(act.clone());
        (self.script.lock().unwrap())(&act)
    }

    /// Returns the relay that clients can connect to at an address.
    fn entry(&self, addr: SocketAddr) -> Option<usize> {
        let has_addr = |relay: &Relay| addr == relay.ipv4.into() || relay.ipv6.is_some_and(|ipv6| addr == ipv6.into());
        let known =
            self.relays.iter().position(has_addr).or_else(|| self.addresses.lock().unwrap().get(&addr).copied());
        known.filter(|place| self.entries.contains_key(place))
    }

    /// Has those relays that clients can connect to also listen at ports of this computer, and returns these,
    /// by the places of the relays. The connections take real time.
    pub(super) async fn listen(self: &Arc<Self>) -> Vec<u16> {
        let mut places: Vec<_> = self.entries.keys().copied().collect();
        places.sort_unstable();
        let mut ports = Vec::new();
        for place in places {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            ports.push(listener.local_addr().unwrap().port());
            let (network, addr) = (self.clone(), self.relays[place].ipv4.into());
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let relay = network.clone().connect(addr);
                    tokio::spawn(async move {
                        if let Ok(mut relay) = relay.await {
                            let _ = copy_bidirectional(&mut client, &mut relay).await;
                        }
                    });
                }
            });
        }
        ports
    }

    fn connect(self: Arc<Self>, addr: SocketAddr) -> BoxFuture<io::Result<DuplexStream>> {
        Box::pin(async move {
            let Some(entry) = self.entry(addr) else {
                self.strays.lock().unwrap().push(addr);
                panic!("the client may only connect to its guards or bridges");
            };
            let link = self.links.fetch_add(1, Ordering::Relaxed);
            let reaction = self.react(link, 0, &[entry], What::Connect(addr));
            let line = *self.line.lock().unwrap();
            sleep(2 * line.delay).await;
            match reaction {
                Reaction::Answer | Reaction::HangUp | Reaction::Silent => {}
                Reaction::After(time) => sleep(time).await,
                Reaction::Ignore => {
                    sleep(Duration::from_secs(10)).await;
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Reaction::Refuse => return Err(io::ErrorKind::ConnectionRefused.into()),
                other => panic!("{other:?} is no reaction to a connection"),
            }
            let (client, server) = line.connect();
            tokio::spawn(async move {
                match reaction {
                    Reaction::HangUp => return,
                    Reaction::Silent => std::future::pending().await,
                    _ => {}
                }
                // A client that expects another identity goes away.
                if let Ok((from, to, _)) = self.entries[&entry].accept(server).await {
                    let mut relays = Relays::new(from, to);
                    relays.padding = self.padding.clone();
                    ServerEnd::new(&self, relays, entry, link).run().await;
                }
            });
            Ok(client)
        })
    }
}

/// The end of a link that belongs to the network.
struct ServerEnd<'a> {
    network: &'a Network,
    relays: Relays,
    entry: usize,
    link: usize,
    /// The relays of each circuit.
    paths: HashMap<u32, Vec<usize>>,
    streams: HashMap<(u32, u16), Stream>,
    /// In the order in which it was asked for.
    later: Vec<(Instant, Later)>,
}

impl ServerEnd<'_> {
    fn new(network: &Network, relays: Relays, entry: usize, link: usize) -> ServerEnd<'_> {
        let (paths, streams) = (HashMap::new(), HashMap::new());
        ServerEnd { network, relays, entry, link, paths, streams, later: Vec::new() }
    }

    async fn run(mut self) {
        let mut pad_at = Instant::now();
        let mut deaf = false;
        loop {
            let pad_every = *self.network.pad_every.lock().unwrap();
            let next = self.later.iter().map(|(at, _)| *at).min();
            let event = tokio::select! {
                biased;
                () = until(next), if !deaf => {
                    let due = self.later.iter().position(|(at, _)| Some(*at) == next).unwrap();
                    match self.later.remove(due).1 {
                        Later::Answer(event) => self.answer(event),
                        Later::Send { circuit, stream, command, data } => self.send(circuit, stream, command, &data),
                    }
                    continue;
                }
                () = until(pad_every.map(|time| pad_at + time)) => {
                    pad_at = Instant::now();
                    self.relays.write(&Cell::new(0, cell::PADDING));
                    continue;
                }
                event = self.relays.next(), if !deaf => event,
                () = self.network.restart.notified() => return self.relays.close(),
            };
            let (circuit, what) = match &event {
                Event::Create(create) => {
                    self.paths.insert(create.circuit(), vec![self.entry]);
                    (create.circuit(), What::Create(create.command()))
                }
                Event::Message(message) if message.command == relay::EXTEND2 => {
                    assert_eq!((message.hop + 1, message.early), (self.paths[&message.circuit].len(), true));
                    (message.circuit, What::Extend(self.target(message), message.data.clone()))
                }
                Event::Message(message) => match self.streams.get_mut(&(message.circuit, message.stream)) {
                    Some(Stream::Directory(request)) if message.command == relay::DATA => {
                        request.push_str(str::from_utf8(&message.data).unwrap());
                        if !request.ends_with("\r\n\r\n") {
                            continue;
                        }
                        (message.circuit, What::Request(request.clone()))
                    }
                    _ => (message.circuit, What::Message(message.command, message.data.clone())),
                },
                Event::Destroy(circuit) => (*circuit, What::Destroy),
                Event::Closed => (0, What::Close),
            };
            let closed = what == What::Close;
            let path = self.paths.get(&circuit).cloned().unwrap_or_else(|| vec![self.entry]);
            match self.network.react(self.link, circuit, &path, what) {
                _ if closed => return,
                Reaction::Answer => self.answer(event),
                Reaction::After(time) => self.later.push((Instant::now() + time, Later::Answer(event))),
                Reaction::Ignore => {}
                Reaction::Refuse => self.destroy(circuit, 6), // CONNECTFAILED
                Reaction::RefusedByNext => self.destroy(circuit, 11), // CHANNEL_CLOSED
                Reaction::TruncatedByNext => {
                    self.relays.circuit = circuit;
                    self.relays.send(path.len() - 1, relay::TRUNCATED, 0, &[6]);
                }
                Reaction::HangUp => return self.relays.close(),
                Reaction::Deaf => deaf = true,
                Reaction::Silent => std::future::pending().await,
            }
        }
    }

    /// Returns the place of the relay that the circuit is to be extended to.
    fn target(&self, extend: &Message) -> usize {
        assert_eq!((&extend.data[1..3], &extend.data[9..11]), (&[0, 6][..], &[2, 20][..]));
        let is_target = |relay: &Relay| relay.rsa_id == extend.data[11..31];
        self.network.relays.iter().position(is_target).expect("the relay is in the network")
    }

    fn answer(&mut self, event: Event) {
        match event {
            Event::Create(create) => {
                let onion_key = self.network.onion_keys.lock().unwrap()[self.entry].clone();
                let is_known = create.payload()[24..56] == PublicKey::from(&onion_key).to_bytes();
                if create.command() == cell::CREATE2 && !is_known {
                    // As with C Tor, the client gets an answer that it cannot verify.
                    let mut created = Cell::new(create.circuit(), cell::CREATED2);
                    created.payload_mut()[..66].copy_from_slice(&[&[0, 64][..], &rand::random::<[u8; 64]>()].concat());
                    return self.relays.write(&created);
                }
                self.relays.created(&create, &onion_key);
            }
            Event::Message(message) if message.command == relay::EXTEND2 => {
                let target = self.target(&message);
                self.relays.extended(&message, &self.network.onion_keys.lock().unwrap()[target]);
                self.paths.get_mut(&message.circuit).unwrap().push(target);
            }
            Event::Message(message) => self.answer_message(&message),
            Event::Destroy(circuit) => _ = self.paths.remove(&circuit),
            Event::Closed => {}
        }
    }

    fn answer_message(&mut self, message: &Message) {
        let (circuit, id) = (message.circuit, message.stream);
        match message.command {
            relay::BEGIN | relay::BEGIN_DIR => {
                let is_echo = message.command == relay::BEGIN;
                let stream = if is_echo { Stream::Echo } else { Stream::Directory(String::new()) };
                self.streams.insert((circuit, id), stream);
                self.send(circuit, id, relay::CONNECTED, b"");
            }
            relay::DATA => match self.streams.get_mut(&(circuit, id)) {
                Some(Stream::Echo) => self.send(circuit, id, relay::DATA, &message.data),
                Some(Stream::Directory(request)) => {
                    let request = std::mem::take(request);
                    self.answer_request(circuit, id, &request);
                }
                None => {}
            },
            relay::ESTABLISH_RENDEZVOUS => self.send(circuit, 0, relay::RENDEZVOUS_ESTABLISHED, b""),
            _ => {}
        }
    }

    fn answer_request(&mut self, circuit: u32, stream: u16, request: &str) {
        let place = *self.paths[&circuit].last().unwrap();
        let path = request.split(' ').nth(1).unwrap();
        let mut at = Instant::now();
        for (delay, piece) in (self.network.directory.lock().unwrap())(self.network, place, path) {
            at += delay;
            let cells = piece.chunks(MAX_DATA_LEN);
            self.later.extend(
                cells.map(|data| (at, Later::Send { circuit, stream, command: relay::DATA, data: data.to_vec() })),
            );
        }
        self.later.push((at, Later::Send { circuit, stream, command: relay::END, data: vec![6] }));
    }

    /// Sends a message from the last relay of a circuit, if that is still there.
    fn send(&mut self, circuit: u32, stream: u16, command: u8, data: &[u8]) {
        if self.paths.contains_key(&circuit) {
            self.relays.circuit = circuit;
            self.relays.answer(command, stream, data);
        }
    }

    fn destroy(&mut self, circuit: u32, reason: u8) {
        self.relays.circuit = circuit;
        self.relays.destroy(reason);
    }
}

async fn until(time: Option<Instant>) {
    match time {
        Some(time) => sleep_until(time).await,
        None => std::future::pending().await,
    }
}

/// Returns a private directory with these files.
pub(super) fn dir_with(files: &[(&str, &str)]) -> TempDir {
    let dir = tempdir().unwrap();
    set_mode(dir.path(), 0o700);
    for (name, text) in files {
        fs::write(dir.path().join(name), text).unwrap();
    }
    dir
}

pub(super) fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(not(unix))]
    let _ = (path, mode);
}
