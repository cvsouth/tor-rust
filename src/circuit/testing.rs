//! The relays of circuits, for tests. One party has the keys of all of them.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

use super::crypto::Layer;
use super::crypto::testing::RelayLayer;
use super::*;
use crate::descriptor::RelayInfo;
use crate::link::testing::{FakeRelay, RelayReader, RelayWriter, send_cell};
use crate::ntor;

pub(crate) struct Relays {
    from: RelayReader,
    /// Cells for the client, and `None` to close the link. Nobody waits until they are sent, as
    /// a relay goes on reading while it writes.
    to: mpsc::UnboundedSender<Option<Cell>>,
    onion_key: StaticSecret,
    /// The layers of each circuit, that of the guard first.
    circuits: HashMap<u32, Vec<RelayLayer>>,
    /// The circuit that was created last.
    pub(crate) circuit: u32,
    /// What the client has sent already.
    early: VecDeque<Event>,
    /// The number of cells with padding that have arrived.
    pub(crate) padding: Arc<AtomicUsize>,
}

/// Something that the client has sent.
#[derive(Debug, PartialEq)]
pub(crate) enum Event {
    /// A cell with CREATE_FAST or CREATE2.
    Create(Cell),
    Message(Message),
    Destroy(u32),
    /// The link has ended.
    Closed,
}

#[derive(Debug, PartialEq)]
pub(crate) struct Message {
    pub(crate) circuit: u32,
    /// The hop that it is for.
    pub(crate) hop: usize,
    /// Whether it came in a RELAY_EARLY cell.
    pub(crate) early: bool,
    pub(crate) command: u8,
    pub(crate) stream: u16,
    pub(crate) data: Vec<u8>,
    /// The digest that a SENDME for it needs.
    pub(crate) digest: [u8; 20],
}

impl Event {
    /// Returns the message that this is.
    pub(crate) fn message(self) -> Message {
        match self {
            Event::Message(message) => message,
            other => panic!("got {other:?}, want a message"),
        }
    }
}

/// Returns a circuit with that many hops, and its relays.
pub(crate) async fn build(hops: usize) -> (Setup, Relays) {
    let (link, from, to) = FakeRelay::new().link().await;
    let mut relays = Relays::new(from, to);
    let setup = relays.add_circuit(&link.into(), hops).await;
    (setup, relays)
}

/// Returns the same for a link that notices when nothing arrives any more.
pub(crate) async fn build_watched(hops: usize) -> (Setup, Relays) {
    let (link, from, to) = FakeRelay::new().watched_link().await;
    let mut relays = Relays::new(from, to);
    let setup = relays.add_circuit(&link.into(), hops).await;
    (setup, relays)
}

impl Setup {
    /// Returns a circuit with one hop that nobody knows of at the other end of the link, and its
    /// ID. Unlike a real one it takes no time.
    pub(crate) fn unanswered(share: &Share) -> (Setup, u32) {
        let channel = share.link().channel().clone();
        let (id, cells) = channel.register().unwrap();
        let number = id.get();
        let (forward, backward) = Layer::pair(&ntor::Keys::from_bytes(&[0; 72]));
        let setup = Setup {
            channel,
            cells,
            on_link: Some(OnLink { id, share: share.clone(), ended_by_relay: false }),
            forward: Forward::new(forward),
            backward: Backward::new(backward),
            last_addr: share.link().addr(),
            options: Options::default(),
        };
        (setup, number)
    }
}

impl Relays {
    pub(crate) fn new(from: RelayReader, mut writer: RelayWriter) -> Relays {
        let (to, mut cells) = mpsc::unbounded_channel::<Option<Cell>>();
        tokio::spawn(async move {
            while let Some(Some(cell)) = cells.recv().await {
                if send_cell(&mut writer, &cell).await.is_err() {
                    return;
                }
            }
            let _ = writer.shutdown().await;
        });
        let onion_key = StaticSecret::random();
        let (circuits, early, padding) = (HashMap::new(), VecDeque::new(), Arc::default());
        Relays { from, to, onion_key, circuits, circuit: 0, early, padding }
    }

    /// Returns what clients know about the relays. `n` tells them apart.
    pub(crate) fn info(&self, n: u8) -> RelayInfo {
        RelayInfo {
            rsa_id: [n; 20],
            ed25519_id: Some([n; 32]),
            ntor_key: PublicKey::from(&self.onion_key).to_bytes(),
            addr: format!("10.0.0.{n}:9001").parse().unwrap(),
            ipv6: None,
        }
    }

    /// Builds one more circuit on the link.
    pub(crate) async fn add_circuit(&mut self, share: &Share, hops: usize) -> Setup {
        let info: Vec<_> = (1..=hops as u8).map(|n| self.info(n)).collect();
        let client = async {
            let mut setup = Setup::create(share.clone(), &info[0], CREATE_TIMEOUT).await.unwrap();
            for relay in &info[1..] {
                setup.extend(relay, true).await.unwrap();
            }
            setup
        };
        let relays = async {
            self.create().await;
            for _ in 1..hops {
                self.extend().await;
            }
        };
        tokio::join!(client, relays).0
    }

    /// Creates a circuit that the client asks for.
    pub(crate) async fn create(&mut self) {
        let create = match self.next().await {
            Event::Create(create) => create,
            other => panic!("got {other:?}, want CREATE"),
        };
        assert_eq!(create.command(), cell::CREATE2);
        self.created(&create, &self.onion_key.clone());
    }

    /// Creates the circuit that the client has asked for with this cell.
    pub(crate) fn created(&mut self, create: &Cell, onion_key: &StaticSecret) {
        let (request, id) = (create.payload(), create.circuit());
        let (command, answer, keys) = if create.command() == cell::CREATE2 {
            assert_eq!(request[..4], [0, 2, 0, 84]);
            let (answer, keys) = ntor::testing::answer(onion_key, request[4..88].try_into().unwrap());
            (cell::CREATED2, [&[0, 64][..], &answer].concat(), keys)
        } else {
            let y = [9; 20];
            let output = setup::kdf_tor(&[&request[..20], &y].concat());
            (cell::CREATED_FAST, [&y[..], &output[..20]].concat(), ntor::Keys::from_bytes(&output[20..]))
        };
        let mut created = Cell::new(id, command);
        created.payload_mut()[..answer.len()].copy_from_slice(&answer);
        self.add(id, &keys);
        self.write(&created);
    }

    /// Notes the keys of a new circuit.
    pub(crate) fn add(&mut self, circuit: u32, keys: &ntor::Keys) {
        self.circuits.insert(circuit, vec![RelayLayer::new(keys)]);
        self.circuit = circuit;
    }

    /// Extends a circuit as the client asks for it.
    pub(crate) async fn extend(&mut self) {
        let extend = self.next().await.message();
        assert_eq!((extend.command, extend.hop, extend.early), (relay::EXTEND2, self.hops() - 1, true));
        self.extended(&extend, &self.onion_key.clone());
    }

    /// Extends a circuit as the client has asked for it with this message.
    pub(crate) fn extended(&mut self, extend: &Message, onion_key: &StaticSecret) {
        let handshake = extend.data[extend.data.len() - 84..].try_into().unwrap();
        let (answer, keys) = ntor::testing::answer(onion_key, handshake);
        self.circuit = extend.circuit;
        self.send(extend.hop, relay::EXTENDED2, 0, &[&[0, 64][..], &answer].concat());
        self.circuits.get_mut(&extend.circuit).unwrap().push(RelayLayer::new(&keys));
    }

    /// Returns the body of the right EXTENDED2, and the keys.
    pub(crate) fn answer_extend(&self, extend: &Message) -> (Vec<u8>, ntor::Keys) {
        let handshake = extend.data[extend.data.len() - 84..].try_into().unwrap();
        let (answer, keys) = ntor::testing::answer(&self.onion_key, handshake);
        ([&[0, 64][..], &answer].concat(), keys)
    }

    /// Adds an onion service behind the last relay.
    pub(crate) fn add_service(&mut self, keys: &ServiceKeys) {
        self.circuits.get_mut(&self.circuit).unwrap().push(RelayLayer::for_service(keys));
    }

    /// The number of hops of the newest circuit.
    pub(crate) fn hops(&self) -> usize {
        self.circuits[&self.circuit].len()
    }

    /// Returns the next thing that the client sends, other than padding.
    pub(crate) async fn next(&mut self) -> Event {
        if let Some(event) = self.early.pop_front() {
            return event;
        }
        loop {
            let Ok(mut cell) = self.from.cell().await else { return Event::Closed };
            let circuit = cell.circuit();
            match cell.command() {
                cell::PADDING => _ = self.padding.fetch_add(1, Ordering::Relaxed),
                cell::CREATE_FAST | cell::CREATE2 => return Event::Create(cell),
                cell::DESTROY => return Event::Destroy(circuit),
                command @ (cell::RELAY | cell::RELAY_EARLY) => {
                    let layers = self.circuits.get_mut(&circuit).expect("the circuit exists");
                    let mut layers = layers.iter_mut().enumerate();
                    let (hop, digest) = layers
                        .find_map(|(hop, layer)| Some((hop, layer.receive(&mut cell)?)))
                        .expect("a relay can read the cell");
                    let message = RelayCell::new(cell, hop, digest).unwrap();
                    return Event::Message(Message {
                        circuit,
                        hop,
                        early: command == cell::RELAY_EARLY,
                        command: message.command(),
                        stream: message.stream(),
                        data: message.data().to_vec(),
                        digest,
                    });
                }
                command => panic!("the client has sent a cell with command {command}"),
            }
        }
    }

    /// Returns all that the client has sent when it has nothing more to do.
    pub(crate) async fn drain(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            match timeout(Duration::from_millis(1), self.next()).await {
                Err(_) | Ok(Event::Closed) => return events,
                Ok(event) => events.push(event),
            }
        }
    }

    /// Checks that the client sends nothing now.
    pub(crate) async fn expect_nothing(&mut self) {
        let sent = self.drain().await;
        assert!(sent.is_empty(), "the client has sent {sent:?}");
    }

    /// Checks that the client has sent DESTROY for the newest circuit and nothing else.
    pub(crate) async fn expect_destroy(&mut self) {
        assert_eq!(self.drain().await, [Event::Destroy(self.circuit)]);
    }

    /// Returns a message from a hop of the newest circuit, and its digest.
    pub(crate) fn encrypt(&mut self, hop: usize, command: u8, stream: u16, data: &[u8]) -> (Cell, [u8; 20]) {
        let mut cell = Cell::new(self.circuit, cell::RELAY);
        relay::write(cell.payload_mut(), command, stream, data);
        self.encrypt_cell(hop, cell)
    }

    /// Returns DATA with that length in it, which can be too much.
    pub(crate) fn encrypt_with_length(&mut self, hop: usize, stream: u16, len: u16) -> Cell {
        let mut cell = Cell::new(self.circuit, cell::RELAY);
        relay::write(cell.payload_mut(), relay::DATA, stream, b"");
        cell.payload_mut()[9..11].copy_from_slice(&len.to_be_bytes());
        self.encrypt_cell(hop, cell).0
    }

    fn encrypt_cell(&mut self, hop: usize, mut cell: Cell) -> (Cell, [u8; 20]) {
        let layers = self.circuits.get_mut(&self.circuit).unwrap();
        let digest = layers[hop].seal(&mut cell);
        for layer in layers[..=hop].iter_mut().rev() {
            layer.encrypt(&mut cell);
        }
        (cell, digest)
    }

    /// Sends a message from a hop of the newest circuit. Returns its digest.
    pub(crate) fn send(&mut self, hop: usize, command: u8, stream: u16, data: &[u8]) -> [u8; 20] {
        let (cell, digest) = self.encrypt(hop, command, stream, data);
        self.write(&cell);
        digest
    }

    /// Sends a message from the last hop of the newest circuit. Returns its digest.
    pub(crate) fn answer(&mut self, command: u8, stream: u16, data: &[u8]) -> [u8; 20] {
        self.send(self.hops() - 1, command, stream, data)
    }

    /// Ends the newest circuit.
    pub(crate) fn destroy(&mut self, reason: u8) {
        let mut destroy = Cell::new(self.circuit, cell::DESTROY);
        destroy.payload_mut()[0] = reason;
        self.write(&destroy);
    }

    /// Sends a cell as it is.
    pub(crate) fn write(&mut self, cell: &Cell) {
        let _ = self.to.send(Some(cell.clone()));
    }

    /// Closes the link.
    pub(crate) fn close(&mut self) {
        let _ = self.to.send(None);
    }
}

/// Returns the body of a SENDME for the cell with that digest.
pub(crate) fn sendme(digest: &[u8; 20]) -> Vec<u8> {
    [&[1, 0, 20], &digest[..]].concat()
}

impl Circuit {
    /// Sends more than the line to the relay holds. It takes no cells then until the relay reads.
    pub(crate) fn block_line(&self) {
        drop(self.shared.channel.send(vec![0; 200 * cell::CELL_LEN], None));
    }
}
