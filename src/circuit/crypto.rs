//! The encryption of relay cells, in layers, one for each relay of a circuit.

use std::collections::VecDeque;

use aes::cipher::{KeyIvInit, StreamCipher};
use aes::{Aes128, Aes256};
use ctr::Ctr128BE;
use sha1::{Digest as _, Sha1};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::relay::{self, RelayCell};
use crate::cell::{self, Cell};
use crate::error::{Result, bail};
use crate::ntor;

/// How many RELAY_EARLY cells a client may send on a circuit (tor-spec, "Relay cells").
const MAX_RELAY_EARLY: u8 = 8;

/// After how many DATA cells the relay has to send a SENDME for the circuit.
pub(super) const SENDME_EVERY: usize = 100;

/// The first bytes of the digest of all that was sent to a relay, or received from it.
pub(crate) type Digest20 = [u8; 20];

/// The keys for the layer of an onion service, which uses other algorithms than relays do.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct ServiceKeys {
    pub(crate) forward_digest: [u8; 32],
    pub(crate) backward_digest: [u8; 32],
    pub(crate) forward_key: [u8; 32],
    pub(crate) backward_key: [u8; 32],
}

#[derive(Clone)]
enum Hash {
    Sha1(Sha1),
    Sha3(Sha3_256),
}

impl Hash {
    fn update(&mut self, data: &[u8]) {
        match self {
            Hash::Sha1(hash) => hash.update(data),
            Hash::Sha3(hash) => hash.update(data),
        }
    }

    /// Returns the digest of all data so far.
    fn digest(&self) -> Digest20 {
        match self {
            Hash::Sha1(hash) => hash.clone().finalize().into(),
            Hash::Sha3(hash) => *hash.clone().finalize().first_chunk().expect("it is longer"),
        }
    }
}

enum Cipher {
    Aes128(Box<Ctr128BE<Aes128>>),
    Aes256(Box<Ctr128BE<Aes256>>),
}

impl Cipher {
    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Cipher::Aes128(cipher) => cipher.apply_keystream(data),
            Cipher::Aes256(cipher) => cipher.apply_keystream(data),
        }
    }
}

/// The state of one layer in one direction.
pub(super) struct Layer {
    cipher: Cipher,
    hash: Hash,
}

impl Layer {
    fn for_relay(key: &[u8; 16], digest: &[u8; 20]) -> Layer {
        let cipher = Ctr128BE::new(key.into(), &[0; 16].into());
        Layer { cipher: Cipher::Aes128(Box::new(cipher)), hash: Hash::Sha1(Sha1::new_with_prefix(digest)) }
    }

    fn for_service(key: &[u8; 32], digest: &[u8; 32]) -> Layer {
        let cipher = Ctr128BE::new(key.into(), &[0; 16].into());
        Layer { cipher: Cipher::Aes256(Box::new(cipher)), hash: Hash::Sha3(Sha3_256::new_with_prefix(digest)) }
    }

    /// Returns the layers for both directions: away from the client, and back.
    pub(super) fn pair(keys: &ntor::Keys) -> (Layer, Layer) {
        (
            Layer::for_relay(&keys.forward_key, &keys.forward_digest),
            Layer::for_relay(&keys.backward_key, &keys.backward_digest),
        )
    }

    /// Returns the layers for an onion service.
    pub(super) fn service_pair(keys: &ServiceKeys) -> (Layer, Layer) {
        (
            Layer::for_service(&keys.forward_key, &keys.forward_digest),
            Layer::for_service(&keys.backward_key, &keys.backward_digest),
        )
    }

    /// Takes a layer off a cell that arrives. Returns whether it is for this hop, and the digest
    /// if so.
    fn open(&mut self, payload: &mut [u8]) -> Option<Digest20> {
        self.cipher.apply(payload);
        if payload[relay::RECOGNIZED] != [0; 2] {
            return None;
        }
        let sent: [u8; 4] = payload[relay::DIGEST].try_into().expect("a digest has 4 bytes");
        payload[relay::DIGEST].fill(0);
        let mut hash = self.hash.clone();
        hash.update(payload);
        let digest = hash.digest();
        if digest[..4].ct_eq(&sent).into() {
            self.hash = hash;
            return Some(digest);
        }
        // This happens by chance with one cell in 65536 that is for a later hop. The bytes are
        // still encrypted for that one.
        payload[relay::DIGEST].copy_from_slice(&sent);
        None
    }
}

/// The layers for what is sent. The cells must be sent in the order in which they were
/// encrypted.
pub(super) struct Forward {
    layers: Vec<Layer>,
    /// How many RELAY_EARLY cells were sent. It begins at 0 or 1, as C Tor too sends 8 or 7 on a
    /// circuit.
    early_sent: u8,
    data_sent: usize,
    /// What the next SENDMEs for the circuit have to have in them, oldest first.
    sendme_digests: VecDeque<Digest20>,
}

impl Forward {
    pub(super) fn new(layer: Layer) -> Forward {
        Forward {
            layers: vec![layer],
            early_sent: rand::random_range(0..2),
            data_sent: 0,
            sendme_digests: VecDeque::new(),
        }
    }

    pub(super) fn push(&mut self, layer: Layer) {
        self.layers.push(layer);
    }

    /// Reports whether another EXTEND2 can be sent.
    pub(super) fn can_extend(&self) -> bool {
        self.early_sent < MAX_RELAY_EARLY
    }

    /// Returns a cell for the last hop.
    pub(super) fn encrypt(&mut self, circuit: u32, command: u8, stream: u16, data: &[u8]) -> Cell {
        let mut cell = Cell::new(circuit, self.cell_command(command));
        let payload = cell.payload_mut();
        relay::write(payload, command, stream, data);

        let (last, _) = self.layers.split_last_mut().expect("a circuit has at least one hop");
        last.hash.update(payload);
        let digest = last.hash.digest();
        payload[relay::DIGEST].copy_from_slice(&digest[..4]);
        if command == relay::DATA {
            self.data_sent += 1;
            if self.data_sent.is_multiple_of(SENDME_EVERY) {
                self.sendme_digests.push_back(digest);
            }
        }
        for layer in self.layers.iter_mut().rev() {
            layer.cipher.apply(payload);
        }
        cell
    }

    /// Returns the command of the cell for the next relay message. As in C Tor, the first cells
    /// that go past the guard are RELAY_EARLY, whatever is in them. If only those with EXTEND2
    /// were, the guard could count the relays of a circuit, and so recognize those to an
    /// introduction point or a directory of onion services, which have one more.
    fn cell_command(&mut self, command: u8) -> u8 {
        if self.can_extend() && (self.layers.len() > 1 || command == relay::EXTEND2) {
            self.early_sent += 1;
            return cell::RELAY_EARLY;
        }
        cell::RELAY
    }

    /// Checks the body of a SENDME for the circuit. The digest proves that the relay has received
    /// the DATA that it acknowledges (tor-spec, "Authenticating SENDMEs"). Without it, a relay
    /// could make us send without limit.
    ///
    /// Only version 1 is accepted, like in Arti. Version 0 has no digest, all relays are
    /// required to support version 1 (FlowCtrl=1), and the consensus has clients refuse version 0
    /// (`sendme_accept_min_version=1`).
    pub(super) fn acknowledged(&mut self, body: &[u8]) -> Result<()> {
        // VERSION(1), DATA_LEN(2), DATA(DATA_LEN)
        let digest = match body {
            [1, high, low, data @ ..] => {
                let len = usize::from(u16::from_be_bytes([*high, *low]));
                match data.first_chunk::<20>() {
                    Some(digest) if (20..=data.len()).contains(&len) => digest,
                    _ => bail!("circuit SENDME has a bad length"),
                }
            }
            _ => bail!("circuit SENDME is not version 1"),
        };
        let Some(want) = self.sendme_digests.front() else {
            bail!("circuit SENDME for DATA that was not sent");
        };
        if !bool::from(want.ct_eq(digest)) {
            bail!("circuit SENDME with the wrong digest");
        }
        self.sendme_digests.pop_front();
        Ok(())
    }
}

/// The layers for what arrives.
pub(super) struct Backward {
    layers: Vec<Layer>,
}

impl Backward {
    pub(super) fn new(layer: Layer) -> Backward {
        Backward { layers: vec![layer] }
    }

    pub(super) fn push(&mut self, layer: Layer) {
        self.layers.push(layer);
    }

    /// How many hops there are.
    pub(super) fn hops(&self) -> usize {
        self.layers.len()
    }

    /// Decrypts a cell. It fails if no hop has sent it.
    pub(super) fn decrypt(&mut self, mut cell: Cell) -> Result<RelayCell> {
        let payload = cell.payload_mut();
        for (hop, layer) in self.layers.iter_mut().enumerate() {
            if let Some(digest) = layer.open(payload) {
                return RelayCell::new(cell, hop, digest);
            }
        }
        bail!("relay cell not recognized at any hop")
    }
}

#[cfg(any(test, fuzzing))]
pub(crate) mod testing {
    use super::*;

    /// The keys that a relay has for a circuit, for what it receives and sends.
    pub(crate) struct RelayLayer {
        forward: Layer,
        backward: Layer,
    }

    impl RelayLayer {
        pub(crate) fn new(keys: &ntor::Keys) -> RelayLayer {
            let (forward, backward) = Layer::pair(keys);
            RelayLayer { forward, backward }
        }

        pub(crate) fn for_service(keys: &ServiceKeys) -> RelayLayer {
            let (forward, backward) = Layer::service_pair(keys);
            RelayLayer { forward, backward }
        }

        /// Takes its layer off a cell from the client. Returns the digest if the cell is for it.
        pub(crate) fn receive(&mut self, cell: &mut Cell) -> Option<Digest20> {
            self.forward.open(cell.payload_mut())
        }

        /// Puts a message into the cell, without encrypting it. Returns the digest.
        pub(crate) fn seal(&mut self, cell: &mut Cell) -> Digest20 {
            let payload = cell.payload_mut();
            payload[relay::DIGEST].fill(0);
            self.backward.hash.update(payload);
            let digest = self.backward.hash.digest();
            payload[relay::DIGEST].copy_from_slice(&digest[..4]);
            digest
        }

        /// Puts its layer on a cell to the client.
        pub(crate) fn encrypt(&mut self, cell: &mut Cell) {
            self.backward.cipher.apply(cell.payload_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::RelayLayer;
    use super::*;

    /// A cell for a later hop looks as if it were for an earlier one about once in 65536 cells.
    /// That must change nothing: the cell still decrypts at its own hop, and so do the cells after
    /// it. Getting this wrong kills circuits after about 16 MB.
    #[test]
    fn falsely_recognized_cell() {
        let keys = |n| ntor::Keys::from_bytes(&[n; 72]);
        // Find a key for the last hop with which the first cell has zeros where the first hop,
        // having removed its own layer, looks for them.
        let mut last_keys = keys(2);
        for i in 0u32.. {
            last_keys.backward_key[..4].copy_from_slice(&i.to_be_bytes());
            let mut payload = [0; 3];
            Layer::pair(&last_keys).1.cipher.apply(&mut payload);
            if payload[relay::RECOGNIZED] == [0; 2] {
                break;
            }
        }
        let mut relays = [RelayLayer::new(&keys(1)), RelayLayer::new(&last_keys)];
        let mut client = Backward::new(Layer::pair(&keys(1)).1);
        client.push(Layer::pair(&last_keys).1);

        for (i, hop) in [1, 1, 0, 1].into_iter().enumerate() {
            let text = format!("cell {i}");
            let mut cell = Cell::new(5, cell::RELAY);
            relay::write(cell.payload_mut(), relay::DATA, 9, text.as_bytes());
            relays[hop].seal(&mut cell);
            if hop == 1 {
                relays[1].encrypt(&mut cell);
                assert_eq!(cell.payload()[relay::RECOGNIZED] == [0; 2], i == 0);
            }
            relays[0].encrypt(&mut cell);
            let got = client.decrypt(cell).unwrap();
            assert_eq!((got.hop, got.command(), got.stream()), (hop, relay::DATA, 9));
            assert_eq!(got.data(), text.as_bytes());
        }
        assert!(client.decrypt(Cell::new(5, cell::RELAY)).is_err());
    }
}
