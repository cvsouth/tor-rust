use super::crypto::Layer;
use super::crypto::testing::RelayLayer;
use super::*;
use crate::fuzzing::{Target, parts, seeds};
use crate::ntor;

pub(crate) const TARGETS: &[Target] = &[Target { name: "relay_cells", run: relay_cells, seeds: payloads }];

/// The hops of a circuit send cells with a payload, one for each byte of the first part.
fn relay_cells(input: &[u8]) -> bool {
    let [senders, content] = parts(input);
    let keys = [1, 2, 3].map(|key| ntor::Keys::from_bytes(&[key; 72]));
    let mut relays = keys.each_ref().map(RelayLayer::new);
    let mut client = Backward::new(Layer::pair(&keys[0]).1);
    client.push(Layer::pair(&keys[1]).1);
    client.push(Layer::pair(&keys[2]).1);
    for sender in senders.iter().take(20) {
        let hop = usize::from(*sender) % relays.len();
        let mut cell = Cell::new(5, cell::RELAY);
        let payload = cell.payload_mut();
        let len = content.len().min(payload.len());
        payload[..len].copy_from_slice(&content[..len]);
        payload[relay::RECOGNIZED].fill(0);
        relays[hop].seal(&mut cell);
        let sent = cell.payload().to_vec();
        for relay in relays[..=hop].iter_mut().rev() {
            relay.encrypt(&mut cell);
        }

        let (command, stream) = (sent[0], u16::from_be_bytes([sent[3], sent[4]]));
        let len = u16::from_be_bytes([sent[9], sent[10]]).into();
        let Ok(got) = client.decrypt(cell) else {
            assert!(len > MAX_DATA_LEN, "a cell with {len} bytes from hop {hop} is refused");
            return false; // The client closes the circuit
        };
        assert_eq!((got.hop, got.command(), got.stream()), (hop, command, stream));
        assert_eq!(got.data(), &sent[11..][..len]);
    }
    true
}

fn payloads() -> Vec<Vec<u8>> {
    seeds([
        &b"\x00\x02\x01\xff\x02\0\0\0\x01\0\0\0\0\0\x05hello"[..],
        b"\x01\x01\xff\x02\0\0\0\x01\0\0\0\0\x01\xf2", // The longest
        b"\x02\xff\x05\0\0\0\0\0\0\0\0\x01\xf3",
    ])
}
