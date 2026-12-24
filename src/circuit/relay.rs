//! Relay messages: what the client and a relay of the circuit tell each other. Each has a
//! command, may belong to a stream, and has up to 498 bytes of data.

use std::ops::Range;

use rand::RngExt;

use super::crypto::Digest20;
use crate::cell::{Cell, PAYLOAD_LEN};
use crate::error::{Result, bail};

// Commands (tor-spec, "Relay cells", and rend-spec).
pub(crate) const BEGIN: u8 = 1;
pub(crate) const DATA: u8 = 2;
pub(crate) const END: u8 = 3;
pub(crate) const CONNECTED: u8 = 4;
pub(crate) const SENDME: u8 = 5;
pub(crate) const TRUNCATED: u8 = 9;
pub(crate) const RESOLVE: u8 = 11;
pub(crate) const RESOLVED: u8 = 12;
pub(crate) const BEGIN_DIR: u8 = 13;
pub(crate) const EXTEND2: u8 = 14;
pub(crate) const EXTENDED2: u8 = 15;
pub(crate) const ESTABLISH_RENDEZVOUS: u8 = 33;
pub(crate) const INTRODUCE1: u8 = 34;
pub(crate) const RENDEZVOUS2: u8 = 37;
pub(crate) const RENDEZVOUS_ESTABLISHED: u8 = 39;
pub(crate) const INTRODUCE_ACK: u8 = 40;

// The parts of the payload.
const COMMAND: usize = 0;
pub(super) const RECOGNIZED: Range<usize> = 1..3;
const STREAM: Range<usize> = 3..5;
pub(super) const DIGEST: Range<usize> = 5..9;
const LENGTH: Range<usize> = 9..11;
const HEADER_LEN: usize = 11;

/// How much data fits into one relay cell.
pub const MAX_DATA_LEN: usize = PAYLOAD_LEN - HEADER_LEN;

/// Writes a message into an empty payload, all but its digest.
pub(super) fn write(payload: &mut [u8], command: u8, stream: u16, data: &[u8]) {
    assert!(data.len() <= MAX_DATA_LEN, "{} bytes do not fit into a relay cell", data.len());
    payload[COMMAND] = command;
    payload[STREAM].copy_from_slice(&stream.to_be_bytes());
    payload[LENGTH].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let (body, padding) = payload[HEADER_LEN..].split_at_mut(data.len());
    body.copy_from_slice(data);
    // The padding is 4 zeros and then random bytes.
    if let Some(random) = padding.get_mut(4..) {
        rand::rng().fill(random);
    }
}

/// A decrypted relay cell.
#[derive(Debug)]
pub(crate) struct RelayCell {
    cell: Cell,
    /// The hop that has sent it. The first one is 0.
    pub(super) hop: usize,
    /// The digest of all that this hop has sent up to here. A SENDME for this cell has to have it.
    digest: Digest20,
    len: usize,
}

impl RelayCell {
    /// Fails if the length in the cell cannot be right.
    pub(super) fn new(cell: Cell, hop: usize, digest: Digest20) -> Result<RelayCell> {
        let len = u16::from_be_bytes(cell.payload()[LENGTH].try_into().expect("a length has 2 bytes")).into();
        if len > MAX_DATA_LEN {
            bail!("relay data length {len} exceeds maximum {MAX_DATA_LEN}");
        }
        Ok(RelayCell { cell, hop, digest, len })
    }

    pub(crate) fn command(&self) -> u8 {
        self.cell.payload()[COMMAND]
    }

    /// The ID of the stream that it belongs to, or 0 if it is about the circuit.
    pub(crate) fn stream(&self) -> u16 {
        u16::from_be_bytes(self.cell.payload()[STREAM].try_into().expect("an ID has 2 bytes"))
    }

    pub(crate) fn data(&self) -> &[u8] {
        &self.cell.payload()[HEADER_LEN..][..self.len]
    }

    /// Returns the body of a SENDME that acknowledges this cell, and those before it.
    pub(crate) fn sendme(&self) -> [u8; 23] {
        let mut body = [0; 23];
        body[..3].copy_from_slice(&[1, 0, 20]); // The version, and the length
        body[3..].copy_from_slice(&self.digest);
        body
    }
}
