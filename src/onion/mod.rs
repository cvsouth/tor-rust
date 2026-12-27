//! Connects to onion services of version 3. Hosting them is not supported.

// The address of a service is its public key. With that, a client knows which relays have the
// descriptor of the service (`service`), and can decrypt it (`descriptor`). This has the relays
// that are introduction points (`intro_point`). Over one of them, the client tells the service at
// which relay it waits for it (`introduction`).
//
// An attempt to connect to a service does all of that (`attempt`). It has its circuits built
// (`builds`) when it is its turn (`queue`). The client remembers services, and which streams can
// share a circuit to one (`services`, `stream`).

mod address;
mod attempt;
mod builds;
mod client;
mod descriptor;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz;
mod intro_point;
mod introduction;
mod queue;
mod service;
mod services;
mod stream;
#[cfg(any(test, fuzzing))]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update};
use zeroize::Zeroizing;

pub use address::{decode_address, is_onion_address};
pub use client::{Builder, Built, Client, NoEntry};
pub use descriptor::{NeedsClientKey, WrongClientKey};
pub(crate) use service::period_over;
pub use stream::Stream;

// A test network needs other values here. If it has a new consensus every minute, they are 24, 12,
// 24 and true.

/// How long a time period is, in minutes, if the consensus does not say so.
const TIME_PERIOD: i64 = 24 * 60;
/// When the first time period began, in minutes since 1970.
const TIME_PERIOD_OFFSET: i64 = 12 * 60;
/// How often there is a new shared random value, in minutes, counted from 1970.
const SHARED_RANDOM_RUN: i64 = 24 * 60;
/// Whether introduction points can have addresses of local networks.
const PRIVATE_INTRO_POINTS: bool = false;

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// Returns the SHA3-256 of a message in parts.
fn hash(message: &[&[u8]]) -> [u8; 32] {
    message.iter().fold(Sha3_256::new(), Digest::chain_update).finalize().into()
}

/// Returns the MAC for a key and a message, both in parts.
fn mac(key: &[&[u8]], message: &[&[u8]]) -> [u8; 32] {
    let len: u64 = key.iter().map(|part| part.len() as u64).sum();
    let len: &[u8] = &len.to_be_bytes();
    hash(&[&[len], key, message].concat())
}

/// Derives keys from secrets, with SHAKE256.
fn kdf<const N: usize>(secrets: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut keys = Zeroizing::new([0; N]);
    secrets.iter().fold(Shake256::default(), Update::chain).finalize_xof_into(&mut keys[..]);
    keys
}
