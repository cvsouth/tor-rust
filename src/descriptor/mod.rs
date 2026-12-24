//! Reads the descriptors that relays and bridges publish about themselves.

use std::net::{SocketAddrV4, SocketAddrV6};

/// What a client has to know about a relay to use it in circuits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayInfo {
    /// The SHA-1 of the RSA identity key.
    pub rsa_id: [u8; 20],
    /// The Ed25519 identity key, if it is known.
    pub ed25519_id: Option<[u8; 32]>,
    /// The Curve25519 key for the ntor handshake.
    pub ntor_key: [u8; 32],
    /// The IPv4 address and OR port.
    pub addr: SocketAddrV4,
    /// A further address and OR port, if one is known.
    pub ipv6: Option<SocketAddrV6>,
}
