//! Gets the list of relays that circuits are built from: the consensus of the directory
//! authorities, and the microdescriptors with the keys of the relays.
//!
//! The servers that both come from are not trusted. [`Consensus::verify`] checks that enough
//! authorities have signed a consensus, and [`Consensus::check_time`] that it is not an old one.

mod authorities;
mod cache;
mod consensus;
mod diff;
mod fetch;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz;
mod key_cert;
mod microdesc;
mod policy;
#[cfg(any(test, fuzzing))]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

pub use authorities::{AUTHORITIES, Authority};
pub use cache::Cache;
pub(crate) use cache::create_private;
pub use consensus::Consensus;
pub(crate) use consensus::Position;
pub use diff::BadDiff;
pub use fetch::{fetch, fetch_consensus, fetch_newer_consensus};
pub use key_cert::{KeyCert, fetch_key_certs};
pub(crate) use microdesc::MICRODESCS_PER_REQUEST;
pub use microdesc::{Microdesc, copy_microdescs, fetch_microdescs};
pub use policy::PortPolicy;

use crate::circuit::{CREATE_TIMEOUT, Circuit, Setup};
use crate::descriptor::{Descriptor, RelayInfo};
use crate::error::{Context, Error, Result, bail};
use crate::internal::document;
use crate::link::{self, Link};

/// A relay in the consensus, or a bridge.
#[derive(Clone, Debug)]
pub struct Relay {
    /// Its name. Others can have the same.
    pub nickname: String,
    /// The SHA-1 of its RSA identity key.
    pub rsa_id: [u8; 20],
    /// Its IPv4 address and OR port.
    pub ipv4: SocketAddrV4,
    /// Its IPv6 address and OR port, if it has one.
    pub ipv6: Option<SocketAddrV6>,
    /// What the authorities say about it.
    pub flags: RelayFlags,
    /// How often to choose it, compared to others.
    pub bandwidth: u64,
    /// The SHA-256 of its microdescriptor.
    pub microdesc_digest: Option<[u8; 32]>,
    /// Its microdescriptor, once the client has it (see [`fetch_microdescs`]).
    pub microdesc: Option<Arc<Microdesc>>,
}

/// The flags of a relay in the consensus.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)] // They are those of dir-spec
pub struct RelayFlags {
    pub authority: bool,
    /// It is not to be used as an exit, although it has the Exit flag.
    pub bad_exit: bool,
    pub exit: bool,
    pub fast: bool,
    pub guard: bool,
    pub hs_dir: bool,
    /// It is not to be used at an end of a circuit.
    pub middle_only: bool,
    /// The authorities do not agree on its Ed25519 identity.
    pub no_ed_consensus: bool,
    pub running: bool,
    pub stable: bool,
    /// It serves directory documents to clients.
    pub v2_dir: bool,
    pub valid: bool,
}

impl Relay {
    /// The Ed25519 identity, if it is known.
    pub fn ed25519_id(&self) -> Option<[u8; 32]> {
        self.microdesc.as_ref()?.ed25519_id.filter(|_| !self.flags.no_ed_consensus)
    }

    /// Returns what it takes to use the relay in a circuit, if the client has its
    /// microdescriptor.
    pub fn info(&self) -> Option<RelayInfo> {
        Some(RelayInfo {
            rsa_id: self.rsa_id,
            ed25519_id: self.ed25519_id(),
            ntor_key: self.microdesc.as_ref()?.ntor_key,
            addr: self.ipv4,
            ipv6: self.ipv6,
        })
    }

    /// Reports whether one operator runs both relays, so that they must not be in the same
    /// circuit. A family ID proves that. A list of relays does not, so each has to list the other.
    pub fn same_family(&self, other: &Relay) -> bool {
        let (Some(ours), Some(theirs)) = (&self.microdesc, &other.microdesc) else { return false };
        ours.family_ids.iter().any(|id| theirs.family_ids.contains(id))
            || ours.family.contains(&other.rsa_id) && theirs.family.contains(&self.rsa_id)
    }

    /// Reports whether its exit policy allows a port at most addresses.
    pub fn allows_port(&self, port: u16) -> bool {
        match &self.microdesc {
            Some(microdesc) => microdesc.exit_policy.allows(port),
            // All that is known is the Exit flag, which takes both.
            None => self.flags.exit && matches!(port, 80 | 443),
        }
    }

    /// Does the same as [`Relay::allows_port`] for destinations with IPv6 addresses. As in C Tor,
    /// it does not if that is not known.
    pub fn allows_ipv6_port(&self, port: u16) -> bool {
        self.microdesc.as_ref().is_some_and(|microdesc| microdesc.ipv6_policy.allows(port))
    }

    /// Reports whether it can be a guard, or could be as long as its microdescriptor is not known.
    pub(crate) fn may_be_guard(&self) -> bool {
        let identity = self.microdesc.is_none() || self.ed25519_id().is_some();
        self.flags.guard && self.flags.fast && !self.flags.no_ed_consensus && identity
    }
}

/// Builds a circuit to a directory authority, its only hop, over IPv4 or IPv6. It is for the
/// first documents: the consensus, the certificates of the keys that sign it, and the
/// microdescriptors.
///
/// As with C Tor, nothing but the link protects it, since the client does not have the onion key
/// of any relay yet. So the relay has to prove there that it is the authority.
pub async fn bootstrap_circuit(authority: &Authority, over_ipv6: bool) -> Result<Arc<Circuit>> {
    let addr = match (over_ipv6, authority.ipv6) {
        (false, _) => SocketAddr::V4(authority.ipv4),
        (true, Some(addr)) => SocketAddr::V6(addr),
        (true, None) => bail!("{} has no IPv6 address", authority.nickname),
    };
    let relay = link::Relay {
        addr,
        rsa_id: Some(authority.rsa_id),
        ed25519_id: None,
        any_identity: false,
        handshake_timeout: None,
    };
    let circuit = async { Setup::create_fast(Link::connect(&relay).await?.into(), CREATE_TIMEOUT).await };
    Ok(circuit.await.with_context(|| format!("circuit to {} ({addr})", authority.nickname))?.finish())
}

/// The most bytes that the descriptor of a bridge may have.
const MAX_DESCRIPTOR: usize = 256 * 1024;

/// Asks a bridge for its keys and its family, which no consensus has, within `limit`. It is the
/// only hop of the circuit, which is on that link: the bridge that has proved its identities
/// there must also be the one in the answer. As in C Tor, the address that the client reaches
/// it at replaces that of its kind in the answer.
pub async fn fetch_bridge(circuit: &Arc<Circuit>, link: &Link, limit: Duration) -> Result<Relay> {
    let request = fetch::fetch_within(limit, circuit, "/tor/server/authority.z", None, MAX_DESCRIPTOR);
    let document = request.await.context("fetch descriptor of bridge")?;
    let descriptor = Descriptor::parse(&document::text(&document)).context("descriptor of bridge")?;
    let Descriptor { info, family, family_ids } = descriptor;
    if Some(info.rsa_id) != link.rsa_id() || info.ed25519_id != Some(link.ed25519_id()) {
        return Err(Error::msg("the bridge has sent the descriptor of another relay"));
    }
    let (ipv4, ipv6) = match link.addr() {
        SocketAddr::V4(addr) => (addr, info.ipv6),
        SocketAddr::V6(addr) => (info.addr, Some(addr)),
    };
    let microdesc =
        Microdesc { ntor_key: info.ntor_key, ed25519_id: info.ed25519_id, family, family_ids, ..Microdesc::default() };
    Ok(Relay {
        nickname: String::new(),
        rsa_id: info.rsa_id,
        ipv4,
        ipv6,
        flags: RelayFlags::default(),
        bandwidth: 0,
        microdesc_digest: None,
        microdesc: Some(Arc::new(microdesc)),
    })
}
