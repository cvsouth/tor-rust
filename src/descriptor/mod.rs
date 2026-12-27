//! Reads the descriptors that relays and bridges publish about themselves.

#[cfg(any(test, fuzzing))]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::net::{SocketAddrV4, SocketAddrV6};

use data_encoding::{BASE64_NOPAD, HEXUPPER_PERMISSIVE};
use ed25519_dalek::{Signature, VerifyingKey};
use jiff::Timestamp;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{Context, Error, Result, bail};
use crate::internal::clock;
use crate::internal::document::{self, Item, base64_array, items};
use crate::internal::rsa_key::RsaKey;
use crate::internal::torcert::Cert;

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

/// What a relay or a bridge says about itself.
///
/// The directory authorities check the descriptors of relays, and publish what clients need of
/// them. Nobody does that for bridges, so clients have to get the descriptor from the bridge.
#[derive(Clone, Debug)]
pub struct Descriptor {
    /// What it takes to use it in circuits.
    pub info: RelayInfo,
    /// The RSA identities of the relays that it claims to be of one family with.
    pub family: Vec<[u8; 20]>,
    /// The families that it has proved to belong to.
    pub family_ids: Vec<String>,
}

/// Types of the certificates in a descriptor (cert-spec).
const IDENTITY_SIGNING: u8 = 0x04;
const FAMILY_IDENTITY: u8 = 0x0C;

/// The items that the signatures are in. Each covers all before it, and these.
const ED25519_SIGNATURE: &str = "\nrouter-sig-ed25519 ";
const RSA_SIGNATURE: &str = "\nrouter-signature\n";

impl Descriptor {
    /// Reads a descriptor and checks its signatures, which prove both identities. What they do
    /// not cover is ignored. Errors do not say which relay it is, because the address of a bridge
    /// is a secret.
    pub fn parse(text: &str) -> Result<Descriptor> {
        let now = clock::now();
        let Some(end) = text.find(RSA_SIGNATURE).filter(|_| text.starts_with("router ")) else {
            bail!("the descriptor does not begin with router, or has no router-signature");
        };
        let signed = &text[..end + RSA_SIGNATURE.len()];
        let ed25519_id = verify_ed25519(signed, now)?;

        let (mut addr, mut rsa_id, mut key, mut ntor_key) = (None, None, None, None);
        let (mut ipv6, mut family, mut family_ids) = (None, None, Vec::new());
        for item in items(signed) {
            let item = item?;
            match item.keyword {
                "router" => item.only_once(&mut addr, parse_addr(&item)?)?,
                "fingerprint" => item.only_once(&mut rsa_id, parse_fingerprint(&item)?)?,
                "signing-key" => {
                    let der = item.object("RSA PUBLIC KEY")?;
                    item.only_once(&mut key, RsaKey::from_der(&der).context("signing-key")?)?;
                }
                "ntor-onion-key" => {
                    let parsed = base64_array(item.args).ok_or_else(|| item.error("malformed"))?;
                    item.only_once(&mut ntor_key, parsed)?;
                }
                "master-key-ed25519" if base64_array(item.args) != Some(ed25519_id) => {
                    return Err(item.error("not the key in identity-ed25519"));
                }
                "or-address" if ipv6.is_none() => ipv6 = document::ipv6(item.args),
                "family" => item.only_once(&mut family, parse_family(item.args))?,
                "family-cert" => family_ids.push(verify_family(&item, &ed25519_id, now)?),
                _ => {}
            }
        }
        let missing = |keyword: &str| Error::msg(format!("{keyword}: missing"));
        let addr = addr.ok_or_else(|| missing("router"))?;
        let rsa_id = rsa_id.ok_or_else(|| missing("fingerprint"))?;
        let key = key.ok_or_else(|| missing("signing-key"))?;
        let ntor_key = ntor_key.ok_or_else(|| missing("ntor-onion-key"))?;

        if key.digest() != rsa_id {
            bail!("fingerprint: not that of the signing-key");
        }
        let signature = items(&text[end + 1..]).next().ok_or_else(|| missing("router-signature"))??;
        key.verify(&Sha1::digest(signed), &signature.object("SIGNATURE")?).context("router-signature")?;
        Ok(Descriptor {
            info: RelayInfo { rsa_id, ed25519_id: Some(ed25519_id), ntor_key, addr, ipv6 },
            family: family.unwrap_or_default(),
            family_ids,
        })
    }
}

/// Checks the Ed25519 signature, and returns the identity key that has certified its key.
fn verify_ed25519(signed: &str, now: Timestamp) -> Result<[u8; 32]> {
    let Some(item) = items(signed).nth(1).transpose()?.filter(|item| item.keyword == "identity-ed25519") else {
        bail!("identity-ed25519: missing after the router line");
    };
    let (identity, key) = verify_cert(&item, "ED25519 CERT", IDENTITY_SIGNING, now)?;

    let signature = signed.split_once(ED25519_SIGNATURE).and_then(|(body, rest)| {
        let signature = base64_array(rest.strip_suffix(RSA_SIGNATURE)?)?;
        Some((body, Signature::from_bytes(&signature)))
    });
    let Some((body, signature)) = signature else {
        bail!("router-sig-ed25519: malformed, or missing before router-signature");
    };
    let hash = Sha256::new()
        .chain_update("Tor router descriptor signature v1")
        .chain_update(body)
        .chain_update(ED25519_SIGNATURE)
        .finalize();
    match VerifyingKey::from_bytes(&key).and_then(|key| key.verify_strict(&hash, &signature)) {
        Ok(()) => Ok(identity),
        Err(_) => bail!("router-sig-ed25519: wrong signature"),
    }
}

/// Checks that the relay belongs to the family that a certificate is from, and returns its name.
fn verify_family(item: &Item<'_>, ed25519_id: &[u8; 32], now: Timestamp) -> Result<String> {
    let (family, relay) = verify_cert(item, "FAMILY CERT", FAMILY_IDENTITY, now)?;
    if relay != *ed25519_id {
        return Err(item.error("is for another relay"));
    }
    Ok(format!("ed25519:{}", BASE64_NOPAD.encode(&family)))
}

/// Checks the certificate in an item. Returns the key that signed it, and the one it is for.
pub(crate) fn verify_cert(item: &Item<'_>, label: &str, cert_type: u8, now: Timestamp) -> Result<([u8; 32], [u8; 32])> {
    let der = item.object(label)?;
    let keyword = || item.keyword.to_string();
    let cert = Cert::parse(&der).with_context(keyword)?;
    if cert.cert_type != cert_type {
        return Err(item.error("certificate of another type"));
    }
    let signer = cert.verify_with_own_key(now).with_context(keyword)?;
    Ok((signer, cert.certified_key))
}

/// Reads `router`, which has a nickname, the address and the OR port.
fn parse_addr(item: &Item<'_>) -> Result<SocketAddrV4> {
    let mut words = item.args.split_ascii_whitespace().skip(1);
    let ip = words.next().and_then(|ip| ip.parse().ok()).ok_or_else(|| item.error("no IPv4 address"))?;
    let port = words.next().and_then(|port| port.parse().ok()).ok_or_else(|| item.error("no OR port"))?;
    Ok(SocketAddrV4::new(ip, port))
}

/// Reads the relays in a family list that are named by their RSA identity. It leaves out
/// nicknames, as anyone can use those.
pub(crate) fn parse_family(list: &str) -> Vec<[u8; 20]> {
    // A nickname can follow the identity.
    let digits = list.split_ascii_whitespace().filter_map(|member| member.strip_prefix('$')?.as_bytes().get(..40));
    digits.filter_map(|digits| HEXUPPER_PERMISSIVE.decode(digits).ok()?.try_into().ok()).collect()
}

/// Reads `fingerprint`, which has the RSA identity in groups of four digits.
fn parse_fingerprint(item: &Item<'_>) -> Result<[u8; 20]> {
    let digits = item.args.replace(' ', "");
    let id = HEXUPPER_PERMISSIVE.decode(digits.as_bytes()).ok().and_then(|id| id.try_into().ok());
    id.ok_or_else(|| item.error("malformed"))
}
