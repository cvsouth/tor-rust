//! What a relay proves about itself in its CERTS cell.

use std::collections::HashSet;

use jiff::{SignedDuration, Timestamp};
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Reader, SliceReader};

use super::Relay;
use crate::error::{Context, Error, Result, bail};
use crate::internal::torcert::Cert;

/// The types of the certificates in a CERTS cell.
pub(super) mod cert_type {
    /// X.509, with the RSA identity, signed with the key that it has.
    pub(crate) const RSA_IDENTITY: u8 = 2;
    /// Has the key that signs the next one. The Ed25519 identity has signed it.
    pub(crate) const IDENTITY_SIGNING: u8 = 4;
    /// Has the hash of the certificate that the relay uses for TLS.
    pub(crate) const SIGNING_TLS: u8 = 5;
    /// Has the Ed25519 identity, signed with the RSA identity.
    pub(crate) const RSA_VOUCHES_FOR_ED25519: u8 = 7;
}

/// Certificates for the RSA identity count this long before the time that they are for, as in
/// C Tor. That helps if this computer's clock is wrong.
const NOT_YET_VALID: SignedDuration = SignedDuration::from_hours(30 * 24);
/// And this long after it.
const EXPIRED: SignedDuration = SignedDuration::from_hours(2 * 24);

const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

/// What a relay has proved in the handshake.
#[derive(Debug)]
pub(super) struct Identities {
    pub(super) ed25519: [u8; 32],
    /// The SHA-1 of the RSA key, or why it is not proved.
    pub(super) rsa: Result<[u8; 20]>,
}

/// Returns the identities that the CERTS cell with the given payload proves. Every relay has
/// to prove its Ed25519 identity. `tls_cert` is the certificate that it uses for TLS.
pub(super) fn proved_identities(payload: &[u8], tls_cert: &[u8], now: Timestamp) -> Result<Identities> {
    let certs = parse_certs_cell(payload)?;
    let ed25519 = ed25519_identity(&certs, tls_cert, now)?;
    Ok(Identities { ed25519, rsa: rsa_identity(&certs, &ed25519, now) })
}

/// The certificates in a CERTS cell, with their types.
type Certs<'a> = Vec<(u8, &'a [u8])>;

fn find<'a>(certs: &Certs<'a>, cert_type: u8) -> Option<&'a [u8]> {
    certs.iter().find(|(kind, _)| *kind == cert_type).map(|(_, body)| *body)
}

pub(super) fn parse_certs_cell(payload: &[u8]) -> Result<Certs<'_>> {
    let Some((&count, mut rest)) = payload.split_first() else {
        bail!("CERTS is empty");
    };
    let mut certs = Vec::new();
    let mut seen = HashSet::new();
    for i in 0..count {
        let Some((&[kind, len_high, len_low], after)) = rest.split_first_chunk() else {
            bail!("CERTS is cut off at certificate {i}");
        };
        let len = u16::from_be_bytes([len_high, len_low]).into();
        let Some((body, after)) = after.split_at_checked(len) else {
            bail!("CERTS is cut off in certificate {i} (type {kind}, {len} bytes)");
        };
        if !seen.insert(kind) {
            bail!("CERTS has two certificates of type {kind}");
        }
        certs.push((kind, body));
        rest = after;
    }
    Ok(certs)
}

/// Checks the chain of certificates from the Ed25519 identity of the relay, which it returns,
/// to the certificate for TLS.
pub(super) fn ed25519_identity(certs: &Certs<'_>, tls_cert: &[u8], now: Timestamp) -> Result<[u8; 32]> {
    let parse = |kind: u8| {
        let body = find(certs, kind).ok_or_else(|| Error::msg(format!("CERTS has no certificate of type {kind}")))?;
        let cert = Cert::parse(body).with_context(|| format!("certificate of type {kind}"))?;
        if cert.cert_type != kind {
            bail!("CERTS has a certificate of type {} in place of type {kind}", cert.cert_type);
        }
        Ok(cert)
    };
    let signing = parse(cert_type::IDENTITY_SIGNING)?;
    let tls = parse(cert_type::SIGNING_TLS)?;

    let identity = signing.verify_with_own_key(now).context("certificate of the signing key")?;
    tls.verify(&signing.certified_key, now).context("certificate of the TLS certificate")?;
    // It should say 3. Tor before 0.4.5.1-alpha says 1, which cert-spec says to allow.
    if !matches!(tls.key_type, 1 | 3) {
        bail!("certificate of the TLS certificate is for a key of type {}", tls.key_type);
    }
    if tls.certified_key.ct_ne(&Sha256::digest(tls_cert)).into() {
        bail!("the relay uses another TLS certificate than it says");
    }
    Ok(identity)
}

/// Returns the RSA identity of the relay with the given Ed25519 identity, which it must have
/// proved: that shows where the link leads to, and the certificates here that this identity
/// belongs to the RSA one. The errors do not have the identity, as that of a bridge is a
/// secret.
fn rsa_identity(certs: &Certs<'_>, ed25519: &[u8; 32], now: Timestamp) -> Result<[u8; 20]> {
    let cert = find(certs, cert_type::RSA_IDENTITY)
        .and_then(|cert| SelfSigned::parse(cert).ok())
        .ok_or(Error::msg("no readable certificate with an RSA identity"))?;
    if cert.key.n().bit_width() != 1024 {
        bail!("the RSA identity is not a key with 1024 bits");
    }
    let digest = Sha256::digest(cert.signed);
    if cert.key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &cert.signature).is_err() {
        bail!("the certificate with the RSA identity has a wrong signature");
    }
    if now + NOT_YET_VALID < cert.not_before || now - EXPIRED > cert.not_after {
        bail!("the certificate with the RSA identity is not valid now");
    }
    check_cross_cert(find(certs, cert_type::RSA_VOUCHES_FOR_ED25519).unwrap_or_default(), &cert.key, ed25519, now)
        .context("certificate from the RSA for the Ed25519 identity")?;
    let key = cert.key.to_pkcs1_der().map_err(|_| Error::msg("the RSA identity cannot be encoded"))?;
    Ok(Sha1::digest(key.as_bytes()).into())
}

/// An X.509 certificate that the key in it has signed.
struct SelfSigned<'a> {
    signed: &'a [u8],
    signature: Vec<u8>,
    key: PublicKey,
    not_before: Timestamp,
    not_after: Timestamp,
}

impl SelfSigned<'_> {
    fn parse(cert: &[u8]) -> Result<SelfSigned<'_>, Box<dyn std::error::Error>> {
        let parsed = Certificate::from_der(cert)?;
        let tbs = parsed.tbs_certificate();
        if parsed.signature_algorithm() != tbs.signature() || tbs.signature().oid != SHA256_WITH_RSA {
            return Err("unknown algorithm".into());
        }
        // The signature is for these bytes as they are, not for what they mean.
        let signed = SliceReader::new(cert)?.sequence(|reader| -> x509_cert::der::Result<&[u8]> {
            let signed = reader.tlv_bytes()?;
            reader.tlv_bytes()?;
            reader.tlv_bytes()?;
            Ok(signed)
        })?;
        let key = tbs.subject_public_key_info().subject_public_key.as_bytes().ok_or("bad key")?;
        let time = |time: x509_cert::time::Time| Timestamp::UNIX_EPOCH.checked_add(time.to_unix_duration());
        Ok(SelfSigned {
            signed,
            signature: parsed.signature().as_bytes().ok_or("bad signature")?.to_vec(),
            key: PublicKey::from_pkcs1_der(key)?,
            not_before: time(tbs.validity().not_before)?,
            not_after: time(tbs.validity().not_after)?,
        })
    }
}

/// Checks a certificate in which the RSA key vouches for an Ed25519 identity. It has that
/// identity, the hour when it expires (4 bytes), and the length of the signature (1 byte) with
/// the signature.
fn check_cross_cert(cert: &[u8], key: &PublicKey, ed25519: &[u8; 32], now: Timestamp) -> Result<()> {
    let parts = cert.split_at_checked(32 + 4).and_then(|(signed, rest)| Some((signed, rest.split_first()?)));
    let Some((signed, (&len, signature))) = parts else {
        bail!("missing, or cut off");
    };
    if signature.len() != usize::from(len) {
        bail!("it has a wrong length");
    }
    let (identity, expires) = signed.split_at(32);
    if identity != ed25519 {
        bail!("it is for another Ed25519 identity");
    }
    let expires = u32::from_be_bytes(expires.try_into().unwrap());
    if now.as_second() > i64::from(expires) * 3600 {
        bail!("it has expired");
    }
    let digest = Sha256::new().chain_update("Tor TLS RSA/Ed25519 cross-certificate").chain_update(signed).finalize();
    // Tor leaves out the name of the hash.
    if key.verify(Pkcs1v15Sign::new_unprefixed(), &digest, signature).is_err() {
        bail!("it has a wrong signature");
    }
    Ok(())
}

impl Relay {
    /// Fails unless it is known who the relay is, or that does not matter.
    pub(super) fn check_known(&self) -> Result<()> {
        if self.ed25519_id.is_none() && self.rsa_id.is_none() && !self.any_identity {
            bail!("it is not known who the relay is");
        }
        Ok(())
    }

    /// Fails if the identities are not those of the relay. The RSA identity only decides if the
    /// Ed25519 one is not known: its keys are weaker.
    pub(super) fn check(&self, proved: &Identities) -> Result<()> {
        self.check_known()?;
        if let Some(expected) = &self.ed25519_id {
            if expected.ct_ne(&proved.ed25519).into() {
                bail!("the relay has another Ed25519 identity than expected");
            }
            return Ok(());
        }
        let proved = proved.rsa.clone().context("the relay does not prove its RSA identity")?;
        if self.rsa_id.is_some_and(|expected| expected.ct_ne(&proved).into()) {
            bail!("the relay has another RSA identity than expected");
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod testing {
    use std::sync::LazyLock;

    use rsa::PrivateKey;

    use super::*;

    /// Returns the payload of a CERTS cell.
    pub(crate) fn certs_payload(certs: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut payload = vec![certs.len() as u8];
        for (kind, body) in certs {
            payload.push(*kind);
            payload.extend((body.len() as u16).to_be_bytes());
            payload.extend(body);
        }
        payload
    }

    /// Two RSA keys, as it takes a while to make one.
    pub(crate) static KEYS: LazyLock<[PrivateKey; 2]> =
        LazyLock::new(|| [(); 2].map(|()| PrivateKey::new(&mut rand::rng(), 1024).unwrap()));

    pub(crate) fn rsa_id(key: &PrivateKey) -> [u8; 20] {
        Sha1::digest(key.to_public_key().to_pkcs1_der().unwrap().as_bytes()).into()
    }

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let [high, low] = (body.len() as u16).to_be_bytes();
        let head = match body.len() {
            0..0x80 => vec![tag, low],
            0x80..0x100 => vec![tag, 0x81, low],
            _ => vec![tag, 0x82, high, low],
        };
        [head, body].concat()
    }

    fn time(time: Timestamp) -> Vec<u8> {
        der(0x17, &[time.strftime("%y%m%d%H%M%SZ").to_string().as_bytes()])
    }

    /// Makes a certificate of type 2 with a public key in PKCS #1.
    pub(crate) fn rsa_identity_cert(key: &[u8], signer: &PrivateKey, from: Timestamp, until: Timestamp) -> Vec<u8> {
        const RSA: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        const SHA256_WITH_RSA: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
        const EMPTY_NAME: &[u8] = b"\x30\x00";
        let validity = der(0x30, &[&time(from), &time(until)]);
        let key = der(0x30, &[RSA, &der(0x03, &[&[0], key])]);
        let version = b"\xa0\x03\x02\x01\x02";
        let serial = b"\x02\x01\x01";
        let signed = der(0x30, &[version, serial, SHA256_WITH_RSA, EMPTY_NAME, &validity, EMPTY_NAME, &key]);
        let signature = signer.sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&signed)).unwrap();
        der(0x30, &[&signed, SHA256_WITH_RSA, &der(0x03, &[&[0], &signature])])
    }

    pub(crate) const CROSS_CERT_CONTEXT: &str = "Tor TLS RSA/Ed25519 cross-certificate";

    /// Makes a certificate of type 7.
    pub(crate) fn cross_cert(ed25519: &[u8; 32], expires: Timestamp, context: &str, signer: &PrivateKey) -> Vec<u8> {
        let mut cert = ed25519.to_vec();
        cert.extend(((expires.as_second() / 3600) as u32).to_be_bytes());
        let digest = Sha256::digest([context.as_bytes(), &cert].concat());
        let signature = signer.sign(Pkcs1v15Sign::new_unprefixed(), &digest).unwrap();
        cert.push(signature.len() as u8);
        cert.extend(signature);
        cert
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::{BASE64, HEXLOWER};
    use ed25519_dalek::SigningKey;
    use jiff::ToSpan;
    use rsa::PrivateKey;

    use super::testing::*;
    use super::*;
    use crate::internal::torcert::testing::{build, build_with_key};

    // The certificates for the RSA identity of a relay in a private test network, as C Tor
    // 0.4.9.18 sent them at CTOR_TIME, and the identities in its fingerprint files.
    const CTOR_CERT_2: &str = concat!(
        "MIIBvjCCASegAwIBAgIJAMWhYb7JEyJrMA0GCSqGSIb3DQEBCwUAMCExHzAdBgNVBAMMFnd3dy5wZm93aXNrbHZj",
        "c2RyZC5jb20wHhcNMjYxMjExMDAwMDAwWhcNMjcxMjExMDAwMDAwWjAhMR8wHQYDVQQDDBZ3d3cucGZvd2lza2x2Y3NkcmQu",
        "Y29tMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDMRICAZBBoqv1JeoJcPiCPSJ7Aqjx6IH7wHls5kRCieFEHFSuW56Mc",
        "paTi4DH6K8lOj5nIepyqJmj5QoSQyEDC0zNzduhtX1CSpqTNe6/0ac8HeJLIBclp2ADmoaM3rboJ3Yc28fPq9cYKDRC92obT",
        "zaEAD8iXneQFfnT7nTCA/QIDAQABMA0GCSqGSIb3DQEBCwUAA4GBAMDPKANWAdbBJ6MTH390CGI7aeZFNn2lSh65ej8Kaii5",
        "ZuEk3Drj1nN/bNAhLT9bUjoL/0hJG6Cbfphntxk/m3jUy0MZKX/BqG9h1Xiro+LhqIkHZJvyE4hI1E3lf/3mYNDGrJlEcXVV",
        "Wq6F8z4OpNpCbHoknEM15XRjFpGeF9rC"
    );
    const CTOR_CERT_7: &str = concat!(
        "pxs9z3cE7sjSffPfdzLLO8hs8PkGCWa0fmGq1oZjCXgAB6/jgHYwrOocu5HIxFxoaNFXIlNPJDWUUM2F98z9iW4/",
        "dw8HQqiLYCoryl9YXMycolloZAAIMH9/mM92orWSMP6aRIe4PjLaotGhPr5+msbIqMQw/qWEqQntlMc8DCWZtHmCKDQMGwPJ",
        "XmM9H7aO6IgWh5wjbOBClqPHFuvpFQ/JCZx8"
    );
    const CTOR_RSA: &str = "a26e7578e9d0441bb80263c53024b95bc4063c51";
    const CTOR_ED25519: &str = "a71b3dcf7704eec8d27df3df7732cb3bc86cf0f9060966b47e61aad686630978";
    const CTOR_TIME: i64 = 1798073422;

    /// Returns the payload of a CERTS cell with these certificates.
    fn ctor_certs() -> (Vec<u8>, [u8; 32], Timestamp) {
        let decode = |cert: &str| BASE64.decode(cert.as_bytes()).unwrap();
        let payload = certs_payload(&[(2, decode(CTOR_CERT_2)), (7, decode(CTOR_CERT_7))]);
        let ed25519 = HEXLOWER.decode(CTOR_ED25519.as_bytes()).unwrap().try_into().unwrap();
        (payload, ed25519, Timestamp::from_second(CTOR_TIME).unwrap())
    }

    #[test]
    fn rsa_identity_of_ctor() {
        let (payload, ed25519, now) = ctor_certs();
        let id = rsa_identity(&parse_certs_cell(&payload).unwrap(), &ed25519, now).unwrap();
        assert_eq!(HEXLOWER.encode(&id), CTOR_RSA);
    }

    /// Nobody can prove an RSA identity by changing certificates that are for another one.
    #[test]
    fn changed_certificates_prove_nothing() {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let (good, ed25519, now) = ctor_certs();
        let mut rng = StdRng::seed_from_u64(1);
        let mut refused = 0;
        for _ in 0..3000 {
            let mut payload = good.clone();
            for _ in 0..rng.random_range(1..4) {
                let at = rng.random_range(0..payload.len());
                match rng.random_range(0..4) {
                    0 => payload[at] = rng.random(),
                    1 => payload[at] ^= 1 << rng.random_range(0..8),
                    2 => drop(payload.remove(at)),
                    _ => payload.insert(at, rng.random()),
                }
            }
            let result = parse_certs_cell(&payload).and_then(|certs| rsa_identity(&certs, &ed25519, now));
            match result {
                Ok(id) => assert_eq!(HEXLOWER.encode(&id), CTOR_RSA),
                Err(_) => refused += 1,
            }
        }
        assert!(refused > 2500, "refused {refused} of 3000");
    }

    /// Which certificates prove an RSA identity.
    #[test]
    fn rsa_identity_rules() {
        let now: Timestamp = "2026-06-07T08:09:10Z".parse().unwrap();
        let (ed25519, other_ed25519) = ([1; 32], [2; 32]);
        let [key, other] = &*KEYS;
        let long = PrivateKey::new(&mut rand::rng(), 1536).unwrap();
        let public = |key: &PrivateKey| key.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec();
        let identity =
            |from: i64, until: i64| rsa_identity_cert(&public(key), key, now + from.hours(), now + until.hours());
        let signed_with =
            |key: &[u8], signer: &PrivateKey| rsa_identity_cert(key, signer, now - 24.hours(), now + 24.hours());
        let cross = |ed25519: &[u8; 32], hours: i64, context: &str, signer: &PrivateKey| {
            cross_cert(ed25519, now + hours.hours(), context, signer)
        };
        let good2 = identity(-24, 24);
        let good7 = cross(&ed25519, 24, CROSS_CERT_CONTEXT, key);
        let changed = |cert: &[u8], at: usize, by: u8| {
            let mut cert = cert.to_vec();
            cert[at] ^= by;
            cert
        };
        let longer = [&good7[..], &[0]].concat();
        let none = Vec::new;

        for (name, cert2, cert7, want) in [
            ("right", good2.clone(), good7.clone(), true),
            ("clock ahead by less than two days", identity(-9 * 24, -47), good7.clone(), true),
            ("clock ahead by more", identity(-9 * 24, -49), good7.clone(), false),
            ("clock behind by less than 30 days", identity(29 * 24, 99 * 24), good7.clone(), true),
            ("clock behind by more", identity(31 * 24, 99 * 24), good7.clone(), false),
            ("no RSA identity", none(), good7.clone(), false),
            ("unreadable RSA identity", good2[..good2.len() - 1].to_vec(), good7.clone(), false),
            ("RSA identity signed with other key", signed_with(&public(key), other), good7.clone(), false),
            ("RSA identity with changed signature", changed(&good2, good2.len() - 1, 1), good7.clone(), false),
            (
                "identity with 1536 bits",
                signed_with(&public(&long), &long),
                cross(&ed25519, 24, CROSS_CERT_CONTEXT, &long),
                false,
            ),
            ("identity that is no RSA key", signed_with(&[4; 65], key), good7.clone(), false),
            ("no cross-certificate", good2.clone(), none(), false),
            ("cross-certificate without signature", good2.clone(), good7[..36].to_vec(), false),
            ("cross-certificate cut short", good2.clone(), good7[..good7.len() - 1].to_vec(), false),
            ("cross-certificate with more behind", good2.clone(), longer, false),
            ("wrong length of the signature", good2.clone(), changed(&good7, 36, 1), false),
            ("for another Ed25519 identity", good2.clone(), cross(&other_ed25519, 24, CROSS_CERT_CONTEXT, key), false),
            ("expired cross-certificate", good2.clone(), cross(&ed25519, -1, CROSS_CERT_CONTEXT, key), false),
            (
                "cross-certificate from another key",
                good2.clone(),
                cross(&ed25519, 24, CROSS_CERT_CONTEXT, other),
                false,
            ),
            ("signature for another purpose", good2.clone(), cross(&ed25519, 24, "", key), false),
            ("changed expiry", good2.clone(), changed(&good7, 34, 1), false),
            ("changed signature", good2.clone(), changed(&good7, good7.len() - 1, 1), false),
        ] {
            let certs: Certs<'_> = [(7, &cert7[..]), (2, &cert2)].into_iter().filter(|(_, c)| !c.is_empty()).collect();
            let result = rsa_identity(&certs, &ed25519, now);
            assert_eq!(result.is_ok(), want, "{name}: {result:?}");
            if want {
                assert_eq!(result.unwrap(), rsa_id(key), "{name}");
            }
        }
    }

    /// The rules of tor-spec and cert-spec for the Ed25519 identity.
    #[test]
    fn ed25519_identity_rules() {
        let now: Timestamp = "2026-06-07T08:09:10Z".parse().unwrap();
        let (identity, signing) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let tls_cert = b"the certificate for TLS";
        let hash: [u8; 32] = Sha256::digest(tls_cert).into();
        let soon = now + 2.hours();
        let signing_key = signing.verifying_key().to_bytes();
        let cert4 = |cert_type, expires| (4, build_with_key(cert_type, 1, &signing_key, expires, &identity));
        let cert5 =
            |cert_type, key_type, signer: &SigningKey| (5, build(cert_type, key_type, &hash, soon, &[], signer));
        let other_tls = (5, build(5, 3, &[9; 32], soon, &[], &signing));
        let no_key = (4, build(4, 1, &signing_key, soon, &[], &identity));
        let rsa = (2, b"skipped".to_vec());

        for (name, certs, want) in [
            ("well-formed", vec![rsa.clone(), cert4(4, soon), cert5(5, 3, &signing)], true),
            ("type 5 with old key type 1", vec![cert4(4, soon), cert5(5, 1, &signing)], true),
            ("type 5 with key type 2", vec![cert4(4, soon), cert5(5, 2, &signing)], false),
            ("type 5 for another TLS certificate", vec![cert4(4, soon), other_tls], false),
            ("type 5 from another key", vec![cert4(4, soon), cert5(5, 3, &identity)], false),
            ("type 4 without the identity", vec![no_key, cert5(5, 3, &signing)], false),
            ("type 4 has expired", vec![cert4(4, now - 1.hour()), cert5(5, 3, &signing)], false),
            ("other type in place of 4", vec![cert4(12, soon), cert5(5, 3, &signing)], false),
            ("other type in place of 5", vec![cert4(4, soon), cert5(6, 3, &signing)], false),
            ("no type 4", vec![cert5(5, 3, &signing)], false),
            ("no type 5", vec![cert4(4, soon)], false),
            ("two of type 4", vec![cert4(4, soon), cert5(5, 3, &signing), cert4(4, soon)], false),
            ("two of a type that is skipped", vec![rsa.clone(), cert4(4, soon), cert5(5, 3, &signing), rsa], false),
        ] {
            let payload = certs_payload(&certs);
            let result = proved_identities(&payload, tls_cert, now);
            assert_eq!(result.is_ok(), want, "{name}: {result:?}");
            if want {
                assert_eq!(result.unwrap().ed25519, identity.verifying_key().to_bytes());
                for len in 0..payload.len() {
                    assert!(proved_identities(&payload[..len], tls_cert, now).is_err(), "first {len} bytes");
                }
            }
        }
    }
}
