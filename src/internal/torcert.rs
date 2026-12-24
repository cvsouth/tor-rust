//! Reads the Ed25519 certificates of cert-spec, with which relays sign their keys.

use ed25519_dalek::{Signature, VerifyingKey};
use jiff::Timestamp;

use crate::error::{Error, Result, bail};

const SIGNATURE_LEN: usize = 64;
/// The type of the extension that has the key which signed the certificate.
const SIGNED_WITH_KEY: u8 = 0x04;
/// The flag of an extension without which the certificate must not be used.
const AFFECTS_VALIDATION: u8 = 0x01;

/// A certificate. Nothing about it has been checked before [`Cert::verify`].
pub(crate) struct Cert<'a> {
    pub(crate) cert_type: u8,
    pub(crate) key_type: u8,
    pub(crate) certified_key: [u8; 32],
    /// The key that has signed it, if the certificate says which.
    pub(crate) signing_key: Option<[u8; 32]>,
    /// When it expires, in hours since 1970.
    expires: u32,
    signed: &'a [u8],
    signature: [u8; SIGNATURE_LEN],
}

impl Cert<'_> {
    /// Reads a certificate, which is all of `data`.
    pub(crate) fn parse(data: &[u8]) -> Result<Cert<'_>> {
        let Some((signed, signature)) = data.split_last_chunk::<SIGNATURE_LEN>() else {
            bail!("certificate is too short: {} bytes", data.len());
        };
        let mut rest = signed;
        let mut cut_off = || Error::msg("certificate is cut off");
        let [version, cert_type] = take(&mut rest).ok_or_else(&mut cut_off)?;
        if version != 1 {
            bail!("certificate has the unknown version {version}");
        }
        let expires = u32::from_be_bytes(take(&mut rest).ok_or_else(&mut cut_off)?);
        let [key_type] = take(&mut rest).ok_or_else(&mut cut_off)?;
        let certified_key = take(&mut rest).ok_or_else(&mut cut_off)?;

        let mut signing_key = None;
        let [extensions] = take(&mut rest).ok_or_else(&mut cut_off)?;
        for _ in 0..extensions {
            let [len_high, len_low, kind, flags] = take(&mut rest).ok_or_else(&mut cut_off)?;
            let len = u16::from_be_bytes([len_high, len_low]).into();
            let (body, after) = rest.split_at_checked(len).ok_or_else(&mut cut_off)?;
            rest = after;
            if kind == SIGNED_WITH_KEY {
                let Ok(key) = body.try_into() else {
                    bail!("signing key in certificate has {len} bytes");
                };
                if signing_key.replace(key).is_some() {
                    bail!("certificate has two signing keys");
                }
            } else if flags & AFFECTS_VALIDATION != 0 {
                bail!("certificate has an unknown extension that matters: type {kind}");
            }
        }
        if !rest.is_empty() {
            bail!("certificate has {} bytes too many", rest.len());
        }
        Ok(Cert { cert_type, key_type, certified_key, signing_key, expires, signed, signature: *signature })
    }

    /// Checks that the key has signed the certificate, and that it has not expired.
    pub(crate) fn verify(&self, key: &[u8; 32], now: Timestamp) -> Result<()> {
        if now.as_second() > i64::from(self.expires) * 3600 {
            return Err(Error::msg("certificate has expired"));
        }
        let key = VerifyingKey::from_bytes(key).map_err(|_| Error::msg("signing key of certificate is not valid"))?;
        key.verify_strict(self.signed, &Signature::from_bytes(&self.signature))
            .map_err(|_| Error::msg("certificate has a wrong signature"))
    }

    /// Checks the certificate with the key that it has, and returns that.
    pub(crate) fn verify_with_own_key(&self, now: Timestamp) -> Result<[u8; 32]> {
        let key = self.signing_key.ok_or(Error::msg("certificate does not say which key has signed it"))?;
        self.verify(&key, now)?;
        Ok(key)
    }
}

/// Takes bytes from the beginning, unless there are too few.
fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = from.split_first_chunk()?;
    *from = rest;
    Some(*first)
}

#[cfg(test)]
pub(crate) mod testing {
    use ed25519_dalek::{Signature, Signer, SigningKey};
    use jiff::Timestamp;

    /// An extension: its type, its flags and what is in it.
    pub(crate) type Extension<'a> = (u8, u8, &'a [u8]);

    /// Returns a certificate. The time when it expires is rounded down to a full hour.
    pub(crate) fn build(
        cert_type: u8,
        key_type: u8,
        certified: &[u8; 32],
        expires: Timestamp,
        extensions: &[Extension<'_>],
        signer: &impl Signer<Signature>,
    ) -> Vec<u8> {
        let mut cert = vec![1, cert_type];
        cert.extend(((expires.as_second() / 3600) as u32).to_be_bytes());
        cert.push(key_type);
        cert.extend(certified);
        cert.push(extensions.len() as u8);
        for (kind, flags, body) in extensions {
            cert.extend((body.len() as u16).to_be_bytes());
            cert.extend([*kind, *flags]);
            cert.extend(*body);
        }
        sign(cert, signer)
    }

    /// Returns a certificate that has the key which signed it.
    pub(crate) fn build_with_key(
        cert_type: u8,
        key_type: u8,
        certified: &[u8; 32],
        expires: Timestamp,
        signer: &SigningKey,
    ) -> Vec<u8> {
        build(cert_type, key_type, certified, expires, &[(4, 0, signer.verifying_key().as_bytes())], signer)
    }

    pub(super) fn sign(mut cert: Vec<u8>, signer: &impl Signer<Signature>) -> Vec<u8> {
        cert.extend(signer.sign(&cert).to_bytes());
        cert
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use jiff::ToSpan;

    use super::testing::{Extension, build, build_with_key, sign};
    use super::*;

    const CERTIFIED: [u8; 32] = [5; 32];

    fn now() -> Timestamp {
        "2026-01-02T03:00:00Z".parse().unwrap()
    }

    #[test]
    fn reads_and_verifies() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let data = build_with_key(4, 1, &CERTIFIED, now() + 1.hours(), &signer);
        let cert = Cert::parse(&data).unwrap();
        assert_eq!((cert.cert_type, cert.key_type, cert.certified_key), (4, 1, CERTIFIED));
        assert_eq!(cert.verify_with_own_key(now()).unwrap(), signer.verifying_key().to_bytes());
        cert.verify(signer.verifying_key().as_bytes(), now()).unwrap();
        cert.verify(&[1; 32], now()).unwrap_err();
    }

    #[test]
    fn expires() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let data = build_with_key(4, 1, &CERTIFIED, now(), &signer);
        let cert = Cert::parse(&data).unwrap();
        cert.verify_with_own_key(now()).unwrap();
        assert!(cert.verify_with_own_key(now() + 1.second()).unwrap_err().to_string().contains("expired"));
    }

    #[test]
    fn needs_the_right_signature() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let good = build_with_key(4, 1, &CERTIFIED, now(), &signer);
        for changed in [1, 7, good.len() - 65, good.len() - 1] {
            let mut data = good.clone();
            data[changed] ^= 1;
            let refused = Cert::parse(&data).and_then(|cert| cert.verify_with_own_key(now())).is_err();
            assert!(refused, "byte {changed} was changed");
        }
        let without_key = build(4, 1, &CERTIFIED, now(), &[], &signer);
        let cert = Cert::parse(&without_key).unwrap();
        cert.verify(signer.verifying_key().as_bytes(), now()).unwrap();
        cert.verify_with_own_key(now()).unwrap_err();
    }

    /// What is refused here, C Tor refuses too.
    #[test]
    fn extensions() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let key = signer.verifying_key().to_bytes();
        let accepts =
            |extensions: &[Extension<'_>]| Cert::parse(&build(4, 1, &CERTIFIED, now(), extensions, &signer)).is_ok();
        assert!(accepts(&[]));
        assert!(accepts(&[(4, 0, &key), (0xfe, 0, &[1, 2, 3])]), "unknown extension that does not matter");
        assert!(accepts(&[(0xfe, 2, &[]), (4, 1, &key)]));
        assert!(!accepts(&[(4, 0, &key), (0xff, 1, &[1, 2, 3])]), "unknown extension that matters");
        assert!(!accepts(&[(4, 0, &key), (4, 0, &key)]), "two signing keys");
        assert!(!accepts(&[(4, 0, &key[..31])]), "short signing key");
    }

    #[test]
    fn needs_the_right_length() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let good = build_with_key(4, 1, &CERTIFIED, now(), &signer);
        for len in 0..good.len() {
            assert!(Cert::parse(&good[..len]).is_err(), "the first {len} bytes");
        }
        let mut longer = good[..good.len() - 64].to_vec();
        longer.push(0);
        assert!(Cert::parse(&sign(longer, &signer)).is_err(), "a byte behind the extensions");
    }
}
