//! RSA keys as the documents of Tor have them.

use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub(crate) struct RsaKey {
    key: PublicKey,
    digest: [u8; 20],
}

impl RsaKey {
    /// Reads a key in the format of PKCS #1.
    pub(crate) fn from_der(der: &[u8]) -> Result<RsaKey> {
        let key = PublicKey::from_pkcs1_der(der).map_err(|_| Error::msg("not a valid RSA key"))?;
        Ok(RsaKey { key, digest: Sha1::digest(der).into() })
    }

    /// The SHA-1 of the key, which is its name in Tor.
    pub(crate) fn digest(&self) -> [u8; 20] {
        self.digest
    }

    /// How long the key is.
    pub(crate) fn bits(&self) -> u32 {
        self.key.n().bit_width()
    }

    /// Checks the signature of something that has the given hash. Its padding is that of PKCS #1
    /// v1.5, but as always in Tor, it does not say which hash that is.
    pub(crate) fn verify(&self, hash: &[u8], signature: &[u8]) -> Result<()> {
        self.check(Pkcs1v15Sign::new_unprefixed(), hash, signature)
    }

    /// Checks a signature that says that the hash is a SHA-256, like those of certificates for
    /// TLS.
    pub(crate) fn verify_x509(&self, sha256: &[u8], signature: &[u8]) -> Result<()> {
        self.check(Pkcs1v15Sign::new::<Sha256>(), sha256, signature)
    }

    fn check(&self, padding: Pkcs1v15Sign, hash: &[u8], signature: &[u8]) -> Result<()> {
        self.key.verify(padding, hash, signature).map_err(|_| Error::msg("the RSA signature is wrong"))
    }
}

#[cfg(any(test, fuzzing))]
pub(crate) mod testing {
    use std::sync::Mutex;

    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::{Pkcs1v15Sign, PrivateKey};

    /// Returns the same key for the same number, also in the processes that tests start. It is as
    /// short as those of relays.
    pub(crate) fn private_key(number: usize) -> PrivateKey {
        static KEYS: Mutex<Vec<PrivateKey>> = Mutex::new(Vec::new());
        let mut keys = KEYS.lock().unwrap();
        while keys.len() <= number {
            let mut rng = StdRng::seed_from_u64(keys.len() as u64);
            keys.push(PrivateKey::new(&mut rng, 1024).unwrap());
        }
        keys[number].clone()
    }

    /// Returns the public key in the format of PKCS #1.
    pub(crate) fn public_der(key: &PrivateKey) -> Vec<u8> {
        key.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec()
    }

    pub(crate) fn sign(key: &PrivateKey, hash: &[u8]) -> Vec<u8> {
        key.sign(Pkcs1v15Sign::new_unprefixed(), hash).unwrap()
    }
}
