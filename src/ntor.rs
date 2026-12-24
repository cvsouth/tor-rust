//! The client side of the ntor handshake, which sets up the keys for one hop of a circuit.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

const PROTO_ID: &[u8] = b"ntor-curve25519-sha256-1";
const T_KEY: &[u8] = b"ntor-curve25519-sha256-1:key_extract";
const T_MAC: &[u8] = b"ntor-curve25519-sha256-1:mac";
const T_VERIFY: &[u8] = b"ntor-curve25519-sha256-1:verify";
const M_EXPAND: &[u8] = b"ntor-curve25519-sha256-1:key_expand";

/// The length of what the client sends: the node ID, and the public keys of the relay and
/// of the client.
pub(crate) const CLIENT_LEN: usize = 20 + 32 + 32;
/// The length of the answer: the public key of the relay for this handshake, and a hash that
/// proves that it has the keys.
pub(crate) const SERVER_LEN: usize = 32 + 32;

/// The keys for a hop. "Forward" is from the client to the relay.
#[derive(Zeroize, ZeroizeOnDrop, Default, PartialEq)]
pub(crate) struct Keys {
    pub(crate) forward_digest: [u8; 20],
    pub(crate) backward_digest: [u8; 20],
    pub(crate) forward_key: [u8; 16],
    pub(crate) backward_key: [u8; 16],
}

impl Keys {
    /// Takes the keys from the beginning of what a key derivation function has returned.
    pub(crate) fn from_bytes(mut bytes: &[u8]) -> Keys {
        let mut keys = Keys::default();
        for part in
            [&mut keys.forward_digest[..], &mut keys.backward_digest, &mut keys.forward_key, &mut keys.backward_key]
        {
            let (first, rest) = bytes.split_at(part.len());
            part.copy_from_slice(first);
            bytes = rest;
        }
        keys
    }
}

/// Without the keys, which are secret.
impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys")
    }
}

/// A handshake that the client has begun.
pub(crate) struct Handshake {
    /// The SHA-1 of the relay's RSA identity key.
    node_id: [u8; 20],
    /// The onion key of the relay.
    onion_key: PublicKey,
    secret: StaticSecret,
}

impl Handshake {
    pub(crate) fn new(node_id: [u8; 20], onion_key: [u8; 32]) -> Handshake {
        Handshake { node_id, onion_key: onion_key.into(), secret: StaticSecret::random() }
    }

    /// Returns what the client sends to the relay.
    pub(crate) fn client_data(&self) -> [u8; CLIENT_LEN] {
        let mut data = [0; CLIENT_LEN];
        data[..20].copy_from_slice(&self.node_id);
        data[20..52].copy_from_slice(self.onion_key.as_bytes());
        data[52..].copy_from_slice(PublicKey::from(&self.secret).as_bytes());
        data
    }

    /// Checks the answer of the relay and returns the keys.
    pub(crate) fn complete(self, answer: &[u8; SERVER_LEN]) -> Result<Keys> {
        let (server_key, auth) = answer.split_at(32);
        let server_key = PublicKey::from(<[u8; 32]>::try_from(server_key).unwrap());
        let ephemeral = self.secret.diffie_hellman(&server_key);
        let with_onion_key = self.secret.diffie_hellman(&self.onion_key);
        if !ephemeral.was_contributory() || !with_onion_key.was_contributory() {
            return Err(Error::msg("a public key of the relay is of low order"));
        }

        let client_key = PublicKey::from(&self.secret);
        let secret_input = Zeroizing::new(
            [
                ephemeral.as_bytes(),
                with_onion_key.as_bytes(),
                &self.node_id[..],
                self.onion_key.as_bytes(),
                client_key.as_bytes(),
                server_key.as_bytes(),
                PROTO_ID,
            ]
            .concat(),
        );
        let auth_input = [
            &mac(T_VERIFY, &secret_input)[..],
            &self.node_id,
            self.onion_key.as_bytes(),
            server_key.as_bytes(),
            client_key.as_bytes(),
            PROTO_ID,
            b"Server",
        ]
        .concat();
        if mac(T_MAC, &auth_input).ct_ne(auth).into() {
            return Err(Error::msg("the relay has not proved that it has the keys"));
        }

        let mut keys = Zeroizing::new([0; 72]);
        hkdf::Hkdf::<Sha256>::new(Some(T_KEY), &secret_input)
            .expand(M_EXPAND, &mut keys[..])
            .expect("72 bytes are not too many");
        Ok(Keys::from_bytes(&keys[..]))
    }
}

fn mac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// The relay's side of the handshake.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Answers what a client has sent. `onion_key` is the secret one of the relay.
    pub(crate) fn answer(onion_key: &StaticSecret, client: &[u8]) -> ([u8; SERVER_LEN], Keys) {
        let node_id: [u8; 20] = client[..20].try_into().unwrap();
        let onion_public = PublicKey::from(onion_key);
        assert_eq!(&client[20..52], onion_public.as_bytes(), "handshake for another onion key");
        let client_key = PublicKey::from(<[u8; 32]>::try_from(&client[52..84]).unwrap());
        let secret = StaticSecret::random();
        let server_key = PublicKey::from(&secret);

        let secret_input = [
            secret.diffie_hellman(&client_key).as_bytes(),
            onion_key.diffie_hellman(&client_key).as_bytes(),
            &node_id[..],
            onion_public.as_bytes(),
            client_key.as_bytes(),
            server_key.as_bytes(),
            PROTO_ID,
        ]
        .concat();
        let auth_input = [
            &mac(T_VERIFY, &secret_input)[..],
            &node_id,
            onion_public.as_bytes(),
            server_key.as_bytes(),
            client_key.as_bytes(),
            PROTO_ID,
            b"Server",
        ]
        .concat();
        let mut answer = [0; SERVER_LEN];
        answer[..32].copy_from_slice(server_key.as_bytes());
        answer[32..].copy_from_slice(&mac(T_MAC, &auth_input));
        let mut keys = [0; 72];
        hkdf::Hkdf::<Sha256>::new(Some(T_KEY), &secret_input).expand(M_EXPAND, &mut keys).unwrap();
        (answer, Keys::from_bytes(&keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_get_the_same_keys() {
        let onion_key = StaticSecret::random();
        let public = PublicKey::from(&onion_key).to_bytes();
        let handshake = Handshake::new([7; 20], public);
        let client = handshake.client_data();
        assert_eq!((&client[..20], &client[20..52]), (&[7; 20][..], &public[..]));
        assert_ne!(client[52..], [0; 32]);

        let (answer, keys) = testing::answer(&onion_key, &client);
        assert!(handshake.complete(&answer).unwrap() == keys);
        assert_ne!(keys.forward_key, keys.backward_key);
        assert_ne!(keys.forward_digest, keys.backward_digest);
    }

    #[test]
    fn refuses_wrong_answers() {
        let onion_key = StaticSecret::random();
        for changed in [0, 63] {
            let handshake = Handshake::new([7; 20], PublicKey::from(&onion_key).to_bytes());
            let (mut answer, _) = testing::answer(&onion_key, &handshake.client_data());
            answer[changed] ^= 1;
            assert!(handshake.complete(&answer).is_err(), "byte {changed} was changed");
        }
        // Another relay, which has another onion key, cannot answer.
        let handshake = Handshake::new([7; 20], [9; 32]);
        let mut client = handshake.client_data();
        client[20..52].copy_from_slice(PublicKey::from(&onion_key).as_bytes());
        let (answer, _) = testing::answer(&onion_key, &client);
        assert!(handshake.complete(&answer).is_err());
    }

    /// With such keys, everybody would know the shared secrets.
    #[test]
    fn refuses_keys_of_low_order() {
        let onion_key = StaticSecret::random();
        let handshake = Handshake::new([7; 20], PublicKey::from(&onion_key).to_bytes());
        let (mut answer, _) = testing::answer(&onion_key, &handshake.client_data());
        answer[..32].fill(0);
        assert!(handshake.complete(&answer).unwrap_err().to_string().contains("low order"));
        assert!(Handshake::new([7; 20], [0; 32]).complete(&[1; 64]).unwrap_err().to_string().contains("low order"));
    }

    #[test]
    fn labels() {
        assert_eq!(T_KEY, [PROTO_ID, b":key_extract"].concat());
        assert_eq!(T_MAC, [PROTO_ID, b":mac"].concat());
        assert_eq!(T_VERIFY, [PROTO_ID, b":verify"].concat());
        assert_eq!(M_EXPAND, [PROTO_ID, b":key_expand"].concat());
    }
}
