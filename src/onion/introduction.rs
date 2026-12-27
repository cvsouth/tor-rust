//! How a client tells a service where it waits for it, and agrees on keys with it: the handshake
//! hs-ntor (rend-spec).

use aes::cipher::{KeyIvInit, StreamCipher};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use super::intro_point::IntroPoint;
use super::{Aes256Ctr, kdf, mac};
use crate::circuit::{ServiceKeys, link_specifiers};
use crate::descriptor::RelayInfo;
use crate::error::{Result, bail};

const PROTO_ID: &[u8] = b"tor-hs-ntor-curve25519-sha3-256-1";
const T_ENC: &[u8] = b"tor-hs-ntor-curve25519-sha3-256-1:hs_key_extract";
const T_VERIFY: &[u8] = b"tor-hs-ntor-curve25519-sha3-256-1:hs_verify";
const T_MAC: &[u8] = b"tor-hs-ntor-curve25519-sha3-256-1:hs_mac";
const M_EXPAND: &[u8] = b"tor-hs-ntor-curve25519-sha3-256-1:hs_key_expand";

/// How many bytes INTRODUCE1 has for the service. The introduction point would see it if they were
/// not as many as those of C Tor.
const TEXT_LEN: usize = 190;

/// The handshake with a service at one of its introduction points.
pub(super) struct Introduction {
    /// Only for this handshake.
    secret: StaticSecret,
    session: Session,
}

/// What both sides know when the service has got INTRODUCE1.
struct Session {
    auth_key: [u8; 32],
    enc_key: PublicKey,
    client_key: PublicKey,
    /// Of the two keys above.
    shared: SharedSecret,
}

impl Introduction {
    pub(super) fn new(point: &IntroPoint) -> Result<Introduction> {
        Introduction::with_secret(StaticSecret::random(), point.auth_key, point.enc_key.into())
    }

    fn with_secret(secret: StaticSecret, auth_key: [u8; 32], enc_key: PublicKey) -> Result<Introduction> {
        let (client_key, shared) = (PublicKey::from(&secret), agree(&secret, &enc_key)?);
        Ok(Introduction { secret, session: Session { auth_key, enc_key, client_key, shared } })
    }

    /// Returns INTRODUCE1. The client waits at the rendezvous point, which knows it by the cookie.
    pub(super) fn message(&self, subcredential: &[u8; 32], cookie: &[u8; 20], rendezvous_point: &RelayInfo) -> Vec<u8> {
        // C Tor names the rendezvous point like this too.
        let mut specifiers = link_specifiers(rendezvous_point, true);
        if let Some(addr) = rendezvous_point.ipv6 {
            specifiers[0] += 1;
            specifiers.extend([1, 18]);
            specifiers.extend(addr.ip().octets());
            specifiers.extend(addr.port().to_be_bytes());
        }
        let mut text = cookie.to_vec();
        text.push(0); // Extensions
        text.extend([1, 0, 32]); // An ntor key and its length
        text.extend(rendezvous_point.ntor_key);
        text.extend(specifiers);
        text.resize(TEXT_LEN, 0);
        self.seal(subcredential, text)
    }

    /// Encrypts the text for the service.
    fn seal(&self, subcredential: &[u8; 32], mut text: Vec<u8>) -> Vec<u8> {
        let keys = self.session.introduce_keys(subcredential);
        let (key, mac_key) = keys.split_at(32);
        apply_cipher(key, &mut text);
        let mut message = vec![0; 20]; // The key of an older protocol
        message.extend([2, 0, 32]); // An Ed25519 key and its length
        message.extend(self.session.auth_key);
        message.push(0); // Extensions
        message.extend(self.session.client_key.as_bytes());
        message.extend(text);
        message.extend(mac(&[mac_key], &[&message]));
        message
    }

    /// Reads RENDEZVOUS2, the answer of the service, and returns the keys for the circuit to it.
    pub(super) fn finish(self, message: &[u8]) -> Result<ServiceKeys> {
        let [service_key, auth, ..] = message.as_chunks::<32>().0 else {
            bail!("RENDEZVOUS2 is too short: {} bytes", message.len());
        };
        let service_key = PublicKey::from(*service_key);
        let shared = agree(&self.secret, &service_key)?;
        let (right_auth, keys) = self.session.finish(&service_key, &shared);
        if right_auth.ct_ne(auth).into() {
            bail!("the service has not proved that it has the keys");
        }
        Ok(keys)
    }
}

impl Session {
    /// Returns the keys for INTRODUCE1: 32 bytes for the cipher and 32 for the MAC.
    fn introduce_keys(&self, subcredential: &[u8; 32]) -> Zeroizing<[u8; 64]> {
        let (client_key, enc_key) = (self.client_key.as_bytes(), self.enc_key.as_bytes());
        let shared = self.shared.as_bytes();
        kdf(&[shared, &self.auth_key, client_key, enc_key, PROTO_ID, T_ENC, M_EXPAND, subcredential])
    }

    /// Returns what proves that the service has the keys, and the keys for the circuit. `shared` is
    /// the secret of the client's key and the one that the service has for this answer.
    fn finish(&self, service_key: &PublicKey, shared: &SharedSecret) -> ([u8; 32], ServiceKeys) {
        let [enc_key, client_key, service_key] =
            [&self.enc_key, &self.client_key, service_key].map(PublicKey::as_bytes);
        let secret: [&[u8]; _] =
            [shared.as_bytes(), self.shared.as_bytes(), &self.auth_key, enc_key, client_key, service_key, PROTO_ID];
        let verify = mac(&secret, &[T_VERIFY]);
        let auth = mac(&[&verify, &self.auth_key, enc_key, service_key, client_key, PROTO_ID, b"Server"], &[T_MAC]);

        let seed = Zeroizing::new(mac(&secret, &[T_ENC]));
        let keys = kdf::<128>(&[&seed[..], M_EXPAND]);
        let part = |n: usize| keys[32 * n..][..32].try_into().expect("there are 4 parts");
        let keys = ServiceKeys {
            forward_digest: part(0),
            backward_digest: part(1),
            forward_key: part(2),
            backward_key: part(3),
        };
        (auth, keys)
    }
}

/// Returns the shared secret, unless everybody could know it.
fn agree(secret: &StaticSecret, key: &PublicKey) -> Result<SharedSecret> {
    let shared = secret.diffie_hellman(key);
    if !shared.was_contributory() {
        bail!("a public key of the service is of low order");
    }
    Ok(shared)
}

/// Encrypts or decrypts what INTRODUCE1 has for the service.
fn apply_cipher(key: &[u8], text: &mut [u8]) {
    Aes256Ctr::new_from_slices(key, &[0; 16]).expect("the lengths are right").apply_keystream(text);
}

/// The service's part of the handshake.
#[cfg(any(test, fuzzing))]
pub(super) mod testing {
    use super::*;

    /// Reads INTRODUCE1. The key is the secret one of the introduction point. Returns what the
    /// message says, the right RENDEZVOUS2, and the keys.
    pub(crate) fn answer(
        message: &[u8],
        enc_key: &StaticSecret,
        subcredential: &[u8; 32],
    ) -> (Vec<u8>, Vec<u8>, ServiceKeys) {
        let (message, message_mac) = message.split_last_chunk::<32>().unwrap();
        let (header, rest) = message.split_first_chunk::<56>().unwrap();
        let (client_key, text) = rest.split_first_chunk::<32>().unwrap();
        let client_key = PublicKey::from(*client_key);
        let session = Session {
            auth_key: header[23..55].try_into().unwrap(),
            enc_key: PublicKey::from(enc_key),
            client_key,
            shared: enc_key.diffie_hellman(&client_key),
        };
        let keys = session.introduce_keys(subcredential);
        assert_eq!(mac(&[&keys[32..]], &[message]), *message_mac, "INTRODUCE1 is for another service");
        let mut text = text.to_vec();
        apply_cipher(&keys[..32], &mut text);

        let secret = StaticSecret::random();
        let service_key = PublicKey::from(&secret);
        let (auth, keys) = session.finish(&service_key, &secret.diffie_hellman(&client_key));
        (text, [service_key.to_bytes(), auth].concat(), keys)
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXUPPER;

    use super::super::testing::{TestService, relay};
    use super::*;
    use crate::directory::testing::consensus;

    fn hex(text: &str) -> Vec<u8> {
        HEXUPPER.decode(text.as_bytes()).unwrap()
    }

    fn key(text: &str) -> [u8; 32] {
        hex(text).try_into().unwrap()
    }

    fn parts(keys: &ServiceKeys) -> [[u8; 32]; 4] {
        [keys.forward_digest, keys.backward_digest, keys.forward_key, keys.backward_key]
    }

    /// The numbers are those of appendix G of rend-spec.
    #[test]
    fn follows_the_specification() {
        let auth_key = key("34E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F");
        let enc_key = key("8E5127A40E83AABF6493E41F142B6EE3604B85A3961CD7E38D247239AFF71979");
        let subcredential = key("0085D26A9DEBA252263BF0231AEAC59B17CA11BAD8A218238AD6487CBAD68B57");
        let secret = key("60B4D6BF5234DCF87A4E9D7487BDF3F4A69B6729835E825CA29089CFDDA1E341");
        let introduction = Introduction::with_secret(secret.into(), auth_key, enc_key.into()).unwrap();
        let text =
            hex("6BD364C12638DD5C3BE23D76ACA05B04E6CE932C0101000100200DE6130E4FCAC4EDDA24E21220CC3EADAE403EF6B7D1\
             1C8273AC71908DE565450300067F00000113890214F823C4F8CC085C792E0AEE0283FE00AD7520B37D0320728D5DF39B\
             7B7077A0118A900FF4456C382F0041300ACF9C58E51C392795EF87000000000000000000000000000000000000000000\
             00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
        let message =
            hex("000000000000000000000000000000000000000002002034E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF\
             49ACC30FC5D21F00BF04348B46D09AED726F1D66C618FDEA1DE58E8CB8B89738D7356A0C59111D5DADBECCCB38E37830\
             4DCC179D3D9E437B452AF5702CED2CCFEC085BC02C4C175FA446525C1B9D5530563C362FDFFB802DAB8CD9EBC7A5EE17\
             DA62E37DEEB0EB187FBB48C63298B0E83F391B7566F42ADC97C46BA7588278273A44CE96BC68FFDAE31EF5F0913B9A9C\
             7E0F173DBC0BDDCD4ACB4C4600980A7DDD9EAEC6E7F3FA3FC37CD95E5B8BFB3E35717012B78B4930569F895CB349A075\
             38E42309C993223AEA77EF8AEA64F25DDEE97DA623F1AEC0A47F150002150455845C385E5606E41A9A199E7111D54EF2\
             D1A51B7554D8B3692D85AC587FB9E69DF990EFB776D8");
        assert_eq!(introduction.seal(&subcredential, text), message);

        let answer = [
            key("8FBE0DB4D4A9C7FF46701E3E0EE7FD05CD28BE4F302460ADDEEC9E93354EE700"),
            key("4A92E8437B8424D5E5EC279245D5C72B25A0327ACF6DAF902079FCB643D8B208"),
        ];
        let seed = key("4D0C72FE8AFF35559D95ECC18EB5A36883402B28CDFD48C8A530A5A3D7D578DB");
        let keys = introduction.finish(answer.as_flattened()).unwrap();
        assert_eq!(*parts(&keys).as_flattened(), kdf::<128>(&[&seed, M_EXPAND])[..]);
    }

    #[test]
    fn both_sides_get_the_same_keys() {
        let service = TestService::new([relay(1), relay(2)]);
        let consensus = consensus(Vec::new());
        let known = service.service(&consensus);
        let point = |n: usize| service.intro_points[n].info();
        // The order is that of C Tor.
        let ipv4 = [0, 6, 192, 0, 2, 3, 0x23, 0x29];
        let ed25519 = [&[3, 32][..], &[3; 32]].concat();
        let ipv6 = [&[1, 18, 0x20, 0x01, 0x0d, 0xb8][..], &[0; 11], &[1, 0x23, 0x2a]].concat();
        let addr = "[2001:db8::1]:9002".parse().unwrap();
        for (n, rendezvous_point, count, more) in [
            (0, relay(3), 3, &ed25519[..]),
            (1, RelayInfo { ed25519_id: None, ..relay(3) }, 2, &[]),
            (1, RelayInfo { ipv6: Some(addr), ..relay(3) }, 4, &[&ed25519[..], &ipv6].concat()),
        ] {
            let introduction = Introduction::new(&point(n)).unwrap();
            let message = introduction.message(&known.subcredential, &[5; 20], &rendezvous_point);
            assert_eq!(message.len(), 310);
            assert_eq!(message[..56], [&[0; 20][..], &[2, 0, 32], &point(n).auth_key, &[0]].concat());

            let introduced = service.introduce(&consensus, &message);
            let mut text = [&[5; 20][..], &[0, 1, 0, 32], &[3; 32], &[count], &ipv4, &[2, 20], &[3; 20], more].concat();
            text.resize(190, 0);
            assert_eq!(introduced.text, text);

            let keys = introduction.finish(&introduced.answer).unwrap();
            assert_eq!(parts(&keys), parts(&introduced.keys));
        }
        let message = || Introduction::new(&point(0)).unwrap().message(&known.subcredential, &[5; 20], &relay(3));
        assert_ne!(message()[56..88], message()[56..88], "each has its own key");
    }

    #[test]
    fn refuses_wrong_answers() {
        let service = TestService::new([relay(1)]);
        let consensus = consensus(Vec::new());
        let finish = |change: fn(&mut Vec<u8>)| {
            let introduction = Introduction::new(&service.intro_points[0].info()).unwrap();
            let message = introduction.message(&service.service(&consensus).subcredential, &[5; 20], &relay(3));
            let mut answer = service.introduce(&consensus, &message).answer;
            change(&mut answer);
            introduction.finish(&answer)
        };
        assert!(finish(|answer| answer.extend([0; 400])).is_ok(), "the rest does not matter");
        let refuse = |name: &str, change: fn(&mut Vec<u8>), reason: &str| {
            let err = finish(change).err().expect(name).to_string();
            assert!(err.contains(reason), "{name}: {err}");
        };
        refuse("empty", |answer| answer.clear(), "too short");
        refuse("one byte is missing", |answer| answer.truncate(63), "too short");
        refuse("another key", |answer| answer[0] ^= 1, "not proved");
        refuse("wrong proof", |answer| answer[63] ^= 1, "not proved");
        refuse("key of low order", |answer| answer[..32].fill(0), "low order");

        // With such a key, everybody could read the message.
        let point = IntroPoint { relay: relay(1), auth_key: [1; 32], enc_key: [0; 32] };
        assert!(Introduction::new(&point).err().unwrap().to_string().contains("low order"));
    }

    #[test]
    fn labels() {
        assert_eq!(T_ENC, [PROTO_ID, b":hs_key_extract"].concat());
        assert_eq!(T_VERIFY, [PROTO_ID, b":hs_verify"].concat());
        assert_eq!(T_MAC, [PROTO_ID, b":hs_mac"].concat());
        assert_eq!(M_EXPAND, [PROTO_ID, b":hs_key_expand"].concat());
    }
}
