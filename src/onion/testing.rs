//! An onion service, for tests.

use aes::cipher::{KeyIvInit, StreamCipher};
use data_encoding::{BASE64, BASE64_NOPAD};
use ed25519_dalek::{Signer, SigningKey};
use jiff::ToSpan;
use x25519_dalek::{PublicKey, StaticSecret};

use super::address::testing::encode_address;
use super::descriptor::{DESCRIPTOR_SIGNING, FIRST, LayerKeys, SECOND, SIGNATURE_PREFIX};
use super::intro_point::{AUTH_KEY, ENC_KEY, IntroPoint};
use super::introduction::testing::answer;
use super::service::Service;
use super::service::testing::BlindedKey;
use super::*;
use crate::circuit::{ServiceKeys, link_specifiers};
use crate::descriptor::RelayInfo;
use crate::descriptor::testing::ed25519_key;
use crate::directory::Consensus;
use crate::internal::clock;
use crate::internal::document::items;
use crate::internal::document::testing::object;
use crate::internal::torcert::testing::{build, build_with_key};

/// An onion service. A test changes a part of it.
pub(crate) struct TestService {
    identity: SigningKey,
    /// Signs the descriptor, and the certificates in it.
    pub(crate) signing: SigningKey,
    pub(crate) revision: u64,
    pub(crate) intro_points: Vec<TestIntroPoint>,
    /// The public keys of the clients that it lets in. If there are none, it lets in everybody.
    pub(crate) clients: Vec<PublicKey>,
}

/// An introduction point of a service.
pub(crate) struct TestIntroPoint {
    /// Clients refuse those with an address of a local network.
    pub(crate) relay: RelayInfo,
    pub(crate) auth_key: [u8; 32],
    pub(crate) enc_key: StaticSecret,
}

/// What a service does when it gets INTRODUCE1.
pub(crate) struct Introduced {
    /// What the client says: its cookie, the key of the rendezvous point and which relay that is.
    pub(crate) text: Vec<u8>,
    /// RENDEZVOUS2, as the client gets it.
    pub(crate) answer: Vec<u8>,
    pub(crate) keys: ServiceKeys,
}

/// Without this secret, clients cannot read the descriptor of a service that has `clients`.
pub(super) const COOKIE: [u8; 16] = [7; 16];

impl TestService {
    /// Returns a service with these introduction points, which has not existed before.
    pub(crate) fn new(relays: impl IntoIterator<Item = RelayInfo>) -> TestService {
        TestService {
            identity: SigningKey::from_bytes(&rand::random()),
            signing: SigningKey::from_bytes(&rand::random()),
            revision: 42,
            intro_points: relays.into_iter().map(TestIntroPoint::new).collect(),
            clients: Vec::new(),
        }
    }

    /// Gives it keys that depend on a number.
    pub(super) fn set_keys(&mut self, number: u8) {
        (self.identity, self.signing) = (ed25519_key(number), ed25519_key(number + 1));
    }

    pub(crate) fn address(&self) -> String {
        encode_address(self.identity.verifying_key().as_bytes())
    }

    /// Returns the descriptor for the time period of the consensus.
    pub(crate) fn descriptor(&self, consensus: &Consensus) -> String {
        self.sign(&self.outer_layer(consensus, &self.first_layer(consensus, &self.second_layer())))
    }

    /// Returns what clients that have the consensus and the address know about it.
    pub(super) fn service(&self, consensus: &Consensus) -> Service {
        Service::new(&decode_address(&self.address()).unwrap(), consensus).unwrap()
    }

    pub(super) fn second_layer(&self) -> String {
        let points: String = self.intro_points.iter().map(|point| point.text(&self.signing)).collect();
        format!("create2-formats 2\nflow-control 1-2 31\n{points}")
    }

    pub(super) fn first_layer(&self, consensus: &Consensus, second: &str) -> String {
        let service = self.service(consensus);
        let ephemeral = StaticSecret::random();
        let key = BASE64_NOPAD.encode(PublicKey::from(&ephemeral).as_bytes());
        let mut text = format!("desc-auth-type x25519\ndesc-auth-ephemeral-key {key}\n");
        for _ in self.clients.len()..16 {
            text += &auth_client(&rand::random(), &rand::random());
        }
        for client in &self.clients {
            text += &auth_client(&kdf(&[&service.subcredential, ephemeral.diffie_hellman(client).as_bytes()]), &COOKIE);
        }
        let cookie = if self.clients.is_empty() { &[][..] } else { &COOKIE };
        text + "encrypted\n" + &self.encrypt(&service, cookie, SECOND, second)
    }

    /// Returns all of the descriptor other than the signature.
    pub(super) fn outer_layer(&self, consensus: &Consensus, first: &str) -> String {
        let (cert, revision) = (self.cert(consensus), self.revision);
        let message = self.encrypt(&self.service(consensus), &[], FIRST, first);
        format!(
            "hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n{cert}\
             revision-counter {revision}\nsuperencrypted\n{message}"
        )
    }

    /// Returns the certificate for the key that signs the descriptor.
    pub(super) fn cert(&self, consensus: &Consensus) -> String {
        let cert = build(
            DESCRIPTOR_SIGNING,
            1,
            self.signing.verifying_key().as_bytes(),
            clock::now() + 54.hours(),
            &[(4, 0, &self.service(consensus).blinded_key)],
            &BlindedKey::new(&self.identity, consensus),
        );
        object("ED25519 CERT", &cert)
    }

    pub(super) fn sign(&self, text: &str) -> String {
        let signature = self.signing.sign(&[SIGNATURE_PREFIX, text.as_bytes()].concat());
        format!("{text}signature {}\n", BASE64_NOPAD.encode(&signature.to_bytes()))
    }

    pub(super) fn encrypt(&self, service: &Service, cookie: &[u8], label: &str, text: &str) -> String {
        let salt = rand::random();
        let keys = LayerKeys::new(service, self.revision, cookie, &salt, label);
        // C Tor and others leave out the last line break. The rest is padding.
        let mut encrypted = [text.trim_end().as_bytes(), &[0; 100]].concat();
        keys.apply(&mut encrypted);
        let mac = keys.mac(&salt, &encrypted);
        object("MESSAGE", &[&salt[..], &encrypted, &mac].concat())
    }

    /// Reads INTRODUCE1 from a client of the consensus, and answers.
    pub(crate) fn introduce(&self, consensus: &Consensus, message: &[u8]) -> Introduced {
        let point = self.intro_points.iter().find(|point| point.auth_key == message[23..55]);
        let enc_key = &point.expect("INTRODUCE1 is for one of the introduction points").enc_key;
        let (text, answer, keys) = answer(message, enc_key, &self.service(consensus).subcredential);
        Introduced { text, answer, keys }
    }
}

impl TestIntroPoint {
    pub(crate) fn new(relay: RelayInfo) -> TestIntroPoint {
        TestIntroPoint { relay, auth_key: rand::random(), enc_key: StaticSecret::random() }
    }

    /// Returns what clients learn about it.
    pub(super) fn info(&self) -> IntroPoint {
        IntroPoint {
            relay: self.relay.clone(),
            auth_key: self.auth_key,
            enc_key: PublicKey::from(&self.enc_key).to_bytes(),
        }
    }

    /// Returns what a descriptor says about it.
    pub(super) fn text(&self, signing: &SigningKey) -> String {
        let specifiers = BASE64.encode(&link_specifiers(&self.relay, true));
        let enc_key = PublicKey::from(&self.enc_key);
        let cert = |cert_type, key| {
            object("ED25519 CERT", &build_with_key(cert_type, 1, key, clock::now() + 54.hours(), signing))
        };
        format!(
            "introduction-point {specifiers}\nonion-key ntor {}\nauth-key\n{}enc-key ntor {}\nenc-key-cert\n{}",
            BASE64.encode(&self.relay.ntor_key),
            cert(AUTH_KEY, &self.auth_key),
            BASE64.encode(enc_key.as_bytes()),
            cert(ENC_KEY, enc_key.as_bytes()),
        )
    }
}

/// Returns a line for a client. The keys are 8 bytes that name the client and 32 for the cipher.
pub(super) fn auth_client(keys: &[u8; 40], cookie: &[u8; 16]) -> String {
    let (id, key) = keys.split_at(8);
    let iv: [u8; 16] = rand::random();
    let mut cookie = *cookie;
    Aes256Ctr::new_from_slices(key, &iv).unwrap().apply_keystream(&mut cookie);
    let [id, iv, cookie] = [id, &iv, &cookie].map(|field| BASE64_NOPAD.encode(field));
    format!("auth-client {id} {iv} {cookie}\n")
}

/// Returns a relay that can be an introduction point.
pub(crate) fn relay(number: u8) -> RelayInfo {
    RelayInfo {
        rsa_id: [number; 20],
        ed25519_id: Some([number; 32]),
        ntor_key: [number; 32],
        addr: format!("192.0.2.{number}:9001").parse().unwrap(),
        ipv6: None,
    }
}

/// Replaces the first item that has this keyword.
pub(super) fn with_item(text: &str, keyword: &str, new: &str) -> String {
    let start = |found: &str| found.as_ptr() as usize - text.as_ptr() as usize;
    let mut items = items(text).map(Result::unwrap).skip_while(|item| item.keyword != keyword);
    let old = start(items.next().expect("there is such an item").keyword);
    let next = items.next().map_or(text.len(), |item| start(item.keyword));
    [&text[..old], new, &text[next..]].concat()
}
