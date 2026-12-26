//! The descriptor of a service, which says how to reach it. It is encrypted twice: for those who
//! know the address, and in that for those whom the service lets in.

use aes::cipher::{KeyIvInit, StreamCipher};
use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::intro_point::{self, IntroPoint};
use super::service::Service;
use super::{Aes256Ctr, kdf, mac};
use crate::descriptor::verify_cert;
use crate::error::{Error, Result, bail, into_error};
use crate::internal::clock;
use crate::internal::document::{self, Item, base64_array, items};

/// The onion service only lets in clients that have a key for it, and there is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the onion service only lets in clients that have a key for it, and this client has none")]
pub struct NeedsClientKey;

/// The onion service only lets in clients that have a key for it, and does not know the one that
/// there is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the onion service does not accept the key that this client has for it")]
pub struct WrongClientKey;

into_error!(NeedsClientKey, WrongClientKey);

/// The type of the certificate for the key that signs descriptors (cert-spec).
pub(super) const DESCRIPTOR_SIGNING: u8 = 0x08;
/// This is before the text when a descriptor is signed.
pub(super) const SIGNATURE_PREFIX: &[u8] = b"Tor onion service descriptor sig v3";

/// The labels of the layers.
pub(super) const FIRST: &str = "hsdir-superencrypted-data";
pub(super) const SECOND: &str = "hsdir-encrypted-data";

/// A descriptor that the service has made. It is still encrypted.
pub(super) struct Descriptor<'a> {
    service: &'a Service,
    /// Of two descriptors for the same time period, the newer one has the higher number.
    pub(super) revision: u64,
    signing_key: [u8; 32],
    layer: Layer,
}

impl<'a> Descriptor<'a> {
    /// Checks that the service has made this descriptor. Nothing else shows that: everybody who
    /// knows the address can encrypt one.
    pub(super) fn verify(document: &[u8], service: &'a Service) -> Result<Descriptor<'a>> {
        let text = document::text(document);
        if !text.starts_with("hs-descriptor 3\n") {
            bail!("not the descriptor of an onion service, or of an unknown version");
        }
        const SIGNATURE: &str = "\nsignature ";
        let Some(end) = text.find(SIGNATURE) else { bail!("the descriptor has no signature") };
        let Some(signature) = base64_array(&text[end + SIGNATURE.len()..]) else {
            bail!("signature: malformed, or not at the end");
        };

        let (mut lifetime, mut cert, mut revision, mut layer) = (None, None, None, None);
        for item in items(&text[..=end]) {
            let item = item?;
            match item.keyword {
                "descriptor-lifetime" => item.only_once(&mut lifetime, ())?, // Only for HSDirs
                "descriptor-signing-key-cert" => {
                    let keys = verify_cert(&item, "ED25519 CERT", DESCRIPTOR_SIGNING, clock::now())?;
                    item.only_once(&mut cert, keys)?;
                }
                "revision-counter" => {
                    let number = item.args.parse().map_err(|_| item.error("not a number"))?;
                    item.only_once(&mut revision, number)?;
                }
                "superencrypted" => item.only_once(&mut layer, Layer::read(&item)?)?,
                _ => {}
            }
        }
        let (Some(()), Some((signer, signing_key)), Some(revision), Some(layer)) = (lifetime, cert, revision, layer)
        else {
            bail!("the descriptor is not complete");
        };
        if signer != service.blinded_key {
            bail!("the descriptor is from another service");
        }
        let signed = [SIGNATURE_PREFIX, &document[..=end]].concat();
        VerifyingKey::from_bytes(&signing_key)
            .and_then(|key| key.verify_strict(&signed, &Signature::from_bytes(&signature)))
            .map_err(|_| Error::msg("the descriptor has a wrong signature"))?;
        Ok(Descriptor { service, revision, signing_key, layer })
    }

    /// Decrypts the descriptor and returns the introduction points, of which there is at least
    /// one. If the service only lets in clients that have a key for it, this calls `client_key`
    /// for that, and the error is [`NeedsClientKey`] or [`WrongClientKey`] if it does not help.
    ///
    /// C Tor also uses a key that is not needed. A service that anybody can visit could then keep
    /// out a client whose public key it knows, and so recognize it.
    pub(super) fn open(&self, client_key: impl FnOnce() -> Option<StaticSecret>) -> Result<Vec<IntroPoint>> {
        intro_point::read_all(&self.second_layer(client_key)?, &self.signing_key)
    }

    fn second_layer(&self, client_key: impl FnOnce() -> Option<StaticSecret>) -> Result<String> {
        let text = self.decrypt(&self.layer, &[], FIRST).ok_or(Error::msg("the descriptor cannot be decrypted"))?;
        // After other errors than those about the key, clients ask further relays for the
        // descriptor, which the service may see. So nothing after this can fail in another way
        // because there is a key, or because there is none.
        let first = FirstLayer::read(&text)?;
        let decrypt = |cookie: &[u8]| self.decrypt(&first.encrypted, cookie, SECOND);
        if let Some(text) = decrypt(&[]) {
            return Ok(text);
        }
        let key = client_key().ok_or(NeedsClientKey)?;
        let cookie = first.cookie(&key, &self.service.subcredential);
        Ok(cookie.and_then(|cookie| decrypt(&cookie[..])).ok_or(WrongClientKey)?)
    }

    /// Returns the text of a layer, or nothing if the keys are wrong.
    fn decrypt(&self, layer: &Layer, cookie: &[u8], label: &str) -> Option<String> {
        let keys = LayerKeys::new(self.service, self.revision, cookie, &layer.salt, label);
        if keys.mac(&layer.salt, &layer.encrypted).ct_ne(&layer.mac).into() {
            return None;
        }
        let mut text = layer.encrypted.clone();
        keys.apply(&mut text);
        let padding = text.iter().position(|byte| *byte == 0).unwrap_or(text.len());
        Some(document::text(&text[..padding]).into_owned())
    }
}

/// An encrypted layer.
struct Layer {
    salt: [u8; 16],
    encrypted: Vec<u8>,
    mac: [u8; 32],
}

impl Layer {
    fn read(item: &Item<'_>) -> Result<Layer> {
        let message = item.object("MESSAGE")?;
        let parts = message.split_first_chunk().and_then(|(salt, rest)| Some((salt, rest.split_last_chunk()?)));
        let Some((salt, (encrypted, mac))) = parts else { return Err(item.error("too short")) };
        Ok(Layer { salt: *salt, encrypted: encrypted.to_vec(), mac: *mac })
    }
}

/// The keys of a layer: 32 bytes for the cipher, 16 for its counter and 32 for the MAC.
pub(super) struct LayerKeys(Zeroizing<[u8; 80]>);

impl LayerKeys {
    pub(super) fn new(service: &Service, revision: u64, cookie: &[u8], salt: &[u8; 16], label: &str) -> LayerKeys {
        let Service { blinded_key, subcredential } = service;
        LayerKeys(kdf(&[blinded_key, cookie, subcredential, &revision.to_be_bytes(), salt, label.as_bytes()]))
    }

    pub(super) fn mac(&self, salt: &[u8; 16], encrypted: &[u8]) -> [u8; 32] {
        mac(&[&self.0[48..]], &[&(salt.len() as u64).to_be_bytes(), salt, encrypted])
    }

    /// Encrypts or decrypts.
    pub(super) fn apply(&self, data: &mut [u8]) {
        Aes256Ctr::new_from_slices(&self.0[..32], &self.0[32..48])
            .expect("the lengths are right")
            .apply_keystream(data);
    }
}

/// What is in the first layer.
struct FirstLayer {
    /// The service has it only for this descriptor.
    ephemeral_key: PublicKey,
    clients: Vec<AuthClient>,
    /// The second layer.
    encrypted: Layer,
}

/// The cookie, a secret without which the second layer cannot be decrypted, for one client. If the
/// service lets in everybody, there are some with random content.
struct AuthClient {
    id: [u8; 8],
    iv: [u8; 16],
    encrypted_cookie: [u8; 16],
}

impl FirstLayer {
    fn read(text: &str) -> Result<FirstLayer> {
        let (mut auth_type, mut ephemeral_key, mut clients, mut encrypted) = (None, None, Vec::new(), None);
        for item in items(text) {
            let item = item?;
            let malformed = || item.error("malformed");
            match item.keyword {
                "desc-auth-type" => item.only_once(&mut auth_type, item.word(0))?,
                "desc-auth-ephemeral-key" => {
                    let key: [u8; 32] = base64_array(item.word(0)).ok_or_else(malformed)?;
                    item.only_once(&mut ephemeral_key, key.into())?;
                }
                "auth-client" => clients.push(AuthClient::read(&item).ok_or_else(malformed)?),
                "encrypted" => item.only_once(&mut encrypted, Layer::read(&item)?)?,
                _ => {}
            }
        }
        match (auth_type, ephemeral_key, encrypted) {
            (Some("x25519"), Some(ephemeral_key), Some(encrypted)) => {
                Ok(FirstLayer { ephemeral_key, clients, encrypted })
            }
            _ => bail!("the first layer is not complete, or has an unknown desc-auth-type"),
        }
    }

    /// Returns the cookie, if the service lets in the client with this key.
    fn cookie(&self, key: &StaticSecret, subcredential: &[u8; 32]) -> Option<Zeroizing<[u8; 16]>> {
        let shared = key.diffie_hellman(&self.ephemeral_key);
        if !shared.was_contributory() {
            return None; // It is the same for every client, so there is none that it is for
        }
        let keys = kdf::<40>(&[subcredential, shared.as_bytes()]);
        let (id, key) = keys.split_at(8);
        let client = self.clients.iter().find(|client| client.id.ct_eq(id).into())?;
        let mut cookie = Zeroizing::new(client.encrypted_cookie);
        Aes256Ctr::new_from_slices(key, &client.iv).expect("the lengths are right").apply_keystream(&mut cookie[..]);
        Some(cookie)
    }
}

impl AuthClient {
    fn read(item: &Item<'_>) -> Option<AuthClient> {
        Some(AuthClient {
            id: base64_array(item.word(0))?,
            iv: base64_array(item.word(1))?,
            encrypted_cookie: base64_array(item.word(2))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::{BASE64_NOPAD, HEXLOWER_PERMISSIVE};
    use ed25519_dalek::Signer;
    use jiff::{SignedDuration, Timestamp, ToSpan};

    use super::super::decode_address;
    use super::super::testing::{TestService, auth_client, relay, with_item};
    use super::*;
    use crate::descriptor::RelayInfo;
    use crate::descriptor::testing::ed25519_key;
    use crate::directory::Consensus;
    use crate::directory::testing::consensus;
    use crate::internal::clock::fake;
    use crate::internal::document::testing::object;
    use crate::internal::torcert::testing::{build, build_with_key};

    /// Two that C Tor has made. They and their keys are from Arti's crates/tor-netdoc. The second
    /// one is for certain clients.
    const REAL: &[u8] = include_bytes!("../../testdata/hsdesc1.txt");
    const REAL_FOR_CLIENTS: &[u8] = include_bytes!("../../testdata/hsdesc2.txt");

    /// 0 as a key.
    const ZERO: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        HEXLOWER_PERMISSIVE.decode(text.as_bytes()).unwrap().try_into().unwrap()
    }

    /// Sets the clock and returns a consensus of that time.
    fn at(time: &str) -> (Consensus, fake::Reset) {
        let time: Timestamp = time.parse().unwrap();
        let mut consensus = Consensus::default();
        consensus.valid_after = time;
        (consensus, fake::set(time))
    }

    fn no_key() -> Option<StaticSecret> {
        panic!("the service needs no key")
    }

    #[test]
    fn reads_real_descriptor() {
        let (_, _clock) = at("2023-01-23T15:00:00Z");
        let service = Service {
            blinded_key: hex("43cc0d62fc6252f578705ca645a46109e265290343b1137e90189744b20b3f2d"),
            subcredential: hex("78210A0D2C72BB7A0CAF606BCD938B9A3696894FDDDBC3B87D424753A7E3DF37"),
        };
        let descriptor = Descriptor::verify(REAL, &service).unwrap();
        assert_eq!(descriptor.revision, 19655750);

        let text = descriptor.second_layer(no_key).unwrap();
        let points = text.split("\nintroduction-point ").skip(1);
        let points: Vec<_> = points.map(|text| IntroPoint::read(text, &descriptor.signing_key).unwrap()).collect();
        assert_eq!(points.len(), 3);
        let first = IntroPoint {
            relay: RelayInfo {
                rsa_id: hex("d1b98673d8d1120c7b62edf3a5e3547e7115e41f"),
                ed25519_id: Some(hex("c203d5f763ba6f806ac3fe2f0ca98834a4efb5f9ce22aa22c6bd296dd5511ca7")),
                ntor_key: hex("553bf9f9e1979d6f5d5d7d20bb3fe7272e32e22b6e86e35c76a7ca8a377e402f"),
                addr: "127.0.0.1:5003".parse().unwrap(),
                ipv6: None,
            },
            auth_key: hex("7d40e272a9ad698100d405a16fce9d775b064191dfbd48a9ba2ac29d9be06c8b"),
            enc_key: hex("835a8c44f659f2d0d350a82747a9ba3879343f63ac647c62ed3c92da0d88c63a"),
        };
        assert_eq!(points[0], first);
        let err = descriptor.open(no_key).unwrap_err().to_string();
        assert_eq!(err, "no usable introduction points: the relay has an address of a local network");

        fake::jump(SignedDuration::from_hours(24 * 7));
        assert!(Descriptor::verify(REAL, &service).err().unwrap().to_string().contains("expired"));
    }

    #[test]
    fn reads_real_descriptor_for_clients() {
        let (consensus, _clock) = at("2023-02-09T12:00:00Z");
        let key = decode_address("paozpdhgz2okvc6kgbxvh2bnfsmt4xergrtcl4obkhopyvwxkpjzvoad.onion").unwrap();
        let service = Service::new(&key, &consensus).unwrap();
        let descriptor = Descriptor::verify(REAL_FOR_CLIENTS, &service).unwrap();
        let client_key: [u8; 32] = hex("90F2D60F917F2423F0989CE9979639435A5B01CF7AB3E0A1B900BEB892BAE443");
        let text = descriptor.second_layer(|| Some(client_key.into())).unwrap();
        assert_eq!(text.matches("\nintroduction-point ").count(), 3);
        assert!(descriptor.open(|| Some(StaticSecret::random())).unwrap_err().is::<WrongClientKey>());
        assert!(descriptor.open(|| None).unwrap_err().is::<NeedsClientKey>());

        let service = Service { subcredential: [0; 32], ..service };
        let err = Descriptor::verify(REAL_FOR_CLIENTS, &service).unwrap().open(no_key).unwrap_err();
        assert!(err.to_string().contains("cannot be decrypted"));
    }

    #[test]
    fn only_the_service_can_make_its_descriptor() {
        let (service, other) = (TestService::new([relay(1)]), TestService::new([relay(2)]));
        let consensus = consensus(Vec::new());
        let known = service.service(&consensus);
        let outer = service.outer_layer(&consensus, &service.first_layer(&consensus, &service.second_layer()));
        let good = service.sign(&outer);
        let opened = Descriptor::verify(good.as_bytes(), &known).unwrap();
        assert_eq!((opened.revision, opened.open(no_key).unwrap().len()), (42, 1));

        let refuse = |name: &str, text: &str, reason: &str| {
            let err = Descriptor::verify(text.as_bytes(), &known).err().expect(name).to_string();
            assert!(err.contains(reason), "{name}: {err}");
        };
        let (_, signature) = good.split_once("\nsignature ").unwrap();
        for (name, text, reason) in [
            ("nothing", "", "not the descriptor"),
            ("no signature", &outer[..], "no signature"),
            ("short signature", &format!("{outer}signature AAAA\n"), "signature: malformed"),
            ("signed by another", &other.sign(&outer), "wrong signature"),
            ("changed", &good.replace("counter 42", "counter 43"), "wrong signature"),
            ("line before the signature", &format!("{outer}new\nsignature {signature}"), "wrong signature"),
            ("line after the signature", &format!("{good}revision-counter 43\n"), "not at the end"),
            ("of another service", &other.descriptor(&consensus), "another service"),
        ] {
            refuse(name, text, reason);
        }
        for place in (0..good.len() - 2).step_by(7) {
            let mut changed = good.clone().into_bytes();
            changed[place] ^= 1;
            assert!(Descriptor::verify(&changed, &known).is_err(), "changed at {place}");
            assert!(Descriptor::verify(&changed[..place], &known).is_err(), "cut off at {place}");
        }

        // What is signed are the bytes, which need not be UTF-8.
        let mut bytes = [outer.as_bytes(), b"new \xff\xe2\x82\n"].concat();
        let signature = service.signing.sign(&[SIGNATURE_PREFIX, &bytes].concat()).to_bytes();
        bytes.extend(format!("signature {}", BASE64_NOPAD.encode(&signature)).bytes());
        Descriptor::verify(&bytes, &known).unwrap();

        const CERT: &str = "descriptor-signing-key-cert";
        let (attacker, expires) = (ed25519_key(9), clock::now() + 1.hour());
        let cert = |bytes: Vec<u8>| format!("{CERT}\n{}", object("ED25519 CERT", &bytes));
        let from_attacker = |cert_type| cert(build_with_key(cert_type, 1, &[1; 32], expires, &attacker));
        let genuine = items(&outer).map(Result::unwrap).find(|item| item.keyword == CERT).unwrap();
        let mut forged = genuine.object("ED25519 CERT").unwrap();
        *forged.last_mut().unwrap() ^= 1;
        for (name, keyword, new, reason) in [
            ("another version", "hs-descriptor", "hs-descriptor 4\n", "unknown version"),
            ("no lifetime", "descriptor-lifetime", "", "not complete"),
            ("two lifetimes", "descriptor-lifetime", &"descriptor-lifetime 180\n".repeat(2), "more than once"),
            ("no certificate", CERT, "", "not complete"),
            ("certificate from another key", CERT, &from_attacker(8), "another service"),
            ("certificate of another type", CERT, &from_attacker(9), "another type"),
            ("certificate with a wrong signature", CERT, &cert(forged), "wrong signature"),
            ("anonymous certificate", CERT, &cert(build(8, 1, &[1; 32], expires, &[], &attacker)), "which key"),
            ("two certificates", CERT, &from_attacker(8).repeat(2), "more than once"),
            ("no revision", "revision-counter", "", "not complete"),
            ("negative revision", "revision-counter", "revision-counter -1\n", "not a number"),
            ("two revisions", "revision-counter", "revision-counter 1\nrevision-counter 2\n", "more than once"),
            ("no message", "superencrypted", "", "not complete"),
            ("empty item", "superencrypted", "superencrypted\n", "object is missing"),
            ("short message", "superencrypted", &message(47), "too short"),
            ("two messages", "superencrypted", &message(100).repeat(2), "more than once"),
        ] {
            refuse(name, &service.sign(&with_item(&outer, keyword, new)), reason);
        }
    }

    /// Returns an item with an encrypted layer of that length.
    fn message(len: usize) -> String {
        format!("superencrypted\n{}", object("MESSAGE", &vec![0; len]))
    }

    /// The numbers are those of test_build_authorized_client in C Tor's test_hs_descriptor.c. They
    /// are for the service, which has the private part of the other key.
    #[test]
    fn finds_cookie_for_client() {
        let key: [u8; 32] = hex("d023b674d993a5c8446bd2ca97e9961149b3c0e88c7dc14e8777744dd3468d6a");
        let public: [u8; 32] = hex("8c1298fa6050e372f8598f6deca32e27b0ad457741422c2629ebb132cf7fae37");
        let cookie = Some(hex("07d087f1d8c68393721f6e70316d3b29"));
        let base64 = |text: &str| BASE64_NOPAD.encode(&HEXLOWER_PERMISSIVE.decode(text.as_bytes()).unwrap());
        let public = &BASE64_NOPAD.encode(&public)[..];
        let (id, iv) = (base64("EC19B7FF4D2DDA13"), base64("01010101010101010101010101010101"));
        let encrypted = base64("B21222BE13F385F355BD07B2381F9F29");
        let ours = format!("auth-client {id} {iv} {encrypted}\n");
        let other = format!("auth-client {} {iv} {encrypted}\n", base64("EC19B7FF4D2DDA14"));
        let padded = format!("auth-client  {id}=  {iv}== {encrypted}== more\n");
        for (name, key_line, clients, found) in [
            ("only client", public, ours.clone(), cookie),
            ("one of several", public, [&other[..], &other, &ours, &other].concat(), cookie),
            ("padded", &format!("{public}= more"), padded, cookie),
            ("not among them", public, other, None),
            ("no clients", public, String::new(), None),
            ("secret that everybody knows", ZERO, ours, None),
        ] {
            let text = format!("desc-auth-type x25519\ndesc-auth-ephemeral-key {key_line}\n{clients}encrypted\n");
            let layer = FirstLayer::read(&(text + &object("MESSAGE", &[0; 49]))).unwrap();
            assert_eq!(layer.cookie(&key.into(), &[42; 32]).map(|cookie| *cookie), found, "{name}");
        }
    }

    /// A service cannot find out whether a client has a key that the service does not know.
    #[test]
    fn keys_of_clients_do_not_show() {
        let consensus = consensus(Vec::new());
        let key = StaticSecret::random();
        let mut service = TestService::new([relay(1)]);
        let known = service.service(&consensus);
        let open = |service: &TestService, first: &str, key: Option<&StaticSecret>| {
            let text = service.sign(&service.outer_layer(&consensus, first));
            Descriptor::verify(text.as_bytes(), &known).unwrap().open(|| key.cloned())
        };

        // It lets in everybody, but the lines for clients say something else.
        let public = service.first_layer(&consensus, &service.second_layer());
        service.clients = vec![PublicKey::from(&StaticSecret::random()), PublicKey::from(&key)];
        let first = service.first_layer(&consensus, &service.second_layer());
        let mixed = with_item(&first, "encrypted", &public[public.find("encrypted\n").unwrap()..]);
        let text = service.sign(&service.outer_layer(&consensus, &mixed));
        Descriptor::verify(text.as_bytes(), &known).unwrap().open(no_key).unwrap();

        // It lets in only some.
        assert_eq!(open(&service, &first, Some(&key)).unwrap().len(), 1);
        let ephemeral = |key: &str| format!("desc-auth-ephemeral-key {key}\n");
        let one = ephemeral(&ZERO.replacen("AA", "AQ", 1));
        let for_all = auth_client(&kdf(&[&known.subcredential, &[0; 32]]), &[7; 16]);
        let nobody =
            first[..first.find("auth-client ").unwrap()].to_string() + &first[first.find("encrypted").unwrap()..];
        for (name, first) in [
            ("nobody", nobody),
            ("ephemeral key that is 0", with_item(&first, "desc-auth-ephemeral-key", &ephemeral(ZERO))),
            ("ephemeral key that is 1", with_item(&first, "desc-auth-ephemeral-key", &one)),
            ("line for all keys", with_item(&first, "desc-auth-ephemeral-key", &(one.clone() + &for_all))),
        ] {
            assert!(open(&service, &first, None).unwrap_err().is::<NeedsClientKey>(), "{name}");
            assert!(open(&service, &first, Some(&key)).unwrap_err().is::<WrongClientKey>(), "{name}");
        }

        // Other errors come before the client looks for a key.
        let client = |fields: &str| format!("auth-client {fields}\n");
        let (id, field) = (&ZERO[..11], &ZERO[..22]);
        for (name, keyword, new, reason) in [
            ("no type", "desc-auth-type", String::new(), "unknown desc-auth-type"),
            ("other type", "desc-auth-type", "desc-auth-type x448\n".into(), "unknown desc-auth-type"),
            ("two types", "desc-auth-type", "desc-auth-type x25519\n".repeat(2), "more than once"),
            ("no ephemeral key", "desc-auth-ephemeral-key", String::new(), "not complete"),
            ("empty ephemeral key", "desc-auth-ephemeral-key", ephemeral(""), "malformed"),
            ("short ephemeral key", "desc-auth-ephemeral-key", ephemeral("AAAA"), "malformed"),
            ("two ephemeral keys", "desc-auth-ephemeral-key", ephemeral(ZERO).repeat(2), "more than once"),
            ("client without cookie", "auth-client", client(&format!("{id} {field}")), "malformed"),
            ("client with a short ID", "auth-client", client(&format!("AAAA {field} {field}")), "malformed"),
            ("client with a short IV", "auth-client", client(&format!("{id} AAAA {field}")), "malformed"),
            ("client with a short cookie", "auth-client", client(&format!("{id} {field} AAAA")), "malformed"),
            ("client not in base64", "auth-client", client(&format!("{id} {field} !{field}")), "malformed"),
            ("no second layer", "encrypted", String::new(), "not complete"),
            ("short second layer", "encrypted", message(47).replace("super", ""), "too short"),
            ("two second layers", "encrypted", message(99).replace("super", "").repeat(2), "more than once"),
        ] {
            let text = service.sign(&service.outer_layer(&consensus, &with_item(&first, keyword, &new)));
            let err = Descriptor::verify(text.as_bytes(), &known).unwrap().open(no_key).unwrap_err().to_string();
            assert!(err.contains(reason), "{name}: {err}");
        }
    }

    /// Both layers end where the padding begins.
    #[test]
    fn layers() {
        let consensus = consensus(Vec::new());
        let service = TestService::new([relay(1)]);
        let known = service.service(&consensus);
        let second = service.second_layer();
        let first = service.first_layer(&consensus, &format!("{second}\0\nintroduction-point and more"));
        let text = service.sign(&service.outer_layer(&consensus, &(first + "\0\nauth-client and more")));
        let mut descriptor = Descriptor::verify(text.as_bytes(), &known).unwrap();
        assert_eq!(descriptor.second_layer(no_key).unwrap(), second);

        let changes: [fn(&mut Layer); 4] = [
            |layer| layer.salt[0] ^= 1,
            |layer| layer.encrypted[99] ^= 1,
            |layer| layer.mac[31] ^= 1,
            |layer| layer.encrypted.clear(),
        ];
        for change in changes {
            let intact = Layer { encrypted: descriptor.layer.encrypted.clone(), ..descriptor.layer };
            change(&mut descriptor.layer);
            assert!(descriptor.open(no_key).unwrap_err().to_string().contains("cannot be decrypted"));
            descriptor.layer = intact;
        }
    }

    /// The time that it takes to read a descriptor depends on its length alone. If that was not so,
    /// this test would run for half a minute or longer.
    #[test]
    fn hostile_descriptors_take_no_longer() {
        let service = Service { blinded_key: [1; 32], subcredential: [2; 32] };
        let client = format!("auth-client {} {} {}\n", &ZERO[..11], &ZERO[..22], &ZERO[..22]);
        for unit in [
            "words ",
            "\nsignature ",
            "\nintroduction-point ",
            "auth-key\n-----BEGIN ED25519 CERT-----\n",
            "superencrypted\n-----BEGIN MESSAGE-----\n",
            &client,
        ] {
            let text = unit.repeat(1024 * 1024 / unit.len()) + "-----END ED25519 CERT-----\n";
            let document = format!("hs-descriptor 3\n{text}\nsignature {ZERO}{ZERO}\n");
            assert!(Descriptor::verify(document.as_bytes(), &service).is_err());
            assert!(FirstLayer::read(&text).is_err());
            assert!(intro_point::read_all(&format!("\nintroduction-point {text}"), &[1; 32]).is_err());
        }
    }
}
