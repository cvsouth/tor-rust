//! A directory server and its documents, for tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::HEXUPPER;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::time::sleep;

use super::*;
use crate::circuit::relay;
use crate::circuit::testing::{Event, Relays, build};
use crate::internal::document::testing::object;
use crate::internal::rsa_key::RsaKey;
use crate::internal::rsa_key::testing::{private_key, public_der, sign};

/// Returns a relay that is there for clients. The number tells it apart from others, which are
/// all in other networks and families. The flags are as in the consensus.
pub(crate) fn relay(number: u16, flags: &str) -> Relay {
    let [high, low] = number.to_be_bytes();
    let id = |kind: u8| Sha256::digest([kind, high, low]).into();
    let microdesc = Microdesc {
        ntor_key: id(1),
        ed25519_id: Some(id(2)),
        exit_policy: PortPolicy::parse(if flags.contains("Exit") { "accept 1-65535" } else { "reject 1-65535" }),
        ..Microdesc::default()
    };
    Relay {
        nickname: format!("relay{number}"),
        rsa_id: Sha256::digest([0, high, low])[..20].try_into().unwrap(),
        ipv4: SocketAddrV4::new([10 + high, low, 1, 1].into(), 9001),
        ipv6: None,
        flags: RelayFlags::parse(&format!("Fast Running Stable V2Dir Valid {flags}")),
        bandwidth: 1000,
        microdesc_digest: Some(id(3)),
        microdesc: Some(Arc::new(microdesc)),
    }
}

/// Returns a consensus with these relays that is valid now.
pub(crate) fn consensus(relays: Vec<Relay>) -> Consensus {
    let mut consensus = Consensus::default();
    let now = crate::internal::clock::now();
    consensus.valid_after = now - jiff::SignedDuration::from_mins(30);
    consensus.fresh_until = now + jiff::SignedDuration::from_mins(30);
    consensus.valid_until = now + jiff::SignedDuration::from_mins(150);
    consensus.relays = relays;
    consensus
}

/// Returns a certificate that has the key with that number sign for an authority.
pub(crate) fn key_cert(authority: [u8; 20], key: usize) -> KeyCert {
    let signing_key = RsaKey::from_der(&public_der(&private_key(key))).unwrap();
    KeyCert { authority, signing_key, document: String::new() }
}

/// Returns one for each authority, all with the same key.
pub(crate) fn key_certs() -> Vec<KeyCert> {
    AUTHORITIES.iter().map(|authority| key_cert(authority.v3_ident, 0)).collect()
}

/// Signs the items of a consensus with the key of [`key_certs`], for that many authorities.
pub(crate) fn signed(items: &str, authorities: usize) -> Vec<u8> {
    let signed = format!("{items}directory-signature ");
    let signature = object("SIGNATURE", &sign(&private_key(0), &Sha256::digest(&signed)));
    let key = HEXUPPER.encode(&Sha1::digest(public_der(&private_key(0))));
    let signatures = AUTHORITIES[..authorities]
        .iter()
        .map(|authority| format!("sha256 {} {key}\n{signature}", HEXUPPER.encode(&authority.v3_ident)));
    [items, &signatures.map(|signature| format!("directory-signature {signature}")).collect::<String>()].concat().into()
}

/// What a server sends, each piece after some time.
pub(crate) type Answer = Vec<(Duration, Vec<u8>)>;

/// Returns the answer that has this content.
pub(crate) fn ok(content: &[u8]) -> Answer {
    vec![(Duration::ZERO, [b"HTTP/1.0 200 OK\r\n\r\n", content].concat())]
}

/// The requests that a server has got.
pub(crate) type Requests = Arc<Mutex<Vec<String>>>;

/// Returns a circuit with that many hops to a directory server that gives these answers to
/// requests.
pub(crate) async fn directory(
    hops: usize,
    answer: impl FnMut(&str) -> Answer + Send + 'static,
) -> (Arc<Circuit>, Requests) {
    let (setup, relays) = build(hops).await;
    let requests = Requests::default();
    tokio::spawn(serve(relays, answer, requests.clone()));
    (setup.finish(), requests)
}

/// Does what a relay with a directory server does, until the link or the circuit ends.
pub(super) async fn serve(mut relays: Relays, mut answer: impl FnMut(&str) -> Answer, requests: Requests) {
    let mut partial: HashMap<u16, String> = HashMap::new();
    let mut circuit_window = 1000;
    loop {
        let message = match relays.next().await {
            Event::Message(message) => message,
            _ => return,
        };
        let stream = message.stream;
        match message.command {
            relay::BEGIN_DIR => {
                relays.answer(relay::CONNECTED, stream, b"");
                partial.insert(stream, String::new());
                continue;
            }
            relay::DATA => {}
            relay::SENDME if stream == 0 => {
                circuit_window += 100;
                continue;
            }
            _ => continue,
        }
        let request = partial.get_mut(&stream).unwrap();
        request.push_str(str::from_utf8(&message.data).unwrap());
        if !request.ends_with("\r\n\r\n") {
            continue;
        }
        let request = partial.remove(&stream).unwrap();
        requests.lock().unwrap().push(request.clone());

        let mut stream_window = 500;
        for (delay, piece) in answer(&request) {
            sleep(delay).await;
            for data in piece.chunks(crate::circuit::MAX_DATA_LEN) {
                while stream_window == 0 || circuit_window == 0 {
                    match relays.next().await {
                        Event::Message(message) if message.command != relay::SENDME => {}
                        Event::Message(message) if message.stream == 0 => circuit_window += 100,
                        Event::Message(_) => stream_window += 50,
                        _ => return,
                    }
                }
                relays.answer(relay::DATA, stream, data);
                stream_window -= 1;
                circuit_window -= 1;
            }
        }
        relays.answer(relay::END, stream, &[6]);
    }
}
