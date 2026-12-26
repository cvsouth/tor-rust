//! A directory server and its documents, for tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::{BASE64_NOPAD, HEXUPPER};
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

/// Has clients use guards as nothing else, as when they are few.
pub(crate) fn spare_guards(consensus: &mut Consensus) {
    let weights = [("Wmd", 0), ("Wmg", 0), ("Wme", 10000), ("Wmm", 10000)];
    consensus.bandwidth_weights = weights.map(|(name, weight)| (name.to_string(), weight)).into();
}

/// Returns a certificate that has the key with that number sign for an authority.
pub(crate) fn key_cert(authority: [u8; 20], key: usize) -> KeyCert {
    let signing_key = RsaKey::from_der(&public_der(&private_key(key))).unwrap();
    KeyCert { authority, signing_key, document: String::new() }
}

/// Returns one for each authority, all with the same key.
pub(crate) fn key_certs() -> Vec<KeyCert> {
    let mut certs: Vec<_> = AUTHORITIES.iter().map(|authority| key_cert(authority.v3_ident, 0)).collect();
    certs[0].document = KEY_CERTS.to_string();
    certs
}

/// What servers send, and the cache has, for the certificates of [`key_certs`]. Nobody but the authorities
/// can make certificates for them, so in tests [`KeyCert::parse_all`] knows this text.
pub(crate) const KEY_CERTS: &str = "the certificates for tests";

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

/// Returns the document that a consensus is read from, signed by all authorities.
pub(crate) fn consensus_document(consensus: &Consensus) -> Vec<u8> {
    let time = |time: jiff::Timestamp| time.strftime("%Y-%m-%d %H:%M:%S");
    let numbers = |numbers: &HashMap<String, i64>| -> String {
        numbers.iter().map(|(name, value)| format!(" {name}={value}")).collect()
    };
    let relays = consensus.relays.iter().map(|relay| {
        let id = BASE64_NOPAD.encode(&relay.rsa_id);
        let (nickname, ip, port) = (&relay.nickname, relay.ipv4.ip(), relay.ipv4.port());
        let ipv6 = relay.ipv6.map(|ipv6| format!("a {ipv6}\n")).unwrap_or_default();
        let digest = Sha256::digest(microdesc_document(relay.microdesc.as_ref().unwrap()));
        let (digest, flags) = (BASE64_NOPAD.encode(&digest), flags_document(&relay.flags));
        format!(
            "r {nickname} {id} 2026-01-01 00:00:00 {ip} {port} 0\n{ipv6}m {digest}\ns{flags}\nw Bandwidth={}\n",
            relay.bandwidth
        )
    });
    let items = format!(
        "network-status-version 3 microdesc\nvote-status consensus\nvalid-after {}\nfresh-until {}\nvalid-until {}\n\
         params{}\n{}directory-footer\nbandwidth-weights{}\n",
        time(consensus.valid_after),
        time(consensus.fresh_until),
        time(consensus.valid_until),
        numbers(&consensus.params),
        relays.collect::<String>(),
        numbers(&consensus.bandwidth_weights),
    );
    signed(&items, AUTHORITIES.len())
}

fn flags_document(flags: &RelayFlags) -> String {
    let flags = [
        (flags.bad_exit, " BadExit"),
        (flags.exit, " Exit"),
        (flags.fast, " Fast"),
        (flags.guard, " Guard"),
        (flags.hs_dir, " HSDir"),
        (flags.running, " Running"),
        (flags.stable, " Stable"),
        (flags.v2_dir, " V2Dir"),
        (flags.valid, " Valid"),
    ];
    flags.into_iter().filter_map(|(is_set, name)| is_set.then_some(name)).collect()
}

/// Returns the document that a microdescriptor is read from.
pub(crate) fn microdesc_document(microdesc: &Microdesc) -> String {
    let families = microdesc.family_ids.join(" ");
    let families = if families.is_empty() { families } else { format!("family-ids {families}\n") };
    format!(
        "onion-key\nntor-onion-key {}\n{families}p {}\nid ed25519 {}\n",
        BASE64_NOPAD.encode(&microdesc.ntor_key),
        microdesc.exit_policy,
        BASE64_NOPAD.encode(&microdesc.ed25519_id.unwrap()),
    )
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
