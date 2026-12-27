use sha2::{Digest, Sha256};

use super::certs::testing::{certs_payload, ctor_certs};
use super::certs::{cert_type, ed25519_identity, parse_certs_cell, rsa_identity};
use crate::descriptor::testing::ed25519_key;
use crate::fuzzing::{Target, parts, seeds};
use crate::internal::clock;
use crate::internal::torcert::testing::sign;

pub(crate) const TARGETS: &[Target] = &[
    Target { name: "ed25519_identity", run: ed25519, seeds: extensions },
    Target { name: "rsa_identity", run: rsa, seeds: rsa_certs },
];

/// The parts are how many extensions the two certificates have, and these. Their signatures are
/// right.
fn ed25519(input: &[u8]) -> bool {
    const TLS: &[u8] = b"the certificate for TLS";
    let [identity, signing] = [1, 2].map(ed25519_key);
    let cert = |kind, key_type, key: &[u8; 32], extensions: &[u8], signer| {
        let extensions = &extensions[..extensions.len().min(4096)];
        let extensions = if extensions.is_empty() { &[0] } else { extensions };
        (kind, sign([&[1, kind, 0xff, 0xff, 0xff, 0xff, key_type][..], key, extensions].concat(), signer))
    };
    let [first, second] = parts(input);
    let payload = certs_payload(&[
        cert(cert_type::IDENTITY_SIGNING, 1, signing.verifying_key().as_bytes(), first, &identity),
        cert(cert_type::SIGNING_TLS, 3, &Sha256::digest(TLS).into(), second, &signing),
    ]);
    let proved = ed25519_identity(&parse_certs_cell(&payload).unwrap(), TLS, clock::now());
    if let Ok(proved) = &proved {
        assert_eq!(proved, identity.verifying_key().as_bytes(), "it did not sign anything");
    }
    proved.is_ok()
}

fn extensions() -> Vec<Vec<u8>> {
    let [identity, signing] =
        [1, 2].map(|key| [&[0, 32, 4, 0][..], ed25519_key(key).verifying_key().as_bytes()].concat());
    seeds([
        [&[1], &identity[..]].concat(),
        [&[2], &identity[..], &[0, 0, 9, 0, 0xff, 1, 0, 1, 9, 1, 7]].concat(), // Unknown ones; the last matters
        [&[2], &identity[..], &signing].concat(),
        [&[100], &identity[..], &[0xff, 100, 0, 0]].concat(),
    ])
}

/// Nobody can prove an RSA identity by changing certificates that are for another one.
fn rsa(input: &[u8]) -> bool {
    let (_, ed25519, now, id) = ctor_certs();
    let proved = parse_certs_cell(input).and_then(|certs| rsa_identity(&certs, &ed25519, now));
    if let Ok(proved) = proved {
        assert_eq!(proved, id);
    }
    proved.is_ok()
}

fn rsa_certs() -> Vec<Vec<u8>> {
    seeds([ctor_certs().0, certs_payload(&[(7, vec![0; 37]), (9, vec![]), (2, vec![0x30, 0])]), vec![0]])
}
