use std::io::Write;
use std::sync::LazyLock;

use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};

use super::diff::testing::check;
use super::fetch::read_response;
use super::key_cert::parse_all;
use super::key_cert::testing::{GOOD, TestCert, id, is_authority, now};
use super::testing::{key_certs, signed};
use super::*;
use crate::fuzzing::{Target, block_on, parts, seeds, text};
use crate::internal::document::testing::object;
use crate::internal::rsa_key::testing::{private_key, public_der};

pub(crate) const TARGETS: &[Target] = &[
    Target { name: "consensus", run: consensus, seeds: consensuses },
    Target { name: "consensus_diff", run: consensus_diff, seeds: diffs },
    Target { name: "consensus_signatures", run: consensus_signatures, seeds: among_signatures },
    Target { name: "http_response", run: http_response, seeds: responses },
    Target { name: "key_certs", run: key_certificates, seeds: around_certs },
    Target { name: "microdescs", run: microdescs, seeds: microdescriptors },
];

fn consensus(input: &[u8]) -> bool {
    Consensus::parse(&text(input)).is_ok()
}

/// Returns the beginning of a consensus that authorities with C Tor have made.
fn ctor_consensus() -> &'static str {
    let ctor = include_str!("../../testdata/consdiff-full.txt");
    &ctor[..=ctor.match_indices("\nr ").nth(3).unwrap().0]
}

fn consensuses() -> Vec<Vec<u8>> {
    seeds([
        ctor_consensus(),
        "valid-after 2025-01-15 12:00:00\nr Broken\na [2001:db8::1]:1\ns Exit\nw Bandwidth=abc\nm AAAA\n",
        "bandwidth-weights Wbd=0 Wbe=-1 =\nparams a=1 b= c\nshared-rand-current-value 9 AAAA\n",
    ])
}

/// What a server puts after one of the signatures of a consensus must change nothing. Its place is
/// the first byte.
fn consensus_signatures(input: &[u8]) -> bool {
    static CERTS: LazyLock<Vec<KeyCert>> = LazyLock::new(key_certs);
    static SIGNED: LazyLock<String> =
        LazyLock::new(|| String::from_utf8(signed(ctor_consensus(), consensus::MIN_SIGNATURES)).unwrap());
    let Some((at, added)) = input.split_first() else { return false };
    const END: &str = "-----END SIGNATURE-----\n";
    let (at, _) = SIGNED.match_indices(END).nth(usize::from(*at) % consensus::MIN_SIGNATURES).unwrap();
    let (before, after) = SIGNED.split_at(at + END.len());
    match Consensus::verify([before.as_bytes(), added, b"\n", after.as_bytes()].concat(), &CERTS) {
        Ok(got) => {
            let want = Consensus::parse(ctor_consensus()).unwrap();
            assert_eq!(format!("{:?}", got.relays), format!("{:?}", want.relays));
            assert_eq!((got.valid_after, got.valid_until), (want.valid_after, want.valid_until));
            assert!(got.params == want.params && got.bandwidth_weights == want.bandwidth_weights);
            true
        }
        // What comes after a malformed item does not count.
        Err(err) => {
            assert!(text(added).contains("-----"), "{err}");
            false
        }
    }
}

fn among_signatures() -> Vec<Vec<u8>> {
    seeds([
        &b"\x00valid-until 2099-01-01 00:00:00\nr a\nbandwidth-weights Wbd=1"[..],
        b"\x04directory-signature \ndirectory-signature sha1 A B\n-----BEGIN SIGNATURE-----",
        b"\x01-----BEGIN SIGNATURE-----\n!\n-----END SIGNATURE-----\ndirectory-signature a b c d",
    ])
}

/// The parts are the signed part of a consensus and the commands. They must do the same as in a
/// simple program.
fn consensus_diff(input: &[u8]) -> bool {
    let [signed, commands] = parts(input);
    check(&text(signed), &text(commands)).is_some()
}

fn diffs() -> Vec<Vec<u8>> {
    let lines: String = (1..=5).map(|i| format!("line {i}\n")).collect();
    let commands = "6,$d\n5a\ndirectory-signature C D\nx\n.\n3,4c\nx\n.\n1d\n0a\ny\n.\n";
    seeds([
        [lines.as_bytes(), b"directory-signature \xff", commands.as_bytes()].concat(),
        [lines.as_bytes(), b"\xff4,$d\n2a\n.\n"].concat(),
        b"line 1\n\xff2147483648d\n".to_vec(),
        b"\xff2d\n1,$d\n".to_vec(),
        b"a\n\nb\xff1,$d\n".to_vec(),
    ])
}

/// The first byte is how long the content may be.
fn http_response(input: &[u8]) -> bool {
    let Some((max, mut response)) = input.split_first() else { return false };
    let max = usize::from(*max);
    let Ok(body) = block_on(read_response(&mut response, max)) else { return false };
    assert!(body.len() <= max, "{} bytes with a limit of {max}", body.len());
    true
}

fn responses() -> Vec<Vec<u8>> {
    let content = "hello ".repeat(20);
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    zlib.write_all(content.as_bytes()).unwrap();
    gzip.write_all(content.as_bytes()).unwrap();
    let compressed = |encoding, body| [format!("{encoding}\r\n\r\n").as_bytes(), body, b"more"].concat();
    let head = "\u{78}HTTP/1.0 200 OK\r\nContent-Encoding: "; // 120 bytes are allowed
    seeds([
        b"\x05HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        b"\x04HTTP/1.0 200 OK\r\n\r\nhello".to_vec(),
        b"\x05HTTP/1.0 200 OK\r\nContent-Length: 99999999999\r\n\r\nhello".to_vec(),
        b"\x05HTTP/1.0 200 OK\r\nContent-Length: -1\r\n\r\nhello".to_vec(),
        b"\x05HTTP/1.0 404 Not found\r\n\r\n".to_vec(),
        [head.as_bytes(), &compressed("deflate", &zlib.finish().unwrap())].concat(),
        [head.as_bytes(), &compressed("gzip", &gzip.finish().unwrap())].concat(),
    ])
}

/// The parts are what is before a certificate, among its items and after it. Only the authority
/// decides what its certificate says.
fn key_certificates(input: &[u8]) -> bool {
    let [before, inside, after] = parts(input).map(text);
    if ["dir-", "fingerprint"].iter().any(|item| inside.contains(item)) {
        return false; // The authority may say what it wants about itself
    }
    let cert = TestCert { replace: ("dir-key-published", format!("{inside}\ndir-key-published")), ..GOOD };
    let certs = parse_all(format!("{before}{}{after}", cert.text()).as_bytes(), now(), is_authority);
    for cert in &certs {
        assert_eq!(cert.authority, id(&private_key(GOOD.identity)));
        assert_eq!(cert.signing_key.digest(), id(&private_key(GOOD.signing)));
        // It is also good when it comes from the cache.
        assert_eq!(parse_all(cert.document.as_bytes(), now(), is_authority).len(), 1, "{:?}", cert.document);
    }
    !certs.is_empty()
}

fn around_certs() -> Vec<Vec<u8>> {
    let other_key = object("RSA PUBLIC KEY", &public_der(&private_key(2)));
    seeds([
        b"dir-key-certificate-version 3\n\xffnew 1\n\xffdir-key-certificate-version 3\nfingerprint AAAA\n".to_vec(),
        [b"\xff\xffdir-signing-key\n", other_key.as_bytes(), b"dir-key-expires 2099-01-01 00:00:00\n"].concat(),
        b"\xff-----BEGIN A-----\n\xff-----END A-----\n".to_vec(),
    ])
}

fn microdescs(input: &[u8]) -> bool {
    let found = microdesc::parse_all(input).filter(|(_, desc)| !desc.exit_policy.to_string().is_empty());
    found.count() > 0
}

fn microdescriptors() -> Vec<Vec<u8>> {
    let key = "A".repeat(43);
    seeds([
        format!(
            "onion-key\nntor-onion-key {key}\na [2001:db8::1]:9001\nfamily $AAAA nick\nfamily-ids ed25519:one\n\
             p accept 80,443-500\np6 reject 25\nid ed25519 {key}\n"
        ),
        format!(
            "onion-key\nntor-onion-key {key}\np accept 0-65536,2-1,\nonion-key\nntor-onion-key {key}\nid rsa1024\n"
        ),
        "onion-key\nntor-onion-key !!!\nid ed25519 ???\np\n".into(),
    ])
}
