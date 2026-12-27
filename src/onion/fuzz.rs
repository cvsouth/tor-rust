use std::sync::LazyLock;

use x25519_dalek::StaticSecret;

use super::address::testing::encode_address;
use super::descriptor::{Descriptor, SECOND};
use super::intro_point::{IntroPoint, MAX, read_all};
use super::testing::{COOKIE, TestIntroPoint, TestService, relay};
use super::*;
use crate::circuit::link_specifiers;
use crate::directory::Consensus;
use crate::fuzzing::{Target, parts, seeds, text};

pub(crate) const TARGETS: &[Target] = &[
    Target { name: "link_specifiers", run: specifiers, seeds: some_specifiers },
    Target { name: "onion_address", run: address, seeds: addresses },
    Target { name: "onion_clients", run: clients, seeds: some_clients },
    Target { name: "onion_descriptor", run: outer_layer, seeds: outer_layers },
    Target { name: "onion_intro_points", run: intro_points, seeds: some_intro_points },
    Target { name: "onion_layers", run: layers, seeds: some_layers },
];

/// One that clients need a key for. Its own keys are always the same, because the seeds have some
/// of them.
static SERVICE: LazyLock<TestService> = LazyLock::new(|| {
    let mut service = TestService::new([1, 2].map(relay));
    service.set_keys(1);
    service.clients = vec![(&CLIENT_KEY.clone()).into()];
    service
});
static CLIENT_KEY: LazyLock<StaticSecret> = LazyLock::new(|| [5; 32].into());
static CONSENSUS: LazyLock<Consensus> = LazyLock::new(Consensus::default);

fn specifiers(input: &[u8]) -> bool {
    let Some(info) = intro_point::relay(input, [1; 32]) else { return false };
    assert!(info.addr.port() != 0 && info.rsa_id != [0; 20]);
    // Those that the client sends mean the same.
    assert_eq!(intro_point::relay(&link_specifiers(&info, true), [1; 32]), Some(info));
    true
}

fn some_specifiers() -> Vec<Vec<u8>> {
    let mut ipv6 = vec![1, 1, 18];
    ipv6.extend([7; 18]);
    seeds([link_specifiers(&relay(1), true), ipv6, vec![0]])
}

fn address(input: &[u8]) -> bool {
    let address = text(input);
    let Ok(key) = decode_address(&address) else { return false };
    // It is the key that the last name before .onion spells out.
    let address = address.to_ascii_lowercase();
    let name = address.strip_suffix('.').unwrap_or(&address);
    let name = name.strip_suffix(".onion").unwrap_or(name);
    assert_eq!(name.rsplit('.').next().unwrap().to_owned() + ".onion", encode_address(&key));
    true
}

fn addresses() -> Vec<Vec<u8>> {
    const NAME: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd";
    seeds([
        format!("www.example.{}.Onion.", NAME.to_uppercase()),
        NAME.into(),
        format!("{NAME}.onion"),
        ".onion".into(),
    ])
}

fn check(points: &[IntroPoint]) {
    assert!((1..=MAX).contains(&points.len()));
    for point in points {
        let relay = &point.relay;
        assert!(relay.addr.port() != 0 && relay.rsa_id != [0; 20], "{point:?}");
        assert!(relay.ntor_key != [0; 32] && point.enc_key != [0; 32], "{point:?}");
    }
}

fn intro_points(input: &[u8]) -> bool {
    let text = text(input);
    let Ok(points) = read_all(&text, SERVICE.signing.verifying_key().as_bytes()) else { return false };
    check(&points);
    assert!(points.len() <= text.matches("introduction-point ").count());
    true
}

fn some_intro_points() -> Vec<Vec<u8>> {
    let good = SERVICE.second_layer();
    let many = [&good, &SERVICE.intro_points[0].text(&SERVICE.signing).repeat(MAX)[..]].concat();
    seeds([good.clone(), good.replacen("-----END ED25519 CERT-----\n", "", 1), many])
}

/// Is replaced with a certificate that is right.
const CERT_HERE: &str = "<certificate>\n";

/// The parts are all before the signature, which is right, and what follows after it.
fn outer_layer(input: &[u8]) -> bool {
    let [signed, after] = parts(input).map(text);
    let document = SERVICE.sign(&signed.replacen(CERT_HERE, &SERVICE.cert(&CONSENSUS), 1)) + &after;
    let service = SERVICE.service(&CONSENSUS);
    let Ok(descriptor) = Descriptor::verify(document.as_bytes(), &service) else { return false };
    assert!(after.chars().all(|c| c.is_ascii_whitespace() || c == '='), "{after:?} is not signed");
    let _ = descriptor.open(|| None);
    true
}

fn outer_layers() -> Vec<Vec<u8>> {
    let first = SERVICE.first_layer(&CONSENSUS, &SERVICE.second_layer());
    let good = SERVICE.outer_layer(&CONSENSUS, &first).replacen(&SERVICE.cert(&CONSENSUS), CERT_HERE, 1);
    seeds([
        good.clone().into_bytes(),
        [good.as_bytes(), b"\xffrevision-counter 43\n"].concat(),
        (good.clone() + "signature AAAA\n").into_bytes(),
        good.replacen("revision-counter ", "revision-counter -", 1).into_bytes(),
    ])
}

/// Returns the introduction points that a client gets from a service with this first layer.
fn open(first: &str) -> Option<Vec<IntroPoint>> {
    let document = SERVICE.sign(&SERVICE.outer_layer(&CONSENSUS, first));
    let service = SERVICE.service(&CONSENSUS);
    let descriptor = Descriptor::verify(document.as_bytes(), &service).expect("the outer layer is right");
    descriptor.open(|| Some(CLIENT_KEY.clone())).ok()
}

/// The parts are the second layer, which gets encrypted, and what is before and after it.
fn layers(input: &[u8]) -> bool {
    let [second, before, after] = parts(input).map(text);
    let second = SERVICE.encrypt(&SERVICE.service(&CONSENSUS), &[], SECOND, &second);
    let first = SERVICE.first_layer(&CONSENSUS, "");
    let (clients, _) = first.split_once("encrypted\n").unwrap();
    let Some(points) = open(&format!("{clients}{before}encrypted\n{second}{after}")) else { return false };
    check(&points);
    true
}

fn some_layers() -> Vec<Vec<u8>> {
    let second = SERVICE.second_layer();
    seeds([
        second.clone().into_bytes(),
        [second.as_bytes(), b"\0\0\0\xffdesc-auth-type x25519\n"].concat(),
        [second.as_bytes(), b"\xff-----BEGIN MESSAGE-----\n\xff-----END MESSAGE-----\n"].concat(),
        b"create2-formats 2\n".to_vec(),
    ])
}

/// What a descriptor says about the clients that the service lets in.
fn clients(input: &[u8]) -> bool {
    let clients = text(input);
    let second = SERVICE.encrypt(&SERVICE.service(&CONSENSUS), &COOKIE, SECOND, &SERVICE.second_layer());
    let Some(points) = open(&format!("{clients}encrypted\n{second}")) else { return false };
    assert_eq!(points, SERVICE.intro_points.iter().map(TestIntroPoint::info).collect::<Vec<_>>());
    assert!(clients.contains("auth-client "), "the client got the cookie from nowhere");
    true
}

fn some_clients() -> Vec<Vec<u8>> {
    let first = SERVICE.first_layer(&CONSENSUS, "");
    let (good, _) = first.split_once("encrypted\n").unwrap();
    let (line, others) = good.split_once('\n').unwrap();
    seeds([
        good.to_owned(),
        format!("{others}{line}\n"),
        format!("new-item 1\n\n{good}"),
        "desc-auth-type\ndesc-auth-ephemeral-key\nauth-client\n".into(),
        format!("{line}\nauth-client AAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAA\n"),
        format!("{good}-----BEGIN MESSAGE-----\nAAAA\n-----END MESSAGE-----\n"),
    ])
}
