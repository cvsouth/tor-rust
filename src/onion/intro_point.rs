//! The introduction points in a descriptor.

use std::net::{Ipv4Addr, SocketAddrV4};

use tracing::warn;

use super::PRIVATE_INTRO_POINTS;
use crate::descriptor::{RelayInfo, verify_cert};
use crate::error::{Error, Result, bail};
use crate::internal::clock;
use crate::internal::document::{Item, base64, base64_array, items};

/// The most introduction points that a service has.
const MAX: usize = 20;

/// Types of the certificates (cert-spec).
pub(super) const AUTH_KEY: u8 = 0x09;
pub(super) const ENC_KEY: u8 = 0x0B;

/// A relay over which clients can tell the service that they want to visit it.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct IntroPoint {
    pub(super) relay: RelayInfo,
    /// The relay knows by it which service a message is for.
    pub(super) auth_key: [u8; 32],
    /// The service's key for messages that come from there.
    pub(super) enc_key: [u8; 32],
}

/// Reads all introduction points from the second layer of a descriptor, in which the key signs.
/// It skips those that cannot be used. The error does not say which relays they are.
pub(super) fn read_all(text: &str, signing_key: &[u8; 32]) -> Result<Vec<IntroPoint>> {
    let mut points = Vec::new();
    let mut unusable = None;
    for section in text.split("\nintroduction-point ").skip(1) {
        match IntroPoint::read(section, signing_key) {
            Ok(_) if points.len() == MAX => bail!("the descriptor has more than {MAX} introduction points"),
            Ok(point) => points.push(point),
            Err(err) => unusable = Some(err),
        }
    }
    let is_private = |point: &mut IntroPoint| is_local(point.relay.addr.ip()) && !PRIVATE_INTRO_POINTS;
    if points.extract_if(.., is_private).count() != 0 {
        unusable = Some(Error::msg("the relay has an address of a local network"));
    }
    match unusable {
        Some(err) if points.is_empty() => Err(err.context("no usable introduction points")),
        None if points.is_empty() => bail!("no introduction points in descriptor"),
        Some(err) => {
            warn!(error = %err, "skipping unusable introduction point");
            Ok(points)
        }
        None => Ok(points),
    }
}

impl IntroPoint {
    /// Reads one, from after its keyword.
    pub(super) fn read(text: &str, signing_key: &[u8; 32]) -> Result<IntroPoint> {
        let (specifiers, text) = text.split_once('\n').unwrap_or((text, ""));
        let (mut onion_key, mut auth_key, mut enc_key, mut enc_key_cert) = (None, None, None, None);
        for item in items(text) {
            let item = item?;
            // The keyword of a key that is not for ntor may appear any number of times.
            match (item.keyword, item.word(0)) {
                ("onion-key", "ntor") => onion_key = Some(ntor_key(&item)?),
                ("enc-key", "ntor") => item.only_once(&mut enc_key, ntor_key(&item)?)?,
                ("auth-key", _) => item.only_once(&mut auth_key, certified_key(&item, AUTH_KEY, signing_key)?)?,
                ("enc-key-cert", _) => {
                    item.only_once(&mut enc_key_cert, certified_key(&item, ENC_KEY, signing_key)?)?;
                }
                _ => {}
            }
        }
        let (Some(ntor_key), Some(auth_key), Some(enc_key), Some(_)) = (onion_key, auth_key, enc_key, enc_key_cert)
        else {
            bail!("a key or certificate is missing");
        };
        let relay = base64(specifiers).and_then(|specifiers| relay(&specifiers, ntor_key));
        let relay = relay.ok_or(Error::msg("the link specifiers are malformed, or do not name a relay"))?;
        Ok(IntroPoint { relay, auth_key, enc_key })
    }
}

fn ntor_key(item: &Item<'_>) -> Result<[u8; 32]> {
    base64_array(item.word(1)).filter(|key| *key != [0; 32]).ok_or_else(|| item.error("not a key"))
}

fn certified_key(item: &Item<'_>, cert_type: u8, signing_key: &[u8; 32]) -> Result<[u8; 32]> {
    let (signer, key) = verify_cert(item, "ED25519 CERT", cert_type, clock::now())?;
    if signer != *signing_key {
        return Err(item.error("not signed with the key of the descriptor"));
    }
    Ok(key)
}

/// Reads link specifiers as C Tor does: the first IPv4 address counts, but the last of each
/// identity. Those of an unknown type are left out, although rend-spec has clients repeat them all
/// in EXTEND2: a service could make its visitors send what no other client does.
fn relay(specifiers: &[u8], ntor_key: [u8; 32]) -> Option<RelayInfo> {
    let (mut addr, mut rsa_id, mut ed25519_id) = (None, None, None);
    let (count, mut rest) = specifiers.split_first()?;
    for _ in 0..*count {
        let ([kind, len], after) = rest.split_first_chunk()?;
        let (specifier, after) = after.split_at_checked(usize::from(*len))?;
        rest = after;
        match kind {
            0 => {
                let [a, b, c, d, port @ ..] = <[u8; 6]>::try_from(specifier).ok()?;
                addr = addr.or(Some(SocketAddrV4::new([a, b, c, d].into(), u16::from_be_bytes(port))));
            }
            1 if specifier.len() != 18 => return None, // IPv6
            2 => rsa_id = Some(specifier.try_into().ok()?),
            3 => ed25519_id = Some(specifier.try_into().ok()?),
            _ => {}
        }
    }
    let ed25519_id = ed25519_id.filter(|id| *id != [0; 32]);
    let relay = RelayInfo { rsa_id: rsa_id?, ed25519_id, ntor_key, addr: addr?, ipv6: None };
    (rest.is_empty() && relay.rsa_id != [0; 20] && relay.addr.port() != 0).then_some(relay)
}

/// Reports whether this is an address for local networks or multicast. Relays do not extend circuits
/// there, and C Tor does not ask them to.
fn is_local(ip: &Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=239, ..] | [100, 64..=127, ..] | [169, 254, ..] | [172, 16..=31, ..] | [192, 168, ..]
    )
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64;
    use ed25519_dalek::SigningKey;

    use super::super::testing::{TestIntroPoint, TestService, relay as test_relay, with_item};
    use super::*;
    use crate::descriptor::testing::{cert, ed25519_key};

    /// Reads the introduction points of a descriptor in which this key signs.
    fn read(sections: &[&str], signing: &SigningKey) -> Result<Vec<IntroPoint>> {
        let text = format!("create2-formats 2\nnew-item\n{}", sections.concat());
        read_all(&text, signing.verifying_key().as_bytes())
    }

    #[test]
    fn skips_unusable_ones() {
        let service = TestService::new([1, 2, 3].map(test_relay));
        let signing = &service.signing;
        let known: Vec<_> = service.intro_points.iter().map(TestIntroPoint::info).collect();
        let texts: Vec<_> = service.intro_points.iter().map(|point| point.text(signing)).collect();
        let [before, good, after] = &texts[..] else { unreachable!() };
        assert_eq!(read(&[before, good, after], signing).unwrap(), known);
        assert_eq!(read(&[before, good, after.trim_end()], signing).unwrap(), known, "no line break at the end");

        let zero = BASE64.encode(&[0; 32]);
        let certified = |keyword: &str, cert_type, hours, signer: &SigningKey| {
            format!("{keyword}\n{}", cert("ED25519 CERT", cert_type, hours, &ed25519_key(7), signer))
        };
        let mut cases = Vec::new();
        for keyword in ["onion-key", "enc-key"] {
            let line = |rest: &str| format!("{keyword} {rest}\n");
            cases.extend([
                ("missing", keyword, String::new(), "missing"),
                ("empty", keyword, line(""), "missing"),
                ("only of another type", keyword, line(&format!("x25519 {zero}")), "missing"),
                ("ntor without a key", keyword, line("ntor"), "not a key"),
                ("not in base64", keyword, line(&format!("ntor !{}", &zero[1..])), "not a key"),
                ("too short", keyword, line("ntor AAAA"), "not a key"),
                ("zero", keyword, line(&format!("ntor {zero}")), "not a key"),
            ]);
        }
        for (keyword, cert_type, other) in [("auth-key", 9, 11), ("enc-key-cert", 11, 9)] {
            let cut_off = format!("{keyword}\n-----BEGIN ED25519 CERT-----\nAAAA\n");
            cases.extend([
                ("missing", keyword, String::new(), "missing"),
                ("without certificate", keyword, format!("{keyword}\n"), "object is missing"),
                ("not in base64", keyword, format!("{cut_off}!\n-----END ED25519 CERT-----\n"), "not in base64"),
                ("too short", keyword, format!("{cut_off}-----END ED25519 CERT-----\n"), "too short"),
                ("without an end", keyword, cut_off, "object"),
                ("of another type", keyword, certified(keyword, other, 1, signing), "another type"),
                ("expired", keyword, certified(keyword, cert_type, -2, signing), "expired"),
                ("signed by another", keyword, certified(keyword, cert_type, 1, &ed25519_key(9)), "not signed with"),
                ("twice", keyword, certified(keyword, cert_type, 1, signing).repeat(2), "more than once"),
            ]);
        }
        let enc_key = format!("enc-key ntor {}\n", BASE64.encode(&[7; 32]));
        cases.push(("twice", "enc-key", enc_key.repeat(2), "more than once"));
        for (name, keyword, new, reason) in cases {
            let bad = with_item(good, keyword, &new);
            let found = read(&[before, &bad, after], signing).unwrap();
            assert_eq!(found, [known[0].clone(), known[2].clone()], "{keyword} {name}");
            let err = read(&[&bad], signing).unwrap_err().to_string();
            assert!(err.starts_with("no usable introduction points: ") && err.contains(reason), "{name}: {err}");
        }

        let (_, keys) = good.split_once('\n').unwrap();
        for specifiers in ["", "!!!", "AAAA"] {
            let bad = format!("introduction-point {specifiers}\n{keys}");
            assert_eq!(read(&[&bad, after], signing).unwrap(), known[2..], "{specifiers}");
            assert!(read(&[&bad], signing).unwrap_err().to_string().contains("link specifiers"), "{specifiers}");
        }
        assert_eq!(read(&[], signing).unwrap_err().to_string(), "no introduction points in descriptor");
        assert!(read(&["introduction-point\n", "introduction-point"], signing).is_err());
    }

    /// Other items do not matter, and neither do keys for other handshakes.
    #[test]
    fn tolerates_new_items() {
        let service = TestService::new([test_relay(1)]);
        let text = service.intro_points[0].text(&service.signing);
        let onion_key = |key| format!("onion-key ntor {}\n", BASE64.encode(&[key; 32]));
        let more = format!("legacy-key\nenc-key x a\nenc-key x b\n{}onion-key x y\nonion-key\n", onion_key(8));
        let point = &read(&[&text, &more], &service.signing).unwrap()[0];
        assert_eq!(point.relay, RelayInfo { ntor_key: [8; 32], ..test_relay(1) }, "the last key counts");
        assert_eq!(point.enc_key, service.intro_points[0].info().enc_key);
    }

    #[test]
    fn limits_number() {
        let mut service = TestService::new((1..=21).map(test_relay));
        service.intro_points[0].relay.addr = "10.0.0.1:9001".parse().unwrap(); // Counts, but cannot be used
        let texts: Vec<_> = service.intro_points.iter().map(|point| point.text(&service.signing)).collect();
        let mut texts: Vec<_> = texts.iter().map(String::as_str).collect();
        texts.insert(3, "introduction-point !!!\n"); // Does not count
        assert_eq!(read(&texts[..21], &service.signing).unwrap().len(), 19);
        assert!(read(&texts, &service.signing).unwrap_err().to_string().contains("more than 20"));
    }

    #[test]
    fn link_specifiers() {
        let ipv4 = |last: u8, port: u16| [&[0, 6, 192, 0, 2, last][..], &port.to_be_bytes()].concat();
        let ipv6 = [&[1, 18][..], &[7; 18]].concat();
        let rsa = |id: u8| [&[2, 20][..], &[id; 20]].concat();
        let ed25519 = |id: u8| [&[3, 32][..], &[id; 32]].concat();
        let unknown = [&[4, 200][..], &[0; 200]].concat();
        let read = |count: u8, specifiers: &[Vec<u8>]| relay(&[&[count][..], &specifiers.concat()].concat(), [1; 32]);

        let good = Some(test_relay(1));
        let without_ed25519 = Some(RelayInfo { ed25519_id: None, ..test_relay(1) });
        for (name, count, specifiers, found) in [
            ("order of C Tor", 3, vec![ipv4(1, 9001), rsa(1), ed25519(1)], &good),
            ("other order", 4, vec![ipv6.clone(), ed25519(1), rsa(1), ipv4(1, 9001)], &good),
            ("two of each", 6, vec![ipv4(1, 9001), ipv4(2, 1), rsa(2), rsa(1), ed25519(2), ed25519(1)], &good),
            ("unknown type", 4, vec![unknown, ipv4(1, 9001), rsa(1), ed25519(1)], &good),
            (
                "as many as possible",
                255,
                [vec![ipv4(1, 9001), rsa(1), ed25519(1)], vec![ipv6.clone(); 252]].concat(),
                &good,
            ),
            ("no Ed25519 identity", 2, vec![ipv4(1, 9001), rsa(1)], &without_ed25519),
            ("Ed25519 identity 0", 3, vec![ipv4(1, 9001), rsa(1), ed25519(0)], &without_ed25519),
            ("no RSA identity", 2, vec![ipv4(1, 9001), ed25519(1)], &None),
            ("RSA identity 0", 2, vec![ipv4(1, 9001), rsa(0)], &None),
            ("no address", 2, vec![rsa(1), ed25519(1)], &None),
            ("only an IPv6 address", 3, vec![ipv6.clone(), rsa(1), ed25519(1)], &None),
            ("port 0", 2, vec![ipv4(1, 0), rsa(1)], &None),
            ("nothing", 0, vec![], &None),
            ("one is missing", 3, vec![ipv4(1, 9001), rsa(1)], &None),
            ("one too many", 2, vec![ipv4(1, 9001), rsa(1), ed25519(1)], &None),
            ("cut off", 3, vec![ipv4(1, 9001), rsa(1), ed25519(1)[..33].to_vec()], &None),
            ("no length", 3, vec![ipv4(1, 9001), rsa(1), vec![4]], &None),
            ("long IPv4 address", 3, vec![vec![0, 7, 1, 1, 1, 1, 1, 1, 1], ipv4(1, 9001), rsa(1)], &None),
            ("short IPv6 address", 3, vec![vec![1, 1, 1], ipv4(1, 9001), rsa(1)], &None),
            ("short RSA identity", 3, vec![vec![2, 1, 1], ipv4(1, 9001), rsa(1)], &None),
            ("short Ed25519 identity", 3, vec![vec![3, 1, 1], ipv4(1, 9001), rsa(1)], &None),
        ] {
            assert_eq!(&read(count, &specifiers), found, "{name}");
        }
        assert_eq!(relay(&[], [1; 32]), None);
    }

    #[test]
    fn local_addresses() {
        let read = |addr: &str| {
            let mut service = TestService::new([test_relay(1), test_relay(2)]);
            service.intro_points[0].relay.addr = format!("{addr}:9001").parse().unwrap();
            let found = read_all(&service.second_layer(), service.signing.verifying_key().as_bytes());
            found.unwrap().len()
        };
        for range in [
            ["0.0.0.0", "0.255.255.255"],
            ["10.0.0.0", "10.255.255.255"],
            ["100.64.0.0", "100.127.255.255"],
            ["127.0.0.0", "127.255.255.255"],
            ["169.254.0.0", "169.254.255.255"],
            ["172.16.0.0", "172.31.255.255"],
            ["192.168.0.0", "192.168.255.255"],
            ["224.0.0.0", "239.255.255.255"],
        ] {
            let [first, last] = range.map(|ip| ip.parse::<Ipv4Addr>().unwrap());
            assert_eq!(range.map(read), [1, 1], "{range:?}");
            let (before, after) = (first.to_bits().checked_sub(1), last.to_bits() + 1);
            for other in before.into_iter().chain([after]).map(Ipv4Addr::from_bits) {
                assert_eq!(read(&other.to_string()), 2, "{other}");
            }
        }
    }

    /// Nothing that a service writes makes a client panic.
    #[test]
    fn takes_any_text() {
        let service = TestService::new([1, 2].map(test_relay));
        let (text, key) = (service.second_layer(), service.signing.verifying_key().to_bytes());
        for place in (0..text.len()).step_by(3) {
            let (before, after) = text.split_at(place);
            let _ = read_all(before, &key);
            let _ = read_all(&[before, "\n-----BEGIN ", after].concat(), &key);
        }
    }
}
