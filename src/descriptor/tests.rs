use ed25519_dalek::SigningKey;
use jiff::ToSpan;

use super::testing::{TestDescriptor, cert, ed25519_key};
use super::*;
use crate::internal::clock::fake;

#[test]
fn reads_descriptor() {
    let mut test = TestDescriptor::new();
    test.items = [
        "or-address 192.0.2.8:9001\nor-address [2001:db8::7]:9002\nor-address [2001:db8::8]:9003\n",
        &format!("family ${} Name ${}~Name ${}=x $1234\n", "A1".repeat(20), "b2".repeat(20), "x3".repeat(20)),
        "family-cert\n",
        &cert("FAMILY CERT", 12, 24, &test.identity, &ed25519_key(3)),
        "family-cert\n",
        &cert("FAMILY CERT", 12, 24, &test.identity, &ed25519_key(4)),
        "reject *:*\n",
    ]
    .concat();
    let found = Descriptor::parse(&test.text()).unwrap();
    let info = RelayInfo {
        rsa_id: test.rsa_id(),
        ed25519_id: Some(test.identity.verifying_key().to_bytes()),
        ntor_key: test.ntor_key,
        addr: "192.0.2.7:9001".parse().unwrap(),
        ipv6: Some("[2001:db8::7]:9002".parse().unwrap()),
    };
    assert_eq!(found.info, info);
    assert_eq!(found.family, [[0xa1; 20], [0xb2; 20]], "nicknames do not count");
    let id = |key: u8| format!("ed25519:{}", BASE64_NOPAD.encode(ed25519_key(key).verifying_key().as_bytes()));
    assert_eq!(found.family_ids, [id(3), id(4)]);
}

/// This is the descriptor of a bridge that runs C Tor.
#[test]
fn reads_descriptor_of_ctor() {
    let text = include_str!("../../testdata/bridge-descriptor.txt");
    let published = text.split_once("\npublished ").unwrap().1.split('\n').next().unwrap();
    let published: Timestamp = format!("{}Z", published.replace(' ', "T")).parse().unwrap();
    let _clock = fake::set(published + 1.hour());
    let found = Descriptor::parse(text).unwrap();
    let line = |keyword: &str| text.split_once(&format!("\n{keyword} ")).unwrap().1.split('\n').next().unwrap();
    assert_eq!(HEXUPPER_PERMISSIVE.encode(&found.info.rsa_id), line("fingerprint").replace(' ', ""));
    assert_eq!(BASE64_NOPAD.encode(&found.info.ed25519_id.unwrap()), line("master-key-ed25519"));
    assert_eq!(BASE64_NOPAD.encode(&found.info.ntor_key), line("ntor-onion-key"));
    assert!(Descriptor::parse(&text.replacen("bandwidth ", "bandwidth 1", 1)).is_err());
    fake::jump(jiff::SignedDuration::from_hours(24 * 365));
    assert!(Descriptor::parse(text).is_err(), "the certificate has expired");
}

type Change = Box<dyn Fn(&mut TestDescriptor)>;

fn changes() -> Vec<(&'static str, Change)> {
    let ed25519_cert = |cert_type, hours, signed: fn(&TestDescriptor) -> SigningKey| -> Change {
        Box::new(move |test| {
            let key = signed(test);
            test.cert = format!("identity-ed25519\n{}", cert("ED25519 CERT", cert_type, hours, &key, &test.identity));
        })
    };
    let family_cert = |cert_type, hours, relay: u8| -> Change {
        Box::new(move |test| {
            let cert = cert("FAMILY CERT", cert_type, hours, &ed25519_key(relay), &ed25519_key(3));
            test.items = format!("family-cert\n{cert}");
        })
    };
    let replace = |old, new| -> Change { Box::new(move |test| test.replace = (old, new)) };
    let replace_late = |old, new| -> Change { Box::new(move |test| test.replace_late = (old, new)) };
    vec![
        ("no certificate", Box::new(|test| test.cert.clear())),
        ("certificate not after the router line", Box::new(|test| test.cert.insert_str(0, "platform Tor\n"))),
        ("item without a certificate", Box::new(|test| test.cert = "identity-ed25519\n".into())),
        ("certificate that is not base64", replace("ED25519 CERT-----\nA", "ED25519 CERT-----\n!")),
        (
            "certificate that is too short",
            Box::new(|test| {
                test.cert = "identity-ed25519\n-----BEGIN ED25519 CERT-----\nAQQA\n-----END ED25519 CERT-----\n".into()
            }),
        ),
        ("certificate of another type", ed25519_cert(5, 24, |test| test.signing.clone())),
        ("certificate that has expired", ed25519_cert(4, -2, |test| test.signing.clone())),
        ("certificate of another key", ed25519_cert(4, 24, |_| ed25519_key(3))),
        ("master key of another relay", Box::new(|test| test.master_key = [7; 32])),
        ("signed with another key", Box::new(|test| test.signer = ed25519_key(3))),
        ("signed with the identity", Box::new(|test| test.signer = test.identity.clone())),
        ("other onion key than signed", replace_late("\nntor-onion-key A", "\nntor-onion-key B")),
        ("no Ed25519 signature", replace_late("router-sig-ed25519 ", "x ")),
        ("signature that is not base64", replace_late("router-sig-ed25519 ", "router-sig-ed25519 !")),
        ("item after the Ed25519 signature", Box::new(|test| test.between = "family $AAAA\n".into())),
        ("family of another relay", family_cert(12, 24, 2)),
        ("family certificate that has expired", family_cert(12, -2, 1)),
        ("family certificate of another type", family_cert(4, 24, 1)),
        ("family certificate that is missing", Box::new(|test| test.items = "family-cert\n".into())),
        ("short router line", replace(" 192.0.2.7 9001 0 0\n", " 192.0.2.7\n")),
        ("port that is no number", replace("192.0.2.7 9001", "192.0.2.7 192.0.2.7")),
        ("port that is too high", replace("192.0.2.7 9001", "192.0.2.7 65536")),
        ("IPv6 in the router line", replace(" 192.0.2.7 ", " 2001:db8::2:7 ")),
        ("name in the router line", replace(" 192.0.2.7 ", " Nick77.example.com ")),
        (
            "another fingerprint",
            replace("\nfingerprint ", "\nfingerprint 7777777777777777777777777777777777777777\nx "),
        ),
        ("fingerprint that is too short", replace("\nfingerprint ", "\nfingerprint 77777777\nx ")),
        ("malformed fingerprint", replace("\nfingerprint ", "\nfingerprint x")),
        ("malformed onion key", replace("\nntor-onion-key ", "\nntor-onion-key Nick77")),
        ("no router line", replace("router Nick77", "x Nick77")),
        ("no fingerprint", replace("\nfingerprint ", "\nx ")),
        ("no signing key", replace("\nsigning-key\n", "\nx\n")),
        (
            "signing key that is none",
            replace(
                "\nsigning-key\n",
                "\nsigning-key\n-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\nx\n",
            ),
        ),
        ("signing key without an end", replace("-----END RSA PUBLIC KEY", "-----END KEY")),
        ("no onion key", replace("\nntor-onion-key ", "\nx ")),
        ("two router lines", Box::new(|test| test.items = "router Nick77 192.0.2.7 9001 0 0\n".into())),
        (
            "two fingerprints",
            Box::new(|test| test.items = format!("fingerprint {}\n", HEXUPPER_PERMISSIVE.encode(&test.rsa_id()))),
        ),
        (
            "two onion keys",
            Box::new(|test| test.items = format!("ntor-onion-key {}\n", BASE64_NOPAD.encode(&test.ntor_key))),
        ),
    ]
}

/// Errors do not say which relay it is, as they end up in logs, and it can be a bridge.
#[test]
fn refuses_wrong_descriptors() {
    assert!(Descriptor::parse(&TestDescriptor::new().text()).is_ok());
    for (name, change) in changes() {
        let mut test = TestDescriptor::new();
        change(&mut test);
        let text = test.text();
        let err = Descriptor::parse(&text).err().unwrap_or_else(|| panic!("{name}: accepted")).to_string();
        println!("{name}: {err}");
        for secret in ["192.0.2", "2001:", "Nick", "7777", &HEXUPPER_PERMISSIVE.encode(&test.rsa_id())] {
            assert!(!err.contains(secret), "{name}: the error has {secret}: {err}");
        }
    }
}

/// What the RSA signature covers cannot be changed, and what it does not cover is not read.
#[test]
fn depends_on_rsa_signature() {
    let text = TestDescriptor::new().text();
    let info = Descriptor::parse(&text).unwrap().info;
    for (name, text) in [
        ("another nickname", text.replacen("Nick77", "Another", 1)),
        ("signature of something else", text.replacen("BEGIN SIGNATURE-----\n", "BEGIN SIGNATURE-----\nAAAA", 1)),
        ("no signature", text.split_once("-----BEGIN SIGNATURE").unwrap().0.to_string()),
        ("signature without an end", text.replacen("-----END SIGNATURE-----", "", 1)),
        ("signature with another name", text.replace("SIGNATURE-----", "SOMETHING-----")),
        ("text before it", format!("or-address [2001:db8::1]:1\n{text}")),
        ("empty", String::new()),
        ("only the end", "router-signature\n".into()),
        ("the end first", format!("\nrouter-signature\n{}", text.replacen("\nrouter-signature\n", "\n", 1))),
    ] {
        assert!(Descriptor::parse(&text).is_err(), "{name}: accepted");
    }
    let more = format!("{text}or-address [2001:db8::1]:1\nntor-onion-key {}\n", BASE64_NOPAD.encode(&[8; 32]));
    assert_eq!(Descriptor::parse(&more).unwrap().info, info);
}
