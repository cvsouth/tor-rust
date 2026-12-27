use std::sync::Arc;

use jiff::Timestamp;
use sha1::{Digest, Sha1};

use super::{AUTHORITIES, fetch};
use crate::circuit::Circuit;
use crate::error::{Context, Error, Result, bail};
use crate::internal::clock;
use crate::internal::document::{self, items};
use crate::internal::rsa_key::RsaKey;

/// The most bytes that one certificate may have. Real ones have about 2 KB, or 3 KB with the
/// longest keys in use.
const MAX_CERT: usize = 16 * 1024;

/// In it, a directory authority says with which key it signs the consensus.
#[derive(Clone, Debug)]
pub struct KeyCert {
    /// [`Authority::v3_ident`](super::Authority::v3_ident).
    pub(super) authority: [u8; 20],
    pub(super) signing_key: RsaKey,
    /// The certificate as it was published, so that it can be checked again.
    pub(super) document: String,
}

impl KeyCert {
    /// Reads certificates that follow each other. It leaves out those that are not valid now, and
    /// those that are not from an authority.
    pub fn parse_all(documents: &[u8]) -> Vec<KeyCert> {
        #[cfg(any(test, fuzzing))]
        if documents == super::testing::KEY_CERTS.as_bytes() {
            return super::testing::key_certs();
        }
        let is_authority = |id: &[u8; 20]| AUTHORITIES.iter().any(|authority| authority.v3_ident == *id);
        parse_all(documents, clock::now(), is_authority)
    }
}

pub(super) fn parse_all(documents: &[u8], now: Timestamp, is_authority: impl Fn(&[u8; 20]) -> bool) -> Vec<KeyCert> {
    const FIRST_ITEM: &str = "dir-key-certificate-version";
    let text = document::text(documents);
    let certs = text.match_indices(FIRST_ITEM).map(|(start, _)| {
        let rest = &text[start..];
        let next = rest[1..].find(FIRST_ITEM).map_or(rest.len(), |at| at + 1);
        parse(&rest[..next], now, &is_authority)
    });
    certs.filter_map(Result::ok).collect()
}

/// Reads one certificate. Anyone can put the key of an authority, which is public, together with a
/// key of their own, so it depends on the signatures that this is the authority's work.
pub(super) fn parse(text: &str, now: Timestamp, is_authority: impl Fn(&[u8; 20]) -> bool) -> Result<KeyCert> {
    if text.len() > MAX_CERT {
        bail!("the certificate has {} bytes", text.len());
    }
    let (mut fingerprint, mut expires, mut identity, mut signing) = (None, None, None, None);
    let (mut crosscert, mut certification) = (None, None);
    for item in items(text) {
        let item = item?;
        let key = || RsaKey::from_der(&item.object("RSA PUBLIC KEY")?).with_context(|| item.keyword.to_string());
        match item.keyword {
            "fingerprint" => {
                let id = data_encoding::HEXUPPER_PERMISSIVE.decode(item.word(0).as_bytes()).unwrap_or_default();
                item.only_once(&mut fingerprint, id)?;
            }
            "dir-key-expires" => item.only_once(&mut expires, item.time()?)?,
            "dir-identity-key" => item.only_once(&mut identity, key()?)?,
            "dir-signing-key" => item.only_once(&mut signing, key()?)?,
            "dir-key-crosscert" => {
                let signature = item.object("ID SIGNATURE").or_else(|_| item.object("SIGNATURE"))?;
                item.only_once(&mut crosscert, signature)?;
            }
            "dir-key-certification" => {
                certification = Some(item.object("SIGNATURE")?);
                break; // What follows is not signed
            }
            _ => {}
        }
    }
    let missing = |keyword: &str| Error::msg(format!("{keyword}: missing"));
    let certification = certification.ok_or_else(|| missing("dir-key-certification"))?;
    let fingerprint = fingerprint.ok_or_else(|| missing("fingerprint"))?;
    let expires = expires.ok_or_else(|| missing("dir-key-expires"))?;
    let identity = identity.ok_or_else(|| missing("dir-identity-key"))?;
    let signing_key = signing.ok_or_else(|| missing("dir-signing-key"))?;
    let crosscert = crosscert.ok_or_else(|| missing("dir-key-crosscert"))?;

    let authority = identity.digest();
    if fingerprint != authority {
        bail!("fingerprint: not that of the identity key");
    }
    if !is_authority(&authority) {
        bail!("not from a directory authority");
    }
    if now > expires {
        bail!("the certificate has expired");
    }
    const LAST_ITEM: &str = "\ndir-key-certification\n";
    let signed = text.find(LAST_ITEM).ok_or_else(|| missing("dir-key-certification"))? + LAST_ITEM.len();
    identity.verify(&Sha1::digest(&text[..signed]), &certification).context("dir-key-certification")?;
    signing_key.verify(&authority, &crosscert).context("dir-key-crosscert")?;
    Ok(KeyCert { authority, signing_key, document: text.to_string() })
}

/// Fetches the certificates of the authorities over a circuit to a directory server.
pub async fn fetch_key_certs(circuit: &Arc<Circuit>) -> Result<Vec<KeyCert>> {
    let documents = fetch(circuit, "/tor/keys/all", 5 * 1024 * 1024).await.context("fetch key certificates")?;
    match KeyCert::parse_all(&documents) {
        certs if certs.is_empty() => bail!("the directory has sent no valid key certificates"),
        certs => Ok(certs),
    }
}

#[cfg(any(test, fuzzing))]
pub(super) mod testing {
    use data_encoding::HEXUPPER;
    use rsa::PrivateKey;

    use super::*;
    use crate::internal::document::testing::object;
    use crate::internal::rsa_key::testing::{private_key, public_der, sign};

    pub(crate) fn id(key: &PrivateKey) -> [u8; 20] {
        Sha1::digest(public_der(key)).into()
    }

    /// What a certificate is made of. The keys are numbers of [`private_key`].
    pub(crate) struct TestCert {
        pub(crate) identity: usize,
        pub(crate) signing: usize,
        /// Signs instead of the identity.
        pub(crate) certifier: usize,
        /// Signs instead of the key that is certified.
        pub(crate) crosscertifier: usize,
        /// Changes the text before it is signed.
        pub(crate) replace: (&'static str, String),
    }

    pub(crate) const GOOD: TestCert =
        TestCert { identity: 0, signing: 1, certifier: 0, crosscertifier: 1, replace: ("", String::new()) };

    impl TestCert {
        pub(crate) fn text(&self) -> String {
            let (identity, signing) = (private_key(self.identity), private_key(self.signing));
            let crosscert = sign(&private_key(self.crosscertifier), &id(&identity));
            let text = format!(
                "dir-key-certificate-version 3\nfingerprint {}\ndir-key-published 2026-01-01 00:00:00\n\
                 dir-key-expires 2027-01-01 00:00:00\ndir-identity-key\n{}dir-signing-key\n{}dir-key-crosscert\n{}\
                 dir-key-certification\n",
                HEXUPPER.encode(&id(&identity)),
                object("RSA PUBLIC KEY", &public_der(&identity)),
                object("RSA PUBLIC KEY", &public_der(&signing)),
                object("ID SIGNATURE", &crosscert),
            );
            let text = text.replacen(self.replace.0, &self.replace.1, 1);
            let signature = sign(&private_key(self.certifier), &Sha1::digest(&text));
            text + &object("SIGNATURE", &signature)
        }
    }

    pub(crate) fn now() -> Timestamp {
        "2026-06-01T00:00:00Z".parse().unwrap()
    }

    pub(crate) fn is_authority(id: &[u8; 20]) -> bool {
        [0, 2].iter().any(|key| self::id(&private_key(*key)) == *id)
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXUPPER;
    use jiff::ToSpan;

    use super::testing::*;
    use super::*;
    use crate::internal::document::testing::object;
    use crate::internal::rsa_key::testing::{private_key, public_der};

    /// One that a directory authority has published. It is valid until 2027-04-21.
    const REAL: &str = include_str!("../../testdata/keycert.txt");

    impl TestCert {
        fn parse(&self) -> Result<KeyCert> {
            parse_text(&self.text())
        }
    }

    fn parse_text(text: &str) -> Result<KeyCert> {
        parse(text, now(), is_authority)
    }

    #[test]
    fn reads_certificate() {
        let cert = GOOD.parse().unwrap();
        assert_eq!((cert.authority, cert.signing_key.digest()), (id(&private_key(0)), id(&private_key(1))));
        assert_eq!(cert.document, GOOD.text());
        // Some versions of C Tor use this label.
        let other_label = GOOD.text().replace("ID SIGNATURE", "SIGNATURE");
        assert!(parse_text(&other_label).unwrap_err().to_string().contains("dir-key-certification"), "it is signed");
        let other_label = TestCert { replace: ("-----BEGIN ID SIGNATURE", "-----BEGIN SIGNATURE".into()), ..GOOD };
        assert!(other_label.parse().is_err(), "begins and ends with other labels");
    }

    #[test]
    fn reads_real_certificate() {
        let valid: Timestamp = "2026-12-24T00:00:00Z".parse().unwrap();
        let expires = REAL.split_once("\ndir-key-expires ").unwrap().1[..19].replace(' ', "T") + "Z";
        let expires: Timestamp = expires.parse().unwrap();
        let known = |id: &[u8; 20]| AUTHORITIES.iter().any(|authority| authority.v3_ident == *id);
        let read = |text: &str, now| parse_all(text.as_bytes(), now, known).len();
        assert_eq!(read(REAL, valid.min(expires - 1.hour())), 1);
        assert_eq!(read(REAL, expires + 1.second()), 0);
        let at = REAL.find("dir-key-published 20").unwrap() + "dir-key-published 20".len();
        let changed = [&REAL[..at], "0", &REAL[at + 1..]].concat();
        assert_eq!(read(&changed, valid.min(expires - 1.hour())), 0);
    }

    /// Whoever could pass off a key as that of an authority could sign a consensus of their own.
    #[test]
    fn refuses_forged_certificates() {
        let _clock = crate::internal::clock::fake::set(now());
        assert_eq!(KeyCert::parse_all(REAL.as_bytes()).len(), 1);
        assert!(GOOD.parse().is_ok() && KeyCert::parse_all(GOOD.text().as_bytes()).is_empty(), "no real authority");
        for (name, test) in [
            ("signed with another key", TestCert { certifier: 1, ..GOOD }),
            ("signing key of somebody else", TestCert { crosscertifier: 0, ..GOOD }),
            ("not from an authority", TestCert { identity: 1, certifier: 1, ..GOOD }),
        ] {
            assert!(test.parse().is_err(), "{name}");
        }
        let another = TestCert { signing: 3, crosscertifier: 3, ..GOOD }.text();
        let key =
            |text: &str| text.split_once("dir-signing-key\n").unwrap().1.split_once("dir-key-c").unwrap().0.to_string();
        let good = GOOD.text();
        for (name, text) in [
            ("another signing key", good.replace(&key(&good), &key(&another))),
            ("later expiry", good.replace("dir-key-expires 2027", "dir-key-expires 2037")),
            ("items after what is signed", good.replace("dir-key-certification\n", "x\ndir-key-certification\n")),
            ("text before", format!("x {good}")),
            ("no certification", good.split_once("dir-key-certification").unwrap().0.into()),
            ("certification without a signature", good.split_once("-----BEGIN SIGNATURE").unwrap().0.into()),
            ("certification with arguments", good.replace("dir-key-certification\n", "dir-key-certification x\n")),
        ] {
            assert!(parse_text(&text).is_err(), "{name}");
        }
    }

    #[test]
    fn refuses_malformed_certificates() {
        let replace = |old, new: &str| TestCert { replace: (old, new.into()), ..GOOD };
        let fingerprint = format!("fingerprint {}\n", HEXUPPER.encode(&id(&private_key(0))));
        let der = object("RSA PUBLIC KEY", &public_der(&private_key(1)));
        for (name, test) in [
            ("no fingerprint", replace("fingerprint ", "x ")),
            ("another fingerprint", replace("fingerprint ", &format!("fingerprint {}\nx ", "0".repeat(40)))),
            ("malformed fingerprint", replace("fingerprint ", "fingerprint x")),
            ("no expiry", replace("dir-key-expires", "x")),
            ("malformed expiry", replace("dir-key-expires 2027", "dir-key-expires x")),
            ("expired", replace("dir-key-expires 2027", "dir-key-expires 2026")),
            ("no identity key", replace("dir-identity-key\n", "x\n")),
            ("no signing key", replace("dir-signing-key\n", "x\n")),
            ("no crosscert", replace("dir-key-crosscert\n", "x\n")),
            ("identity key without an object", replace("dir-identity-key\n", "dir-identity-key\nx\n")),
            (
                "signing key that is none",
                replace(
                    "dir-signing-key\n",
                    "dir-signing-key\n-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\nx\n",
                ),
            ),
            ("crosscert with another label", replace("dir-key-crosscert\n", &format!("dir-key-crosscert\n{der}x\n"))),
            ("fingerprint twice", replace("dir-key-published", &format!("{fingerprint}dir-key-published"))),
            ("expiry twice", replace("dir-key-published", "dir-key-expires 2027-01-01 00:00:00\ndir-key-published")),
            ("signing key twice", replace("dir-key-published", &format!("dir-signing-key\n{der}dir-key-published"))),
        ] {
            let err = test.parse().err().unwrap_or_else(|| panic!("{name}: accepted")).to_string();
            assert!(!err.contains("signature is wrong"), "{name}: {err}");
        }
    }

    #[test]
    fn reads_many_certificates() {
        let second = TestCert { identity: 2, certifier: 2, ..GOOD }.text();
        let expired = TestCert { replace: ("expires 2027", "expires 2025".into()), ..GOOD }.text();
        let read = |text: &str| -> Vec<_> {
            parse_all(text.as_bytes(), now(), is_authority).iter().map(|cert| cert.authority).collect()
        };
        let ids = [0, 2].map(|key| id(&private_key(key)));
        assert_eq!(read(&[&GOOD.text(), &expired[..], "junk\n", &second].concat()), ids);
        assert_eq!(read(&[&GOOD.text(), "dir-key-certificate-version", &second[..]].concat()), ids);
        assert!(read("").is_empty() && read("junk").is_empty() && read("dir-key-certificate-version 3\n").is_empty());

        let padding = "x".repeat(MAX_CERT);
        let long =
            TestCert { replace: ("dir-key-published", format!("x {padding}\ndir-key-published")), ..GOOD }.text();
        assert_eq!(read(&[&long, &second[..]].concat()), ids[1..], "a certificate can be too long");
    }

    /// Nothing in the text is verified yet, so it could be made to take a long time. If that was
    /// possible, this test would run for hours.
    #[test]
    fn hostile_certificates_take_no_longer() {
        for text in [
            "dir-key-certificate-version".repeat(100_000),
            "dir-key-certificate-version 3\n".to_string() + &"dir-identity-key\n-----BEGIN X-----\n".repeat(50_000),
            "dir-identity-key\n-----BEGIN RSA PUBLIC KEY-----\n".repeat(50_000),
        ] {
            assert!(parse_all(text.as_bytes(), now(), is_authority).is_empty());
        }
    }
}
