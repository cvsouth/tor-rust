//! Makes descriptors, for tests.

use data_encoding::{BASE64, BASE64_NOPAD, HEXUPPER};
use ed25519_dalek::{Signer, SigningKey};
use rsa::PrivateKey;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::internal::clock;
use crate::internal::document::testing::object;
use crate::internal::rsa_key::testing::{private_key, public_der, sign};
use crate::internal::torcert::testing::build_with_key;

/// What a descriptor is made of. A test changes a part of it.
pub(crate) struct TestDescriptor {
    pub(crate) rsa: PrivateKey,
    pub(crate) identity: SigningKey,
    pub(crate) signing: SigningKey,
    pub(crate) ntor_key: [u8; 32],
    /// The first line.
    pub(crate) router: String,
    /// The item with the certificate.
    pub(crate) cert: String,
    pub(crate) master_key: [u8; 32],
    /// Further items.
    pub(crate) items: String,
    /// Makes the Ed25519 signature.
    pub(crate) signer: SigningKey,
    /// Items between the signatures.
    pub(crate) between: String,
    /// Changes a part of the text before both signatures are made.
    pub(crate) replace: (&'static str, &'static str),
    /// Changes a part of the text before the RSA signature is made.
    pub(crate) replace_late: (&'static str, &'static str),
}

pub(crate) fn ed25519_key(number: u8) -> SigningKey {
    SigningKey::from_bytes(&[number; 32])
}

/// Returns a certificate for a key as an object. The time can be negative.
pub(crate) fn cert(label: &str, cert_type: u8, hours: i64, certified: &SigningKey, signer: &SigningKey) -> String {
    let expires = clock::now() + jiff::SignedDuration::from_hours(hours);
    object(label, &build_with_key(cert_type, 1, certified.verifying_key().as_bytes(), expires, signer))
}

impl TestDescriptor {
    pub(crate) fn new() -> TestDescriptor {
        TestDescriptor::of(ed25519_key(1))
    }

    /// Returns that of a relay with this identity.
    pub(crate) fn of(identity: SigningKey) -> TestDescriptor {
        let signing = ed25519_key(2);
        TestDescriptor {
            rsa: private_key(0),
            ntor_key: [3; 32],
            router: "router Nick77 192.0.2.7 9001 0 0\n".into(),
            cert: format!("identity-ed25519\n{}", cert("ED25519 CERT", 4, 24, &signing, &identity)),
            master_key: identity.verifying_key().to_bytes(),
            items: String::new(),
            signer: signing.clone(),
            identity,
            signing,
            between: String::new(),
            replace: ("", ""),
            replace_late: ("", ""),
        }
    }

    pub(crate) fn rsa_id(&self) -> [u8; 20] {
        Sha1::digest(public_der(&self.rsa)).into()
    }

    pub(crate) fn text(&self) -> String {
        let mut text = format!(
            "{}{}master-key-ed25519 {}\nfingerprint {}\nsigning-key\n{}ntor-onion-key {}\n{}router-sig-ed25519 ",
            self.router,
            self.cert,
            BASE64_NOPAD.encode(&self.master_key),
            HEXUPPER.encode(&self.rsa_id()),
            object("RSA PUBLIC KEY", &public_der(&self.rsa)),
            BASE64.encode(&self.ntor_key),
            self.items,
        );
        text = text.replacen(self.replace.0, self.replace.1, 1);
        let hash = Sha256::digest(["Tor router descriptor signature v1", &text].concat());
        text += &BASE64_NOPAD.encode(&self.signer.sign(&hash).to_bytes());
        text += &format!("\n{}router-signature\n", self.between);
        text = text.replacen(self.replace_late.0, self.replace_late.1, 1);
        let signature = sign(&self.rsa, &Sha1::digest(&text));
        text + &object("SIGNATURE", &signature)
    }
}
