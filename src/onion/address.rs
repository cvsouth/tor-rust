//! The addresses of onion services.

use curve25519_dalek::edwards::CompressedEdwardsY;
use data_encoding::BASE32_NOPAD;

use super::hash;
use crate::error::{Result, bail};

const VERSION: u8 = 3;

/// Reports whether there is a `.onion` name in a target, which can have a port. No exit relay
/// must learn such a name, even if it is not the address of a service.
pub fn is_onion_address(target: &str) -> bool {
    // An exit may stop reading at any character that cannot be in a host name, so what follows a
    // .onion name does not hide it.
    target
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .any(|name| name.trim_end_matches('.').to_ascii_lowercase().ends_with(".onion"))
}

/// Returns the public key in the address of an onion service. There can be names before the
/// address, such as `www.`, which do not count, and the `.onion` can be missing.
pub fn decode_address(address: &str) -> Result<[u8; 32]> {
    let address = address.to_ascii_uppercase();
    let name = address.strip_suffix('.').unwrap_or(&address);
    let name = name.strip_suffix(".ONION").unwrap_or(name);
    let label = match name.rsplit_once('.') {
        Some((before, label)) if !before.is_empty() => label,
        _ => name,
    };
    let data = BASE32_NOPAD.decode(label.as_bytes()).ok().and_then(|data| <[u8; 35]>::try_from(data).ok());
    let Some([key @ .., sum_1, sum_2, version]) = data else {
        bail!("an onion address has 56 letters and digits before .onion");
    };
    if version != VERSION {
        bail!("the onion address is of version {version}, which is not supported");
    }
    if checksum(&key) != [sum_1, sum_2] {
        bail!("the onion address is misspelled: its checksum is wrong");
    }
    // Without this, a service could have several addresses that lead to it (rend-spec,
    // "Client-side validation of onion addresses").
    if CompressedEdwardsY(key).decompress_nist_full().is_none() {
        bail!("the key in the onion address is not valid");
    }
    Ok(key)
}

fn checksum(key: &[u8; 32]) -> [u8; 2] {
    let [first, second, ..] = hash(&[b".onion checksum", key, &[VERSION]]);
    [first, second]
}

#[cfg(any(test, fuzzing))]
pub(super) mod testing {
    use super::*;

    /// Returns the address of the service with this key.
    pub(crate) fn encode_address(key: &[u8; 32]) -> String {
        BASE32_NOPAD.encode(&[&key[..], &checksum(key), &[VERSION]].concat()).to_ascii_lowercase() + ".onion"
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::EIGHT_TORSION;
    use data_encoding::HEXLOWER;

    use super::testing::encode_address;
    use super::*;

    const LABEL: &str = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid";

    /// The address and its key are those of test_build_address in C Tor's test_hs_common.c, and
    /// the others are from rend-spec.
    #[test]
    fn decodes_addresses() {
        let key = decode_address(&format!("{LABEL}.onion")).unwrap();
        assert_eq!(HEXLOWER.encode(&key), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        for address in [
            "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion",
            "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
            "sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion",
            "xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion",
        ] {
            assert_eq!(encode_address(&decode_address(address).unwrap()), address);
        }
        for spelling in [
            LABEL,
            &format!("www.{LABEL}.onion"),
            &format!("a.b.c.{LABEL}.onion"),
            &format!("WWW.{}.ONION", LABEL.to_uppercase()),
            &format!("{LABEL}.Onion"),
            &format!("{LABEL}.onion."),
            &format!("www.{LABEL}.onion."),
        ] {
            assert_eq!(decode_address(spelling).unwrap(), key, "{spelling}");
        }
    }

    #[test]
    fn refuses_other_names() {
        const LENGTH: &str = "56 letters and digits";
        let key = decode_address(LABEL).unwrap();
        let mut version_2 = BASE32_NOPAD.decode(LABEL.to_uppercase().as_bytes()).unwrap();
        version_2[34] = 2;
        for (address, reason) in [
            ("", LENGTH),
            (".", LENGTH),
            (".onion", LENGTH),
            ("www.onion", LENGTH),
            (&format!(".{LABEL}.onion"), LENGTH),
            (&format!("{LABEL}..onion"), LENGTH),
            (&format!("{LABEL}.onion.."), LENGTH),
            (&format!("{LABEL}.www.onion"), LENGTH),
            (&format!("{LABEL}.example.com"), LENGTH),
            (&format!("{LABEL}a.onion"), LENGTH),
            (&format!("{}.onion", &LABEL[1..]), LENGTH),
            (&format!("{}1.onion", &LABEL[1..]), LENGTH),
            (&format!("{}\n{}.onion", &LABEL[..9], &LABEL[9..]), LENGTH),
            // The upper or lower case forms of these characters are the ASCII letters.
            (&LABEL.replacen('s', "\u{17f}", 1), LENGTH),
            (&LABEL.replacen('i', "\u{131}", 1), LENGTH),
            (&LABEL.replacen('k', "\u{212a}", 1), LENGTH),
            (&LABEL.replacen('2', "3", 1), "checksum"),
            // These two are from C Tor's test_validate_address.
            ("l5satjgud6gucryazcyvyvhuxhr74u6ygigiuyixe3a6ysis67ororad", "checksum"),
            ("btojiu7nu5y5iwut64eufevogqdw4wmqzugnoluw232r4t3ecsfv37ad", "checksum"),
            (&BASE32_NOPAD.encode(&version_2), "version 2"),
            (&encode_address(&[2; 32]), "not valid"),
        ] {
            let err = decode_address(address).unwrap_err().to_string();
            assert!(err.contains(reason), "{address:?}: {err}");
            assert!(!err.contains(&LABEL[20..30]), "the error names the service");
        }

        // Keys that have a part of small order, or nothing else
        let point = CompressedEdwardsY(key).decompress().unwrap();
        for (i, small) in EIGHT_TORSION.iter().enumerate() {
            let refused = |point: &curve25519_dalek::EdwardsPoint| {
                let result = decode_address(&encode_address(point.compress().as_bytes()));
                result.is_err_and(|err| err.to_string().contains("not valid"))
            };
            assert!(refused(small));
            assert_eq!(refused(&(point + small)), i != 0, "{i}");
        }
    }

    #[test]
    fn recognizes_onion_names() {
        for target in [
            "example.onion",
            "FACEBOOKCOREWWWI.ONION",
            ".onion",
            "example.onion.",
            "example.onion..",
            "example.onion:80",
            "example.onion.:80",
            "example.onion:80:443",
            "example.onion /:80",
            "user@example.onion:80",
            "http://example.onion/",
        ] {
            assert!(is_onion_address(target), "{target}");
        }
        for target in [
            "",
            ":80",
            "example.com",
            "example.com:80",
            "onion.",
            "onion:80",
            "notanonion.com",
            "myonion:80",
            "example.onion.com.",
            "[2001:db8::1]:80",
            "192.0.2.1:80",
        ] {
            assert!(!is_onion_address(target), "{target}");
        }
    }
}
