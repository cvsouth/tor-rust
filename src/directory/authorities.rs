use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

/// One of the servers that agree on the consensus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    /// Its name.
    pub nickname: &'static str,
    /// Its IPv4 address and OR port.
    pub ipv4: SocketAddrV4,
    /// Its IPv6 address and OR port, if it has one.
    pub ipv6: Option<SocketAddrV6>,
    /// The SHA-1 of the RSA key with which it certifies the keys that sign the consensus.
    pub v3_ident: [u8; 20],
    /// The SHA-1 of its RSA identity key as a relay. That is another key.
    pub rsa_id: [u8; 20],
}

/// The directory authorities of the Tor network. They are those of C Tor at commit 1472b4cc of
/// 2026-11-17 (`auth_dirs.inc`), without Serge, which is only an authority for bridges.
pub static AUTHORITIES: &[Authority] = &[
    authority(
        "moria1",
        ([128, 31, 0, 39], 9201),
        "F533C81CEF0BC0267857C99B2F471ADF249FA232",
        "1A25C6358DB91342AA51720A5038B72742732498",
    ),
    authority(
        "tor26",
        ([217, 196, 147, 77], 443),
        "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C",
        "FAA4BCA4A6AC0FB4CA2F8AD5A11D9E122BA894F6",
    )
    .with_ipv6([0x2a02, 0x16a8, 0x662, 0x2203, 0, 0, 0, 1], 443),
    authority(
        "dizum",
        ([45, 66, 35, 11], 443),
        "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58",
        "7EA6EAD6FD83083C538F44038BBFA077587DD755",
    ),
    authority(
        "gabelmoo",
        ([131, 188, 40, 189], 443),
        "ED03BB616EB2F60BEC80151114BB25CEF515B226",
        "F2044413DAC2E02E3D6BCF4735A19BCA1DE97281",
    )
    .with_ipv6([0x2001, 0x638, 0xa000, 0x4140, 0, 0, 0xffff, 0x189], 443),
    authority(
        "dannenberg",
        ([193, 23, 244, 244], 443),
        "0232AF901C31A04EE9848595AF9BB7620D4C5B2E",
        "7BE683E65D48141321C5ED92F075C55364AC7123",
    )
    .with_ipv6([0x2001, 0x678, 0x558, 0x1000, 0, 0, 0, 0x244], 443),
    authority(
        "maatuska",
        ([91, 223, 231, 13], 80),
        "49015F787433103580E3B66A1707A00E60F2D15B",
        "BD6A829255CB08E66FBE7D3748363586E46B3810",
    )
    .with_ipv6([0x2001, 0x67c, 0x8a4, 1, 0, 0, 0, 0x13], 80),
    authority(
        "longclaw",
        ([199, 58, 81, 140], 443),
        "23D15D965BC35114467363C165C4F724B64B4F66",
        "74A910646BCEEFBCD2E874FC1DC997430F968145",
    ),
    authority(
        "faravahar",
        ([216, 218, 219, 41], 443),
        "70849B868D606BAECFB6128C5E3D782029AA394F",
        "E3E42D35F801C9D5AB23584E0025D56FE2B33396",
    ),
    authority(
        "sekhmet",
        ([204, 13, 164, 118], 443),
        "E30CF7B3DFA63FBDC5FC9E46EC75C543AB6D7403",
        "27326CD9AF0C39259CFB383CAFC50F5CEB0D8906",
    ),
];

const fn authority(nickname: &'static str, ipv4: ([u8; 4], u16), v3_ident: &str, rsa_id: &str) -> Authority {
    let ([a, b, c, d], port) = ipv4;
    Authority {
        nickname,
        ipv4: SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port),
        ipv6: None,
        v3_ident: hex(v3_ident),
        rsa_id: hex(rsa_id),
    }
}

impl Authority {
    const fn with_ipv6(mut self, ip: [u16; 8], port: u16) -> Authority {
        let [a, b, c, d, e, f, g, h] = ip;
        self.ipv6 = Some(SocketAddrV6::new(Ipv6Addr::new(a, b, c, d, e, f, g, h), port, 0, 0));
        self
    }
}

/// Reads a hash. The compiler does this, so it also reports a wrong one.
const fn hex(text: &str) -> [u8; 20] {
    let mut hash = [0; 20];
    assert!(text.len() == 2 * hash.len());
    let mut i = 0;
    while i < text.len() {
        let digit = (text.as_bytes()[i] as char).to_digit(16).expect("hex digits");
        hash[i / 2] = hash[i / 2] << 4 | digit as u8;
        i += 1;
    }
    hash
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use data_encoding::HEXUPPER;

    use super::*;

    /// How the C code names an authority, for a comparison with `auth_dirs.inc`.
    fn describe(authority: &Authority) -> String {
        let Authority { nickname, ipv4, ipv6, v3_ident, rsa_id } = authority;
        let ipv6 = ipv6.map(|addr| format!(" ipv6={addr}")).unwrap_or_default();
        let (v3_ident, rsa_id) = (HEXUPPER.encode(v3_ident), HEXUPPER.encode(rsa_id));
        format!("{nickname} orport={} v3ident={v3_ident}{ipv6} {} {rsa_id}", ipv4.port(), ipv4.ip())
    }

    #[test]
    fn authorities() {
        assert_eq!(AUTHORITIES.len(), 9);
        let keys: HashSet<_> = AUTHORITIES.iter().flat_map(|a| [a.v3_ident, a.rsa_id]).collect();
        assert_eq!(keys.len(), 18, "a key appears twice");
        assert_eq!(
            describe(&AUTHORITIES[3]),
            "gabelmoo orport=443 v3ident=ED03BB616EB2F60BEC80151114BB25CEF515B226 \
             ipv6=[2001:638:a000:4140::ffff:189]:443 131.188.40.189 F2044413DAC2E02E3D6BCF4735A19BCA1DE97281"
        );
    }

    /// C Tor has removed bastet in commit 81b703c0, "due to potential compromise". Its key must
    /// not count again.
    #[test]
    fn withdrawn_key() {
        let bastet = hex("27102BC123E7AF1D4741AE047E160C91ADC76B21");
        assert!(AUTHORITIES.iter().all(|authority| authority.v3_ident != bastet));
    }
}
