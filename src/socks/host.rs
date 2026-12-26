//! Checks the names and addresses that applications ask for.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::refusal::Refusal;
use crate::onion::is_onion_address;

/// How long a name can be in DNS, in SOCKS5 and in C Tor.
pub(super) const MAX_NAME: usize = 255;

/// A host that may be asked for through Tor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Host {
    /// A name in lower case, as from C Tor, so that the exit cannot tell applications apart by it.
    Name(String),
    /// The name of an onion service, which must never reach an exit relay.
    Onion(String),
    Addr(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) | Host::Onion(name) => f.write_str(name),
            Host::Addr(IpAddr::V4(ip)) => ip.fmt(f),
            Host::Addr(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

impl Host {
    /// Reads the host of a request.
    ///
    /// An exit relay reads the host up to a NUL, and may read it up to other characters too. So a
    /// `.onion` name followed by one would not look like a `.onion` name here, but the exit would
    /// learn it. A colon could change the port.
    pub(super) fn parse(host: &[u8]) -> Result<Host, Refusal> {
        // Some applications send the NUL at the end of a C string along with it.
        let host = str::from_utf8(host.strip_suffix(b"\0").unwrap_or(host)).map_err(|_| Refusal::BadHost)?;

        let literal = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);
        if let Ok(addr) = literal.parse() {
            return check_addr(addr).map(Host::Addr);
        }

        let name = host.trim_end_matches('.');
        if host.len() > MAX_NAME || !is_name(name) {
            return Err(Refusal::BadHost);
        }
        if is_onion_address(name) {
            return Ok(Host::Onion(name.to_ascii_lowercase()));
        }
        if ends_in(name, &["local", "localhost"]) {
            return Err(Refusal::InternalHost);
        }
        Ok(Host::Name(host.to_ascii_lowercase()))
    }
}

/// Reports whether C Tor would accept this name, without dots at its end. It can have underscores
/// in it. The last label has to start with a letter, as in every name that exists. Otherwise it can
/// be an unusual form of an IPv4 address, such as `0x7f.1`.
fn is_name(name: &str) -> bool {
    let is_label = |label: &str| {
        label.starts_with(|c: char| c.is_ascii_alphanumeric())
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    name.split('.').all(is_label) && last.starts_with(|c: char| c.is_ascii_alphabetic())
}

/// Reports whether a name is one of these domains or in one. It can have dots at its end.
pub(super) fn ends_in(name: &str, domains: &[&str]) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let is_in = |domain| name.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
    domains.iter().copied().any(is_in)
}

/// The addresses that begin with the first bits of this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Network(pub(super) IpAddr, pub(super) u32);

impl Network {
    const fn v4(ip: [u8; 4], bits: u32) -> Network {
        Network(IpAddr::V4(Ipv4Addr::from_octets(ip)), bits)
    }

    const fn v6(first: u16, bits: u32) -> Network {
        Network(IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0)), bits)
    }

    /// Reports whether all of the other network is in this one.
    fn contains(&self, other: &Network) -> bool {
        let same = match (self.0, other.0) {
            (IpAddr::V4(ip), IpAddr::V4(other)) => (ip.to_bits() ^ other.to_bits()).leading_zeros(),
            (IpAddr::V6(ip), IpAddr::V6(other)) => (ip.to_bits() ^ other.to_bits()).leading_zeros(),
            _ => return false,
        };
        self.1 <= other.1 && self.1 <= same
    }

    /// Reports whether none of the network is on the Internet.
    pub(super) fn is_internal(&self) -> bool {
        INTERNAL.iter().any(|internal| internal.contains(self))
    }
}

/// The addresses that are not on the Internet, as in C Tor's `tor_addr_is_internal`.
const INTERNAL: [Network; 11] = [
    Network::v4([0, 0, 0, 0], 8),
    Network::v4([10, 0, 0, 0], 8),
    Network::v4([100, 64, 0, 0], 10),
    Network::v4([127, 0, 0, 0], 8),
    Network::v4([169, 254, 0, 0], 16),
    Network::v4([172, 16, 0, 0], 12),
    Network::v4([192, 168, 0, 0], 16),
    Network::v6(0, 127),
    Network::v6(0xfc00, 7),
    Network::v6(0xfe80, 10),
    Network::v6(0xfec0, 10),
];

/// Returns an address in the form to use, unless it is not on the Internet.
pub(super) fn check_addr(addr: IpAddr) -> Result<IpAddr, Refusal> {
    let addr = addr.to_canonical();
    if Network(addr, 128).is_internal() { Err(Refusal::InternalHost) } else { Ok(addr) }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom;
    use rand::{RngExt, SeedableRng};

    use super::Refusal::{BadHost, InternalHost};
    use super::*;

    /// What is not the same as the host is only given if that is accepted.
    #[test]
    fn hosts_are_checked() {
        let service = "abcdefg234567z".repeat(4);
        let service = service.as_str();
        let name = |name: &str| Ok(Host::Name(name.to_owned()));
        let onion = |name: &str| Ok(Host::Onion(name.to_owned()));
        let addr = |addr: &str| Ok(Host::Addr(addr.parse().unwrap()));
        for (host, want) in [
            ("example.com", name("example.com")),
            ("EXAMPLE.com.", name("example.com.")),
            ("my_host-1.3com.example", name("my_host-1.3com.example")),
            ("1.2.3.4.example", name("1.2.3.4.example")),
            ("xn--bcher-kva.example", name("xn--bcher-kva.example")),
            ("intranet", name("intranet")),
            ("local.example", name("local.example")),
            ("notlocal", name("notlocal")),
            ("name.onion", onion("name.onion")),
            ("www.Name.Onion.", onion("www.name.onion")),
            ("name.onion..", onion("name.onion")),
            (&format!("www.{service}.onion."), onion(&format!("www.{service}.onion"))),
            // These are not onion services.
            ("name.onion.example", name("name.onion.example")),
            (&format!("{service}.onion.example"), name(&format!("{service}.onion.example"))),
            (&format!("{}a", "a.".repeat(127)), name(&format!("{}a", "a.".repeat(127)))),
            (&format!("{}aa", "a.".repeat(127)), Err(BadHost)),
            // The end of a C string
            ("example.com\0", name("example.com")),
            ("name.onion\0", onion("name.onion")),
            ("127.0.0.1\0", Err(InternalHost)),
            ("", Err(BadHost)),
            ("\0", Err(BadHost)),
            ("name.onion\0\0", Err(BadHost)),
            ("name.onion\0.com", Err(BadHost)),
            ("\0name.onion", Err(BadHost)),
            ("name.onion ", Err(BadHost)),
            ("name.onion\n", Err(BadHost)),
            ("name.onion\t.com", Err(BadHost)),
            ("name.onion/.com", Err(BadHost)),
            ("name.onion:80", Err(BadHost)),
            ("example.com:22", Err(BadHost)),
            ("name.on\u{130}on", Err(BadHost)),  // In lower case it is an ASCII i
            ("name\u{3002}onion", Err(BadHost)), // An ideographic full stop
            ("b\u{fc}cher.example", Err(BadHost)),
            ("user@example.com", Err(BadHost)),
            ("[example.com]", Err(BadHost)),
            (".", Err(BadHost)),
            (".onion", Err(BadHost)),
            ("a..example", Err(BadHost)),
            ("-a.example", Err(BadHost)),
            ("_a.example", Err(BadHost)),
            ("192.0.2.1", addr("192.0.2.1")),
            ("[192.0.2.1]", addr("192.0.2.1")),
            ("2001:db8::1", addr("2001:db8::1")),
            ("[2001:DB8:0::1]", addr("2001:db8::1")),
            ("::ffff:192.0.2.1", addr("192.0.2.1")),
            ("2001:db8::1%name.onion", Err(BadHost)),
            ("[2001:db8::1", Err(BadHost)),
            ("[]", Err(BadHost)),
            ("0x7f.1", Err(BadHost)),
            ("0x7f000001", Err(BadHost)),
            ("127.1", Err(BadHost)),
            ("2130706433", Err(BadHost)),
            ("127.0.0.1.", Err(BadHost)),
            ("127.0.0.01", Err(BadHost)),
            ("::ffff:127.0.0.1", Err(InternalHost)),
            ("[::1]", Err(InternalHost)),
            ("LocalHost", Err(InternalHost)),
            ("a.localhost.", Err(InternalHost)),
            ("printer.local", Err(InternalHost)),
        ] {
            assert_eq!(Host::parse(host.as_bytes()), want, "{host:?}");
        }
        assert_eq!(Host::parse(b"a\xff.example"), Err(BadHost));
        assert_eq!(Host::parse(b"2001:db8::1").unwrap().to_string(), "[2001:db8::1]");
    }

    /// The first and the last address of each network that is not on the Internet, and their
    /// neighbours.
    #[test]
    fn internal_addresses_are_refused() {
        for (first, last) in [
            ("0.0.0.0", "0.255.255.255"),
            ("10.0.0.0", "10.255.255.255"),
            ("100.64.0.0", "100.127.255.255"),
            ("127.0.0.0", "127.255.255.255"),
            ("169.254.0.0", "169.254.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("::", "::1"),
            ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fe80::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            let (first, last): (IpAddr, IpAddr) = (first.parse().unwrap(), last.parse().unwrap());
            let (before, after) = match (first, last) {
                (IpAddr::V4(first), IpAddr::V4(last)) => (
                    first.to_bits().checked_sub(1).map(|ip| Ipv4Addr::from_bits(ip).into()),
                    Ipv4Addr::from_bits(last.to_bits() + 1).into(),
                ),
                (IpAddr::V6(first), IpAddr::V6(last)) => (
                    first.to_bits().checked_sub(1).map(|ip| Ipv6Addr::from_bits(ip).into()),
                    Ipv6Addr::from_bits(last.to_bits() + 1).into(),
                ),
                _ => unreachable!(),
            };
            assert_eq!([first, last].map(check_addr), [Err(InternalHost); 2], "{first} to {last}");
            assert_eq!(check_addr(after), Ok(after));
            assert!(before.is_none_or(|before| check_addr(before) == Ok(before)), "before {first}");
        }
        for (network, internal) in [
            (Network::v4([10, 0, 0, 0], 8), true),
            (Network::v4([10, 0, 0, 0], 7), false), // Some of it is on the Internet
            (Network::v4([192, 168, 7, 0], 24), true),
            (Network::v4([192, 0, 2, 0], 24), false),
            (Network::v6(0xfe80, 12), true),
            (Network::v6(0xfe00, 8), false),
        ] {
            assert_eq!(network.is_internal(), internal, "{network:?}");
        }
    }

    /// However an exit relay reads a name that is accepted, it never finds that of an onion service
    /// in it. It could stop reading at any character that is in no name.
    #[test]
    fn no_onion_name_is_hidden() {
        const PARTS: [&str; 18] = [
            "name",
            ".onion",
            ".Onion",
            "onion",
            ".",
            "example",
            ".example",
            "\0",
            " ",
            ":80",
            "/",
            "%",
            "[",
            "]",
            "::1",
            "192.0.2.1",
            "-",
            "\u{130}",
        ];
        let mut rng = StdRng::seed_from_u64(1);
        let mut accepted = 0;
        for _ in 0..30_000 {
            let len = rng.random_range(1..6);
            let host: String = (0..len).map(|_| *PARTS.choose(&mut rng).unwrap()).collect();
            let in_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
            let is_onion = |part: &str| part.trim_end_matches('.').to_ascii_lowercase().ends_with(".onion");
            match Host::parse(host.as_bytes()) {
                Ok(Host::Name(name)) => {
                    accepted += 1;
                    assert!(name.chars().all(in_name), "{host:?} is accepted as {name:?}");
                    assert!(!host.split(|c| !in_name(c)).any(is_onion), "{host:?} is accepted as {name:?}");
                }
                Ok(Host::Onion(name)) => assert!(host.to_ascii_lowercase().starts_with(&name), "{host:?}: {name:?}"),
                _ => {}
            }
        }
        assert!(accepted > 1000, "only {accepted} names were accepted");
    }
}
