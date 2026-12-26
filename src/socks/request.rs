//! Reads the requests of applications, in any of the protocols, and writes the answers.
//!
//! Everything after the request and its answer is the same for all protocols.

use std::net::IpAddr;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite};

use super::host::Host;
use super::refusal::Refusal;
use super::{http, socks4, socks5};
use crate::error::{Error, Result};

/// What an application asks for.
#[derive(Debug, PartialEq)]
pub(super) struct Request {
    pub(super) protocol: Protocol,
    pub(super) command: Command,
    pub(super) host: Host,
    /// The application has given an address where SOCKS also has room for a name.
    pub(super) by_address: bool,
    /// It is not 0 for [`Command::Connect`].
    pub(super) port: u16,
    /// Is the same for two requests if and only if they may share a circuit.
    pub(super) isolation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Command {
    Connect,
    /// Tor's extension: look up the address of a name.
    Resolve,
}

impl Command {
    /// The numbers are the same in both versions of SOCKS.
    pub(super) fn from_socks(command: u8) -> Result<Command> {
        match command {
            0x01 => Ok(Command::Connect),
            0xF0 => Ok(Command::Resolve),
            _ => Err(Error::from(Refusal::Command).context(format!("command {command}"))),
        }
    }
}

/// How to speak with the application after its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Protocol {
    Socks5,
    Socks4,
    HttpConnect,
    /// The request is one that the site itself has to answer. The site gets this head, and then as
    /// many bytes from the application.
    HttpForward {
        head: Vec<u8>,
        body: u64,
    },
}

/// The outcome of a request, with the numbers of SOCKS5 (RFC 1928, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Reply {
    Success = 0x00,
    Failure = 0x01,
    NotAllowed = 0x02,
    HostUnreachable = 0x04,
    Refused = 0x05,
    /// "TTL expired", which stands for a timeout.
    Expired = 0x06,
    BadCommand = 0x07,
    /// About onion services with client authorization. No standard has these two: they are those
    /// of C Tor's option `ExtendedErrors`.
    NeedsClientKey = 0xF4,
    WrongClientKey = 0xF5,
}

impl Protocol {
    /// Returns the answer to a request, with the address if that was to be looked up. It is empty
    /// if there is nothing to say.
    pub(super) fn answer(&self, reply: Reply, addr: Option<IpAddr>) -> Vec<u8> {
        match self {
            Protocol::Socks5 => socks5::answer(reply, addr),
            Protocol::Socks4 => socks4::answer(reply, addr),
            Protocol::HttpConnect => http::answer(reply, true),
            Protocol::HttpForward { .. } => http::answer(reply, false),
        }
    }
}

/// Why there is no request to act on, and what to tell the application, if anything.
#[derive(Debug)]
pub(super) struct NoRequest {
    pub(super) err: Error,
    pub(super) answer: Vec<u8>,
}

impl<E: Into<Error>> From<E> for NoRequest {
    fn from(err: E) -> NoRequest {
        NoRequest { err: err.into(), answer: Vec::new() }
    }
}

/// Reads a request in any of the protocols, which differ in their first byte. It does not read
/// further than that.
pub(super) async fn read(conn: &mut (impl AsyncBufRead + AsyncWrite + Unpin)) -> Result<Request, NoRequest> {
    match conn.fill_buf().await?.first() {
        None => Err(Error::msg("the application has closed the connection").into()),
        Some(4) => socks4::read(conn).await,
        Some(first) if first.is_ascii_alphabetic() => http::read(conn).await, // GET, CONNECT and so on
        Some(_) => socks5::read(conn).await,
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom;
    use rand::{RngExt, SeedableRng};

    use super::super::testing::*;
    use super::*;

    /// Returns a request in short, with the credentials after the port.
    fn text(request: &Request) -> String {
        let Request { protocol, command, host, by_address, port, isolation } = request;
        let mut text = format!("{protocol:?} {command:?} {host}:{port}").to_lowercase();
        if *by_address {
            text += ", an address";
        }
        if let Some(isolation) = isolation {
            write!(text, ", as {isolation}").unwrap();
        }
        text
    }

    /// Returns a request with SOCKS5 without credentials.
    fn v5(command: u8, address: &[u8], port: u16) -> Vec<u8> {
        socks5(None, command, address, port).0
    }

    /// Returns a request with SOCKS5 with these authentication methods.
    fn offers(methods: &[u8], more: &[u8]) -> Vec<u8> {
        [&[5, methods.len() as u8], methods, more].concat()
    }

    #[tokio::test]
    async fn requests_are_understood() {
        const IPV4: &[u8] = &[1, 192, 0, 2, 1];
        let ipv6 = |ip: &str| [&[4][..], &ip.parse::<std::net::Ipv6Addr>().unwrap().octets()].concat();
        let longest = format!("{}a", "a.".repeat(127));
        let plain = [5, 1, 0, 3, 1, b'a', 0, 80];
        for (what, sent, answer, want) in [
            ("name", v5(1, &name("A.example"), 443), &[5, 0][..], "socks5 connect a.example:443"),
            ("IPv4", v5(1, IPV4, 80), &[5, 0], "socks5 connect 192.0.2.1:80, an address"),
            ("IPv6", v5(1, &ipv6("2001:db8::1"), 80), &[5, 0], "socks5 connect [2001:db8::1]:80, an address"),
            ("IPv4 in IPv6", v5(1, &ipv6("::ffff:192.0.2.1"), 80), &[5, 0], "socks5 connect 192.0.2.1:80, an address"),
            ("address as a name", v5(1, &name("192.0.2.1"), 80), &[5, 0], "socks5 connect 192.0.2.1:80"),
            ("onion service", v5(1, &name("Name.Onion."), 80), &[5, 0], "socks5 connect name.onion:80"),
            ("lookup", v5(0xF0, &name("a.example"), 0), &[5, 0], "socks5 resolve a.example:0"),
            ("other methods too", offers(&[1, 0, 7], &plain), &[5, 0], "socks5 connect a:80"),
            (
                "credentials",
                socks5(Some(("me", "a\"b")), 1, &name("a"), 80).0,
                &[5, 2, 1, 0],
                r#"socks5 connect a:80, as legacy "me" "a\"b""#,
            ),
            (
                "only credentials",
                offers(&[2], &[&[1, 0, 0][..], &plain].concat()),
                &[5, 2, 1, 0],
                r#"socks5 connect a:80, as legacy "" """#,
            ),
            (
                "Tor's extension",
                socks5(Some(("<torS0X>0", "a")), 1, &name("a"), 80).0,
                &[5, 2, 1, 0],
                r#"socks5 connect a:80, as extended 0 "a""#,
            ),
            ("SOCKS4", b"\x04\x01\x00\x50\xc0\x00\x02\x01\0".to_vec(), &[], "socks4 connect 192.0.2.1:80, an address"),
            ("SOCKS4a", socks4(1, "", "A.example"), &[], "socks4 connect a.example:80"),
            ("user ID", socks4(1, "me", "a.example"), &[], r#"socks4 connect a.example:80, as socks4 "me""#),
            (
                "another address for a name",
                b"\x04\x01\x00\x50\0\0\0\xff\0a.example\0".to_vec(),
                &[],
                "socks4 connect a.example:80",
            ),
            ("IPv6 with SOCKS4a", socks4(1, "", "2001:db8::1"), &[], "socks4 connect [2001:db8::1]:80"),
            ("lookup with SOCKS4a", socks4(0xF0, "", "a.example"), &[], "socks4 resolve a.example:80"),
            (
                "longest strings",
                socks4(1, &"u".repeat(511), &longest),
                &[],
                &format!("socks4 connect {longest}:80, as socks4 \"{}\"", "u".repeat(511)),
            ),
        ] {
            let (request, answered, rest) = read_request(&[&sent[..], b"more"].concat()).await;
            assert_eq!(text(&request.expect(what)), want, "{what}");
            assert_eq!((&answered[..], &rest[..]), (answer, &b"more"[..]), "{what}");

            // It ends anywhere before that.
            for len in 0..sent.len() {
                let (request, answered, _) = read_request(&sent[..len]).await;
                let err = request.expect_err(what);
                assert!(!err.is::<Refusal>() && answer.starts_with(&answered), "{what}, {len} bytes: {err}");
            }
        }
    }

    #[tokio::test]
    async fn requests_are_refused() {
        const FAILURE: &[u8] = &[5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
        const BAD_COMMAND: &[u8] = &[5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0];
        const REJECTED: &[u8] = &[0, 91, 0, 0, 0, 0, 0, 0];
        for (sent, answer, want) in [
            (v5(1, &name("secret.local"), 80), FAILURE, Refusal::InternalHost),
            (v5(1, &[1, 10, 0, 0, 1], 80), FAILURE, Refusal::InternalHost),
            (v5(1, &[&[4][..], &[0; 16]].concat(), 80), FAILURE, Refusal::InternalHost),
            (v5(1, &name("secret.onion\0.com"), 80), FAILURE, Refusal::BadHost),
            (v5(1, &name("secret.example:22"), 80), FAILURE, Refusal::BadHost),
            (v5(1, &name(""), 80), FAILURE, Refusal::BadHost),
            (v5(0xF0, &name("secret.local"), 0), FAILURE, Refusal::InternalHost),
            (v5(1, &name("secret.example"), 0), FAILURE, Refusal::NoPort),
            (v5(2, &[1, 0, 0, 0, 0], 0), BAD_COMMAND, Refusal::Command), // BIND
            (v5(3, &[1, 192, 0, 2, 1], 80), BAD_COMMAND, Refusal::Command), // UDP ASSOCIATE
            (v5(0xF1, &name("secret.example"), 80), BAD_COMMAND, Refusal::Command), // RESOLVE_PTR
            (offers(&[1], b""), &[5, 0xFF], Refusal::NoMethod),          // Only GSSAPI
            (offers(&[], b""), &[], Refusal::Protocol),
            (offers(&[0], &[6, 1, 0, 1]), &[5, 0], Refusal::Protocol),
            (offers(&[0], &[5, 1, 0, 2]), &[5, 0], Refusal::Protocol),
            (offers(&[2], &[2]), &[5, 2], Refusal::Protocol),
            (b"\x16\x03\x01secret".to_vec(), &[], Refusal::Protocol), // TLS
            (socks4(1, "", "localhost"), REJECTED, Refusal::InternalHost),
            (b"\x04\x01\x00\x50\x7f\0\0\x01\0".to_vec(), REJECTED, Refusal::InternalHost),
            (b"\x04\x01\x00\x50\0\0\0\0\0".to_vec(), REJECTED, Refusal::InternalHost),
            (socks4(1, "", "secret example"), REJECTED, Refusal::BadHost),
            (socks4(1, "", ""), REJECTED, Refusal::BadHost),
            (socks4(1, "", &format!("{}a", "a.".repeat(128))), REJECTED, Refusal::BadHost),
            (socks4(2, "", "secret.example"), REJECTED, Refusal::Command),
            (b"\x04\x01\0\0\xc0\0\x02\x01\0".to_vec(), REJECTED, Refusal::NoPort),
            (socks4(1, &"u".repeat(512), "a"), REJECTED, Refusal::Protocol),
            (socks4(1, "", &"n".repeat(512)), REJECTED, Refusal::Protocol),
        ] {
            let (request, answered, _) = read_request(&sent).await;
            let err = request.expect_err("it is accepted");
            assert_eq!((err.find(), &answered[..]), (Some(&want), answer), "{:?}", sent.escape_ascii().to_string());
            assert!(!format!("{err:?} {err:#}").contains("secret"), "{err:?}");
        }
        for username in ["<torS0X>", "<torS0X>0abc", "<torS0X>1", "<torS0X>9"] {
            let (request, answered, _) = read_request(&socks5(Some((username, "a")), 1, &name("a"), 80).0).await;
            assert_eq!(request.unwrap_err().find(), Some(&Refusal::Extended), "{username}");
            assert_eq!(answered, [5, 2, 1, 1]);
        }
    }

    /// Different credentials never have the same token, in whatever protocol.
    #[tokio::test]
    async fn tokens_are_different() {
        let mut seen = Vec::new();
        for (username, password) in [
            ("", ""),
            ("a", ""),
            ("", "a"),
            ("a", "b"),
            ("ab", ""),
            ("a\" \"b", ""),
            ("a", "b\" \""),
            ("\u{ff}", ""),
            ("\\xc3\\xbf", ""),
            ("0", "a"),
            ("<torS0X>0", ""),
            ("<torS0X>0", "a"),
            ("<tors0x>0", "a"),
        ] {
            let request = read_request(&socks5(Some((username, password)), 1, &name("a"), 80).0).await.0;
            seen.push(request.unwrap().isolation.unwrap());
        }
        for user in ["a", "\u{ff}", "a\""] {
            seen.push(read_request(&socks4(1, user, "a")).await.0.unwrap().isolation.unwrap());
        }
        let len = seen.len();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), len, "two are the same: {seen:?}");
    }

    #[test]
    fn answers_have_an_address() {
        let (v4, v6): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
        for (protocol, reply, addr, want) in [
            (Protocol::Socks5, Reply::Success, None, &b"\x05\0\0\x01\0\0\0\0\0\0"[..]),
            (Protocol::Socks5, Reply::Success, Some(v4), b"\x05\0\0\x01\xc0\0\x02\x01\0\0"),
            (Protocol::Socks5, Reply::Success, Some(v6), b"\x05\0\0\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\0\0"),
            (Protocol::Socks5, Reply::Expired, None, b"\x05\x06\0\x01\0\0\0\0\0\0"),
            (Protocol::Socks4, Reply::Success, None, b"\0\x5a\0\0\0\0\0\0"),
            (Protocol::Socks4, Reply::Success, Some(v4), b"\0\x5a\0\0\xc0\0\x02\x01"),
            // There is no room for this one.
            (Protocol::Socks4, Reply::Success, Some(v6), b"\0\x5b\0\0\0\0\0\0"),
            (Protocol::Socks4, Reply::Refused, None, b"\0\x5b\0\0\0\0\0\0"),
        ] {
            assert_eq!(protocol.answer(reply, addr), want, "{protocol:?} {reply:?} {addr:?}");
        }
    }

    /// Nothing that an application sends makes the server panic, or ask for a host that is none.
    #[tokio::test]
    async fn random_requests_are_harmless() {
        let seeds = [
            v5(1, &name("name.example"), 80),
            v5(1, &[1, 192, 0, 2, 1], 80),
            v5(0xF0, &name("name.onion"), 80),
            socks5(Some(("me", "<torS0X>0")), 1, &name("name.onion.example"), 80).0,
            socks4(1, "me", "name.onion"),
            b"CONNECT name.onion:80 HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
            b"POST http://a:b@name.example/a#b HTTP/1.1\r\nContent-Length: 4\r\nConnection: a, b\r\n\r\nbody".to_vec(),
        ];
        let mut rng = StdRng::seed_from_u64(1);
        let mut accepted = 0;
        for i in 0..20_000 {
            let mut sent = seeds[i % seeds.len()].clone();
            for _ in 0..rng.random_range(1..4) {
                let at = rng.random_range(0..sent.len());
                match rng.random_range(0..4) {
                    0 => sent[at] = rng.random(),
                    1 => sent[at] = *b"\0\x01\x05 .:/@[]\r\n%#".choose(&mut rng).unwrap(),
                    2 => sent.insert(at, rng.random()),
                    _ => _ = sent.remove(at),
                }
            }
            let Ok(request) = read_request(&sent).await.0 else { continue };
            accepted += 1;
            let host = request.host.to_string();
            if !matches!(request.host, Host::Addr(_)) {
                assert!(host.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)), "{host:?}");
                assert!(sent.to_ascii_lowercase().windows(host.len()).any(|part| part == host.as_bytes()), "{host:?}");
            }
            let is_onion = host.trim_end_matches('.').ends_with(".onion");
            assert_eq!(matches!(request.host, Host::Onion(_)), is_onion, "{host:?}");
        }
        assert!(accepted > 1000, "only {accepted} requests were accepted");
    }
}
