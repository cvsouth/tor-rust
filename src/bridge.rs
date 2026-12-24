//! Reads bridge lines. A bridge is a relay that is in no public list, for use where access to
//! Tor is blocked. Its line says how to reach it, in the format of C Tor and Tor Browser:
//!
//! ```text
//! [transport] address:port [fingerprint] [key=value ...]
//! ```

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use data_encoding::HEXUPPER_PERMISSIVE;

use crate::error::{Context, Error, Result, bail};

/// A bridge line. Whoever learns of a bridge can block it, so this always prints as `[bridge]`, in
/// a log too. Its fields do not.
#[derive(Clone, PartialEq, Eq)]
pub struct Line {
    /// The pluggable transport that it needs, in lower case.
    pub transport: Option<String>,
    /// Some transports do not connect there, but only tell bridges apart by it.
    pub addr: SocketAddr,
    /// The SHA-1 of its RSA identity key, which is called the fingerprint.
    pub rsa_id: Option<[u8; 20]>,
    /// What the transport needs to know, each as `key=value`.
    pub args: Vec<String>,
}

/// How long [`Line::encoded_args`] can be. They go to the transport as username and password,
/// which have at most 255 bytes each in SOCKS5.
const MAX_ENCODED_ARGS: usize = 2 * 255;

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[bridge]")
    }
}

impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[bridge]")
    }
}

impl FromStr for Line {
    type Err = Error;

    /// Reads one line, which can begin with the word Bridge, as in a torrc, or have quotes and a
    /// comma around it, as in the pt_config.json of Tor Browser. The error does not quote it.
    fn from_str(line: &str) -> Result<Line> {
        let line = line.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ','));
        // There can be more than one by mistake. No transport has that name.
        let mut items = line.split_whitespace().skip_while(|item| item.eq_ignore_ascii_case("Bridge")).peekable();
        let transport = items.next_if(|item| is_transport(item)).map(str::to_ascii_lowercase);
        let addr = parse_addr(items.next().ok_or(Error::msg("no address"))?)?;

        let fingerprint = match transport {
            None => items.by_ref().collect(), // It is also written in groups of four digits
            Some(_) => items.next_if(|item| !is_key_value(item)).unwrap_or_default().to_string(),
        };
        let rsa_id = parse_fingerprint(&fingerprint)?;
        let args: Vec<_> = items.map(String::from).collect();
        if !args.iter().all(|arg| is_key_value(arg)) {
            bail!("something after the fingerprint is not in the form key=value");
        }
        let line = Line { transport, addr, rsa_id, args };
        if line.encoded_args().len() > MAX_ENCODED_ARGS {
            bail!("the key=value items have more than {MAX_ENCODED_ARGS} bytes");
        }
        Ok(line)
    }
}

/// Reads the lines of a file. Empty ones and those that begin with `#` do not count.
pub fn parse_list(text: &str) -> Result<Vec<Line>> {
    // Some editors on Windows begin files with this character.
    let lines = text.trim_start_matches('\u{feff}').lines().map(str::trim).enumerate();
    lines
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(i, line)| line.parse().with_context(|| format!("line {}", i + 1)))
        .collect()
}

impl Line {
    /// Returns the arguments as the transport gets them. The specification of pluggable
    /// transports also says to escape `=`, but C Tor does not, and transports do not mind.
    pub fn encoded_args(&self) -> String {
        let escaped: Vec<_> = self.args.iter().map(|arg| arg.replace('\\', r"\\").replace(';', r"\;")).collect();
        escaped.join(";")
    }
}

/// Reports whether an item has the form of a transport's name, which no address has.
fn is_transport(item: &str) -> bool {
    !item.starts_with(|c: char| c.is_ascii_digit()) && item.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_key_value(item: &str) -> bool {
    item.find('=').is_some_and(|at| at > 0)
}

/// Reads an IP address with a port. As in C Tor, the port can be missing, and then the brackets
/// of an IPv6 address too.
fn parse_addr(item: &str) -> Result<SocketAddr> {
    let candidates = [item.to_string(), format!("{item}:443"), format!("[{item}]:443")];
    let parsed = candidates.iter().find_map(|candidate| candidate.parse::<SocketAddr>().ok());
    match parsed {
        Some(addr) if addr.port() != 0 && !item.contains('%') => {
            Ok(SocketAddr::new(addr.ip().to_canonical(), addr.port()))
        }
        _ => bail!("the address is not an IP address with a port, such as 192.0.2.1:443 or [2001:db8::1]:443"),
    }
}

/// Reads the identity, if there is one. All zeros count as none.
fn parse_fingerprint(digits: &str) -> Result<Option<[u8; 20]>> {
    if digits.is_empty() {
        return Ok(None);
    }
    if digits.chars().count() != 40 {
        bail!("the fingerprint does not have 40 digits");
    }
    match HEXUPPER_PERMISSIVE.decode(digits.as_bytes()).ok().and_then(|id| <[u8; 20]>::try_from(id).ok()) {
        Some(id) => Ok(Some(id).filter(|id| *id != [0; 20])),
        None => bail!("the fingerprint has other characters than 0-9 and A-F"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FINGERPRINT: &str = "0123456789ABCDEF0123456789abcdef01234567";

    #[test]
    fn reads_lines() {
        let long = format!("url={}", "x".repeat(506)); // As long as it may be
        let f = FINGERPRINT;
        for (line, transport, addr, fingerprint, args) in [
            (format!("192.0.2.1:9001 {f}"), "", "192.0.2.1:9001", f, ""),
            ("192.0.2.1:9001".into(), "", "192.0.2.1:9001", "", ""),
            (format!("[2001:db8::1]:9001 {f}"), "", "[2001:db8::1]:9001", f, ""),
            (format!("192.0.2.1 {f}"), "", "192.0.2.1:443", f, ""),
            ("[2001:db8::1]".into(), "", "[2001:db8::1]:443", "", ""),
            ("2001:db8::1".into(), "", "[2001:db8::1]:443", "", ""),
            ("[::ffff:192.0.2.1]:9001".into(), "", "192.0.2.1:9001", "", ""),
            ("192.0.2.1:9001 0123 4567 89AB CDEF 0123  4567 89ab cdef 0123 4567".into(), "", "192.0.2.1:9001", f, ""),
            (format!(" \t192.0.2.1:9001\t {f}\r\n"), "", "192.0.2.1:9001", f, ""),
            ("Bridge 192.0.2.1:9001".into(), "", "192.0.2.1:9001", "", ""),
            ("Bridge bridge obfs4 192.0.2.1:9001".into(), "obfs4", "192.0.2.1:9001", "", ""),
            (
                format!("obfs4 192.0.2.1:9001 {f} cert=ab/c+d== iat-mode=0"),
                "obfs4",
                "192.0.2.1:9001",
                f,
                "cert=ab/c+d==;iat-mode=0",
            ),
            (format!("meek_lite 192.0.2.1:9001 {f}"), "meek_lite", "192.0.2.1:9001", f, ""),
            (
                "obfs4 [2001:db8::1]:9001 cert=x iat-mode=0".into(),
                "obfs4",
                "[2001:db8::1]:9001",
                "",
                "cert=x;iat-mode=0",
            ),
            ("abc123 192.0.2.1:9001".into(), "abc123", "192.0.2.1:9001", "", ""),
            (r"x 192.0.2.1:9001 a=;\ b=".into(), "x", "192.0.2.1:9001", "", r"a=\;\\;b="),
            (format!("x 192.0.2.1:9001 {long}"), "x", "192.0.2.1:9001", "", &long),
            (format!("192.0.2.1:9001 {}", "0".repeat(40)), "", "192.0.2.1:9001", "", ""),
            (
                format!("    \"obfs4 192.0.2.1:9001 {f} cert=x iat-mode=0\",\r"),
                "obfs4",
                "192.0.2.1:9001",
                f,
                "cert=x;iat-mode=0",
            ),
            ("'192.0.2.1:9001'".into(), "", "192.0.2.1:9001", "", ""),
            ("OBFS4 192.0.2.1:9001".into(), "obfs4", "192.0.2.1:9001", "", ""),
            (
                "snowflake 0.0.3.0:1 url=https://example.com/".into(),
                "snowflake",
                "0.0.3.0:1",
                "",
                "url=https://example.com/",
            ),
        ] {
            let got: Line = line.parse().unwrap_or_else(|err| panic!("{line}: {err}"));
            assert_eq!(got.transport.as_deref().unwrap_or_default(), transport, "{line}");
            assert_eq!(got.addr, addr.parse().unwrap(), "{line}");
            let rsa_id = got.rsa_id.map(|id| HEXUPPER_PERMISSIVE.encode(&id)).unwrap_or_default();
            assert_eq!(rsa_id, fingerprint.to_uppercase(), "{line}");
            assert_eq!(got.encoded_args(), args, "{line}");
            // The line written out again means the same.
            let again = [transport, addr, fingerprint, &got.args.join(" ")].join(" ");
            assert!(again.parse::<Line>().unwrap() == got, "{again}");
        }
    }

    /// An error does not tell what is in the line, because errors end up in logs, which people
    /// publish.
    #[test]
    fn refuses_wrong_lines() {
        let f = FINGERPRINT;
        for line in [
            "",
            "obfs4",
            "Bridge",
            "192.0.2.77:0",
            "192.0.2.77:65536",
            "192.0.2.77:",
            "bridge.example.com:9001",
            "[fe80::77%eth0]:9001",
            "[fe80::77%2]:9001",
            "fe80::77%2",
            &format!("192.0.2.77:9001 {}", &f[1..]),
            &format!("192.0.2.77:9001 {f}0"),
            &format!("192.0.2.77:9001 x{}", &f[1..]),
            &format!("192.0.2.77:9001 é{}", &f[1..]),
            &format!("192.0.2.77:9001 {f} cert=secret77"),
            &format!("obfs4 192.0.2.77:9001 {f} {f}"),
            &format!("obfs4 192.0.2.77:9001 {f} =secret77"),
            "obfs4 192.0.2.77:9001 cert=x secret77",
            &format!("obfs4 192.0.2.77:9001 cert={}", "secret77".repeat(64)),
            &format!("obfs4 192.0.2.77:9001 cert={}", ";".repeat(255)),
        ] {
            let err = line.parse::<Line>().expect_err(line).to_string();
            for secret in ["77", &f[1..10], "example."] {
                assert!(!err.contains(secret), "{line}: {err}");
            }
        }
    }

    #[test]
    fn reads_lists() {
        let text = "\u{feff}192.0.2.1:9001\r\n\r\n  # obfs4 192.0.2.2:9001\r\n\tobfs4 192.0.2.3:9001 cert=x\r\n\
                    Bridge 192.0.2.4:9001";
        let lines = parse_list(text).unwrap();
        let addrs: Vec<_> = lines.iter().map(|line| (line.transport.as_deref(), line.addr.to_string())).collect();
        assert_eq!(
            addrs,
            [
                (None, "192.0.2.1:9001".into()),
                (Some("obfs4"), "192.0.2.3:9001".into()),
                (None, "192.0.2.4:9001".into())
            ]
        );
        assert!(parse_list("# none\n\n").unwrap().is_empty());
        let err = parse_list("192.0.2.1:9001\n\nUseBridges 1\n").unwrap_err().to_string();
        assert!(err.starts_with("line 3: "), "{err}");
    }

    #[test]
    fn is_secret() {
        let line: Line = format!("obfs4 192.0.2.77:9001 {FINGERPRINT} cert=secret").parse().unwrap();
        assert_eq!(format!("{line} {line:?} {:?}", [&line]), "[bridge] [bridge] [[bridge]]");
        assert!(!format!("{:#?}", Some(line)).contains("77"));
    }
}
