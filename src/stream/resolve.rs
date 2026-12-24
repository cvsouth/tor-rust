//! Has relays look up names.

use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::{EndError, Stream};
use crate::circuit::Circuit;
use crate::circuit::relay;
use crate::error::{Context as _, Error, Result, bail};
use crate::onion::is_onion_address;

/// DNS has no answer, as far as the relay knows. If the relay only failed to look it up, the
/// error is another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("there is no such name")]
pub struct NotFound;

/// Types of the answers in RESOLVED (tor-spec, "Remote hostname lookup").
const NAME: u8 = 0x00;
const IPV4: u8 = 0x04;
const IPV6: u8 = 0x06;
const ERROR_TRANSIENT: u8 = 0xF0;
const ERROR_PERMANENT: u8 = 0xF1;

/// Has the circuit's last relay look up the addresses of a host name. If there is an IPv4
/// address, the first one is. The error has an [`EndError`] in it if the relay could not or
/// would not do it, and [`NoAnswer`](crate::circuit::NoAnswer) if it has not answered within
/// `limit`. Names that end in `.onion` are refused.
///
/// The relay can answer what it likes, also with addresses of a local network.
pub async fn resolve(circuit: &Arc<Circuit>, name: &str, limit: Duration) -> Result<Vec<IpAddr>> {
    let addrs = lookup(circuit, name, limit).await?.addrs;
    if addrs.is_empty() { Err(not_resolved()) } else { Ok(addrs) }
}

/// Has the circuit's last relay look up the host name of an address. The errors are those of
/// [`resolve`]. The relay can answer with any string.
pub async fn resolve_ptr(circuit: &Arc<Circuit>, addr: IpAddr, limit: Duration) -> Result<String> {
    let names = lookup(circuit, &reverse_name(addr), limit).await?.names;
    names.into_iter().next().ok_or_else(not_resolved)
}

/// Returns the name under which DNS has the host name of an address.
fn reverse_name(addr: IpAddr) -> String {
    let mut name = String::new();
    match addr.to_canonical() {
        IpAddr::V4(ip) => {
            for byte in ip.octets().iter().rev() {
                let _ = write!(name, "{byte}.");
            }
            name + "in-addr.arpa"
        }
        IpAddr::V6(ip) => {
            for byte in ip.octets().iter().rev() {
                let _ = write!(name, "{:x}.{:x}.", byte & 0xf, byte >> 4);
            }
            name + "ip6.arpa"
        }
    }
}

#[derive(Debug, Default, PartialEq)]
struct Answers {
    addrs: Vec<IpAddr>,
    names: Vec<String>,
}

async fn lookup(circuit: &Arc<Circuit>, name: &str, limit: Duration) -> Result<Answers> {
    if name.contains('\0') {
        bail!("name contains a NUL");
    }
    if is_onion_address(name) {
        bail!(".onion names have no address, and an exit relay must not learn them");
    }
    let body = [name.as_bytes(), &[0]].concat();
    let mut stream = Stream::request(circuit, relay::RESOLVE, &body, limit).await?;
    let answer = std::future::poll_fn(|cx| stream.poll_answer(cx)).await.context("wait for RESOLVED")?;
    match answer.command() {
        relay::RESOLVED => parse_resolved(answer.data()),
        relay::END => Err(Error::new(EndError::from_message(&answer)).context("resolve rejected")),
        command => bail!("unexpected relay command {command} while waiting for RESOLVED"),
    }
}

/// Reads the body of RESOLVED.
fn parse_resolved(mut body: &[u8]) -> Result<Answers> {
    let mut answers = Answers::default();
    while let [kind, len, rest @ ..] = body {
        // The value is followed by a TTL of 4 bytes.
        let Some((value, rest)) = rest.split_at_checked((*len).into()).filter(|(_, rest)| rest.len() >= 4) else {
            break;
        };
        body = &rest[4..];
        match *kind {
            IPV4 => answers.addrs.extend(<[u8; 4]>::try_from(value).map(IpAddr::from)),
            IPV6 => answers.addrs.extend(<[u8; 16]>::try_from(value).map(IpAddr::from)),
            NAME => answers.names.push(String::from_utf8_lossy(value).into_owned()),
            ERROR_TRANSIENT => return Err(not_resolved()),
            ERROR_PERMANENT => return Err(not_resolved().marked(NotFound)),
            _ => {}
        }
    }
    if !body.is_empty() {
        bail!("RESOLVED is too short");
    }
    Ok(answers)
}

fn not_resolved() -> Error {
    Error::new(EndError { reason: EndError::RESOLVE_FAILED }).context("the relay found no address")
}
