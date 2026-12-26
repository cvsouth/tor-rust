//! SOCKS4, and SOCKS4a, which can also have a name in it.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use super::host::{Host, check_addr};
use super::refusal::Refusal;
use super::request::{Command, NoRequest, Protocol, Reply, Request};
use crate::error::{Context, Result};

/// The only answers there are, so the reason for a failure is only in the log.
const GRANTED: u8 = 90;
const REJECTED: u8 = 91;

/// How long the user ID and the name can be, with the NUL at the end. C Tor takes no longer
/// request than that.
const MAX_STRING: usize = 512;

pub(super) async fn read(conn: &mut (impl AsyncBufRead + Unpin)) -> Result<Request, NoRequest> {
    parse(conn).await.map_err(|err| {
        let refused = err.is::<Refusal>();
        NoRequest { err, answer: if refused { answer(Reply::Failure, None) } else { Vec::new() } }
    })
}

/// As in C Tor, requests with different user IDs do not share a circuit.
async fn parse(conn: &mut (impl AsyncBufRead + Unpin)) -> Result<Request> {
    // VER(1) CMD(1) PORT(2) IP(4) USERID NUL, and in SOCKS4a also NAME NUL
    let mut head = [0; 8];
    conn.read_exact(&mut head).await.context("read SOCKS4 request")?;
    let [_, command, port_high, port_low, ip @ ..] = head;
    let user = read_string(conn).await.context("read user ID")?;
    // 0.0.0.x is no address that anybody can connect to. It announces a name.
    let has_name = ip[..3] == [0; 3] && ip[3] != 0;
    let host = match has_name {
        true => Host::parse(&read_string(conn).await.context("read name")?),
        false => check_addr(ip.into()).map(Host::Addr),
    };

    let command = Command::from_socks(command)?;
    let host = host?;
    let port = u16::from_be_bytes([port_high, port_low]);
    if port == 0 && command == Command::Connect {
        return Err(Refusal::NoPort.into());
    }
    let isolation = (!user.is_empty()).then(|| format!("socks4 \"{}\"", user.escape_ascii()));
    Ok(Request { protocol: Protocol::Socks4, command, host, by_address: !has_name, port, isolation })
}

/// Reads bytes up to a NUL.
async fn read_string(conn: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    let mut string = Vec::new();
    conn.take(MAX_STRING as u64).read_until(0, &mut string).await?;
    match string.pop() {
        Some(0) => Ok(string),
        _ if string.len() + 1 == MAX_STRING => Err(Refusal::Protocol.into()),
        _ => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
    }
}

/// See [`Protocol::answer`].
pub(super) fn answer(reply: Reply, addr: Option<IpAddr>) -> Vec<u8> {
    let (code, ip) = match (reply, addr) {
        (Reply::Success, None) => (GRANTED, Ipv4Addr::UNSPECIFIED),
        (Reply::Success, Some(IpAddr::V4(ip))) => (GRANTED, ip),
        _ => (REJECTED, Ipv4Addr::UNSPECIFIED), // There is no room for an IPv6 address
    };
    // VER(1) CODE(1) PORT(2) IP(4). The version is that of the answer, not of SOCKS.
    [&[0, code, 0, 0][..], &ip.octets()].concat()
}
