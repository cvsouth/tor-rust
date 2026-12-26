//! SOCKS5 (RFC 1928 and 1929), with Tor's extensions.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::host::{Host, check_addr};
use super::refusal::Refusal;
use super::request::{Command, NoRequest, Protocol, Reply, Request};
use crate::error::{Context, Error, Result};

const VERSION: u8 = 5;
/// The version of the messages with username and password.
const PASSWORD_VERSION: u8 = 1;

/// Authentication methods.
const NO_PASSWORD: u8 = 0x00;
const PASSWORD: u8 = 0x02;
const NONE_OF_THEM: u8 = 0xFF;

/// Types of addresses.
const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;

/// Starts a username that uses Tor's extensions. The byte after it is the format.
/// See <https://spec.torproject.org/socks-extensions.html>.
const EXTENSION_MAGIC: &[u8] = b"<torS0X>";

pub(super) async fn read(conn: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<Request, NoRequest> {
    let isolation = shake_hands(conn).await?;

    // VER(1) CMD(1) RSV(1) ATYP(1), and then the address and PORT(2)
    let mut head = [0; 4];
    conn.read_exact(&mut head).await.context("read request header")?;
    let [version, command, _, kind] = head;
    check_version("version", version, VERSION)?;
    let host = match kind {
        IPV4 => check_addr(conn.read_u32().await.context("read address")?.to_be_bytes().into()).map(Host::Addr),
        IPV6 => check_addr(conn.read_u128().await.context("read address")?.to_be_bytes().into()).map(Host::Addr),
        NAME => Host::parse(&read_string(conn).await.context("read name")?),
        _ => return Err(Error::from(Refusal::Protocol).context(format!("address type {kind}")).into()),
    };
    let port = conn.read_u16().await.context("read port")?;

    // Only now, because the application may only read the answer when all is sent.
    let refused = |err, reply| NoRequest { err, answer: answer(reply, None) };
    let command = Command::from_socks(command).map_err(|err| refused(err, Reply::BadCommand))?;
    let host = host.map_err(|refusal| refused(refusal.into(), Reply::Failure))?; // as C Tor answers
    if port == 0 && command == Command::Connect {
        return Err(refused(Refusal::NoPort.into(), Reply::Failure));
    }
    Ok(Request { protocol: Protocol::Socks5, command, host, by_address: kind != NAME, port, isolation })
}

fn check_version(of: &str, version: u8, want: u8) -> Result<()> {
    if version == want { Ok(()) } else { Err(Error::from(Refusal::Protocol).context(format!("{of} {version}"))) }
}

/// Agrees on the authentication method. If the application sends credentials, this returns the
/// isolation token for them.
async fn shake_hands(conn: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<Option<String>, NoRequest> {
    // VER(1) NMETHODS(1) METHODS(NMETHODS)
    check_version("SOCKS version", conn.read_u8().await?, VERSION)?;
    let methods = read_string(conn).await.context("read methods")?;
    if methods.is_empty() {
        return Err(Error::from(Refusal::Protocol).context("no methods offered").into());
    }

    // An application that offers credentials has a reason to, so prefer them to no authentication,
    // as C Tor does.
    if methods.contains(&PASSWORD) {
        conn.write_all(&[VERSION, PASSWORD]).await?;
        return read_credentials(conn).await.map(Some);
    }
    if !methods.contains(&NO_PASSWORD) {
        return Err(NoRequest { err: Refusal::NoMethod.into(), answer: vec![VERSION, NONE_OF_THEM] });
    }
    conn.write_all(&[VERSION, NO_PASSWORD]).await?;
    Ok(None)
}

/// Reads and answers a message with username and password, and returns the isolation token for it.
/// Any will do: they are only there to keep streams apart.
async fn read_credentials(conn: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<String, NoRequest> {
    // VER(1) ULEN(1) UNAME(ULEN) PLEN(1) PASSWD(PLEN)
    check_version("auth version", conn.read_u8().await?, PASSWORD_VERSION)?;
    let username = read_string(conn).await.context("read username")?;
    let password = read_string(conn).await.context("read password")?;

    let Some(token) = isolation_token(&username, &password) else {
        return Err(NoRequest { err: Refusal::Extended.into(), answer: vec![PASSWORD_VERSION, 1] });
    };
    conn.write_all(&[PASSWORD_VERSION, 0]).await?;
    Ok(token)
}

/// Returns a text that is the same for two pairs of credentials if and only if their streams may
/// share a circuit, or `None` if they use an unknown extension.
fn isolation_token(username: &[u8], password: &[u8]) -> Option<String> {
    let password = password.escape_ascii();
    match username.strip_prefix(EXTENSION_MAGIC) {
        None => Some(format!("legacy \"{}\" \"{password}\"", username.escape_ascii())),
        Some(b"0") => Some(format!("extended 0 \"{password}\"")),
        Some(_) => None,
    }
}

/// Reads bytes that have their number in front of them.
async fn read_string(conn: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut string = vec![0; conn.read_u8().await?.into()];
    conn.read_exact(&mut string).await?;
    Ok(string)
}

/// See [`Protocol::answer`].
pub(super) fn answer(reply: Reply, addr: Option<IpAddr>) -> Vec<u8> {
    // VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR(4 or 16) BND.PORT(2). The port has no meaning.
    let mut answer = vec![VERSION, reply as u8, 0];
    match addr.unwrap_or(Ipv4Addr::UNSPECIFIED.into()) {
        IpAddr::V4(ip) => {
            answer.push(IPV4);
            answer.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            answer.push(IPV6);
            answer.extend(ip.octets());
        }
    }
    answer.extend([0, 0]);
    answer
}
