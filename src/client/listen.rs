//! Where the client accepts connections and questions of applications.

use std::net::SocketAddr;

use tokio::net::{TcpListener, UdpSocket};

use crate::error::{Context as _, Error, Result, bail};

/// Listens for connections at an address that only this computer can reach.
pub(super) async fn tcp(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(parse_loopback(addr)?).await.with_context(|| addr.to_string())
}

/// Listens for DNS questions at an address that only this computer can reach.
pub(super) async fn udp(addr: &str) -> Result<UdpSocket> {
    UdpSocket::bind(parse_loopback(addr)?).await.with_context(|| addr.to_string())
}

/// Reads an address that only this computer must be able to reach. This does not look up names, or
/// the DNS server of the network would learn that the client is started, even if the user has set
/// bridges to hide that.
fn parse_loopback(addr: &str) -> Result<SocketAddr> {
    let localhost = addr.split_once(':').filter(|(host, _)| host.eq_ignore_ascii_case("localhost"));
    let numeric = localhost.map(|(_, port)| format!("127.0.0.1:{port}"));
    let parsed: SocketAddr = numeric
        .as_deref()
        .unwrap_or(addr)
        .parse()
        .map_err(|_| Error::msg(format!("{addr} is not a loopback address with a port, such as 127.0.0.1:9050")))?;
    if !parsed.ip().is_loopback() {
        bail!("{addr} is not a loopback address, such as 127.0.0.1:9050");
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_loopback() {
        for addr in ["127.0.0.1:0", "localhost:0", "LocalHost:0"] {
            assert!(tcp(addr).await.unwrap().local_addr().unwrap().ip().is_loopback(), "{addr}");
            assert!(udp(addr).await.unwrap().local_addr().unwrap().ip().is_loopback(), "{addr}");
        }
        assert_eq!(parse_loopback("[::1]:9050").unwrap(), "[::1]:9050".parse().unwrap());
        for addr in ["0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "computer:0", "a.localhost:0", "", "localhost"] {
            let err = tcp(addr).await.unwrap_err().to_string();
            assert!(err.contains("not a loopback address"), "{addr}: {err}");
        }
        for addr in ["127.0.0.1", "127.0.0.1:port", "127.0.0.1:65536", "localhost:-1"] {
            assert!(parse_loopback(addr).unwrap_err().to_string().contains("with a port"), "{addr}");
        }
    }
}
