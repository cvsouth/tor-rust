//! Speaks SOCKS5 with a program, to have it connect to a bridge.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Result, bail};

/// The length limit of the username and of the password.
const MAX_FIELD: usize = 255;

/// The meaning of the status in the answer to a request (RFC 1928).
const FAILURES: [&str; 9] = [
    "none",
    "general failure",
    "not allowed",
    "network unreachable",
    "host unreachable",
    "connection refused",
    "no answer",
    "command not supported",
    "address type not supported",
];

/// Has the proxy at the other end of `conn` connect to the bridge. It gets the same as from C Tor
/// (see `connection_read_proxy_handshake` there), with the arguments as username and password.
pub(super) async fn connect(
    conn: &mut (impl AsyncRead + AsyncWrite + Unpin),
    bridge: SocketAddr,
    args: &str,
) -> Result<()> {
    const NO_AUTH: u8 = 0;
    const PASSWORD: u8 = 2;

    if args.len() > 2 * MAX_FIELD {
        bail!("the arguments are too long");
    }
    let methods: &[u8] = if args.is_empty() { &[5, 1, NO_AUTH] } else { &[5, 2, NO_AUTH, PASSWORD] };
    match ask(conn, methods).await? {
        NO_AUTH => {} // C Tor goes on without the arguments too
        PASSWORD if !args.is_empty() => {
            // If the arguments fit into the username, the password is a zero byte, since it may not
            // be empty.
            let (user, password) = args.as_bytes().split_at(args.len().min(MAX_FIELD));
            let password = if password.is_empty() { &[0] } else { password };
            let mut login = vec![1];
            for field in [user, password] {
                login.push(field.len() as u8);
                login.extend_from_slice(field);
            }
            if ask(conn, &login).await? != 0 {
                bail!("the program refuses the arguments");
            }
        }
        _ => bail!("the program does not take connections without a password"),
    }

    let mut request = vec![5, 1, 0];
    match bridge.ip() {
        IpAddr::V4(ip) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&bridge.port().to_be_bytes());
    let status = ask(conn, &request).await?;
    if status != 0 {
        let failure = FAILURES.get(usize::from(status)).unwrap_or(&"unknown failure");
        bail!("could not connect to the bridge: {failure} (SOCKS5 status {status})");
    }

    // The rest of the answer, and nothing after it: a zero, the kind of an address, the address and
    // a port. They say nothing of interest.
    let mut kind = [0; 2];
    conn.read_exact(&mut kind).await?;
    let len = match kind[1] {
        1 => 4,
        3 => usize::from(conn.read_u8().await?),
        4 => 16,
        _ => bail!("the answer of the program is not SOCKS5"),
    };
    conn.read_exact(&mut vec![0; len + 2]).await?;
    Ok(())
}

/// Sends a message and returns the second byte of the answer, which says what the proxy makes of
/// it. The first byte is the same version as in the message.
async fn ask(conn: &mut (impl AsyncRead + AsyncWrite + Unpin), message: &[u8]) -> Result<u8> {
    conn.write_all(message).await?;
    let mut answer = [0; 2];
    conn.read_exact(&mut answer).await?;
    if answer[0] != message[0] {
        bail!("the answer of the program is not SOCKS5");
    }
    Ok(answer[1])
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use data_encoding::HEXLOWER_PERMISSIVE;
    use tokio::io::duplex;
    use tokio::join;
    use tokio::time::timeout;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        HEXLOWER_PERMISSIVE.decode(text.replace(' ', "").as_bytes()).unwrap()
    }

    /// Connects through a proxy that waits for the first text of each step and answers with the
    /// second, both in hexadecimal. Then the bridge sends "hello", and the proxy closes the
    /// connection.
    async fn connect_with(bridge: &str, args: &str, steps: &[(String, &str)]) -> Result<()> {
        let (mut client, mut proxy) = duplex(1024);
        let client = async {
            connect(&mut client, bridge.parse().unwrap(), args).await?;
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await?;
            assert_eq!(rest, b"hello", "what the bridge sends is not complete");
            Ok(())
        };
        let proxy = async move {
            for (want, answer) in steps {
                let mut got = vec![0; want.replace(' ', "").len() / 2];
                proxy.read_exact(&mut got).await.unwrap();
                assert_eq!(got, hex(want));
                proxy.write_all(&hex(answer)).await.unwrap();
            }
            let _ = proxy.write_all(b"hello").await;
        };
        timeout(Duration::from_secs(1), async { join!(client, proxy).0 }).await.expect("each waits for the other")
    }

    const IPV4: &str = "192.0.2.77:9001";
    const REQUEST: &str = "05 01 00 01 c000024d 2329";
    const OK: &str = "05 00 00 01 7f000001 0050";

    #[tokio::test(start_paused = true)]
    async fn sends_what_c_tor_sends() {
        let args = "0123456789".repeat(51);
        let ascii = |text: &str| HEXLOWER_PERMISSIVE.encode(text.as_bytes());
        for (bridge, args, login, request) in [
            (IPV4, "", None, REQUEST),
            ("[2001:db8::77]:443", "", None, "05 01 00 04 20010db8000000000000000000000077 01bb"),
            (IPV4, "a=b", Some("01 03 613d62 01 00".into()), REQUEST),
            (IPV4, &args[..255], Some(format!("01 ff {} 01 00", ascii(&args[..255]))), REQUEST),
            (IPV4, &args[..256], Some(format!("01 ff {} 01 35", ascii(&args[..255]))), REQUEST),
            (IPV4, &args, Some(format!("01 ff {} ff {}", ascii(&args[..255]), ascii(&args[255..]))), REQUEST),
        ] {
            let mut steps = match login {
                None => vec![("05 01 00".to_owned(), "05 00")],
                Some(login) => vec![("05 02 00 02".to_owned(), "05 02"), (login, "01 00")],
            };
            steps.push((request.to_owned(), OK));
            connect_with(bridge, args, &steps).await.unwrap();
        }
        let err = connect_with(IPV4, &format!("{args}x"), &[]).await.unwrap_err();
        assert_eq!(err.to_string(), "the arguments are too long");
    }

    #[tokio::test(start_paused = true)]
    async fn understands_all_answers() {
        let greeting = |answer| ("05 02 00 02".to_owned(), answer);
        let login = |answer| ("01 03 613d62 01 00".to_owned(), answer);
        let request = |answer| (REQUEST.to_owned(), answer);
        let not_socks = Some("the answer of the program is not SOCKS5");
        for (steps, want) in [
            // C Tor goes on without the arguments too.
            (vec![greeting("05 00"), request(OK)], None),
            (vec![greeting("05 02"), login("01 00"), request("05 00 00 03 04 6e616d65 0050")], None),
            (vec![greeting("05 02"), login("01 00"), request("05 00 00 03 00 0050")], None),
            (vec![greeting("05 02"), login("01 00"), request(&format!("05 00 00 04 {} 0050", "00".repeat(16)))], None),
            (vec![greeting("05 02"), login("01 01")], Some("the program refuses the arguments")),
            (vec![greeting("05 ff")], Some("the program does not take connections without a password")),
            (
                vec![greeting("05 00"), request("05 05 00 01 00000000 0000")],
                Some("could not connect to the bridge: connection refused (SOCKS5 status 5)"),
            ),
            (
                vec![greeting("05 00"), request("05 09")],
                Some("could not connect to the bridge: unknown failure (SOCKS5 status 9)"),
            ),
            (vec![greeting("04 00")], not_socks),
            (vec![greeting("05 02"), login("05 00")], not_socks),
            (vec![greeting("05 00"), request("01 00 00 01")], not_socks),
            (vec![greeting("05 00"), request("05 00 00 02")], not_socks),
        ] {
            let result = connect_with(IPV4, "a=b", &steps).await;
            assert_eq!(result.as_ref().err().map(ToString::to_string).as_deref(), want, "{steps:?}");
            assert!(!result.is_err_and(|err| err.is::<io::Error>()), "{steps:?}");
        }

        let steps = [("05 01 00".to_owned(), "05 02")];
        let err = connect_with(IPV4, "", &steps).await.unwrap_err();
        assert_eq!(err.to_string(), "the program does not take connections without a password");
    }

    /// The program can end at any time.
    #[tokio::test]
    async fn reports_the_end_of_the_connection() {
        let answers = hex(&format!("05 02 01 00 {OK}"));
        for len in 0..answers.len() {
            let (mut client, mut proxy) = duplex(1024);
            proxy.write_all(&answers[..len]).await.unwrap();
            proxy.shutdown().await.unwrap();
            let err = connect(&mut client, IPV4.parse().unwrap(), "a=b").await.unwrap_err();
            assert!(err.is::<io::Error>(), "after {len} bytes: {err}");
        }
    }
}
