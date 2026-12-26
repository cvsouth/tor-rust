//! The listeners. These tests have real connections.

use std::io::ErrorKind;

use tokio::io::{AsyncReadExt, duplex};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::super::testing::*;
use super::super::*;

const PATIENCE: Duration = Duration::from_secs(20);

/// Returns a server whose only site sends back what it gets.
fn with_echo() -> Server {
    with_sites(|_| {
        let (here, mut there) = duplex(1000);
        tokio::spawn(async move {
            let (mut from, mut to) = split(&mut there);
            let _ = copy(&mut from, &mut to).await;
        });
        Box::new(here)
    })
}

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// Connects to the server and its site.
async fn connect(addr: SocketAddr) -> TcpStream {
    greet(TcpStream::connect(addr).await.unwrap()).await
}

/// Asks the server for a connection to its site, and returns that once it works.
async fn greet<C: AsyncRead + AsyncWrite + Unpin>(mut app: C) -> C {
    app.write_all(&socks5(None, 1, &name("a.onion"), 80).0).await.unwrap();
    app.write_all(b"hello").await.unwrap();
    let mut answer = [0; 17];
    timeout(PATIENCE, app.read_exact(&mut answer)).await.expect("no answer").unwrap();
    assert_eq!(answer[12..], *b"hello");
    app
}

/// Several listeners can share a server. When the future of one is dropped, its connections end.
#[tokio::test]
async fn connections_end_with_the_listener() {
    let (log, _guard) = Log::collect();
    let server = with_echo();
    let ((one, one_addr), (other, other_addr)) = (listen().await, listen().await);
    let mut kept = None;
    let work = async {
        kept = Some(connect(other_addr).await);
        let mut app = tokio::select! {
            result = server.serve(one) => panic!("{result:?}"),
            app = connect(one_addr) => app,
        };
        let read = timeout(PATIENCE, app.read(&mut [0; 1])).await.expect("the connection is still open");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        assert_eq!(TcpStream::connect(one_addr).await.unwrap_err().kind(), ErrorKind::ConnectionRefused);
        let kept = kept.as_mut().unwrap();
        kept.write_all(b"more").await.unwrap();
        timeout(PATIENCE, kept.read_exact(&mut [0; 4])).await.expect("the other has ended too").unwrap();
    };
    tokio::select! {
        result = server.serve(other) => panic!("{result:?}"),
        () = work => {}
    }
    let mut lines = log.lines("INFO");
    lines.sort();
    let mut want = [one_addr, other_addr].map(|addr| format!("INFO SOCKS5 server listening addr={addr}"));
    want.sort();
    assert_eq!(lines, want);
}

/// Other computers must not be able to use the server.
#[tokio::test]
async fn address_must_be_local() {
    let server = with_echo();
    for addr in ["0.0.0.0:0", "[::]:0"] {
        let Ok(listener) = TcpListener::bind(addr).await else { continue }; // There may be no IPv6
        let err = server.serve(listener).await.unwrap_err();
        assert!(err.to_string().starts_with("SOCKS5 server must bind to loopback address"), "{err}");
        let err = server.serve_dns(UdpSocket::bind(addr).await.unwrap()).await.unwrap_err();
        assert!(err.to_string().starts_with("DNS server must bind to loopback address"), "{err}");
    }
    for (addr, is_local) in
        [("127.8.0.1:1", true), ("[::1]:1", true), ("[::ffff:127.0.0.1]:1", true), ("192.168.0.1:1", false)]
    {
        assert_eq!(check_loopback("server", addr.parse().unwrap()).is_ok(), is_local, "{addr}");
    }
}

/// While all places are taken, a new connection waits, also across listeners.
#[tokio::test]
async fn connections_wait_for_a_place() {
    let server = with_echo().with_places(2, "");
    let ((one, one_addr), (other, other_addr)) = (listen().await, listen().await);
    let work = async {
        let first = connect(one_addr).await;
        let _second = connect(other_addr).await;
        assert!(timeout(Duration::from_millis(50), connect(one_addr)).await.is_err(), "there are too many");
        drop(first);
        connect(one_addr).await;
    };
    tokio::select! {
        result = server.serve(one) => panic!("{result:?}"),
        result = server.serve(other) => panic!("{result:?}"),
        () = work => {}
    }
}

/// The server goes on after errors, such as too many open files, and waits longer after each.
#[tokio::test(start_paused = true)]
async fn errors_of_the_listener_pass() {
    let (log, _guard) = Log::collect();
    let (app, conn) = duplex(1000);
    let start = Instant::now();
    let (conn, times) = (Mutex::new(Some(conn)), Mutex::new(Vec::new()));
    let accept = || async {
        let calls = {
            let mut times = times.lock().unwrap();
            times.push(start.elapsed().as_millis());
            times.len()
        };
        match calls {
            10 => Ok((conn.lock().unwrap().take().unwrap(), None)),
            13.. => std::future::pending().await,
            _ => Err(ErrorKind::QuotaExceeded.into()),
        }
    };
    let server = with_echo();
    let work = async {
        sleep(10 * SECOND).await;
        greet(app).await;
    };
    tokio::select! {
        result = server.serve_all(accept) => panic!("{result:?}"),
        () = work => {}
    }
    let waits: Vec<_> = times.lock().unwrap().windows(2).map(|times| times[1] - times[0]).collect();
    assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 0, 5, 10]);
    let warnings = log.lines("WARN");
    assert!(warnings.len() == 1 && warnings[0].ends_with("retry_in=5ms"), "{warnings:?}");
}
