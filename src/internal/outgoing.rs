//! Makes the connections to other computers. All code in this crate that needs one has to use
//! [`tcp`] for it; a test looks for other ways. So there is one place that decides what the
//! client connects to. With bridges that matters: a connection to anything else would show
//! that somebody uses Tor.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::BoxFuture;

/// Connects to an address, and gives up after some time.
pub(crate) type Connect = dyn Fn(SocketAddr, Duration) -> BoxFuture<io::Result<TcpStream>> + Send + Sync;

/// Connects to an address, and gives up after `limit`.
pub(crate) async fn tcp(addr: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
    match replacement::get() {
        Some(connect) => connect(addr, limit).await,
        None => direct(addr, limit).await,
    }
}

/// Connects to an address whatever [`replace`] says. Only that should do so, and what connects to
/// a program on this computer.
pub(crate) async fn direct(addr: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
    let stream = timeout(limit, TcpStream::connect(addr)).await.map_err(|_| io::ErrorKind::TimedOut)??;
    set_options(&stream)?;
    Ok(stream)
}

/// Sets what every connection of this crate should have.
pub(crate) fn set_options(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    // This notices after some minutes that the other end is gone, also if nobody sends
    // anything, and keeps routers from forgetting the connection.
    let every = Duration::from_secs(15);
    let keepalive = TcpKeepalive::new().with_time(every).with_interval(every);
    #[cfg(not(windows))]
    let keepalive = keepalive.with_retries(9);
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive); // It works without too
    Ok(())
}

/// Has `connect` make all connections from now on, until the result is dropped.
pub(crate) fn replace(connect: Arc<Connect>) -> Replaced {
    Replaced(replacement::set(Some(connect)))
}

/// See [`replace`].
#[must_use]
pub(crate) struct Replaced(Option<Arc<Connect>>);

impl Drop for Replaced {
    fn drop(&mut self) {
        replacement::set(self.0.take());
    }
}

#[cfg(not(test))]
mod replacement {
    use std::sync::{Arc, RwLock};

    use super::Connect;

    static CONNECT: RwLock<Option<Arc<Connect>>> = RwLock::new(None);

    pub(super) fn get() -> Option<Arc<Connect>> {
        CONNECT.read().unwrap().clone()
    }

    pub(super) fn set(connect: Option<Arc<Connect>>) -> Option<Arc<Connect>> {
        std::mem::replace(&mut CONNECT.write().unwrap(), connect)
    }
}

/// Every test has a thread of its own, and they must not get in each other's way.
#[cfg(test)]
mod replacement {
    use std::cell::RefCell;
    use std::sync::Arc;

    use super::Connect;

    thread_local!(static CONNECT: RefCell<Option<Arc<Connect>>> = const { RefCell::new(None) });

    pub(super) fn get() -> Option<Arc<Connect>> {
        CONNECT.with_borrow(Clone::clone)
    }

    pub(super) fn set(connect: Option<Arc<Connect>>) -> Option<Arc<Connect>> {
        CONNECT.replace(connect)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use regex::Regex;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn replace_decides() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limit = Duration::from_secs(10);
        tcp(addr, limit).await.unwrap();

        let asked = Arc::new(Mutex::new(Vec::new()));
        let replaced = replace(Arc::new({
            let asked = asked.clone();
            move |addr, _| {
                asked.lock().unwrap().push(addr);
                Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
            }
        }));
        tcp(addr, limit).await.unwrap_err();
        assert_eq!(*asked.lock().unwrap(), [addr]);
        drop(replaced);
        tcp(addr, limit).await.unwrap();
    }

    /// What can send something to another computer, also by starting a program or by looking
    /// up a host name.
    const WAYS_OUT: &str = r"(?x)
        \b(TcpStream|UnixStream)::connect | \bTcpSocket\b | \bUdpSocket\b | \bUnixDatagram\b
        | \blookup_host\b | \bToSocketAddrs\b | \bto_socket_addrs\b | \bCommand::new\b
        | \bTcpListener::bind\b | \bUnixListener::bind\b
        | \boutgoing::direct\b
        | \b(socket2::Socket|Socket::new|SockRef)\b
        | \brustix::(net|process)\b | \blibc::";

    /// The uses of these names, by file, that are no way around [`tcp`].
    const HARMLESS: &[(&str, &[&str])] = &[
        // Is what makes sure that a client with bridges connects to nothing else.
        ("src/client/bridges.rs", &["outgoing::direct"]),
        // Wait for applications on this computer.
        ("src/client/listen.rs", &["TcpListener::bind", "UdpSocket"]),
        // Looks up a route, and sends nothing.
        ("src/client/routes.rs", &["Socket::new"]),
        // Sets an option of the connection that it gets, and writes to that.
        ("src/link/conn.rs", &["SockRef", "rustix::net"]),
        // Connects to a program on this computer that the client has started.
        ("src/pt/mod.rs", &["outgoing::direct"]),
        // Starts that and ends it.
        ("src/pt/process.rs", &["Command::new", "rustix::process"]),
        // Answers the questions of applications on this computer.
        ("src/socks/dns.rs", &["UdpSocket"]),
        ("src/socks/mod.rs", &["UdpSocket"]),
    ];

    /// Files with tests only, or their directories.
    const TESTS: [&str; 4] = ["/tests.rs", "/tests/", "/shared_tests.rs", "/testing.rs"];

    /// Looks through the source code for other ways to connect.
    #[test]
    fn nobody_else_connects() {
        let ways_out = Regex::new(WAYS_OUT).unwrap();
        let tests_begin = Regex::new(r"#\[cfg\((all\()?test\b.*\]\n(pub(\(\w+\))? )?mod \w+ \{").unwrap();
        let mut files = 0;
        let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let name = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap().to_str().unwrap().replace('\\', "/");
                let is_test = TESTS.iter().any(|test| name.contains(test));
                if name == "src/internal/outgoing.rs" || !name.ends_with(".rs") || is_test {
                    continue;
                }
                files += 1;
                let allowed = HARMLESS.iter().find(|(file, _)| *file == name).map_or(&[][..], |(_, allowed)| allowed);
                let text = std::fs::read_to_string(&path).unwrap();
                // The tests come last in each file, and may do what they like.
                let code = tests_begin.split(&text).next().unwrap();
                for (number, line) in code.lines().enumerate() {
                    let line = line.split("//").next().unwrap();
                    for way in ways_out.find_iter(line) {
                        let way = way.as_str();
                        assert!(allowed.contains(&way), "{name}:{}: {way} could go around outgoing::tcp", number + 1);
                    }
                }
            }
        }
        assert!(files >= 5, "looked at {files} files only");
    }
}
