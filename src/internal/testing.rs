//! What the tests of several modules need.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::LazyLock;
use std::time::Duration;

use tracing::subscriber::{DefaultGuard, NoSubscriber, set_default};
use tracing::{Dispatch, Subscriber};

/// Has a subscriber get what this thread logs, until the guard is dropped.
pub(crate) fn listen(subscriber: impl Subscriber + Send + Sync) -> DefaultGuard {
    // While there is only one subscriber, `tracing` never logs an event of which the first one was in a
    // thread without any, and that can be the thread of another test. So there is always this other one.
    static ANOTHER: LazyLock<Dispatch> = LazyLock::new(|| {
        let another = Dispatch::new(NoSubscriber::new());
        // A thread that has just logged its first event can still note that nobody wants it.
        std::thread::sleep(Duration::from_millis(20));
        tracing::callsite::rebuild_interest_cache();
        another
    });
    LazyLock::force(&ANOTHER);
    set_default(subscriber)
}

/// An address on this computer that refuses connections. Nobody else can get it as long as this exists.
pub(crate) struct ClosedPort {
    socket: TcpStream,
    _other_end: TcpStream,
}

impl ClosedPort {
    /// The port is one end of a connection. macOS does not answer at all at a port that is only taken.
    pub(crate) fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        Self { socket, _other_end: listener.accept().unwrap().0 }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }
}
