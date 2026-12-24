//! The connection underneath the TLS connection of a link.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep, sleep};

/// A connection to a relay.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// How long a read may take if it was made too late.
pub(super) const LATE_READ: Duration = Duration::from_secs(1);

/// The connection to a relay. During the handshake, each read has a limit, for relays that
/// accept connections but do not answer.
pub(super) struct Conn {
    io: Box<dyn Io>,
    /// How long the relay may send nothing at all during the handshake.
    answer: Duration,
    in_handshake: Arc<AtomicBool>,
    waiting: Option<Pin<Box<Sleep>>>,
    /// Whether the time was over once already.
    late: bool,
}

impl Conn {
    /// The second result has the limit removed when it is set to false.
    pub(super) fn new(io: Box<dyn Io>, answer: Duration) -> (Conn, Arc<AtomicBool>) {
        let in_handshake = Arc::new(AtomicBool::new(true));
        (Conn { io, answer, in_handshake: in_handshake.clone(), waiting: None, late: false }, in_handshake)
    }
}

impl AsyncRead for Conn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let result = Pin::new(&mut this.io).poll_read(cx, buf);
        if result.is_ready() || !this.in_handshake.load(Ordering::Relaxed) {
            (this.waiting, this.late) = (None, false);
            return result;
        }
        let waiting = this.waiting.get_or_insert_with(|| Box::pin(sleep(this.answer)));
        ready!(waiting.as_mut().poll(cx));
        if !this.late {
            // If this computer was too busy to read in time, the answer may be there.
            this.late = true;
            waiting.as_mut().reset(Instant::now() + LATE_READ);
            ready!(waiting.as_mut().poll(cx));
        }
        let waited = (this.answer + LATE_READ).as_secs_f64().round();
        Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, format!("relay sent nothing for {waited} s"))))
    }
}

impl AsyncWrite for Conn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Has a new connection hold little that it has not sent yet. That is only possible on Linux.
#[cfg(not(target_os = "linux"))]
pub(super) fn limit_unsent(stream: TcpStream) -> impl Io {
    stream
}

/// Has a new connection hold little that it has not sent yet. That is only possible on Linux.
#[cfg(target_os = "linux")]
pub(super) fn limit_unsent(stream: TcpStream) -> impl Io {
    // The link works without the limit too, so an error does not matter.
    let _ = socket2::SockRef::from(&stream).set_tcp_notsent_lowat(unsent::MAX_UNSENT);
    unsent::Limited(stream)
}

#[cfg(target_os = "linux")]
mod unsent {
    use rustix::io::Errno;
    use rustix::net::{SendFlags, send};
    use tokio::io::Interest;

    use super::*;

    /// How much the system may hold for a link before it has sent it. All else waits in the
    /// client. There a cell of a quiet circuit is behind one write of a busy one at most, while
    /// the system sends everything in order. It would hold up to 250 kB for each upload, which
    /// take 16 seconds on a line with 128 kbit/s. Nobody would wait that long for an answer.
    /// What is on its way to the relay does not count, so this does not limit the speed.
    pub(super) const MAX_UNSENT: u32 = 16 << 10;

    /// A connection that keeps to the limit. The system only looks at it when it begins a new
    /// packet, and it would add up to 64 kB to the last one that is waiting. `MSG_EOR` has each
    /// write end its packet.
    pub(super) struct Limited(pub(super) TcpStream);

    impl AsyncRead for Limited {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Limited {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            loop {
                ready!(self.0.poll_write_ready(cx))?;
                let sent = self.0.try_io(Interest::WRITABLE, || {
                    loop {
                        match send(&self.0, buf, SendFlags::EOR | SendFlags::NOSIGNAL) {
                            Err(Errno::INTR) => {}
                            result => return Ok(result?),
                        }
                    }
                });
                match sent {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    result => return Poll::Ready(result),
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpSocket;
    use tokio::time::timeout;

    use super::unsent::MAX_UNSENT;
    use super::*;
    use crate::internal::outgoing;

    /// Returns both ends of a connection that was opened like one to a relay. The relay's
    /// system holds as little as possible.
    async fn connect() -> (impl Io, TcpStream) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(1).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let client = outgoing::tcp(listener.local_addr().unwrap(), Duration::from_secs(10)).await.unwrap();
        (limit_unsent(client), listener.accept().await.unwrap().0)
    }

    /// What the relay cannot take yet has to wait in the client, except for a little.
    #[tokio::test]
    async fn system_holds_little() {
        let (mut client, mut relay) = connect().await;
        // Nobody reads, so some of this soon has to wait. The sizes are those of the TLS
        // records with 8 cells and with 1.
        let mut written = 0;
        for len in [4134, 536].into_iter().cycle() {
            match timeout(Duration::from_millis(200), client.write(&vec![0; len])).await {
                Ok(sent) => written += sent.unwrap(),
                Err(_) => break,
            }
        }
        // The relay's system has 2 to 3 kB of it.
        let limit = MAX_UNSENT as usize;
        assert!((limit / 2..limit + 9000).contains(&written), "both systems hold {written} bytes");

        // A write that the system only takes in parts is complete all the same.
        let data: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
        let sent = data.clone();
        tokio::spawn(async move { client.write_all(&sent).await.unwrap() });
        let mut got = Vec::new();
        timeout(Duration::from_secs(10), relay.read_to_end(&mut got)).await.unwrap().unwrap();
        assert!(got[written..] == data, "got {} bytes or the wrong ones", got.len() - written);
    }
}
