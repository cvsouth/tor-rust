//! Reads what an application sends, and passes it on once there is a stream.
//!
//! This reads ahead, because only that shows that the application has closed its connection while
//! nothing can be passed on. If the application had sent more than [`MAX_READ_AHEAD`], that only
//! shows when the server reads further, see [`Upload::look`].

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::ready;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

// A destination can stop taking data, or a relay can stop acknowledging it. An upload then waits
// for as long as the application wants it to. These are the exceptions, without which connections
// that nobody uses any more would take all places in the server.

/// How long an upload can wait after the application has closed its connection.
const CLOSED_LIMIT: Duration = Duration::from_secs(5 * 60);
/// How long it can wait if all places are taken and another connection needs one.
pub(super) const STALLED_LIMIT: Duration = Duration::from_secs(20);

/// How much of an upload can be read before it can be sent.
pub(super) const MAX_READ_AHEAD: usize = 32 << 10;
/// How much is read at once, in both directions.
pub(super) const CHUNK: usize = 16 << 10;

/// How much further than usual the server reads to find out whether an application is still there.
/// If that has closed the connection, the system still keeps what it had sent: on Linux 1.6 to
/// 1.9 MB from a browser, and up to 2.6 MB if a program writes it all at once.
pub(super) const LOOK_SIZE: usize = 3 << 20;
/// The limit for one connection, if it is looked at several times.
pub(super) const MAX_LOOK: usize = 3 * LOOK_SIZE;
/// The limit for all connections together.
pub(super) const MAX_FURTHER: usize = 64 << 20;
/// When a connection can be looked at again. The application may have closed it just after the last
/// look.
pub(super) const LOOK_AGAIN: Duration = Duration::from_secs(1);

/// Who an upload is for: a user, as told apart by credentials, and a host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Owner {
    pub(super) isolation: Option<String>,
    pub(super) host: String,
}

/// What is known about an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum App {
    There,
    /// More is waiting from it than the server reads, so nobody knows. It was looked at last so
    /// long ago, if ever.
    Unknown(Duration),
    /// It has closed the connection. The rest of the upload has not got on for so long.
    Closed(Duration),
}

/// How much more than [`MAX_READ_AHEAD`] was read from all applications together.
#[derive(Default)]
pub(super) struct Further(AtomicUsize);

impl Further {
    pub(super) fn total(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    /// Reports whether there is room for one more [`Upload::look`].
    pub(super) fn allows_look(&self) -> bool {
        self.total() <= MAX_FURTHER - LOOK_SIZE
    }
}

/// What an application sends after its request.
pub(super) struct Upload {
    pub(super) owner: Owner,
    /// Cancelled when the application has closed the connection.
    pub(super) gone: CancellationToken,
    further: Arc<Further>,
    state: Mutex<State>,
    /// Tells [`Upload::send`] that there may be something to do.
    data: Notify,
    /// Tells [`Upload::read`] that there may be room.
    room: Notify,
}

struct State {
    /// What was read, but not yet given to the stream.
    chunks: VecDeque<Vec<u8>>,
    /// How much that is.
    held: usize,
    /// The limit of `held`. It is only above [`MAX_READ_AHEAD`] during a look.
    limit: usize,
    /// Reading waits because of the limit.
    full: bool,
    /// How much of what follows is for the destination, if not all. The rest is discarded.
    left: Option<u64>,
    /// Nothing follows.
    eof: bool,
    /// The stream takes nothing any more.
    over: bool,
    /// When the last look began.
    looked: Option<Instant>,
    /// When the stream was given a piece that it has not taken yet.
    since: Option<Instant>,
    /// When it was last given a piece or took one.
    got_on: Instant,
}

impl Upload {
    /// Returns an upload that begins with some data. After that, only the next `left` bytes are for
    /// the destination, or all if that is `None`.
    pub(super) fn new(owner: Owner, further: Arc<Further>, first: Vec<u8>, left: Option<u64>) -> Upload {
        let state = State {
            chunks: VecDeque::new(),
            held: 0,
            limit: MAX_READ_AHEAD,
            full: false,
            left: None,
            eof: false,
            over: false,
            looked: None,
            since: None,
            got_on: Instant::now(),
        };
        let upload = Upload {
            owner,
            gone: CancellationToken::new(),
            further,
            state: Mutex::new(state),
            data: Notify::new(),
            room: Notify::new(),
        };
        upload.add(first);
        upload.state.lock().unwrap().left = left;
        upload
    }

    /// Reads from the application until it has closed the connection. This can be dropped at any
    /// time and called again.
    pub(super) async fn read(&self, app: &mut (impl AsyncRead + Unpin)) {
        loop {
            let room = self.wait_for_room().await;
            match read_chunk(app, room.min(CHUNK)).await {
                Ok(chunk) if !chunk.is_empty() => self.add(chunk),
                _ => break,
            }
        }
        self.state.lock().unwrap().eof = true;
        self.data.notify_one();
        self.gone.cancel();
    }

    /// Reads ahead until the application has closed the connection.
    pub(super) async fn read_until_gone(&self, app: &mut (impl AsyncRead + Unpin)) {
        tokio::select! {
            () = self.read(app) => {}
            () = self.gone.cancelled() => {}
        }
    }

    /// Waits until more may be read, and returns how much.
    async fn wait_for_room(&self) -> usize {
        loop {
            {
                let mut state = self.state.lock().unwrap();
                let too_much = state.held >= MAX_READ_AHEAD && self.further.total() >= MAX_FURTHER;
                state.full = state.held >= state.limit || too_much;
                if !state.full {
                    return state.limit - state.held;
                }
                // During a look, this means that the application goes on sending, so it is there.
                state.limit = MAX_READ_AHEAD;
            }
            self.room.notified().await;
        }
    }

    /// Adds what was read.
    pub(super) fn add(&self, mut chunk: Vec<u8>) {
        let mut state = self.state.lock().unwrap();
        if let Some(left) = &mut state.left {
            chunk.truncate(usize::try_from(*left).unwrap_or(usize::MAX));
            *left -= chunk.len() as u64;
        }
        // If nobody takes it, it is read anyway: the application may not read before it has sent
        // everything.
        if state.over || chunk.is_empty() {
            return;
        }
        let held = state.held + chunk.len();
        self.set_held(&mut state, held);
        match state.chunks.back_mut() {
            // Many small ones would take much more memory than they hold.
            Some(last) if last.len() + chunk.len() <= CHUNK => last.append(&mut chunk),
            _ => state.chunks.push_back(chunk),
        }
        self.data.notify_one();
    }

    fn set_held(&self, state: &mut State, held: usize) {
        self.further.0.fetch_add(held.saturating_sub(MAX_READ_AHEAD), Ordering::Relaxed);
        self.further.0.fetch_sub(state.held.saturating_sub(MAX_READ_AHEAD), Ordering::Relaxed);
        state.held = held;
    }

    /// Gives the stream what is read. This ends when the application has closed the connection, and
    /// the stream has taken everything or takes nothing any more.
    pub(super) async fn send(&self, site: &mut (impl AsyncWrite + Unpin)) {
        while let Some(chunk) = self.next().await {
            let result = self.write(site, &chunk).await;
            self.note_progress(false);
            if result.is_err() {
                let mut state = self.state.lock().unwrap();
                state.over = true;
                state.chunks = VecDeque::new();
                self.set_held(&mut state, 0);
                self.room.notify_one();
            }
        }
    }

    /// Waits for data and returns it, or `None` after the last.
    async fn next(&self) -> Option<Vec<u8>> {
        loop {
            {
                let mut state = self.state.lock().unwrap();
                if let Some(chunk) = state.chunks.pop_front() {
                    let held = state.held - chunk.len();
                    self.set_held(&mut state, held);
                    if held < MAX_READ_AHEAD {
                        state.limit = MAX_READ_AHEAD;
                    }
                    self.room.notify_one();
                    return Some(chunk);
                }
                if state.eof {
                    return None;
                }
            }
            self.data.notified().await;
        }
    }

    /// Gives data to the stream, piece by piece. Whether it takes that shows whether an upload is
    /// only slow.
    async fn write(&self, site: &mut (impl AsyncWrite + Unpin), mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            self.note_progress(true);
            let taken = site.write(data).await?;
            if taken == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[taken..];
        }
        site.flush().await
    }

    /// Notes that the stream has taken a piece, and whether it is given another one.
    fn note_progress(&self, more: bool) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        (state.since, state.got_on) = (more.then_some(now), now);
    }

    /// Returns for how long the stream has taken nothing.
    pub(super) fn waited(&self) -> Duration {
        self.state.lock().unwrap().since.map_or(Duration::ZERO, |since| since.elapsed())
    }

    /// Returns when the stream does not take the rest of an upload whose application has closed the
    /// connection.
    pub(super) async fn is_stuck(&self) {
        self.gone.cancelled().await;
        loop {
            let left = CLOSED_LIMIT.saturating_sub(self.waited());
            if left.is_zero() {
                return;
            }
            sleep(left).await;
        }
    }

    /// Returns what is known about the application. It counts as there if it has been looked at not
    /// long ago.
    pub(super) fn app(&self) -> App {
        let state = self.state.lock().unwrap();
        let looked = state.looked.map_or(Duration::MAX, |looked| looked.elapsed());
        if self.gone.is_cancelled() {
            App::Closed(state.got_on.elapsed())
        } else if state.full && state.held <= MAX_LOOK - LOOK_SIZE && looked >= LOOK_AGAIN {
            App::Unknown(looked)
        } else {
            App::There
        }
    }

    /// Returns how much is read, but not yet given to the stream.
    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.state.lock().unwrap().held
    }

    /// Has [`Upload::read`] go on further than usual. If the application has closed the connection,
    /// that shows then.
    pub(super) fn look(&self) {
        let mut state = self.state.lock().unwrap();
        state.looked = Some(Instant::now());
        state.limit = state.held + LOOK_SIZE;
        self.room.notify_one();
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        self.set_held(&mut state, 0);
    }
}

/// Reads what there is, up to a limit, or nothing at the end. While this waits, there is no buffer
/// for it: most connections are idle most of the time.
pub(super) async fn read_chunk(from: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<Vec<u8>> {
    poll_fn(|cx| {
        let mut chunk = Vec::with_capacity(max);
        let read = ready!(pin!(from.read_buf(&mut chunk)).poll(cx));
        read.map(|_| chunk).into()
    })
    .await
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use tokio::io::duplex;

    use super::super::testing::{SECOND, SlowSite};
    use super::*;

    fn upload(first: &[u8], left: Option<u64>) -> Upload {
        let owner = Owner { isolation: None, host: String::new() };
        Upload::new(owner, Arc::default(), first.to_vec(), left)
    }

    /// An upload arrives as it was sent if the server reads further than usual now and then, and the
    /// memory is given back.
    #[tokio::test(start_paused = true)]
    async fn looks_lose_nothing() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut sent = vec![0; 3 << 20];
        rng.fill(&mut sent[..]);
        let (mut app, mut conn) = duplex(64 << 10);
        let (mut site, mut there) = duplex(CHUNK);
        let upload = upload(&[], None);

        let sending = async {
            let mut rest = &sent[..];
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(rng.random_range(1..=40_000).min(rest.len()));
                app.write_all(piece).await.unwrap();
                rest = after;
                sleep(Duration::from_millis(rng.random_range(0..5))).await;
            }
            drop(app);
        };
        let relaying = async {
            tokio::join!(upload.read(&mut conn), upload.send(&mut site));
            drop(site);
        };
        let receiving = async {
            let mut got = Vec::new();
            while there.read_buf(&mut got).await.unwrap() > 0 {
                sleep(Duration::from_millis(3)).await;
            }
            got
        };
        let mut furthest = 0;
        let looking = async {
            loop {
                sleep(Duration::from_millis(50)).await;
                upload.look();
                sleep(Duration::from_millis(1)).await;
                furthest = furthest.max(upload.further.total());
            }
        };
        let got = tokio::select! {
            ((), (), got) = async { tokio::join!(sending, relaying, receiving) } => got,
            () = looking => unreachable!(),
        };
        assert!(got == sent, "{} bytes arrived, not the {} that were sent", got.len(), sent.len());
        assert!(furthest > MAX_READ_AHEAD, "it has only read {furthest} bytes further");
        assert_eq!(upload.further.total(), 0);
    }

    /// However much an application sends, and however often it is looked at, only so much is read from it. When
    /// the stream has taken that, it is as little as before.
    #[tokio::test(start_paused = true)]
    async fn only_so_much_is_read_ahead() {
        let (upload, mut app) = (upload(b"x", None), tokio::io::repeat(0));
        let looks = async {
            sleep(LOOK_AGAIN).await;
            assert_eq!(upload.held(), MAX_READ_AHEAD);
            let mut looks = 0;
            while let App::Unknown(_) = upload.app() {
                upload.look();
                looks += 1;
                sleep(LOOK_AGAIN).await;
                assert_eq!(upload.held(), MAX_READ_AHEAD + looks * LOOK_SIZE);
            }
            assert!(looks > 1 && upload.held() <= MAX_LOOK, "{looks} looks");
            while upload.held() > MAX_READ_AHEAD {
                upload.next().await.unwrap();
            }
            for _ in 0..10 {
                upload.next().await.unwrap();
                sleep(LOOK_AGAIN).await;
                assert_eq!(upload.held(), MAX_READ_AHEAD);
            }
        };
        tokio::select! {
            () = upload.read(&mut app) => panic!("there is always more"),
            () = looks => {}
        }
    }

    /// What is read during a look comes after what was read before it. If the stream fails, or the
    /// connection ends, all of it is given back.
    #[tokio::test]
    async fn data_stays_in_order() {
        let upload = upload(&[0], None);
        let mut want = vec![0];
        for (i, size) in [MAX_READ_AHEAD, 10_000, 10_000, 1, 1, 1].into_iter().enumerate() {
            upload.add(vec![i as u8 + 1; size]);
            want.extend(vec![i as u8 + 1; size]);
        }
        assert_eq!((upload.held(), upload.further.total()), (want.len(), want.len() - MAX_READ_AHEAD));
        assert_eq!(upload.state.lock().unwrap().chunks.len(), 4, "small pieces are not joined");
        let mut got = Vec::new();
        while upload.held() > 0 {
            got.extend(upload.next().await.unwrap());
        }
        assert!(got == want);

        upload.add(vec![0; 2 * MAX_READ_AHEAD]);
        let further = upload.further.clone();
        assert_eq!(further.total(), MAX_READ_AHEAD);
        drop(upload);
        assert_eq!(further.total(), 0);
    }

    /// The body of an HTTP request has a length. What follows is not for the destination.
    #[tokio::test]
    async fn only_so_much_is_passed_on() {
        let upload = upload(b"head ", Some(6));
        for piece in ["bo", "dy", "", "123", "4", "567"] {
            upload.add(piece.into());
        }
        let mut site = Vec::new();
        let mut more = &b"more"[..];
        tokio::join!(upload.read(&mut more), upload.send(&mut site));
        assert_eq!(site, b"head body12");
    }

    /// If the stream takes nothing any more, the rest is read and discarded.
    #[tokio::test(start_paused = true)]
    async fn upload_is_read_after_the_stream_has_failed() {
        let (mut site, seen) = SlowSite::open(Some(SECOND), &[]);
        let upload = upload(&[1; 10_000], None);
        let more = vec![1; 1 << 20];
        let mut app = &more[..];
        let failing = async {
            sleep(SECOND * 3 / 2).await;
            seen.closes.cancel();
        };
        tokio::join!(upload.read(&mut app), upload.send(&mut site), failing);
        assert_eq!((upload.held(), upload.further.total()), (0, 0));
        assert_eq!(seen.pieces.load(Ordering::Relaxed), 1);
    }
}
