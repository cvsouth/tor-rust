use std::iter::repeat_n;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::super::testing::*;
use super::super::upload::{LOOK_AGAIN, LOOK_SIZE, MAX_FURTHER, MAX_LOOK, MAX_READ_AHEAD};
use super::super::{BoxFuture, Pool, Server};
use super::*;

const MS: Duration = Duration::from_millis(1);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// More than any application sends.
const ENDLESS: usize = usize::MAX;

/// A server with some places. How long its sites need for a piece of an upload depends on their
/// names.
struct Room {
    server: Server,
    connected: mpsc::UnboundedReceiver<Arc<Seen>>,
}

impl Room {
    fn new(places: usize, each: impl Fn(&str) -> Option<Duration> + Send + Sync + 'static) -> Room {
        let (send, connected) = mpsc::unbounded_channel();
        let server = with_sites(move |name| {
            let (site, seen) = SlowSite::open(each(name), &[]);
            let _ = send.send(seen);
            site
        });
        Room { server: server.with_places(places, ""), connected }
    }

    fn places(&self) -> &Places {
        &self.server.inner.places
    }

    /// Serves an application, and returns what its site sees once it is connected.
    async fn serve(&mut self, app: BusyApp) -> Arc<Seen> {
        self.server.accept(app, None);
        self.next_site().await
    }

    async fn next_site(&mut self) -> Arc<Seen> {
        let seen = timeout(24 * HOUR, self.connected.recv()).await.expect("there was no place").unwrap();
        settle().await;
        seen
    }

    /// Has an application upload something and close the connection. All of that is on its way
    /// already.
    async fn leave(&mut self, site: &str, size: usize) -> Arc<Seen> {
        leave(&self.server, site, size).await;
        self.next_site().await
    }

    /// Returns the uploads.
    fn each_place(&self) -> Vec<Arc<Place>> {
        self.places().taken.lock().unwrap().iter().filter_map(Weak::upgrade).collect()
    }
}

/// See [`Room::leave`].
async fn leave(server: &Server, site: &str, size: usize) {
    let mut app = server.open_with(size + 1000);
    request(&mut app, site).await;
    app.write_all(&vec![0; size]).await.unwrap();
}

/// Asks for a connection to a site, and waits for that.
async fn request(app: &mut (impl AsyncRead + AsyncWrite + Unpin), site: &str) {
    app.write_all(&socks5(None, 1, &name(site), 80).0).await.unwrap();
    app.read_exact(&mut [0; 12]).await.unwrap();
}

/// Reports whether the server has ended the connection of an application that gets no answer.
async fn is_ended(app: &mut DuplexStream) -> bool {
    timeout(MS, app.read(&mut [0; 1])).await.is_ok()
}

/// A new connection does not have to wait for those that nobody uses any more, in the states in
/// which this is hard to tell.
#[tokio::test(start_paused = true)]
async fn gone_applications_make_room() {
    const PLACES: usize = MANY_CLOSED + 10;
    for what in ["a request without an answer", "an upload that gets on", "no request"] {
        let services = Services(|name: String, _, _| {
            Box::pin(async move {
                if name == "silent.onion" {
                    std::future::pending::<()>().await;
                }
                Ok(SlowSite::open(Some(100 * MS), &[]).0)
            }) as BoxFuture<_>
        });
        let server = Server::new(Pool::new(NoCircuits)).with_onions(services).with_places(PLACES, "");
        let mut open = Vec::new();
        for i in 0..PLACES {
            match what {
                "an upload that gets on" => leave(&server, &format!("slow{i}.onion"), 1_000_000).await,
                "a request without an answer" => {
                    let mut app = server.open_with(1 << 20);
                    app.write_all(b"POST http://silent.onion/ HTTP/1.1\r\nContent-Length: 100000\r\n\r\n")
                        .await
                        .unwrap();
                    app.write_all(&[0; 100_000]).await.unwrap();
                }
                _ => open.push(server.open()),
            }
        }
        settle().await;
        assert_eq!(server.inner.places.free.available_permits(), 0, "{what}");
        let ((), took) = time(async {
            for _ in 0..5 {
                let (app, reply) = server.connect(None, "site.onion", 80).await;
                assert_eq!(reply, 0);
                open.push(app);
            }
        })
        .await;
        assert!(took <= REQUEST_PATIENCE + SECOND, "{what}: new connections had to wait {took:?}");
    }
}

/// What the server learns from the system about applications that have sent more than it reads. If
/// that tells it nothing, it reads further.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn system_knows_closed_connections() {
    use tokio::net::{TcpListener, TcpStream};

    const UNKNOWN: App = App::Unknown(Duration::MAX);
    for (what, want) in [
        ("stays", UNKNOWN),
        ("closes", App::Closed(Duration::ZERO)),
        ("closes only one side", UNKNOWN),
        ("is elsewhere", App::There),
        ("resets", App::There), // That closes this end too
    ] {
        let mut room = Room::new(10, |_| None);
        room.server = room.server.with_places(10, sockets::SOCKET_TABLE);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (conn, mut from) = listener.accept().await.unwrap();
        if what == "is elsewhere" {
            from.set_port(from.port() ^ 1);
        }
        let ends = Some((from, conn.local_addr().unwrap()));
        room.server.accept(conn, ends);
        request(&mut app, "a.onion").await;
        let place = room.each_place().remove(0);
        let upload = place.upload.get().unwrap();
        let fill = async {
            while upload.app() != UNKNOWN {
                let _ = timeout(20 * MS, app.write(&[0; 100_000])).await;
            }
        };
        timeout(20 * SECOND, fill).await.expect("the server reads all that the application sends");

        match what {
            "closes" => drop(app),
            "closes only one side" => app.shutdown().await.unwrap(),
            "resets" => {
                app.set_zero_linger().unwrap();
                drop(app);
            }
            _ => std::mem::forget(app),
        }
        let waiting = Waiting { place: &place, owner: &upload.owner, time: SECOND };
        // A process that another test starts has the sockets of this one too, until it runs its program. So
        // the application may only close its connection a moment later.
        let mut found = Found::Nothing(RETRY);
        for _ in 0..100 {
            found = room.places().find_closed(&mut Instant::now(), &[waiting]).await;
            if want == UNKNOWN || !matches!(found, Found::Nothing(_)) {
                break;
            }
            sleep(20 * MS).await;
        }
        let (app, is_right) = match (upload.app(), found) {
            (App::Closed(_), found) => (App::Closed(Duration::ZERO), matches!(found, Found::Closed)),
            (App::There, found) => (App::There, matches!(found, Found::Perhaps)),
            (app, found) => (app, matches!(found, Found::Nothing(_))),
        };
        assert!(app == want && is_right, "the application {what}, and is {app:?}");
        if what == "resets" {
            timeout(20 * SECOND, upload.gone.cancelled()).await.expect("the server does not notice the reset");
        }
    }
}

/// A program that wants more connections than there are places gets them one after the other.
#[tokio::test(start_paused = true)]
async fn downloads_wait_for_each_other() {
    let file = b"0123456789".repeat(30_000);
    let sent = file.clone();
    let server = with_sites(move |_| {
        let (site, seen) = SlowSite::open(None, &sent);
        seen.closes.cancel();
        site
    });
    let server = Arc::new(server.with_places(20, ""));
    let mut program = tokio::task::JoinSet::new();
    for _ in 0..100 {
        let (server, file) = (server.clone(), file.clone());
        program.spawn(async move {
            let (mut app, reply) = server.connect(None, "file.onion", 80).await;
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.unwrap();
            assert!(reply == 0 && got == file, "reply {reply}, got {} of {} bytes", got.len(), file.len());
        });
    }
    timeout(HOUR, program.join_all()).await.expect("some got no place");
}

/// Connections without a request make room when they are old enough, one at a time and the oldest
/// first.
#[tokio::test(start_paused = true)]
async fn applications_without_request_have_time() {
    let room = Room::new(20, |_| None);
    let mut apps = Vec::new();
    for _ in 0..3 {
        apps.push(room.server.open());
        sleep(SECOND).await;
    }
    while !apps.is_empty() {
        assert_eq!(room.places().make_room().await, LOOK_TIME);
        assert!(is_ended(&mut apps.remove(0)).await, "the oldest was not ended");
        assert_eq!(room.places().make_room().await, RETRY, "with {} left", apps.len());
        if let Some(next) = apps.first_mut() {
            assert!(!is_ended(next).await, "one was ended too early");
        }
        sleep(SECOND).await;
    }

    for _ in 0..10 {
        apps.push(room.server.open());
        sleep(SECOND).await;
    }
    sleep(REQUEST_PATIENCE).await;
    for (i, app) in apps.iter_mut().enumerate() {
        room.places().make_room().await;
        assert!(is_ended(app).await, "connection {i} was not the first to be ended");
    }
}

/// An upload arrives whole if the application closes the connection at its end and waits on another
/// one, although all places are taken and others need one: both if nobody leaves uploads behind, and
/// if a web page leaves many.
#[tokio::test(start_paused = true)]
async fn ftp_upload_arrives() {
    const PLACES: usize = MANY_CLOSED + 20;
    const SIZE: usize = 3_000_000;
    for page in [false, true] {
        let mut room = Room::new(PLACES, |name| Some(if name == "ftp.onion" { MS } else { 100 * MS }));
        // The application waits for the answer on this one.
        let mut open = vec![room.server.connect(None, "ftp.onion", 80).await.0];
        room.next_site().await;
        for i in 0..PLACES - 2 {
            let site = format!("site{i}.onion");
            if page {
                room.leave(&site, 300_000).await;
            } else {
                open.push(room.server.connect(None, &site, 80).await.0);
                room.next_site().await;
            }
        }
        let ftp = room.leave("ftp.onion", SIZE).await;
        let others = async {
            for _ in 0..10 {
                assert_eq!(room.server.connect(None, "another.onion", 80).await.1, 0);
            }
        };
        let ((), took) = time(async {
            tokio::join!(others, ftp.ended.cancelled());
        })
        .await;
        assert_eq!(ftp.taken(), SIZE, "page: {page}");
        assert!(took < 20 * SECOND, "page: {page}, took {took:?}");
    }
}

/// Uploads whose applications have closed the connection have as much time as others if they are not
/// many.
#[tokio::test(start_paused = true)]
async fn few_closed_uploads_have_time() {
    const SIZE: usize = 20_000;
    for each in [Some(STALLED_LIMIT / 2), None] {
        let mut room = Room::new(100, move |_| each);
        let start = Instant::now();
        let mut sites = Vec::new();
        for _ in 0..MANY_CLOSED {
            sites.push(room.serve(BusyApp::new(None, "a.onion", SIZE)).await);
        }
        for seen in sites {
            while !seen.is_ended() {
                sleep(room.places().make_room().await).await;
            }
            match each {
                Some(_) => assert_eq!(seen.taken(), SIZE),
                None => assert!(start.elapsed() >= STALLED_LIMIT, "ended after {:?}", start.elapsed()),
            }
        }
    }
}

/// Which of many uploads makes room if their applications have closed the connection.
#[tokio::test]
async fn surplus_is_chosen_fairly() {
    let owner = |user: &str, host: &str| Owner {
        isolation: (!user.is_empty()).then(|| user.to_owned()),
        host: host.to_owned(),
    };
    let hosts = |n| (0..n).map(|i| owner("", &format!("{i}.example"))).collect::<Vec<_>>();
    let ftp = owner("", "ftp.example");
    let many = |owner: Owner| repeat_n(owner, MANY_CLOSED + 1).collect::<Vec<_>>();
    let place = Places::new(1).take(None).await;
    // The uploads whose applications have closed the connection, of which the first has waited
    // longest; those whose applications are there; and which of the first makes room.
    for (what, closed, there, want) in [
        ("few", hosts(MANY_CLOSED), vec![], None),
        ("few of each user", [hosts(MANY_CLOSED), vec![owner("alice", "a.example")]].concat(), vec![], None),
        ("many", hosts(MANY_CLOSED + 1), vec![], Some(0)),
        ("another user has few", [vec![owner("alice", "0.example")], hosts(MANY_CLOSED + 1)].concat(), vec![], Some(1)),
        ("somebody waits", [vec![ftp.clone(); 3], hosts(MANY_CLOSED)].concat(), vec![ftp.clone()], Some(3)),
        (
            "somebody waits everywhere",
            [hosts(MANY_CLOSED), vec![ftp.clone()]].concat(),
            [hosts(MANY_CLOSED), vec![ftp.clone()]].concat(),
            Some(0),
        ),
        (
            "many for one host",
            [vec![ftp.clone(), owner("", "b.example")], many(owner("", "page.example"))].concat(),
            vec![ftp.clone(), owner("", "page.example")],
            Some(2),
        ),
        (
            "another user has more",
            [many(owner("alice", "a.example")), hosts(MANY_CLOSED + 2)].concat(),
            vec![],
            Some(MANY_CLOSED + 1),
        ),
        (
            "another user waits",
            [vec![ftp.clone()], hosts(MANY_CLOSED)].concat(),
            vec![owner("alice", "ftp.example")],
            Some(0),
        ),
    ] {
        let time = |i| HOUR - i as u32 * SECOND;
        let waiting = |(i, owner)| Waiting { place: &place, owner, time: time(i) };
        let closed: Vec<_> = closed.iter().enumerate().map(waiting).collect();
        let there: Vec<_> = there.iter().collect();
        assert_eq!(surplus(&closed, &there).map(|upload| upload.time), want.map(time), "{what}");
    }
}

/// Of many uploads whose applications have closed the connection, one that does not get on makes
/// room first, even if the server has to find out that its application has closed it. Only if there
/// are none left does one make room that gets on.
#[tokio::test(start_paused = true)]
async fn closed_upload_that_gets_on_goes_last() {
    let mut room = Room::new(100, |name| (name != "stuck.onion").then_some(100 * MS));
    let mut get_on = Vec::new();
    for i in 0..=MANY_CLOSED {
        get_on.push(room.serve(BusyApp::new(None, &format!("{i}.onion"), 1 << 20)).await);
    }
    for place in room.each_place() {
        place.upload.get().unwrap().look();
    }
    let stuck = room.serve(BusyApp::new(None, "stuck.onion", 1 << 20)).await;
    sleep(2 * CLOSED_PATIENCE).await;
    let ended = || get_on.iter().filter(|seen| seen.is_ended()).count();
    for _ in 0..2 {
        room.places().make_room().await; // Looks, and ends it
        settle().await;
    }
    assert_eq!((stuck.is_ended(), ended()), (true, 0));
    room.places().make_room().await;
    settle().await;
    assert_eq!(ended(), 1);
}

/// An upload whose application is there is not ended while there are many whose applications have
/// closed the connection.
#[tokio::test(start_paused = true)]
async fn closed_goes_before_stalled() {
    let mut room = Room::new(100, |_| None);
    let (mut app, _) = room.server.connect(None, "a.onion", 80).await;
    app.write_all(b"some data").await.unwrap();
    let stalled = room.next_site().await;
    sleep(2 * STALLED_LIMIT).await;
    for _ in 0..MANY_CLOSED + 2 {
        room.leave("a.onion", 100).await;
    }
    let mut left = room.each_place().len();
    let mut make_room = async || {
        while room.each_place().len() == left {
            sleep(room.places().make_room().await).await;
        }
        left -= 1;
    };
    make_room().await;
    make_room().await;
    assert!(!stalled.is_ended());
    make_room().await;
    assert!(stalled.is_ended(), "it was not ended when there were not many others left");
}

/// The table of sockets is not read all the time, as that can take long. Here it takes a second,
/// because it is a pipe.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn socket_table_takes_little_time() {
    use std::os::fd::AsRawFd;

    let (reader, writer) = std::io::pipe().unwrap();
    let mut places = Places::new(1);
    places.socket_table = format!("/proc/self/fd/{}", reader.as_raw_fd());
    let place = places.take(None).await;
    let upload = place.begin_upload(Owner { isolation: None, host: String::new() }, vec![0; MAX_READ_AHEAD], None);
    let _ = timeout(MS, upload.read(&mut tokio::io::empty())).await; // It is full
    let mut first = std::pin::pin!(places.make_room());
    assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(first.as_mut().poll(cx).is_pending())).await);
    tokio::time::advance(SECOND).await;
    drop(writer);
    assert_eq!(first.await, LOOK_TIME);
    let read = Instant::now();
    assert_eq!(*places.next_check.lock().await - read, 9 * SECOND);

    sleep(LOOK_AGAIN).await;
    assert_eq!(places.make_room().await, RETRY);
    sleep(7 * SECOND + SECOND / 2).await;
    assert_eq!(places.make_room().await, SECOND / 2);
    sleep(SECOND / 2).await;
    assert_eq!(places.make_room().await, LOOK_TIME, "it was not read again");
}

/// Nothing is left of connections that have ended.
#[tokio::test(start_paused = true)]
async fn ended_connections_are_forgotten() {
    let mut room = Room::new(100, |_| None);
    for _ in 0..50 {
        let app = room.server.connect(None, "a.onion", 80).await.0;
        let seen = room.next_site().await;
        assert!(!seen.is_ended());
        drop(app);
        settle().await;
        assert!(seen.is_ended());
    }
    assert!(room.places().taken.lock().unwrap().len() <= 2);
    assert_eq!((room.places().free.available_permits(), room.places().further.total()), (100, 0));
}

/// How much the server reads of one upload whose application is there. It stops that when no place
/// is needed any more.
#[tokio::test(start_paused = true)]
async fn look_is_over_soon() {
    let mut room = Room::new(100, |_| Some(10 * MS));
    room.serve(BusyApp::new(None, "a.onion", ENDLESS)).await;
    let place = room.each_place().remove(0);
    let upload = place.upload.get().unwrap();
    let (start, mut most) = (Instant::now(), 0);
    while start.elapsed() < 3 * SECOND {
        room.places().make_room().await;
        sleep(LOOK_TIME).await;
        let limit = if start.elapsed() < LOOK_AGAIN { MAX_READ_AHEAD + LOOK_SIZE } else { MAX_LOOK };
        most = most.max(upload.held());
        assert!(most <= limit, "after {:?} it has read {most} bytes, want at most {limit}", start.elapsed());
    }
    assert!(most > 2 * LOOK_SIZE, "it has never read more than {most} bytes");
    sleep(60 * SECOND).await;
    assert!(upload.held() <= MAX_READ_AHEAD, "a minute later it still reads {} bytes ahead", upload.held());

    // Here the application sends nothing during the look, and all is passed on.
    let more = CancellationToken::new();
    let mut room = Room::new(100, |_| Some(SECOND));
    room.serve(BusyApp::new(None, "a.onion", ENDLESS).pausing(2 * MAX_READ_AHEAD, &more)).await;
    let place = room.each_place().remove(0);
    let upload = place.upload.get().unwrap();
    room.places().make_room().await;
    sleep(HOUR).await;
    assert_eq!(upload.held(), 0);
    more.cancel();
    settle().await;
    assert!(upload.held() <= MAX_READ_AHEAD, "it reads {} bytes ahead", upload.held());
}

/// An upload that has stalled makes room although there are always others for which the server could
/// read further.
#[tokio::test(start_paused = true)]
async fn stalled_upload_is_found_among_others() {
    let mut room = Room::new(1000, |name| (name != "stalled.onion").then_some(SECOND));
    let stalled = room.serve(BusyApp::new(None, "stalled.onion", ENDLESS)).await;
    for i in 0..300 {
        room.server.accept(BusyApp::new(None, &format!("{i}.onion"), ENDLESS), None);
    }
    let ((), took) = time(async {
        while !stalled.is_ended() {
            sleep(room.places().make_room().await).await;
        }
    })
    .await;
    assert!(took <= 2 * STALLED_LIMIT, "it was ended after {took:?}");
}

/// How much the server reads if many applications send nothing when it looks at them, and then all at
/// once.
#[tokio::test(start_paused = true)]
async fn looks_at_once_take_limited_memory() {
    const UPLOADS: usize = 40;
    let more = CancellationToken::new();
    let mut room = Room::new(100, |_| Some(HOUR));
    for _ in 0..UPLOADS {
        room.serve(BusyApp::new(None, "a.onion", ENDLESS).pausing(2 * MAX_READ_AHEAD, &more)).await;
    }
    for _ in 0..2 * UPLOADS {
        room.places().make_room().await;
        settle().await;
    }
    more.cancel();
    settle().await;
    let read = room.places().further.total();
    let limit = MAX_FURTHER + UPLOADS * MAX_READ_AHEAD;
    assert!((MAX_FURTHER..=limit).contains(&read), "it has read {read} bytes further than usual");
}

/// How much the server reads if all places are taken by uploads that get on, whose applications are
/// there. None of them may be ended.
#[tokio::test(start_paused = true)]
async fn looks_take_limited_memory() {
    let mut room = Room::new(100, |_| Some(10 * SECOND));
    let mut sites = Vec::new();
    for i in 0..40 {
        sites.push(room.serve(BusyApp::new(None, &format!("{i}.onion"), ENDLESS)).await);
    }
    let (start, mut most) = (Instant::now(), 0);
    while start.elapsed() < 60 * SECOND {
        sleep(room.places().make_room().await).await;
        most = most.max(room.places().further.total());
    }
    assert!((MAX_FURTHER - LOOK_SIZE..=MAX_FURTHER).contains(&most), "it has read {most} bytes further than usual");
    for place in room.each_place() {
        assert!(place.upload.get().unwrap().held() <= MAX_LOOK);
    }
    assert!(!sites.iter().any(|seen| seen.is_ended()));
    sites.iter().for_each(|seen| seen.closes.cancel());
    settle().await;
    assert_eq!(room.places().further.total(), 0);
}

/// New connections get a place if somebody has taken them all for uploads that do not get on, and
/// nobody else pays for that. Users are told apart by credentials, or else by the host.
#[tokio::test(start_paused = true)]
async fn stalled_uploads_make_room() {
    for has_users in [true, false] {
        let user = |name| has_users.then_some((name, ""));
        let (program, page) = (user("program"), user("page"));
        let each = |name: &str| match name {
            "idle.onion" => Some(MS), // Soon it has everything
            "another.onion" => Some(SECOND),
            _ if name.starts_with("good") => Some(2 * SECOND),
            _ => None,
        };
        let mut room = Room::new(20, each);
        let never = CancellationToken::new();
        let upload = |login, site: &str| BusyApp::new(login, site, ENDLESS).pausing(1 << 20, &never);
        let mut good = vec![room.serve(upload(program, "paused.onion")).await];
        good.push(room.serve(upload(program, "idle.onion")).await);
        sleep(10 * HOUR).await;
        for i in 0..6 {
            good.push(room.serve(upload(program, &format!("good{i}.onion"))).await);
        }
        sleep(60 * SECOND).await;
        for i in 0..12 {
            let site = if has_users { format!("page{i}.onion") } else { "page.onion".to_owned() };
            room.serve(upload(page, &site)).await;
        }
        sleep(5 * SECOND).await; // By now they have waited longer in all than the good ones
        for i in 0..10 {
            let (seen, took) = time(room.serve(upload(Some(("another", "")), "another.onion"))).await;
            good.push(seen);
            let least = if i == 0 { STALLED_LIMIT - 6 * SECOND } else { Duration::ZERO };
            assert!((least..=STALLED_LIMIT).contains(&took), "connection {i} had to wait {took:?}");
        }
        assert!(!good.iter().any(|seen| seen.is_ended()), "users: {has_users}: another upload was ended");
    }
}

/// Uploads that get on, or have nothing to send for now, keep their places, even if a new connection
/// has to wait for that.
#[tokio::test(start_paused = true)]
async fn slow_uploads_are_not_ended() {
    let mut room = Room::new(3, |name| Some(if name == "idle.onion" { MS } else { STALLED_LIMIT - SECOND }));
    let never = CancellationToken::new();
    room.serve(BusyApp::new(None, "idle.onion", ENDLESS).pausing(100_000, &never)).await;
    let slow = room.serve(BusyApp::new(None, "slow.onion", ENDLESS)).await;
    room.serve(BusyApp::new(None, "slow.onion", ENDLESS)).await;
    let ends = async {
        sleep(HOUR).await;
        slow.closes.cancel();
    };
    let (_, took) = time(async { tokio::join!(ends, room.serve(BusyApp::new(None, "new.onion", 0))) }).await;
    assert!((HOUR..HOUR + 10 * SECOND).contains(&took), "took {took:?}");
}

/// The log says that there are too many connections, but not all the time.
#[tokio::test(start_paused = true)]
async fn too_many_connections_are_logged() {
    let (log, _guard) = Log::collect();
    let places = Places::new(1);
    let start = Instant::now();
    while start.elapsed() < 150 * SECOND {
        let place = places.take(None).await;
        let ends = async {
            sleep(100 * MS).await;
            drop(place);
        };
        tokio::join!(ends, places.take(None));
    }
    let lines = log.lines("WARN");
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0], "WARN too many connections: new ones wait until another ends limit=1");
}
