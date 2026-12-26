//! What becomes of the data, and of a connection that one side has closed.

use tokio::io::{AsyncReadExt, duplex};
use tokio::net::TcpStream;

use super::super::testing::*;
use super::super::*;

const MINUTE: Duration = Duration::from_secs(60);

/// The destination closes after its response, or the application after its upload.
#[tokio::test(start_paused = true)]
async fn closes_are_passed_on() {
    let exits = Exits::new(|_, _| Act::Connect).await;
    let server = Server::new(exits.pool(1));

    let (mut app, _) = server.connect(None, "a.example", 80).await;
    app.write_all(b"GET\n").await.unwrap();
    let mut response = Vec::new();
    app.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, RESPONSE);
    drop(app);
    settle().await;
    assert_eq!(exits.ended(), 0, "the exit has ended the stream itself");

    let (mut app, _) = server.connect(None, "a.example", 80).await;
    let upload = b"upload ".repeat(25_000);
    app.write_all(&upload).await.unwrap();
    drop(app);
    settle().await;
    assert_eq!(exits.ended(), 1);
    assert!(exits.received().ends_with(&upload));
}

/// An application may send data before it knows that it is connected, also more than the server
/// reads ahead.
#[tokio::test(start_paused = true)]
async fn early_data_is_passed_on() {
    let exits = Exits::new(|_, _| Act::ConnectLate).await;
    let server = Server::new(exits.pool(1));
    let (mut request, answers) = socks5(None, 1, &name("a.example"), 80);
    let early = [&b"0123456789".repeat(20_000)[..], b"GET\n"].concat();
    request.extend(&early);
    assert!(server.answers(&request).await[answers + 10..] == *RESPONSE);
    assert!(exits.received() == early);
}

/// The debug log says why data may be missing, but not of which connection.
#[tokio::test(start_paused = true)]
async fn early_end_is_logged() {
    let (log, _guard) = Log::collect();
    let exits = Exits::new(|_, _| Act::Connect).await;
    let server = Server::new(exits.pool(1));
    for (request, want) in [("GET\n", None), ("RESET\n", Some("reason=12"))] {
        let (mut app, _) = server.connect(None, "secret.example", 80).await;
        app.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        app.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, RESPONSE);
        let text = log.text();
        let line = text.lines().find(|line| line.contains("stream ended early"));
        assert_eq!(line.is_some_and(|line| line.contains("reason=12")), want.is_some(), "{text}");
    }
    assert!(!log.text().contains("secret"), "{}", log.text());
}

/// For how long a connection goes on that the application has closed: until the destination has
/// everything, or has taken nothing for 5 minutes.
#[tokio::test(start_paused = true)]
async fn uploads_go_on_after_the_application_has_closed() {
    let slow = 5 * MINUTE - SECOND;
    for (each, size) in [(None, 0), (None, 400), (None, 30_000), (Some(slow), 40_000)] {
        let (site, seen) = SlowSite::open(each, &[]);
        let site = Mutex::new(Some(site));
        let server = with_sites(move |_| site.lock().unwrap().take().unwrap());
        let (mut app, _) = server.connect(None, "a.onion", 80).await;
        app.write_all(&vec![0; size]).await.unwrap();
        drop(app);
        let ((), took) = time(seen.ended.cancelled()).await;
        let pieces = seen.pieces.load(std::sync::atomic::Ordering::Relaxed) as u32;
        let (want, taken) = match each {
            Some(each) => (pieces * each, size),
            None if size == 0 => (Duration::ZERO, 0),
            None => (5 * MINUTE, 0),
        };
        assert!((want..want + SECOND).contains(&took), "{each:?}, {size} bytes: took {took:?}, want {want:?}");
        assert_eq!(seen.taken(), taken);
    }
}

/// An upload that waits is left alone as long as the application is there. The server does not read
/// all of it meanwhile.
#[tokio::test(start_paused = true)]
async fn stalled_upload_stays() {
    let (site, seen) = SlowSite::open(None, &[]);
    let site = Mutex::new(Some(site));
    let server = with_sites(move |_| site.lock().unwrap().take().unwrap());
    let mut app = server.open_with(1000);
    app.write_all(&socks5(None, 1, &name("a.onion"), 80).0).await.unwrap();
    let mut sent = 0;
    while let Ok(written) = timeout(NEVER, app.write(&[0; 1000])).await {
        sent += written.unwrap();
    }
    // What it reads ahead, the piece that the site was given, and what the connection holds.
    assert!((32 << 10..(32 << 10) + (16 << 10) + 1000).contains(&sent), "the server has read {sent} bytes");
    assert!(!seen.is_ended());
}

/// If the server cannot read, because it has read enough ahead, writing shows that the application
/// has reset the connection. Then the rest of the upload has as much time as after a close.
#[tokio::test(start_paused = true)]
async fn reset_shows_when_the_response_arrives() {
    let (site, seen) = SlowSite::open(None, b"a response");
    let site = Mutex::new(Some(site));
    let server = with_sites(move |_| site.lock().unwrap().take().unwrap());
    server.accept(BusyApp::new(None, "a.onion", 1 << 20).resetting(), None);
    let ((), took) = time(seen.ended.cancelled()).await;
    assert!((5 * MINUTE..5 * MINUTE + SECOND).contains(&took), "took {took:?}");
}

/// If the destination closes although a write waits, the application gets that, and some seconds to
/// close its side.
#[tokio::test(start_paused = true)]
async fn application_has_time_to_close() {
    let (site, seen) = SlowSite::open(None, b"a response");
    let site = Mutex::new(Some(site));
    let server = with_sites(move |_| site.lock().unwrap().take().unwrap());
    let (app, _) = server.connect(None, "a.onion", 80).await;
    let (mut from_server, mut to_server) = split(app);
    let sending = async {
        let mut sent = 0;
        while to_server.write_all(&[0; 1000]).await.is_ok() {
            sent += 1000;
            sleep(Duration::from_millis(1)).await;
        }
        sent
    };
    let receiving = async {
        sleep(MINUTE).await;
        seen.closes.cancel();
        let mut response = Vec::new();
        from_server.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"a response");
        time(seen.ended.cancelled()).await.1
    };
    let ((sent, took), ended) = tokio::join!(time(sending), receiving);
    assert_eq!(ended, Duration::ZERO);
    assert!(took > MINUTE + LINGER_TIMEOUT && took < MINUTE + LINGER_TIMEOUT + SECOND, "took {took:?}");
    assert!(sent > 1_000_000, "only {sent} bytes were taken, although nobody waits for them any more");
}

/// A site may answer and close while the application is still sending, for example to refuse an
/// upload. The application gets the whole answer, also if it reads nothing before it has sent
/// everything.
#[tokio::test(start_paused = true)]
async fn response_arrives_although_the_upload_is_cut_short() {
    let response = b"the response ".repeat(20_000);
    let (site, seen) = SlowSite::open(None, &response);
    seen.closes.cancel(); // So writing fails from the beginning, but there is something to read
    let site = Mutex::new(Some(site));
    let server = with_sites(move |_| site.lock().unwrap().take().unwrap());
    let (mut app, _) = server.connect(None, "a.onion", 80).await;
    app.write_all(&[0; 1_000_000]).await.unwrap();
    let mut got = Vec::new();
    app.read_to_end(&mut got).await.unwrap();
    assert!(got == response, "got {} of {} bytes", got.len(), response.len());
}

/// A stream may only take data while somebody reads from it, so that goes on when the application is
/// gone.
#[tokio::test(start_paused = true)]
async fn stream_is_read_until_the_upload_has_arrived() {
    let (here, mut there) = duplex(100);
    let site = Mutex::new(Some(Box::new(here) as Box<dyn Duplex>));
    let server = with_sites(move |_| site.lock().unwrap().take().unwrap());
    let (mut app, _) = server.connect(None, "a.onion", 80).await;
    app.write_all(&[1; 10_000]).await.unwrap();
    drop(app);
    let mut got = 0;
    loop {
        let _ = there.write_all(&[2; 200]).await; // It fails after the last piece
        match there.read(&mut [0; 100]).await.unwrap() {
            0 => break,
            read => got += read,
        }
    }
    assert_eq!(got, 10_000);
}

/// Closing a socket with unread data in it resets the connection, which can destroy the last bytes of
/// the response before they are read.
#[tokio::test]
async fn close_does_not_destroy_the_response() {
    let response = b"the response ".repeat(5_000);
    let sent = response.clone();
    let server = with_sites(move |_| {
        let (site, seen) = SlowSite::open(None, &sent);
        seen.closes.cancel();
        site
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let work = async {
        let mut app = TcpStream::connect(addr).await.unwrap();
        app.write_all(&socks5(None, 1, &name("a.onion"), 80).0).await.unwrap();
        app.write_all(&[0; 100_000]).await.unwrap();
        sleep(Duration::from_millis(50)).await; // Let a premature close take effect
        let mut got = Vec::new();
        app.read_to_end(&mut got).await.unwrap();
        assert!(got[12..] == response, "got {} of {} bytes", got.len(), response.len());
    };
    tokio::select! {
        result = server.serve(listener) => panic!("{result:?}"),
        () = work => {}
    }
}
