//! What applications get for their requests, and what the log says about them.

use tokio::io::{AsyncReadExt, duplex};
use tokio::time::Instant;

use super::super::testing::*;
use super::super::*;

const GRANTED: &[u8] = &[0, 90, 0, 0, 0, 0, 0, 0];
const REJECTED: &[u8] = &[0, 91, 0, 0, 0, 0, 0, 0];

/// Returns an error of the proxy for a CONNECT request.
fn http_error(status: &str) -> Vec<u8> {
    let body = format!("Error from the proxy: {status}\n");
    let length = body.len();
    let head = format!(
        "HTTP/1.0 {status}\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    );
    (head + &body).into_bytes()
}

/// Returns the text of an answer, which may not be UTF-8.
fn text(answer: &[u8]) -> String {
    answer.escape_ascii().to_string()
}

/// Returns the answer to a request for port 80 of a.example, if all exits end the stream for this
/// reason, or connect.
async fn answer_to(reason: Option<u8>, request: &[u8]) -> Vec<u8> {
    let exits = Exits::new(move |_, _| reason.map_or(Act::Connect, Act::End)).await;
    let answer = Server::new(exits.pool(1)).answers(request).await;
    assert!(exits.all_asked().iter().all(|(_, target)| target == "a.example:80"));
    answer
}

/// What each protocol answers if the destination or the exits refuse. What the application sends
/// together with its request does not get lost.
#[tokio::test(start_paused = true)]
async fn answers_tell_the_outcome() {
    for (reason, socks5_reply, status) in [
        (None, Reply::Success, ""),
        (Some(EndError::CONNECT_REFUSED), Reply::Refused, "403 Forbidden (connection refused)"),
        (Some(EndError::EXIT_POLICY), Reply::NotAllowed, "403 Forbidden (not allowed)"),
        (Some(EndError::RESOLVE_FAILED), Reply::HostUnreachable, "503 Service Unavailable (host unreachable)"),
        (Some(EndError::TIMEOUT), Reply::Expired, "504 Gateway Timeout"),
        (Some(EndError::RESOURCE_LIMIT), Reply::Failure, "502 Bad Gateway"),
    ] {
        let (v5, _) = socks5(None, 1, &name("a.example"), 80);
        let ordinary = b"GET http://a.example/ HTTP/1.1\r\n\r\n";
        let connect = b"CONNECT a.example:80 HTTP/1.1\r\n\r\n".to_vec();
        let v5_answer = [5, 0, 5, socks5_reply as u8, 0, 1, 0, 0, 0, 0, 0, 0];
        let wants = match reason {
            None => [v5_answer.to_vec(), GRANTED.to_vec(), b"HTTP/1.0 200 OK\r\n\r\n".to_vec()],
            Some(_) => [v5_answer.to_vec(), REJECTED.to_vec(), http_error(status)],
        };
        for (request, mut want) in [v5, socks4(1, "", "a.example"), connect].into_iter().zip(wants) {
            if reason.is_none() {
                want.extend(RESPONSE);
            }
            let answer = answer_to(reason, &[&request[..], b"GET\n"].concat()).await;
            assert_eq!(text(&answer), text(&want), "{reason:?}");
        }
        if reason.is_some() {
            // Here, 403 would look like the answer of the site.
            let want = http_error(&status.replace("403 Forbidden", "502 Bad Gateway"));
            assert_eq!(text(&answer_to(reason, ordinary).await), text(&want));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn names_are_resolved() {
    let v6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
    let found4 = |last| vec![5, 0, 0, 1, 192, 0, 2, last, 0, 0];
    let found6 = [&[5, 0, 0, 4], &v6[..], &[0, 0]].concat();
    let failed = |reply: Reply| vec![5, reply as u8, 0, 1, 0, 0, 0, 0, 0, 0];
    let first = Mutex::new(true);
    let exits = Exits::new(move |_, name| match name {
        "v4.example" => resolved(&["192.0.2.1", "2001:db8::1"]),
        "v6.example" => resolved(&["2001:db8::1"]),
        "partly-internal.example" => resolved(&["10.0.0.1", "192.0.2.1"]),
        "internal.example" => resolved(&["127.0.0.1", "::1", "::ffff:192.168.0.1"]),
        "one-exit-fails.example" if !std::mem::take(&mut *first.lock().unwrap()) => resolved(&["192.0.2.2"]),
        "slow.example" => Act::NoAnswer,
        _ => resolved(&[]),
    });
    let exits = exits.await;
    let server = Server::new(exits.pool(2));
    // How many exits are asked is the last.
    for (address, want, asked) in [
        (name("v4.example"), found4(1), 1),
        (name("v6.example"), found6.clone(), 1),
        (name("missing.example"), failed(Reply::HostUnreachable), 3),
        (name("one-exit-fails.example"), found4(2), 2),
        (name("partly-internal.example"), found4(1), 1),
        (name("internal.example"), failed(Reply::HostUnreachable), 3),
        (name("192.0.2.9"), found4(9), 0),
        (vec![1, 192, 0, 2, 9], found4(9), 0),
        ([&[4], &v6[..]].concat(), found6, 0),
        (name("Name.Onion."), failed(Reply::HostUnreachable), 0),
        (name("name.onion\0.example"), failed(Reply::Failure), 0),
        (name("printer.local"), failed(Reply::Failure), 0),
    ] {
        assert_eq!(server.ask(None, 0xF0, &address).await, want, "{}", text(&address));
        assert_eq!(exits.take_asked().len(), asked, "{}", text(&address));
    }
    for (host, want) in [
        ("v4.example", &[0, 90, 0, 0, 192, 0, 2, 1][..]),
        ("v6.example", REJECTED), // There is no room for such an address
        ("missing.example", REJECTED),
        ("name.onion", REJECTED),
    ] {
        assert_eq!(server.answers(&socks4(0xF0, "", host)).await, want, "{host}");
    }
}

/// An exit that does not answer has as long to look up a name as to connect. The one that looks up
/// a name is the one for the credentials, or it could link connections that the application wants
/// to keep apart.
#[tokio::test(start_paused = true)]
async fn lookups_are_like_connections() {
    let first = Mutex::new(None);
    let exits = Exits::new(move |exit, name| {
        let is_first = *first.lock().unwrap().get_or_insert(exit) == exit;
        if is_first && name == "slow.example" {
            Act::NoAnswer
        } else if name.contains(':') {
            Act::Connect
        } else {
            resolved(&["192.0.2.1"])
        }
    });
    let exits = exits.await;
    let server = Server::new(exits.pool(1));
    let (reply, took) = time(server.ask(None, 0xF0, &name("slow.example"))).await;
    assert!(reply[1] == 0 && (10 * SECOND..11 * SECOND).contains(&took), "{reply:?} after {took:?}");

    let mut seen = Vec::new();
    for (login, host) in [(None, "a.example"), (Some(("alice", "")), "b.example"), (Some(("bob", "")), "c.example")] {
        assert_eq!(server.ask(login, 0xF0, &name(host)).await[1], 0);
        let exit = exits.asked(host)[0];
        assert_eq!(server.connect(login, host, 80).await.1, 0);
        assert_eq!(exits.asked(&format!("{host}:80")), [exit]);
        assert!(!seen.contains(&exit), "{login:?} shares a circuit");
        seen.push(exit);
    }
}

/// Requests for onion services never reach an exit, which would learn the name.
#[tokio::test(start_paused = true)]
async fn onion_services_need_no_exit() {
    let exits = Exits::new(|_, _| Act::Connect).await;
    let (send, mut asked) = tokio::sync::mpsc::unbounded_channel();
    let services = Services(move |name, port, isolation| {
        let _ = send.send((name, port, isolation));
        Box::pin(async { Ok(Box::new(duplex(100).0) as Box<dyn Duplex>) }) as BoxFuture<_>
    });
    let server = Server::new(exits.pool(1)).with_onions(services);
    for host in ["name.onion", "name.onion.", "NAME.Onion.", "name.onion.."] {
        assert_eq!(server.connect(None, host, 81).await.1, 0, "{host}");
        assert_eq!(asked.recv().await.unwrap(), ("name.onion".to_owned(), 81, None));
    }
    let mut isolation = async |login| {
        server.connect(Some(login), "name.onion", 81).await;
        asked.recv().await.unwrap().2.unwrap()
    };
    let alice = isolation(("alice", "1")).await;
    assert_eq!(isolation(("alice", "1")).await, alice);
    assert_ne!(isolation(("bob", "1")).await, alice);

    let without = Server::new(exits.pool(1));
    assert_eq!(without.connect(None, "name.onion", 80).await.1, Reply::HostUnreachable as u8);
    assert_eq!(exits.all_asked(), []);
}

/// An onion service that does not offer the port ends the stream, with DONE if it runs C Tor.
#[tokio::test(start_paused = true)]
async fn failures_of_onion_services_have_a_reply() {
    let failing = |err: Error| {
        let services = Services(move |_, _, _| {
            let err = err.clone().context("connect to the onion service");
            Box::pin(async { Err(err) }) as BoxFuture<_>
        });
        Server::new(Pool::new(NoCircuits)).with_onions(services)
    };
    for (err, reply, extended) in [
        (Error::new(NeedsClientKey), Reply::Failure, Reply::NeedsClientKey),
        (Error::new(WrongClientKey), Reply::Failure, Reply::WrongClientKey),
        (Error::from(EndError { reason: EndError::DONE }), Reply::Refused, Reply::Refused),
        (Error::msg("no descriptor"), Reply::HostUnreachable, Reply::HostUnreachable),
    ] {
        let server = failing(err.clone());
        assert_eq!(server.connect(None, "name.onion", 80).await.1, reply as u8, "{err}");
        let server = failing(err.clone()).with_extended_errors();
        assert_eq!(server.connect(None, "name.onion", 80).await.1, extended as u8, "{err}, extended");
    }

    let never = Services(|_, _, _| Box::pin(std::future::pending()) as BoxFuture<Result<Box<dyn Duplex>>>);
    let server = Server::new(Pool::new(NoCircuits)).with_onions(never);
    let ((_, reply), took) = time(server.connect(None, "name.onion", 80)).await;
    assert_eq!((reply, took.as_secs()), (Reply::HostUnreachable as u8, REQUEST_TIMEOUT.as_secs()));
}

/// An application that gives up ends its request at once, in every phase, and frees its place. That
/// is no error.
#[tokio::test(start_paused = true)]
async fn applications_can_give_up() {
    let (log, _guard) = Log::collect();
    let services = Services(|name, _, _| {
        Box::pin(async move {
            if name == "slow.onion" {
                std::future::pending::<()>().await;
            }
            Ok(Box::new(duplex(100).0) as Box<dyn Duplex>)
        }) as BoxFuture<_>
    });
    let exits = Exits::new(|_, target| if target == "slow.example:80" { Act::NoAnswer } else { Act::Connect }).await;
    let ready = Arc::new(Mutex::new(false));
    let is_ready = ready.clone();
    let server = Server::new(exits.pool(1)).with_onions(services).with_places(1, "").with_ready(move || {
        let ready = is_ready.clone();
        async move {
            while !*ready.lock().unwrap() {
                sleep(SECOND).await;
            }
            Ok(())
        }
    });
    let connect = |host| [&socks5(None, 1, &name(host), 80).0[..], b"early data"].concat();
    for (request, is_ready) in [
        (Vec::new(), false),
        (vec![5, 1, 0, 5], false),
        (connect("a.example"), false),
        (connect("slow.example"), true),
        (connect("slow.onion"), true),
    ] {
        *ready.lock().unwrap() = is_ready;
        let mut app = server.open();
        app.write_all(&request).await.unwrap();
        settle().await;
        drop(app);
        *ready.lock().unwrap() = true;
        let ((_, reply), took) = time(server.connect(None, "name.onion", 80)).await;
        assert_eq!((reply, took.as_secs()), (0, 0), "{}", text(&request));
        settle().await;
    }
    assert_eq!(exits.asked("slow.example:80").len(), 1);
    assert_eq!(log.lines("ERROR"), [""; 0]);
    // The other one has begun its request.
    assert_eq!(log.text().matches("the application has closed the connection").count(), 4, "{}", log.text());
}

/// Requests can wait until the server is ready, for as long as a request can take itself.
#[tokio::test(start_paused = true)]
async fn requests_wait_until_the_server_is_ready() {
    let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    for (what, is_ready, request, want) in [
        ("ready", true, socks5(None, 1, &name(onion), 80).0, Reply::Success),
        ("connection", false, socks5(None, 1, &name("a.example"), 80).0, Reply::Expired),
        ("onion service", false, socks5(None, 1, &name(onion), 80).0, Reply::Expired),
        ("lookup", false, socks5(None, 0xF0, &name("a.example"), 0).0, Reply::Expired),
    ] {
        let asked = Arc::new(Mutex::new(None));
        let begun = asked.clone();
        let services = Services(move |_, _, _| {
            *begun.lock().unwrap() = Some(Instant::now());
            Box::pin(async {
                sleep(REQUEST_TIMEOUT - SECOND).await;
                Ok(Box::new(duplex(100).0) as Box<dyn Duplex>)
            }) as BoxFuture<_>
        });
        let server = Server::new(Pool::new(NoCircuits)).with_onions(services).with_ready(move || async move {
            sleep(REQUEST_TIMEOUT).await;
            if is_ready { Ok(()) } else { Err(Error::msg("the client has not started")) }
        });
        let start = Instant::now();
        let answer = server.answers(&request).await;
        assert_eq!(answer[3], want as u8, "{what}");
        let waited = asked.lock().unwrap().map(|asked| asked - start);
        assert_eq!(waited, is_ready.then_some(REQUEST_TIMEOUT), "{what}");
    }
}

/// A request has to be complete in time.
#[tokio::test(start_paused = true)]
async fn slow_requests_are_ended() {
    let server = Server::new(Pool::new(NoCircuits));
    for request in [&b""[..], b"\x05\x01\0\x05", b"GET http://a.example/ HTTP/1.1\r\n"] {
        let mut app = server.open();
        app.write_all(request).await.unwrap();
        let (_, took) = time(app.read_to_end(&mut Vec::new())).await;
        assert_eq!(took.as_secs(), REQUEST_TIMEOUT.as_secs());
    }
}

/// Has a site answer an ordinary request with this, and returns what the site and the application
/// get. The site closes the connection after its answer, or else the application does.
async fn visit(request: &str, answer: &str, site_closes: bool) -> (String, String) {
    let (send, mut received) = tokio::sync::mpsc::unbounded_channel();
    let sent = answer.as_bytes().to_vec();
    let server = with_sites(move |_| {
        let (here, mut there) = duplex(1000);
        let (sent, send) = (sent.clone(), send.clone());
        tokio::spawn(async move {
            settle().await;
            let mut got = vec![0; 1000];
            let len = there.read(&mut got).await.unwrap();
            got.truncate(len);
            there.write_all(&sent).await.unwrap();
            if site_closes {
                there.shutdown().await.unwrap();
            }
            there.read_to_end(&mut got).await.unwrap();
            let _ = send.send(got);
        });
        Box::new(here)
    });
    let mut app = server.open();
    app.write_all(request.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    if site_closes {
        app.read_to_end(&mut got).await.unwrap();
    } else {
        while timeout(SECOND, app.read_buf(&mut got)).await.is_ok() {}
        drop(app);
    }
    (text(&received.recv().await.unwrap()), text(&got))
}

/// A site gets one request for each connection, and the application one answer, or an error in
/// place of one that is not valid.
#[tokio::test(start_paused = true)]
async fn ordinary_requests_have_one_answer() {
    const POST: &str = "POST http://a.onion/ HTTP/1.1\r\nHost: a.onion\r\nContent-Length: 4\r\n\r\nbody";
    let at_site = text(b"POST / HTTP/1.1\r\nHost: a.onion\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody");
    let request = format!("{POST}GET http://b.onion/ HTTP/1.1\r\nCookie: secret\r\n\r\n");
    let answer = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nKeep-Alive: 5\r\n\r\nthe page";
    let want = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nConnection: close\r\n\r\nthe page";
    for site_closes in [true, false] {
        assert_eq!(visit(&request, answer, site_closes).await, (at_site.clone(), text(want.as_bytes())));
    }

    let (log, _guard) = Log::collect();
    let before = "HTTP/1.1 100 Continue\r\n\r\n";
    for (answer, before) in [("SSH-2.0-OpenSSH\r\n\r\n", ""), (before, before), ("", "")] {
        let want = [before.as_bytes(), &http_error("502 Bad Gateway (no valid answer)")].concat();
        assert_eq!(visit(POST, answer, true).await, (at_site.clone(), text(&want)));
    }
    assert_eq!(log.lines("DEBUG stream ended early").len(), 3, "{}", log.text());
}

/// An application that sends the body of its request without waiting still has to see why it was
/// refused.
#[tokio::test(start_paused = true)]
async fn error_reaches_an_application_that_uploads() {
    let server = Server::new(Pool::new(NoCircuits));
    let mut request = b"POST http://192.168.0.1/ HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n".to_vec();
    request.extend(vec![0; 1_000_000]);
    let answer = server.answers(&request).await;
    assert_eq!(text(&answer), text(&http_error("502 Bad Gateway (private address)")));
}

/// The user has to see why the server refuses what an application asks for, since the application
/// often cannot tell. The log must not show what that was, nor fill up.
#[tokio::test(start_paused = true)]
async fn refusals_are_logged() {
    let v5 = |command, address: &[u8]| socks5(None, command, address, 80).0;
    for (request, want) in [
        (b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1:9050\r\n\r\n".to_vec(), Some(Refusal::WebServer)),
        (b"GET https://secret.example/ HTTP/1.1\r\n\r\n".to_vec(), Some(Refusal::Scheme)),
        (b"CONNECT secret.example HTTP/1.1\r\n\r\n".to_vec(), Some(Refusal::NoPort)),
        (b"\x16\x03\x01secret".to_vec(), Some(Refusal::Protocol)),
        (socks4(1, "secret", "secret example"), Some(Refusal::BadHost)),
        (v5(3, &name("secret.example")), Some(Refusal::Command)),
        (v5(1, &[1, 192, 168, 0, 1]), Some(Refusal::InternalHost)),
        (v5(0xF0, &name("secret.onion")), Some(Refusal::OnionLookup)),
        // There is nothing that the user could change.
        (Vec::new(), None),
        (b"GET http://secret.example/ HTTP/1.1\r\n".to_vec(), None),
        (b"\x04\x01\0\x50\xc0\0\x02\x01secret".to_vec(), None),
        (b"\x05\x01\0\x05\x01\0\x03\x10secret".to_vec(), None),
    ] {
        let (log, _guard) = Log::collect();
        let server = Server::new(Pool::new(NoCircuits));
        for _ in 0..3 {
            let mut app = server.open();
            app.write_all(&request).await.unwrap();
            app.shutdown().await.unwrap();
            app.read_to_end(&mut Vec::new()).await.unwrap();
        }
        let warnings = log.lines("WARN");
        let want: Vec<_> =
            want.iter().map(|refusal| format!("WARN refused a request reason={:?}", refusal.to_string())).collect();
        assert_eq!(warnings, want, "{}", text(&request));
        let text = log.text();
        assert!(!text.contains("secret") && !text.contains("192.168"), "{text}");
    }
}

/// Requests that fail all the time are logged now and then, without the name.
#[tokio::test(start_paused = true)]
async fn failures_do_not_fill_the_log() {
    let (log, _guard) = Log::collect();
    let exits = Exits::new(|_, target| match target {
        "secret.example:80" => Act::End(EndError::CONNECT_REFUSED),
        _ => resolved(&[]),
    });
    let services = Services(|_, _, _| Box::pin(async { Err(Error::msg("not found")) }) as BoxFuture<_>);
    let server = Server::new(exits.await.pool(1)).with_onions(services);
    let start = Instant::now();
    while start.elapsed() < 150 * SECOND {
        server.connect(None, "secret.example", 80).await;
        server.connect(None, "secret.onion", 80).await;
        server.ask(None, 0xF0, &name("secret.example")).await;
        sleep(SECOND).await;
    }
    for want in ["connect failed", "onion connect failed", "resolve failed"] {
        assert_eq!(log.lines(&format!("ERROR {want} error=")).len(), 3, "{want}: {:?}", log.lines("ERROR"));
        assert!(log.lines(&format!("DEBUG {want} error=")).len() > 100, "{want}");
    }
    assert!(!log.text().contains("secret"), "{:?}", log.lines("ERROR"));
}

/// An application that looks names up itself tells the DNS server. The user should know, but not be
/// warned about one that is all right.
#[tokio::test(start_paused = true)]
async fn addresses_have_a_warning() {
    const FOUND: &[u8] = &[1, 192, 0, 2, 7];
    const OTHER: &[u8] = &[1, 192, 0, 2, 99];
    let v5 = |command, address: &[u8]| socks5(None, command, address, 80).0;
    let ipv6 = [&[4, 0x20, 1, 0xd, 0xb8][..], &[0; 11], &[99]].concat();
    for (what, requests, warns) in [
        ("SOCKS4", vec![b"\x04\x01\0\x50\xc0\0\x02\x63\0".to_vec()], true),
        ("SOCKS5", vec![v5(1, OTHER)], true),
        ("IPv6", vec![v5(1, &ipv6)], true),
        ("after the lookup of another name", vec![v5(0xF0, &name("a.example")), v5(1, OTHER)], true),
        ("SOCKS4a", vec![socks4(1, "", "a.example")], false),
        ("name", vec![v5(1, &name("a.example"))], false),
        ("address as a name", vec![v5(1, &name("192.0.2.99"))], false),
        ("after a lookup", vec![v5(0xF0, &name("a.example")), v5(1, FOUND)], false),
        ("lookup of an address", vec![v5(0xF0, OTHER), v5(1, OTHER)], false),
        ("internal address", vec![v5(1, &[1, 10, 0, 0, 1])], false), // That has a warning of its own
    ] {
        let (log, _guard) = Log::collect();
        let act = |_: usize, target: &str| if target.contains(':') { Act::Connect } else { resolved(&["192.0.2.7"]) };
        let server = Server::new(Exits::new(act).await.pool(1));
        for request in requests.iter().chain(&requests) {
            server.answers(&[&request[..], b"GET\n"].concat()).await;
        }
        assert_eq!(log.lines("WARN an application gives an IP address").len(), usize::from(warns), "{what}");
        assert!(!log.text().contains("192.0.2") && !log.text().contains("2001:"), "{what}: {}", log.text());
    }
}

#[test]
fn looked_up_addresses_are_forgotten() {
    let notes = Notes::default();
    for i in 0..3 * MAX_LOOKED_UP as u32 {
        let addr = std::net::Ipv4Addr::from_bits(i).into();
        notes.add_looked_up(addr);
        let looked_up = notes.looked_up.lock().unwrap();
        assert!(looked_up.contains(&addr) && looked_up.len() <= MAX_LOOKED_UP);
    }
}
