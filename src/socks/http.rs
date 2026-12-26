//! The requests to an HTTP proxy. Applications ask it for a connection with CONNECT, or send it an
//! ordinary request with the whole address of a page, such as `GET http://example.com/ HTTP/1.1`,
//! which it passes on to the site.
//!
//! Any web page can make a browser send requests to this port, with a method, path, body and
//! headers of its choice, and with DNS rebinding it can also read the answers. But only a browser
//! that is set to use a proxy sends it CONNECT, or an address in place of the path. So no other
//! request gets an answer, not even an error, and nothing that follows one is read. That is
//! stricter than C Tor and Arti, which answer all requests whose `Host` is local: from that, a page
//! can tell that they are there.

use std::collections::HashSet;
use std::io;
use std::sync::LazyLock;

use regex::Regex;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use super::host::Host;
use super::refusal::Refusal;
use super::request::{Command, NoRequest, Protocol, Reply, Request};
use crate::error::{Context, Result};

/// How long the head of a request or an answer can be, which is all up to the empty line. Few web
/// servers take or send one that is nearly as long.
const MAX_HEAD: usize = 64 << 10;

/// The fields that must not be in a request twice, because programs differ in which one they go by.
const ONLY_ONCE: [&str; 5] =
    ["host", "content-length", "proxy-authorization", "tor-stream-isolation", "x-tor-stream-isolation"];

/// The characters of a token are those of RFC 9110.
static REQUEST_LINE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]+) ([^\x00-\x20\x7f]+) (HTTP/1\.[01])$"));
static STATUS_LINE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^HTTP/1\.[0-9] ([1-9][0-9][0-9])(?: [^\x00-\x08\x0a-\x1f\x7f]*)?$"));
static FIELD_LINE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*?)[ \t]*$"));
/// An old way to go on with a field in the next line.
static FOLD: LazyLock<Regex> = LazyLock::new(|| regex(r"\r?\n[ \t]+"));
/// Scheme, authority, and path with query. A fragment (`#...`) is for the application only.
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| regex(r"^([A-Za-z][0-9A-Za-z+.-]*)://([^/?#]*)([^#]*)"));

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("it is a valid expression")
}

/// Reads a request to an HTTP proxy.
pub(super) async fn read(conn: &mut (impl AsyncBufRead + Unpin)) -> Result<Request, NoRequest> {
    let mut head = Vec::new();
    let result = read_head(conn, &mut head).await;
    let too_long = match result {
        Err(err) if !err.is::<Refusal>() => return Err(err.context("read HTTP request").into()),
        result => result.is_err(),
    };
    let head = decode(&head);
    let head = Head::parse(&head);

    let line = REQUEST_LINE.captures(head.first).map(|line| line.extract().1);
    let Some([method, target, version]) = line else { return Err(Refusal::WebServer.into()) };
    let connect = method == "CONNECT";
    let address = ADDRESS.captures(target).map(|address| address.extract().1);
    if !connect && address.is_none() {
        return Err(Refusal::WebServer.into());
    }

    let request = match address {
        _ if too_long => Err(Refusal::LongHttp),
        _ if !head.valid || head.has_repeated(&ONLY_ONCE) => Err(Refusal::BadHttp),
        Some(address) if !connect => parse_forward(method, address, version, &head),
        _ => parse_connect(target, &head),
    };
    request.map_err(|refusal| NoRequest { err: refusal.into(), answer: error(status(refusal), connect) })
}

/// Returns what a CONNECT request asks for.
fn parse_connect(target: &str, head: &Head) -> Result<Request, Refusal> {
    if head.get("tor-rpc-target").is_some() {
        return Err(Refusal::Rpc);
    }
    if head.body_length() != Ok(0) {
        return Err(Refusal::BadHttp); // The application may mean it to be data for the connection, or not
    }
    let (host, port) = split_address(target, None)?;
    Ok(request(Protocol::HttpConnect, host, port, head))
}

/// Returns what an ordinary request asks for, given its first line and the address in that, split up.
///
/// The site gets the head as the application wrote it, without what is meant for the proxy. Nothing
/// tells the site that there is one, except that the connection is always closed after the answer.
/// If the connection were used again, that could be for another site, and what this one sends after
/// its answer would be taken for the answer of the other.
fn parse_forward(method: &str, address: [&str; 3], version: &str, head: &Head) -> Result<Request, Refusal> {
    let [scheme, authority, path] = address;
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(Refusal::Scheme);
    }
    // Tor's own fields only make sense in a CONNECT request. In others they could come from a web
    // page, which must not choose circuits. And the site would get those that are not known here.
    if head.fields.iter().any(|field| field.name.starts_with("tor-") || field.name.starts_with("x-tor-")) {
        return Err(Refusal::TorField);
    }
    let body = head.body_length()?;
    let authority = match authority.rsplit_once('@') {
        // Some programs, such as wget, leave the user name and password in, which are not for the
        // site. With a backslash, programs differ in which part is the host.
        Some((_, host)) if !authority.contains('\\') => host,
        _ => authority,
    };
    let (host, port) = split_address(authority, Some(80))?;

    let site = if port == 80 { host.to_string() } else { format!("{host}:{port}") };
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut text = format!("{method} {slash}{path} {version}\r\n");
    let host_line = format!("Host: {site}\r\n"); // Whatever the application has there
    if head.get("host").is_none() {
        text += &host_line;
    }
    for field in head.end_to_end() {
        if field.name == "host" {
            text += &host_line;
        } else {
            text.extend([field.line, "\r\n"]);
        }
    }
    text += "Connection: close\r\n\r\n";
    Ok(request(Protocol::HttpForward { head: encode(&text), body }, host, port, head))
}

fn request(protocol: Protocol, host: Host, port: u16, head: &Head) -> Request {
    // As in C Tor, three fields choose which connections can share a circuit.
    let fields = ["proxy-authorization", "tor-stream-isolation", "x-tor-stream-isolation"].map(|name| head.get(name));
    let isolation = fields.iter().any(Option::is_some).then(|| {
        let [auth, token, old_token] = fields.map(|field| encode(field.unwrap_or_default()));
        format!("http \"{}\" \"{}\" \"{}\"", auth.escape_ascii(), token.escape_ascii(), old_token.escape_ascii())
    });
    Request { protocol, command: Command::Connect, host, by_address: false, port, isolation }
}

/// Splits an address into host and port, and checks both.
fn split_address(address: &str, default_port: Option<u16>) -> Result<(Host, u16), Refusal> {
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            let port = number(port).and_then(|port| port.try_into().ok());
            (host, Some(port.ok_or(Refusal::BadHost)?))
        }
        _ => (address, default_port),
    };
    let port = port.filter(|port| *port != 0).ok_or(Refusal::NoPort)?;
    if host.contains(':') && !host.starts_with('[') {
        return Err(Refusal::BadHost); // An IPv6 address without brackets: where does it end?
    }
    Ok((Host::parse(host.as_bytes())?, port))
}

/// Reads a number without a sign, which `parse` would take.
fn number(text: &str) -> Option<u64> {
    text.parse().ok().filter(|_| text.starts_with(|c: char| c.is_ascii_digit()))
}

/// Reads the head of an answer from the site, and returns it as the application gets it. Another one
/// follows unless it is the last, which is the second result.
pub(super) async fn read_answer_head(site: &mut (impl AsyncBufRead + Unpin)) -> Result<(Vec<u8>, bool)> {
    let mut received = Vec::new();
    read_head(site, &mut received).await.context("read the head of the answer")?;
    let received = decode(&received);
    let received = FOLD.replace_all(&received, " ");
    let head = Head::parse(&received);
    let status = STATUS_LINE.captures(head.first).map(|line| line.extract::<1>().1[0]);
    let status = match status {
        // Nobody has asked for another protocol, and only a proxy may ask for credentials for a
        // proxy.
        None | Some("101" | "407") => return Err(Refusal::BadHttp.into()),
        Some(status) => status,
    };
    let last = !status.starts_with('1');
    let mut text = format!("{}\r\n", head.first);
    if last {
        text += "Connection: close\r\n"; // It comes first, so that the site cannot hide it from the application
    }
    for field in head.end_to_end() {
        text.extend([field.line, "\r\n"]);
    }
    text += "\r\n";
    Ok((encode(&text), last))
}

/// Reads up to the next empty line, which is not in the result. If the head is too long, the error
/// is [`Refusal::LongHttp`], and `head` has the beginning.
async fn read_head(conn: &mut (impl AsyncBufRead + Unpin), head: &mut Vec<u8>) -> Result<()> {
    let mut conn = conn.take(MAX_HEAD as u64 + 1);
    loop {
        let line = head.len();
        conn.read_until(b'\n', head).await?;
        if head.len() > MAX_HEAD {
            return Err(Refusal::LongHttp.into());
        }
        match &head[line..] {
            b"\r\n" | b"\n" => {
                head.truncate(line);
                return Ok(());
            }
            [.., b'\n'] => {}
            _ => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
        }
    }
}

/// Returns a text with one character for each byte, so that nothing is lost: a head can have bytes
/// in it that are not UTF-8.
fn decode(head: &[u8]) -> String {
    head.iter().map(|byte| char::from(*byte)).collect()
}

/// Reverses [`decode`].
fn encode(head: &str) -> Vec<u8> {
    head.chars().map(|c| c as u8).collect()
}

/// The head of a request or an answer.
struct Head<'a> {
    /// The first line.
    first: &'a str,
    fields: Vec<Field<'a>>,
    /// Whether there are no other lines, which are left out.
    valid: bool,
}

struct Field<'a> {
    /// In lower case.
    name: String,
    value: &'a str,
    /// All of it, without its end.
    line: &'a str,
}

impl<'a> Head<'a> {
    fn parse(head: &'a str) -> Head<'a> {
        let mut lines = head.lines();
        let mut head = Head { first: lines.next().unwrap_or_default(), fields: Vec::new(), valid: true };
        for line in lines {
            match FIELD_LINE.captures(line).map(|field| field.extract().1) {
                Some([name, value]) => head.fields.push(Field { name: name.to_ascii_lowercase(), value, line }),
                None => head.valid = false,
            }
        }
        head
    }

    /// Returns the value of the first field with this name.
    fn get(&self, name: &str) -> Option<&'a str> {
        self.fields.iter().find(|field| field.name == name).map(|field| field.value)
    }

    /// Reports whether one of the names is that of several fields.
    fn has_repeated(&self, names: &[&str]) -> bool {
        names.iter().any(|name| self.fields.iter().filter(|field| field.name == *name).count() > 1)
    }

    /// Returns how long the body of a request is.
    fn body_length(&self) -> Result<u64, Refusal> {
        if self.get("transfer-encoding").is_some() {
            return Err(Refusal::NoLength);
        }
        self.get("content-length").map_or(Ok(0), |length| number(length).ok_or(Refusal::BadHttp))
    }

    /// Returns the fields without those that are only meant for the program at the other end of the
    /// connection, which is the proxy.
    fn end_to_end(&self) -> impl Iterator<Item = &Field<'a>> {
        let mut hop = HashSet::from(["connection", "keep-alive", "te", "upgrade"].map(str::to_owned));
        for field in &self.fields {
            if field.name == "connection" || field.name == "proxy-connection" {
                hop.extend(field.value.split(',').map(|name| name.trim().to_ascii_lowercase()));
            }
        }
        for name in ["host", "content-length", "transfer-encoding"] {
            hop.remove(name); // They are never just for one connection, and say where a message ends
        }
        self.fields.iter().filter(move |field| !hop.contains(&field.name) && !field.name.starts_with("proxy-"))
    }
}

/// See [`Protocol::answer`]. The statuses are those of C Tor for the same reasons.
pub(super) fn answer(reply: Reply, connect: bool) -> Vec<u8> {
    let status = match reply {
        Reply::Success if connect => return b"HTTP/1.0 200 OK\r\n\r\n".to_vec(),
        Reply::Success => return Vec::new(), // The answer comes from the site
        Reply::NotAllowed => "403 Forbidden (not allowed)",
        Reply::HostUnreachable => "503 Service Unavailable (host unreachable)",
        Reply::Refused => "403 Forbidden (connection refused)",
        Reply::Expired => "504 Gateway Timeout",
        Reply::Failure | Reply::BadCommand | Reply::NeedsClientKey | Reply::WrongClientKey => "502 Bad Gateway",
    };
    error(status, connect)
}

/// The answer to an ordinary request if that of the site is not valid.
pub(super) fn no_valid_answer() -> Vec<u8> {
    error("502 Bad Gateway (no valid answer)", false)
}

/// Returns the status for a request that the server refuses.
fn status(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::InternalHost => "403 Forbidden (private address)",
        Refusal::NoLength => "411 Length Required",
        Refusal::LongHttp => "431 Request Header Fields Too Large",
        Refusal::Rpc => "501 Not Implemented",
        _ => "400 Bad Request",
    }
}

/// Returns an answer that comes from the proxy, not from the site. A web page can read it if the
/// browser uses this proxy, so it has nothing in it that identifies this program.
fn error(status: &str, connect: bool) -> Vec<u8> {
    // For an ordinary request, 403 would look like the answer of the site.
    let status = if connect { status.to_owned() } else { status.replace("403 Forbidden", "502 Bad Gateway") };
    let body = format!("Error from the proxy: {status}\n");
    let length = body.len();
    format!(
        "HTTP/1.0 {status}\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom;
    use rand::{RngExt, SeedableRng};

    use super::super::testing::read_request;
    use super::*;

    /// Returns a text with the ends of lines that HTTP has, for which these tests have `|`.
    fn lines(text: &str) -> String {
        text.replace('|', "\r\n")
    }

    /// Reads a request, and returns the host with the port, and what the site gets.
    async fn read_ok(sent: &str) -> (Request, String, String) {
        let (request, answer, _) = read_request(&encode(&lines(sent))).await;
        let request = request.unwrap_or_else(|err| panic!("{sent:?}: {err}"));
        assert_eq!(answer, b"");
        let target = format!("{}:{}", request.host, request.port);
        let head = match &request.protocol {
            Protocol::HttpForward { head, .. } => decode(head),
            _ => String::new(),
        };
        (request, target, head)
    }

    /// Reads a request that is refused, and returns why, and the status in the answer.
    async fn read_refused(sent: &str) -> (Option<Refusal>, String) {
        let (request, answer, _) = read_request(&encode(&lines(sent))).await;
        let err = request.expect_err(sent);
        let answer = decode(&answer);
        let status = answer.split("\r\n").next().unwrap().trim_start_matches("HTTP/1.0 ").to_owned();
        if !answer.is_empty() {
            let body = format!("Error from the proxy: {status}\n");
            assert_eq!(answer.split_once("\r\n\r\n").unwrap().1, body, "{sent:?}");
            assert!(answer.contains(&format!("Content-Length: {}\r\n", body.len())), "{answer:?}");
        }
        (err.find().copied(), status)
    }

    /// A web page can make a browser send such requests. It must not get anything through the proxy,
    /// nor see any difference to a program that knows no HTTP.
    #[tokio::test]
    async fn web_pages_get_no_answer() {
        let long = "a".repeat(2 * MAX_HEAD);
        let smuggled = "CONNECT a.example:80 HTTP/1.1||GET http://a.example/ HTTP/1.1||";
        for sent in [
            "GET / HTTP/1.1|Host: 127.0.0.1:9050|Sec-Fetch-Site: cross-site||",
            "GET /http://a.example/ HTTP/1.1|Host: 127.0.0.1:9050||",
            "GET //a.example/ HTTP/1.1||",
            "GET /?http://a.example/ HTTP/1.1||",
            "GET / http://a.example/ HTTP/1.1||",
            &format!("POST / HTTP/1.1|Content-Length: {}||{smuggled}", smuggled.len()),
            "OPTIONS / HTTP/1.1|Origin: http://page.example||",
            "OPTIONS * HTTP/1.1||",
            "GET /chat HTTP/1.1|Upgrade: websocket|Connection: Upgrade||",
            "CONNECTX / HTTP/1.1||",
            "GET / HTTP/1.1|X-Tor-Stream-Isolation: a|Tor-RPC-Target: a||",
            &format!("PUT /{long} HTTP/1.1||"),
            &format!("GET / HTTP/1.1|A: {long}||"),
            "GET / HTTP/1.0||",
            "PRI * HTTP/2.0||SM||",
            "GET||",
        ] {
            let short = &sent[..sent.len().min(80)];
            assert_eq!(read_refused(sent).await, (Some(Refusal::WebServer), String::new()), "{short:?}");
        }
        // These do not begin like a request with HTTP.
        for sent in ["5 http://a.example/ HTTP/1.1||", "\x16\x03\x01\0\x05http:", "\0\x01\0\0\x21\x12\u{a4}\x42aaaa"] {
            assert_eq!(read_refused(sent).await, (Some(Refusal::Protocol), String::new()), "{sent:?}");
        }
        assert_eq!(read_refused("GET http://a.example/ HTTP/1.1|A: b|").await, (None, String::new()));
    }

    #[tokio::test]
    async fn connections_are_asked_for() {
        for (address, fields, want) in [
            ("A.example:443", "", "a.example:443"),
            ("a.example:443", "Host: b.example:80|Proxy-Connection: Keep-Alive|", "a.example:443"),
            ("192.0.2.1:443", "Content-Length: 0|", "192.0.2.1:443"),
            ("[2001:DB8::1]:65535", "", "[2001:db8::1]:65535"),
            ("name.onion:1", "", "name.onion:1"),
        ] {
            let (request, target, _) = read_ok(&format!("CONNECT {address} HTTP/1.1|{fields}|")).await;
            assert_eq!((request.protocol, &target[..]), (Protocol::HttpConnect, want));
            assert!(!request.by_address);
        }
        let long = format!("A: {}|", "a".repeat(MAX_HEAD));
        for (address, fields, want, status) in [
            ("127.0.0.1:443", "", Refusal::InternalHost, "403 Forbidden (private address)"),
            ("localhost:443", "", Refusal::InternalHost, "403 Forbidden (private address)"),
            ("2001:db8::1:443", "", Refusal::BadHost, "400 Bad Request"),
            ("a.example", "", Refusal::NoPort, "400 Bad Request"),
            ("a.example:", "", Refusal::BadHost, "400 Bad Request"),
            ("a.example:0", "", Refusal::NoPort, "400 Bad Request"),
            ("a.example:65536", "", Refusal::BadHost, "400 Bad Request"),
            ("a.example:+80", "", Refusal::BadHost, "400 Bad Request"),
            ("http://a.example/", "", Refusal::BadHost, "400 Bad Request"),
            ("user@a.example:443", "", Refusal::BadHost, "400 Bad Request"),
            ("a.example:443", ": a|", Refusal::BadHttp, "400 Bad Request"),
            ("a.example:443", "Proxy-Authorization: a|proxy-authorization: b|", Refusal::BadHttp, "400 Bad Request"),
            ("a.example:443", "Content-Length: 1|", Refusal::BadHttp, "400 Bad Request"),
            ("a.example:443", "Transfer-Encoding: chunked|", Refusal::BadHttp, "400 Bad Request"),
            ("a.example:443", &long, Refusal::LongHttp, "431 Request Header Fields Too Large"),
            ("a.example:443", "Tor-RPC-Target: a|", Refusal::Rpc, "501 Not Implemented"),
        ] {
            let refused = read_refused(&format!("CONNECT {address} HTTP/1.1|{fields}|GET")).await;
            assert_eq!(refused, (Some(want), status.to_owned()), "{address}, {} bytes of fields", fields.len());
        }
    }

    /// What a site gets of an ordinary request.
    #[tokio::test]
    async fn requests_are_passed_on() {
        for (what, sent, target, want) in [
            (
                "as from curl",
                "GET http://a.example/a?b=c HTTP/1.1|Host: a.example|Accept: */*|Proxy-Connection: Keep-Alive||",
                "a.example:80",
                "GET /a?b=c HTTP/1.1|Host: a.example|Accept: */*|",
            ),
            (
                "order and spelling",
                "GET http://a.example/ HTTP/1.1|user-agent:a |X_y: \u{ff}|Host: a.example|\
                 ACCEPT:\t*/*|Cookie: a|cookie: b||",
                "a.example:80",
                "GET / HTTP/1.1|user-agent:a |X_y: \u{ff}|Host: a.example|ACCEPT:\t*/*|Cookie: a|cookie: b|",
            ),
            (
                "credentials",
                "GET http://a.example/ HTTP/1.1|Host: a.example|Proxy-Authorization: Basic c2VjcmV0|\
                 Authorization: Basic YQ==|proxy-foo: secret||",
                "a.example:80",
                "GET / HTTP/1.1|Host: a.example|Authorization: Basic YQ==|",
            ),
            (
                "fields for the proxy",
                "GET http://a.example/ HTTP/1.1|Host: a.example|Connection: Upgrade, X-One|X-One: 1|\
                 X-Two: 2|X-Three: 3|Upgrade: h2c|TE: trailers|Keep-Alive: 5|Proxy-Connection: x-two||",
                "a.example:80",
                "GET / HTTP/1.1|Host: a.example|X-Three: 3|",
            ),
            (
                "another host in the fields",
                "GET http://A.example:8080/ HTTP/1.1|Host: other.example||",
                "a.example:8080",
                "GET / HTTP/1.1|Host: a.example:8080|",
            ),
            (
                "no host in the fields, no path",
                "GET HTTP://a.example:80?a HTTP/1.0|A: b||",
                "a.example:80",
                "GET /?a HTTP/1.0|Host: a.example|A: b|",
            ),
            (
                "fragment",
                "GET http://a.example/a?b#secret HTTP/1.0||",
                "a.example:80",
                "GET /a?b HTTP/1.0|Host: a.example|",
            ),
            (
                "fragment that looks like a host",
                "GET http://a.example#@name.onion/ HTTP/1.0||",
                "a.example:80",
                "GET / HTTP/1.0|Host: a.example|",
            ),
            (
                "user name and password in the address",
                "GET http://us@er:secret@Name.onion:81/@a HTTP/1.1|Host: name.onion:81||",
                "name.onion:81",
                "GET /@a HTTP/1.1|Host: name.onion:81|",
            ),
            (
                "lines that end in LF",
                "GET http://[2001:db8::1]/ HTTP/1.0\nA: b\n\n",
                "[2001:db8::1]:80",
                "GET / HTTP/1.0|Host: [2001:db8::1]|A: b|",
            ),
            (
                "length that is said to be for the proxy",
                "POST http://a.example/ HTTP/1.1|Host: a.example|Connection: content-length, host|\
                 Content-Length: 4||body",
                "a.example:80",
                "POST / HTTP/1.1|Host: a.example|Content-Length: 4|",
            ),
        ] {
            let (request, got_target, head) = read_ok(sent).await;
            let want = lines(&format!("{want}Connection: close||"));
            assert_eq!((&got_target[..], head), (target, want), "{what}");
            let length = if sent.ends_with("body") { 4 } else { 0 };
            assert!(matches!(request.protocol, Protocol::HttpForward { body, .. } if body == length), "{what}");
        }
    }

    /// Everything that a site could take for something else than the proxy does is refused.
    #[tokio::test]
    async fn ambiguous_requests_are_refused() {
        const BAD: (Refusal, &str) = (Refusal::BadHttp, "400 Bad Request");
        const LENGTH: (Refusal, &str) = (Refusal::NoLength, "411 Length Required");
        let long = format!("A: {}|", "a".repeat(MAX_HEAD));
        for (fields, (refusal, status)) in [
            ("Transfer-Encoding: chunked|", LENGTH),
            ("Content-Length: 5|Transfer-Encoding: chunked|", LENGTH),
            ("Content-Length: 4|Content-Length: 5|", BAD),
            ("Content-Length: 4, 4|", BAD),
            ("Content-Length: +4|", BAD),
            ("Content-Length: -4|", BAD),
            ("Content-Length: 18446744073709551616|", BAD),
            ("Content-Length:|", BAD),
            ("Content-Length : 4|", BAD),
            ("A: b| Content-Length: 4|", BAD),
            ("Content-Length|", BAD),
            ("A: b\rContent-Length: 4|", BAD),
            ("A: b\0|", BAD),
            ("Host: a.example|Host: b.example|", BAD),
            ("X-Tor-Stream-Isolation: a|", (Refusal::TorField, "400 Bad Request")),
            ("Tor-Family-Preference: ipv6-only|", (Refusal::TorField, "400 Bad Request")),
            (&long, (Refusal::LongHttp, "431 Request Header Fields Too Large")),
        ] {
            let refused = read_refused(&format!("POST http://a.example/ HTTP/1.1|{fields}|body")).await;
            assert_eq!(refused, (Some(refusal), status.to_owned()), "{:?}", &fields[..fields.len().min(80)]);
        }
        const PRIVATE: (Refusal, &str) = (Refusal::InternalHost, "502 Bad Gateway (private address)");
        const HOST: (Refusal, &str) = (Refusal::BadHost, "400 Bad Request");
        for (address, (refusal, status)) in [
            ("http://a.example:80@/", HOST),
            ("http://a.example:80@127.0.0.1/", PRIVATE),
            ("http://a.example\\@b.example/", HOST),
            ("http:///a", HOST),
            ("https://a.example/", (Refusal::Scheme, "400 Bad Request")),
            ("http://127.0.0.1:9050/", PRIVATE),
            ("http://192.168.0.1/", PRIVATE),
        ] {
            let refused = read_refused(&format!("GET {address} HTTP/1.1||")).await;
            assert_eq!(refused, (Some(refusal), status.to_owned()), "{address}");
        }
    }

    #[tokio::test]
    async fn credentials_choose_the_isolation() {
        let mut seen = Vec::new();
        for fields in [
            "",
            "Proxy-Authorization: a|",
            "Proxy-Authorization: b|",
            "Proxy-Authorization: \u{ff}|",
            "Proxy-Authorization:|",
            "Tor-Stream-Isolation: a|",
            "X-Tor-Stream-Isolation: a|",
            "Proxy-Authorization: a|Tor-Stream-Isolation: a|",
            "Proxy-Authorization: a|X-Tor-Stream-Isolation: a|",
        ] {
            let isolation = async |line: &str, fields: &str| read_ok(&format!("{line}{fields}|")).await.0.isolation;
            let connect = "CONNECT a.example:80 HTTP/1.1|";
            let token = isolation(connect, fields).await;
            assert_eq!(token.is_none(), fields.is_empty());
            assert_eq!(isolation(connect, &fields.to_lowercase()).await, token);
            if !fields.contains("Tor-") {
                assert_eq!(isolation("GET http://b.example/ HTTP/1.1|", fields).await, token);
            }
            assert!(!seen.contains(&token), "{fields:?} has the token of others");
            seen.push(token);
        }
    }

    /// Reads all heads of an answer, up to the first that is not valid.
    async fn read_answer(site: &str) -> (String, bool) {
        let site = encode(&lines(site));
        let (mut site, mut text) = (&site[..], String::new());
        loop {
            match read_answer_head(&mut site).await {
                Ok((head, last)) => {
                    text += &decode(&head);
                    if last {
                        return (text + &decode(site), true);
                    }
                }
                Err(_) => return (text, false),
            }
        }
    }

    /// What the application gets must be a single answer after which it closes the connection,
    /// whatever the site sends. It could take more for the answer to its next request.
    #[tokio::test]
    async fn answers_are_passed_on() {
        const OK: &str = "HTTP/1.1 200 OK|Connection: close|";
        let long = format!("HTTP/1.1 200 OK|A: {}||", "a".repeat(MAX_HEAD));
        for (answer, want) in [
            (
                "HTTP/1.1 200 OK|set-cookie:a|Connection: keep-alive|Keep-Alive: 5|Content-Length: 4||body",
                format!("{OK}set-cookie:a|Content-Length: 4||body"),
            ),
            (
                "HTTP/1.1 200 OK|Transfer-Encoding: chunked|Connection: transfer-encoding||4|body|0||",
                format!("{OK}Transfer-Encoding: chunked||4|body|0||"),
            ),
            ("HTTP/1.0 404||", "HTTP/1.0 404|Connection: close||".to_owned()),
            ("HTTP/1.1 200 \u{ff}||", "HTTP/1.1 200 \u{ff}|Connection: close||".to_owned()),
            (
                "HTTP/1.1 200 OK|Upgrade: h2c|Proxy-Authenticate: Basic|Proxy-Connection: x-one|X-One: 1|X-Two: 2||",
                format!("{OK}X-Two: 2||"),
            ),
            ("HTTP/1.1 200 OK\nA: b\n\nbody\n", format!("{OK}A: b||body\n")),
            ("HTTP/1.1 200 OK|A: b|\tc|D: e||", format!("{OK}A: b c|D: e||")),
            ("HTTP/1.1 200 OK|A|B : c|D: \0|E: f\rConnection: keep-alive|G: h||", format!("{OK}G: h||")),
            (
                "HTTP/1.1 100 Continue||HTTP/1.1 103 Early Hints|Link: a|Connection: x||HTTP/1.1 200 OK||body",
                format!("HTTP/1.1 100 Continue||HTTP/1.1 103 Early Hints|Link: a||{OK}|body"),
            ),
        ] {
            assert_eq!(read_answer(answer).await, (lines(&want), true));
        }
        for (answer, before) in [
            ("", ""),
            ("HTTP/1.1 200 OK|A: b|", ""),
            ("HTTP/1.1 100 Continue||", "HTTP/1.1 100 Continue||"),
            ("SSH-2.0-OpenSSH||", ""),
            ("HTTP/2 200 OK||", ""),
            ("HTTP/1.1 101 Switching Protocols|Upgrade: websocket||", ""),
            ("HTTP/1.1 407 Proxy Authentication Required|Proxy-Authenticate: Basic||", ""),
            ("HTTP/1.1 200 OK\rA: b||", ""),
            (&long, ""),
        ] {
            assert_eq!(read_answer(answer).await, (lines(before), false));
        }
    }

    /// Whatever comes, a site gets one request that is for it, with nothing in it that is meant for
    /// the proxy, and an application one answer.
    #[tokio::test]
    async fn random_heads_are_harmless() {
        const PARTS: [&str; 34] = [
            "\r\n",
            "\r\n",
            "\r\n",
            "\n",
            "\r",
            " ",
            "\t",
            "\0",
            ":",
            ": ",
            ",",
            "close",
            "Host",
            "host: b",
            "Connection: ",
            "Proxy-",
            "Tor-",
            "X-Tor-A: b",
            "Content-Length: 4",
            "Transfer-Encoding: chunked",
            "Proxy-Authorization: a",
            "Keep-Alive",
            "a",
            "GET http://b/ HTTP/1.1",
            "HTTP/1.1 200 OK",
            "HTTP/1.1 101 A",
            "@",
            "#",
            "?",
            "/",
            "\\",
            "name.onion",
            "\u{ff}",
            "\u{85}",
        ];
        let mut rng = StdRng::seed_from_u64(1);
        let mut accepted = [0; 2];
        let valid = [r"^GET /[^ ]* HTTP/1\.1", r"^HTTP/1\.1 200 [^\r\n]*"]
            .map(|first| regex(&format!(r"{first}\r\n([!-9;-~]+:[^\r\n\x00]*\r\n)*\r\n$")));
        for i in 0..10_000 {
            let len = rng.random_range(0..12);
            let mut text = || (0..len).map(|_| *PARTS.choose(&mut rng).unwrap()).collect::<String>();
            let is_request = i % 2 == 0;
            let head = if is_request {
                let sent = format!(
                    "GET http://a.example{} HTTP/1.1\r\n{}\r\n\r\n",
                    if i % 4 == 0 { text() } else { String::new() },
                    text()
                );
                let Ok(request) = read_request(&encode(&sent)).await.0 else { continue };
                let Protocol::HttpForward { head, .. } = request.protocol else { panic!("{sent:?}") };
                let port = if request.port == 80 { String::new() } else { format!(":{}", request.port) };
                let head = decode(&head);
                let host = format!("\r\nHost: {}{port}\r\n", request.host);
                assert!(head.starts_with("GET /") && head.contains(&host), "{head:?}");
                assert_eq!(head.to_lowercase().matches("\nhost:").count(), 1, "{head:?}");
                assert!(
                    !head.to_lowercase().contains("\ntor-") && !head.to_lowercase().contains("\nx-tor-"),
                    "{head:?}"
                );
                head
            } else {
                let answer = encode(&format!(
                    "HTTP/1.1 200 {}\r\n{}\r\n\r\n",
                    if i % 4 == 1 { text() } else { String::new() },
                    text()
                ));
                let Ok((head, true)) = read_answer_head(&mut &answer[..]).await else { continue };
                decode(&head)
            };
            accepted[i % 2] += 1;
            assert!(valid[i % 2].is_match(&head), "{head:?}");
            let lower = head.to_lowercase();
            let connection: Vec<_> = lower.lines().filter(|line| line.starts_with("connection:")).collect();
            assert_eq!(connection, ["connection: close"], "{head:?}");
            assert!(!lower.contains("\nproxy-") && !lower.contains("\nkeep-alive:"), "{head:?}");
        }
        assert!(accepted.iter().all(|accepted| *accepted > 200), "only {accepted:?} were accepted");
    }
}
