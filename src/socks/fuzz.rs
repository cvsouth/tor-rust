use std::sync::LazyLock;

use regex::Regex;
use tokio::io::join;

use super::dns::Lookup;
use super::dns_message::{A, AAAA, Answer, PTR, Question};
use super::host::{Host, check_addr};
use super::request::{Protocol, Request};
use super::*;
use crate::fuzzing::{Target, block_on, parts, seeds, text};

pub(crate) const TARGETS: &[Target] = &[
    Target { name: "dns_question", run: dns_question, seeds: questions },
    Target { name: "http_answer", run: http_answer, seeds: answers },
    Target { name: "proxy_request", run: proxy_request, seeds: requests },
];

/// The address of an onion service, as far as the DNS server can tell.
const ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

fn is_in_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)
}

/// Whatever an application sends, the client only asks for a host that is in the request, and
/// never asks an exit for an onion service.
fn proxy_request(input: &[u8]) -> bool {
    let request = block_on(request::read(&mut BufReader::new(join(input, Vec::new()))));
    let Ok(Request { protocol, host, port, .. }) = request else { return false };
    let name = host.to_string();
    if !matches!(host, Host::Addr(_)) {
        assert!(name.bytes().all(is_in_name), "{name:?}");
        assert!(input.to_ascii_lowercase().windows(name.len()).any(|part| part == name.as_bytes()), "{name:?}");
    }
    assert_eq!(matches!(host, Host::Onion(_)), name.trim_end_matches('.').ends_with(".onion"), "{name:?}");
    if let Protocol::HttpForward { head, .. } = protocol {
        static FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[^ \r\n]+ /[^ \r\n]* HTTP/1\.[01]$").unwrap());
        let site = if port == 80 { name } else { format!("{name}:{port}") };
        let fields = check_head(&head, &FIRST);
        let hosts: Vec<_> = fields.iter().filter(|field| field.to_lowercase().starts_with("host:")).collect();
        assert_eq!(hosts, [&format!("Host: {site}")]);
        assert!(!fields.iter().any(|field| field.to_lowercase().starts_with("tor-")), "{fields:?}");
        assert!(!fields.iter().any(|field| field.to_lowercase().starts_with("x-tor-")), "{fields:?}");
    }
    true
}

/// Checks the head of a request for a site, or of an answer for an application. It must be a single
/// one, and tell nothing that is meant for the proxy. Returns its fields.
fn check_head(head: &[u8], first: &Regex) -> Vec<String> {
    let head: String = head.iter().map(|byte| char::from(*byte)).collect();
    let lines = head.strip_suffix("\r\n\r\n").expect("the head has an end");
    let mut lines = lines.split("\r\n").map(String::from);
    let line = lines.next().unwrap();
    assert!(first.is_match(&line), "{line:?}");
    let fields: Vec<_> = lines.collect();
    for field in &fields {
        let (name, value) = field.split_once(':').expect("a field has a colon");
        assert!(!name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic()), "{field:?}");
        assert!(!value.contains(['\r', '\n', '\0']), "{field:?}");
        let name = name.to_lowercase();
        assert!(!name.starts_with("proxy-") && name != "keep-alive", "{field:?}");
        assert!(name != "connection" || field == "Connection: close", "{field:?}");
    }
    fields
}

fn requests() -> Vec<Vec<u8>> {
    seeds([
        &b"\x05\x01\0\x05\x01\0\x03\x0cname.example\0\x50"[..],
        b"\x05\x01\0\x05\x01\0\x01\xc0\0\x02\x01\0\x50",
        b"\x05\x01\0\x05\x01\0\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\0\x50",
        b"\x05\x01\0\x05\xf0\0\x03\x0bName.Onion.\0\x50",
        b"\x05\x01\0\x05\x01\0\x03\x0fname.onion\0.com\0\x50",
        b"\x05\x02\0\x02\x01\x02me\x09<torS0X>0\x05\x01\0\x03\x12name.onion.example\0\x50",
        b"\x04\x01\0\x50\xc0\0\x02\x01me\0",
        b"\x04\x01\0\x50\0\0\0\x01me\0name.onion\0",
        b"\x04\xf0\0\0\0\0\0\xff\0name.example:99\0",
        b"CONNECT name.onion:80 HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YTpi\r\n\r\nGET /",
        b"GET http://a.example/a?b HTTP/1.1\r\nHost: b\r\nProxy-Connection: keep-alive\r\n\r\nGET http://b/ HTTP/1.1\r\n\r\n",
        b"POST http://a:b@name.onion:81/a#b HTTP/1.1\r\nContent-Length: 4\r\nConnection: a, content-length\r\nA: \xff\r\n\r\nbody",
        b"PUT http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTor-A: b\r\nX-Tor-A: b\r\n\r\n0\r\n\r\n",
        b"GET http://[2001:db8::1]:80/ HTTP/1.0\nA: b\n c\n\n",
        b"GET http://a.example#@name.onion/\\ HTTP/1.1\r\nKeep-Alive: 5\r\nConnection: close\r\n\r\n",
    ])
}

/// Whatever a site answers, the application does not use the connection again: what comes then
/// could be the answer of another site.
fn http_answer(input: &[u8]) -> bool {
    static FIRST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^HTTP/1\.[0-9] ([2-9][0-9][0-9]|10[02-9]|1[1-9][0-9])( [^\r\n\x00]*)?$").unwrap()
    });
    let mut site = input;
    while let Ok((head, last)) = block_on(http::read_answer_head(&mut site)) {
        let fields = check_head(&head, &FIRST);
        assert!(!head.starts_with(b"HTTP/1.1 407"));
        let is_closed = fields.iter().any(|field| field == "Connection: close");
        assert_eq!((is_closed, last), (last, !head[9..].starts_with(b"1")), "{fields:?}");
        if last {
            return true;
        }
    }
    false
}

fn answers() -> Vec<Vec<u8>> {
    seeds([
        &b"HTTP/1.1 200 OK\r\nConnection: keep-alive, a\r\nA: b\r\nContent-Length: 4\r\n\r\nbody"[..],
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 204 \xff\x85\nA: b\n c\n\n",
        b"HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\nProxy-Authenticate: Basic\r\nKeep-Alive: 5\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: a\r\n\r\n",
        b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
    ])
}

/// The parts are what an exit says is the name of an address, and a question. No exit learns a name
/// that it must not, and an answer is about the question.
fn dns_question(input: &[u8]) -> bool {
    let [name, _] = parts(input);
    let Some(question) = Question::parse(input.get(name.len() + 1..).unwrap_or_default()) else { return false };
    let lookup = Lookup::new(&question);
    match &lookup {
        Ok(Lookup::AddrsOf(name)) => {
            assert!(name.eq_ignore_ascii_case(question.name.trim_end_matches('.')), "{question:?}: {name:?}");
            assert!(!name.ends_with(".onion") && !name.contains(ONION), "{name:?}");
            assert!(name.bytes().all(is_in_name) && matches!(question.kind, A | AAAA), "{question:?}: {name:?}");
        }
        Ok(Lookup::NameOf(addr)) => {
            assert!(question.kind == PTR && check_addr(*addr).is_ok(), "{question:?}: {addr}");
        }
        Err(_) => {}
    }
    let addrs = Answer::Addrs(vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()]);
    for answer in [addrs, Answer::Name(text(name).into_owned())] {
        let mut message = question.answer(&answer);
        assert!(message.len() <= 1024 && message[2] & 0x80 != 0, "{question:?}: {message:?}");
        // Without the flag of an answer, it has to be the same question.
        message[2] &= 0x7f;
        let back = Question::parse(&message).unwrap();
        assert_eq!((&back.name, back.kind, back.class), (&question.name, question.kind, question.class));
    }
    lookup.is_ok()
}

fn questions() -> Vec<Vec<u8>> {
    let question = |name: &str, kind: u16| {
        let labels = name.split('.').flat_map(|label| [&[label.len() as u8], label.as_bytes()].concat());
        let mut message = b"host.example\xff\0\x01\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        message.extend(labels);
        message.extend([0, 0, kind as u8, 0, 1]);
        message
    };
    seeds([
        question("wWw.example", A),
        question("www.Name.Onion", AAAA),
        question("name.onion\0", A),
        question(&format!("{ONION}.example"), A),
        question("a.0.8.e.f.ip6.arpa", PTR),
        question("1.2.0.192.in-addr.arpa", PTR),
        question(&format!("{}ip6.arpa", "1.".repeat(32)), PTR),
        b"\xff\0\x01\x01\0\0\x01\0\0\0\0\0\0\x0aname.onion\0\0\x01\0\x01".to_vec(),
    ])
}
