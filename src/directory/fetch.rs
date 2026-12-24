//! Requests to directory servers, which speak HTTP.

use std::borrow::Cow;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use data_encoding::HEXUPPER;
use flate2::read::{GzDecoder, ZlibDecoder};
use jiff::{SignedDuration, Timestamp};
use sha3::{Digest, Sha3_256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};

use super::Consensus;
use super::diff;
use crate::circuit::Circuit;
use crate::error::{Context, Error, Result, bail, into_error};
use crate::internal::clock;
use crate::stream::Stream;

/// How long a server may send nothing. This is not shorter because a connection that loses packets
/// can stand still for some seconds, and what has arrived would be lost.
const IDLE_LIMIT: Duration = Duration::from_secs(20);
/// How long a request may take if the server keeps sending. That is enough for a consensus of 4 MB
/// at 7 KB/s.
pub(super) const LIMIT: Duration = Duration::from_secs(10 * 60);
/// The most bytes that the headers of a response may have.
const MAX_HEADERS: usize = 64 * 1024;
/// The most bytes that a consensus may have, or the changes to one.
pub(super) const MAX_CONSENSUS: usize = 10 * 1024 * 1024;

const CONSENSUS_PATH: &str = "/tor/status-vote/current/consensus-microdesc";

/// The request has run into one of the limits.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("the directory request has timed out")]
pub(super) struct TimedOut;

into_error!(TimedOut);

/// The server has answered with an HTTP status that means no success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("HTTP status {0}")]
struct Status(u16);

into_error!(Status);

/// Fetches a document of at most `max` bytes from the directory server of the circuit's last
/// relay. The path has to be a valid one, such as `/tor/keys/all`.
///
/// It fails if the server sends nothing for 20 seconds, or needs more than 10 minutes in all.
pub async fn fetch(circuit: &Arc<Circuit>, path: &str, max: usize) -> Result<Vec<u8>> {
    fetch_within(LIMIT, circuit, path, None, max).await
}

pub(super) async fn fetch_within(
    limit: Duration,
    circuit: &Arc<Circuit>,
    path: &str,
    held: Option<Held>,
    max: usize,
) -> Result<Vec<u8>> {
    fetch_until(Instant::now() + limit, circuit, path, held, max).await
}

pub(super) async fn fetch_until(
    deadline: Instant,
    circuit: &Arc<Circuit>,
    path: &str,
    held: Option<Held>,
    max: usize,
) -> Result<Vec<u8>> {
    if path.contains(['\r', '\n']) {
        bail!("the path has more than one line");
    }
    let request = request(path, &circuit.last_addr().to_string(), circuit.hops() > 1, held.as_ref());
    let response = async {
        let mut stream = Stream::begin_dir_early(circuit).await?;
        // If the stream is already over, a response or the reason for that is still to be read.
        match timeout(IDLE_LIMIT, stream.write_all(request.as_bytes())).await {
            Err(_) => return Err(TimedOut.into()),
            Ok(Err(err)) if err.kind() != io::ErrorKind::BrokenPipe => return Err(Error::from(err).context("write")),
            Ok(_) => {}
        }
        read_response(&mut stream, max).await
    };
    let response = timeout_at(deadline, response).await.unwrap_or_else(|_| Err(TimedOut.into()));
    response.with_context(|| shorten(path).to_string())
}

/// Returns a path for an error message. That of a request for microdescriptors has up to 22 KB.
fn shorten(path: &str) -> Cow<'_, str> {
    match path.char_indices().nth(80) {
        Some((end, _)) => format!("{}...", &path[..end]).into(),
        None => path.into(),
    }
}

/// Returns the request for a path to a server at that address. It must be the same, byte for byte,
/// as that of C Tor (`directory_send_command`), or servers could tell the two apart. So it only
/// has Accept-Encoding if it is not anonymous. The encodings are those of a C Tor without the
/// optional ones, lzma and zstd.
fn request(path: &str, addr: &str, anonymous: bool, held: Option<&Held>) -> String {
    let mut request = format!("GET {path} HTTP/1.0\r\nHost: {}\r\n", addr.strip_suffix(":80").unwrap_or(addr));
    if let Some(held) = held {
        let time = held.modified_since.strftime("%a, %d %b %Y %H:%M:%S GMT");
        request += &format!("If-Modified-Since: {time}\r\n");
    }
    if !anonymous {
        request += "Accept-Encoding: deflate, gzip, identity\r\n";
    }
    if let Some(hash) = held.and_then(|held| held.hash.as_ref()) {
        request += &format!("X-Or-Diff-From-Consensus: {hash}\r\n");
    }
    request + "\r\n"
}

/// Reads a response of at most `max` bytes, without its encoding.
async fn read_response(stream: &mut (impl AsyncRead + Unpin), max: usize) -> Result<Vec<u8>> {
    let mut headers = Vec::new();
    let end = loop {
        const END: &[u8] = b"\r\n\r\n";
        if let Some(at) = headers.windows(END.len()).position(|bytes| bytes == END) {
            break at + END.len();
        }
        if headers.len() > MAX_HEADERS {
            bail!("the response has too long headers");
        }
        if read(stream, &mut headers).await? == 0 {
            bail!("the response has ended before its content");
        }
    };
    let mut body = headers.split_off(end);
    let headers = String::from_utf8_lossy(&headers);
    let status = headers.split_ascii_whitespace().nth(1).and_then(|status| status.parse().ok());
    match status.filter(|_| headers.starts_with("HTTP/1.")) {
        Some(200..300) => {}
        Some(status) => return Err(Status(status).into()),
        None => bail!("the response is not HTTP"),
    }
    let header = |name: &str| {
        let mut headers = headers.lines().filter_map(|line| line.split_once(':'));
        headers.find(|(found, _)| found.eq_ignore_ascii_case(name)).map(|(_, value)| value.trim())
    };
    let length = match header("Content-Length") {
        Some(length) => length.parse().map_err(|_| Error::msg("the response has a malformed Content-Length"))?,
        None => usize::MAX,
    };

    let mut end = Ok(());
    while body.len() < length && body.len() <= max {
        match read(stream, &mut body).await {
            Ok(0) if length == usize::MAX => break,
            Ok(0) => end = Err(Error::msg("the response has ended early")),
            Err(err) if err.is::<TimedOut>() => return Err(err),
            Err(err) => end = Err(err),
            Ok(_) => continue,
        }
        break;
    }
    body.truncate(length);
    let body = match header("Content-Encoding").unwrap_or("identity") {
        "identity" => end.map(|()| body)?,
        // If the content is complete, it does not matter how the stream has ended.
        "deflate" => decompress(ZlibDecoder::new(&body[..]), max).or_else(|err| end.and(Err(err)))?,
        "gzip" => decompress(GzDecoder::new(&body[..]), max).or_else(|err| end.and(Err(err)))?,
        _ => bail!("the response has an unknown encoding"),
    };
    if body.len() > max {
        bail!("the response has more than {max} bytes");
    }
    Ok(body)
}

/// Appends what arrives next, and returns its length.
async fn read(stream: &mut (impl AsyncRead + Unpin), data: &mut Vec<u8>) -> Result<usize> {
    match timeout(IDLE_LIMIT, stream.read_buf(data)).await {
        Ok(result) => Ok(result.context("read")?),
        Err(_) => Err(TimedOut.into()),
    }
}

/// Reads no more than one byte too much.
fn decompress(decoder: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut content = Vec::new();
    decoder.take(max as u64 + 1).read_to_end(&mut content).context("decompress")?;
    Ok(content)
}

/// Fetches the newest consensus over a circuit to a directory server. It is not verified yet (see
/// [`Consensus::verify`]).
pub async fn fetch_consensus(circuit: &Arc<Circuit>) -> Result<Vec<u8>> {
    fetch(circuit, CONSENSUS_PATH, MAX_CONSENSUS).await
}

/// Does the same as [`fetch_consensus`] for a client that already has a consensus. The server can
/// then send only the changes, which are much shorter. The result is the whole new one, and is
/// not verified either.
///
/// It is `None` if the server says that it has no newer one. Nothing proves that, so it is worth
/// no more than if it had sent an old one. The error has [`BadDiff`](super::BadDiff) in it if the
/// changes do not fit.
pub async fn fetch_newer_consensus(circuit: &Arc<Circuit>, current: &Consensus) -> Result<Option<Vec<u8>>> {
    let held = Held::new(current, clock::now());
    let has_one = held.is_some();
    match fetch_within(LIMIT, circuit, CONSENSUS_PATH, held, MAX_CONSENSUS).await {
        Ok(document) if document.starts_with(diff::HEADER) => {
            diff::apply(current.signed(), &document, MAX_CONSENSUS).map(Some)
        }
        Ok(document) => Ok(Some(document)),
        Err(err) if has_one && err.find() == Some(&Status(304)) => Ok(None),
        Err(err) => Err(err),
    }
}

/// What a request says about the consensus that the client has.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Held {
    /// The server need not send one that became valid before.
    modified_since: Timestamp,
    /// It can send the changes from the one that has this hash.
    hash: Option<String>,
}

impl Held {
    /// Says what C Tor does (`dir_consensus_request_set_additional_headers`). That is nothing if
    /// the consensus is an empty one, which a client with bridges can have.
    fn new(consensus: &Consensus, now: Timestamp) -> Option<Held> {
        if consensus.signed().is_empty() {
            return None;
        }
        let interval = consensus.fresh_until.duration_since(consensus.valid_after);
        let delay = match SignedDuration::from_mins(3) {
            delay if interval > SignedDuration::ZERO => delay.min(interval / 2),
            delay => delay,
        };
        // Nobody keeps older ones to compare with.
        let hours = consensus.params.get("try-diff-for-consensus-newer-than").copied().unwrap_or(72);
        let max_age = SignedDuration::from_hours(hours.clamp(0, 8192));
        let is_new = now.duration_since(consensus.valid_after) <= max_age;
        Some(Held {
            modified_since: consensus.valid_after + delay,
            hash: is_new.then(|| HEXUPPER.encode(&Sha3_256::digest(consensus.signed()))),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};

    use super::super::testing::{key_certs, signed};
    use super::*;

    async fn read(mut raw: &[u8], max: usize) -> Result<Vec<u8>> {
        read_response(&mut raw, max).await
    }

    #[tokio::test]
    async fn responses() {
        for (raw, want) in [
            ("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello", "hello"),
            ("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello and more", "hello"),
            ("HTTP/1.0 200 OK\r\n\r\nhello", "hello"),
            ("HTTP/1.0 200 OK\r\n\r\n", ""),
            ("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", ""),
            ("HTTP/1.1 204 No Content\r\n\r\n", ""),
            ("HTTP/1.0 200\r\ncontent-LENGTH:5 \r\nx: y\r\n\r\nhello", "hello"),
            ("HTTP/1.0 200 OK\r\nContent-Length: 9\r\n\r\nda\r\n\r\n \n\0", "da\r\n\r\n \n\0"),
            ("HTTP/1.0 200 OK\r\nContent-Encoding: identity\r\n\r\n0123456789", "0123456789"),
        ] {
            assert_eq!(read(raw.as_bytes(), 10).await.expect(raw), want.as_bytes(), "{raw:?}");
        }
    }

    #[tokio::test]
    async fn wrong_responses() {
        for raw in [
            "",
            "NOT HTTP AT ALL\r\n\r\n",
            "HTTP/1.0 200 OK\r\n",
            "HTTP/1.0 200 OK\r\n\r",
            "HTTP/1.0 OK\r\n\r\nhello",
            "HTTP/1.0 200 OK\r\nContent-Length: x\r\n\r\nhello",
            "HTTP/1.0 200 OK\r\nContent-Length: -1\r\n\r\nhello",
            "HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nhello",
            "HTTP/1.0 200 OK\r\nContent-Length: 11\r\n\r\nhello hello",
            "HTTP/1.0 200 OK\r\n\r\nhello hello",
            "HTTP/1.0 200 OK\r\nContent-Encoding: x-zstd\r\n\r\nhello",
        ] {
            assert!(read(raw.as_bytes(), 10).await.is_err(), "{raw:?}");
        }
        for status in [100, 301, 304, 404, 503] {
            let raw = format!("HTTP/1.0 {status} Something\r\n\r\nhello");
            assert_eq!(read(raw.as_bytes(), 10).await.unwrap_err().find(), Some(&Status(status)));
        }
    }

    #[tokio::test]
    async fn headers_can_be_too_long() {
        for headers in ["a".repeat(1_000_000), "X-Filler: aaaaaaaaaaaaaaaa\r\n".repeat(40_000)] {
            let raw = format!("HTTP/1.0 200 OK\r\n{headers}\r\n\r\n");
            let mut rest = raw.as_bytes();
            assert!(read_response(&mut rest, 10).await.is_err());
            assert!(raw.len() - rest.len() <= 2 * MAX_HEADERS, "it has read {} bytes", raw.len() - rest.len());
        }
    }

    #[tokio::test]
    async fn compressed_responses() {
        let text = "compressed text ".repeat(1000).into_bytes();
        let mut deflate = ZlibEncoder::new(Vec::new(), Compression::default());
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        deflate.write_all(&text).unwrap();
        gzip.write_all(&text).unwrap();
        let (deflate, gzip) = (deflate.finish().unwrap(), gzip.finish().unwrap());
        let more = [&deflate[..], b"more"].concat();
        for (name, encoding, body, max, works) in [
            ("deflate", "deflate", &deflate[..], text.len(), true),
            ("gzip", "gzip", &gzip, text.len(), true),
            ("more behind it", "deflate", &more, text.len(), true),
            ("not compressed", "deflate", &text, text.len(), false),
            ("the other encoding", "gzip", &deflate, text.len(), false),
            ("cut off", "deflate", &deflate[..deflate.len() - 1], text.len(), false),
            ("cut off", "gzip", &gzip[..gzip.len() - 1], text.len(), false),
            ("empty", "deflate", b"", text.len(), false),
            ("too long", "deflate", &deflate, text.len() - 1, false),
            ("too long", "gzip", &gzip, text.len() - 1, false),
        ] {
            let headers = format!("HTTP/1.0 200 OK\r\nContent-Encoding: {encoding}\r\n\r\n");
            let response = read(&[headers.as_bytes(), body].concat(), max).await;
            assert_eq!(response.is_ok(), works, "{name} with {encoding}: {response:?}");
            assert!(response.is_err() || response.unwrap() == text, "{name}");
        }
    }

    /// The headers are in the order and the form in which C Tor sends them.
    #[test]
    fn requests() {
        for (addr, host) in [
            ("192.0.2.1:9001", "192.0.2.1:9001"),
            ("192.0.2.1:80", "192.0.2.1"),
            ("192.0.2.1:8080", "192.0.2.1:8080"),
            ("[2001:db8::80]:443", "[2001:db8::80]:443"),
            ("[2001:db8::80]:80", "[2001:db8::80]"),
        ] {
            assert_eq!(request("/test", addr, true, None), format!("GET /test HTTP/1.0\r\nHost: {host}\r\n\r\n"));
        }
        let modified_since = "2026-01-02T03:03:00Z".parse().unwrap();
        let held = Held { modified_since, hash: Some("0A1B".into()) };
        let old = Held { modified_since, hash: None };
        let since = "If-Modified-Since: Fri, 02 Jan 2026 03:03:00 GMT\r\n";
        let accept = "Accept-Encoding: deflate, gzip, identity\r\n";
        let diff = "X-Or-Diff-From-Consensus: 0A1B\r\n";
        for (held, anonymous, want) in [
            (Some(&held), false, [since, accept, diff].concat()),
            (Some(&held), true, [since, diff].concat()),
            (Some(&old), true, since.into()),
            (None, false, accept.into()),
            (None, true, String::new()),
        ] {
            let want = format!("GET /test HTTP/1.0\r\nHost: 192.0.2.1:9001\r\n{want}\r\n");
            assert_eq!(request("/test", "192.0.2.1:9001", anonymous, held), want);
        }
    }

    #[test]
    fn says_what_consensus_it_has() {
        let document = signed("network-status-version 3 microdesc\nvalid-after 2026-06-01 12:00:00\n", 5);
        let mut consensus = Consensus::verify(document, &key_certs()).unwrap();
        let hash = HEXUPPER.encode(&Sha3_256::digest(consensus.signed()));
        let valid_after = consensus.valid_after;
        let hours = SignedDuration::from_hours;
        for (name, param, interval, age, delay, has_hash) in [
            ("usual", None, hours(1), hours(2), 180, true),
            ("short interval", None, hours(1) / 60, hours(2), 30, true),
            ("no interval", None, hours(0), hours(2), 180, true),
            ("clock that is behind", None, hours(1), hours(-5), 180, true),
            ("72 hours old", None, hours(1), hours(72), 180, true),
            ("older", None, hours(1), hours(73), 180, false),
            ("older than the parameter", Some(2), hours(1), hours(3), 180, false),
            ("not older than the parameter", Some(100), hours(1), hours(80), 180, true),
            ("parameter too high", Some(1 << 40), hours(1), hours(8193), 180, false),
            ("parameter too low", Some(-5), hours(1), hours(0), 180, true),
        ] {
            consensus.params =
                param.map(|param| ("try-diff-for-consensus-newer-than".into(), param)).into_iter().collect();
            consensus.fresh_until = valid_after + interval;
            let modified_since = valid_after + SignedDuration::from_secs(delay);
            let want = Held { modified_since, hash: has_hash.then(|| hash.clone()) };
            assert_eq!(Held::new(&consensus, valid_after + age), Some(want), "{name}");
        }
        assert_eq!(Held::new(&Consensus::default(), valid_after), None);
    }
}
