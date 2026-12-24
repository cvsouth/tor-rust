//! What a program writes: the "managed proxy" protocol on its standard output, and anything on
//! its standard error.

use std::collections::HashMap;
use std::mem;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tracing::{debug, info, warn};

use super::{State, Supervisor, WrongProgram};
use crate::error::{Error, Result, bail};

/// How much of a line is kept.
const MAX_LINE: usize = 64 * 1024;

/// What the program has to say next.
enum Handshake {
    /// Which version of the protocol it speaks.
    Version,
    /// Where it takes connections for its transports. It has said so for these.
    Methods(HashMap<String, SocketAddr>),
    /// Nothing any more.
    Done,
}

impl Supervisor {
    /// Follows what the program writes to its standard output, until that is closed. After an
    /// error, the program is of no use.
    pub(super) async fn follow(self: Arc<Self>, output: impl AsyncRead + Unpin) -> Result<()> {
        let mut handshake = Handshake::Version;
        read_lines(output, |line| self.handle(&mut handshake, line)).await
    }

    /// Logs what the program writes to its standard error, until that is closed.
    pub(super) async fn log_lines(self: Arc<Self>, output: impl AsyncRead + Unpin) -> Result<()> {
        read_lines(output, |line| {
            self.log_line(line);
            Ok(())
        })
        .await
    }

    fn handle(&self, handshake: &mut Handshake, line: &str) -> Result<()> {
        let (keyword, args) = line.split_once(' ').unwrap_or((line, ""));
        match (keyword, &mut *handshake) {
            ("VERSION", Handshake::Version) => {
                if args != "1" {
                    bail!("it does not speak version 1 of the protocol");
                }
                self.speaks.store(true, Ordering::Relaxed);
                *handshake = Handshake::Methods(HashMap::new());
            }
            ("CMETHOD", Handshake::Methods(methods)) => {
                let (transport, addr) = parse_method(args).map_err(|text| Error::msg(self.clean(&text)))?;
                methods.insert(transport, addr);
            }
            ("CMETHOD-ERROR", Handshake::Methods(_)) => {
                let err = self.clean(args);
                warn!(program = self.name, err, "pluggable transport program cannot offer a transport");
            }
            // C Tor does not look at what follows DONE.
            ("CMETHODS", Handshake::Methods(methods)) if args.starts_with("DONE") => {
                self.state.send_replace(State::Ready(mem::take(methods)));
                *handshake = Handshake::Done;
            }
            ("VERSION" | "CMETHOD" | "CMETHOD-ERROR" | "CMETHODS", _) => {
                bail!("it wrote a line that does not belong there: {}", self.clean(line));
            }
            ("VERSION-ERROR" | "ENV-ERROR" | "PROXY-ERROR", _) => bail!("it reports {}", self.clean(line)),
            ("LOG", _) => self.log(args),
            (_, handshake) => {
                self.log_line(line); // STATUS, or something newer
                if matches!(handshake, Handshake::Version) && line.contains("[notice] Tor ") {
                    let tor = Error::msg("it is Tor itself, which would connect without the bridges");
                    return Err(tor.marked(WrongProgram));
                }
            }
        }
        Ok(())
    }

    /// Logs what follows LOG: `SEVERITY=notice MESSAGE="text"`.
    fn log(&self, args: &str) {
        let text = self.clean(value(args, "MESSAGE").as_deref().unwrap_or(args));
        let program = &self.name;
        match value(args, "SEVERITY").as_deref() {
            Some("error" | "warning") => warn!(program, "pluggable transport program: {text}"),
            Some("notice") => info!(program, "pluggable transport program: {text}"),
            _ => debug!(program, "pluggable transport program: {text}"),
        }
    }

    fn log_line(&self, line: &str) {
        debug!(program = self.name, text = self.clean(line), "pluggable transport program wrote a line");
    }

    /// Makes a text from the program fit for a log and for errors: without what has to be hidden,
    /// and on one line, so that it cannot pass for something that the client logs.
    fn clean(&self, text: &str) -> String {
        (self.hide)(text).replace(char::is_control, " ")
    }
}

/// Reads what follows CMETHOD: where the program takes connections for a transport. The error
/// has parts of it.
fn parse_method(args: &str) -> Result<(String, SocketAddr), String> {
    let mut args = args.split_whitespace();
    let (Some(transport), Some(protocol), Some(addr)) = (args.next(), args.next(), args.next()) else {
        return Err("it wrote an incomplete CMETHOD line".into());
    };
    if protocol != "socks5" {
        return Err(format!("it wants {protocol} for {transport}, which is not supported"));
    }
    match addr.parse::<SocketAddr>() {
        Ok(addr) if addr.ip().to_canonical().is_loopback() && addr.port() != 0 => Ok((transport.into(), addr)),
        // The client promises to connect to nothing but bridges.
        _ => Err(format!("the address for {transport} is not on this computer")),
    }
}

/// Finds the value of a key in items of the form `key=value` or `key="quoted value"`, with spaces
/// between them.
fn value(mut items: &str, key: &str) -> Option<String> {
    loop {
        let (name, rest) = items.trim_start().split_once('=')?;
        let (value, rest) = match rest.strip_prefix('"') {
            Some(quoted) => unquote(quoted)?,
            None => {
                let (value, rest) = rest.split_once(' ').unwrap_or((rest, ""));
                (value.to_owned(), rest)
            }
        };
        if name == key {
            return Some(value);
        }
        items = rest;
    }
}

/// Reads a string as C writes it, without the first quote, and returns it with what follows the
/// last one. Line breaks and tabs become spaces.
fn unquote(text: &str) -> Option<(String, &str)> {
    let mut value = Vec::new();
    let mut rest = text;
    loop {
        let (plain, special) = rest.split_at(rest.find(['"', '\\'])?);
        value.extend_from_slice(plain.as_bytes());
        if let Some(rest) = special.strip_prefix('"') {
            return Some((String::from_utf8_lossy(&value).into_owned(), rest));
        }
        let escaped = &special[1..];
        // Any byte can be written as up to three octal digits.
        let digits = escaped.bytes().take(3).take_while(|digit| matches!(digit, b'0'..=b'7')).count();
        let len = if digits > 0 { digits } else { escaped.chars().next()?.len_utf8() };
        let (escaped, after) = escaped.split_at(len);
        match escaped {
            "n" | "r" | "t" => value.push(b' '),
            _ if digits > 0 => value.push(u8::from_str_radix(escaped, 8).ok()?),
            _ => value.extend_from_slice(escaped.as_bytes()),
        }
        rest = after;
    }
}

/// Calls `handle` for each line of the input, until that is closed or there is an error. What
/// comes last without a line break is left out, because it may be incomplete.
async fn read_lines(input: impl AsyncRead + Unpin, mut handle: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    loop {
        let read = input.fill_buf().await?;
        if read.is_empty() {
            return Ok(());
        }
        let end = read.iter().position(|&byte| byte == b'\n');
        let part = &read[..end.unwrap_or(read.len())];
        line.extend_from_slice(&part[..part.len().min(MAX_LINE - line.len())]);
        let used = part.len() + usize::from(end.is_some());
        input.consume(used);
        if end.is_some() {
            handle(String::from_utf8_lossy(&line).trim_end_matches('\r'))?;
            line.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom;
    use rand::{RngExt, SeedableRng};

    use super::super::Program;
    use super::super::testing::{Log, hide};
    use super::*;

    /// Handles what a program writes. Returns the result, and for which transports it is ready.
    async fn follow(output: &str) -> (Result<()>, Option<Vec<String>>) {
        let (program, supervisor) = Program::new("fake".into(), hide);
        let result = Arc::new(supervisor).follow(output.as_bytes()).await;
        let methods = match &*program.state.borrow() {
            State::Ready(methods) => {
                let mut methods: Vec<_> = methods.iter().map(|(name, addr)| format!("{name} {addr}")).collect();
                methods.sort();
                Some(methods)
            }
            _ => None,
        };
        (result, methods)
    }

    #[tokio::test]
    async fn follows_a_program_that_works() {
        let (log, _guard) = Log::collect();
        let handshake = r#"
running 1 test
VERSION 1
STATUS TYPE=version VERSION="secret"
SOMETHING-NEW x
[notice] Tor is what this program works with
LOG SEVERITY=error MESSAGE="refused by \"secret\"\nDec 24 [notice] \303\244\\"
LOG SEVERITY=warning MESSAGE=unquoted
LOG MESSAGE="other order; X=\"1\"" X="MESSAGE=\"" SEVERITY=notice
LOG SEVERITY=info MESSAGE="secret detail"
LOG SEVERITY=error MESSAGE="secret end
LOG SEVERITY=error MESSAGE="\777"
LOG secret
CMETHOD fake socks5 127.0.0.1:1234
CMETHOD-ERROR other it is broken, secret
CMETHOD six socks5 [::1]:80 ARGS=x
CMETHOD mapped socks5 [::ffff:127.0.0.2]:80
"#;
        let (result, methods) = follow(handshake).await;
        result.unwrap();
        assert_eq!(methods, None, "it was ready before DONE");
        let want = r#"
DEBUG pluggable transport program wrote a line program="fake" text=""
DEBUG pluggable transport program wrote a line program="fake" text="running 1 test"
DEBUG pluggable transport program wrote a line program="fake" text="STATUS TYPE=version VERSION=\"[hidden]\""
DEBUG pluggable transport program wrote a line program="fake" text="SOMETHING-NEW x"
DEBUG pluggable transport program wrote a line program="fake" text="[notice] Tor is what this program works with"
WARN pluggable transport program: refused by "[hidden]" Dec 24 [notice] ä\ program="fake"
WARN pluggable transport program: unquoted program="fake"
INFO pluggable transport program: other order; X="1" program="fake"
DEBUG pluggable transport program: [hidden] detail program="fake"
WARN pluggable transport program: SEVERITY=error MESSAGE="[hidden] end program="fake"
WARN pluggable transport program: SEVERITY=error MESSAGE="\777" program="fake"
DEBUG pluggable transport program: [hidden] program="fake"
WARN pluggable transport program cannot offer a transport program="fake" err="other it is broken, [hidden]"
"#;
        assert_eq!(log.text(), want.trim_start());

        let (result, methods) = follow(&format!("{handshake}CMETHODS DONE x\nLOG SEVERITY=debug MESSAGE=x\n")).await;
        result.unwrap();
        let want = ["fake 127.0.0.1:1234", "mapped [::ffff:127.0.0.2]:80", "six [::1]:80"];
        assert_eq!(methods.unwrap(), want);
    }

    /// After such output, the program is of no use.
    #[tokio::test]
    async fn refuses_programs_that_break_the_protocol() {
        let foreign = "the address for fake is not on this computer";
        let order = "it wrote a line that does not belong there: ";
        for (output, want) in [
            ("VERSION 2", "it does not speak version 1 of the protocol"),
            ("VERSION", "it does not speak version 1 of the protocol"),
            ("VERSION-ERROR no-version", "it reports VERSION-ERROR no-version"),
            ("ENV-ERROR no state directory, secret", "it reports ENV-ERROR no state directory, [hidden]"),
            ("VERSION 1\nPROXY-ERROR secret", "it reports PROXY-ERROR [hidden]"),
            ("VERSION 1\nCMETHOD fake socks5", "it wrote an incomplete CMETHOD line"),
            ("VERSION 1\nCMETHOD fake secret 127.0.0.1:1", "it wants [hidden] for fake, which is not supported"),
            // The client promises to connect to nothing but bridges.
            ("VERSION 1\nCMETHOD fake socks5 192.0.2.1:9001", foreign),
            ("VERSION 1\nCMETHOD fake socks5 [2001:db8::1]:9001", foreign),
            ("VERSION 1\nCMETHOD fake socks5 0.0.0.0:9001", foreign),
            ("VERSION 1\nCMETHOD fake socks5 localhost:9001", foreign),
            ("VERSION 1\nCMETHOD fake socks5 127.0.0.1", foreign),
            ("VERSION 1\nCMETHOD fake socks5 127.0.0.1:0", foreign),
            ("CMETHOD fake socks5 127.0.0.1:1", &format!("{order}CMETHOD fake socks5 127.0.0.1:1")),
            ("CMETHOD-ERROR fake secret", &format!("{order}CMETHOD-ERROR fake [hidden]")),
            ("CMETHODS DONE", &format!("{order}CMETHODS DONE")),
            ("VERSION 1\nCMETHODS", &format!("{order}CMETHODS")),
            ("VERSION 1\nVERSION 1", &format!("{order}VERSION 1")),
            (
                "Dec 24 04:26:54.700 [notice] Tor 0.4.9.18 running on Linux with Libevent 2.1.12-stable.",
                "it is not a program for pluggable transports: \
                 it is Tor itself, which would connect without the bridges",
            ),
        ] {
            let (result, methods) = follow(&format!("{output}\nCMETHODS DONE\n")).await;
            let err = result.expect_err(output);
            assert_eq!(err.to_string(), want, "{output}");
            assert_eq!(err.is::<WrongProgram>(), want.contains("Tor itself"), "{output}");
            assert_eq!(methods, None, "{output}");
        }

        for line in ["VERSION 1", "CMETHOD late socks5 127.0.0.1:2", "CMETHOD-ERROR late x", "CMETHODS DONE"] {
            let output = format!("VERSION 1\nCMETHOD fake socks5 127.0.0.1:1\nCMETHODS DONE\n{line}\n");
            let (result, methods) = follow(&output).await;
            assert_eq!(result.unwrap_err().to_string(), format!("{order}{line}"));
            assert_eq!(methods.unwrap(), ["fake 127.0.0.1:1"]);
        }
    }

    /// Whatever a program writes, the client does not panic and connects only to this computer.
    #[tokio::test]
    async fn survives_random_output() {
        const PARTS: [&str; 22] = [
            "VERSION",
            "CMETHOD",
            "CMETHODS",
            "DONE",
            "LOG",
            "MESSAGE",
            "fake",
            "socks5",
            " ",
            " ",
            " ",
            " ",
            "=",
            "\"",
            "\\",
            "\\30",
            "ä",
            "\r",
            "1",
            "127.0.0.1:1",
            "192.0.2.1:1",
            "[::1]:1",
        ];
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..3000 {
            let mut output = String::from("VERSION 1\n");
            for _ in 0..rng.random_range(1..4) {
                output += ["", "CMETHOD fake socks5 ", "LOG MESSAGE=\""].choose(&mut rng).unwrap();
                for _ in 0..rng.random_range(0..8) {
                    output += PARTS.choose(&mut rng).unwrap();
                }
                output.push('\n');
            }
            let (_, methods) = follow(&format!("{output}CMETHODS DONE\n")).await;
            assert!(methods.into_iter().flatten().all(|method| !method.contains(" 192.0.2.1")), "{output:?}");
        }
    }

    #[tokio::test]
    async fn reads_lines_of_any_length() {
        let long = "x".repeat(65536);
        let output = format!("one\ntwo\r\n\n\u{fffd}\n{long}\n{long}y\n{long}{long}{long}\nlast\nincomplete");
        let mut lines = Vec::new();
        let read = read_lines(output.as_bytes(), |line| {
            lines.push(line.to_owned());
            Ok(())
        });
        read.await.unwrap();
        assert!(lines == ["one", "two", "", "\u{fffd}", &long, &long, &long, "last"]);
    }
}
