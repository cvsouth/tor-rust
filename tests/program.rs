//! The program as it is installed.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Ends the program with the test.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tor-client"));
    command.env("HOME", home).env("USERPROFILE", home).stdin(Stdio::null());
    command
}

#[test]
fn tells_version() {
    let home = tempfile::tempdir().unwrap();
    let output = command(home.path()).arg("-version").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "Daphne Tor Client dev\n");
}

/// Asks a site for its first page through the proxy, and returns the first line of the answer.
fn first_line(proxy: &str, host: &str) -> String {
    let mut conn = TcpStream::connect(proxy).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
    conn.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    conn.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let request = [&[5, 1, 0, 3, host.len() as u8][..], host.as_bytes(), &[0, 80]].concat();
    conn.write_all(&request).unwrap();
    let mut answer = [0; 10];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer[..2], [5, 0], "{host}");
    write!(conn, "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").unwrap();
    let mut line = String::new();
    BufReader::new(conn).read_line(&mut line).unwrap();
    line
}

/// From the first start to pages of a web site and an onion service.
#[test]
#[ignore = "it uses the Tor network"]
fn reaches_sites() {
    let home = tempfile::tempdir().unwrap();
    let mut command = command(home.path());
    let mut program = Running(command.args(["-socks-addr", "127.0.0.1:0"]).stdout(Stdio::piped()).spawn().unwrap());
    let lines = BufReader::new(program.0.stdout.take().unwrap()).lines();
    let hint = lines
        .map(Result::unwrap)
        .find_map(|line| line.split_once("--socks5-hostname ").map(|(_, hint)| hint.to_owned()));
    let hint = hint.expect("the program has ended");
    let proxy = hint.split(' ').next().unwrap();
    for host in ["example.com", "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"] {
        let line = first_line(proxy, host);
        assert!(line.starts_with("HTTP/1.1 "), "{host}: {line:?}");
    }
}
