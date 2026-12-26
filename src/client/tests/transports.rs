//! Clients whose bridges are behind a pluggable transport. There is a real program for that, so these
//! tests take real time.

use std::env;
use std::io::{Read, stdin};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process;

use data_encoding::HEXLOWER;
use tempfile::{TempDir, tempdir};
use tokio::io::{self, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

use super::super::bridges::builder;
use super::super::options::Transports;
use super::bridges::{Bridges, Client, LISTED};
use super::*;
use crate::bridge;
use crate::pathselect::Guards;

/// This is no test, but where the program begins, if a client has started this process as one. The program
/// connects to the port on this computer that a bridge line has in the argument `port`, wherever the
/// bridge is said to be.
#[test]
fn program() {
    let Ok(transports) = env::var("TOR_PT_CLIENT_TRANSPORTS") else { return };
    println!(); // The test harness can have begun a line
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.spawn(offer(transports));
    let _ = stdin().read_to_end(&mut Vec::new()); // until the client ends
    process::exit(0);
}

async fn offer(transports: String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("VERSION 1");
    for transport in transports.split(',') {
        println!("CMETHOD {transport} socks5 {}", listener.local_addr().unwrap());
    }
    println!("CMETHODS DONE");
    loop {
        tokio::spawn(carry(listener.accept().await.unwrap().0));
    }
}

/// Has the bridge of a line get what the client sends, and the client get the answer.
async fn carry(mut client: TcpStream) -> io::Result<()> {
    async fn field(client: &mut TcpStream) -> io::Result<Vec<u8>> {
        let mut field = vec![0; client.read_u8().await?.into()];
        client.read_exact(&mut field).await?;
        Ok(field)
    }
    client.read_u8().await?; // The version, which comes before the methods and before the username
    field(&mut client).await?;
    client.write_all(&[5, 2]).await?;
    client.read_u8().await?;
    let args = String::from_utf8(field(&mut client).await?).unwrap();
    field(&mut client).await?;
    client.write_all(&[1, 0]).await?;
    let mut request = [0; 10];
    client.read_exact(&mut request).await?;

    // It tells the client which bridge it is, in all ways that it could, and also names an address that it got
    // from a name server.
    let bridge = Ipv4Addr::from(<[u8; 4]>::try_from(&request[4..8]).unwrap());
    println!("LOG SEVERITY=notice MESSAGE=\"bridge {bridge} with {args}\"");
    eprintln!("{args}");
    println!("LOG SEVERITY=warning MESSAGE=\"dial tcp 203.0.113.9:443: connect: connection refused\"");
    eprintln!("dial tcp [2001:db8::9]:443: connect: connection refused");

    let port: u16 = args.split(';').find_map(|arg| arg.strip_prefix("port=")).unwrap().parse().unwrap();
    let Ok(mut bridge) = TcpStream::connect(("127.0.0.1", port)).await else {
        return client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    copy_bidirectional(&mut client, &mut bridge).await.map(|_| ())
}

/// Makes the program in a new directory, and returns its path.
pub(super) fn make_program() -> (TempDir, PathBuf) {
    let (dir, script) = (tempdir().unwrap(), Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/transport.sh"));
    symlink(env::current_exe().unwrap(), dir.path().join("tests")).unwrap();
    symlink(script, dir.path().join("transport")).unwrap();
    let path = dir.path().join("transport");
    (dir, path)
}

/// Has bridges listen at ports of this computer, and returns their lines for the transport `fake`. The
/// addresses in these lead nowhere.
pub(super) async fn lines(network: &Arc<Network>) -> Vec<String> {
    let ports = network.listen().await;
    let line = |(i, port): (usize, &u16)| {
        let id = HEXLOWER.encode(&network.relays[network.listed + i].rsa_id);
        format!(
            "fake 192.0.2.{}:443 {id} cert=SecretOfTheBridge port={port} url=https://hidden{i}.example.org/path",
            71 + i
        )
    };
    ports.iter().enumerate().map(line).collect()
}

fn parse(lines: &[String]) -> Vec<bridge::Line> {
    lines.iter().map(|line| line.parse().unwrap()).collect()
}

/// Returns the address on this computer that a line leads to.
fn real_addr(line: &bridge::Line) -> SocketAddr {
    let port = line.args.iter().find_map(|arg| arg.strip_prefix("port=")).unwrap();
    ([127, 0, 0, 1], port.parse().unwrap()).into()
}

/// Returns a client that connects with the program.
fn client(bridges: &Bridges, dir: &Path, program: &Path, lines: &[bridge::Line]) -> Client {
    let transports = Transports::from([("fake".to_string(), program.to_path_buf())]);
    let builder = builder(Some(dir.to_path_buf()), lines, &transports, false).unwrap();
    Client { builder: Arc::new(builder), network: (*bridges).clone() }
}

/// Clients do not connect to the addresses in the lines themselves, nor to anything else.
#[tokio::test]
async fn through_the_program() {
    let (_program, program) = make_program();
    for dead in 0..3 {
        let (bridges, dir) = (Bridges::new(2), tempdir().unwrap());
        Guards::new(Some(dir.path().to_path_buf())).select(&bridges.consensus()).unwrap();
        let guards = std::fs::read(dir.path().join("guards.json")).unwrap();
        bridges.script(move |act| match act.entry() - LISTED.len() < dead {
            true => Reaction::Refuse,
            false => Reaction::Answer,
        });

        let client = client(&bridges, dir.path(), &program, &parse(&lines(&bridges).await));
        let started = client.start().await;
        if dead < 2 {
            started.unwrap();
            client.try_out().await.unwrap();
        } else {
            let err = started.unwrap_err().to_string();
            let expected = "none of the bridges works. If this computer is online and the program";
            assert!(err.contains(expected), "{err}");
        }
        let state = dir.path().join("pt_state").metadata().unwrap();
        assert!(state.is_dir() && state.mode() & 0o777 == 0o700, "{state:?}");
        assert_eq!(std::fs::read(dir.path().join("guards.json")).unwrap(), guards);
        client.builder.bridges.as_ref().unwrap().stop().await;
    }
}

/// The client does not connect to a bridge without the program, even if that works.
#[tokio::test]
async fn program_is_gone() {
    let ((_program, program), dir) = (make_program(), tempdir().unwrap());
    let bridges = Bridges::new(1);
    let mut lines = parse(&lines(&bridges).await);
    lines[0].addr = real_addr(&lines[0]);
    let client = client(&bridges, dir.path(), &program, &lines);
    client.builder.bridges.as_ref().unwrap().stop().await;
    let err = client.start().await.unwrap_err().to_string();
    assert!(err.contains("none of the bridges works"), "{err}");
    assert_eq!(bridges.connections(), 0);

    // The address is right.
    TcpStream::connect(lines[0].addr).await.unwrap();
    while bridges.connections() == 0 {
        tokio::task::yield_now().await;
    }
}

/// One bridge has a transport, and the other one has none.
#[tokio::test]
async fn one_without_transport() {
    let (_program, program) = make_program();
    for dead in 0..2 {
        let (bridges, dir) = (Bridges::new(2), tempdir().unwrap());
        bridges.script(move |act| match act.entry() - LISTED.len() == dead {
            true => Reaction::Refuse,
            false => Reaction::Answer,
        });
        let mut lines = parse(&lines(&bridges).await);
        let (addr, rsa_id) = (real_addr(&lines[0]), lines[0].rsa_id);
        lines[0] = bridge::Line { transport: None, addr, rsa_id, args: Vec::new() };
        let client = client(&bridges, dir.path(), &program, &lines);
        client.start_and_try_out().await.unwrap_or_else(|err| panic!("bridge {dead} is dead: {err}"));
        client.builder.bridges.as_ref().unwrap().stop().await;
    }
}
