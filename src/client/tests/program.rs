//! The program itself, which runs in another process. That is this test binary, with [`program`] as
//! the only test.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use std::{env, fs, process};

use data_encoding::HEXLOWER;
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;

use super::super::testing::{Act, Network, Reaction, What};
use super::bridges::LISTED;
#[cfg(unix)]
use super::transports;
use crate::directory::Consensus;
use crate::internal::{clock, outgoing};

/// The variable with the arguments for the program, one in each line.
const ARGS: &str = "TOR_CLIENT_TEST_ARGS";

/// This is no test, but where the program begins in the other process.
#[test]
fn program() {
    let Ok(args) = env::var(ARGS) else { return };
    println!(); // The test harness can have begun a line
    // Until the program has bridges. After that, it replaces this.
    let _replaced = outgoing::replace(Arc::new(|_, _| panic!("a connection to something else than a bridge")));
    // What tests replace belongs to a thread.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    process::exit(super::super::start(args.lines().map(OsString::from), runtime).into());
}

/// Returns a command that runs the program with these arguments and this home directory.
fn command(args: &[&str], home: &Path) -> Command {
    let mut command = Command::new(env::current_exe().unwrap());
    command.args([concat!(module_path!(), "::program").split_once("::").unwrap().1, "--exact", "--nocapture"]);
    command.env(ARGS, args.join("\n")).env("HOME", home).env("USERPROFILE", home);
    command.stdin(Stdio::null()).kill_on_drop(true);
    command
}

/// Runs the program to its end.
async fn output(command: &mut Command) -> Output {
    timeout(Duration::from_secs(20), command.output()).await.expect("the program goes on").unwrap()
}

/// The program while it runs.
struct Running {
    /// It ends when this is dropped.
    #[cfg_attr(not(unix), expect(dead_code))]
    process: Child,
    lines: Lines<BufReader<ChildStdout>>,
    /// All that it has written so far.
    output: String,
}

impl Running {
    fn start(command: &mut Command) -> Running {
        let mut process = command.stdout(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(process.stdout.take().unwrap()).lines();
        Running { process, lines, output: String::new() }
    }

    /// Reads up to a line with this text, and returns what follows that.
    async fn read_to(&mut self, text: &str) -> String {
        let read = async {
            while let Some(line) = self.lines.next_line().await.unwrap() {
                self.output.extend([&line, "\n"]);
                if let Some((_, rest)) = line.split_once(text) {
                    return rest.to_string();
                }
            }
            panic!("the program has ended:\n{}", self.output);
        };
        let result = timeout(Duration::from_secs(20), read).await;
        result.unwrap_or_else(|_| panic!("{text:?} is missing:\n{}", self.output))
    }

    /// Ends the program as the user does with Ctrl-C.
    #[cfg(unix)]
    async fn interrupt(&mut self) -> process::ExitStatus {
        let process = rustix::process::Pid::from_raw(self.process.id().unwrap() as i32).unwrap();
        rustix::process::kill_process(process, rustix::process::Signal::INT).unwrap();
        self.read_to("Shutting down...").await;
        timeout(Duration::from_secs(20), self.process.wait()).await.expect("the program goes on").unwrap()
    }
}

/// Asks the proxy at an address to connect to port 80 of a host. The answer is still to be read.
async fn connect(proxy: &str, host: &str) -> TcpStream {
    let mut conn = TcpStream::connect(proxy).await.unwrap();
    conn.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    conn.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let request = [&[5, 1, 0, 3, host.len() as u8][..], host.as_bytes(), &[0, 80]].concat();
    conn.write_all(&request).await.unwrap();
    conn
}

/// Sends data to a site through the proxy, and checks that it comes back.
async fn echo_through(proxy: &str) {
    let echo = async {
        let mut conn = connect(proxy, "example.com").await;
        let mut answer = [0; 10];
        conn.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        conn.write_all(b"hello").await.unwrap();
        let mut received = [0; 5];
        conn.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hello");
    };
    timeout(Duration::from_secs(20), echo).await.expect("no answer through the proxy");
}

/// The program with some bridges.
struct WithBridges {
    home: TempDir,
    program: Running,
}

impl WithBridges {
    /// `args` are further ones for the program, and `change` can change the rest of the command.
    fn start(lines: &[String], args: &[&str], change: impl FnOnce(&mut Command, &Path)) -> WithBridges {
        let home = tempdir().unwrap();
        let (file, log) = (home.path().join("bridges"), home.path().join("log"));
        fs::write(&file, lines.join("\n")).unwrap();
        let (file, log) = (file.to_str().unwrap(), log.to_str().unwrap());
        let mut all = vec!["-socks-addr", "127.0.0.1:0", "-bridge-file", file, "-debug-log", log];
        all.extend(args);
        let mut command = command(&all, home.path());
        change(&mut command, home.path());
        WithBridges { program: Running::start(&mut command), home }
    }

    /// Returns all that the program has written so far, and checks that it does not name the bridges, or connect to
    /// something else.
    fn written(&self, secrets: &[&str]) -> [String; 2] {
        let log = fs::read_to_string(self.home.path().join("log")).unwrap();
        for text in [&self.program.output, &log] {
            for secret in secrets {
                assert!(!text.to_lowercase().contains(&secret.to_lowercase()), "{secret} in:\n{text}");
            }
            assert!(!text.contains("something else than a bridge"), "{text}");
        }
        [self.program.output.clone(), log]
    }
}

/// Returns a network with bridges, whose relays have a consensus of that age.
fn network(bridges: usize, consensus: impl FnOnce(&mut Consensus)) -> Arc<Network> {
    let network = Network::with_bridges(&LISTED, bridges);
    let mut first = network.consensus_from(clock::now() - Duration::from_secs(30 * 60));
    consensus(&mut first);
    network.publish(&first);
    Arc::new(network)
}

/// Has bridges listen on this computer, and returns lines for them, which need no transport.
async fn plain_lines(network: &Arc<Network>) -> Vec<String> {
    let ports = network.listen().await;
    let ids = network.relays[network.listed..].iter().map(|relay| HEXLOWER.encode(&relay.rsa_id));
    ports.iter().zip(ids).map(|(port, id)| format!("127.0.0.1:{port} {id}")).collect()
}

#[tokio::test]
async fn tells_version() {
    let home = tempdir().unwrap();
    let ended = output(&mut command(&["-version"], home.path())).await;
    let printed = String::from_utf8(ended.stdout).unwrap();
    assert!(ended.status.success() && printed.ends_with("Daphne Tor Client dev\n"), "{printed}");
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
}

#[tokio::test]
async fn does_not_start() {
    let (tcp, udp) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (tcp, udp) = (&*tcp.local_addr().unwrap().to_string(), &*udp.local_addr().unwrap().to_string());
    let home = tempdir().unwrap();
    let missing = home.path().join("missing");
    let missing = missing.to_str().unwrap();
    let transport = &*format!("x={}", env::current_exe().unwrap().display());
    for (args, status, expected) in [
        (&["-version", "debug-log"][..], 2, "unexpected argument: debug-log"),
        (&["-socks-addr", tcp], 1, &*format!("cannot accept SOCKS5 connections: {tcp}: ")),
        (&["-socks-addr", "0.0.0.0:0"], 1, "cannot accept SOCKS5 connections: 0.0.0.0:0 is not"),
        (&["-socks-addr", "127.0.0.1:0", "-dns-addr", udp], 1, &format!("cannot answer DNS questions: {udp}: ")),
        (&["-socks-addr", "127.0.0.1:0", "-dns-addr", "0.0.0.0:0"], 1, "cannot answer DNS questions: 0.0.0.0:0 is not"),
        (
            &["-socks-addr", "127.0.0.1:0", "-onion-auth-dir", missing],
            1,
            "cannot use the directory given with -onion-auth-dir: ",
        ),
        (&["-onion-auth-dir", missing, "-onion-auth-key", "example.com"], 1, "that is not the address of one"),
        (&["-socks-addr", "127.0.0.1:0", "-transport", transport], 2, "-transport is of no use without bridges"),
    ] {
        let ended = output(&mut command(args, home.path())).await;
        let (printed, reason) = (String::from_utf8(ended.stdout).unwrap(), String::from_utf8(ended.stderr).unwrap());
        assert!(
            ended.status.code() == Some(status) && reason.contains(expected),
            "{args:?}: {} {reason}",
            ended.status
        );
        assert!(!printed.contains("Ready") && !printed.contains("Starting"), "{args:?}: {printed}");
    }

    // Another client can have started it for a transport.
    let ended = output(command(&["-version"], home.path()).env("TOR_PT_MANAGED_TRANSPORT_VER", "1")).await;
    let printed = String::from_utf8(ended.stdout).unwrap();
    assert!(ended.status.code() == Some(2) && printed.contains("\nENV-ERROR this is a Tor client"), "{printed}");
}

#[cfg(unix)]
#[tokio::test]
async fn waits_until_interrupted() {
    // Nobody listens at these ports, but they are taken. Otherwise the proxy could get one of them, and its
    // address would be hidden as that of a bridge.
    let closed = [0xab, 0xcd].map(|number: u8| (tokio::net::TcpSocket::new_v4().unwrap(), number));
    let mut lines = Vec::new();
    for (socket, number) in &closed {
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        lines.push(format!("{} {}", socket.local_addr().unwrap(), HEXLOWER.encode(&[*number; 20])));
    }
    let mut client = WithBridges::start(&lines, &["-dns-addr", "127.0.0.1:0"], |_, _| {});
    let proxy = client.program.read_to("Starting SOCKS5 proxy on ").await;
    let dns = client.program.read_to("\"DNS server listening\" addr=").await;
    client.program.read_to("Not ready: none of the bridges works").await;
    client.program.read_to("Press Ctrl-C to quit").await;
    // Some names are not for Tor.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let question = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07printer\x05local\0\0\x01\0\x01";
    socket.send_to(question, &dns).await.unwrap();
    let mut answer = [0; 512];
    timeout(Duration::from_secs(20), socket.recv(&mut answer)).await.expect("no answer to a DNS question").unwrap();
    assert_eq!(answer[..4], [0x12, 0x34, 0x81, 0x83], "not an answer that there is no such name");
    // Requests wait too.
    let services = ["example.com", "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"];
    let mut waiting = Vec::new();
    for host in services {
        waiting.push(connect(proxy.trim_end_matches('.'), host).await);
    }
    for (conn, host) in waiting.iter_mut().zip(services) {
        let answer = timeout(Duration::from_millis(200), conn.read_u8()).await;
        assert!(answer.is_err(), "{host}: {answer:?}");
    }
    let status = client.program.interrupt().await;
    assert!(status.success(), "{status}");
    client.written(&lines.iter().flat_map(|line| line.split(' ')).collect::<Vec<_>>());
}

/// From the first start on until there is a new consensus. The first bridge that it tries does not work.
#[tokio::test]
async fn goes_on_with_new_consensus() {
    let second = Duration::from_secs(1);
    let network = network(2, |consensus| {
        consensus.valid_after = clock::now() - 4 * second;
        consensus.fresh_until = consensus.valid_after + 2 * second;
        consensus.valid_until = consensus.valid_after + 6 * second;
    });
    let first = Arc::new(OnceLock::new());
    let known = first.clone();
    network.script(move |act| match *known.get_or_init(|| act.entry()) == act.entry() {
        true => Reaction::Refuse,
        false => Reaction::Answer,
    });
    let lines = plain_lines(&network).await;
    let mut client = WithBridges::start(&lines, &[], |_, _| {});
    let hint = client.program.read_to("--socks5-hostname ").await;
    let proxy = hint.split(' ').next().unwrap();
    echo_through(proxy).await;
    network.publish(&network.consensus_from(clock::now()));
    client.program.read_to("consensus refreshed").await;
    echo_through(proxy).await;
    let works = |act: &Act| Some(act.entry()) != first.get().copied() && matches!(act.what, What::Connect(_));
    assert_eq!(network.count(works), 1, "connections to the bridge that works");
    client.written(&lines.iter().flat_map(|line| line.split(' ')).collect::<Vec<_>>());
}

/// The program for a transport writes all that it knows about its bridge.
#[cfg(unix)]
#[tokio::test]
async fn hides_what_transport_says() {
    let ((_dir, transport), network) = (transports::make_program(), network(1, |_| {}));
    let lines = transports::lines(&network).await;
    let transport = format!("fake={}", transport.display());
    let mut client = WithBridges::start(&lines, &["-transport", &transport], |_, _| {});
    client.program.read_to("--socks5-hostname ").await;
    client.program.interrupt().await;
    let id = lines[0].split(' ').nth(2).unwrap();
    for text in client.written(&["192.0.2.71", "203.0.113.9", "2001:db8::9", "SecretOfTheBridge", "hidden0", id]) {
        assert!(text.contains("bridge [bridge 1] with cert=[bridge 1]"), "{text}");
    }
}

/// Without a home directory, there is another one for the files of the transport while the program runs.
#[cfg(unix)]
#[tokio::test]
async fn removes_temporary_directory() {
    let ((_dir, transport), network) = (transports::make_program(), network(1, |_| {}));
    let (transport, temp) = (format!("fake={}", transport.display()), tempdir().unwrap());
    let lines = transports::lines(&network).await;
    let mut client = WithBridges::start(&lines, &["-transport", &transport], |command, home| {
        // Without HOME it would find the real one, but nothing can be created in a file.
        command.env("HOME", home.join("bridges")).env("TMPDIR", temp.path());
    });
    client.program.read_to("cannot remember the entry guards").await;
    client.program.read_to("--socks5-hostname ").await;
    let names = || fs::read_dir(&temp).unwrap().map(|entry| entry.unwrap().file_name()).collect::<Vec<_>>();
    assert!(matches!(&names()[..], [name] if name.to_str().unwrap().starts_with("tor-client-")), "{:?}", names());
    assert!(client.program.interrupt().await.success());
    assert!(names().is_empty(), "{:?}", names());
}
