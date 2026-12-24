//! A transport program for tests, and what is logged about one. The test binary runs itself as
//! the program, so that no other file is needed.

use std::fmt::{Debug, Write as _};
use std::io::{Read, stdin};
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;
use std::{env, process, thread};

use tokio::io::{AsyncReadExt, AsyncWriteExt, copy, sink};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tracing::field::Field;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Dispatch, Event, Metadata, Subscriber};

use super::Program;

/// How long a test waits for something that should happen at once.
pub(super) const LIMIT: Duration = Duration::from_secs(30);

/// The variable that says how [`program`] behaves.
const MODE: &str = "TOR_RUST_TEST_TRANSPORT";

/// Returns a command that starts this test binary as a program with the transports `fake` and
/// `other`.
pub(super) fn command(mode: &str) -> Command {
    let path = env::current_exe().unwrap();
    let mut command = super::process::command(&path, &["fake", "other"], Path::new("state dir")).unwrap();
    command.args(["pt::testing::program", "--exact", "--nocapture"]).env(MODE, mode);
    command
}

/// Hides what the test program calls a secret.
pub(super) fn hide(text: &str) -> String {
    text.replace("secret", "[hidden]")
}

/// This is no test, but where the process of [`command`] begins.
#[test]
fn program() {
    if let Ok(mode) = env::var(MODE) {
        println!(); // The test harness can have begun a line
        let (mode, arg) = mode.split_once('@').unwrap_or((&mode, ""));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        process::exit(runtime.block_on(act(mode, arg)));
    }
}

/// Does what the mode says, and returns the exit status.
async fn act(mode: &str, arg: &str) -> i32 {
    // Whatever goes wrong with a test, this process does not stay for long.
    thread::spawn(|| {
        thread::sleep(2 * LIMIT);
        process::exit(9);
    });
    let sigterm = matches!(mode, "waits for SIGTERM" | "ignores everything" | "is Tor" | "child").then(catch_sigterm);
    match mode {
        "client" => {
            // Its standard output has what a client would log.
            let (_program, supervisor) = Program::new("fake".into(), |text| {
                println!("{text}");
                text.into()
            });
            supervisor.start(command(arg)).unwrap();
            sleep(3 * LIMIT).await;
        }
        "child" => {
            let mut test = TcpStream::connect(arg).await.unwrap();
            let _ = test.read_u8().await; // until the test has ended
            return 0;
        }
        _ if !arg.is_empty() => drop(command_for_child(arg).spawn().unwrap()),
        _ => {}
    }
    eprintln!("standard error with a secret");
    match mode {
        "ends at once" => return 3,
        "is Tor" => println!("Dec 24 04:26:54.700 [notice] Tor 0.4.9.18 running on Linux with Libevent 2.1.12-stable."),
        "says nothing" => {}
        _ => offer_transports(mode == "dies").await,
    }
    match (mode, sigterm) {
        ("waits for SIGTERM", Some(sigterm)) => sigterm.await,
        (_, Some(_)) => sleep(3 * LIMIT).await,
        _ => drop(stdin().read_to_end(&mut Vec::new())), // until the client closes it
    }
    println!(r#"LOG SEVERITY=notice MESSAGE="goodbye""#);
    0
}

/// Has this process not end when it gets SIGTERM. The result waits for that.
#[cfg(unix)]
fn catch_sigterm() -> impl Future<Output = ()> {
    let mut sigterm = signal(SignalKind::terminate()).unwrap();
    async move {
        sigterm.recv().await;
    }
}

#[cfg(not(unix))]
fn catch_sigterm() -> impl Future<Output = ()> {
    std::future::pending()
}

/// Returns a command for a process that has the standard error of its parent until the test closes
/// a connection. What the test harness writes must not get between the lines of the parent.
fn command_for_child(test: &str) -> process::Command {
    let mut command = process::Command::new(env::current_exe().unwrap());
    command.args(["pt::testing::program", "--exact", "--nocapture"]).env(MODE, format!("child@{test}"));
    command.stdout(process::Stdio::null());
    command
}

/// Speaks the protocol. The bridges of the transport `fake` send everything back.
async fn offer_transports(dies: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut environment: Vec<_> = env::vars()
        .filter(|(name, _)| name.to_uppercase().starts_with("TOR_PT_"))
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    environment.sort();
    println!("VERSION 1");
    println!("LOG SEVERITY=notice MESSAGE=\"environment: {}\"", environment.join(" "));
    println!("LOG SEVERITY=debug MESSAGE=\"address: {addr}\"");
    println!("CMETHOD fake socks5 {addr}");
    println!("CMETHOD-ERROR other it is broken");
    println!("CMETHODS DONE");
    tokio::spawn(async move {
        loop {
            let (conn, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut conn = serve_socks(conn).await;
                if dies {
                    process::exit(1);
                }
                let (mut from, mut to) = conn.split();
                let _ = copy(&mut from, &mut to).await;
            });
        }
    });
}

/// Plays a SOCKS5 proxy that takes no arguments and connects to every bridge.
pub(super) async fn serve_socks(mut conn: TcpStream) -> TcpStream {
    let mut request = [0; 10];
    conn.read_exact(&mut request[..3]).await.unwrap();
    conn.write_all(&[5, 0]).await.unwrap();
    conn.read_exact(&mut request).await.unwrap();
    conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    conn
}

/// Waits for a connection.
pub(super) async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(LIMIT, listener.accept()).await.expect("nobody connects").unwrap().0
}

/// Waits until the other end of a connection has closed it.
pub(super) async fn closed(mut conn: TcpStream) {
    let _ = timeout(LIMIT, copy(&mut conn, &mut sink())).await.expect("the process still runs");
}

/// What was logged on a thread, with a line for each event.
#[derive(Clone, Default)]
pub(super) struct Log(watch::Sender<String>);

impl Log {
    /// Collects what this thread logs until the guard is dropped.
    pub(super) fn collect() -> (Log, DefaultGuard) {
        // If there is only one subscriber, `tracing` does not ask it about events that a thread
        // without one was the first to log.
        static ANOTHER: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(Log::default()));
        LazyLock::force(&ANOTHER);
        let log = Log::default();
        (log.clone(), tracing::subscriber::set_default(log))
    }

    pub(super) fn text(&self) -> String {
        self.0.borrow().clone()
    }

    /// Waits until a text was logged `n` times.
    pub(super) async fn wait_for(&self, text: &str, n: usize) {
        let mut log = self.0.subscribe();
        log.wait_for(|log| log.matches(text).count() >= n).await.unwrap();
    }
}

impl Subscriber for Log {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event()
    }

    fn event(&self, event: &Event<'_>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut |field: &Field, value: &dyn Debug| match field.name() {
            "message" => write!(line, " {value:?}").unwrap(),
            name => write!(line, " {name}={value:?}").unwrap(),
        });
        self.0.send_modify(|log| {
            log.push_str(&line);
            log.push('\n');
        });
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
