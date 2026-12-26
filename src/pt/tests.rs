use std::iter;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::join;
use tokio::net::{TcpListener, TcpSocket};
use tracing::subscriber::DefaultGuard;

use super::testing::*;
use super::*;
use crate::link::Links;

const MS: Duration = Duration::from_millis(1);
const HOUR: Duration = Duration::from_secs(3600);

fn bridge() -> SocketAddr {
    "192.0.2.77:9001".parse().unwrap()
}

/// Has the test program run on the runtime of the test, so that what is logged can be collected.
fn start(mode: &str, set: impl FnOnce(&mut Supervisor)) -> (Program, Log, DefaultGuard) {
    let (log, guard) = Log::collect();
    let (program, mut supervisor) = Program::new("fake".into(), hide);
    supervisor.restart_delay = 10 * MS;
    set(&mut supervisor);
    tokio::spawn(Arc::new(supervisor).keep_running(command(mode)));
    (program, log, guard)
}

async fn stop(program: &Program) {
    timeout(LIMIT, program.stop()).await.expect("it does not end");
}

/// Checks that a connection leads to a bridge that sends everything back.
async fn check_echo(conn: &mut TcpStream) {
    conn.write_all(b"hello").await.unwrap();
    let mut echo = [0; 5];
    conn.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello");
}

#[tokio::test]
async fn connects_through_a_program() {
    let (program, log, _guard) = start("works", |_| {});
    let program = Arc::new(program);
    let mut conn = program.connect("fake", bridge(), "", LIMIT).await.unwrap();
    check_echo(&mut conn).await;
    for transport in ["other", "unknown"] {
        let err = program.connect(transport, bridge(), "", LIMIT).await.unwrap_err();
        assert_eq!(err.to_string(), format!("pluggable transport {transport}: fake does not offer the transport"));
    }

    // Links can use it.
    let dialer = program.clone();
    let _ = Links::new().with_dial(move |addr| {
        let program = dialer.clone();
        async move { program.connect("fake", addr, "", CONNECT_TIMEOUT).await }
    });

    stop(&program).await;
    closed(conn).await;
    let err = program.connect("fake", bridge(), "", LIMIT).await.unwrap_err();
    assert_eq!(err.to_string(), "pluggable transport fake: fake was ended: it was told to end");
    let log = log.text();
    for line in [
        "INFO pluggable transport program: goodbye program=\"fake\"\n",
        "WARN pluggable transport program cannot offer a transport program=\"fake\" err=\"other it is broken\"\n",
        "DEBUG pluggable transport program wrote a line program=\"fake\" text=\"standard error with a [hidden]\"\n",
    ] {
        assert!(log.contains(line), "{line} is not in the log:\n{log}");
    }
    assert!(!log.contains("starting it again"), "{log}");
}

/// The thread that starts the program ends at once here, and no runtime is left when it is
/// dropped. It must not notice the first and still end after the second.
#[test]
fn needs_neither_the_thread_nor_the_runtime_of_the_client() {
    let (sender, texts) = mpsc::channel();
    let start = move || {
        let hide = move |text: &str| {
            let _ = sender.send(text.to_owned());
            String::new()
        };
        let (program, supervisor) = Program::new("fake".into(), hide);
        supervisor.start(command("works")).unwrap();
        program
    };
    let program = thread::spawn(start).join().unwrap();
    let use_program = async {
        for _ in 0..2 {
            check_echo(&mut program.connect("fake", bridge(), "", LIMIT).await.unwrap()).await;
        }
    };
    runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(use_program);
    drop(program);

    // This ends when the thread for the program has.
    let texts: Vec<_> = iter::from_fn(|| texts.recv_timeout(LIMIT).ok()).collect();
    let count = |start: &str| texts.iter().filter(|text| text.starts_with(start)).count();
    assert_eq!((count("environment"), count("goodbye")), (1, 1), "{texts:?}");
}

/// The other kind of program ends when its input is closed.
#[cfg(unix)]
#[tokio::test]
async fn a_program_can_wait_for_sigterm() {
    let (program, log, _guard) = start("waits for SIGTERM", |_| {});
    let conn = program.connect("fake", bridge(), "", LIMIT).await.unwrap();
    stop(&program).await;
    closed(conn).await;
    assert!(log.text().contains("goodbye"), "{}", log.text());
}

/// Neither the program nor its child react to anything but SIGKILL. Windows ends only the program.
#[tokio::test]
async fn kills_a_program_that_does_not_end() {
    let children = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mode = format!("ignores everything@{}", children.local_addr().unwrap());
    let (program, _log, _guard) = start(&mode, |supervisor| supervisor.stop_timeout = 10 * MS);
    let conn = program.connect("fake", bridge(), "", LIMIT).await.unwrap();
    let child = accept(&children).await;
    stop(&program).await;
    closed(conn).await;
    if cfg!(unix) {
        closed(child).await;
    }
}

#[tokio::test]
async fn a_child_with_a_pipe_does_not_delay_the_restart() {
    let children = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mode = format!("ends at once@{}", children.local_addr().unwrap());
    let (_program, log, _guard) = start(&mode, |supervisor| {
        supervisor.stop_timeout = 10 * MS;
        supervisor.restart_delay = HOUR;
    });
    let child = accept(&children).await;
    let status = if cfg!(windows) { "exit code: 3" } else { "exit status: 3" };
    let text = format!("starting it again program=\"fake\" err={status} in=3600s");
    let ended = log.wait_for(&text, 1);
    timeout(LIMIT, ended).await.expect("it waits for the child");
    assert_eq!(child.try_read(&mut [0]).unwrap_err().kind(), io::ErrorKind::WouldBlock, "the child has ended");
}

/// Its connections must wait for the restart then, and not go to where it was.
#[tokio::test]
async fn a_child_with_a_pipe_does_not_hide_the_end_of_a_program() {
    let children = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mode = format!("dies@{}", children.local_addr().unwrap());
    let (program, _log, _guard) = start(&mode, |supervisor| supervisor.stop_timeout = HOUR);
    let _child = accept(&children).await;
    let conn = program.connect("fake", bridge(), "", LIMIT).await.unwrap();
    closed(conn).await;
    let mut state = program.state.clone();
    let starting = state.wait_for(|state| matches!(state, State::Starting));
    timeout(LIMIT, starting).await.expect("the old address is still in use").unwrap();
}

/// A program can end right after it has written that it is ready, or why it cannot work.
#[tokio::test]
async fn reads_what_a_program_wrote_before_its_end() {
    for (output, want) in [
        ("VERSION 1\nCMETHODS DONE\n", "exit status: 1"),
        ("ENV-ERROR no state directory\n", "it reports ENV-ERROR no state directory"),
    ] {
        let (program, supervisor) = Program::new("fake".into(), hide);
        let supervisor = Arc::new(supervisor);
        let mut readers = JoinSet::new();
        readers.spawn(supervisor.clone().follow(output.as_bytes()));
        let err = supervisor.read_rest(&mut readers, Error::msg("exit status: 1")).await;
        assert_eq!(err.to_string(), want);
        assert!(matches!(*program.state.borrow(), State::Starting), "{output}");
    }
}

/// A client that is killed can do nothing about its program. Linux also ends one that does not
/// look at its input.
#[tokio::test]
async fn ends_with_a_killed_client() {
    for mode in ["works", "waits for SIGTERM"] {
        if mode != "works" && !cfg!(target_os = "linux") {
            continue;
        }
        let mut client = command(&format!("client@{mode}"));
        client.env("TOR_PT_PROXY", "x").env("tor_pt_other", "y");
        let mut client = client.spawn().unwrap();
        let mut lines = BufReader::new(client.stdout.take().unwrap()).lines();
        let mut find = async |start: &str| loop {
            let line = timeout(LIMIT, lines.next_line()).await.expect("the program does not start").unwrap().unwrap();
            if let Some(text) = line.strip_prefix(start) {
                break text.to_owned();
            }
        };
        let want = format!(
            "TOR_PT_CLIENT_TRANSPORTS=fake,other TOR_PT_EXIT_ON_STDIN_CLOSE=1 \
             TOR_PT_MANAGED_TRANSPORT_VER=1 TOR_PT_STATE_LOCATION={}",
            std::env::current_dir().unwrap().join("state dir").display()
        );
        assert_eq!(find("environment: ").await, want);
        let conn = TcpStream::connect(find("address: ").await).await.unwrap();
        client.kill().await.unwrap();
        closed(conn).await;
    }
}

/// A connection waits for a program that has died.
#[tokio::test]
async fn starts_a_program_again_that_dies() {
    let (program, _log, _guard) = start("dies", |_| {});
    for _ in 0..3 {
        let conn = program.connect("fake", bridge(), "", LIMIT).await.unwrap();
        closed(conn).await;
    }
}

/// Programs that must not stay, because nobody knows what they do. The steps for others would
/// take hours here.
#[tokio::test]
async fn kills_what_is_no_transport_program() {
    for (mode, start_timeout, reason) in [
        ("is Tor", START_TIMEOUT, "it is Tor itself, which would connect without the bridges"),
        ("says nothing", MS, "it did not say so in 1ms"),
    ] {
        let (program, log, _guard) = start(mode, |supervisor| {
            supervisor.start_timeout = start_timeout;
            supervisor.stop_timeout = HOUR;
        });
        let reason = format!("it is not a program for pluggable transports: {reason}");
        let err = timeout(LIMIT, program.connect("fake", bridge(), "", LIMIT)).await.expect(mode).unwrap_err();
        assert_eq!(err.to_string(), format!("pluggable transport fake: fake was ended: {reason}"));
        let log = log.text();
        assert!(
            log.contains(&format!("ERROR pluggable transport program was ended program=\"fake\" err={reason}\n")),
            "{log}"
        );
        assert!(!log.contains("starting it again"), "{log}");
    }
}

/// Waits for `n` restarts and returns the delays before them.
async fn delays(program: &Program, log: &Log, n: usize) -> String {
    let mut state = program.state.clone();
    select! {
        () = log.wait_for("starting it again", n) => {}
        _ = state.wait_for(|state| matches!(state, State::Ended(_))) => panic!("it was ended: {}", log.text()),
    }
    let log = log.text();
    log.lines().filter_map(|line| line.split(" in=").nth(1)).collect::<Vec<_>>().join(" ")
}

#[tokio::test(start_paused = true)]
async fn waits_longer_before_each_restart() {
    let (log, _guard) = Log::collect();
    let (program, supervisor) = Program::new("fake".into(), hide);
    let command = process::command(Path::new("/no such program"), &["fake"], Path::new("/")).unwrap();
    let began = Instant::now();
    tokio::spawn(Arc::new(supervisor).keep_running(command));
    assert_eq!(delays(&program, &log, 9).await, "1s 2s 4s 8s 16s 32s 60s 60s 60s");
    assert_eq!(began.elapsed(), Duration::from_secs(1 + 2 + 4 + 8 + 16 + 32 + 60 + 60));
}

/// This program does not get ready, and is ended for that after more than a minute. On Windows,
/// blocking threads read what it writes, and the paused clock stands still while there are any.
#[cfg(not(windows))]
#[tokio::test(start_paused = true)]
async fn does_not_wait_longer_if_the_program_has_run_for_some_time() {
    let (program, log, _guard) = start("says nothing", |supervisor| {
        supervisor.restart_delay = MIN_RESTART_DELAY;
        supervisor.start_timeout = MAX_RESTART_DELAY + MS;
        supervisor.speaks = AtomicBool::new(true);
    });
    assert_eq!(delays(&program, &log, 3).await, "1s 1s 1s");
    assert!(log.text().contains("err=it was not ready after 60.001s"), "{}", log.text());
}

#[tokio::test(start_paused = true)]
async fn is_late_if_it_is_not_ready_in_time() {
    for (output, want) in [
        ("VERSION 1\nCMETHODS DONE\n", None),
        ("VERSION 1\n", Some("it was not ready after 60s")),
        ("hello\n", Some("it is not a program for pluggable transports: it did not say so in 60s")),
    ] {
        let (_program, supervisor) = Program::new("fake".into(), hide);
        let supervisor = Arc::new(supervisor);
        supervisor.clone().follow(output.as_bytes()).await.unwrap();
        let began = Instant::now();
        let err = supervisor.late().await;
        assert_eq!(began.elapsed(), START_TIMEOUT);
        assert_eq!(err.as_ref().map(Error::to_string).as_deref(), want);
        assert_eq!(err.is_some_and(|err| err.is::<WrongProgram>()), output == "hello\n");
    }
}

#[tokio::test]
async fn a_program_that_cannot_be_started_can_be_stopped() {
    let program = Program::start("/bin/no such program", &["fake"], "/", hide).unwrap();
    stop(&program).await;
    let err = program.connect("fake", bridge(), "", LIMIT).await.unwrap_err().to_string();
    assert!(err.starts_with("pluggable transport fake: no such program was ended: "), "{err}");

    let err = Program::start("/bin/no such program", &["fake"], "", hide).err().unwrap().to_string();
    assert_eq!(err, format!("start a pluggable transport program: {}", std::path::absolute("").unwrap_err()));
}

/// The state in which a program takes connections at an address.
fn ready(addr: SocketAddr) -> State {
    State::Ready(HashMap::from([("fake".into(), addr)]))
}

/// Neither the start of a program nor its answer may take forever. An error does not say what
/// bridge it is.
#[tokio::test(start_paused = true)]
async fn gives_up_after_some_time() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = listener.local_addr().unwrap();
    let limit = Duration::from_secs(5);
    for (state, took, reason) in [
        (State::Starting, READY_TIMEOUT, "fake has not started to work as a program for pluggable transports"),
        (ready(silent), limit, "no answer from the program: timed out"),
    ] {
        let (program, supervisor) = Program::new("fake".into(), hide);
        supervisor.state.send_replace(state);
        let began = Instant::now();
        let err = program.connect("fake", bridge(), "secret", limit).await.unwrap_err();
        assert_eq!(err.to_string(), format!("pluggable transport fake: {reason}"));
        assert_eq!(began.elapsed(), took, "{reason}");
    }
}

/// The old address refuses the connection, or takes it and closes it. The bridge is not to blame
/// for either.
#[tokio::test]
async fn waits_if_the_program_has_died_unnoticed() {
    for accepts in [false, true] {
        let (program, supervisor) = Program::new("fake".into(), hide);
        // Nothing listens at this address, and no other test can get it meanwhile.
        let refusing = TcpSocket::new_v4().unwrap();
        refusing.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = if accepts { old.local_addr() } else { refusing.local_addr() };
        supervisor.state.send_replace(ready(addr.unwrap()));
        let restart = async {
            if accepts {
                accept(&old).await;
            } else {
                sleep(20 * MS).await; // so that it has been tried
            }
            supervisor.state.send_replace(State::Starting);
            supervisor.state.send_replace(ready(new.local_addr().unwrap()));
            serve_socks(accept(&new).await).await
        };
        let (conn, _bridge) = join!(program.connect("fake", bridge(), "", LIMIT), restart);
        conn.unwrap();
    }
}

/// If the program says that it cannot connect, another attempt would not help.
#[tokio::test(start_paused = true)]
async fn asks_only_once_if_there_is_an_answer() {
    let (program, supervisor) = Program::new("fake".into(), hide);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    supervisor.state.send_replace(ready(listener.local_addr().unwrap()));
    let serve = async {
        let mut conn = accept(&listener).await;
        conn.read_exact(&mut [0; 3]).await.unwrap();
        conn.write_all(&[5, 0]).await.unwrap();
        conn.read_exact(&mut [0; 10]).await.unwrap();
        conn.write_all(&[5, 5]).await.unwrap();
        supervisor.state.send_replace(ready(listener.local_addr().unwrap()));
    };
    let began = Instant::now();
    let (result, ()) = join!(program.connect("fake", bridge(), "", LIMIT), serve);
    let err = result.unwrap_err().to_string();
    assert_eq!(err, "pluggable transport fake: could not connect to the bridge: connection refused (SOCKS5 status 5)");
    assert_eq!(began.elapsed(), Duration::ZERO);
}
