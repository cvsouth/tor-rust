//! Runs pluggable transports: programs that disguise the connection to a bridge, for example
//! lyrebird for obfs4. It starts them and connects through them by the "managed proxy" protocol
//! of pt-spec, version 1, as C Tor does.

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz;
mod process;
mod protocol;
mod socks;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;
use std::{io, thread};

use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::runtime::{self, Runtime};
use tokio::select;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use crate::error::{Context, Error, Result, bail};
use crate::internal::outgoing;

/// How long a program may take to connect to a bridge, if there is no reason for another limit.
/// With some transports, it says that it has done so before it begins.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// How long to wait for a program that is starting. It normally takes far less than a second.
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long it can take until it is known that the program has ended.
const NOTICE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long a program may take to get ready before it is ended. This is much more than
/// [`READY_TIMEOUT`], for a computer that is very busy.
const START_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a program may take for each of the steps that end it.
const STOP_TIMEOUT: Duration = Duration::from_secs(1);

/// The wait before a program that has ended is started again. C Tor waits a second each time.
/// Here the wait grows, for a program that cannot work.
const MIN_RESTART_DELAY: Duration = Duration::from_secs(1);
const MAX_RESTART_DELAY: Duration = Duration::from_secs(60);

/// The program does not speak the protocol at all. Nobody knows what it does instead, so it is
/// not started again.
#[derive(Debug, thiserror::Error)]
#[error("it is not a program for pluggable transports")]
struct WrongProgram;

/// A program that offers transports. It is started again whenever it ends.
///
/// It is told to end when this is dropped. If the client is killed, it ends too, because its
/// standard input is closed then. Linux also sends it SIGTERM.
pub struct Program {
    name: String,
    state: watch::Receiver<State>,
    /// Cancelled when the program is to end for good.
    stop: CancellationToken,
}

/// What is known about the program.
enum State {
    /// It has not said yet where it takes connections, or it has ended and will be started again.
    Starting,
    /// It takes connections for each of these transports at an address of this computer.
    Ready(HashMap<String, SocketAddr>),
    /// It has ended for good.
    Ended(Error),
}

impl Program {
    /// Starts the program at `path` for the transports. It may keep files in `state_dir`. If the
    /// program does not work, this does not return an error: it is logged, and tried again later.
    ///
    /// What the program writes can name addresses that only it knows, so all of that goes through
    /// `hide` before it is logged or part of an error.
    pub fn start(
        path: impl AsRef<Path>,
        transports: &[impl Borrow<str>],
        state_dir: impl AsRef<Path>,
        hide: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Result<Program> {
        let path = path.as_ref();
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned();
        let (program, supervisor) = Program::new(name, hide);
        let command = process::command(path, transports, state_dir.as_ref());
        command.and_then(|command| supervisor.start(command)).context("start a pluggable transport program")?;
        Ok(program)
    }

    /// Returns the program with what has to run for it.
    fn new(name: String, hide: impl Fn(&str) -> String + Send + Sync + 'static) -> (Program, Supervisor) {
        let (state, receiver) = watch::channel(State::Starting);
        let stop = CancellationToken::new();
        let supervisor = Supervisor {
            name: name.clone(),
            hide: Box::new(hide),
            state,
            stop: stop.clone(),
            speaks: AtomicBool::new(false),
            start_timeout: START_TIMEOUT,
            stop_timeout: STOP_TIMEOUT,
            restart_delay: MIN_RESTART_DELAY,
        };
        (Program { name, state: receiver, stop }, supervisor)
    }

    /// Ends the program for good and waits until it has ended, which takes a few seconds at most.
    pub async fn stop(&self) {
        self.stop.cancel();
        let _ = self.state.clone().wait_for(|state| matches!(state, State::Ended(_))).await;
    }

    /// Connects to a bridge with the transport. `args` is what the transport needs to know, as
    /// [`Line::encoded_args`](crate::bridge::Line::encoded_args) returns it.
    ///
    /// The program may take `limit` for that. If it is only starting, or if it ends meanwhile,
    /// this waits up to 10 seconds for it before the limit begins.
    ///
    /// The error does not say which bridge it is.
    pub async fn connect(
        &self,
        transport: &str,
        bridge: SocketAddr,
        args: &str,
        limit: Duration,
    ) -> io::Result<TcpStream> {
        let mut state = self.state.clone();
        let mut result = self.attempt(&mut state, transport, bridge, args, limit).await;
        // When the program dies, its connections often end before it is known here. The next one
        // comes at once, and the bridge must not be blamed if that fails: it waits for the restart.
        let ended = |err: &Error| err.find::<io::Error>().is_some_and(|err| err.kind() != io::ErrorKind::TimedOut);
        if result.as_ref().is_err_and(ended) && timeout(NOTICE_TIMEOUT, state.changed()).await.is_ok() {
            result = self.attempt(&mut state, transport, bridge, args, limit).await;
        }
        Ok(result.with_context(|| format!("pluggable transport {transport}"))?)
    }

    /// Connects once. There is an [`io::Error`] in the error if the program did not say whether it
    /// can connect to the bridge.
    async fn attempt(
        &self,
        state: &mut watch::Receiver<State>,
        transport: &str,
        bridge: SocketAddr,
        args: &str,
        limit: Duration,
    ) -> Result<TcpStream> {
        let proxy = self.proxy(state, transport).await?;
        let connect = async {
            // To a program on this computer, see `parse_method`.
            let mut conn = outgoing::direct(proxy, limit).await?;
            socks::connect(&mut conn, bridge, args).await?;
            Ok(conn)
        };
        let result =
            timeout(limit, connect).await.unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut).into()));
        result.map_err(|err: Error| if err.is::<io::Error>() { err.context("no answer from the program") } else { err })
    }

    /// Returns where the program takes connections for the transport. If it is starting, this
    /// waits for it.
    async fn proxy(&self, state: &mut watch::Receiver<State>, transport: &str) -> Result<SocketAddr> {
        let name = &self.name;
        let started = state.wait_for(|state| !matches!(state, State::Starting));
        let Ok(Ok(state)) = timeout(READY_TIMEOUT, started).await else {
            bail!("{name} has not started to work as a program for pluggable transports");
        };
        match &*state {
            State::Ready(methods) if methods.contains_key(transport) => Ok(methods[transport]),
            State::Ended(err) => bail!("{name} was ended: {err}"),
            _ => bail!("{name} does not offer the transport"),
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Keeps the program of a [`Program`] running.
struct Supervisor {
    name: String,
    hide: Box<dyn Fn(&str) -> String + Send + Sync>,
    state: watch::Sender<State>,
    /// Cancelled when the program is to end for good.
    stop: CancellationToken,
    /// Whether the program has begun to speak the protocol, now or before.
    speaks: AtomicBool,

    // Tests have other values than the constants.
    start_timeout: Duration,
    stop_timeout: Duration,
    restart_delay: Duration,
}

impl Supervisor {
    /// Runs the program in a thread of its own until it is to end for good.
    ///
    /// Linux ends the program with the thread that has started it, and those of a runtime can end
    /// before the client does. The runtime of the client can also be gone before the program was
    /// told to end.
    fn start(self, command: Command) -> io::Result<()> {
        let (sender, runtime) = mpsc::channel::<Runtime>();
        let run = move || {
            if let Ok(runtime) = runtime.recv() {
                runtime.block_on(Arc::new(self).keep_running(command));
            }
        };
        thread::Builder::new().name("transport".into()).spawn(run)?;
        // This comes last, because async code must not drop a runtime if something fails.
        let _ = sender.send(runtime::Builder::new_current_thread().enable_all().build()?);
        Ok(())
    }

    async fn keep_running(self: Arc<Self>, mut command: Command) {
        let mut delay = self.restart_delay;
        let reason = loop {
            let began = Instant::now();
            let err = self.run(&mut command).await;
            if self.stop.is_cancelled() {
                break err;
            }
            if err.is::<WrongProgram>() {
                error!(program = self.name, %err, "pluggable transport program was ended");
                break err;
            }
            if began.elapsed() > MAX_RESTART_DELAY {
                delay = self.restart_delay;
            }
            warn!(program = self.name, %err, in = ?delay, "pluggable transport program ended, starting it again");
            if self.stop.run_until_cancelled(sleep(delay)).await.is_none() {
                break err;
            }
            delay = (2 * delay).min(MAX_RESTART_DELAY);
        };
        self.state.send_replace(State::Ended(reason));
    }

    /// Runs the program until it ends, it is of no use, or it is to end, and returns why.
    async fn run(self: &Arc<Self>, command: &mut Command) -> Error {
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => return err.into(),
        };
        let input = child.stdin.take(); // `Child::wait` would close it
        let mut readers = JoinSet::new();
        readers.spawn(self.clone().follow(child.stdout.take().expect("it is a pipe")));
        readers.spawn(self.clone().log_lines(child.stderr.take().expect("it is a pipe")));

        let reason = select! {
            exit = child.wait() => match exit {
                Ok(status) if status.success() => Error::msg("it reported no error"),
                Ok(status) => Error::msg(status.to_string()),
                Err(err) => err.into(),
            },
            Some(err) = first_error(&mut readers) => err,
            Some(err) = self.late() => err,
            () = self.stop.cancelled() => Error::msg("it was told to end"),
        };
        self.state.send_replace(State::Starting);
        if !reason.is::<WrongProgram>() {
            process::ask_to_end(&mut child, input, self.stop_timeout).await;
        } // Otherwise it may be about to connect to something
        process::kill(&mut child).await;
        self.read_rest(&mut readers, reason).await
    }

    /// Reads what the program wrote before it ended, and returns why it did. An error in that tells
    /// more than `reason`.
    async fn read_rest(&self, readers: &mut JoinSet<Result<()>>, reason: Error) -> Error {
        // Children of the program can hold the pipes open.
        let last = timeout(self.stop_timeout, first_error(readers)).await;
        // It may have written that it is ready.
        self.state.send_replace(State::Starting);
        last.ok().flatten().unwrap_or(reason)
    }

    /// Waits for as long as the program may take to get ready, and returns an error if it is not.
    async fn late(&self) -> Option<Error> {
        let limit = self.start_timeout;
        sleep(limit).await;
        if matches!(*self.state.borrow(), State::Ready(_)) {
            None
        } else if self.speaks.load(Ordering::Relaxed) {
            Some(Error::msg(format!("it was not ready after {limit:?}")))
        } else {
            Some(Error::msg(format!("it did not say so in {limit:?}")).marked(WrongProgram))
        }
    }
}

/// Waits until one of the tasks fails, or all have ended.
async fn first_error(tasks: &mut JoinSet<Result<()>>) -> Option<Error> {
    while let Some(result) = tasks.join_next().await {
        if let Ok(Err(err)) = result {
            return Some(err);
        }
    }
    None
}
