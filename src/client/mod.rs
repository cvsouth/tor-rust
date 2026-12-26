//! The program `tor-client`.
//!
//! [`main`] puts the parts together. The client accepts connections from the beginning, and they
//! wait until it has a list of relays.

mod adapters;
mod attempts;
mod bootstrap;
mod bridges;
mod builder;
mod clock;
mod dirserver;
mod listen;
mod log;
mod onion_keys;
mod options;
mod refresh;
mod requests;
mod routes;
mod startup;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::future::pending;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use tokio::runtime::Runtime;
use tokio_util::task::AbortOnDropHandle;
use tracing::warn;

use self::adapters::{OnionBuilder, Onions, PoolBuilder};
use self::builder::Builder;
use self::log::{print, say};
use self::onion_keys::{OnionKeys, print_public_key};
use self::options::{Options, usage};
use self::refresh::refresh;
use self::requests::Requests;
use self::startup::{least_wait, start_up};
use crate::circpool::Pool;
use crate::directory::{Cache, Consensus, create_private};
use crate::error::{Context as _, Error, Result};
use crate::onion;
use crate::socks::Server;

/// The version that is running. Only release builds set it.
const VERSION: &str = match option_env!("TOR_CLIENT_VERSION") {
    Some(version) => version,
    None => "dev",
};

/// What ends the program if it is not the user.
#[derive(Debug)]
struct Failure {
    /// The exit status.
    status: u8,
    reason: Error,
}

impl From<Error> for Failure {
    fn from(reason: Error) -> Failure {
        Failure { status: 1, reason }
    }
}

/// The failure if the user has started the program in a wrong way.
fn misused(reason: Error) -> Failure {
    Failure { status: 2, reason }
}

/// Runs the program, and returns its exit status.
pub fn main() -> ExitCode {
    start(env::args_os().skip(1), Runtime::new()).into()
}

fn start(args: impl Iterator<Item = OsString>, runtime: io::Result<Runtime>) -> u8 {
    if env::var_os("TOR_PT_MANAGED_TRANSPORT_VER").is_some_and(|versions| !versions.is_empty()) {
        // Another client was given this one with -transport. Do not start as an ordinary client.
        print("ENV-ERROR this is a Tor client and not a program for pluggable transports");
        return 2;
    }
    let args: Result<Vec<_>, _> = args.map(OsString::into_string).collect();
    let result = match (args, runtime) {
        (Err(_), _) => Err(misused(Error::msg("an argument is not valid Unicode"))),
        (_, Err(err)) => Err(Error::from(err).context("cannot start").into()),
        (Ok(args), Ok(runtime)) => {
            let result = runtime.block_on(run(args));
            runtime.shutdown_background(); // It does not matter what has not been written yet
            result
        }
    };
    let Err(Failure { status, reason }) = result else { return 0 };
    let _ = writeln!(io::stderr(), "{reason}");
    status
}

/// Runs the program until the user ends it.
async fn run(args: Vec<String>) -> Result<(), Failure> {
    let options = Options::parse(args).map_err(misused)?;
    if options.help {
        print(&usage());
        return Ok(());
    }
    if options.version {
        print(&format!("Daphne Tor Client {VERSION}"));
        return Ok(());
    }
    if let Some(address) = &options.onion_auth_key {
        let dir = options.onion_auth_dir.as_deref();
        return Ok(print_public_key(dir, address, &mut io::stdout(), &mut io::stderr())?);
    }
    log::set_bridges(bridges::secrets(&options.bridges));

    // First of all, so that no other program can take the port while the client starts, and with
    // it what applications want to send through Tor.
    let listener = listen::tcp(&options.socks_addr).await.context("cannot accept SOCKS5 connections")?;
    let proxy = listener.local_addr().map_err(Error::from)?;
    let dns = match &options.dns_addr {
        Some(addr) => Some(listen::udp(addr).await.context("cannot answer DNS questions")?),
        None => None,
    };

    log::start(options.debug_log.as_deref())?;
    let keys = Arc::new(OnionKeys::open(options.onion_auth_dir)?);
    say!("=== Daphne Tor Client {VERSION} ===");
    let builder = bridges::builder(state_dir(), &options.bridges, &options.transports, options.no_bridges);
    let (builder, requests) = (Arc::new(builder.map_err(misused)?), Arc::new(Requests::default()));

    say!("\nStarting SOCKS5 proxy on {proxy}...");
    let onions = OnionBuilder { builder: builder.clone(), requests: requests.clone(), keys: keys.clone() };
    let onions = Onions { client: onion::Client::new(onions), keys };
    let pool = Pool::new(PoolBuilder { builder: builder.clone(), requests: requests.clone() });
    let ready = requests.clone();
    let mut server = Server::new(pool).with_onions(onions).with_ready(move || {
        let requests = ready.clone();
        async move { requests.wait().await }
    });
    if options.socks_extended_errors {
        server = server.with_extended_errors();
    }
    // It runs from the beginning, as `start_up` has to know of requests. They wait.
    let served = AbortOnDropHandle::new(tokio::spawn(async move {
        let answer = async {
            match dns {
                Some(socket) => server.serve_dns(socket).await.context("DNS server error"),
                None => pending().await,
            }
        };
        tokio::select! {
            result = server.serve(listener) => result.context("SOCKS5 server error"),
            result = answer => result,
        }
    }));
    let result = tokio::select! {
        result = served => match result {
            Ok(Err(err)) => Err(err.into()),
            Ok(Ok(never)) => match never {},
            Err(err) => Err(Error::new(err).context("SOCKS5 server error").into()),
        },
        never = keep_updated(&builder, &requests, proxy) => match never {},
        result = told_to_end() => {
            say!("\nShutting down...");
            result.map_err(|err| Error::from(err).into())
        }
    };
    if let Some(bridges) = &builder.bridges {
        bridges.stop().await;
    }
    result
}

/// Returns the directory for what the client has to remember, if it can use it.
fn state_dir() -> Option<PathBuf> {
    let created = match Cache::default_dir() {
        Some(dir) => create_private(&dir).map(|()| dir).map_err(Error::from),
        None => Err(Error::msg("there is no home directory")),
    };
    if let Err(error) = &created {
        warn!(
            %error,
            "cannot remember the entry guards, so every start uses new ones. Each new guard is another chance that it \
             belongs to someone who wants to find out who you are. To prevent this, set HOME to a directory that this \
             program can write to"
        );
    }
    created.ok()
}

/// Gets a list of relays, tells the user when there is one, and then keeps it up to date.
async fn keep_updated(builder: &Arc<Builder>, requests: &Requests, proxy: SocketAddr) -> Infallible {
    builder.routes.wait_at_start().await;
    let start = async || {
        let cached = bootstrap::load(&builder.cache);
        builder.bootstrap(cached).await.map_err(|err| builder.with_advice(err))
    };
    start_up(start, &builder.routes, requests, |failing| least_wait(builder.bridges.is_some(), failing)).await;
    let _ = requests.started.set(());
    say!("Ready. Use: curl --socks5-hostname {proxy} http://example.com");
    let fetch_rest = async |consensus: &mut Consensus| builder.fetch_rest(consensus).await;
    refresh(builder, requests, || builder.fetch_consensus(), fetch_rest).await
}

/// Returns when the user or the system wants the program to end.
async fn told_to_end() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (mut interrupt, mut terminate) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
        let (mut key, mut break_key) = (ctrl_c()?, ctrl_break()?);
        let (mut close, mut logoff, mut shutdown) = (ctrl_close()?, ctrl_logoff()?, ctrl_shutdown()?);
        tokio::select! {
            _ = key.recv() => {}
            _ = break_key.recv() => {}
            _ = close.recv() => {}
            _ = logoff.recv() => {}
            _ = shutdown.recv() => {}
        }
    }
    Ok(())
}

/// Marks the error if there was no connection to a directory.
#[derive(Debug, thiserror::Error)]
#[error("cannot connect")]
struct NotConnected;

/// An error with another text, which says what the user can do about it.
#[derive(Debug, thiserror::Error)]
#[error("{text}")]
struct Advised {
    text: String,
    source: Error,
}

fn advised(text: String, source: Error) -> Error {
    Error::new(Advised { text, source })
}
