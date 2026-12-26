//! Fetches a page through Tor, by way of a proxy of its own.

use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::Instant;
use tor_rust::circpool::{self, Allows, Pool};
use tor_rust::circuit::{CREATE_TIMEOUT, Circuit, Setup};
use tor_rust::directory::{self, AUTHORITIES, Cache, Consensus};
use tor_rust::link::{self, Links};
use tor_rust::pathselect::{FirstHop, Guards, select_exit, select_exit_for_port, select_middle, suits_port};
use tor_rust::socks::Server;
use tor_rust::{Error, Result};

#[tokio::main]
async fn main() -> Result<()> {
    // Keep this directory. With new entry guards at every start, the program would soon use one that
    // belongs to someone who wants to find its user.
    let home = std::env::home_dir().ok_or_else(|| Error::msg("the user has no home directory"))?;
    let state = home.join(".tor-example");

    // The consensus is valid for about three hours. A program that runs for longer has to load a new
    // one in time.
    let consensus = load_consensus(&Cache::new(Some(state.clone()))).await?;

    let guards = Arc::new(Guards::new(Some(state)));
    // Otherwise a guard that keeps going silent would never count as failing.
    let blamed = guards.clone();
    let links = Links::new().on_silent(move |relay, opened| blamed.silent(relay, opened));
    links.set_params(&consensus.params);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let proxy = Server::new(Pool::new(Builder { consensus, guards, links }));
    tokio::spawn(async move { proxy.serve(listener).await });

    // With socks5h, the proxy resolves the names, and so an exit relay does. Connections with different
    // usernames or passwords never share a circuit. So use others for whatever nobody should be able to
    // link to this.
    let proxy = format!("socks5h://example:first-account@{address}");
    let page = "https://check.torproject.org/api/ip";
    let output = Command::new("curl").args(["--silent", "--show-error", "--proxy", &proxy, page]).output().await?;
    print!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    Ok(())
}

/// Returns the list of relays from the cache, or else from one of the directory authorities.
async fn load_consensus(cache: &Cache) -> Result<Consensus> {
    if let Some(mut consensus) = cache.load_consensus(&cache.load_key_certs()) {
        cache.load_microdescs(&mut consensus.relays);
        if consensus.check_time().is_ok() && consensus.path_fraction() >= consensus.min_path_fraction() {
            return Ok(consensus);
        }
    }

    let authority = &AUTHORITIES[rand::random_range(..AUTHORITIES.len())];
    let circuit = directory::bootstrap_circuit(authority, false).await?;
    let document = directory::fetch_consensus(&circuit).await?;
    let certs = directory::fetch_key_certs(&circuit).await?;
    // Without the signatures of most authorities, whoever supplies the list chooses the relays.
    let mut consensus = Consensus::verify(document, &certs)?;
    consensus.check_time()?;
    directory::fetch_microdescs(&circuit, &mut consensus.relays).await?;
    if consensus.path_fraction() < consensus.min_path_fraction() {
        return Err(Error::msg("the authority left out too many relays"));
    }
    cache.save_key_certs(&certs)?;
    cache.save_consensus(&consensus, &certs)?;
    cache.save_microdescs(&consensus.relays)?;
    Ok(consensus)
}

/// Builds the circuits for the pool. [`Guards`] keeps to the same few entry guards, and [`Links`] makes
/// sure that the relay that it reaches is the guard.
struct Builder {
    consensus: Consensus,
    guards: Arc<Guards>,
    links: Links,
}

impl circpool::Builder for Builder {
    async fn build(&self, port: Option<u16>) -> Result<(Arc<Circuit>, Allows)> {
        let guard = self.guards.select(&self.consensus)?;
        let exit = match port {
            Some(port) => select_exit_for_port(&self.consensus, port, Some(&guard.relay))?,
            None => select_exit(&self.consensus, Some(&guard.relay))?,
        };
        let middle = select_middle(&self.consensus, &guard.relay, exit)?;

        let mut circuit = self.create(&guard).await?;
        if !self.guards.succeeded(&guard) {
            return Err(Error::msg("a better guard may work again"));
        }
        for relay in [middle, exit] {
            let relay = relay.info().ok_or_else(|| Error::msg("the keys of a relay are not known"))?;
            circuit.extend(&relay, self.consensus.extend_by_ed25519_id()).await?;
        }
        let (exit, policy) = (exit.clone(), exit.clone());
        circuit.set_exit_allows_ipv6(move |port| policy.allows_ipv6_port(port));
        // If only exits that may soon be gone allow the port, one of them has to do for it.
        let allows = move |other| port == Some(other) || suits_port(&exit, other);
        Ok((circuit.finish(), Box::new(allows)))
    }

    fn has_exit(&self, port: u16) -> bool {
        select_exit_for_port(&self.consensus, port, None).is_ok()
    }
}

impl Builder {
    /// Creates a circuit to the guard, and reports it if the guard fails.
    async fn create(&self, guard: &FirstHop) -> Result<Setup> {
        let began = Instant::now();
        let relay = link::Relay {
            addr: guard.addr,
            rsa_id: Some(guard.relay.rsa_id),
            ed25519_id: guard.relay.ed25519_id(),
            any_identity: false,
            handshake_timeout: None,
        };
        let share = self.links.get(&relay).await.inspect_err(|_| self.guards.failed(guard, began))?;
        let relay = guard.relay.info().ok_or_else(|| Error::msg("the keys of the guard are not known"))?;
        let created = Setup::create(share.clone(), &relay, CREATE_TIMEOUT).await;
        match &created {
            Ok(_) => share.created(),
            Err(_) if share.create_failed() => self.guards.failed(guard, began),
            Err(_) => {}
        }
        created
    }
}
