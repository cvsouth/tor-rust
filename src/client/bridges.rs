//! The bridges that the user has set.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{env, fs, io};

use jiff::{SignedDuration, Timestamp};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{error, warn};

use super::advised;
use super::builder::Builder;
use super::dirserver::{DirServer, Kind};
use super::log::{Secrets, hide_relays};
use super::options::Transports;
use super::routes::{Network, Route, RouteWatch, route_from, routes_to_internet};
use crate::bridge::Line;
use crate::directory::{self, Relay};
use crate::error::{Context as _, Error, Result, bail};
use crate::internal::{clock, outgoing};
use crate::link::{self, Links, Share};
use crate::pathselect::{FirstHop, Guards};
use crate::pt::{self, Program};

/// How old the descriptor of a bridge gets before the client asks for it again, as it has a key that
/// changes from time to time. It is the same in C Tor.
const DESCRIPTOR_AGE: SignedDuration = SignedDuration::from_hours(3);

/// How long a bridge may take to send its descriptor, which has a few kilobytes. The client can do
/// nothing without it, not even turn to another bridge.
const DESCRIPTOR_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a relay behind a pluggable transport may take for the link handshake. Some say that they
/// have connected before they begin to look for a way to the bridge, which can take snowflake more
/// than a minute. Those in [`PROMPT_TRANSPORTS`] do not, so they get no more time than a relay without a
/// transport.
const TRANSPORT_PATIENCE: Duration = Duration::from_secs(2 * 60);
const PROMPT_TRANSPORTS: [&str; 2] = ["obfs4", "webtunnel"];

/// The bridges that the client uses. They take the place of the guards and also of the directory
/// authorities, and the client connects to nothing else.
///
/// It tries them in the order of [`Guards`], the next one only if the last one fails. C Tor connects to
/// all of them at the start. That is faster if the first one is dead, but it shows all the bridges that
/// the user has to whoever watches the connection.
pub(super) struct Bridges {
    all: Arc<ByAddr>,
    /// Where the programs for transports keep files, if there is no directory for those of the client.
    state: Mutex<Option<TempDir>>,
    _replaced: outgoing::Replaced,
}

type ByAddr = HashMap<SocketAddr, Arc<Bridge>>;

/// A bridge and what the client has learned about it.
pub(super) struct Bridge {
    /// For messages: whoever learns of a bridge can block it.
    name: String,
    addr: SocketAddr,
    /// The fingerprint, if the user knows it.
    rsa_id: Option<[u8; 20]>,
    transport: Option<Transport>,
    state: Mutex<State>,
}

/// What it takes to connect through a pluggable transport.
struct Transport {
    name: String,
    args: String,
    program: Arc<Program>,
}

#[derive(Default)]
struct State {
    /// The fingerprint, or else that of the first relay that answered.
    rsa_id: Option<[u8; 20]>,
    /// What its descriptor says.
    relay: Option<Relay>,
    /// Whether it has created a circuit with the key in that.
    worked: bool,
    /// When the client last asked for the descriptor.
    asked: Timestamp,
    /// The answer, while the client is asking for it.
    fetching: Option<watch::Receiver<Option<Result<Relay>>>>,
}

/// Returns a builder for a client that connects to nothing but these bridges. If there are none, it
/// connects to Tor directly. But if it has used bridges before, the user has more likely forgotten
/// them, so it only does that if the user says so with `no_bridges`.
///
/// `dir` is where the client keeps its files.
pub(super) fn builder(
    dir: Option<PathBuf>,
    lines: &[Line],
    programs: &Transports,
    no_bridges: bool,
) -> Result<Builder> {
    if no_bridges && !(lines.is_empty() && programs.is_empty()) {
        bail!("-no-bridges cannot be used together with bridges or -transport");
    }
    if lines.is_empty() {
        let builder = Builder::new(dir, RouteWatch::new());
        if no_bridges {
            builder.guards.forget_bridges()?;
        } else if !programs.is_empty() {
            // The user wants to hide something, so do not go on without it.
            bail!("-transport is of no use without bridges: set them with -bridge-file");
        } else if builder.guards.used_bridges() {
            bail!(
                "this client has used bridges, but now none are set. Set them with -bridge-file. If it is to connect \
                 to Tor directly from now on, start it once with -no-bridges"
            );
        }
        return Ok(builder);
    }

    let used = choose(lines, programs);
    if used.is_empty() {
        bail!("none of the bridges can be used");
    }
    let addrs: Vec<_> = used.iter().map(|(_, line)| line.addr).collect();
    let (all, state) = start(used, programs, dir.as_deref())?;
    let connect = all.clone();
    let replaced = outgoing::replace(Arc::new(move |addr, limit| Box::pin(connect_to(connect.clone(), addr, limit))));
    // There is nothing to gain by waiting for IPv4.
    let routes = all.clone();
    let routes = RouteWatch::with_routes(move || Network {
        ipv4: have_route(&routes, routes_to_internet),
        ..Network::default()
    });
    let guards = Guards::with_bridges(dir.clone(), &addrs);
    if !guards.remember_bridges() {
        warn!(
            "cannot remember that this client uses bridges. If you start it without the options for them, it will \
             connect to Tor directly and not warn you. To prevent this, set HOME to a directory that this program can \
             write to"
        );
    }
    let bridges = Bridges { all, state: Mutex::new(state), _replaced: replaced };
    Ok(Builder::with_guards(dir, routes, guards, Some(bridges)))
}

/// Returns the lines that the client uses, with a name for each, and says why it does not use the
/// others.
fn choose<'a>(lines: &'a [Line], programs: &Transports) -> Vec<(String, &'a Line)> {
    let mut used: Vec<(String, &Line)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let name = name(i);
        if let Some(reason) = why_unused(line, lines, programs) {
            warn!("{name} is not used: {reason}");
            continue;
        }
        // As in C Tor, the last line with an address counts.
        if let Some(at) = used.iter().position(|(_, other)| other.addr == line.addr) {
            let (other_name, other) = used.remove(at);
            if (other.rsa_id, &other.transport) != (line.rsa_id, &line.transport) {
                warn!("{other_name} and {name} have the same address, so only the second one is used");
            }
        }
        used.push((name, line));
    }
    used
}

/// Returns why the client does not use one of the lines.
fn why_unused(line: &Line, lines: &[Line], programs: &Transports) -> Option<String> {
    match &line.transport {
        Some(transport) if !programs.contains_key(transport) => Some(format!(
            "it needs the pluggable transport {transport}. Set the program for that, for example with -transport \
             {transport}=/usr/bin/lyrebird"
        )),
        // A connection without it would show others what is at that address.
        None if lines.iter().any(|other| other.addr == line.addr && other.transport.is_some()) => {
            Some("another line has the same address with a pluggable transport".to_string())
        }
        _ => None,
    }
}

fn name(i: usize) -> String {
    format!("bridge {}", i + 1)
}

/// Starts each program that the bridges need once. They end with this process at the latest. If `dir`
/// is `None`, the result also has a temporary directory that they keep files in.
fn start(
    lines: Vec<(String, &Line)>,
    programs: &Transports,
    dir: Option<&Path>,
) -> Result<(Arc<ByAddr>, Option<TempDir>)> {
    let mut needed: BTreeMap<&Path, Vec<&str>> = BTreeMap::new(); // Names of transports
    for name in lines.iter().filter_map(|(_, line)| line.transport.as_deref()) {
        let names = needed.entry(&programs[name]).or_default();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut state = None;
    let mut started = HashMap::new();
    if !needed.is_empty() {
        let own;
        let place = match dir {
            Some(dir) => {
                own = dir.join("pt_state");
                directory::create_private(&own).map(|()| own.as_path())
            }
            None => TempDir::new().map(|dir| state.insert(dir).0.as_path()),
        };
        let place = place.context("the programs for pluggable transports need a directory")?;
        for (path, names) in needed {
            started.insert(path, Arc::new(Program::start(path, &names, place, hide_relays)?));
        }
    }
    let bridge = |(name, line): (String, &Line)| {
        let transport = line.transport.as_ref().map(|name| Transport {
            name: name.clone(),
            args: line.encoded_args(),
            program: started[programs[name].as_path()].clone(),
        });
        let state = Mutex::new(State { rsa_id: line.rsa_id, ..State::default() });
        (line.addr, Arc::new(Bridge { name, addr: line.addr, rsa_id: line.rsa_id, transport, state }))
    };
    Ok((Arc::new(lines.into_iter().map(bridge).collect()), state))
}

/// A directory that is removed when this is dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> io::Result<TempDir> {
        let dir = env::temp_dir().join(format!("tor-client-{:016x}", rand::random::<u64>()));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(builder, 0o700);
        builder.create(&dir)?; // which fails if there is one
        Ok(TempDir(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Makes all outgoing connections of the client. It is what makes sure that there are none that go
/// around the bridges, no matter which part of the client asks for one.
async fn connect_to(bridges: Arc<ByAddr>, addr: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
    let Some(bridge) = bridges.get(&addr) else {
        error!("the client tried to connect to something else than a bridge, which was prevented. Please report this");
        return Err(Error::msg("not a bridge").into());
    };
    match &bridge.transport {
        Some(Transport { name, args, program }) => program.connect(name, addr, args, pt::CONNECT_TIMEOUT).await,
        None => outgoing::direct(addr, limit).await,
    }
}

/// Reports whether there is a route to any of the bridges, given a function that finds those to the
/// Internet.
fn have_route(bridges: &ByAddr, to_internet: impl Fn() -> Network) -> bool {
    bridges.values().any(|bridge| {
        let placeholder = bridge.transport.is_some(); // The address may only be one
        matches!(route_from(bridge.addr), Route::From(_))
            || placeholder && {
                let now = to_internet();
                now.ipv4 || now.ipv6
            }
    })
}

/// Returns what others could find or recognize the bridges by, to be taken out of all output. What
/// several have in common gets the name of the last one, as [`choose`] uses that.
pub(super) fn secrets(lines: &[Line]) -> Secrets {
    let mut secrets = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let mut add = |secret: String| secrets.push((secret, format!("[{}]", name(i))));
        add(line.addr.to_string());
        if !line.addr.ip().is_loopback() {
            add(line.addr.ip().to_string()); // Our proxy has the other address too
        }
        if let Some(id) = &line.rsa_id {
            add(data_encoding::HEXLOWER.encode(id));
        }
        arg_secrets(line).into_iter().for_each(&mut add);
    }
    Secrets::new(secrets)
}

/// Returns what a bridge could be recognized by in the arguments for its transport, also a host in a
/// URL, as the program may write that somewhere. Short values say little, and other text can have them
/// too.
fn arg_secrets(line: &Line) -> Vec<String> {
    let without_port = |host: &str| {
        let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
        name.trim_start_matches('[').trim_end_matches(']').to_string()
    };
    let mut secrets = Vec::new();
    for value in line.args.iter().filter_map(|arg| arg.split_once('=')).map(|(_, value)| value) {
        let mut found = vec![value.to_string()];
        if let Some((_, rest)) = value.split_once("://") {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            found.extend([host.to_string(), without_port(host)]);
        } else {
            found.push(without_port(value));
        }
        if value.contains(',') {
            found.extend(value.split(',').map(str::to_string)); // The program uses one at a time
        }
        found.dedup();
        secrets.extend(found.into_iter().filter(|secret| secret.len() >= 7)); // such as 1.2.3.4
    }
    secrets
}

impl Bridges {
    /// Returns the bridge at an address.
    pub(super) fn get(&self, addr: SocketAddr) -> Option<&Arc<Bridge>> {
        self.all.get(&addr)
    }

    /// Adds to an error what the user can do if the reason is that no bridge works.
    pub(super) fn with_advice(&self, guards: &Guards, err: Error) -> Error {
        if !guards.bridges_fail() {
            return err;
        }
        let others = "get others from https://bridges.torproject.org";
        if guards.dead_ends() {
            let problem = match self.all.len() {
                1 => "the bridge can be reached, but does",
                _ => "none of the bridges works. At least one can be reached, but does",
            };
            return advised(format!("{problem} not get through to the Tor network: {others} ({err})"), err);
        }
        let provided = match self.all.values().any(|bridge| bridge.transport.is_some()) {
            true => "this computer is online and the program for the pluggable transport works",
            false => "this computer is online",
        };
        let text =
            format!("none of the bridges works. If {provided}, they may be blocked or no longer exist: {others}");
        advised(format!("{text} ({err})"), err)
    }

    /// Ends the programs for pluggable transports, and removes their files if there is no other place
    /// for them than a temporary one.
    pub(super) async fn stop(&self) {
        for bridge in self.all.values() {
            if let Some(transport) = &bridge.transport {
                transport.program.stop().await;
            }
        }
        self.state.lock().unwrap().take();
    }
}

impl Bridge {
    /// Returns what the link to the bridge is to lead to. This is always the same, also when the
    /// client knows more, so that there is one link.
    fn link_to(&self) -> link::Relay {
        let is_slow = |transport: &Transport| !PROMPT_TRANSPORTS.contains(&transport.name.as_str());
        link::Relay {
            addr: self.addr,
            rsa_id: self.rsa_id,
            ed25519_id: None,
            any_identity: self.rsa_id.is_none(),
            handshake_timeout: self
                .transport
                .as_ref()
                .filter(|transport| is_slow(transport))
                .map(|_| TRANSPORT_PATIENCE),
        }
    }

    /// Returns a share in the link to the bridge. If its line has no fingerprint, the client accepts
    /// whoever answers at first, but nobody else after that, like C Tor.
    pub(super) async fn open_link(&self, links: &Links) -> Result<Share> {
        let share = links.get(&self.link_to()).await?;
        let proved = share.link().rsa_id();
        let mut state = self.state.lock().unwrap();
        state.rsa_id = state.rsa_id.or(proved);
        if state.rsa_id != proved {
            share.create_failed();
            bail!("another relay than before answers at the address of the bridge");
        }
        Ok(share)
    }

    /// Returns what the descriptor of the bridge says. It gets that with `fetch` if there is none, and
    /// those who ask meanwhile wait for the same. If there is an old one, it returns that, and has a new
    /// one fetched for the next time.
    async fn descriptor<F>(self: &Arc<Self>, fetch: impl FnOnce(Option<Relay>) -> F) -> Result<Relay>
    where
        F: Future<Output = Result<Relay>> + Send + 'static,
    {
        let mut fetching = {
            let mut state = self.state.lock().unwrap();
            let is_old = clock::now().duration_since(state.asked) >= DESCRIPTOR_AGE;
            if state.fetching.is_none() && (state.relay.is_none() || is_old) {
                let (answer, fetching) = watch::channel(None);
                (state.asked, state.fetching) = (clock::now(), Some(fetching));
                let (bridge, fetch) = (self.clone(), fetch(state.relay.clone()));
                tokio::spawn(async move {
                    let fetched = fetch.await;
                    let mut state = bridge.state.lock().unwrap();
                    state.fetching = None;
                    if let Ok(relay) = &fetched {
                        (state.relay, state.worked) = (Some(relay.clone()), false);
                    }
                    answer.send_replace(Some(fetched));
                });
            }
            match (&state.relay, &state.fetching) {
                (Some(relay), _) => return Ok(relay.clone()),
                (None, fetching) => fetching.clone().expect("there is none, so it is fetched"),
            }
        };
        match fetching.wait_for(Option::is_some).await {
            Ok(fetched) => fetched.clone().expect("it has waited for that"),
            Err(_) => bail!("the request for the descriptor of the bridge was broken off"),
        }
    }

    /// Notes that the bridge has created a circuit with the key in `relay`.
    pub(super) fn created(&self, relay: &Relay) {
        let mut state = self.state.lock().unwrap();
        state.worked |= state.has_key_of(relay);
    }

    /// Is called when the bridge did not create a circuit with the key in `relay`. The result is
    /// whether it can be because the bridge has another key now. This is so if the key did work before.
    /// The client then gets the descriptor again.
    pub(super) fn refused(&self, relay: &Relay) -> bool {
        let mut state = self.state.lock().unwrap();
        if !state.has_key_of(relay) {
            return true;
        }
        if state.worked {
            state.relay = None;
        }
        state.worked
    }
}

impl State {
    /// Whether the last descriptor has the same onion key.
    fn has_key_of(&self, relay: &Relay) -> bool {
        let key = |relay: &Relay| relay.microdesc.as_ref().map(|microdesc| microdesc.ntor_key);
        self.relay.as_ref().is_some_and(|last| key(last) == key(relay))
    }
}

impl Builder {
    /// Completes a bridge from [`Guards`], which only knows its address.
    pub(super) async fn describe(self: &Arc<Self>, hop: FirstHop) -> Result<FirstHop> {
        let began = Instant::now();
        let bridge = self.bridges.as_ref().and_then(|bridges| bridges.get(hop.addr));
        let bridge = bridge.ok_or_else(|| Error::msg("not a bridge"))?;
        let (builder, unknown) = (self.clone(), hop.clone());
        let fetch = |last: Option<Relay>| async move {
            // As in C Tor, the circuit is created with the key in the last descriptor, and without a key if
            // there is none.
            let hop = FirstHop { relay: last.unwrap_or(unknown.relay), addr: unknown.addr };
            builder.fetch_descriptor(&hop).await
        };
        let relay = bridge.descriptor(fetch).await.inspect_err(|_| self.guards.failed(&hop, began))?;
        Ok(FirstHop { relay, addr: hop.addr })
    }

    /// Asks a bridge for its descriptor.
    async fn fetch_descriptor(&self, hop: &FirstHop) -> Result<Relay> {
        let (setup, share) = self.create(hop).await?;
        let bridge = self.bridges.as_ref().and_then(|bridges| bridges.get(hop.addr));
        let limit = match bridge.is_some_and(|bridge| bridge.transport.is_some()) {
            true => 2 * DESCRIPTOR_TIMEOUT, // snowflake can stand still for a while
            false => DESCRIPTOR_TIMEOUT,
        };
        directory::fetch_bridge(&setup.finish(), share.link(), limit).await
    }

    /// Returns the bridges that the client may try now, to be asked for documents.
    pub(super) fn due_bridges(self: &Arc<Self>) -> Vec<DirServer> {
        let server = |hop: FirstHop| {
            let bridge = self.bridges.as_ref()?.get(hop.addr)?;
            let builder = self.clone();
            Some(DirServer::new(bridge.name.clone(), Kind::Bridge, move || {
                let (builder, hop) = (builder.clone(), hop.clone());
                async move {
                    let hop = builder.describe(hop).await?;
                    let (setup, _) = builder.create(&hop).await?;
                    let _ = builder.guards.succeeded(&hop);
                    Ok(setup.finish())
                }
            }))
        };
        self.guards.due_bridges().into_iter().filter_map(server).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;
    use tokio::task::JoinSet;
    use tokio::time::sleep;

    use super::super::log::testing::Logs;
    use super::super::refresh::testing::{SECOND, midnight};
    use super::super::routes::testing::*;
    use super::*;
    use crate::directory::testing::relay;
    use crate::directory::{AUTHORITIES, Consensus, bootstrap_circuit};
    use crate::internal::clock::fake;

    const ADDR: &str = "192.0.2.77:1";

    fn lines(texts: &[&str]) -> Vec<Line> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    /// Returns transports that the same program provides. It does not exist.
    fn transports(names: &[&str]) -> Transports {
        names.iter().map(|name| (name.to_string(), "/x".into())).collect()
    }

    /// Returns a bridge of which the client only knows the line.
    fn bridge(line: &str) -> Arc<Bridge> {
        let addr = lines(&[line])[0].addr;
        Arc::new(Bridge { name: name(0), addr, rsa_id: None, transport: None, state: Mutex::default() })
    }

    /// When the client asks for a descriptor. Circuits only wait for it if there is none yet.
    #[tokio::test(start_paused = true)]
    async fn descriptor() {
        const TAKES: Duration = Duration::from_secs(5);
        const NONE: Duration = Duration::ZERO;
        let _clock = fake::set(midnight());
        let (bridge, asked) = (bridge(ADDR), Arc::new(AtomicUsize::new(0)));
        let (first, second) = (relay(1, ""), relay(2, ""));
        // What the bridge sends, what circuits get after how long, and how often it was asked in all.
        for (age, sends, want, wait, times) in [
            (NONE, None, None, TAKES, 1),
            (NONE, Some(&first), Some(&first), TAKES, 2),
            (NONE, Some(&first), Some(&first), NONE, 2),
            (DESCRIPTOR_AGE.unsigned_abs(), None, Some(&first), NONE, 3),
            (NONE, None, Some(&first), NONE, 3),
            (DESCRIPTOR_AGE.unsigned_abs(), Some(&second), Some(&first), NONE, 4),
            (NONE, None, Some(&second), NONE, 4),
        ] {
            sleep(age).await;
            let start = Instant::now();
            let circuits = (0..3).map(|_| {
                let (bridge, asked, sends) = (bridge.clone(), asked.clone(), sends.cloned());
                async move {
                    let fetch = |_| async move {
                        asked.fetch_add(1, Ordering::Relaxed);
                        sleep(TAKES).await;
                        sends.ok_or(Error::msg("no descriptor"))
                    };
                    (bridge.descriptor(fetch).await.ok(), start.elapsed())
                }
            });
            for (got, waited) in circuits.collect::<JoinSet<_>>().join_all().await {
                let nickname = |relay: Option<&Relay>| relay.map(|relay| relay.nickname.clone());
                assert_eq!((nickname(got.as_ref()), waited), (nickname(want), wait), "after request {times}");
            }
            sleep(TAKES).await; // It may have asked without waiting
            assert_eq!(asked.load(Ordering::Relaxed), times);
        }
    }

    /// What the client concludes from circuits that worked or did not, also if it has got another key since
    /// they were begun.
    #[test]
    fn keys() {
        let (former, latest) = (relay(1, ""), relay(2, ""));
        let bridge = bridge(ADDR);
        let has_descriptor = || bridge.state.lock().unwrap().relay.is_some();
        bridge.state.lock().unwrap().relay = Some(latest.clone());
        bridge.created(&former);
        assert!(!bridge.refused(&latest), "the client has just got the key, so it is the fault of the bridge");
        assert!(bridge.refused(&former) && has_descriptor(), "the client has the next key already");
        bridge.created(&latest);
        assert!(bridge.refused(&latest) && !has_descriptor(), "the client gets the next key");
    }

    /// What keeps the client from connecting to anything else, should a part of it try to.
    #[tokio::test]
    async fn connects_only_to_bridges() {
        let (logs, dir) = (Logs::new(), tempfile::tempdir().unwrap());
        let listen = async || TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (own, other) = (listen().await, listen().await);
        let line = own.local_addr().unwrap().to_string();
        let builder = builder(Some(dir.path().into()), &lines(&[&line]), &Transports::new(), false).unwrap();
        let hop = |listener: &TcpListener| FirstHop { relay: relay(1, "Guard"), addr: listener.local_addr().unwrap() };
        let (own_hop, other_hop) = (hop(&own), hop(&other));
        let accept = async |listener: &TcpListener| {
            let accepted = listener.accept();
            tokio::time::timeout(Duration::from_millis(100), accepted).await.is_ok()
        };

        let (connected, accepted) = tokio::join!(builder.create(&other_hop), accept(&other));
        let err = connected.err().unwrap().to_string();
        assert!(err.contains("not a bridge") && !accepted, "{err}");
        let err = bootstrap_circuit(&AUTHORITIES[0], false).await.unwrap_err().to_string();
        assert!(err.contains("not a bridge"), "{err}");
        assert_eq!(logs.normal().matches("connect to something else than a bridge, which was prevented").count(), 2);
        let (connected, accepted) = tokio::join!(builder.create(&own_hop), accept(&own));
        assert!(connected.is_err() && accepted);
    }

    #[test]
    fn secrets_of_lines() {
        const ID: &str = "4352E58420E68F5E40BADE7FADDFCC63A84E4D2B";
        let ipv6 = format!("[2001:db8::77]:443 {ID}");
        let lines = lines(&["192.0.2.77:44", "192.0.2.77:4435", &ipv6, "127.0.0.1:9001", "192.0.2.77:44"]);
        let text = "a:192.0.2.77:44, b:192.0.2.77:4435, c:192.0.2.77: [2001:db8::77]:443, 2001:db8::77 \
                    127.0.0.1:9001 127.0.0.1:9050";
        let want = "a:[bridge 5], b:[bridge 2], c:[bridge 5]: [bridge 3], [bridge 3] [bridge 4] 127.0.0.1:9050";
        let secrets = secrets(&lines);
        assert_eq!(secrets.hide(text), want);
        assert_eq!(secrets.hide(&format!("{ID} {}", ID.to_lowercase())), "[bridge 3] [bridge 3]");
    }

    #[test]
    fn secrets_in_arguments() {
        let line = "x 192.0.2.71:1 cert=AbCdEfGh iat-mode=0 url=https://a.example.org:8443/path?x=y ver=0.0.1 \
                    addr=203.0.113.9:443 front=name.example.net servername=b.example.org,c.example.org";
        let want = [
            "AbCdEfGh",
            "https://a.example.org:8443/path?x=y",
            "a.example.org:8443",
            "a.example.org",
            "203.0.113.9:443",
            "203.0.113.9",
            "name.example.net",
            "b.example.org,c.example.org",
            "b.example.org",
            "c.example.org",
        ];
        assert_eq!(arg_secrets(&lines(&[line])[0]), want);
    }

    /// Which lines the client uses, and what it says about the others.
    #[tokio::test]
    async fn used_lines() {
        const A: &str = "192.0.2.77:1";
        const B: &str = "192.0.2.77:2";
        const SAME: &str = "bridge 1 and bridge 2 have the same address";
        const OTHER: &str = " is not used: another line has the same address with";
        let id = "4352E58420E68F5E40BADE7FADDFCC63A84E4D2B";
        let other = ["bridge 1", "bridge 2"].map(|name| format!("{name}{OTHER}"));
        for (names, texts, want, says) in [
            (vec![], vec![A.to_string(), B.into()], vec![("bridge 1", A), ("bridge 2", B)], ""),
            (
                vec![],
                vec![format!("obfs4 {A} cert=a"), B.into()],
                vec![("bridge 2", B)],
                "bridge 1 is not used: it needs the pluggable transport obfs4",
            ),
            (
                vec![],
                vec![format!("obfs4 {A} cert=a"), format!("snowflake {B}")],
                vec![],
                "bridge 2 is not used: it needs the pluggable transport snowflake",
            ),
            (vec![], vec![A.into(), A.into()], vec![("bridge 2", A)], ""),
            (vec![], vec![A.into(), format!("{A} {id}")], vec![("bridge 2", A)], SAME),
            (vec!["x"], vec![format!("x {A}"), B.into()], vec![("bridge 1", A), ("bridge 2", B)], ""),
            (vec!["x"], vec![format!("y {A}"), B.into()], vec![("bridge 2", B)], "bridge 1 is not used"),
            (vec!["x"], vec![format!("x {A}"), A.into()], vec![("bridge 1", A)], &other[1]),
            (vec!["x"], vec![A.into(), format!("x {A}"), B.into()], vec![("bridge 2", A), ("bridge 3", B)], &other[0]),
            (vec![], vec![format!("x {A}"), A.into(), B.into()], vec![("bridge 3", B)], &other[1]),
            (vec!["x", "y"], vec![format!("x {A}"), format!("y {A}")], vec![("bridge 2", A)], SAME),
            (vec!["x"], vec![format!("X {A}")], vec![("bridge 1", A)], ""),
        ] {
            let logs = Logs::new();
            let texts: Vec<_> = texts.iter().map(String::as_str).collect();
            let lines = lines(&texts);
            let used = choose(&lines, &transports(&names));
            let used: Vec<_> = used.iter().map(|(name, line)| (name.as_str(), line.addr.to_string())).collect();
            assert!(used.iter().map(|(name, addr)| (*name, addr.as_str())).eq(want), "{texts:?}: {used:?}");
            let said = logs.normal();
            assert!(said.is_empty() == says.is_empty() && said.contains(says), "{texts:?}: {said}");
        }
        let dir = tempfile::tempdir().unwrap();
        let unused = builder(Some(dir.path().into()), &lines(&["x 192.0.2.77:1"]), &Transports::new(), false);
        assert_eq!(unused.err().unwrap().to_string(), "none of the bridges can be used");
    }

    /// A client that has used bridges connects to Tor directly only if the user says so.
    #[tokio::test]
    async fn forgotten_bridges() {
        let dir = tempfile::tempdir().unwrap();
        let guards = dir.path().join("guards.json");
        fs::write(&guards, "guards").unwrap();
        let (none, some, x) = (Vec::new(), lines(&[ADDR]), ["x"]);
        for (step, lines, transport, no_bridges, says) in [
            ("never used any", &none, &[][..], false, ""),
            ("only a transport", &none, &x, false, "of no use without bridges"),
            ("not needed", &none, &[], true, ""),
            ("first use", &some, &[], false, ""),
            ("forgotten", &none, &[], false, "-no-bridges"),
            ("still forgotten", &none, &[], false, "-no-bridges"),
            ("both", &some, &[], true, "together"),
            ("both, with a transport", &none, &x, true, "together"),
            ("still not without", &none, &[], false, "-no-bridges"),
            ("again", &some, &[], false, ""),
            ("no longer needed", &none, &[], true, ""),
            ("later", &none, &[], false, ""),
        ] {
            match builder(Some(dir.path().into()), lines, &transports(transport), no_bridges) {
                Ok(builder) => {
                    assert_eq!((builder.bridges.is_some(), says), (!lines.is_empty(), ""), "{step}");
                    if builder.bridges.is_some() {
                        builder.guards.select(&Consensus::default()).unwrap(); // It has not even connected then
                    }
                }
                Err(err) => assert!(!says.is_empty() && err.to_string().contains(says), "{step}: {err}"),
            }
        }
        assert_eq!(fs::read_to_string(&guards).unwrap(), "guards");
    }

    /// The user is told if the client will not notice at the next start that the bridges were forgotten.
    #[cfg(unix)]
    #[tokio::test]
    async fn bridges_that_cannot_be_remembered() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, read_only) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::set_permissions(read_only.path(), PermissionsExt::from_mode(0o500)).unwrap();
        let can_write = fs::write(read_only.path().join("file"), "").is_ok(); // As root
        for (dir, line, warns) in [
            (None, &[ADDR][..], true),
            (Some(read_only.path()), &[ADDR], !can_write),
            (Some(dir.path()), &[ADDR], false),
            (None, &[], false),
        ] {
            let logs = Logs::new();
            builder(dir.map(Path::to_path_buf), &lines(line), &Transports::new(), false).unwrap();
            let said = logs.normal();
            assert_eq!(said.contains("cannot remember that this client uses bridges"), warns, "{dir:?}: {said}");
        }
    }

    /// The client is online if there is a route to one of its bridges, wherever those are, and offline if
    /// there is none. It never waits for IPv4.
    #[tokio::test]
    async fn bridges_decide_about_network() {
        let (no_route, over_ipv4, over_ipv6) = ("[fe80::1]:9", "127.0.0.1:9", "[::1]:9");
        let has_route = |addr: &str| matches!(route_from(addr.parse().unwrap()), Route::From(_));
        let has_any = has_route(no_route); // Windows says so, although it takes a zone to connect there
        for (texts, online) in [
            (&[no_route][..], has_any),
            (&[over_ipv4], true),
            (&[no_route, over_ipv4], true),
            (&[no_route, over_ipv6], has_any || has_route(over_ipv6)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let builder = builder(Some(dir.path().into()), &lines(texts), &Transports::new(), false).unwrap();
            let look = builder.routes.look();
            assert_eq!((look.online, look.over_ipv6), (online, false), "{texts:?}");
        }

        // The address of a bridge with a pluggable transport can be a placeholder.
        let program = Program::start("/x", &["x"], "/", hide_relays).unwrap();
        let transport = Transport { name: "x".into(), args: String::new(), program: Arc::new(program) };
        let (direct, mut placeholder) = (bridge(no_route), bridge(no_route));
        Arc::get_mut(&mut placeholder).unwrap().transport = Some(transport);
        let [direct, placeholder] = [direct, placeholder].map(|bridge| HashMap::from([(bridge.addr, bridge)]));
        for there in [NO_NETWORK, ONLY_IPV4, ONLY_IPV6, BOTH] {
            assert_eq!(have_route(&placeholder, || there), has_any || there != NO_NETWORK, "{there:?}");
            assert_eq!(have_route(&direct, || there), has_any, "{there:?}");
        }
    }

    /// A program is started once for all transports that the bridges need, and not at all if they need none.
    #[tokio::test]
    async fn programs() {
        let programs = [("a", "/program 1"), ("b", "/program 1"), ("c", "/program 2"), ("unused", "/program 3")];
        let programs = programs.map(|(name, path)| (name.to_string(), path.into())).into();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("pt_state");
        let started = |texts: &[&str], dir| {
            let lines = lines(texts);
            let (all, temporary) = start(choose(&lines, &programs), &programs, dir).unwrap();
            let program = |line: &Line| Some(all[&line.addr].transport.as_ref()?.program.clone());
            (lines.iter().map(program).collect::<Vec<_>>(), temporary)
        };
        let (none, _) = started(&["192.0.2.71:1"], Some(dir.path()));
        assert!(none[0].is_none() && !state.exists());
        for (texts, are_same) in [
            (["a 192.0.2.71:1", "b 192.0.2.72:1"], true),
            (["a 192.0.2.71:1", "a 192.0.2.72:1"], true),
            (["a 192.0.2.71:1", "c 192.0.2.72:1"], false),
        ] {
            let (used, temporary) = started(&texts, Some(dir.path()));
            assert_eq!(Arc::ptr_eq(used[0].as_ref().unwrap(), used[1].as_ref().unwrap()), are_same, "{texts:?}");
            assert!(state.is_dir() && temporary.is_none());
        }

        let (_, temporary) = started(&["a 192.0.2.71:1"], None);
        let path = temporary.as_ref().unwrap().0.clone();
        assert!(path.is_absolute() && path.is_dir());
        #[cfg(unix)]
        for dir in [&path, &state] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700, "{dir:?}");
        }
        drop(temporary);
        assert!(!path.exists());
    }

    /// The client does not start if there is no place for the files of the program.
    #[tokio::test]
    async fn no_place_for_files() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let err = builder(Some(file.path().into()), &lines(&["x 192.0.2.71:1"]), &transports(&["x"]), false);
        assert!(err.err().unwrap().to_string().starts_with("the programs for pluggable transports need a directory: "));
    }

    /// Only bridges get more time whose transport needs it.
    #[tokio::test]
    async fn patience() {
        let dir = tempfile::tempdir().unwrap();
        let texts = [
            "snowflake 192.0.2.71:1",
            "x 192.0.2.72:1",
            "obfs4 192.0.2.73:1",
            "webtunnel 192.0.2.74:1",
            "192.0.2.75:1",
        ];
        let (lines, programs) = (lines(&texts), transports(&["snowflake", "x", "obfs4", "webtunnel"]));
        let (all, _) = start(choose(&lines, &programs), &programs, Some(dir.path())).unwrap();
        let two_minutes = Some(120 * SECOND);
        for (line, want) in lines.iter().zip([two_minutes, two_minutes, None, None, None]) {
            assert_eq!(all[&line.addr].link_to().handshake_timeout, want, "{}", all[&line.addr].name);
        }
    }
}
