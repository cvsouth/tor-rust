//! Clients with bridges. They connect to nothing else.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::ops::Deref;
use std::path::Path;

use x25519_dalek::{PublicKey, StaticSecret};

use super::super::bootstrap::load;
use super::super::bridges::builder;
use super::super::log::{self, testing::Logs};
use super::super::options::Transports;
use super::super::refresh::testing::{MINUTE, midnight};
use super::super::startup::least_wait;
use super::super::testing::DESCRIPTOR;
use super::*;
use crate::bridge;
use crate::cell;
use crate::circpool::Builder as _;
use crate::descriptor::testing::{cert, ed25519_key};
use crate::directory::testing::{key_certs, ok};
use crate::directory::{Cache, PortPolicy};
use crate::internal::clock::{fake, now};
use crate::link::testing::Line;
use crate::pathselect::Guards;

/// The relays in the consensus.
pub(super) const LISTED: [&str; 12] =
    ["Guard", "Guard", "Guard", "Guard", "Exit", "Exit", "Exit", "Exit", "", "", "", ""];

/// A network with bridges, for clients that have some of them. The test fails if any part of a client even
/// tries to connect to something else.
pub(super) struct Bridges {
    network: Arc<Network>,
    pub(super) logs: Logs,
    _clock: fake::Reset,
}

impl Bridges {
    pub(super) fn new(bridges: usize) -> Bridges {
        Bridges::with(bridges, |_| {})
    }

    fn with(bridges: usize, change: impl FnOnce(&mut Network)) -> Bridges {
        let clock = fake::set(midnight());
        let mut network = Network::with_bridges(&LISTED, bridges);
        for exit in &mut network.relays[4..8] {
            microdesc(exit).exit_policy = PortPolicy::parse("accept 80,443");
        }
        // Failures at the same time would count as one.
        *network.line.get_mut().unwrap() = Line { delay: Duration::from_millis(10), ..Line::default() };
        change(&mut network);
        network.publish(&network.consensus_from(now() - 30 * MINUTE));
        Bridges { network: Arc::new(network), logs: Logs::new(), _clock: clock }
    }

    /// Returns a client that keeps its files in `dir`.
    pub(super) fn client(&self, dir: &Path, lines: &[bridge::Line]) -> Client {
        // There is no program for the transport, but the client does not need it to connect here.
        let transports = Transports::from([("x".to_string(), "/x".into())]);
        let mut builder = builder(Some(dir.to_path_buf()), lines, &transports, false).unwrap();
        self.serve(&mut builder);
        Client { builder: Arc::new(builder), network: self.network.clone() }
    }

    /// Puts a consensus of that age into the cache of a client, as from its last run.
    fn cache(&self, dir: &Path, age: Duration, with_microdescs: bool) {
        let (cache, certs) = (Cache::new(Some(dir.to_path_buf())), key_certs());
        let consensus = self.known_consensus_from(now() - age);
        cache.save_key_certs(&certs).unwrap();
        cache.save_consensus(&consensus, &certs).unwrap();
        if with_microdescs {
            cache.save_microdescs(&consensus.relays).unwrap();
        }
    }

    /// Has some of the bridges, which are counted from 0, end each connection, and the others answer.
    fn break_only(&self, broken: &[usize]) {
        let broken = broken.to_vec();
        self.script(move |act| match broken.contains(&(act.entry() - LISTED.len())) {
            true => Reaction::HangUp,
            false => Reaction::Answer,
        });
    }

    /// Returns which bridges clients have tried to connect to since the last call, each once.
    fn tried(&self) -> Vec<usize> {
        let mut tried = Vec::new();
        for act in self.take() {
            let bridge = act.entry() - LISTED.len();
            if matches!(act.what, What::Connect(_)) && !tried.contains(&bridge) {
                tried.push(bridge);
            }
        }
        tried
    }
}

impl Deref for Bridges {
    type Target = Arc<Network>;

    fn deref(&self) -> &Arc<Network> {
        &self.network
    }
}

impl Drop for Bridges {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert_eq!(*self.strays.lock().unwrap(), []);
            assert!(!self.logs.normal().contains("something else than a bridge"), "{}", self.logs.normal());
        }
    }
}

pub(super) struct Client {
    pub(super) builder: Arc<Builder>,
    pub(super) network: Arc<Network>,
}

impl Client {
    /// Does what the program does until it is ready.
    pub(super) async fn start(&self) -> Result<()> {
        let started = self.builder.bootstrap(load(&self.builder.cache)).await;
        started.map_err(|err| self.builder.with_advice(err))
    }

    /// Sends data through an ordinary circuit, and builds one for an onion service.
    pub(super) async fn try_out(&self) -> Result<()> {
        let (circuit, _) = pool_builder(&self.builder).build(Some(80)).await?;
        echo(&circuit).await?;
        build_to(&self.builder, &self.network.relays[9].info().unwrap()).await?;
        Ok(())
    }

    pub(super) async fn start_and_try_out(&self) -> Result<()> {
        self.start().await?;
        self.try_out().await
    }
}

/// Clients try no more bridges than they need to. They used guards before, and leave those as they were.
#[tokio::test(start_paused = true)]
async fn nothing_but_bridges() {
    struct Case {
        /// The age of the consensus of the last run.
        cached: Option<Duration>,
        /// Whether the client has the microdescriptors too.
        complete: bool,
        /// The age of the consensus that the bridges have.
        served: Option<Duration>,
        /// How many of the three bridges do not answer.
        dead: usize,
        /// How many send the descriptor of another one.
        wrong: usize,
        starts: bool,
        works: bool,
    }
    const FRESH: Option<Duration> = Some(Duration::from_secs(30 * 60));
    const EXPIRED: Option<Duration> = Some(Duration::from_secs(4 * 3600));
    const OLD: Option<Duration> = Some(Duration::from_secs(48 * 3600));
    const FIRST: Case =
        Case { cached: None, complete: true, served: FRESH, dead: 0, wrong: 0, starts: true, works: true };
    const FAILS: Case = Case { starts: false, works: false, ..FIRST };
    for (name, case) in [
        ("first start", FIRST),
        ("one dead bridge", Case { dead: 1, ..FIRST }),
        ("two dead bridges", Case { dead: 2, ..FIRST }),
        ("dead bridges only", Case { dead: 3, ..FAILS }),
        ("one bridge with a wrong descriptor", Case { wrong: 1, ..FIRST }),
        ("two bridges with a wrong descriptor", Case { wrong: 2, ..FIRST }),
        ("no new consensus", Case { served: EXPIRED, ..FIRST }),
        ("no consensus of any use", Case { served: OLD, ..FAILS }),
        ("no consensus", Case { served: None, ..FAILS }),
        ("second start", Case { cached: FRESH, ..FIRST }),
        ("second start, dead bridges only", Case { cached: FRESH, dead: 3, works: false, ..FIRST }),
        ("microdescriptors missing", Case { cached: FRESH, complete: false, dead: 1, ..FIRST }),
        ("microdescriptors missing, dead bridges", Case { cached: FRESH, complete: false, dead: 3, ..FAILS }),
        ("expired consensus", Case { cached: EXPIRED, dead: 1, ..FIRST }),
        ("expired consensus, dead bridges", Case { cached: EXPIRED, dead: 3, ..FAILS }),
        ("expired consensus and no new one", Case { cached: EXPIRED, served: EXPIRED, ..FIRST }),
        ("old consensus", Case { cached: OLD, ..FIRST }),
    ] {
        let (bridges, dir) = (Bridges::new(3), tempfile::tempdir().unwrap());
        let file = dir.path().join("guards.json");
        Guards::new(Some(dir.path().to_path_buf())).select(&bridges.consensus()).unwrap();
        let guards = std::fs::read(&file).unwrap();
        if let Some(age) = case.cached {
            bridges.cache(dir.path(), age, case.complete);
        }
        match case.served {
            Some(age) => bridges.publish(&bridges.consensus_from(now() - age)),
            None => *bridges.published.lock().unwrap() = b"nothing".into(),
        }
        *bridges.directory.lock().unwrap() = Box::new(move |network, place, path| {
            let is_wrong = path == DESCRIPTOR && place - LISTED.len() < case.wrong;
            ok(&network.document(if is_wrong { network.relays.len() - 1 } else { place }, path))
        });
        bridges.script(move |act| match act.what {
            What::Connect(_) if act.entry() - LISTED.len() < case.dead => Reaction::Refuse,
            _ => Reaction::Answer,
        });

        let client = bridges.client(dir.path(), &bridges.lines());
        let run = async |works: bool| {
            if !client.builder.consensus().relays.is_empty() {
                let worked = client.try_out().await;
                assert_eq!(worked.is_ok(), works, "{name}: circuits: {worked:?}");
            }
            for _ in 0..2 {
                let _ = client.builder.fetch_consensus().await;
            }
        };
        let started = client.start().await;
        assert_eq!(started.is_ok(), case.starts, "{name}: the start: {started:?}");
        run(case.works).await;
        // It also asks another one if the first has no good consensus.
        let tried = bridges.tried().len();
        assert!(tried <= case.dead + case.wrong + 1 || case.served != FRESH, "{name}: it tried {tried} bridges");
        bridges.break_only(&[0, 1, 2]);
        run(false).await;
        assert_eq!(std::fs::read(&file).unwrap(), guards, "{name}: the guards");
    }
}

/// A client leaves the bridges alone that the user has taken out of the list, also if it used them before.
#[tokio::test(start_paused = true)]
async fn list_changes() {
    let (bridges, dir) = (Bridges::new(3), tempfile::tempdir().unwrap());
    for (i, line) in bridges.lines().into_iter().enumerate() {
        bridges.client(dir.path(), &[line]).start_and_try_out().await.unwrap();
        assert_eq!(bridges.tried(), [i]);
    }
}

/// Dead bridges cost time only at the first start. Later, the client begins with the one that worked last.
#[tokio::test(start_paused = true)]
async fn bridge_that_works_is_remembered() {
    let (bridges, dir) = (Bridges::new(4), tempfile::tempdir().unwrap());
    let run = async || {
        let client = bridges.client(dir.path(), &bridges.lines());
        client.start().await.unwrap();
        if client.try_out().await.is_err() {
            client.try_out().await.unwrap(); // There are more dead bridges than attempts for one circuit
        }
        bridges.tried()
    };
    bridges.break_only(&[1, 2, 3]);
    run().await;
    for _ in 0..5 {
        assert_eq!(run().await, [0]);
    }
    bridges.break_only(&[0, 2, 3]);
    assert_eq!(run().await[0], 0);
    for _ in 0..5 {
        assert_eq!(run().await, [1]);
    }
}

/// As from C Tor, a bridge gets one connection, on which the client asks for the descriptor first, without
/// knowing the onion key. This one has an IPv6 address, which is not in its descriptor.
#[tokio::test(start_paused = true)]
async fn used_like_by_ctor() {
    let consensus = "/tor/status-vote/current/consensus-microdesc";
    let first_start = [DESCRIPTOR, consensus, "/tor/keys/all", "/tor/micro/d/", DESCRIPTOR];
    for want in [&first_start[..], &[DESCRIPTOR, DESCRIPTOR]] {
        let (bridges, dir) = (Bridges::new(1), tempfile::tempdir().unwrap());
        let addr = "[2001:db8::1]:443".parse().unwrap();
        bridges.addresses.lock().unwrap().insert(addr, LISTED.len());
        if want.len() < first_start.len() {
            bridges.cache(dir.path(), 30 * MINUTE, true);
        }
        let client = Arc::new(bridges.client(dir.path(), &[bridge::Line { addr, ..bridges.lines().remove(0) }]));
        client.start().await.unwrap();
        let used = at_once(10, || {
            let client = client.clone();
            Box::pin(async move { client.try_out().await })
        });
        assert!(used.await.iter().all(Result::is_ok));
        fake::jump(jiff::SignedDuration::from_hours(3)); // Then the descriptor is old
        for _ in 0..2 {
            client.builder.select_first_hop(&client.builder.consensus()).await.unwrap();
        }
        tokio::time::sleep(SECOND).await; // It does not wait for the new one

        let acts = bridges.take();
        let requests = acts.iter().filter(|act| act.path.len() == 1).filter_map(|act| match &act.what {
            What::Request(request) => Some(request),
            _ => None,
        });
        let requests: Vec<_> = requests.collect();
        assert_eq!(requests.len(), want.len(), "{requests:?}");
        for (request, want) in requests.into_iter().zip(want) {
            assert!(request.starts_with(&format!("GET {want}")), "{request}, not {want}");
            assert!(request.contains("\r\nHost: [2001:db8::1]:443\r\n"), "{request}");
        }
        let creates = acts.iter().filter_map(|act| match act.what {
            What::Create(command) => Some(command),
            _ => None,
        });
        let creates: Vec<_> = creates.collect();
        assert!(creates[0] == cell::CREATE_FAST && !creates[1..].contains(&cell::CREATE_FAST), "{creates:?}");
        assert_eq!(bridges.connections(), 1);
    }
}

/// A client that needs nothing else from its bridges at the start also turns to another one if the first
/// does not send its own descriptor.
#[tokio::test(start_paused = true)]
async fn wrong_descriptor_at_second_start() {
    let (bridges, dir) = (Bridges::new(2), tempfile::tempdir().unwrap());
    bridges.cache(dir.path(), 30 * MINUTE, true);
    let client = bridges.client(dir.path(), &bridges.lines());
    let first = client.builder.guards.due_bridges()[0].addr;
    *bridges.directory.lock().unwrap() = Box::new(move |network, place, path| {
        let is_wrong = path == DESCRIPTOR && first == network.relays[place].ipv4.into();
        let other = 2 * LISTED.len() + 1 - place;
        ok(&network.document(if is_wrong { other } else { place }, path))
    });
    client.start_and_try_out().await.unwrap();
    assert_eq!(bridges.tried().len(), 2);
}

/// A client goes on with a bridge that has another onion key than its descriptor said, and does not turn to
/// another one, unless the bridge goes on sending the old descriptor.
#[tokio::test(start_paused = true)]
async fn onion_key_changes() {
    let (bridges, dir) = (Bridges::new(2), tempfile::tempdir().unwrap());
    let client = bridges.client(dir.path(), &bridges.lines());
    client.start_and_try_out().await.unwrap();
    let used = bridges.tried()[0];
    let change_key = || {
        let key = StaticSecret::random();
        std::mem::replace(&mut bridges.onion_keys.lock().unwrap()[LISTED.len() + used], key)
    };
    for restarts in [true, false, true] {
        change_key();
        if restarts {
            bridges.restart().await;
        }
        client.try_out().await.unwrap();
        assert_eq!(bridges.tried(), [used]); // It takes a new connection in either case
    }

    let former = PublicKey::from(&change_key()).to_bytes();
    *bridges.describe.lock().unwrap() = Box::new(move |place, descriptor| {
        if place == LISTED.len() + used {
            descriptor.ntor_key = former;
        }
    });
    let _ = client.try_out().await; // It takes more attempts than there are for one circuit
    client.try_out().await.unwrap();
    assert_eq!(bridges.tried(), [used, 1 - used]);
}

/// A client uses no relay but the one in the line. If the line does not say who that is, it is the first one
/// that answers.
#[tokio::test(start_paused = true)]
async fn identity() {
    let (bridges, dir) = (Bridges::new(2), tempfile::tempdir().unwrap());
    let mut line = bridges.lines().remove(0);
    line.rsa_id.as_mut().unwrap()[19] ^= 1;
    bridges.client(dir.path(), &[line.clone()]).start().await.unwrap_err();
    assert_eq!(bridges.count(|act| matches!(act.what, What::Request(_))), 0);

    (line.addr, line.rsa_id) = ("192.0.2.99:443".parse().unwrap(), None);
    let leads_to = |bridge| bridges.addresses.lock().unwrap().insert(line.addr, LISTED.len() + bridge);
    leads_to(0);
    let client = bridges.client(dir.path(), &[line.clone()]);
    bridges.take();
    client.start_and_try_out().await.unwrap();
    assert_eq!(bridges.count(|act| matches!(act.what, What::Connect(_))), 1);
    leads_to(1);
    bridges.restart().await;
    client.try_out().await.unwrap_err();
    leads_to(0);
    let bridge = client.builder.bridges.as_ref().unwrap().get(line.addr).unwrap();
    bridge.open_link(&client.builder.links).await.unwrap();
}

/// The other relays of a circuit are not in the family or the network of the bridge.
#[tokio::test(start_paused = true)]
async fn paths_avoid_bridge() {
    let family =
        |n| format!("ed25519:{}", data_encoding::BASE64_NOPAD.encode(ed25519_key(n).verifying_key().as_bytes()));
    let (bridges, dir) = (
        Bridges::with(1, |network| {
            for i in [4, 5, 8] {
                microdesc(&mut network.relays[i]).family_ids = vec![family(i as u8)];
            }
        }),
        tempfile::tempdir().unwrap(),
    );
    *bridges.describe.lock().unwrap() = Box::new(|_, descriptor| {
        let certs = [4, 5, 8].map(|n| cert("FAMILY CERT", 12, 24, &descriptor.identity, &ed25519_key(n)));
        descriptor.items = certs.map(|cert| format!("family-cert\n{cert}")).concat();
    });
    let [a, b, ..] = bridges.relays[6].ipv4.ip().octets();
    let addr = SocketAddr::from(([a, b, 9, 9], 443));
    bridges.addresses.lock().unwrap().insert(addr, LISTED.len());
    let client = bridges.client(dir.path(), &[bridge::Line { addr, ..bridges.lines().remove(0) }]);
    client.start().await.unwrap();
    bridges.take();
    for _ in 0..100 {
        let _ = pool_builder(&client.builder).build(Some(80)).await.unwrap();
    }
    let paths = bridges.take_paths();
    assert!(paths.iter().all(|path| path.len() == 3 && path[2] == 7), "{paths:?}");
    // It uses no guard as a middle relay, as there are few of them.
    assert_eq!(paths.iter().map(|path| path[1]).collect::<HashSet<_>>(), HashSet::from([9, 10, 11]));
}

/// Neither the logs nor errors say which bridges the user has, whether these work or not.
#[tokio::test(start_paused = true)]
async fn bridges_are_secret() {
    let bridges = Bridges::new(5);
    let mut lines = bridges.lines();
    lines[2].rsa_id.as_mut().unwrap()[0] ^= 1;
    lines[3].rsa_id = None;
    for (i, line) in lines.iter().enumerate() {
        let hex = |id: &[u8]| data_encoding::HEXLOWER.encode(&id[..4]);
        let relay = bridges.relays[LISTED.len() + i].clone();
        let ed25519_id = relay.ed25519_id().unwrap();
        let secrets = [
            line.addr.to_string(),
            line.addr.ip().to_string(),
            hex(&relay.rsa_id),
            hex(&lines[2].rsa_id.unwrap()),
            hex(&ed25519_id),
            data_encoding::BASE64.encode(&ed25519_id)[..8].to_lowercase(),
            hex(&relay.info().unwrap().ntor_key),
        ];

        log::set_bridges(super::super::bridges::secrets(std::slice::from_ref(line)));
        let mut logs = Logs::new();
        bridges.script(move |act| match act.what {
            What::Connect(_) if i == 0 => Reaction::Refuse,
            _ if i == 1 => Reaction::HangUp,
            _ => Reaction::Answer,
        });
        let dir = tempfile::tempdir().unwrap();
        let client = bridges.client(dir.path(), std::slice::from_ref(line));
        let mut errors = vec![format!("{line} {line:?} {lines:?}")];
        let started = client.start().await;
        assert_eq!(started.is_ok(), i >= 3, "bridge {i}: {started:?}");
        errors.push(format!("{started:?}"));
        if i >= 3 {
            client.try_out().await.unwrap();
        }
        bridges.break_only(&[i]);
        for _ in 0..2 {
            let err = client.builder.fetch_consensus().await.unwrap_err();
            errors.push(format!("{err} {err:?}"));
        }
        // Such an error names the addresses at both ends.
        tracing::warn!(error = %format!("read tcp 198.51.100.7:50000->{}: reset", line.addr), "failed");

        let (normal, debug) = (logs.normal(), logs.debug());
        for (name, text) in [("output", &normal), ("debug log", &debug), ("errors", &errors.concat())] {
            let text = text.to_lowercase();
            for secret in &secrets {
                assert!(!text.contains(secret), "the {name} of bridge {i} has {secret}:\n{text}");
            }
            assert!(name == "errors" || text.contains("bridge 1"), "the {name} does not name the bridge:\n{text}");
            assert!(!text.contains("something else"), "{text}");
        }
    }
}

/// The client does not say that no bridge works before all have been tried, or if one works.
#[tokio::test(start_paused = true)]
async fn advice_is_right() {
    const FAILURE: &str = "failure";
    let (bridges, dir) = (Bridges::new(2), tempfile::tempdir().unwrap());
    let says = |builder: &Builder| builder.with_advice(crate::error::Error::msg(FAILURE)).to_string();
    let client = bridges.client(dir.path(), &bridges.lines());
    client.start_and_try_out().await.unwrap();
    assert_eq!(says(&client.builder), FAILURE);

    let dir = tempfile::tempdir().unwrap();
    let Client { builder, .. } = bridges.client(dir.path(), &bridges.lines());
    let (mut servers, hops) = (builder.direct_servers(), builder.guards.due_bridges());
    builder.guards.failed(&hops[0], Instant::now());
    assert_eq!(says(&builder), FAILURE, "the other bridge was not tried");
    builder.guards.failed(&hops[1], Instant::now());
    let text = says(&builder);
    assert!(text.starts_with("none of the bridges works. ") && text.ends_with("(failure)"), "{text}");
    servers[0].circuit().await.unwrap();
    assert_eq!(says(&builder), FAILURE);
}

/// The user learns what to do when no bridge works, at the start and later.
#[tokio::test(start_paused = true)]
async fn advice_without_bridges() {
    let (bridges, dir) = (Bridges::new(2), tempfile::tempdir().unwrap());
    bridges.script(|_| Reaction::Refuse);
    let has_advice = |text: &str| {
        text.contains("none of the bridges works. If this computer is online, ")
            && text.contains("https://bridges.torproject.org")
    };
    let err = bridges.client(dir.path(), &bridges.lines()).start().await.unwrap_err();
    assert!(has_advice(&err.to_string()), "{err}");

    assert!(!has_advice(&bridges.logs.normal()), "{}", bridges.logs.normal());
    bridges.cache(dir.path(), 30 * MINUTE, true);
    let client = bridges.client(dir.path(), &bridges.lines());
    client.start().await.unwrap();
    client.try_out().await.unwrap_err();
    assert!(has_advice(&bridges.logs.normal()), "{}", bridges.logs.normal());
}

/// The bridges are asked again soon after they have all failed. The client waits less than others at first.
#[tokio::test(start_paused = true)]
async fn retries() {
    let (bridges, dir) = (Bridges::new(1), tempfile::tempdir().unwrap());
    let client = bridges.client(dir.path(), &bridges.lines());
    let start = Instant::now();
    let mut waits = Vec::new();
    while waits.len() < 10 {
        let due = client.builder.guards.due_bridges();
        assert_eq!(due.len(), 1, "after waiting for {waits:?}");
        client.builder.guards.failed(&due[0], Instant::now());
        waits.push(least_wait(true, start.elapsed()));
        tokio::time::sleep(waits[waits.len() - 1]).await;
    }
    assert!(waits[0] == SECOND && waits.is_sorted() && waits[9] == 10 * SECOND, "{waits:?}");
}
