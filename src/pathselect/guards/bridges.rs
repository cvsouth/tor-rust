//! The bridges that the user has set take the place of guards.
//!
//! As in C Tor their order is random and stays the same, except that those which were used come
//! first, and the rules for failures and for dropping old ones are those for guards. There are two
//! differences. The client may try all of them at any time: they are the choice of the user, so
//! nobody can lead the client to a bridge of theirs by making the others fail. And failures are
//! remembered across restarts: guards that are gone disappear from the consensus, but bridges stay
//! in the user's list.
//!
//! They have a file of their own, so the guards are the same as before when the user no longer
//! needs bridges.
//!
//! A bridge can create circuits and still be of no use, if it does not get through to other
//! relays. C Tor keeps such a dead end for ever. This client treats it as one that fails.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;
use std::{fs, io};

use rand::seq::SliceRandom;
use sha1::{Digest, Sha1};
use tokio::time::Instant;
use tracing::warn;

use super::{Failure, FirstHop, Guard, Guards, Kind, OUTAGE_RETRY, Outcome, Source, State};
use crate::directory::{Consensus, Relay, RelayFlags};
use crate::error::{Context, Result};

const FILE: &str = "bridges.json";

/// How many relays a bridge must have failed to extend circuits to, without a success in between,
/// to count as a dead end. If they are fewer, it can be their fault. It is not more because a
/// client that only visits onion services has just as many second relays.
const DEAD_END_RELAYS: usize = 4;

/// How long the client remembers that a bridge was a dead end.
const DEAD_END_MEMORY: Duration = Duration::from_secs(24 * 60 * 60);

/// What is known of how a bridge extends circuits.
#[derive(Default)]
pub(super) struct Extends {
    /// When it last did.
    worked: Option<Instant>,
    /// The relays that it has failed to extend circuits to since then.
    missed: Vec<[u8; 20]>,
    /// When it last turned out to be a dead end, and how long it was left alone then. A success
    /// does not reset this.
    dead_end: Option<(Instant, Duration)>,
}

/// Returns what a bridge has in place of the identity of a guard, because the client may not know
/// that. As in C Tor, bridges are told apart by their address.
pub(super) fn id(addr: SocketAddr) -> [u8; 20] {
    Sha1::digest(addr.to_string()).into()
}

/// Returns a relay of which only the address is known.
fn unknown(addr: SocketAddr) -> Relay {
    let (ipv4, ipv6) = match addr {
        SocketAddr::V4(addr) => (addr, None),
        SocketAddr::V6(addr) => (SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), Some(addr)),
    };
    Relay {
        nickname: String::new(),
        rsa_id: [0; 20],
        ipv4,
        ipv6,
        flags: RelayFlags::default(),
        bandwidth: 0,
        microdesc_digest: None,
        microdesc: None,
    }
}

/// Adds the bridges that are not in the sample yet.
pub(super) fn add(sample: &mut Vec<Guard>, bridges: &HashMap<[u8; 20], Relay>) {
    let is_new = |id: &[u8; 20]| sample.iter().all(|bridge| bridge.identity != *id);
    let new = bridges.iter().filter(|(id, _)| is_new(id));
    let mut new: Vec<Guard> = new.map(|(id, relay)| Guard::new(*id, relay.clone())).collect();
    new.shuffle(&mut rand::rng());
    sample.append(&mut new);
}

impl Guards {
    /// Has the client use these bridges instead of guards. It works like [`Guards::new`]. The
    /// relays that [`Guards::select`] returns have nothing but the address of a bridge then, and
    /// the consensus can be an empty one.
    pub(crate) fn with_bridges(dir: Option<PathBuf>, bridges: &[SocketAddr]) -> Guards {
        let bridges = bridges.iter().map(|addr| (id(*addr), unknown(*addr))).collect();
        // The file has as many as the user has set in the last weeks.
        let guards = Guards::open(dir, FILE, usize::MAX, Source::Bridges(bridges));
        let mut state = guards.state.lock().unwrap();
        state.update(&Consensus::default());
        // Those that were failing at the end of the last run wait until the others have been tried.
        let now = Instant::now();
        let at = now.checked_sub(OUTAGE_RETRY).unwrap_or(now);
        for bridge in state.sample.iter_mut().filter(|bridge| !bridge.leave_alone.is_zero()) {
            let failure = Failure { kind: Kind::NoCircuit, since: now, at, delay: bridge.leave_alone, own: true };
            bridge.outcome = Outcome::Failed(failure);
        }
        drop(state);
        guards
    }

    /// Returns the bridges that the client may try now, in the order in which [`Guards::select`]
    /// would return them if each one fails.
    pub(crate) fn due_bridges(&self) -> Vec<FirstHop> {
        let mut state = self.state.lock().unwrap();
        state.save();
        state.due().collect()
    }

    /// Reports that the bridge has extended a circuit to a second relay. It does nothing for
    /// guards, like [`Guards::cannot_extend`] and [`Guards::extending`].
    pub(crate) fn extended(&self, hop: &FirstHop) {
        let mut state = self.state.lock().unwrap();
        let Some(i) = state.find_bridge(hop) else { return };
        let bridge = &mut state.sample[i];
        let now = Instant::now();
        bridge.extends.worked = Some(now);
        bridge.extends.missed.clear();
        if bridge.dead_end {
            (bridge.dead_end, bridge.leave_alone) = (false, Duration::ZERO);
            bridge.outcome = Outcome::Worked(now);
        }
    }

    /// Reports that the bridge has not extended a circuit to a second relay, which was asked for
    /// at the given time. Only report what can be the bridge's fault: not that the second relay
    /// has refused, or that the link to the bridge has failed.
    pub(crate) fn cannot_extend(&self, hop: &FirstHop, second: &[u8; 20], began: Instant) {
        let mut state = self.state.lock().unwrap();
        let Some(i) = state.find_bridge(hop) else { return };
        let Guard { dead_end, extends, .. } = &mut state.sample[i];
        if *dead_end || extends.worked.is_some_and(|at| began <= at) || extends.missed.contains(second) {
            return;
        }
        extends.missed.push(*second);
        if extends.missed.len() < DEAD_END_RELAYS {
            return;
        }
        // The client must not go back and forth all the time.
        let last = extends.dead_end.filter(|(at, _)| at.elapsed() < DEAD_END_MEMORY);
        state.avoid_dead_end(i, last.map_or(Duration::ZERO, |(_, delay)| delay));
        warn!("a bridge does not get through to other relays");
    }

    /// Reports that the client is about to extend a circuit from the bridge. If that is a dead
    /// end, this one circuit shows whether it still is. The others go over other bridges.
    pub(crate) fn extending(&self, hop: &FirstHop) {
        let mut state = self.state.lock().unwrap();
        let Some(i) = state.find_bridge(hop).filter(|i| state.sample[*i].dead_end) else { return };
        if let Some(last) = state.sample[i].failure() {
            state.avoid_dead_end(i, last.delay.max(last.at.elapsed()));
        }
    }

    /// Reports whether the bridge is a dead end and another one that is not has extended a circuit
    /// since this one last did. The client then has better circuits than those over this bridge,
    /// which may no longer get through either, without any sign of it.
    pub(crate) fn superseded(&self, hop: &FirstHop) -> bool {
        let state = self.state.lock().unwrap();
        let Some(i) = state.find_bridge(hop) else { return false };
        let bridge = &state.sample[i];
        let is_better = |other: &Guard| !other.dead_end && other.extends.worked > bridge.extends.worked;
        bridge.dead_end && state.sample.iter().any(is_better)
    }

    /// Reports whether the client can connect to one of the bridges, or could when it last tried,
    /// but does not get through to other relays from there.
    pub(crate) fn dead_ends(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.reachable().any(|(i, _)| state.sample[i].failure().is_some_and(|failure| failure.kind == Kind::DeadEnd))
    }

    /// Reports whether all bridges have failed and none has worked since.
    pub(crate) fn bridges_fail(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.reachable().all(|(i, _)| state.sample[i].failure().is_some())
    }

    /// Reports whether guards with the same directory have used bridges, and
    /// [`Guards::forget_bridges`] was not called since then. If it is not sure, the answer is yes.
    pub(crate) fn used_bridges(&self) -> bool {
        self.dir.as_ref().is_some_and(|dir| dir.join(FILE).try_exists().unwrap_or(true))
    }

    /// Notes that the client uses bridges, and reports whether [`Guards::used_bridges`] will know
    /// that at the next start.
    pub(crate) fn remember_bridges(&self) -> bool {
        self.state.lock().unwrap().save();
        self.used_bridges()
    }

    /// Removes what is known of the bridges that were used before.
    pub(crate) fn forget_bridges(&self) -> Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let path = dir.join(FILE);
        match fs::remove_file(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result.with_context(|| format!("remove {}", path.display())),
        }
    }
}

impl State {
    /// Finds the bridge that a report is about. There is none if the client uses guards.
    fn find_bridge(&self, hop: &FirstHop) -> Option<usize> {
        self.find(None, hop.addr)
    }

    /// Has the client prefer other bridges, for longer than the time `waited`, for which it has
    /// done so before.
    fn avoid_dead_end(&mut self, i: usize, waited: Duration) {
        let delay = self.sample[i].failure().map_or(Duration::ZERO, |failure| failure.delay);
        let delay = self.fail(i, Kind::DeadEnd, delay, waited);
        let bridge = &mut self.sample[i];
        bridge.dead_end = true;
        bridge.extends.missed.clear();
        bridge.extends.dead_end = Some((Instant::now(), delay));
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::sleep;

    use super::super::USED_LIFETIME;
    use super::super::testing::*;
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn keep_order() {
        let mut client = Client::with_bridges(6);
        assert_eq!(client.due(), [0, 1, 2, 3, 4, 5]);
        client.bridges.reverse();
        client.restart();
        assert_eq!(client.due(), [0, 1, 2, 3, 4, 5]);

        // One that was used comes first from then on. The others stay in their order.
        client.works = Box::new(|_, bridge| bridge == 2);
        assert_eq!(client.keep_connecting(MINUTE).await, Some(2));
        assert_eq!(client.tried, [0, 1, 2]);
        client.restart();
        assert_eq!(client.due(), [2, 0, 1, 3, 4, 5]);

        // New ones come last. One that is missing for some time gets its place back.
        let missing = client.hop(0).addr;
        client.bridges.retain(|addr| *addr != missing);
        client.bridges.push(([198, 51, 100, 1], 9001).into());
        client.restart();
        assert_eq!(client.due(), [2, 1, 3, 4, 5, 6]);
        client.bridges.push(missing);
        client.restart();
        assert_eq!(client.due(), [2, 0, 1, 3, 4, 5, 6]);
    }

    /// Clients with the same list do not all use the same bridge, and it does not matter which
    /// version of IP it has an address for.
    #[tokio::test(start_paused = true)]
    async fn random_order() {
        let mut first = HashMap::new();
        for _ in 0..400 {
            let due = Guards::with_bridges(None, &bridge_addrs(4)).due_bridges();
            *first.entry(due[0].addr).or_insert(0) += 1;
        }
        // 100 are expected, with a standard deviation of 9.
        assert!(first.len() == 4 && first.values().all(|clients| (50..=150).contains(clients)), "{:?}", first.values());
    }

    /// With guards, a client would wait longer and longer before it turns to new ones.
    #[tokio::test(start_paused = true)]
    async fn try_all() {
        let mut client = Client::with_bridges(20);
        client.works = Box::new(|_, bridge| bridge == 19);
        let start = Instant::now();
        for _ in 0..20 {
            let _ = client.connect().await;
        }
        assert_eq!(client.tried, (0..20).collect::<Vec<_>>());
        assert_eq!(start.elapsed(), 19 * client.timeout);
    }

    /// A dead bridge does not hold up every start, also if it was the one that the client used.
    /// When it works again, the client returns to it.
    #[tokio::test(start_paused = true)]
    async fn remember_failures() {
        let mut client = Client::with_bridges(3);
        assert_eq!(client.connect().await, Ok(0));
        client.works = Box::new(|_, bridge| bridge != 0);
        // The first failure can be an outage. The next one, while another bridge works, cannot.
        client.run(MINUTE, SECOND).await;
        for _ in 0..5 {
            client.restart();
            assert_eq!((client.connect().await, client.connect().await), (Ok(1), Ok(1)));
        }

        // If the others fail, there is no reason to wait.
        client.restart();
        client.works = Box::new(|_, _| false);
        for bridge in [1, 2, 0] {
            assert_eq!(client.connect().await, Err(Some(bridge)));
        }

        client.works = Box::new(|_, _| true);
        client.restart();
        client.wait_for(Ok(0)).await;
        client.due(); // This saves them
        client.restart();
        assert_eq!(client.connect().await, Ok(0));
    }

    /// The client goes on trying all bridges while none works, but soon not more often than it
    /// tries guards. An outage does not count against a bridge.
    #[tokio::test(start_paused = true)]
    async fn outage() {
        let mut client = Client::with_bridges(3);
        client.timeout = SECOND;
        assert_eq!(client.connect().await, Ok(0));
        assert!(!client.guards.bridges_fail());
        client.works = Box::new(|_, _| false);
        for bridge in 0..3 {
            assert_eq!(client.connect().await, Err(Some(bridge)));
            assert_eq!(client.guards.bridges_fail(), bridge == 2);
        }
        assert_eq!(client.connect().await, Err(Some(0)), "the first retry is soon");
        client.run(MINUTE, SECOND).await;
        client.tried.clear();
        client.run(MINUTE, SECOND).await;
        for bridge in 0..3 {
            let tries = client.tried.iter().filter(|tried| **tried == bridge).count();
            assert!((4..=6).contains(&tries), "{tries} attempts in a minute");
        }

        client.works = Box::new(|_, _| true);
        sleep(OUTAGE_RETRY).await;
        client.run(5 * SECOND, SECOND).await;
        assert_eq!(client.connect().await, Ok(0));
        assert!(!client.guards.bridges_fail());
        client.restart();
        assert_eq!(client.due(), [0, 1, 2]);
        assert!(!fs::read_to_string(client.file(FILE)).unwrap().contains("leave_alone"));

        // The time between two attempts grows by half each time.
        let mut client = Client::with_bridges(1);
        client.timeout = Duration::ZERO;
        client.works = Box::new(|_, _| false);
        client.run(30 * SECOND, SECOND / 10).await;
        assert!((8..=10).contains(&client.tried.len()), "{} attempts in 30 seconds", client.tried.len());
    }

    /// It makes no difference for bridges whether there is IPv4, or that this changes: neither to
    /// which one the client uses, nor to what it knows about them.
    #[tokio::test(start_paused = true)]
    async fn any_version() {
        for (over_ipv6, changes) in [(false, false), (true, false), (false, true)] {
            let mut client = Client::with_bridges(6);
            client.timeout = SECOND;
            client.works = Box::new(|_, bridge| bridge == 5);
            for i in 0..20 {
                client.set_over_ipv6(over_ipv6 || changes && i % 2 == 0);
                let _ = client.connect().await;
                sleep(SECOND).await;
            }
            // This was less time than after which the client tries the dead ones again.
            assert_eq!(client.tried[..6], [0, 1, 2, 3, 4, 5]);
            assert!(client.tried[6..].iter().all(|bridge| *bridge == 5), "{:?}", client.tried);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent() {
        let mut client = Client::with_bridges(2);
        for _ in 0..2 {
            assert_eq!(client.connect().await, Ok(0));
            let opened = Instant::now();
            sleep(SECOND).await;
            client.silent(0, opened);
        }
        assert_eq!(client.connect().await, Ok(1));
    }

    /// Bridges are drawn again after the same time as guards, but not if the clock may be wrong.
    #[tokio::test(start_paused = true)]
    async fn expire() {
        let mut client = Client::with_bridges(8);
        assert_eq!(client.connect().await, Ok(0));
        sleep(USED_LIFETIME.unsigned_abs() + DAY).await;
        client.guards.select(&Consensus::default()).ok().unwrap();
        assert_eq!(client.due(), [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(client.connect().await, Ok(1));
        assert_eq!(client.due(), [1, 2, 3, 4, 5, 6, 7, 0]);
    }

    /// The client has the same guards after it has used bridges.
    #[tokio::test(start_paused = true)]
    async fn leave_guards_alone() {
        let mut client = Client::with_dir(60);
        assert_eq!(client.connect().await, Ok(0));
        let sample = client.sample();
        let before = fs::read(client.file("guards.json")).unwrap();

        client.bridges = bridge_addrs(3);
        client.restart();
        client.run(4 * DAY, HOUR).await;
        assert_eq!(fs::read(client.file("guards.json")).unwrap(), before);

        client.bridges.clear();
        client.restart();
        assert_eq!(client.connect().await, Ok(0));
        assert_eq!(client.sample(), sample);
    }

    /// The file can have many bridges, and does not give away their addresses.
    #[tokio::test(start_paused = true)]
    async fn many_bridges() {
        let mut client = Client::with_bridges(200);
        client.restart();
        assert_eq!(client.due(), (0..200).collect::<Vec<_>>());
        let path = client.file(FILE);
        let content = fs::read_to_string(&path).unwrap();
        assert!(!content.contains("192.0.2") && !content.contains("2001:db8"));
        fs::write(&path, &content[..content.len() / 2]).unwrap();
        client.restart();
        assert_eq!(client.due().len(), 200, "after the file was damaged");
    }

    /// tor-go has written this file. It tells the bridges apart in the same way.
    #[tokio::test(start_paused = true)]
    async fn file_of_tor_go() {
        let mut client = Client::with_bridges(4);
        client.bridges = ["192.0.2.1:443", "[2001:db8::2]:443", "192.0.2.3:443", "[2001:db8::4]:443"]
            .map(|addr| addr.parse().unwrap())
            .to_vec();
        fs::write(client.file(FILE), include_str!("../../../testdata/bridges.json")).unwrap();
        client.restart();
        let due = |client: &Client| client.guards.due_bridges().iter().map(|hop| hop.addr).collect::<Vec<_>>();
        // The first and the last one here come first in the file, but were failing.
        let expected = [1, 2, 0, 3].map(|bridge| client.bridges[bridge]);
        assert_eq!(due(&client), expected);
        for addr in expected {
            assert!(client.guards.succeeded(&FirstHop { relay: unknown(addr), addr }));
        }
        client.restart();
        assert_eq!(due(&client), [3, 1, 2, 0].map(|bridge| client.bridges[bridge]), "only the first is a dead end");
    }

    /// A client that has used bridges must not connect to guards at the next start only because
    /// the user has forgotten the bridges.
    #[tokio::test(start_paused = true)]
    async fn remember_that_there_were_bridges() {
        let dir = tempfile::tempdir().unwrap();
        let in_dir = |name: &str| Some(dir.path().join(name));
        let bridges = bridge_addrs(2);
        let guards = Guards::new(in_dir("a"));
        assert!(!guards.used_bridges());
        guards.forget_bridges().unwrap();

        let client = Guards::with_bridges(in_dir("a"), &bridges);
        assert!(!guards.used_bridges(), "not before the client says so");
        assert!(client.remember_bridges() && guards.used_bridges());
        assert!(client.remember_bridges(), "nothing has changed since then");
        guards.forget_bridges().unwrap();
        assert!(!guards.used_bridges());

        // If this cannot be saved, the user has to know.
        assert!(!Guards::with_bridges(None, &bridges).remember_bridges());
        fs::write(dir.path().join("b"), "").unwrap();
        assert!(Guards::new(in_dir("b")).used_bridges(), "it is not certain that there were none");
        assert!(Guards::new(in_dir("b")).forget_bridges().is_err());
    }

    /// The client leaves a bridge alone from which it does not get through to other relays.
    #[tokio::test(start_paused = true)]
    async fn dead_end() {
        let mut client = Client::with_bridges(2);
        assert_eq!(client.extend(&[]).await, Ok(0));
        for _ in 0..DEAD_END_RELAYS {
            assert!(!client.guards.dead_ends());
            assert_eq!(client.extend(&[0]).await, Err(Some(0)));
        }
        assert!(client.guards.dead_ends());
        assert!(!client.guards.bridges_fail(), "the client has not tried the second bridge");
        for _ in 0..5 {
            assert_eq!(client.extend(&[0]).await, Ok(1));
        }
    }

    /// The client also leaves such a bridge alone after a restart, and returns to it when it
    /// gets through again.
    #[tokio::test(start_paused = true)]
    async fn dead_end_returns() {
        let mut client = Client::with_bridges(2);
        for _ in 0..=DEAD_END_RELAYS {
            let _ = client.extend(&[0]).await;
        }
        client.restart();
        assert_eq!(client.extend(&[0]).await, Ok(1));

        let start = Instant::now();
        while client.extend(&[]).await != Ok(0) {
            // The client can still get directory documents from it. That shows nothing.
            assert!(client.guards.succeeded(&client.hop(0)));
            sleep(SECOND).await;
        }
        assert!((15 * SECOND..10 * MINUTE).contains(&start.elapsed()), "it returned after {:?}", start.elapsed());
        client.guards.extending(&client.hop(0));
        assert_eq!(client.connect().await, Ok(0), "another circuit is being extended");
        client.due(); // This saves them
        client.restart();
        assert_eq!(client.extend(&[]).await, Ok(0));
        assert!(!client.guards.dead_ends());
    }

    /// Circuits over a bridge are no longer to be used while it is a dead end and another bridge
    /// has turned out to be better.
    #[tokio::test(start_paused = true)]
    async fn superseded() {
        let mut client = Client::with_bridges(3);
        let superseded = |client: &Client| [0, 1, 2].map(|bridge| client.guards.superseded(&client.hop(bridge)));
        for _ in 0..DEAD_END_RELAYS {
            assert_eq!(client.extend(&[0]).await, Err(Some(0)));
        }
        assert_eq!(superseded(&client), [false; 3], "there is nothing better yet");
        assert_eq!(client.extend(&[0]).await, Ok(1));
        assert_eq!(superseded(&client), [true, false, false]);
        for _ in 0..DEAD_END_RELAYS {
            assert_eq!(client.extend(&[0, 1]).await, Err(Some(1)));
        }
        assert_eq!(superseded(&client), [false; 3], "the better one is a dead end too");
        assert_eq!(client.extend(&[0, 1]).await, Ok(2));
        assert_eq!(superseded(&client), [true, true, false]);
        while client.extend(&[1]).await != Ok(0) {
            sleep(SECOND).await;
        }
        assert_eq!(superseded(&client), [false, true, false]);
    }

    /// The client remembers for a day that a bridge was a dead end. If it turns out to be one again,
    /// the client leaves it alone for longer.
    #[tokio::test(start_paused = true)]
    async fn dead_end_again() {
        let client = Client::with_bridges(1);
        let hop = client.hop(0);
        for (later, grows) in [(Duration::ZERO, false), (DAY - SECOND, true), (DAY, false)] {
            client.guards.extended(&hop);
            sleep(later).await;
            for relay in 1..=DEAD_END_RELAYS {
                client.guards.cannot_extend(&hop, &[relay as u8; 20], Instant::now() + SECOND);
            }
            assert_eq!(client.failure(0).unwrap().delay > 30 * SECOND, grows, "{later:?} later");
        }
    }

    /// The client does not go back and forth between two bridges if the first one is a dead end,
    /// always or most of the time.
    #[tokio::test(start_paused = true)]
    async fn do_not_flap() {
        for works in [0, 1, 7] {
            let mut client = Client::with_bridges(2);
            let (start, mut failed) = (Instant::now(), 0);
            while start.elapsed() < DAY {
                let gets_through = start.elapsed().as_secs() / 60 % 10 < works;
                failed += usize::from(client.extend(if gets_through { &[] } else { &[0] }).await.is_err());
                sleep(29 * SECOND).await;
            }
            // In a simulation of 20,000 days there were between 13 and 252.
            let expected = DEAD_END_RELAYS..=400;
            assert!(expected.contains(&failed), "{failed} circuits failed in a day; {works} of 10 minutes were good");
        }
    }

    /// If the client gets through from none of the bridges, it goes on trying, with one circuit at
    /// a time. It does not wait long afterwards.
    #[tokio::test(start_paused = true)]
    async fn only_dead_ends() {
        let mut client = Client::with_bridges(2);
        while !client.guards.bridges_fail() {
            let _ = client.extend(&[0, 1]).await;
        }
        client.tried.clear();
        let start = Instant::now();
        while start.elapsed() < 10 * MINUTE {
            let _ = client.extend(&[0, 1]).await;
            sleep(SECOND).await;
        }
        assert!((80..=140).contains(&client.tried.len()), "{} attempts in 10 minutes", client.tried.len());
        assert!(client.guards.bridges_fail() && client.guards.dead_ends());

        let back = Instant::now();
        while client.extend(&[]).await != Ok(0) {
            sleep(SECOND).await;
        }
        assert!(back.elapsed() < 2 * MINUTE, "the client took {:?} to return", back.elapsed());

        // Another thing is wrong if the client cannot even connect.
        while !client.guards.bridges_fail() {
            let _ = client.extend(&[0, 1]).await;
        }
        assert!(client.guards.dead_ends());
        client.works = Box::new(|_, _| false);
        sleep(OUTAGE_RETRY).await;
        for _ in 0..2 {
            assert!(matches!(client.connect().await, Err(Some(_))));
        }
        assert!(!client.guards.dead_ends());
    }

    /// The client still does not use a dead end first after an outage.
    #[tokio::test(start_paused = true)]
    async fn dead_end_and_outage() {
        let mut client = Client::with_bridges(2);
        client.timeout = SECOND;
        for _ in 0..=DEAD_END_RELAYS {
            let _ = client.extend(&[0]).await;
        }
        client.works = Box::new(|_, _| false);
        client.run(MINUTE, SECOND).await;
        client.works = Box::new(|_, _| true);
        sleep(OUTAGE_RETRY).await;
        client.tried.clear();
        for _ in 0..30 {
            assert!(!matches!(client.extend(&[0]).await, Err(None)));
        }
        let tries = client.tried.iter().filter(|bridge| **bridge == 0).count();
        assert!(tries <= 2, "{tries} of 30 circuits went over the dead end");
    }

    /// What says nothing against a bridge.
    #[tokio::test(start_paused = true)]
    async fn no_dead_end() {
        let mut client = Client::with_bridges(2);
        assert_eq!(client.connect().await, Ok(0));
        let hop = client.hop(0);
        for _ in 0..100 {
            client.guards.cannot_extend(&hop, &[1; 20], Instant::now());
        }
        assert_eq!(client.connect().await, Ok(0), "only one relay fails");

        for relay in 0..100 {
            client.guards.extending(&hop);
            client.guards.cannot_extend(&hop, &[relay; 20], Instant::now());
            if relay % 3 == 0 {
                client.guards.extended(&hop);
                sleep(SECOND).await;
            }
        }
        assert_eq!(client.connect().await, Ok(0), "every third circuit works");

        let began = Instant::now();
        sleep(SECOND).await;
        client.guards.extended(&hop);
        sleep(SECOND).await;
        for relay in 0..100 {
            client.guards.cannot_extend(&hop, &[relay; 20], began);
        }
        assert_eq!(client.connect().await, Ok(0), "a circuit that works is newer than those that fail");

        // The user has removed a bridge.
        let gone = FirstHop { addr: ([192, 0, 2, 99], 1).into(), ..hop };
        client.guards.extending(&gone);
        client.guards.extended(&gone);
        client.guards.cannot_extend(&gone, &[1; 20], Instant::now());
        assert!(!client.guards.superseded(&gone) && !client.guards.dead_ends());

        // It says nothing against a guard either. Otherwise the relays after it could have the client
        // turn to other guards.
        let mut client = Client::new(60);
        assert_eq!(client.connect().await, Ok(0));
        for relay in 0..100 {
            client.guards.extending(&client.hop(0));
            client.guards.cannot_extend(&client.hop(0), &[relay; 20], Instant::now());
        }
        assert_eq!(client.connect().await, Ok(0));
    }
}
