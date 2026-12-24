//! The relays between the guard and the far end of circuits for onion services.

use std::sync::Mutex;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use rand::RngExt;
use rand::seq::IndexedRandom;
use tokio::time::Instant;

use super::{is_usable, middle};
use crate::directory::{Consensus, Relay};
use crate::error::{Error, Result};
use crate::internal::clock;

// How many second-layer relays the client uses and how many seconds it keeps one, unless the
// consensus says otherwise. param-spec, C Tor and Arti have these values. The page on
// vanguards-lite says 22 days, but none of the others do.
const SIZE: i64 = 4;
const MIN_LIFETIME: i64 = 24 * 60 * 60;
const MAX_LIFETIME: i64 = 12 * MIN_LIFETIME;

/// How long the client prefers the other second-layer relays after one has failed. Some guards
/// cannot connect to some relays.
const AVOID: Duration = Duration::from_secs(60 * 60);

/// Chooses the relays between the guard and the far end of circuits for onion services. It
/// implements [vanguards-lite](https://spec.torproject.org/vanguards-spec/vanguards-lite.html).
///
/// Anyone can run an onion service and make the client build many circuits to it. If the relay
/// after the guard were a random one each time, it would soon be one of theirs, and that relay
/// sees which guard the client uses. So the client takes it from a few relays that it keeps for
/// days. As in the specification they are not saved: a restart draws new ones.
#[derive(Default)]
pub(crate) struct Vanguards {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    second_layer: Vec<Vanguard>,
    /// The relays that are slow, with one entry for each circuit; see [`Vanguards::slow`].
    slow: Vec<[u8; 20]>,
    /// The date of the latest consensus that [`Vanguards::select`] was given.
    valid_after: Timestamp,
}

struct Vanguard {
    relay: Relay,
    expires: Timestamp,
    failed: Option<Instant>,
}

impl Vanguards {
    /// Returns the second and the third relay of a circuit that begins at the guard. The third is
    /// the rendezvous point, or the relay before the target if there is one.
    ///
    /// The target can be chosen by an onion service. The constraints for other circuits, on relays
    /// of one family or network, do not apply here: otherwise the target could rule out certain
    /// relays, which would tell the service about the others. Relays refuse to extend a circuit to
    /// themselves or to the relay before them, so only that is avoided. The target can be the
    /// guard.
    pub(crate) fn select(
        &self,
        consensus: &Consensus,
        guard: &[u8; 20],
        target: Option<&[u8; 20]>,
    ) -> Result<[Relay; 2]> {
        let avoid = |relay: &Relay| relay.rsa_id == *guard || Some(&relay.rsa_id) == target;
        let second = self.state.lock().unwrap().select(consensus, avoid)?;
        // The service sees which relay is the rendezvous point. C Tor chooses it by middle weight
        // too, so this does not tell the client from others.
        let suits = |relay: &Relay| !relay.flags.middle_only && relay.rsa_id != second.rsa_id && !avoid(relay);
        let third = middle(consensus, suits)?.clone();
        Ok([second, third])
    }

    /// Notes that a circuit could not be extended from the guard to its second relay, and that the
    /// link to the guard is not to blame. The relay stays in the second layer, as anyone who can
    /// make it fail could otherwise have the client draw new ones until one is theirs.
    pub(crate) fn failed(&self, second: &[u8; 20]) {
        let mut state = self.state.lock().unwrap();
        if let Some(vanguard) = state.second_layer.iter_mut().find(|vanguard| vanguard.relay.rsa_id == *second) {
            vanguard.failed = Some(Instant::now());
        }
    }

    /// Notes that a circuit is taking long to be extended from the guard to its second relay. The
    /// others are preferred, but only until the result is dropped. This need not be the relay's
    /// fault: anyone who can hold up the client's traffic can make it look slow.
    pub(crate) fn slow(&self, second: &[u8; 20]) -> Slow<'_> {
        self.state.lock().unwrap().slow.push(*second);
        Slow { vanguards: self, second: *second }
    }
}

/// A circuit that is taking long to be extended; see [`Vanguards::slow`].
pub(crate) struct Slow<'a> {
    vanguards: &'a Vanguards,
    second: [u8; 20],
}

impl Drop for Slow<'_> {
    fn drop(&mut self) {
        let slow = &mut self.vanguards.state.lock().unwrap().slow;
        if let Some(i) = slow.iter().position(|relay| *relay == self.second) {
            slow.swap_remove(i);
        }
    }
}

impl State {
    fn select(&mut self, consensus: &Consensus, avoid: impl Fn(&Relay) -> bool) -> Result<Relay> {
        // A circuit that was begun before the consensus was replaced must not bring the old one
        // back.
        if consensus.valid_after >= self.valid_after {
            self.update(consensus);
        }
        let candidates: Vec<&Vanguard> =
            self.second_layer.iter().filter(|vanguard| is_usable(&vanguard.relay) && !avoid(&vanguard.relay)).collect();
        let works = |vanguard: &&Vanguard| {
            !vanguard.failed.is_some_and(|at| at.elapsed() < AVOID) && !self.slow.contains(&vanguard.relay.rsa_id)
        };
        let working: Vec<&Vanguard> = candidates.iter().copied().filter(works).collect();
        // They were drawn by weight, so now each has the same chance.
        let chosen = if working.is_empty() { &candidates } else { &working }.choose(&mut rand::rng());
        let chosen = chosen.ok_or_else(|| Error::msg("no suitable second-layer relays found"))?;
        Ok(chosen.relay.clone())
    }

    /// Drops the relays that are too old or that the consensus no longer lists as suitable, and
    /// draws new ones in their place.
    fn update(&mut self, consensus: &Consensus) {
        self.valid_after = consensus.valid_after;
        // The date goes on while the computer is suspended.
        let now = clock::now();
        self.second_layer.retain_mut(|vanguard| {
            match consensus.relays.iter().find(|relay| relay.rsa_id == vanguard.relay.rsa_id) {
                Some(relay) if is_stable(relay) && now < vanguard.expires => {
                    vanguard.relay = relay.clone();
                    true
                }
                _ => false,
            }
        });

        let size = param(consensus, "guard-hs-l2-number", SIZE, 19);
        while (self.second_layer.len() as i64) < size {
            let is_new = |relay: &Relay| self.second_layer.iter().all(|other| other.relay.rsa_id != relay.rsa_id);
            // In a small network there are fewer.
            let Ok(relay) = middle(consensus, |relay| is_stable(relay) && is_new(relay)) else { return };
            self.second_layer.push(Vanguard { relay: relay.clone(), expires: now + lifetime(consensus), failed: None });
        }
    }
}

/// Reports whether a relay is good enough to stay in the second layer. That the client lacks its
/// microdescriptor for some time is no reason to draw another one.
fn is_stable(relay: &Relay) -> bool {
    relay.flags.fast && relay.flags.stable && relay.flags.running && relay.flags.valid
}

/// Returns how long to keep a new second-layer relay: the greater of two random times, as the
/// specification says.
fn lifetime(consensus: &Consensus) -> SignedDuration {
    let least = param(consensus, "guard-hs-l2-lifetime-min", MIN_LIFETIME, i32::MAX.into());
    let most = param(consensus, "guard-hs-l2-lifetime-max", MAX_LIFETIME, i32::MAX.into()).max(least);
    let mut rng = rand::rng();
    let mut random = || rng.random_range(least..=most);
    SignedDuration::from_secs(random().max(random()))
}

/// Returns a network parameter from the consensus, which is at least 1.
fn param(consensus: &Consensus, name: &str, default: i64, most: i64) -> i64 {
    consensus.params.get(name).copied().unwrap_or(default).clamp(1, most)
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::hash::Hash;
    use std::sync::Arc;

    use tokio::time::sleep;

    use super::*;
    use crate::directory::testing::{consensus, key_certs, relay, signed};
    use crate::internal::clock::fake;

    const DAY: SignedDuration = SignedDuration::from_hours(24);

    fn network(relays: u16) -> Consensus {
        consensus((1..=relays).map(|number| relay(number, "")).collect())
    }

    /// Returns the relays that come second on many circuits.
    fn used(vanguards: &Vanguards, consensus: &Consensus) -> HashSet<[u8; 20]> {
        (0..150).map(|_| vanguards.select(consensus, &[0; 20], None).unwrap()[0].rsa_id).collect()
    }

    fn second_layer<T: Eq + Hash>(vanguards: &Vanguards, of_each: impl Fn(&Vanguard) -> T) -> HashSet<T> {
        vanguards.state.lock().unwrap().second_layer.iter().map(of_each).collect()
    }

    fn id(vanguard: &Vanguard) -> [u8; 20] {
        vanguard.relay.rsa_id
    }

    /// Whatever the targets are that a hostile onion service has the client build circuits to,
    /// only a few relays are ever next to the guard.
    #[test]
    fn hide_guard() {
        let (vanguards, network) = (Vanguards::default(), network(60));
        let guard = network.relays[0].rsa_id;
        let (mut seconds, mut thirds) = (HashMap::new(), HashSet::new());
        for _ in 0..1000 {
            let [second, third] = vanguards.select(&network, &guard, Some(&rand::random())).unwrap();
            *seconds.entry(second.rsa_id).or_insert(0) += 1;
            thirds.insert(third.rsa_id);
        }
        assert!((3..=4).contains(&seconds.len()), "{} relays; 3 if the guard is one too", seconds.len());
        assert!(seconds.values().all(|circuits| *circuits >= 125), "{:?}", seconds.values());
        assert!(thirds.len() >= 50, "only {} relays came third", thirds.len());
    }

    /// Circuits can always be built, and the target has no other influence on them. All relays are
    /// of one network and one family here.
    #[test]
    fn paths() {
        let mut network = network(7);
        for relay in &mut network.relays {
            relay.ipv4.set_ip([10, 0, 0, 1].into());
            Arc::make_mut(relay.microdesc.as_mut().unwrap()).family_ids = vec!["a".into()];
        }
        network.relays.push(Relay { bandwidth: 1 << 40, ..relay(8, "MiddleOnly") });
        let (vanguards, guard) = (Vanguards::default(), network.relays[0].rsa_id);
        for _ in 0..50 {
            for target in network.relays.iter().map(|relay| Some(relay.rsa_id)).chain([None]) {
                let [second, third] = vanguards.select(&network, &guard, target.as_ref()).unwrap();
                assert!(!third.flags.middle_only, "it must not be a rendezvous point");
                // A relay cannot extend a circuit to itself or to the relay before it.
                let path = [guard, second.rsa_id, third.rsa_id].map(Some);
                assert_eq!(path.iter().collect::<HashSet<_>>().len(), 3);
                assert!(!path[1..].contains(&target));
            }
        }
    }

    /// Rendezvous points are chosen by middle weight, so they are hardly ever exits.
    #[test]
    fn rendezvous_points() {
        let weights = "Wmd=0 Wme=0 Wmg=4000 Wmm=10000";
        let document = format!("network-status-version 3 microdesc\nbandwidth-weights {weights}\n");
        let mut network = Consensus::verify(signed(&document, 5), &key_certs()).unwrap();
        network.relays = (0..60).map(|number| relay(number, ["Exit", "Guard", ""][usize::from(number % 3)])).collect();
        let (vanguards, mut chosen) = (Vanguards::default(), [0; 3]);
        for _ in 0..1000 {
            let [_, third] = vanguards.select(&network, &[0; 20], None).unwrap();
            chosen[if third.flags.exit { 0 } else { 2 - usize::from(third.flags.guard) }] += 1;
        }
        let [exits, guards, others] = chosen;
        assert!(exits == 0 && guards > 100 && others > guards, "{exits} exits, {guards} guards, {others} others");
    }

    #[tokio::test(start_paused = true)]
    async fn keep_for_days() {
        let _clock = fake::set("2026-06-10T12:00:00Z".parse().unwrap());
        let (vanguards, mut network) = (Vanguards::default(), network(60));
        let (mut since, mut replaced) = (HashMap::new(), 0);
        for _ in 0..4 * 300 {
            network.valid_after = clock::now();
            vanguards.select(&network, &[0; 20], None).unwrap();
            // One can be drawn again after its time.
            let current: HashSet<_> = second_layer(&vanguards, |vanguard| (vanguard.relay.rsa_id, vanguard.expires));
            assert_eq!(current.len(), 4);
            for gone in since.extract_if(|vanguard, _| !current.contains(vanguard)) {
                let age = clock::now().duration_since(gone.1);
                assert!((DAY..=DAY * 12 + DAY / 4).contains(&age), "a relay was kept for {age:#}");
                replaced += 1;
            }
            for vanguard in current {
                since.entry(vanguard).or_insert(clock::now());
            }
            sleep(Duration::from_secs(6 * 60 * 60)).await;
        }
        assert!(replaced >= 50, "only {replaced} relays were replaced in 300 days");

        // The time also passes while the computer is suspended.
        let expires = |vanguards: &Vanguards| second_layer(vanguards, |vanguard| vanguard.expires);
        let last = expires(&vanguards).into_iter().max().unwrap();
        fake::jump(last.duration_since(clock::now()));
        network.valid_after = clock::now();
        vanguards.select(&network, &[0; 20], None).unwrap();
        assert!(expires(&vanguards).iter().all(|expires| *expires > last), "one has expired");
    }

    /// A new consensus only replaces the relays that it does not list as suitable.
    #[test]
    fn follow_consensus() {
        let (vanguards, mut network) = (Vanguards::default(), network(30));
        assert_eq!(used(&vanguards, &network).len(), 4);
        type Change = fn(&mut Relay);
        let changes: [(&str, Change, bool); 6] = [
            ("not listed", |relay| (relay.rsa_id, relay.flags.valid) = ([1; 20], false), false),
            ("not stable", |relay| relay.flags.stable = false, false),
            ("not fast", |relay| relay.flags.fast = false, false),
            ("not running", |relay| relay.flags.running = false, false),
            ("not valid", |relay| relay.flags.valid = false, false),
            ("no microdescriptor yet", |relay| relay.microdesc = None, true),
        ];
        for (what, change, stays) in changes {
            let before = second_layer(&vanguards, id);
            let changed = *before.iter().next().unwrap();
            let mut next = network.clone();
            next.valid_after += SignedDuration::from_hours(1);
            change(next.relays.iter_mut().find(|relay| relay.rsa_id == changed).unwrap());

            let (used_now, after) = (used(&vanguards, &next), second_layer(&vanguards, id));
            assert!(!used_now.contains(&changed), "{what}");
            assert_eq!((after.len(), after.contains(&changed)), (4, stays), "{what}");
            assert!(after.is_superset(&before.iter().copied().filter(|id| *id != changed).collect()), "{what}");

            // It can be used when its microdescriptor arrives. One that was replaced does not
            // come back.
            network.valid_after = next.valid_after + SignedDuration::from_hours(1);
            assert_eq!(used(&vanguards, &network), after, "{what}");
        }

        // A circuit that was begun earlier can still have an older consensus.
        let before = second_layer(&vanguards, id);
        let mut old = network.clone();
        old.valid_after -= SignedDuration::from_hours(1);
        old.relays.retain(|relay| !before.contains(&relay.rsa_id));
        assert_eq!(used(&vanguards, &old), before);
        assert_eq!(second_layer(&vanguards, id), before);
    }

    /// Relays that have failed, or that are slow, are used less for a while, but not replaced.
    #[tokio::test(start_paused = true)]
    async fn prefer_others() {
        let (vanguards, network) = (Vanguards::default(), network(30));
        let all = used(&vanguards, &network);
        for relay in &all {
            let slow = vanguards.slow(relay);
            drop(vanguards.slow(relay));
            assert_eq!(used(&vanguards, &network), all.iter().copied().filter(|other| other != relay).collect());
            drop(slow);
            assert_eq!(used(&vanguards, &network), all);
        }

        let mut others = all.clone();
        for relay in &all {
            vanguards.failed(relay);
            others.remove(relay);
            assert_eq!(&used(&vanguards, &network), if others.is_empty() { &all } else { &others });
        }
        vanguards.failed(&[1; 20]); // It has been replaced
        sleep(Duration::from_secs(59 * 60 + 59)).await;
        let first = *all.iter().next().unwrap();
        vanguards.failed(&first);
        assert_eq!(used(&vanguards, &network), all, "all have failed within the last hour");
        sleep(Duration::from_secs(1)).await;
        assert_eq!(used(&vanguards, &network), all.iter().copied().filter(|other| *other != first).collect());
    }

    #[test]
    fn params() {
        let mut network = network(30);
        let days = |consensus: &Consensus| {
            let sum: f64 = (0..5000).map(|_| lifetime(consensus).as_secs_f64()).sum();
            sum / 5000.0 / DAY.as_secs_f64()
        };
        let mean = days(&network);
        assert!((8.0..=9.0).contains(&mean), "it is {mean} days, and not 1 + 11 * 2/3");

        for (size, least, most, want_size, want) in
            [(7, 100, 200, 7, 100..=200), (0, 500, 200, 1, 500..=500), (20, -1, -1, 19, 1..=1)]
        {
            for (name, value) in [("number", size), ("lifetime-min", least), ("lifetime-max", most)] {
                network.params.insert(format!("guard-hs-l2-{name}"), value);
            }
            let vanguards = Vanguards::default();
            vanguards.select(&network, &[0; 20], None).unwrap();
            assert_eq!(second_layer(&vanguards, id).len(), want_size);
            assert!((0..100).all(|_| want.contains(&lifetime(&network).as_secs())), "{want:?}");
        }
    }

    #[test]
    fn small_network() {
        let mut network = network(3);
        assert_eq!(used(&Vanguards::default(), &network).len(), 3);
        for relay in &mut network.relays {
            relay.flags.stable = false;
        }
        let err = Vanguards::default().select(&network, &[0; 20], None).err().unwrap();
        assert_eq!(err.to_string(), "no suitable second-layer relays found");
    }
}
