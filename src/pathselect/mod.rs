//! Chooses the relays of circuits.
//!
//! [`Guards`] chooses the first one. It keeps to the same few relays, on which the anonymity of a
//! client depends. The others are chosen after it, so that they suit the guard: the other way
//! round, an exit near the guard would have the client turn to another guard. Those of circuits for
//! onion services come from [`Vanguards`].

mod guards;
mod vanguards;

use rand::seq::IndexedRandom;

pub use guards::{FirstHop, Guards, NoGuard};
pub use vanguards::{Slow, Vanguards};

use crate::directory::{Consensus, Position, Relay};
use crate::error::{Error, Result};

/// The ports of connections that tend to stay open for long. C Tor has these in `LongLivedPorts`.
const LONG_LIVED_PORTS: [u16; 12] = [21, 22, 706, 1863, 5050, 5190, 5222, 5223, 6523, 6667, 6697, 8300];

/// Chooses an exit for use when the destination port is not known yet: it allows at least the
/// web ports. It is not in the family or the network of the relay to avoid, which is the guard.
pub fn select_exit<'a>(consensus: &'a Consensus, avoid: Option<&Relay>) -> Result<&'a Relay> {
    exit_for(consensus, &[80, 443], avoid)
}

/// Does the same as [`select_exit`] for a destination port that is known. For any other, check
/// [`suits_port`].
pub fn select_exit_for_port<'a>(consensus: &'a Consensus, port: u16, avoid: Option<&Relay>) -> Result<&'a Relay> {
    exit_for(consensus, &[port], avoid)
}

/// Reports whether an exit is good for connections to a port: it allows the port and, if they tend
/// to stay open for long, the relay is a stable one.
pub fn suits_port(exit: &Relay, port: u16) -> bool {
    exit.allows_port(port) && (exit.flags.stable || !LONG_LIVED_PORTS.contains(&port))
}

fn exit_for<'a>(consensus: &'a Consensus, ports: &[u16], avoid: Option<&Relay>) -> Result<&'a Relay> {
    let allows = |relay: &Relay| {
        let is_exit = relay.flags.exit && !relay.flags.bad_exit && is_usable(relay);
        is_exit && ports.iter().all(|port| relay.allows_port(*port)) && !conflicts(relay, avoid)
    };
    let suits = |relay: &Relay| relay.flags.fast && ports.iter().all(|port| suits_port(relay, *port)) && allows(relay);
    // As in C Tor, an exit that is not fast or not stable is better than none.
    choose(consensus, Position::Exit, suits)
        .or_else(|| choose(consensus, Position::Exit, allows))
        .ok_or_else(|| Error::msg(format!("no suitable exit relays found for ports {ports:?}")))
}

/// Chooses a relay to go between the guard and the last relay of a circuit. It is not in the
/// family or the network of either.
pub fn select_middle<'a>(consensus: &'a Consensus, guard: &Relay, last: &Relay) -> Result<&'a Relay> {
    middle(consensus, |relay| !conflicts(relay, [guard, last]))
}

/// Chooses by middle weight among the relays that suit the caller.
fn middle(consensus: &Consensus, suits: impl Fn(&Relay) -> bool) -> Result<&Relay> {
    choose(consensus, Position::Middle, |relay| relay.flags.fast && is_usable(relay) && suits(relay))
        .ok_or_else(|| Error::msg("no suitable middle relays found"))
}

/// Chooses a directory cache, to be the last relay of a circuit for requests to it. It avoids the
/// guard as [`select_exit`] does.
pub fn select_dir_cache<'a>(consensus: &'a Consensus, avoid: Option<&Relay>) -> Result<&'a Relay> {
    let suits = |relay: &Relay| relay.flags.v2_dir && relay.flags.fast && is_usable(relay) && !conflicts(relay, avoid);
    choose(consensus, Position::Directory, suits).ok_or_else(|| Error::msg("no suitable directory caches found"))
}

/// Reports whether circuits can be extended to the relay.
fn is_usable(relay: &Relay) -> bool {
    relay.flags.running && relay.flags.valid && relay.microdesc.is_some()
}

/// Chooses one of the relays that suit the caller, by their bandwidth.
fn choose(consensus: &Consensus, position: Position, suits: impl Fn(&Relay) -> bool) -> Option<&Relay> {
    let candidates: Vec<&Relay> = consensus.relays.iter().filter(|relay| suits(relay)).collect();
    let weights = consensus.weights(position);
    let rng = &mut rand::rng();
    match candidates.choose_weighted(rng, |relay| weights.apply(relay)) {
        Ok(relay) => Some(relay),
        Err(_) => candidates.choose(rng).copied(), // There are none, or none of them has any weight
    }
}

/// Reports whether a relay must not be on the same path as one of the others.
fn conflicts<'a>(relay: &Relay, others: impl IntoIterator<Item = &'a Relay>) -> bool {
    let mut others = others.into_iter();
    others.any(|other| relay.rsa_id == other.rsa_id || same_network(relay, other) || relay.same_family(other))
}

/// Reports whether two relays have IPv4 addresses in the same /16, or IPv6 addresses in the same
/// /32.
fn same_network(a: &Relay, b: &Relay) -> bool {
    let ipv4 = |relay: &Relay| relay.ipv4.ip().to_bits() >> 16;
    let ipv6 = |relay: &Relay| relay.ipv6.map(|addr| addr.ip().to_bits() >> 96);
    ipv4(a) == ipv4(b) || ipv6(a).is_some() && ipv6(a) == ipv6(b)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    use super::*;
    use crate::directory::testing::{consensus, key_certs, relay, signed};
    use crate::directory::{Microdesc, PortPolicy};

    /// So much bandwidth that a relay is always chosen before one that has 1.
    const HUGE: u64 = 1 << 40;

    fn microdesc(relay: &mut Relay) -> &mut Microdesc {
        Arc::make_mut(relay.microdesc.as_mut().unwrap())
    }

    /// Chooses a relay to go with the first of these two.
    type Select = for<'a> fn(&'a Consensus, &Relay, &Relay) -> Result<&'a Relay>;

    const EXIT: Select = |consensus, guard, _| select_exit(consensus, Some(guard));
    const MIDDLE: Select = select_middle;
    const MIDDLE_BEFORE: Select = |consensus, last, guard| select_middle(consensus, guard, last);
    const DIR_CACHE: Select = |consensus, guard, _| select_dir_cache(consensus, Some(guard));

    /// One thing about a relay rules it out for some positions, although it has far more bandwidth
    /// than the other one.
    #[test]
    fn unsuitable_relays() {
        type Change = fn(relay: &mut Relay, guard: &mut Relay);
        let all = &[EXIT, MIDDLE, MIDDLE_BEFORE, DIR_CACHE][..];
        let changes: [(&str, Change, &[Select], &[Select]); 13] = [
            ("nothing", |_, _| {}, &[], all),
            ("not running", |relay, _| relay.flags.running = false, all, &[]),
            ("not valid", |relay, _| relay.flags.valid = false, all, &[]),
            ("not fast", |relay, _| relay.flags.fast = false, all, &[]),
            ("no microdescriptor", |relay, _| relay.microdesc = None, all, &[]),
            ("a bad exit", |relay, _| relay.flags.bad_exit = true, &[EXIT], &[MIDDLE, DIR_CACHE]),
            ("no exit", |relay, _| relay.flags.exit = false, &[EXIT], &[MIDDLE, DIR_CACHE]),
            ("no directory cache", |relay, _| relay.flags.v2_dir = false, &[DIR_CACHE], &[EXIT, MIDDLE]),
            ("the same relay", |relay, guard| guard.rsa_id = relay.rsa_id, all, &[]),
            (
                "one family ID",
                |relay, guard| {
                    microdesc(relay).family_ids = vec!["a".into(), "b".into()];
                    microdesc(guard).family_ids = vec!["b".into()];
                },
                all,
                &[],
            ),
            (
                "a family by lists",
                |relay, guard| {
                    microdesc(relay).family = vec![guard.rsa_id];
                    microdesc(guard).family = vec![relay.rsa_id];
                },
                all,
                &[],
            ),
            ("a /16", |relay, guard| relay.ipv4.set_ip((guard.ipv4.ip().to_bits() ^ 0xffff).into()), all, &[]),
            (
                "a /32",
                |relay, guard| {
                    let ipv6 = |end| Some(std::net::SocketAddrV6::new(Ipv6Addr::from_bits(1 << 96 | end), 1, 0, 0));
                    (relay.ipv6, guard.ipv6) = (ipv6(u128::MAX >> 32), ipv6(1));
                },
                all,
                &[],
            ),
        ];
        for (what, change, rules_out, allows) in changes {
            let mut unsuitable = Relay { bandwidth: HUGE, ..relay(1, "Exit") };
            let mut guard = relay(2, "Guard");
            change(&mut unsuitable, &mut guard);
            let (good, last) = (Relay { bandwidth: 1, ..relay(3, "Exit") }, relay(4, ""));
            let consensus = consensus(vec![unsuitable.clone(), good.clone()]);
            for (selects, want) in [(rules_out, &good), (allows, &unsuitable)] {
                for select in selects {
                    assert_eq!(select(&consensus, &guard, &last).unwrap().nickname, want.nickname, "{what}");
                }
            }
        }
    }

    #[test]
    fn exit_by_port() {
        let exit = |number, bandwidth, policy: &str| {
            let mut exit = Relay { bandwidth, ..relay(number, "Exit") };
            microdesc(&mut exit).exit_policy = PortPolicy::parse(policy);
            exit
        };
        let (irc, web) = (exit(1, HUGE, "accept 443,6660-6669"), exit(2, 1, "accept 80,443"));
        let network = consensus(vec![irc.clone(), web.clone()]);
        let name = |exit: Result<&Relay>| exit.map(|exit| exit.nickname.clone()).map_err(|err| err.to_string());
        assert_eq!(name(select_exit(&network, None)).unwrap(), "relay2");
        assert_eq!(name(select_exit_for_port(&network, 80, None)).unwrap(), "relay2");
        assert_eq!(name(select_exit_for_port(&network, 443, None)).unwrap(), "relay1");
        assert_eq!(name(select_exit_for_port(&network, 6667, None)).unwrap(), "relay1");
        let none = |ports: &str| format!("no suitable exit relays found for ports [{ports}]");
        assert_eq!(name(select_exit_for_port(&network, 6667, Some(&irc))).unwrap_err(), none("6667"));
        assert_eq!(name(select_exit_for_port(&network, 25, None)).unwrap_err(), none("25"));
        assert_eq!(name(select_exit(&consensus(vec![irc.clone()]), None)).unwrap_err(), none("80, 443"));

        // One that is not fast and not stable is better than none.
        let mut bad = irc;
        (bad.flags.fast, bad.flags.stable) = (false, false);
        assert_eq!(name(select_exit_for_port(&consensus(vec![bad, web]), 6667, None)).unwrap(), "relay1");
    }

    /// An exit that is not stable is only good for connections that do not tend to stay open.
    #[test]
    fn stable_exit() {
        let mut unstable = Relay { bandwidth: HUGE, ..relay(1, "Exit") };
        unstable.flags.stable = false;
        let stable = Relay { bandwidth: 1, ..relay(2, "Exit") };
        let network = consensus(vec![unstable.clone(), stable.clone()]);
        for (port, want) in [(22, &stable), (6697, &stable), (23, &unstable), (443, &unstable)] {
            assert_eq!(select_exit_for_port(&network, port, None).unwrap().nickname, want.nickname, "{port}");
            assert_eq!(suits_port(&unstable, port), want.nickname == unstable.nickname, "{port}");
            assert!(suits_port(&stable, port) && !suits_port(&relay(3, ""), port), "{port}");
        }
    }

    /// Relays that can be guards and exits have a weight of their own in each position. Here it is
    /// the only one that is not 0 for one position, and the only one that is 0 for the others.
    #[test]
    fn weights_of_position() {
        let network = [relay(1, "Guard"), relay(2, "Exit"), relay(3, "Guard Exit"), relay(4, "")];
        let guard = |consensus: &Consensus| Guards::new(None).select(consensus).ok().unwrap().relay;
        for position in ["g", "m", "e", "b"] {
            let weights = ["g", "m", "e", "b"].into_iter().flat_map(|other| {
                let weight = move |kind| if (kind == "d") == (other == position) { 10000 } else { 0 };
                ["d", "g", "e", "m"].map(|kind| format!(" W{other}{kind}={}", weight(kind)))
            });
            let weights: String = weights.collect();
            let document = format!("network-status-version 3 microdesc\nbandwidth-weights{weights}\n");
            let mut consensus = Consensus::verify(signed(&document, 5), &key_certs()).unwrap();
            consensus.relays = network.to_vec();
            for _ in 0..20 {
                let chosen = match position {
                    "g" => guard(&consensus),
                    "m" => select_middle(&consensus, &relay(5, ""), &relay(6, "")).unwrap().clone(),
                    "e" => select_exit(&consensus, None).unwrap().clone(),
                    _ => select_dir_cache(&consensus, None).unwrap().clone(),
                };
                assert_eq!(chosen.nickname, "relay3", "{position}");
            }
        }
    }

    #[test]
    fn choose_by_bandwidth() {
        for (bandwidths, want) in [([1, 3], 650..=850), ([0, 0], 400..=600), ([5, 0], 0..=0)] {
            let relays = [1, 2].map(|number| Relay { bandwidth: bandwidths[number as usize - 1], ..relay(number, "") });
            let consensus = consensus(relays.to_vec());
            let chosen = (0..1000).filter_map(|_| choose(&consensus, Position::Middle, |_| true));
            let second = chosen.filter(|relay| relay.rsa_id == relays[1].rsa_id).count();
            assert!(want.contains(&second), "{second} of 1000 choices were the second one of {bandwidths:?}");
        }
        assert!(choose(&Consensus::default(), Position::Middle, |_| true).is_none());
    }

    #[test]
    fn network_ranges() {
        let relay = |ipv4: &str, ipv6: &str| Relay {
            ipv4: format!("{ipv4}:1").parse().unwrap(),
            ipv6: format!("[{ipv6}]:1").parse().ok(),
            ..relay(1, "")
        };
        for (what, a, b, want) in [
            ("same /16", relay("1.2.3.4", ""), relay("1.2.99.100", ""), true),
            ("other /16", relay("1.2.3.4", ""), relay("1.3.3.4", ""), false),
            ("same /32", relay("1.2.3.4", "2001:db8:1::1"), relay("5.6.7.8", "2001:db8:ffff::1"), true),
            ("other /32", relay("1.2.3.4", "2001:db8::1"), relay("5.6.7.8", "2001:db9::1"), false),
            ("same /16, other /32", relay("1.2.3.4", "2001:db8::1"), relay("1.2.7.8", "2001:db9::1"), true),
            ("one without IPv6", relay("1.2.3.4", "2001:db8::1"), relay("5.6.7.8", ""), false),
            ("both without IPv6", relay("1.2.3.4", ""), relay("5.6.7.8", ""), false),
        ] {
            assert_eq!((same_network(&a, &b), same_network(&b, &a)), (want, want), "{what}");
        }
    }
}
