//! Finds out whether the computer can reach relays over IPv4 or IPv6, by its routes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use socket2::{Domain, Socket, Type};
use tokio::time::sleep;
use tokio_util::task::AbortOnDropHandle;

use super::NotConnected;
use super::advised;
use super::clock::{self, ClockWatch};
use super::log::say;
use crate::directory::AUTHORITIES;
use crate::error::Error;

/// How long the client waits for IPv4 when there is only IPv6. After a computer has started, woken
/// up or joined a network, IPv6 is often there some seconds earlier. Without the wait, a client
/// whose guard has no IPv6 address would connect to another one each time.
///
/// DHCP asks again after 4 seconds and after 8 more, give or take one. So this is long enough if
/// one of the first three messages gets through.
pub(super) const IPV4_PATIENCE: Duration = Duration::from_secs(15);

/// What the routes of the computer say about its connection to the Internet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Network {
    /// Whether there is a route.
    pub(super) ipv4: bool,
    pub(super) ipv6: bool,
    /// Whether there are only routes for IPv4 that forbid connections.
    pub(super) forbidden: bool,
}

/// What the client can do at a moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Connection {
    /// Whether there is a network connection that the client can use. If there is only IPv6, it
    /// can not until it has waited for IPv4.
    pub(super) online: bool,
    /// Whether it has to connect over IPv6. This does not change while there is no network at all.
    pub(super) over_ipv6: bool,
}

/// Finds out whether the client connects to relays over IPv4 or IPv6. That is IPv4 if there is any
/// route for it: see [`crate::pathselect`].
///
/// A route that forbids connections can be what is left of a VPN that is down, so that nothing goes
/// around it. Then the client is offline, also if there is IPv6.
#[derive(Clone)]
pub(super) struct RouteWatch(Arc<Inner>);

struct Inner {
    find: Box<dyn Fn() -> Network + Send + Sync>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Set while there is only IPv6 and the client waits for IPv4.
    waiting: Option<AbortOnDropHandle<()>>,
    /// Whether that was in vain, and there has been no IPv4 since.
    only_ipv6: bool,
}

impl RouteWatch {
    pub(super) fn new() -> RouteWatch {
        RouteWatch::with_routes(routes_to_internet)
    }

    /// Takes the routes from a function instead of the system.
    pub(super) fn with_routes(find: impl Fn() -> Network + Send + Sync + 'static) -> RouteWatch {
        RouteWatch(Arc::new(Inner { find: Box::new(find), state: Mutex::default() }))
    }

    pub(super) fn look(&self) -> Connection {
        let now = (self.0.find)();
        let mut state = self.0.state.lock().unwrap();
        if now.ipv4 || now.forbidden {
            state.only_ipv6 = false;
        } else if now.ipv6 && !state.only_ipv6 && state.waiting.is_none() {
            state.waiting = Some(AbortOnDropHandle::new(tokio::spawn(wait_for_ipv4(Arc::downgrade(&self.0)))));
        }
        Connection { online: now.ipv4 || now.ipv6 && state.only_ipv6, over_ipv6: state.only_ipv6 }
    }

    /// Returns a function that tells whether the client now connects over another version of IP
    /// than when this was called. If so, what has failed in between may work now.
    pub(super) fn version_changed(&self) -> impl Fn() -> bool + Clone + Send + Sync + use<> {
        let (watch, before) = (self.clone(), self.look().over_ipv6);
        move || watch.look().over_ipv6 != before
    }

    /// Adds to an error that the client does not use IPv6, if it could not connect and that may be
    /// why. A container can have a route for IPv4 although its host has only IPv6.
    pub(super) fn with_advice(&self, err: Error) -> Error {
        let now = (self.0.find)();
        if !err.is::<NotConnected>() || !now.ipv4 || !now.ipv6 {
            return err;
        }
        let advice = "This computer also has IPv6, but the client does not use it while there is a route for IPv4";
        advised(format!("{err}. {advice}"), err)
    }

    /// Returns at once unless there is only IPv6. Then it tells the user, and returns when the
    /// client has waited for IPv4.
    pub(super) async fn wait_at_start(&self) {
        let now = (self.0.find)();
        if now.forbidden && now.ipv6 {
            say!(
                "This computer has a route that forbids IPv4 connections. The client does not use IPv6 then, as that \
                 could go around a VPN."
            );
        }
        let waiting = || {
            self.look();
            self.0.state.lock().unwrap().waiting.is_some()
        };
        if waiting() {
            say!(
                "There is no IPv4 network connection. The client uses IPv6 if there is still none in {} seconds.",
                IPV4_PATIENCE.as_secs()
            );
        }
        while waiting() {
            sleep(Duration::from_secs(1)).await;
        }
    }
}

/// Notes whether there is only IPv6 for [`IPV4_PATIENCE`]. It looks every second, and starts again
/// if the computer has slept, as that may now be on another network.
async fn wait_for_ipv4(watch: std::sync::Weak<Inner>) {
    let second = Duration::from_secs(1);
    let (mut left, mut clock) = (IPV4_PATIENCE, ClockWatch::new());
    let mut only_ipv6 = true;
    while only_ipv6 && !left.is_zero() {
        sleep(second).await;
        left -= second;
        let Some(watch) = watch.upgrade() else { return };
        only_ipv6 = (watch.find)() == Network { ipv6: true, ..Network::default() };
        if clock.jump() >= clock::JUMP {
            (left, clock) = (IPV4_PATIENCE, ClockWatch::new());
        }
    }
    if let Some(watch) = watch.upgrade() {
        *watch.state.lock().unwrap() = State { waiting: None, only_ipv6 };
    }
}

/// Addresses that are reserved for documentation, to look for routes to.
const EXAMPLE_IPV4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9);
const EXAMPLE_IPV6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), 9);

/// Tells for which versions of IP there is a route to a directory authority or, in case only those
/// are blocked, to the rest of the Internet.
pub(super) fn routes_to_internet() -> Network {
    let authorities = AUTHORITIES.iter().flat_map(|authority| {
        [Some(SocketAddr::V4(authority.ipv4)), authority.ipv6.map(SocketAddr::V6)].into_iter().flatten()
    });
    routes_to([EXAMPLE_IPV4, EXAMPLE_IPV6].into_iter().chain(authorities), route_from)
}

/// Where a route to an address begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Route {
    /// This address of the computer.
    From(IpAddr),
    /// There is none.
    None,
    /// There is one that forbids connections.
    Forbids,
}

fn routes_to(addrs: impl IntoIterator<Item = SocketAddr>, route_from: impl Fn(SocketAddr) -> Route) -> Network {
    let (mut from4, mut from6) = (None, None);
    let mut forbidden = false;
    for addr in addrs {
        let best = if addr.is_ipv4() { &mut from4 } else { &mut from6 };
        if best.is_some_and(|from| !is_link_local(from)) {
            continue;
        }
        match route_from(addr) {
            // Link-local if none is better: the local network can set such a route for a few addresses.
            Route::From(from) => *best = Some(from),
            // Some block what nobody should use.
            Route::Forbids if addr.is_ipv4() && addr != EXAMPLE_IPV4 => forbidden = true,
            Route::Forbids | Route::None => {}
        }
    }
    usable(from4, from6, forbidden)
}

/// Returns which routes the client can use, given the addresses that they start from. `forbidden`
/// is whether any route for IPv4 forbids connections.
///
/// A computer that gets no address from the network can give itself a link-local one, and a route
/// that leads nowhere. That does not count for IPv6, nor for IPv4 if there is IPv6 or another route
/// forbids connections.
fn usable(from4: Option<IpAddr>, from6: Option<IpAddr>, forbidden: bool) -> Network {
    let ipv6 = from6.is_some_and(|from| !is_link_local(from));
    let ipv4 = from4.is_some_and(|from| !is_link_local(from) || !ipv6 && !forbidden);
    Network { ipv4, ipv6, forbidden: forbidden && !ipv4 }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// Returns the address from which the route to `addr` starts. To connect a UDP socket looks that up
/// without sending anything.
pub(super) fn route_from(addr: SocketAddr) -> Route {
    let from = || {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
        socket.connect(&addr.into())?;
        socket.local_addr()
    };
    match from().map(|from| from.as_socket()) {
        Ok(Some(from)) => Route::From(from.ip()),
        Ok(None) => Route::None,
        Err(err) if means_no_route(&err) => Route::None,
        Err(_) => Route::Forbids,
    }
}

/// Tells whether a socket could not be connected because there is no route, or this version of IP
/// at all. Any other error counts as a route that forbids connections: if that is wrong, the client
/// is offline, but if it was the other way round, it could go around a VPN. On Linux, such a route
/// gives EACCES (prohibit), EINVAL (blackhole) or EHOSTUNREACH (unreachable), and only a routing
/// rule of the type unreachable looks like no route.
fn means_no_route(err: &io::Error) -> bool {
    #[cfg(unix)]
    let no_such_ip = rustix::io::Errno::AFNOSUPPORT.raw_os_error();
    #[cfg(windows)]
    let no_such_ip = 10047; // WSAEAFNOSUPPORT
    err.kind() == io::ErrorKind::NetworkUnreachable || err.raw_os_error() == Some(no_such_ip)
}

#[cfg(test)]
pub(super) mod testing {
    use super::*;

    pub(crate) const NO_NETWORK: Network = Network { ipv4: false, ipv6: false, forbidden: false };
    pub(crate) const ONLY_IPV4: Network = Network { ipv4: true, ..NO_NETWORK };
    pub(crate) const ONLY_IPV6: Network = Network { ipv6: true, ..NO_NETWORK };
    pub(crate) const BOTH: Network = Network { ipv4: true, ..ONLY_IPV6 };
    /// A network with both after a VPN has forbidden IPv4.
    pub(crate) const FORBIDS_IPV4: Network = Network { forbidden: true, ..ONLY_IPV6 };

    /// Returns a watch on a computer that is on the given network, until the function moves it to
    /// another one.
    pub(crate) fn moving(start: Network) -> (RouteWatch, impl Fn(Network) + Clone + Send + 'static) {
        let network = Arc::new(Mutex::new(start));
        let now = network.clone();
        (RouteWatch::with_routes(move || *now.lock().unwrap()), move |next| *network.lock().unwrap() = next)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::{Instant, sleep_until};

    use super::testing::*;
    use super::*;
    use crate::internal::clock::fake;

    const HOUR: u64 = 3600;
    const OFFLINE: Connection = Connection { online: false, over_ipv6: false };
    const OVER_IPV4: Connection = Connection { online: true, over_ipv6: false };
    const OVER_IPV6: Connection = Connection { online: true, over_ipv6: true };
    const OFFLINE_IPV6: Connection = Connection { online: false, over_ipv6: true };

    /// Moves a computer between networks: where it goes, for how many seconds, and what the client
    /// makes of it for all that time.
    #[tokio::test(start_paused = true)]
    async fn moves_between_networks() {
        let wait = IPV4_PATIENCE.as_secs();
        let nothing = Network { forbidden: true, ..NO_NETWORK };
        for (name, steps) in [
            ("IPv4", &[(NO_NETWORK, HOUR, OFFLINE), (ONLY_IPV4, HOUR, OVER_IPV4)][..]),
            ("both", &[(NO_NETWORK, HOUR, OFFLINE), (BOTH, HOUR, OVER_IPV4)]),
            (
                "IPv6 is there first",
                &[
                    (ONLY_IPV6, 3, OFFLINE),
                    (BOTH, HOUR, OVER_IPV4),
                    (NO_NETWORK, HOUR, OFFLINE),
                    (ONLY_IPV6, wait - 1, OFFLINE),
                    (BOTH, HOUR, OVER_IPV4),
                ],
            ),
            (
                "no IPv4",
                &[
                    (ONLY_IPV6, wait, OFFLINE),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                    (NO_NETWORK, HOUR, OFFLINE_IPV6),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                ],
            ),
            (
                "IPv4 comes and goes",
                &[
                    (ONLY_IPV6, wait, OFFLINE),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                    (BOTH, 1, OVER_IPV4),
                    (ONLY_IPV6, wait, OFFLINE),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                    (ONLY_IPV4, HOUR, OVER_IPV4),
                ],
            ),
            (
                "the wait starts again",
                &[
                    (ONLY_IPV6, wait - 1, OFFLINE),
                    (ONLY_IPV4, 1, OVER_IPV4),
                    (ONLY_IPV6, wait - 1, OFFLINE),
                    (NO_NETWORK, 1, OFFLINE),
                    (ONLY_IPV6, wait, OFFLINE),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                ],
            ),
            (
                "IPv4 is forbidden",
                &[
                    (BOTH, HOUR, OVER_IPV4),
                    (FORBIDS_IPV4, HOUR, OFFLINE),
                    (BOTH, HOUR, OVER_IPV4),
                    (nothing, HOUR, OFFLINE),
                    (ONLY_IPV4, HOUR, OVER_IPV4),
                ],
            ),
            (
                "IPv4 is forbidden on a network without it",
                &[
                    (ONLY_IPV6, wait, OFFLINE),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                    (FORBIDS_IPV4, HOUR, OFFLINE),
                    (ONLY_IPV6, wait - 1, OFFLINE),
                    (FORBIDS_IPV4, HOUR, OFFLINE),
                    (ONLY_IPV6, wait, OFFLINE),
                    (ONLY_IPV6, HOUR, OVER_IPV6),
                ],
            ),
        ] {
            let (watch, move_to) = moving(NO_NETWORK);
            for (i, &(network, seconds, want)) in steps.iter().enumerate() {
                move_to(network);
                for passed in 0..seconds {
                    assert_eq!(watch.look(), want, "{name}, step {}, after {passed} seconds", i + 1);
                    // A little more than the watch sleeps, so that it is always the first to look.
                    sleep(Duration::from_millis(1001)).await;
                }
            }
        }
    }

    /// It is not a network without IPv4 if there was only IPv6 twice, and nobody asked in between.
    #[tokio::test(start_paused = true)]
    async fn looks_by_itself_while_it_waits() {
        let (watch, move_to) = moving(NO_NETWORK);
        for _ in 0..2 {
            move_to(ONLY_IPV6);
            assert_eq!(watch.look(), OFFLINE);
            sleep(Duration::from_secs(3)).await;
            move_to(BOTH);
            sleep(Duration::from_secs(24 * HOUR)).await;
        }
    }

    /// The client waits for IPv4 again if the computer sleeps during the wait, as it may wake up on
    /// another network.
    #[tokio::test(start_paused = true)]
    async fn waits_again_after_sleep() {
        let _clock = fake::set("2026-01-01T00:00:00Z".parse().unwrap());
        let watch = RouteWatch::with_routes(|| ONLY_IPV6);
        for _ in 0..5 {
            assert_eq!(watch.look(), OFFLINE); // Each time, it is awake for less than the wait.
            sleep(Duration::from_millis(10_500)).await;
            fake::jump(jiff::SignedDuration::from_hours(8));
        }
        assert_eq!(watch.look(), OFFLINE);
        sleep(IPV4_PATIENCE + Duration::from_secs(1)).await;
        assert_eq!(watch.look(), OVER_IPV6);
    }

    /// Nothing goes on when nobody needs the watch any more.
    #[tokio::test(start_paused = true)]
    async fn ends_when_dropped() {
        let looks = Arc::new(());
        let counted = looks.clone();
        let watch = RouteWatch::with_routes(move || {
            let _ = &counted;
            ONLY_IPV6
        });
        watch.look();
        sleep(Duration::from_secs(2)).await;
        drop(watch);
        sleep(Duration::from_secs(2)).await;
        assert_eq!(Arc::strong_count(&looks), 1);
    }

    /// The client only waits at its start if there is only IPv6, and no longer than needed.
    #[tokio::test(start_paused = true)]
    async fn waits_at_start() {
        let change = Duration::from_secs(3);
        for (name, before, after, want, over_ipv6) in [
            ("IPv4", ONLY_IPV4, ONLY_IPV4, Duration::ZERO, false),
            ("both", BOTH, BOTH, Duration::ZERO, false),
            ("no network", NO_NETWORK, NO_NETWORK, Duration::ZERO, false),
            ("only IPv6", ONLY_IPV6, ONLY_IPV6, IPV4_PATIENCE, true),
            ("IPv4 comes up", ONLY_IPV6, BOTH, change, false),
            ("network goes away", ONLY_IPV6, NO_NETWORK, change, false),
            ("IPv4 is forbidden", FORBIDS_IPV4, FORBIDS_IPV4, Duration::ZERO, false),
        ] {
            let (watch, move_to) = moving(before);
            let start = Instant::now();
            tokio::spawn(async move {
                sleep_until(start + change - Duration::from_millis(1)).await;
                move_to(after);
            });
            watch.wait_at_start().await;
            let took = start.elapsed();
            assert!(took >= want && took <= want + Duration::from_secs(1), "{name}: waited {took:?}");
            assert_eq!(watch.look().over_ipv6, over_ipv6, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn notices_other_version() {
        let (watch, move_to) = moving(BOTH);
        let changed = watch.version_changed();
        assert!(!changed());
        move_to(NO_NETWORK);
        assert!(!changed());
        move_to(ONLY_IPV6);
        assert!(!changed());
        sleep(IPV4_PATIENCE + Duration::from_secs(1)).await;
        assert!(changed());
        let changed = watch.version_changed();
        assert!(!changed());
        move_to(BOTH);
        assert!(changed());
    }

    /// The user learns why the client does not use IPv6 if it cannot connect over IPv4, and only
    /// then.
    #[tokio::test]
    async fn advice() {
        let not_connected = || Error::msg("refused").marked(NotConnected);
        for (network, err, want) in [
            (BOTH, not_connected(), true),
            (BOTH, Error::msg("other"), false),
            (ONLY_IPV4, not_connected(), false),
            (ONLY_IPV6, not_connected(), false),
            (NO_NETWORK, not_connected(), false),
        ] {
            let before = err.to_string();
            let text = RouteWatch::with_routes(move || network).with_advice(err).to_string();
            assert!(text.starts_with(&before), "{text}");
            assert_eq!(text.contains("does not use it while there is a route for IPv4"), want, "{network:?}: {text}");
        }
    }

    /// Only some addresses of a computer show that a network has given it one.
    #[test]
    fn usable_addresses() {
        for (name, from4, from6, ipv4, ipv6) in [
            ("no network", None, None, false, false),
            ("IPv4 behind a router", Some("192.168.1.2"), None, true, false),
            ("only IPv6", None, Some("2001:db8::2"), false, true),
            ("IPv6 behind a translator", None, Some("fd00::2"), false, true),
            ("both", Some("198.51.100.2"), Some("2001:db8::2"), true, true),
            ("IPv4 over a network that has only IPv6 (464XLAT)", Some("192.0.0.2"), Some("2001:db8::2"), true, true),
            ("IPv6 that ends at the router", None, Some("fe80::2"), false, false),
            ("the same with IPv4", Some("192.168.1.2"), Some("fe80::2"), true, false),
            ("no answer to DHCP, and nothing better to try", Some("169.254.1.2"), None, true, false),
            ("no answer to DHCP, but IPv6", Some("169.254.1.2"), Some("2001:db8::2"), false, true),
        ] {
            let ip = |text: Option<&str>| text.map(|text| text.parse::<IpAddr>().unwrap());
            let (from4, from6) = (ip(from4), ip(from6));
            assert_eq!(usable(from4, from6, false), Network { ipv4, ipv6, forbidden: false }, "{name}");
            let ipv4 = ipv4 && !is_link_local(from4.unwrap());
            assert_eq!(usable(from4, from6, true), Network { ipv4, ipv6, forbidden: !ipv4 }, "{name}, one forbidden");
        }
    }

    /// What the client makes of the routes of several computers.
    #[test]
    fn network_from_routes() {
        let from = |ip: &str| Route::From(ip.parse().unwrap());
        let (none, forbids) = (Route::None, Route::Forbids);
        let (home, tunnel, own6) = (from("192.168.1.2"), from("10.8.0.2"), from("2001:db8:5::2"));
        let (local, local6) = (from("169.254.7.7"), from("fe80::7"));
        let addr = |text: &str| text.parse::<SocketAddr>().unwrap();
        let (authority, other) = (addr("198.51.100.1:443"), addr("198.51.100.2:443"));
        let authority6 = addr("[2001:db8:7::1]:443");
        // The routes to the address for documentation, to two authorities, and over IPv6
        for (name, routes, want) in [
            ("no VPN", [home, home, home, own6], BOTH),
            ("VPN is up", [tunnel, tunnel, tunnel, own6], BOTH),
            ("VPN is down", [forbids, forbids, forbids, own6], FORBIDS_IPV4),
            ("VPN is down, no IPv6", [forbids, forbids, forbids, none], Network { forbidden: true, ..NO_NETWORK }),
            ("no IPv4", [none, none, none, own6], ONLY_IPV6),
            ("blocks addresses for documentation, no IPv4", [forbids, none, none, own6], ONLY_IPV6),
            ("blocks addresses for documentation", [forbids, home, home, own6], BOTH),
            ("blocks an authority", [home, forbids, forbids, own6], BOTH),
            ("blocks an authority and addresses for documentation", [forbids, forbids, home, own6], BOTH),
            ("no network", [none; 4], NO_NETWORK),
            ("link-local route to one address", [local, tunnel, tunnel, own6], BOTH),
            ("link-local route to two addresses", [local, local, tunnel, own6], BOTH),
            ("link-local route to the last address", [tunnel, tunnel, local, own6], BOTH),
            ("link-local route to one address, VPN is down", [local, forbids, forbids, own6], FORBIDS_IPV4),
            ("link-local route to one address, no IPv4", [local, none, none, own6], ONLY_IPV6),
            ("only link-local routes", [local, local, local, local6], ONLY_IPV4),
        ] {
            let route = |addr: SocketAddr| match addr {
                _ if addr.is_ipv6() => routes[3],
                EXAMPLE_IPV4 => routes[0],
                _ if addr == authority => routes[1],
                _ => routes[2],
            };
            assert_eq!(routes_to([EXAMPLE_IPV4, EXAMPLE_IPV6, authority, authority6, other], route), want, "{name}");
        }
    }

    #[test]
    fn routes_of_this_computer() {
        let loopback = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 9);
        let ipv4 = loopback("127.0.0.1");
        assert_eq!(routes_to([], route_from), NO_NETWORK);
        assert_eq!(route_from(ipv4), Route::From(ipv4.ip()));
        assert_eq!(routes_to([ipv4], route_from), ONLY_IPV4);
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            assert_eq!(routes_to([loopback("::1")], route_from), ONLY_IPV6);
        }
        routes_to_internet(); // Must not panic, whatever it says.
    }

    #[cfg(unix)]
    #[test]
    fn errors_without_route() {
        use rustix::io::Errno;
        for (errno, want) in [
            (Errno::NETUNREACH, true),
            (Errno::AFNOSUPPORT, true),
            (Errno::ACCESS, false),
            (Errno::INVAL, false),
            (Errno::HOSTUNREACH, false),
            (Errno::PERM, false),
        ] {
            assert_eq!(means_no_route(&errno.into()), want, "{errno}");
        }
    }
}
