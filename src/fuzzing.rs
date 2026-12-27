//! Everything that reads what others have written, for the fuzzer in `fuzz/`. A target takes any
//! bytes and panics if something is wrong with what comes out.
//!
//! The tests run all targets too, with random changes to their seeds.

use std::borrow::Cow;

use data_encoding::HEXUPPER;
use tokio::runtime::{Builder, Runtime};

use crate::bridge::Line;
use crate::descriptor::Descriptor;
use crate::descriptor::testing::{TestDescriptor, cert, ed25519_key};
use crate::internal::clock;
use crate::internal::torcert::Cert;
use crate::internal::torcert::testing::build_with_key;
use crate::{circuit, directory, link, onion, pt, socks};

/// Something that reads what others have written.
pub struct Target {
    /// Its name.
    pub name: &'static str,
    /// Reads an input. Returns whether there was nothing wrong with that.
    pub run: fn(&[u8]) -> bool,
    /// Returns inputs to begin with. There is nothing wrong with the first one.
    pub seeds: fn() -> Vec<Vec<u8>>,
}

/// Returns all targets.
pub fn targets() -> impl Iterator<Item = &'static Target> {
    let modules = [circuit::fuzz::TARGETS, directory::fuzz::TARGETS, link::fuzz::TARGETS, onion::fuzz::TARGETS];
    let more = [pt::fuzz::TARGETS, socks::fuzz::TARGETS, TARGETS];
    modules.into_iter().chain(more).flatten()
}

const TARGETS: &[Target] = &[
    Target { name: "bridge_line", run: bridge_line, seeds: bridge_lines },
    Target { name: "certificate", run: certificate, seeds: certificates },
    Target { name: "descriptor", run: descriptor, seeds: descriptors },
    Target { name: "descriptor_items", run: descriptor_items, seeds: items },
];

/// Splits an input at bytes that are in no text. Parts that are missing are empty.
pub(crate) fn parts<const N: usize>(input: &[u8]) -> [&[u8]; N] {
    let mut parts = input.splitn(N, |byte| *byte == 0xff);
    std::array::from_fn(|_| parts.next().unwrap_or_default())
}

pub(crate) fn text(input: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(input)
}

pub(crate) fn seeds<T: AsRef<[u8]>>(seeds: impl IntoIterator<Item = T>) -> Vec<Vec<u8>> {
    seeds.into_iter().map(|seed| seed.as_ref().to_vec()).collect()
}

pub(crate) fn block_on<T>(future: impl Future<Output = T>) -> T {
    thread_local! {
        static RUNTIME: Runtime = Builder::new_current_thread().enable_time().build().unwrap();
    }
    RUNTIME.with(|runtime| runtime.block_on(future))
}

fn bridge_line(input: &[u8]) -> bool {
    let Ok(line) = text(input).parse::<Line>() else { return false };
    let args = line.encoded_args();
    assert!(line.addr.port() != 0 && args.len() <= 510, "{} with {args:?}", line.addr);
    // The line written out again means the same.
    let Line { transport, addr, rsa_id, args } = &line;
    let transport = transport.as_deref().unwrap_or_default();
    let fingerprint = rsa_id.map(|id| HEXUPPER.encode(&id)).unwrap_or_default();
    let again = format!("{transport} {addr} {fingerprint} {}", args.join(" "));
    assert!(again.parse::<Line>().is_ok_and(|again| again == line), "{again:?}");
    true
}

fn bridge_lines() -> Vec<Vec<u8>> {
    const FINGERPRINT: &str = "0123456789ABCDEF0123456789abcdef01234567";
    seeds([
        format!(r"obfs4 192.0.2.1:9001 {FINGERPRINT} cert=x a=;\"),
        format!("[2001:db8::1]:9001 {FINGERPRINT}"),
        "Bridge 2001:db8::1".into(),
        "192.0.2.1 0123 4567 89AB CDEF 0123 4567 89ab cdef 0123 4567".into(),
        "\"snowflake 192.0.2.3:80 url=https://example.com/ ice=stun:example.com:3478\",".into(),
    ])
}

fn certificate(input: &[u8]) -> bool {
    Cert::parse(input).is_ok_and(|cert| cert.verify_with_own_key(clock::now()).is_ok())
}

fn certificates() -> Vec<Vec<u8>> {
    let expires = clock::now() + jiff::SignedDuration::from_hours(48);
    seeds([build_with_key(4, 1, &[7; 32], expires, &ed25519_key(1)), vec![1; 104]])
}

fn descriptor(input: &[u8]) -> bool {
    Descriptor::parse(&text(input)).is_ok()
}

fn descriptors() -> Vec<Vec<u8>> {
    let good = TestDescriptor::new().text();
    let swapped = good.replacen("\nrouter-signature\n", "\n", 1).replacen("router ", "router-signature\nrouter ", 1);
    seeds([good.clone(), good + "ntor-onion-key AAAA\n", swapped])
}

/// The items are in a descriptor that has the right signatures.
fn descriptor_items(input: &[u8]) -> bool {
    let relay = TestDescriptor { items: format!("{}\n", text(input)), ..TestDescriptor::new() };
    let Ok(Descriptor { info, .. }) = Descriptor::parse(&relay.text()) else { return false };
    assert_eq!((info.rsa_id, info.ed25519_id), (relay.rsa_id(), Some(relay.master_key)));
    true
}

fn items() -> Vec<Vec<u8>> {
    let family = cert("FAMILY CERT", 12, 1, &ed25519_key(1), &ed25519_key(3));
    seeds([
        format!("or-address [2001:db8::7]:9002\nfamily $AAAA\nfamily-cert\n{family}"),
        "family-cert\n-----BEGIN FAMILY CERT-----\n-----END FAMILY CERT-----\n".into(),
        "identity-ed25519\nmaster-key-ed25519\nfamily\nor-address\n".into(),
    ])
}

#[cfg(test)]
mod tests {
    use std::panic::catch_unwind;
    use std::thread;
    use std::time::{Duration, Instant};

    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom;
    use rand::{RngExt, SeedableRng};

    use super::*;

    /// Changes an input in a few places: a byte, or all that is between two places. What gets there
    /// is random, or from one of the seeds.
    fn change(input: &mut Vec<u8>, seeds: &[Vec<u8>], rng: &mut StdRng) {
        for _ in 0..rng.random_range(1..4) {
            let at = rng.random_range(0..=input.len());
            let end = rng.random_range(at..=input.len().min(at + 40));
            let other = seeds.choose(rng).unwrap();
            let new = &other[rng.random_range(0..=other.len())..];
            let new = new[..new.len().min(rng.random_range(0..40))].iter().copied();
            match rng.random_range(0..4) {
                0 => _ = input.splice(at..at, new),
                1 => _ = input.splice(at..end, new),
                2 => input.insert(at, rng.random()),
                _ => {
                    if let Some(byte) = input.get_mut(at) {
                        *byte = rng.random();
                    }
                }
            }
        }
    }

    #[test]
    fn targets_take_everything() {
        let check = |target: &Target| {
            let seeds = (target.seeds)();
            assert!((target.run)(&seeds[0]), "{} refuses its first seed", target.name);
            let mut rng = StdRng::seed_from_u64(1);
            let began = Instant::now();
            for i in 0..30_000 {
                if i > 1000 && began.elapsed() > Duration::from_secs(1) {
                    break; // It checks signatures, which takes much longer than to read something
                }
                let mut input = seeds[i % seeds.len()].clone();
                if i >= seeds.len() {
                    change(&mut input, &seeds, &mut rng);
                }
                let result = catch_unwind(|| (target.run)(&input));
                assert!(result.is_ok(), "{} fails with \"{}\"", target.name, input.escape_ascii());
            }
        };
        thread::scope(|scope| targets().for_each(|target| _ = scope.spawn(move || check(target))));
    }
}
