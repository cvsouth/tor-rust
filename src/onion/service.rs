//! Time periods, and what depends on them: the keys of a service, and which relays have its
//! descriptor.

use curve25519_dalek::edwards::CompressedEdwardsY;
use jiff::Timestamp;

use super::{SHARED_RANDOM_RUN, TIME_PERIOD, TIME_PERIOD_OFFSET, hash};
use crate::descriptor::RelayInfo;
use crate::directory::Consensus;
use crate::error::{Error, Result, bail};

/// The base point of Ed25519, in the form that key blinding uses.
const BASE_POINT: &str = "(15112221349535400772501151409588531511454012693041857206046113283949847762202, \
                          46316835694926478169428394003475163141307993866256225615783033603165251855960)";

/// Reports whether services no longer publish descriptors for the time period of the consensus.
/// They do so until there is a new shared random value after its end.
pub(crate) fn period_over(consensus: &Consensus, now: Timestamp) -> bool {
    Period::of(consensus).number < Period::at(last_shared_random(minutes(now)), consensus).number
}

fn minutes(time: Timestamp) -> i64 {
    time.as_second() / 60
}

/// Returns when the newest shared random value at that time became valid.
fn last_shared_random(minutes: i64) -> i64 {
    minutes - minutes % SHARED_RANDOM_RUN
}

#[derive(Clone, Copy, PartialEq)]
struct Period {
    number: i64,
    /// In minutes.
    length: i64,
}

impl Period {
    /// Returns the time period at a time, in minutes since 1970.
    fn at(minutes: i64, consensus: &Consensus) -> Period {
        let length = consensus.params.get("hsdir_interval").map_or(TIME_PERIOD, |length| (*length).clamp(5, 14400));
        Period { number: (minutes - TIME_PERIOD_OFFSET) / length, length }
    }

    /// Returns the time period of a consensus. The clock does not matter, which can be wrong.
    fn of(consensus: &Consensus) -> Period {
        Period::at(minutes(consensus.valid_after), consensus)
    }

    /// Returns the shared random value for the time period of a consensus: the newest one from
    /// before the period began.
    fn shared_random(self, consensus: &Consensus) -> [u8; 32] {
        let current_since = last_shared_random(minutes(consensus.valid_after));
        let value = match Period::at(current_since, consensus) == self {
            true => consensus.shared_rand_previous,
            false => consensus.shared_rand_current,
        };
        // If it is missing, the authorities have not agreed on one.
        value.unwrap_or_else(|| {
            hash(&[b"shared-random-disaster", &self.length.to_be_bytes(), &self.number.to_be_bytes()])
        })
    }
}

/// An onion service in the time period of a consensus.
pub(super) struct Service {
    /// The key that its descriptor has. Whoever does not know the address cannot tell whose it is.
    pub(super) blinded_key: [u8; 32],
    /// Only those who know the address can compute it.
    pub(super) subcredential: [u8; 32],
}

impl Service {
    /// The key is the one in the address.
    pub(super) fn new(key: &[u8; 32], consensus: &Consensus) -> Result<Service> {
        let point = CompressedEdwardsY(*key).decompress().ok_or(Error::msg("the key of the service is not valid"))?;
        let blinded_key = point.mul_clamped(blinding_factor(key, Period::of(consensus))).compress().to_bytes();
        let credential = hash(&[b"credential", key]);
        Ok(Service { blinded_key, subcredential: hash(&[b"subcredential", &credential, &blinded_key]) })
    }

    /// Returns the relays that have the descriptor. The consensus is one of the same time period.
    pub(super) fn hs_dirs(&self, consensus: &Consensus) -> Result<Vec<RelayInfo>> {
        let param = |name, default, max| consensus.params.get(name).copied().unwrap_or(default).clamp(1, max);
        let replicas = param("hsdir_n_replicas", 2, 16);
        let spread = param("hsdir_spread_fetch", 3, 128) as usize;

        let period = Period::of(consensus);
        let random = period.shared_random(consensus);
        let relays = consensus.relays.iter().filter(|relay| relay.flags.hs_dir);
        let mut ring: Vec<_> =
            relays.filter_map(|relay| Some((relay_index(&relay.ed25519_id()?, &random, period), relay))).collect();
        let mut chosen = Vec::new();
        for replica in 1..=replicas {
            // The next ones on the ring that have not been chosen yet
            let start = service_index(&self.blinded_key, replica, period);
            ring.sort_unstable_by_key(|(index, _)| (*index < start, *index));
            chosen.extend(ring.drain(..spread.min(ring.len())).filter_map(|(_, relay)| relay.info()));
        }
        if chosen.is_empty() {
            bail!("the consensus has no relays that keep the descriptors of onion services");
        }
        Ok(chosen)
    }
}

fn blinding_factor(key: &[u8; 32], period: Period) -> [u8; 32] {
    let (number, length) = (period.number.to_be_bytes(), period.length.to_be_bytes());
    hash(&[b"Derive temporary signing key\0", key, BASE_POINT.as_bytes(), b"key-blind", &number, &length])
}

fn service_index(blinded_key: &[u8; 32], replica: i64, period: Period) -> [u8; 32] {
    let (number, length) = (period.number.to_be_bytes(), period.length.to_be_bytes());
    hash(&[b"store-at-idx", blinded_key, &replica.to_be_bytes(), &length, &number])
}

fn relay_index(ed25519_id: &[u8; 32], shared_random: &[u8; 32], period: Period) -> [u8; 32] {
    hash(&[b"node-idx", ed25519_id, shared_random, &period.number.to_be_bytes(), &period.length.to_be_bytes()])
}

#[cfg(any(test, fuzzing))]
pub(super) mod testing {
    use curve25519_dalek::scalar::clamp_integer;
    use curve25519_dalek::{EdwardsPoint, Scalar};
    use ed25519_dalek::{Signature, SignatureError, Signer, SigningKey};
    use sha2::{Digest, Sha512};

    use super::*;

    /// The secret part of a blinded key, which only the service can compute.
    pub(crate) struct BlindedKey(Scalar);

    impl BlindedKey {
        pub(crate) fn new(identity: &SigningKey, consensus: &Consensus) -> BlindedKey {
            let factor = blinding_factor(identity.verifying_key().as_bytes(), Period::of(consensus));
            BlindedKey(Scalar::from_bytes_mod_order(clamp_integer(factor)) * identity.to_scalar())
        }
    }

    impl Signer<Signature> for BlindedKey {
        fn try_sign(&self, message: &[u8]) -> Result<Signature, SignatureError> {
            let hash = |parts: &[&[u8]]| Scalar::from_bytes_mod_order_wide(&Sha512::digest(parts.concat()).into());
            let point = |secret| EdwardsPoint::mul_base(secret).compress().to_bytes();
            let nonce = hash(&[self.0.as_bytes(), message]);
            let challenge = hash(&[&point(&nonce), &point(&self.0), message]);
            Ok(Signature::from_components(point(&nonce), (nonce + challenge * self.0).to_bytes()))
        }
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER_PERMISSIVE;
    use jiff::ToSpan;

    use super::*;
    use crate::directory::testing::relay;

    fn hex(text: &str) -> [u8; 32] {
        HEXLOWER_PERMISSIVE.decode(text.as_bytes()).unwrap().try_into().unwrap()
    }

    /// Returns a consensus with that many relays, which all keep descriptors.
    fn consensus(valid_after: &str, relays: u16) -> Consensus {
        let mut consensus = Consensus::default();
        consensus.valid_after = valid_after.parse().unwrap();
        consensus.shared_rand_current = Some([0xaa; 32]);
        consensus.shared_rand_previous = Some([0xbb; 32]);
        consensus.relays = (1..=relays).map(|n| relay(n, "HSDir")).collect();
        consensus
    }

    /// The numbers are from rend-spec and from C Tor's test_hs_common.c.
    #[test]
    fn time_periods() {
        for (time, interval, number, length) in [
            ("1970-01-01T12:00:00Z", None, 0, 1440),
            ("1973-05-20T01:50:33Z", None, 1234, 1440),
            ("2016-04-13T11:00:00Z", None, 16903, 1440),
            ("2016-04-13T11:15:01Z", None, 16903, 1440),
            ("2016-04-13T11:59:59Z", None, 16903, 1440),
            ("2016-04-13T12:00:00Z", None, 16904, 1440),
            ("2016-04-13T12:00:00Z", Some(720), 2 * 16904, 720),
            ("2016-04-13T12:00:00Z", Some(0), 288 * 16904, 5),
            ("2016-04-13T12:00:00Z", Some(99999), 1690, 14400),
        ] {
            let mut consensus = consensus(time, 0);
            consensus.params.extend(interval.map(|minutes| ("hsdir_interval".to_string(), minutes)));
            let period = Period::of(&consensus);
            assert_eq!((period.number, period.length), (number, length), "{time}, {interval:?}");
        }
    }

    #[test]
    fn period_is_over_at_next_shared_random_value() {
        for (valid_after, over) in [
            ("2026-03-02T09:00:00Z", "2026-03-03T00:00:00Z"),
            ("2026-03-02T12:00:00Z", "2026-03-04T00:00:00Z"),
            ("2026-03-02T23:00:00Z", "2026-03-04T00:00:00Z"),
        ] {
            let (consensus, over) = (consensus(valid_after, 0), over.parse::<Timestamp>().unwrap());
            assert!(!period_over(&consensus, over - 1.minute()), "{valid_after}");
            assert!(period_over(&consensus, over), "{valid_after}");
        }
    }

    #[test]
    fn shared_random_values() {
        // SHA3-256("shared-random-disaster" | INT_8(1440) | INT_8(18262)), from Python's hashlib
        let disaster = hex("9e1b580dde49a2826daabfb4d6480b927c77ad35fedc81a0be72a0db63b9a989");
        let (current, previous) = ([0xaa; 32], [0xbb; 32]);
        for (valid_after, wanted, unused) in [
            ("2020-01-01T12:00:00Z", current, previous),
            ("2020-01-01T23:00:00Z", current, previous),
            ("2020-01-02T00:00:00Z", previous, current),
            ("2020-01-02T11:00:00Z", previous, current),
        ] {
            let mut consensus = consensus(valid_after, 0);
            let period = Period::of(&consensus);
            assert_eq!(period.shared_random(&consensus), wanted, "{valid_after}");
            let keep = |value: [u8; 32]| move |found: &[u8; 32]| *found == value;
            for (kept, result) in [(wanted, wanted), (unused, disaster)] {
                consensus.shared_rand_current = Some(current).filter(keep(kept));
                consensus.shared_rand_previous = Some(previous).filter(keep(kept));
                assert_eq!(period.shared_random(&consensus), result, "{valid_after}");
            }
        }
    }

    /// The first values are those of test_blinding_basics in C Tor's test_hs_common.c.
    #[test]
    fn blinds_keys() {
        let key = hex("833990B085C1A688C1D4C8B1F6B56AFAF5A2ECA674449E1D704F83765CCB7BC6");
        let mut consensus = consensus("1973-05-20T01:50:33Z", 0);
        let factor = blinding_factor(&key, Period::of(&consensus));
        assert_eq!(factor, hex("379E50DB31FEE6775ABD0AF6FB7C371E060308F4F847DB09FE4CFE13AF602287"));
        let service = Service::new(&key, &consensus).unwrap();
        assert_eq!(service.blinded_key, hex("3A50BF210E8F9EE955AE0014F7A6917FB65EBF098A86305ABB508D1A7291B6D5"));
        assert_eq!(service.subcredential, hex("635D55907816E8D76398A675A50B1C2F3E36B42A5CA77BA3A0441285161AE07D"));

        consensus.valid_after += 24.hours();
        assert_ne!(Service::new(&key, &consensus).unwrap().blinded_key, service.blinded_key);
        assert!(Service::new(&[2; 32], &consensus).is_err(), "not a key");
    }

    /// The hashes are those of test_hs_indexes in C Tor's test_hs_common.c.
    #[test]
    fn indexes() {
        let period = Period { number: 42, length: 1440 };
        let service = hex("37e5cbbd56a22823714f18f1623ece5983a0d64c78495a8cfab854245e5f9a8a");
        assert_eq!(service_index(&[0x42; 32], 1, period), service);
        let relay = hex("db475361014a09965e7e5e4d4a25b8f8d4b8f16cb1d8a7e95eed50249cc1a2d5");
        assert_eq!(relay_index(&[0x42; 32], &[0x43; 32], period), relay);
    }

    /// Other implementations choose the same relays.
    #[test]
    fn chooses_relays() {
        let service = Service { blinded_key: [0x42; 32], subcredential: [0; 32] };
        let chosen = |consensus: &Consensus| -> Vec<usize> {
            let found = service.hs_dirs(consensus).unwrap();
            let number =
                |relay| consensus.relays.iter().position(|other| other.info().as_ref() == Some(relay)).unwrap();
            found.iter().map(|relay| number(relay) + 1).collect()
        };
        for (valid_after, relays, numbers) in [
            ("2016-04-13T14:00:00Z", 1, &[1][..]),
            ("2016-04-13T14:00:00Z", 5, &[5, 4, 2, 1, 3]),
            ("2016-04-13T14:00:00Z", 20, &[5, 9, 20, 4, 6, 16]),
            ("2016-04-13T14:00:00Z", 200, &[5, 182, 181, 43, 100, 149]),
            ("2016-04-14T06:00:00Z", 5, &[1, 5, 4, 3, 2]),
            ("2016-04-14T06:00:00Z", 200, &[75, 195, 180, 93, 76, 48]),
        ] {
            assert_eq!(chosen(&consensus(valid_after, relays)), numbers, "{valid_after}, {relays} relays");
        }

        let mut consensus = consensus("2016-04-13T14:00:00Z", 200);
        for (replicas, spread, count) in [(1, 2, 2), (2, 1, 2), (0, 3, 3), (99, 1, 16), (1, 0, 1), (1, 999, 128)] {
            consensus.params.insert("hsdir_n_replicas".into(), replicas);
            consensus.params.insert("hsdir_spread_fetch".into(), spread);
            let found = chosen(&consensus);
            assert_eq!((found[0], found.len()), (5, count), "{replicas} replicas, {spread} relays for each");
        }
        assert_eq!(chosen(&consensus)[..3], [5, 182, 181]);

        // Two that would be chosen are not suitable.
        consensus.params.clear();
        consensus.relays[4].flags.hs_dir = false;
        consensus.relays[181].microdesc = None;
        assert_eq!(chosen(&consensus)[0], 181);
        consensus.relays.iter_mut().for_each(|relay| relay.flags.hs_dir = false);
        assert!(service.hs_dirs(&consensus).unwrap_err().to_string().contains("no relays"));
    }
}
