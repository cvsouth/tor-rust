use std::collections::{HashMap, HashSet};
use std::net::SocketAddrV4;
use std::str::FromStr;

use data_encoding::HEXUPPER_PERMISSIVE;
use jiff::{SignedDuration, Timestamp};
use sha1::{Digest, Sha1};
use sha2::Sha256;

use super::{AUTHORITIES, KeyCert, Relay, RelayFlags};
use crate::error::{Result, bail};
use crate::internal::clock;
use crate::internal::document::{self, Item, base64_array, items};

/// How many authorities have to sign a consensus: more than half of them.
pub(super) const MIN_SIGNATURES: usize = 5;

/// How far outside of its time a consensus is still good enough to be used, as in C Tor. That
/// lets a client work while its clock is wrong, or while the authorities do not agree on a new
/// consensus. Relays change slowly enough for that. But whoever sends the consensus can also
/// hold back newer ones for that long.
pub(super) const REASONABLY_LIVE: SignedDuration = SignedDuration::from_hours(24);

/// How wrong the clock may be for a consensus that is otherwise valid.
const CLOCK_SKEW: SignedDuration = SignedDuration::from_mins(5);

/// The list of relays that the directory authorities agree on. The default is empty.
#[derive(Clone, Debug, Default)]
pub struct Consensus {
    /// When it became valid.
    pub valid_after: Timestamp,
    /// When there should be a newer one.
    pub fresh_until: Timestamp,
    /// When clients should no longer use it.
    pub valid_until: Timestamp,
    /// The newest shared random value. The places of onion services depend on it.
    pub shared_rand_current: Option<[u8; 32]>,
    /// The one before.
    pub shared_rand_previous: Option<[u8; 32]>,
    /// The relays.
    pub relays: Vec<Relay>,
    /// Settings for all clients and relays.
    pub params: HashMap<String, i64>,
    pub(super) bandwidth_weights: HashMap<String, i64>,
    document: Vec<u8>,
    /// How much of it the signatures cover.
    signed: usize,
}

impl Consensus {
    /// Reads a consensus, if more than half of the directory authorities have signed it. That
    /// does not show how old it is: see [`Consensus::check_time`].
    pub fn verify(document: Vec<u8>, certs: &[KeyCert]) -> Result<Consensus> {
        let text = document::text(&document);
        let header: Vec<_> = text.lines().next().unwrap_or_default().split_ascii_whitespace().take(3).collect();
        if header != ["network-status-version", "3", "microdesc"] {
            bail!("not a consensus with microdescriptors");
        }
        // The signatures cover what is up to the first of them, and the space after its keyword.
        // Anyone can change what follows.
        const SIGNATURE: &str = "\ndirectory-signature ";
        let Some(end) = text.find(SIGNATURE) else { bail!("the consensus has no signature") };
        let signed = end + SIGNATURE.len();
        check_signatures(&document[..signed], &text[end + 1..], certs)?;

        let consensus = Consensus::parse(&text[..signed])?;
        drop(text);
        Ok(Consensus { document, signed, ..consensus })
    }

    pub(super) fn parse(signed: &str) -> Result<Consensus> {
        let mut consensus = Consensus::default();
        let mut relay: Option<Relay> = None; // The one that the items are about
        for item in items(signed) {
            let item = item?;
            match (item.keyword, &mut relay) {
                ("valid-after", _) => consensus.valid_after = item.time()?,
                ("fresh-until", _) => consensus.fresh_until = item.time()?,
                ("valid-until", _) => consensus.valid_until = item.time()?,
                ("shared-rand-current-value", _) => consensus.shared_rand_current = base64_array(item.word(1)),
                ("shared-rand-previous-value", _) => consensus.shared_rand_previous = base64_array(item.word(1)),
                ("params", _) => consensus.params = numbers(item.args).collect(),
                ("bandwidth-weights", _) => consensus.bandwidth_weights = numbers(item.args).collect(),
                ("r", _) => {
                    consensus.relays.extend(relay);
                    relay = parse_relay(&item);
                }
                ("a", Some(relay)) if relay.ipv6.is_none() => relay.ipv6 = document::ipv6(item.word(0)),
                ("m", Some(relay)) => relay.microdesc_digest = base64_array(item.word(0)),
                ("s", Some(relay)) => relay.flags = RelayFlags::parse(item.args),
                ("w", Some(relay)) => {
                    let bandwidth = numbers(item.args).find(|(name, _)| name == "Bandwidth");
                    relay.bandwidth = bandwidth.map_or(0, |(_, value)| value);
                }
                _ => {}
            }
        }
        consensus.relays.extend(relay);
        Ok(consensus)
    }

    /// Fails unless the consensus is valid now, give or take five minutes.
    pub fn check_time(&self) -> Result<()> {
        let now = clock::now();
        if now < self.valid_after - CLOCK_SKEW {
            bail!("the consensus is from the future (valid after {}, and it is {now})", self.valid_after);
        }
        if now > self.valid_until + CLOCK_SKEW {
            bail!("the consensus has expired (valid until {}, and it is {now})", self.valid_until);
        }
        Ok(())
    }

    /// Reports whether the consensus is valid now, or was or will be within 24 hours. That is good
    /// enough for as long as there is no better one.
    pub fn is_reasonably_live(&self) -> bool {
        let now = clock::now();
        now >= self.valid_after - REASONABLY_LIVE && now <= self.valid_until + REASONABLY_LIVE
    }

    /// The document that it was read from.
    pub(super) fn document(&self) -> &[u8] {
        &self.document
    }

    /// The part of it that the signatures cover.
    pub(super) fn signed(&self) -> &[u8] {
        &self.document[..self.signed]
    }

    /// Returns the [`Consensus::path_fraction`] that a client needs before it builds circuits.
    pub fn min_path_fraction(&self) -> f64 {
        let percent = self.params.get("min_paths_for_circs_pct").copied().unwrap_or(60);
        percent.clamp(25, 95) as f64 / 100.0
    }

    /// Reports whether clients are to name relays by their Ed25519 identity too when they extend a
    /// circuit (see [`Setup::extend`](crate::circuit::Setup::extend)).
    pub fn extend_by_ed25519_id(&self) -> bool {
        self.params.get("ExtendByEd25519ID").is_some_and(|value| *value > 0)
    }

    /// Returns how many of all possible paths the client can build with the microdescriptors that
    /// it has, weighted by bandwidth. A directory server could leave out those of relays that it
    /// does not want the client to use. A relay that turns out not to be fit for a position does
    /// not count, but until its microdescriptor is there, it does.
    pub fn path_fraction(&self) -> f64 {
        self.known_fraction(Position::Guard, Relay::may_be_guard)
            * self.known_fraction(Position::Middle, |relay| relay.flags.fast)
            * self.known_fraction(Position::Exit, |relay| {
                relay.flags.exit && !relay.flags.bad_exit && relay.allows_port(80) && relay.allows_port(443)
            })
    }

    /// Returns the part that relays with a microdescriptor have in the bandwidth of all that are
    /// eligible for a position. If none of them has any, it is their part in the number of relays.
    fn known_fraction(&self, position: Position, eligible: impl Fn(&Relay) -> bool) -> f64 {
        let weights = self.weights(position);
        let relays = self.relays.iter().filter(|relay| relay.flags.running && relay.flags.valid && eligible(relay));
        let (mut known, mut all) = ([0.0; 2], [0.0; 2]);
        for relay in relays {
            for (i, count) in [weights.apply(relay), 1.0].into_iter().enumerate() {
                all[i] += count;
                known[i] += if relay.microdesc.is_some() { count } else { 0.0 };
            }
        }
        match all {
            [bandwidth, _] if bandwidth > 0.0 => known[0] / bandwidth,
            [_, relays] if relays > 0.0 => known[1] / relays,
            _ => 0.0,
        }
    }

    /// Returns the weights for choosing a relay for a position. As in C Tor, all are equal if the
    /// consensus does not have all of them.
    pub(crate) fn weights(&self, position: Position) -> Weights {
        // A guard that is not an exit is never in the third group, so that needs no weight.
        let [both, guard, exit, other] = match position {
            Position::Guard => ["Wgd", "Wgg", "", "Wgm"],
            Position::Middle => ["Wmd", "Wmg", "Wme", "Wmm"],
            Position::Exit => ["Wed", "Weg", "Wee", "Wem"],
            Position::Directory => ["Wbd", "Wbg", "Wbe", "Wbm"],
        }
        .map(|name| match name {
            "" => Some(0.0),
            name => self.bandwidth_weights.get(name).filter(|weight| **weight >= 0).map(|weight| *weight as f64),
        });
        match (both, guard, exit, other) {
            (Some(both), Some(guard), Some(exit), Some(other)) => Weights { both, guard, exit, other },
            _ => Weights { both: 1.0, guard: 1.0, exit: 1.0, other: 1.0 },
        }
    }
}

/// What a relay is chosen for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Position {
    Guard,
    Middle,
    Exit,
    /// The end of a circuit for requests to its directory server.
    Directory,
}

/// How much the bandwidth of relays counts for a position. It depends on what else they can be
/// used for: if there are few exits, for example, they are not to spend it as middles.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Weights {
    /// For relays that can be guards and exits.
    both: f64,
    guard: f64,
    exit: f64,
    other: f64,
}

impl Weights {
    /// Returns the weighted bandwidth of a relay.
    pub(crate) fn apply(&self, relay: &Relay) -> f64 {
        let weight = match (relay.flags.guard, relay.flags.exit && !relay.flags.bad_exit) {
            (true, true) => self.both,
            (true, false) => self.guard,
            (false, true) => self.exit,
            (false, false) => self.other,
        };
        relay.bandwidth as f64 * weight
    }
}

/// Fails unless enough authorities have signed.
fn check_signatures(signed: &[u8], signatures: &str, certs: &[KeyCert]) -> Result<()> {
    // Only once, not for each signature: a hostile document can have thousands of them.
    let (sha1, sha256) = (Sha1::digest(signed), Sha256::digest(signed));
    let mut valid = HashSet::new();
    for item in items(signatures).map_while(Result::ok).filter(|item| item.keyword == "directory-signature") {
        let words: Vec<_> = item.args.split_ascii_whitespace().collect();
        let (hash, authority, key) = match words[..] {
            [authority, key] | ["sha1", authority, key] => (&sha1[..], authority, key),
            ["sha256", authority, key] => (&sha256[..], authority, key),
            _ => continue,
        };
        let digest = |text: &str| HEXUPPER_PERMISSIVE.decode(text.as_bytes()).unwrap_or_default();
        let (authority, key) = (digest(authority), digest(key));
        let cert = certs.iter().find(|cert| cert.authority == authority[..] && cert.signing_key.digest() == key[..]);
        if let (Some(cert), Ok(signature)) = (cert, item.object("SIGNATURE"))
            && !valid.contains(&cert.authority)
            && AUTHORITIES.iter().any(|authority| authority.v3_ident == cert.authority)
            && cert.signing_key.verify(hash, &signature).is_ok()
        {
            valid.insert(cert.authority);
        }
    }
    if valid.len() < MIN_SIGNATURES {
        bail!("the consensus has {} valid signatures, and needs {MIN_SIGNATURES}", valid.len());
    }
    Ok(())
}

/// Reads what follows `r`: the nickname, the identity, when the relay has published its descriptor
/// (two words), the address, the OR port, and another port that is no longer in use.
fn parse_relay(item: &Item<'_>) -> Option<Relay> {
    let words: Vec<_> = item.args.split_ascii_whitespace().collect();
    let [nickname, rsa_id, _, _, ip, port, ..] = words[..] else { return None };
    Some(Relay {
        nickname: nickname.to_string(),
        rsa_id: base64_array(rsa_id)?,
        ipv4: format!("{ip}:{port}").parse().ok().filter(|addr: &SocketAddrV4| addr.port() != 0)?,
        ipv6: None,
        flags: RelayFlags::default(),
        bandwidth: 0,
        microdesc_digest: None,
        microdesc: None,
    })
}

impl RelayFlags {
    pub(super) fn parse(list: &str) -> RelayFlags {
        let has = |flag| list.split_ascii_whitespace().any(|item| item == flag);
        RelayFlags {
            authority: has("Authority"),
            bad_exit: has("BadExit"),
            exit: has("Exit"),
            fast: has("Fast"),
            guard: has("Guard"),
            hs_dir: has("HSDir"),
            middle_only: has("MiddleOnly"),
            no_ed_consensus: has("NoEdConsensus"),
            running: has("Running"),
            stable: has("Stable"),
            v2_dir: has("V2Dir"),
            valid: has("Valid"),
        }
    }
}

/// Goes through a list like `Wbd=0 Wbe=0`.
fn numbers<N: FromStr>(list: &str) -> impl Iterator<Item = (String, N)> + '_ {
    list.split_ascii_whitespace().filter_map(|item| {
        let (name, value) = item.split_once('=')?;
        Some((name.to_string(), value.parse().ok()?))
    })
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXUPPER;
    use jiff::ToSpan;

    use super::super::testing::{key_cert, key_certs, relay, signed};
    use super::super::{Microdesc, PortPolicy};
    use super::*;
    use crate::internal::clock::fake;
    use crate::internal::document::testing::object;
    use crate::internal::rsa_key::testing::{private_key, sign};

    /// What an authority that runs C Tor 0.4.9.18 has made.
    const CTOR: &str = include_str!("../../testdata/consdiff-full.txt");

    fn items_of(consensus: &str) -> &str {
        &consensus[..consensus.find("directory-signature ").unwrap()]
    }

    #[test]
    fn reads_consensus_of_ctor() {
        let consensus = Consensus::verify(signed(items_of(CTOR), 9), &key_certs()).unwrap();
        assert_eq!(consensus.valid_after, "2026-12-23T20:25:00Z".parse().unwrap());
        assert_eq!(consensus.fresh_until, "2026-12-23T20:26:00Z".parse().unwrap());
        assert_eq!(consensus.valid_until, "2026-12-23T20:28:00Z".parse().unwrap());
        let shared_rand = |text| base64_array(text);
        assert_eq!(consensus.shared_rand_current, shared_rand("IsGNylJaFwJjDF5GmGpHmobFsYBGuS4yN+Ayb3yoOxg="));
        assert_eq!(consensus.shared_rand_previous, shared_rand("B0v83gJzBkTJFYumyBx/BKqY+B5y4Ds9U8sEpqTbjAI="));
        assert_eq!(consensus.params["DoSCircuitCreationBurst"], 60);
        assert_eq!((consensus.bandwidth_weights["Wbm"], consensus.bandwidth_weights["Wed"]), (10000, 0));
        assert_eq!(consensus.relays.len(), 22);

        let exit = consensus.relays.iter().find(|relay| relay.nickname == "texit").unwrap();
        assert_eq!(Some(exit.rsa_id), base64_array("PcumyAAVI/8XXO5Z3GIr/YysumM"));
        assert_eq!(exit.microdesc_digest, base64_array("FXL6plKrgmqPOWH4Kr8genlEDoYGWgOTPPdXS0DDDfw"));
        assert_eq!((exit.ipv4, exit.ipv6), ("10.117.0.10:9001".parse().unwrap(), None));
        assert_eq!(exit.bandwidth, 10000);
        let flags = RelayFlags {
            exit: true,
            fast: true,
            hs_dir: true,
            running: true,
            v2_dir: true,
            valid: true,
            ..RelayFlags::default()
        };
        assert_eq!(exit.flags, flags);
        assert_eq!(consensus.relays.iter().filter(|relay| relay.flags.authority).count(), 7);
    }

    /// Changes a relay of the consensus, and returns it.
    fn changed(old: &str, new: &str) -> Option<Relay> {
        let text = items_of(CTOR).replacen(old, new, 1);
        assert_ne!(text, items_of(CTOR));
        let consensus = Consensus::parse(&text).unwrap();
        assert!(consensus.relays.len() >= 21);
        consensus.relays.into_iter().find(|relay| relay.nickname == "texit")
    }

    #[test]
    fn reads_items_of_relays() {
        let addr = "10.117.0.10 9001 0\n";
        let with_ipv6 = |lines: &str| changed(addr, &format!("{addr}{lines}")).unwrap().ipv6;
        assert_eq!(with_ipv6("a [2001:db8::1]:9001\n"), "[2001:db8::1]:9001".parse().ok());
        assert_eq!(
            with_ipv6("a 192.0.2.1:1\na x\na [::]:1\na [2001:db8::2]:2 more\na [2001:db8::3]:3\n"),
            "[2001:db8::2]:2".parse().ok()
        );
        let all = "Authority BadExit Exit Fast Guard HSDir MiddleOnly NoEdConsensus Running Stable V2Dir Valid New";
        let flags = changed("s Exit Fast HSDir Running V2Dir Valid", &format!("s {all}")).unwrap().flags;
        let RelayFlags { authority, bad_exit, exit, fast, guard, hs_dir, .. } = flags;
        let RelayFlags { middle_only, no_ed_consensus, running, stable, v2_dir, valid, .. } = flags;
        assert_eq!([authority, bad_exit, exit, fast, guard, hs_dir], [true; 6]);
        assert_eq!([middle_only, no_ed_consensus, running, stable, v2_dir, valid], [true; 6]);
    }

    #[test]
    fn leaves_out_malformed_relays() {
        let line = "r texit PcumyAAVI/8XXO5Z3GIr/YysumM 2038-01-01 00:00:00 10.117.0.10 9001 0\n";
        for new in [
            "r texit PcumyAAVI/8XXO5Z3GIr/YysumM 2038-01-01 00:00:00 10.117.0.10\n",
            "r texit PcumyAAVI/8XXO5Z3GIr/Yysu 2038-01-01 00:00:00 10.117.0.10 9001 0\n",
            "r texit PcumyAAVI/8XXO5Z3GIr/Yysu!! 2038-01-01 00:00:00 10.117.0.10 9001 0\n",
            "r texit PcumyAAVI/8XXO5Z3GIr/YysumM 2038-01-01 00:00:00 10.117.0 9001 0\n",
            "r texit PcumyAAVI/8XXO5Z3GIr/YysumM 2038-01-01 00:00:00 10.117.0.10 65536 0\n",
            "r texit PcumyAAVI/8XXO5Z3GIr/YysumM 2038-01-01 00:00:00 10.117.0.10 0 0\n",
        ] {
            assert!(changed(line, new).is_none(), "{new}");
        }
    }

    #[test]
    fn needs_most_authorities() {
        let items = items_of(CTOR);
        let certs = key_certs();
        assert!(Consensus::verify(signed(items, 5), &certs).is_ok());
        assert!(Consensus::verify(signed(items, 4), &certs).is_err());
        assert!(Consensus::verify(signed(items, 9), &certs[..4]).is_err());
        assert!(Consensus::verify(signed(items, 9), &[]).is_err());
        assert!(Consensus::verify(items.into(), &certs).is_err(), "no signatures");
        assert!(Consensus::verify(Vec::new(), &certs).is_err());

        let certs_of =
            |ids: &mut dyn FnMut(usize) -> [u8; 20], key| -> Vec<_> { (0..9).map(|i| key_cert(ids(i), key)).collect() };
        assert!(
            Consensus::verify(signed(items, 9), &certs_of(&mut |i| AUTHORITIES[i].v3_ident, 1)).is_err(),
            "other keys"
        );
        assert!(
            Consensus::verify(signed(items, 9), &certs_of(&mut |i| AUTHORITIES[i].rsa_id, 0)).is_err(),
            "not v3_ident"
        );

        // Others can have certificates too, and sign.
        let others = certs_of(&mut |i| AUTHORITIES[i].rsa_id, 0);
        let hex = |id: [u8; 20]| HEXUPPER.encode(&id);
        let rename = |text: String, authority: &super::super::Authority| {
            text.replace(&hex(authority.v3_ident), &hex(authority.rsa_id))
        };
        let text = AUTHORITIES.iter().fold(String::from_utf8(signed(items, 9)).unwrap(), rename);
        assert!(text.contains(&hex(AUTHORITIES[0].rsa_id)));
        assert!(Consensus::verify(text.into(), &others).is_err(), "not authorities");
    }

    #[test]
    fn signatures_are_for_the_text() {
        let certs = key_certs();
        let good = signed(items_of(CTOR), 9);
        for (name, old, new) in [
            ("another relay", "r texit ", "r texix "),
            ("a relay less", "\nr texit ", "\nx texit "),
            ("another kind of document", "version 3 microdesc", "version 3 ns"),
            ("another version", "version 3 microdesc", "version 4 microdesc"),
            ("text before it", "network-status-version", "\nnetwork-status-version"),
        ] {
            let text = str::from_utf8(&good).unwrap().replacen(old, new, 1);
            assert!(Consensus::verify(text.into(), &certs).is_err(), "{name}");
        }
        // What follows the first signature is not signed, so nothing is read from it.
        let consensus = Consensus::verify(good.clone(), &certs).unwrap();
        let more = [&good[..], b"r evil PcumyAAVI/8XXO5Z3GIr/YysumM 2038-01-01 00:00:00 10.1.1.1 9001 0\nparams x=1\n"]
            .concat();
        let with_more = Consensus::verify(more, &certs).unwrap();
        assert_eq!(with_more.relays.len(), consensus.relays.len());
        assert_eq!((with_more.params, with_more.signed), (consensus.params, consensus.signed));
        // An authority that has signed something else with the same key does not help.
        for text in ["network-status-version 3\n", "dir-key-certificate-version 3\n"] {
            assert!(Consensus::verify(signed(text, 9), &certs).is_err(), "{text}");
        }
    }

    /// An authority cannot sign for others: its signature counts once, whatever names it is
    /// repeated under.
    #[test]
    fn one_authority_counts_once() {
        let good = signed(items_of(CTOR), 9);
        let id = AUTHORITIES[0].v3_ident;
        assert!(Consensus::verify(good.clone(), &vec![key_cert(id, 0); 9]).is_err());
        let name = |i: usize| HEXUPPER.encode(&AUTHORITIES[i].v3_ident);
        let text = (1..9).fold(String::from_utf8(good).unwrap(), |text, i| text.replace(&name(i), &name(0)));
        assert!(Consensus::verify(text.into(), &key_certs()).is_err());
    }

    #[test]
    fn forms_of_signatures() {
        let items = items_of(CTOR);
        let (key, key_digest) = (private_key(0), HEXUPPER.encode(&key_certs()[0].signing_key.digest()));
        let sha1 = sign(&key, &Sha1::digest(format!("{items}directory-signature ")));
        let sha256 = sign(&key, &Sha256::digest(format!("{items}directory-signature ")));
        for (name, words, label, signature, counts) in [
            ("sha256", "sha256 ID KEY", "SIGNATURE", &sha256, true),
            ("sha1", "sha1 ID KEY", "SIGNATURE", &sha1, true),
            ("sha1 without a name", "ID KEY", "SIGNATURE", &sha1, true),
            ("another hash than it says", "sha1 ID KEY", "SIGNATURE", &sha256, false),
            ("unknown hash", "sha512 ID KEY", "SIGNATURE", &sha256, false),
            ("no key", "ID", "SIGNATURE", &sha1, false),
            ("too much", "sha256 ID KEY more", "SIGNATURE", &sha256, false),
            ("another object", "sha256 ID KEY", "MESSAGE", &sha256, false),
        ] {
            let mut text = items.to_string();
            for authority in AUTHORITIES {
                let words = words.replace("ID", &HEXUPPER.encode(&authority.v3_ident)).replace("KEY", &key_digest);
                text += &format!("directory-signature {words}\n{}", object(label, signature));
            }
            let verify = |text: String| Consensus::verify(text.into(), &key_certs()).is_ok();
            assert_eq!(verify(text.clone()), counts, "{name}");
            assert!(!verify(text.to_lowercase().replace(&items.to_lowercase(), items)), "{name} in lower case");
        }
    }

    #[test]
    fn keeps_bytes_that_are_not_text() {
        let text = items_of(CTOR).replacen("contact auth2@example.invalid", "contact auth2 M%ller", 1);
        let document = |byte: u8| {
            let mut document: Vec<u8> = text.clone().into();
            let at = document.iter().position(|byte| *byte == b'%').unwrap();
            document[at] = byte;
            let hash = Sha256::digest([&document[..], b"directory-signature "].concat());
            let (signature, key) =
                (object("SIGNATURE", &sign(&private_key(0), &hash)), key_certs()[0].signing_key.digest());
            for authority in AUTHORITIES {
                let names = [&authority.v3_ident, &key].map(|name| HEXUPPER.encode(name)).join(" ");
                document.extend(format!("directory-signature sha256 {names}\n{signature}").bytes());
            }
            document
        };
        let consensus = Consensus::verify(document(0xfc), &key_certs()).unwrap();
        assert_eq!(consensus.relays.len(), 22);
        assert_eq!(consensus.document(), document(0xfc));
        assert!(consensus.signed().ends_with(b"\ndirectory-signature "));
        let mut changed = document(0xfc);
        let at = changed.iter().position(|byte| *byte == 0xfc).unwrap();
        changed[at] = 0xfd;
        assert!(Consensus::verify(changed, &key_certs()).is_err());
    }

    #[test]
    fn malformed_times() {
        for old in ["valid-after 2026", "fresh-until 2026", "valid-until 2026"] {
            assert!(Consensus::parse(&CTOR.replacen(old, "valid-after x", 1)).is_err(), "{old}");
        }
    }

    #[test]
    fn times() {
        let consensus = Consensus::parse(items_of(CTOR)).unwrap(); // Valid for 3 minutes
        let day = 24 * 60;
        for (minutes, valid, reasonably_live) in [
            (0, true, true),
            (-5, true, true),
            (-6, false, true),
            (7, true, true),
            (9, false, true),
            (-day + 1, false, true),
            (-day - 1, false, false),
            (day + 2, false, true),
            (day + 4, false, false),
        ] {
            let _clock = fake::set(consensus.valid_after + minutes.minutes());
            assert_eq!(consensus.check_time().is_ok(), valid, "{minutes} minutes");
            assert_eq!(consensus.is_reasonably_live(), reasonably_live, "{minutes} minutes");
        }
        assert!(!Consensus::default().is_reasonably_live() && Consensus::default().check_time().is_err());
    }

    #[test]
    fn params() {
        let consensus = |params: &str| Consensus::parse(&format!("params x=1 {params} bad=x more\n")).unwrap();
        for (percent, want) in [("80", 0.8), ("25", 0.25), ("95", 0.95), ("24", 0.25), ("-1", 0.25), ("100", 0.95)] {
            assert_eq!(consensus(&format!("min_paths_for_circs_pct={percent}")).min_path_fraction(), want);
        }
        assert_eq!(consensus("").min_path_fraction(), 0.6);
        // C Tor takes values outside of the range from 0 to 1 for the nearest one in it.
        for (value, want) in [("0", false), ("1", true), ("2", true), ("-1", false)] {
            assert_eq!(consensus(&format!("ExtendByEd25519ID={value}")).extend_by_ed25519_id(), want);
        }
        assert!(!consensus("").extend_by_ed25519_id());
    }

    const GUARD: &str = "Guard";
    const EXIT: &str = "Exit";

    /// Returns a consensus with these weights in which the relays have a flag, a bandwidth and
    /// maybe a microdescriptor.
    fn network(weights: &[(&str, i64)], relays: &[(&str, u64, bool)]) -> Consensus {
        let relays = relays.iter().enumerate().map(|(i, &(flags, bandwidth, known))| {
            let mut relay = Relay { bandwidth, ..relay(i as u16, flags) };
            relay.microdesc = relay.microdesc.filter(|_| known);
            relay
        });
        let bandwidth_weights = weights.iter().map(|(name, weight)| (name.to_string(), *weight)).collect();
        Consensus { relays: relays.collect(), bandwidth_weights, ..Consensus::default() }
    }

    /// Weights of 10000 for all, except for these.
    fn weights<'a>(others: &[(&'a str, i64)]) -> Vec<(&'a str, i64)> {
        const NAMES: [&str; 15] =
            ["Wbd", "Wbe", "Wbg", "Wbm", "Wed", "Wee", "Weg", "Wem", "Wgd", "Wgg", "Wgm", "Wmd", "Wme", "Wmg", "Wmm"];
        let weight = |name| others.iter().find(|(other, _)| *other == name).map_or(10000, |(_, weight)| *weight);
        NAMES.into_iter().map(|name| (name, weight(name))).collect()
    }

    /// The groups are those of `compute_weighted_bandwidths` in C Tor.
    #[test]
    fn weights_of_ctor() {
        let all: Vec<_> =
            "Wbd=1 Wbe=2 Wbg=3 Wbm=4 Wed=5 Wee=6 Weg=7 Wem=8 Wgd=9 Wgg=10 Wgm=11 Wmd=12 Wme=13 Wmg=14 Wmm=15"
                .split(' ')
                .map(|item| item.split_once('=').unwrap())
                .map(|(name, weight)| (name, weight.parse().unwrap()))
                .collect();
        let relays =
            ["Guard Exit", "Guard", "Exit", "", "Exit BadExit", "Guard Exit BadExit"].map(|flags| (flags, 2, true));
        let weighted = |weights: &[_], position| {
            let network = network(weights, &relays);
            let weights = network.weights(position);
            network.relays.iter().map(|relay| weights.apply(relay) / 2.0).collect::<Vec<_>>()
        };
        for (position, want, last) in [
            (Position::Guard, [9, 10, 0, 11, 11, 10], "Wgm"),
            (Position::Middle, [12, 14, 13, 15, 15, 14], "Wmd"),
            (Position::Exit, [5, 7, 6, 8, 8, 7], "Weg"),
            (Position::Directory, [1, 3, 2, 4, 4, 3], "Wbe"),
        ] {
            assert_eq!(weighted(&all, position), want.map(f64::from), "{position:?}");
            // All are equal if one is missing or is not valid.
            let without: Vec<_> = all.iter().copied().filter(|(name, _)| *name != last).collect();
            assert_eq!(weighted(&without, position), [1.0; 6], "{position:?}");
            let negative: Vec<_> = all.iter().map(|&(name, w)| (name, if name == last { -1 } else { w })).collect();
            assert_eq!(weighted(&negative, position), [1.0; 6], "{position:?}");
            assert_eq!(weighted(&[], position), [1.0; 6], "{position:?}");
        }
    }

    #[test]
    fn path_fraction() {
        for (name, weights, relays, want) in [
            ("no relays", vec![], vec![], 0.0),
            ("nothing known", vec![], vec![(GUARD, 5, false), ("", 5, false), (EXIT, 5, false)], 0.0),
            ("everything known", vec![], vec![(GUARD, 5, true), ("", 5, true), (EXIT, 5, true)], 1.0),
            ("no exits", vec![], vec![(GUARD, 5, true), ("", 5, true)], 0.0),
            (
                "bandwidth counts, not the number of relays",
                vec![],
                vec![(GUARD, 1, true), (GUARD, 1, true), (GUARD, 98, false), (EXIT, 100, true)],
                0.02 * 102.0 / 200.0,
            ),
            (
                "product of the three positions",
                weights(&[("Wmg", 0), ("Wme", 0)]),
                vec![
                    (GUARD, 1, true),
                    (GUARD, 1, false),
                    ("", 1, true),
                    ("", 1, false),
                    (EXIT, 1, true),
                    (EXIT, 1, false),
                ],
                0.125,
            ),
            (
                "each position has its own weights",
                weights(&[("Wgd", 0), ("Wmd", 0), ("Wed", 5000), ("Wmg", 0), ("Wme", 0)]),
                vec![(GUARD, 10, true), ("", 10, true), (EXIT, 10, true), ("Guard Exit", 20, false)],
                0.5,
            ),
            ("without bandwidth, relays count", vec![], vec![("Guard Exit", 0, true), ("Guard Exit", 0, false)], 0.125),
        ] {
            let got = network(&weights, &relays).path_fraction();
            assert!((got - want).abs() < 1e-9, "{name}: {got}, want {want}");
        }

        // Relays that are no good as exits do not stand in for the exit that is not known.
        let mut network = network(&[], &[(GUARD, 5, true), (EXIT, 5, false), ("Exit BadExit", 5, true)]);
        for (flags, policy) in [("", "accept 80,443"), (EXIT, "accept 80"), (EXIT, "accept 443"), (EXIT, "accept 22")] {
            let microdesc = Microdesc { exit_policy: PortPolicy::parse(policy), ..Microdesc::default() };
            network.relays.push(Relay { microdesc: Some(microdesc.into()), ..relay(50, flags) });
        }
        assert_eq!(network.path_fraction(), 0.0);
    }

    /// Relays that cannot be used at a position do not count for it, so it does not matter that
    /// the client does not have their microdescriptors.
    #[test]
    fn path_fraction_counts_only_usable_relays() {
        type Change = fn(&mut Relay);
        let changes: [(&str, bool, Change); 7] = [
            (EXIT, true, |relay| relay.flags.bad_exit = true),
            (GUARD, false, |relay| relay.flags.running = false),
            ("Guard Exit", false, |relay| relay.flags.valid = false),
            (GUARD, false, |relay| relay.flags.no_ed_consensus = true),
            (GUARD, false, |relay| relay.flags.fast = false),
            ("Guard Exit", true, |relay| {
                let microdesc = Microdesc { ed25519_id: None, ..Microdesc::clone(relay.microdesc.as_ref().unwrap()) };
                relay.microdesc = Some(microdesc.into());
            }),
            (EXIT, true, |relay| {
                let exit_policy = PortPolicy::parse("accept 443");
                let microdesc = Microdesc { exit_policy, ..Microdesc::clone(relay.microdesc.as_ref().unwrap()) };
                relay.microdesc = Some(microdesc.into());
            }),
        ];
        for (i, (flags, known, change)) in changes.into_iter().enumerate() {
            let zero = [("Wmg", 0), ("Wme", 0), ("Wmd", 0)]; // So it is about guards and exits only
            let mut network =
                network(&weights(&zero), &[(GUARD, 5, true), ("", 5, true), (EXIT, 5, true), (flags, 5, known)]);
            change(&mut network.relays[3]);
            assert_eq!(network.path_fraction(), 1.0, "change {i}");
        }
    }
}
