use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use data_encoding::BASE64_NOPAD;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::fetch::{LIMIT, TimedOut, fetch_until};
use super::{PortPolicy, Relay};
use crate::circuit::Circuit;
use crate::descriptor::parse_family;
use crate::error::{Error, Result};
use crate::internal::document::{self, base64_array, items};

/// What clients need to know about a relay besides what is in the consensus.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Microdesc {
    /// The Curve25519 key for the ntor handshake.
    pub ntor_key: [u8; 32],
    /// The Ed25519 identity key. [`Relay::ed25519_id`] says whether it counts.
    pub ed25519_id: Option<[u8; 32]>,
    /// The RSA identities of the relays that it claims to be of one family with.
    pub family: Vec<[u8; 20]>,
    /// The families that it has proved to belong to.
    pub family_ids: Vec<String>,
    /// To which ports it connects.
    pub exit_policy: PortPolicy,
    /// The same for destinations with IPv6 addresses.
    pub ipv6_policy: PortPolicy,
}

pub(super) type Microdescs = HashMap<[u8; 32], Arc<Microdesc>>;

impl Microdesc {
    /// Reads a microdescriptor, if it has the key that circuits need.
    pub(super) fn parse(text: &str) -> Option<Microdesc> {
        let (mut ntor_key, mut microdesc) = (None, Microdesc::default());
        for item in items(text) {
            let item = item.ok()?;
            match item.keyword {
                "ntor-onion-key" => ntor_key = base64_array(item.word(0)),
                "id" if item.word(0) == "ed25519" => microdesc.ed25519_id = base64_array(item.word(1)),
                "family" => microdesc.family = parse_family(item.args),
                "family-ids" => microdesc.family_ids = item.args.split_ascii_whitespace().map(String::from).collect(),
                "p" => microdesc.exit_policy = PortPolicy::parse(item.args),
                "p6" => microdesc.ipv6_policy = PortPolicy::parse(item.args),
                _ => {}
            }
        }
        Some(Microdesc { ntor_key: ntor_key?, ..microdesc })
    }
}

/// Reads microdescriptors that follow each other. The hash of each is its name.
pub(super) fn parse_all(documents: &[u8]) -> impl Iterator<Item = ([u8; 32], Microdesc)> {
    // As a line of its own, this is only at the start of one.
    const FIRST_LINE: &str = "onion-key\n";
    let text = document::text(documents);
    let lines = text.match_indices(FIRST_LINE).map(|(at, _)| at);
    let starts: Vec<_> = lines.filter(|at| *at == 0 || text.as_bytes()[at - 1] == b'\n').collect();
    let ends: Vec<_> = starts.iter().skip(1).copied().chain([text.len()]).collect();
    starts.into_iter().zip(ends).filter_map(move |(start, end)| {
        Some((Sha256::digest(&documents[start..end]).into(), Microdesc::parse(&text[start..end])?))
    })
}

/// Gives each relay its microdescriptor, if it is there. The others stay as they are.
pub(super) fn assign(relays: &mut [Relay], microdescs: &Microdescs) {
    for relay in relays {
        if let Some(microdesc) = relay.microdesc_digest.and_then(|digest| microdescs.get(&digest)) {
            relay.microdesc = Some(microdesc.clone());
        }
    }
}

/// Returns the microdescriptors that the relays have.
pub(super) fn collect(relays: &[Relay]) -> Microdescs {
    relays.iter().filter_map(|relay| Some((relay.microdesc_digest?, relay.microdesc.clone()?))).collect()
}

/// Takes the microdescriptors of relays that have not published a new one since an older
/// consensus from the relays of that.
pub fn copy_microdescs(relays: &mut [Relay], from: &[Relay]) {
    assign(relays, &collect(from));
}

/// How many microdescriptors to ask for at once. C Tor also asks for up to 500, although dir-spec
/// has a limit of 92: that is for requests that may go through an HTTP proxy.
pub(crate) const MICRODESCS_PER_REQUEST: usize = 500;

/// The most bytes that the answer to one request may have, without compression. Relays may publish
/// 20 KB each, but the 500 longest microdescriptors have about 500 KB together.
const MAX_ANSWER: usize = 10 * 1024 * 1024;

/// Fetches the microdescriptors of those relays that do not have theirs yet, over a circuit to a
/// directory server.
///
/// It fails if the server has sent none at all. A server can also leave out some, for example
/// those of relays that it does not want the client to use. So look at
/// [`Consensus::path_fraction`](super::Consensus::path_fraction) before you build circuits, and
/// if it is too low, ask another server.
pub async fn fetch_microdescs(circuit: &Arc<Circuit>, relays: &mut [Relay]) -> Result<()> {
    let digests = relays.iter().filter(|relay| relay.microdesc.is_none()).filter_map(|relay| relay.microdesc_digest);
    let missing: HashSet<_> = digests.clone().collect();
    let mut digests: Vec<_> = digests.collect();
    digests.dedup();
    if digests.is_empty() {
        return Ok(());
    }

    let deadline = Instant::now() + LIMIT; // For all requests together
    let mut found = false;
    let mut error = Error::msg("the directory has sent none of those asked for");
    for batch in digests.chunks(MICRODESCS_PER_REQUEST) {
        let names: Vec<_> = batch.iter().map(|digest| BASE64_NOPAD.encode(digest)).collect();
        let path = format!("/tor/micro/d/{}", names.join("-"));
        match fetch_until(deadline, circuit, &path, None, MAX_ANSWER).await {
            Ok(documents) => {
                let microdescs = parse_all(&documents).filter(|(digest, _)| missing.contains(digest));
                let microdescs: Microdescs = microdescs.map(|(digest, desc)| (digest, Arc::new(desc))).collect();
                found |= !microdescs.is_empty();
                assign(relays, &microdescs);
            }
            Err(err) => {
                let give_up = err.is::<TimedOut>();
                error = err;
                if give_up {
                    break;
                }
            }
        }
    }
    if found { Ok(()) } else { Err(error.context("fetch microdescriptors")) }
}

#[cfg(test)]
mod tests {
    use super::super::testing::relay;
    use super::*;
    use crate::internal::document::testing::object;

    fn text(key: u8, items: &str) -> String {
        format!("onion-key\nntor-onion-key {}\n{items}", BASE64_NOPAD.encode(&[key; 32]))
    }

    #[test]
    fn reads_microdescriptor() {
        let family = format!("${}", "A1".repeat(20));
        let items = format!(
            "a [2001:db8::1]:9001\nfamily {family} nick\nfamily-ids ed25519:one ed25519:two\np accept 80,443\n\
             p6 reject 25\nid ed25519 {}\nid rsa1024 {}\n",
            BASE64_NOPAD.encode(&[9; 32]),
            BASE64_NOPAD.encode(&[8; 20]),
        );
        // Those of older consensus methods have a key here that is no longer used.
        let old = text(7, &items).replacen('\n', &format!("\n{}", object("RSA PUBLIC KEY", &[1; 140])), 1);
        for text in [text(7, &items), old] {
            let want = Microdesc {
                ntor_key: [7; 32],
                ed25519_id: Some([9; 32]),
                family: vec![[0xa1; 20]],
                family_ids: vec!["ed25519:one".into(), "ed25519:two".into()],
                exit_policy: PortPolicy::parse("accept 80,443"),
                ipv6_policy: PortPolicy::parse("reject 25"),
            };
            assert_eq!(Microdesc::parse(&text), Some(want));
        }
        assert_eq!(Microdesc::parse(&text(7, "")), Some(Microdesc { ntor_key: [7; 32], ..Microdesc::default() }));
    }

    #[test]
    fn malformed_keys() {
        for text in ["", "onion-key\n", "onion-key\nntor-onion-key\n", "onion-key\nntor-onion-key AAAA\n"] {
            assert_eq!(Microdesc::parse(text), None, "{text}");
        }
        assert_eq!(Microdesc::parse(&text(7, "").replace("Bw", "!!")), None);
        for id in ["", "AAAA", "!"] {
            assert_eq!(Microdesc::parse(&text(7, &format!("id ed25519 {id}\n"))).unwrap().ed25519_id, None, "{id}");
        }
    }

    #[test]
    fn splits_microdescriptors() {
        let texts = [text(1, "p accept 80\n"), text(2, "family onion-key\n"), "onion-key\n".into(), text(3, "")];
        let hash = |text: &str| <[u8; 32]>::from(Sha256::digest(text));
        let found: Vec<_> =
            parse_all(texts.concat().as_bytes()).map(|(digest, desc)| (digest, desc.ntor_key[0])).collect();
        assert_eq!(found, [(hash(&texts[0]), 1), (hash(&texts[1]), 2), (hash(&texts[3]), 3)]);
        assert_eq!(parse_all(b"").count(), 0);
        assert_eq!(parse_all(b"x\n").count(), 0);

        // One that is not text does not spoil the others.
        let broken = [texts[0].as_bytes(), b"onion-key\nfamily \xff\n", texts[3].as_bytes()].concat();
        assert_eq!(
            parse_all(&broken).map(|(digest, _)| digest).collect::<Vec<_>>(),
            [hash(&texts[0]), hash(&texts[3])]
        );
    }

    #[test]
    fn copies_microdescriptors() {
        let old = [relay(1, ""), relay(2, ""), relay(3, "")];
        let mut new = [relay(4, ""), relay(2, ""), relay(1, ""), relay(5, "")];
        let new_desc = new[3].microdesc.clone();
        for relay in &mut new[..3] {
            relay.microdesc = None;
        }
        new[2].flags.no_ed_consensus = true;
        copy_microdescs(&mut new, &old);
        assert_eq!(new[0].microdesc, None);
        assert_eq!(new[1].microdesc, old[1].microdesc);
        assert_eq!(new[2].microdesc, old[0].microdesc);
        assert_eq!(new[3].microdesc, new_desc);
        assert_eq!((new[1].ed25519_id(), new[2].ed25519_id()), (old[1].ed25519_id(), None));
    }
}
