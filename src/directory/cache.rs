use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fs, io};

use data_encoding::{BASE64, BASE64_NOPAD, HEXUPPER};
use jiff::Timestamp;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::microdesc::{Microdescs, assign, collect};
use super::{Consensus, KeyCert, Microdesc, PortPolicy, Relay};
use crate::descriptor::parse_family;
use crate::error::{Context, Error, Result};
use crate::internal::atomicfile;

/// Keeps the documents in files, so that a client need not download all of them at each start.
/// The files have the format of tor-go, the version of this client in Go.
#[derive(Clone, Debug)]
pub struct Cache {
    dir: Option<PathBuf>,
}

const CONSENSUS: &str = "consensus.json";
const MICRODESCS: &str = "microdescriptors.json";
const KEY_CERTS: &str = "keycerts.json";

/// The documents are stored as bytes, which are base64 in JSON. A string of JSON could not hold
/// text that is not UTF-8, and without any of its bytes the signatures would be wrong.
#[derive(Serialize, Deserialize)]
struct CachedConsensus {
    #[serde(serialize_with = "to_base64", deserialize_with = "from_base64")]
    document: Vec<u8>,
    valid_until: Timestamp,
    fresh_until: Timestamp,
}

/// Nothing says that the certificates are still what they were, so they are checked again.
#[derive(Serialize, Deserialize)]
struct CachedKeyCert {
    #[serde(serialize_with = "to_base64", deserialize_with = "from_base64")]
    document: Vec<u8>,
}

/// This has to change when [`CachedMicrodesc`] gets another field, so that old files do not count.
const MICRODESCS_VERSION: u32 = 3;

#[derive(Serialize, Deserialize)]
struct CachedMicrodescs {
    version: u32,
    /// By the hash of the microdescriptor, as it is in the consensus.
    relays: HashMap<String, CachedMicrodesc>,
}

#[derive(Serialize, Deserialize)]
struct CachedMicrodesc {
    ntor_onion_key: [u8; 32],
    ed25519_id: [u8; 32],
    has_ntor_key: bool,
    has_ed25519: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    family: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    family_ids: Vec<String>,
    exit_policy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ipv6_policy: String,
}

fn to_base64<S: Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&BASE64.encode(data))
}

fn from_base64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    BASE64.decode(String::deserialize(deserializer)?.as_bytes()).map_err(D::Error::custom)
}

impl Cache {
    /// Uses a directory, which is created when there is something to save. With `None`, nothing
    /// is ever saved or found.
    pub fn new(dir: Option<PathBuf>) -> Cache {
        Cache { dir }
    }

    /// Returns the directory that the client uses, `.daphne/tor-cache` in the user's home
    /// directory, if there is one.
    pub fn default_dir() -> Option<PathBuf> {
        // This also finds it if HOME is not set, as in some services.
        std::env::home_dir().filter(|home| !home.as_os_str().is_empty()).map(|home| home.join(".daphne/tor-cache"))
    }

    /// Returns the consensus in the cache, if these certificates show that it is signed and it is
    /// [reasonably live](Consensus::is_reasonably_live).
    pub fn load_consensus(&self, certs: &[KeyCert]) -> Option<Consensus> {
        let cached: CachedConsensus = self.load(CONSENSUS)?;
        Consensus::verify(cached.document, certs).ok().filter(Consensus::is_reasonably_live)
    }

    /// Saves a consensus, unless there is already a newer one, which it returns then. So a server
    /// that sends an old one cannot set the client back.
    pub fn save_consensus(&self, consensus: &Consensus, certs: &[KeyCert]) -> Result<Option<Consensus>> {
        if let Some(cached) = self.load_consensus(certs)
            && cached.valid_after > consensus.valid_after
        {
            return Ok(Some(cached));
        }
        let cached = CachedConsensus {
            document: consensus.document().to_vec(),
            valid_until: consensus.valid_until,
            fresh_until: consensus.fresh_until,
        };
        self.save(CONSENSUS, &cached).map(|()| None)
    }

    /// Gives relays the microdescriptors that are in the cache.
    pub fn load_microdescs(&self, relays: &mut [Relay]) {
        let cached = self.load(MICRODESCS).filter(|cached: &CachedMicrodescs| cached.version == MICRODESCS_VERSION);
        let microdescs = cached.into_iter().flat_map(|cached| cached.relays).filter_map(|(digest, cached)| {
            let digest = BASE64_NOPAD.decode(digest.as_bytes()).ok()?.try_into().ok()?;
            Some((digest, Arc::new(cached.read()?)))
        });
        assign(relays, &microdescs.collect::<Microdescs>());
    }

    /// Saves the microdescriptors of relays.
    pub fn save_microdescs(&self, relays: &[Relay]) -> Result<()> {
        let microdescs = collect(relays);
        let relays = microdescs.iter().map(|(digest, desc)| (BASE64_NOPAD.encode(digest), CachedMicrodesc::new(desc)));
        self.save(MICRODESCS, &CachedMicrodescs { version: MICRODESCS_VERSION, relays: relays.collect() })
    }

    /// Returns the certificates in the cache that are still valid.
    pub fn load_key_certs(&self) -> Vec<KeyCert> {
        let cached: Vec<CachedKeyCert> = self.load(KEY_CERTS).unwrap_or_default();
        cached.iter().flat_map(|cached| KeyCert::parse_all(&cached.document)).collect()
    }

    /// Saves certificates.
    pub fn save_key_certs(&self, certs: &[KeyCert]) -> Result<()> {
        let cached = certs.iter().map(|cert| CachedKeyCert { document: cert.document.clone().into() });
        self.save(KEY_CERTS, &cached.collect::<Vec<_>>())
    }

    fn load<T: DeserializeOwned>(&self, name: &str) -> Option<T> {
        serde_json::from_slice(&fs::read(self.dir.as_ref()?.join(name)).ok()?).ok()
    }

    fn save(&self, name: &str, content: &impl Serialize) -> Result<()> {
        let dir = self.dir.as_ref().ok_or(Error::msg("the cache has no directory"))?;
        create_private(dir).context("create the directory of the cache")?;
        let content = serde_json::to_vec(content).map_err(Error::new)?;
        atomicfile::write(&dir.join(name), &content).with_context(|| format!("write {name}"))
    }
}

/// Creates a directory that only this user can read.
pub(crate) fn create_private(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir)
}

impl CachedMicrodesc {
    fn new(microdesc: &Microdesc) -> CachedMicrodesc {
        let Microdesc { ntor_key, ed25519_id, family, family_ids, exit_policy, ipv6_policy } = microdesc;
        CachedMicrodesc {
            ntor_onion_key: *ntor_key,
            ed25519_id: ed25519_id.unwrap_or_default(),
            has_ntor_key: true,
            has_ed25519: ed25519_id.is_some(),
            family: family.iter().map(|id| format!("${}", HEXUPPER.encode(id))).collect(),
            family_ids: family_ids.clone(),
            exit_policy: exit_policy.to_string(),
            ipv6_policy: Some(ipv6_policy)
                .filter(|p| **p != PortPolicy::default())
                .map_or(String::new(), |p| p.to_string()),
        }
    }

    fn read(self) -> Option<Microdesc> {
        self.has_ntor_key.then(|| Microdesc {
            ntor_key: self.ntor_onion_key,
            ed25519_id: self.has_ed25519.then_some(self.ed25519_id),
            family: parse_family(&self.family.join(" ")),
            family_ids: self.family_ids,
            exit_policy: PortPolicy::parse(&self.exit_policy),
            ipv6_policy: PortPolicy::parse(&self.ipv6_policy),
        })
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::super::testing::{self, key_certs, relay, signed};
    use super::*;
    use crate::internal::clock::fake;

    fn cache() -> (TempDir, Cache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(dir.path().join("a/b")));
        (dir, cache)
    }

    /// Returns a consensus that is valid for three hours on this day.
    fn consensus(day: u32) -> Consensus {
        let times = ["valid-after", "fresh-until", "valid-until"].iter().zip([12, 13, 15]);
        let times: String = times.map(|(keyword, hour)| format!("{keyword} 2026-06-{day:02} {hour}:00:00\n")).collect();
        let items = format!("network-status-version 3 microdesc\n{times}params x={day}\n");
        Consensus::verify(signed(&items, 5), &key_certs()).unwrap()
    }

    fn write(cache: &Cache, name: &str, content: &str) {
        let dir = cache.dir.as_ref().unwrap();
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(name), content).unwrap();
    }

    #[test]
    fn keeps_consensus() {
        let (_dir, cache) = cache();
        let certs = key_certs();
        assert!(cache.load_consensus(&certs).is_none());
        let old = consensus(10);
        assert!(cache.save_consensus(&old, &certs).unwrap().is_none());

        let hours = jiff::SignedDuration::from_hours;
        let _clock = fake::set(old.valid_until + hours(1));
        let loaded = cache.load_consensus(&certs).unwrap();
        assert_eq!((loaded.document(), &loaded.params), (old.document(), &old.params));
        assert!(cache.load_consensus(&certs[..4]).is_none(), "not enough signatures");
        fake::jump(hours(24));
        assert!(cache.load_consensus(&certs).is_none(), "too old");
    }

    /// A server cannot set the client back to an older consensus.
    #[test]
    fn keeps_newest_consensus() {
        let (_dir, cache) = cache();
        let certs = key_certs();
        let _clock = fake::set(consensus(10).valid_after);
        let day = |consensus: Option<Consensus>| consensus.map(|consensus| consensus.params["x"]);
        assert_eq!(day(cache.save_consensus(&consensus(10), &certs).unwrap()), None);
        assert_eq!(day(cache.save_consensus(&consensus(9), &certs).unwrap()), Some(10));
        assert_eq!(day(cache.load_consensus(&certs)), Some(10));
        assert_eq!(day(cache.save_consensus(&consensus(11), &certs).unwrap()), None);
        assert_eq!(day(cache.load_consensus(&certs)), Some(11));

        // One that does not count does not get in the way.
        assert_eq!(day(cache.save_consensus(&consensus(10), &certs[..4]).unwrap()), None, "other authorities");
        assert_eq!(day(cache.load_consensus(&certs)), Some(10));
        write(&cache, CONSENSUS, "{");
        assert_eq!(day(cache.save_consensus(&consensus(9), &certs).unwrap()), None, "damaged");
        assert_eq!(day(cache.save_consensus(&consensus(20), &certs).unwrap()), None, "from the future");
        assert_eq!(day(cache.save_consensus(&consensus(9), &certs).unwrap()), None);
        assert_eq!(day(cache.load_consensus(&certs)), Some(9));
    }

    #[test]
    fn keeps_microdescriptors() {
        let (_dir, cache) = cache();
        let mut relays = vec![relay(1, "Exit"), relay(2, ""), relay(3, "")];
        let full = Microdesc {
            ntor_key: [1; 32],
            ed25519_id: None,
            family: vec![[0xab; 20], [2; 20]],
            family_ids: vec!["ed25519:x".into()],
            exit_policy: PortPolicy::parse("reject 25,119"),
            ipv6_policy: PortPolicy::parse("accept 80,443"),
        };
        relays[1].microdesc = Some(full.into());
        relays[2].microdesc = None;
        cache.save_microdescs(&relays).unwrap();

        let mut loaded = relays.clone();
        loaded.push(relay(4, ""));
        loaded.iter_mut().for_each(|relay| relay.microdesc = None);
        cache.load_microdescs(&mut loaded);
        for (loaded, relay) in loaded.iter().zip(&relays) {
            assert_eq!(loaded.microdesc, relay.microdesc);
        }
        assert_eq!(loaded[3].microdesc, None);
    }

    /// The files have the same format as those of tor-go: it can take them over, and the other
    /// way round.
    #[test]
    fn format_of_tor_go() {
        let (_dir, cache) = cache();
        let digest = BASE64_NOPAD.encode(&[7; 32]);
        let numbers = |n: u8| serde_json::to_string(&[n; 32]).unwrap();
        let file = format!(
            r#"{{"version":3,"relays":{{"{digest}":{{"ntor_onion_key":{},"ed25519_id":{},"has_ntor_key":true,"has_ed25519":true,"family":["${}"],"family_ids":["ed25519:x"],"exit_policy":"accept 80,443","ipv6_policy":"accept 443"}}}}}}"#,
            numbers(1),
            numbers(2),
            "AB".repeat(20),
        );
        write(&cache, MICRODESCS, &file);
        let mut relays = [Relay { microdesc_digest: Some([7; 32]), microdesc: None, ..relay(1, "") }];
        cache.load_microdescs(&mut relays);
        let microdesc = relays[0].microdesc.as_ref().unwrap();
        assert_eq!((microdesc.ntor_key, microdesc.ed25519_id), ([1; 32], Some([2; 32])));
        assert_eq!((&microdesc.family[..], &microdesc.family_ids[..]), (&[[0xab; 20]][..], &["ed25519:x".into()][..]));
        assert!(
            microdesc.exit_policy.allows(80) && microdesc.ipv6_policy.allows(443) && !microdesc.ipv6_policy.allows(80)
        );
        let read = |name| fs::read_to_string(cache.dir.as_ref().unwrap().join(name)).unwrap();
        cache.save_microdescs(&relays).unwrap();
        assert_eq!(read(MICRODESCS), file);
        write(
            &cache,
            MICRODESCS,
            &file.replace(r#","family":["#, r#","other":["#).replace(r#","ipv6_policy":"accept 443""#, ""),
        );
        relays[0].microdesc = None;
        cache.load_microdescs(&mut relays);
        assert!(
            relays[0].microdesc.as_ref().is_some_and(|desc| desc.family.is_empty() && !desc.ipv6_policy.allows(443))
        );

        for other in [
            file.replace("\"version\":3", "\"version\":2"),
            file.replace("\"version\":3,", ""),
            file.replace("true,\"has_e", "false,\"has_e"),
        ] {
            write(&cache, MICRODESCS, &other);
            relays[0].microdesc = None;
            cache.load_microdescs(&mut relays);
            assert_eq!(relays[0].microdesc, None, "{other}");
        }

        let consensus = consensus(10);
        cache.save_consensus(&consensus, &key_certs()).unwrap();
        let document = BASE64.encode(consensus.document());
        let times = r#""valid_until":"2026-06-10T15:00:00Z","fresh_until":"2026-06-10T13:00:00Z""#;
        assert_eq!(read(CONSENSUS), format!(r#"{{"document":"{document}",{times}}}"#));
        cache.save_key_certs(&key_certs()[..1]).unwrap();
        let document = BASE64.encode(testing::KEY_CERTS.as_bytes());
        assert_eq!(read(KEY_CERTS), format!(r#"[{{"document":"{document}"}}]"#));
    }

    /// What is in the cache has to pass the same checks as what comes from the network.
    #[test]
    fn checks_key_certs() {
        let (_dir, cache) = cache();
        assert!(cache.load_key_certs().is_empty());
        let real = include_str!("../../testdata/keycert.txt");
        let _clock = fake::set("2026-12-24T00:00:00Z".parse().unwrap());
        let certs = KeyCert::parse_all(real.as_bytes());
        assert_eq!(certs.len(), 1);
        cache.save_key_certs(&certs).unwrap();
        let loaded = cache.load_key_certs();
        assert_eq!(
            (loaded.len(), loaded[0].authority, &loaded[0].document),
            (1, certs[0].authority, &certs[0].document)
        );

        let forged = CachedKeyCert { document: real.replacen("dir-key-expires 20", "dir-key-expires 21", 1).into() };
        write(&cache, KEY_CERTS, &serde_json::to_string(&[forged]).unwrap());
        assert!(cache.load_key_certs().is_empty());
        cache.save_key_certs(&certs).unwrap();
        fake::jump(jiff::SignedDuration::from_hours(24 * 365));
        assert!(cache.load_key_certs().is_empty(), "expired");
    }

    /// It is the same as that of tor-go.
    #[test]
    fn default_directory() {
        let home = std::env::home_dir().unwrap();
        assert!(home.is_absolute());
        assert_eq!(Cache::default_dir(), Some([&home, Path::new(".daphne"), Path::new("tor-cache")].iter().collect()));
    }

    #[test]
    fn without_a_directory() {
        let cache = Cache::new(None);
        let certs = key_certs();
        assert!(cache.save_consensus(&consensus(10), &certs).is_err() && cache.load_consensus(&certs).is_none());
        assert!(cache.save_key_certs(&certs).is_err() && cache.load_key_certs().is_empty());
        assert!(cache.save_microdescs(&[]).is_err());
        cache.load_microdescs(&mut []);
    }

    /// The files say when the client was used, and with bridges more.
    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, cache) = cache();
        cache.save_microdescs(&[relay(1, "")]).unwrap();
        for (path, want) in [("a", 0o700), ("a/b", 0o700), ("a/b/microdescriptors.json", 0o600)] {
            let mode = fs::metadata(dir.path().join(path)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, want, "{path}");
        }
    }
}
