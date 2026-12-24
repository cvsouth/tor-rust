//! The files that have the guards and the bridges between runs. tor-go, the version of this
//! client in Go, has the same.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

use data_encoding::HEXLOWER;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tracing::{debug, warn};

use super::Guard;
use crate::directory::create_private;
use crate::error::{Error, Result, bail};
use crate::internal::atomicfile;
use crate::internal::warnlimit::WarnLimit;

pub(super) struct File {
    dir: PathBuf,
    name: &'static str,
    /// What is in it.
    content: Vec<u8>,
    warnings: WarnLimit,
}

const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct Content<G> {
    version: u32,
    guards: G,
}

impl File {
    /// Reads the guards in a file, which are at most `limit`. There is no file to save them to if
    /// that fails.
    pub(super) fn open(dir: &Path, name: &'static str, limit: usize) -> (Option<File>, Vec<Guard>) {
        let path = dir.join(name);
        let (content, guards) = match fs::read(&path) {
            Ok(content) => {
                let guards = parse(&content, limit).unwrap_or_else(|err| {
                    warn!(file = %path.display(), %err, "entry guard file is damaged, choosing new guards");
                    Vec::new()
                });
                (content, guards)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => (to_json(&[]).unwrap_or_default(), Vec::new()),
            Err(err) => {
                // The guards in it may still be good, so do not replace it.
                warn!(file = %path.display(), %err, "cannot read entry guards, using new ones until the next start");
                return (None, Vec::new());
            }
        };
        (Some(File { dir: dir.to_owned(), name, content, warnings: WarnLimit::default() }), guards)
    }

    /// Writes the guards to the file if they have changed. If that fails, the next call tries
    /// again.
    pub(super) fn save(&mut self, guards: &[Guard]) {
        let Err(err) = self.write(guards) else { return };
        // As each circuit tries again, a reason is only a warning once a minute.
        if self.warnings.allow(&err.to_string()) {
            warn!(%err, "cannot save entry guards");
        } else {
            debug!(%err, "cannot save entry guards");
        }
    }

    fn write(&mut self, guards: &[Guard]) -> io::Result<()> {
        let content = to_json(guards)?;
        if content != self.content {
            create_private(&self.dir)?;
            atomicfile::write(&self.dir.join(self.name), &content)?;
            self.content = content;
        }
        Ok(())
    }
}

fn to_json(guards: &[Guard]) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Content { version: VERSION, guards })
}

fn parse(content: &[u8], limit: usize) -> Result<Vec<Guard>> {
    let Content { version, guards } = serde_json::from_slice::<Content<Vec<Guard>>>(content).map_err(Error::new)?;
    if version != VERSION {
        bail!("unknown version {version}");
    }
    if guards.len() > limit {
        bail!("it lists {} guards", guards.len());
    }
    let mut seen = HashSet::new();
    if !guards.iter().all(|guard| seen.insert(guard.identity)) {
        bail!("repeated entry");
    }
    Ok(guards)
}

pub(super) fn to_hex<S: Serializer>(identity: &[u8; 20], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&HEXLOWER.encode(identity))
}

pub(super) fn from_hex<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 20], D::Error> {
    let identity = HEXLOWER.decode(String::deserialize(deserializer)?.as_bytes()).map_err(D::Error::custom)?;
    identity.try_into().map_err(|_| D::Error::custom("the identity has another length"))
}

pub(super) fn to_nanos<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    duration.as_nanos().serialize(serializer)
}

pub(super) fn from_nanos<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    u64::deserialize(deserializer).map(Duration::from_nanos)
}
