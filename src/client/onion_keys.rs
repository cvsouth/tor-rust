//! The user's keys for onion services with client authorization.

use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use std::{fs, io, thread};

use data_encoding::{BASE32_NOPAD, Encoding};
use tracing::{info, warn};
use x25519_dalek::{PublicKey, StaticSecret};

use super::advised;
use crate::error::{Context as _, Error, Result, bail};
use crate::internal::atomicfile;
use crate::internal::warnlimit::WarnLimit;
use crate::onion::{NeedsClientKey, WrongClientKey, decode_address};

const EXTENSION: &str = ".auth_private";
const MAX_FILE: u64 = 4096;

/// How the files have the keys, in any case. C Tor also takes one that does not end in the usual way.
static ENCODING: LazyLock<Encoding> = LazyLock::new(|| {
    let mut encoding = BASE32_NOPAD.specification();
    encoding.check_trailing_bits = false;
    encoding.encoding().expect("still an encoding")
});

/// The directory with the user's keys, if there is one. It has the format of C Tor's
/// ClientOnionAuthDir: a file for each service.
///
/// It is read again whenever a key is needed, so new files work without a restart. What is logged
/// about it names neither services nor files, as those often have the service's name.
pub(super) struct OnionKeys {
    dir: Option<PathBuf>,
    warnings: WarnLimit,
}

impl OnionKeys {
    /// Fails if the directory cannot be used. Files that cannot are only worth a warning, as in C Tor.
    pub(super) fn open(dir: Option<PathBuf>) -> Result<OnionKeys> {
        let keys = OnionKeys { dir, warnings: WarnLimit::default() };
        if let Some(dir) = &keys.dir {
            let (found, problems) = read(dir)?;
            info!(keys = found.len(), "read the keys for onion services");
            keys.warn(problems);
        }
        Ok(keys)
    }

    /// Returns the key for a service, if there is one. If there may be one that cannot be used, this
    /// warns the user.
    pub(super) fn find(&self, service: &[u8; 32]) -> Option<StaticSecret> {
        let (mut keys, problems) =
            read(self.dir.as_ref()?).unwrap_or_else(|err| (HashMap::new(), vec![err.to_string()]));
        let key = keys.remove(service);
        if key.is_none() {
            self.warn(problems);
        }
        key
    }

    fn warn(&self, problems: Vec<String>) {
        for problem in problems.iter().filter(|problem| self.warnings.allow(problem)) {
            warn!(problem, "problem with the keys for onion services");
        }
    }

    /// Adds to an error about a key what the user can do.
    pub(super) fn explain(&self, err: Error) -> Error {
        let advice = if err.is::<WrongClientKey>() {
            "ask its owner to let in your public key, which -onion-auth-key prints, or to give you a new key"
        } else if !err.is::<NeedsClientKey>() {
            return err;
        } else if self.dir.is_none() {
            "if you have a key, or its owner would let you in, see -onion-auth-dir"
        } else {
            "put a key for it into the directory given with -onion-auth-dir, which needs no restart"
        };
        advised(format!("{err}: {advice}"), err)
    }
}

/// By service.
type Keys = HashMap<[u8; 32], StaticSecret>;

/// Returns the keys in a directory, and what is wrong with files that it does not use. If
/// several files are for the same service, the first one counts.
fn read(dir: &Path) -> Result<(Keys, Vec<String>)> {
    check_private(dir).context("cannot use the directory given with -onion-auth-dir")?;
    let names = || fs::read_dir(dir)?.map(|entry| Ok(entry?.file_name())).collect::<io::Result<Vec<_>>>();
    let mut names = names().context("cannot read the directory given with -onion-auth-dir")?;
    let total = names.len();
    names.retain(|name| name.as_encoded_bytes().ends_with(EXTENSION.as_bytes()) && name != EXTENSION);
    names.sort();
    let (mut keys, mut problems) = (HashMap::new(), Vec::new());
    if names.len() < total {
        let others = total - names.len();
        problems.push(format!("{others} of {total} files ignored, as their names do not end in {EXTENSION}"));
    }
    for (i, name) in names.iter().enumerate() {
        let err = match read_file(&dir.join(name)) {
            Ok((service, _)) if keys.contains_key(&service) => {
                Error::msg("a file before it is for the same onion service")
            }
            Ok((service, key)) => {
                keys.insert(service, key);
                continue;
            }
            Err(err) => err,
        };
        let (n, of) = (i + 1, names.len());
        problems.push(format!("file {n} of the {of} {EXTENSION} files in alphabetical order: {err}"));
    }
    Ok((keys, problems))
}

/// Fails unless only the user can open the directory. That protects all files in it, so, as in C Tor,
/// their own permissions do not matter. C Tor changes the permissions of the directory if need be. But
/// somebody may have read the keys by then, and if it is the wrong directory, such as /tmp, that breaks
/// other programs.
fn check_private(dir: &Path) -> Result<()> {
    let info = fs::metadata(dir)?;
    if !info.is_dir() {
        bail!("it is not a directory");
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&info.permissions()) & 0o077 != 0 {
        bail!("other users may be able to open it, so change its permissions with chmod 700");
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<([u8; 32], StaticSecret)> {
    let info = fs::metadata(path)?;
    if !info.is_file() || info.len() > MAX_FILE {
        bail!("it is not a file with a key");
    }
    parse(&String::from_utf8_lossy(&fs::read(path)?))
}

/// Reads what is in a file. Its errors do not quote that.
fn parse(text: &str) -> Result<([u8; 32], StaticSecret)> {
    let fields: Vec<_> = text.split(':').map(str::trim).collect();
    let [address, "descriptor", "x25519", key] = fields[..] else {
        bail!("it does not have the form <56 characters of the address>:descriptor:x25519:<52 characters of the key>");
    };
    let Ok(service) = decode_address(address) else {
        bail!("it does not begin with the address of an onion service");
    };
    let key = ENCODING.decode(key.to_ascii_uppercase().as_bytes()).ok().and_then(|key| <[u8; 32]>::try_from(key).ok());
    let Some(key) = key.filter(|key| *key != [0; 32]) else {
        bail!("the part after the last colon is not a private key of 52 characters");
    };
    Ok((service, key.into()))
}

/// Prints the user's public key for a service, for the option `-onion-auth-key`. What to do with it
/// goes to `err`.
pub(super) fn print_public_key(
    dir: Option<&Path>,
    address: &str,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<()> {
    let (key, is_new) = key_for(dir, address).context("no key for the onion service")?;
    if is_new {
        let _ = writeln!(err, "Made a new key pair. The private key is in the directory given with -onion-auth-dir.");
    }
    let _ = writeln!(
        err,
        "Give this public key to the owner of the onion service, who has to add it to the clients that it lets in:"
    );
    let _ = writeln!(out, "descriptor:x25519:{}", BASE32_NOPAD.encode(PublicKey::from(&key).as_bytes()));
    Ok(())
}

/// Returns the key for a service from the directory, and whether it is a new one: if there is none, this
/// makes one, and the directory too if need be.
fn key_for(dir: Option<&Path>, address: &str) -> Result<(StaticSecret, bool)> {
    let dir = dir.ok_or_else(|| Error::msg("name the directory for your keys with -onion-auth-dir"))?;
    let service = decode_address(address).context("that is not the address of one")?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir)?;
    if let Some(key) = read(dir)?.0.remove(&service) {
        return Ok((key, false));
    }

    let key = StaticSecret::random();
    let name = address.to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let name = name.strip_suffix(".onion").unwrap_or(name);
    let name = name.rsplit('.').next().unwrap_or(name);
    let path = dir.join(format!("{name}{EXTENSION}"));
    let line = format!("{name}:descriptor:x25519:{}\n", BASE32_NOPAD.encode(key.as_bytes()));
    atomicfile::create(&path, line.as_bytes()).or_else(|err| match err.kind() {
        ErrorKind::AlreadyExists => Ok(()),
        _ => Err(err),
    })?;

    // What counts is the key that is in the directory now. It is another one if a second run of this
    // command was faster. Then the file cannot always be read at once: on Windows not while its temporary
    // name is removed, and without hard links not before it is complete.
    for _ in 0..10 {
        if let Some(kept) = read(dir)?.0.remove(&service) {
            let is_new = kept.as_bytes() == key.as_bytes();
            return Ok((kept, is_new));
        }
        thread::sleep(Duration::from_millis(50));
    }
    bail!("{} exists, but there is no usable key in it", path.display())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::super::log::testing::Logs;
    use super::super::testing::{dir_with, set_mode};
    use super::*;

    // Addresses and keys from C Tor's src/test/test_hs_client.c.
    const SERVICE_1: &str = "4acth47i6kxnvkewtm6q7ib2s3ufpo5sqbsnzjpbi7utijcltosqemad";
    const SERVICE_2: &str = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid";
    const KEY_1: &str = "zdsyvn2jq534ugyiuzgjy4267jbtzcjbsgedhshzx5mforyxtryq";
    const KEY_2: &str = "fdreqzjqso7d2ac7qscrxfl5qfpamdvgy5d6cxejcgzc3hvhurmq";

    fn line(service: &str, key: &str) -> String {
        format!("{service}:descriptor:x25519:{key}")
    }

    fn base32(key: &StaticSecret) -> String {
        BASE32_NOPAD.encode(key.as_bytes()).to_ascii_lowercase()
    }

    #[test]
    fn reads_key() {
        let good = line(SERVICE_1, KEY_1);
        for text in [
            good.clone(),
            format!("{good}\n"),
            format!(" {good} \r\n"),
            good.replace(':', " : "),
            line(SERVICE_1, &KEY_1.to_uppercase()),
            line(SERVICE_1, &format!("{}r", &KEY_1[..51])), // The same but for the bits that do not count
            line(&format!("{SERVICE_1}.onion"), KEY_1),     // C Tor also accepts it, although its manual does not
        ] {
            let (service, key) = parse(&text).unwrap();
            assert_eq!((service, base32(&key)), (decode_address(SERVICE_1).unwrap(), KEY_1.into()), "{text:?}");
        }
    }

    #[test]
    fn malformed_keys() {
        let good = line(SERVICE_1, KEY_1);
        let short = &good[..good.len() - 1];
        for (name, text) in [
            ("empty", String::new()),
            ("no fields", "secret".into()),
            ("public key", format!("descriptor:x25519:{KEY_1}")),
            ("field too many", format!("{good}:secret")),
            ("other type", good.replace("descriptor", "dscriptor")),
            ("other key type", good.replace("x25519", "x448")),
            ("short key", short.into()),
            ("long key", format!("{good}a")),
            ("key not in base32", format!("{short}1")),
            ("key with a line feed", format!("{}\n{}", &short[..80], &short[80..])),
            ("zero key", line(SERVICE_1, &"a".repeat(52))),
            ("bad address", good.replace("4acth", "4actg")),
            ("no address", line("", KEY_1)),
            ("two lines", format!("{good}\n{}", line(SERVICE_2, KEY_2))),
        ] {
            let err = parse(&text).map(drop).expect_err(name).to_string();
            for secret in ["4act", &KEY_1[..8], "secret"] {
                assert!(!err.contains(secret), "{name}: the error has what is in the file: {err}");
            }
        }
    }

    fn open(dir: &Path) -> OnionKeys {
        OnionKeys::open(Some(dir.into())).unwrap()
    }

    /// Returns the key that the client has for a service.
    fn find(keys: &OnionKeys, address: &str) -> Option<String> {
        keys.find(&decode_address(address).unwrap()).map(|key| base32(&key))
    }

    /// The client sees changes without a restart.
    #[test]
    fn files_change() {
        let dir = dir_with(&[("alice.auth_private", &line(SERVICE_1, KEY_1))]);
        let keys = open(dir.path());
        assert_eq!((find(&keys, SERVICE_1), find(&keys, SERVICE_2)), (Some(KEY_1.into()), None));
        let bob = dir.path().join("bob.auth_private");
        fs::write(&bob, line(SERVICE_2, KEY_2)).unwrap();
        assert_eq!(find(&keys, SERVICE_2), Some(KEY_2.into()));
        fs::remove_file(bob).unwrap();
        assert_eq!(find(&keys, SERVICE_2), None);
        if cfg!(unix) {
            set_mode(dir.path(), 0o750);
            assert_eq!(find(&keys, SERVICE_1), None, "others can open the directory");
        }
        assert!(OnionKeys::open(None).unwrap().find(&decode_address(SERVICE_1).unwrap()).is_none());
    }

    /// The log says what is wrong with the files, and names neither a file nor a service nor a key.
    #[test]
    fn problems_with_files() {
        let (first, second) = (line(SERVICE_1, KEY_1), line(SERVICE_2, KEY_2));
        let dir = dir_with(&[
            ("1-bad.auth_private", "secret"),
            (&format!("{SERVICE_1}.auth_private"), &first),
            ("again.auth_private", &line(SERVICE_1, KEY_2)),
            ("bob.auth", &second),
            (".auth_private", &second),
            ("too-long.auth_private", &"secret".repeat(1000)),
            ("carol.auth_private2", &second),
        ]);
        fs::create_dir(dir.path().join("folder.auth_private")).unwrap();
        let mut logs = Logs::new();
        let keys = open(dir.path());
        assert_eq!(find(&keys, SERVICE_1), Some(KEY_1.into()), "the first of two files counts");
        assert_eq!((find(&keys, SERVICE_2), find(&keys, SERVICE_2)), (None, None));
        let (normal, debug) = (logs.normal(), logs.debug());
        let file = |n, problem| format!("file {n} of the 5 .auth_private files in alphabetical order: {problem}");
        for want in [
            "keys=1".to_string(),
            "3 of 8 files ignored".into(),
            file(1, "it does not have the form"),
            file(3, "a file before it is for the same onion service"),
            file(4, "it is not a file with a key"),
            file(5, "it is not a file with a key"),
        ] {
            assert_eq!(normal.matches(&want).count(), 1, "{want} in {normal}");
        }
        let dir = dir.path().to_str().unwrap();
        for name in
            [SERVICE_1, SERVICE_2, KEY_1, KEY_2, "secret", dir, "again", "bob", "carol", "folder", "too-long", "1-bad"]
        {
            assert!(!format!("{normal}{debug}").to_lowercase().contains(&name.to_lowercase()), "{name} in {normal}");
        }
    }

    #[test]
    fn needs_private_directory() {
        let dir = dir_with(&[("a.auth_private", &line(SERVICE_1, KEY_1))]);
        for path in [dir.path().join("a.auth_private"), dir.path().join("missing")] {
            let err = OnionKeys::open(Some(path.clone())).map(drop).unwrap_err().to_string();
            assert!(err.contains("-onion-auth-dir") && !err.contains(path.to_str().unwrap()), "{err}");
        }
        #[cfg(unix)]
        for mode in [0o701, 0o710, 0o720, 0o755, 0o777] {
            use std::os::unix::fs::PermissionsExt;
            set_mode(dir.path(), mode);
            assert!(OnionKeys::open(Some(dir.path().into())).is_err(), "a directory with mode {mode:o} was accepted");
            assert_eq!(fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777, mode, "the mode was changed");
        }
    }

    #[test]
    fn explains_errors() {
        let dir = dir_with(&[]);
        let (without, with) = (OnionKeys::open(None).unwrap(), open(dir.path()));
        let resolve = |err: Error| err.context("resolve onion service");
        let other = without.explain(resolve(Error::msg("other")));
        assert_eq!(other.to_string(), "resolve onion service: other");
        for (keys, want) in [
            (&without, "see -onion-auth-dir"),
            (&with, "put a key for it into the directory given with -onion-auth-dir"),
        ] {
            let err = keys.explain(resolve(NeedsClientKey.into()));
            assert!(
                err.is::<NeedsClientKey>() && err.to_string().starts_with("resolve") && err.to_string().contains(want)
            );
        }
        let wrong = with.explain(resolve(WrongClientKey.into()));
        assert!(wrong.is::<WrongClientKey>() && wrong.to_string().contains("which -onion-auth-key prints"), "{wrong}");
    }

    /// Runs the client with `-onion-auth-key`, and returns what it prints to stdout if that works.
    fn public_key(dir: &Path, address: &str) -> Option<String> {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = print_public_key(Some(dir), address, &mut out, &mut err);
        assert_eq!((result.is_ok(), result.is_ok()), (!out.is_empty(), !err.is_empty()), "{result:?}");
        result.ok().map(|()| String::from_utf8(out).unwrap())
    }

    #[test]
    fn prints_public_key() {
        let parent = tempdir().unwrap();
        for is_new in [true, false] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            print_public_key(Some(&parent.path().join("first")), SERVICE_1, &mut out, &mut err).unwrap();
            let err = String::from_utf8(err).unwrap();
            assert_eq!(err.starts_with("Made a new key pair."), is_new, "{err}");
        }

        let dir = parent.path().join("new/keys");
        let first = public_key(&dir, &format!("{SERVICE_1}.onion")).unwrap();
        for address in [SERVICE_1.into(), format!("www.{}.onion.", SERVICE_1.to_uppercase())] {
            assert_eq!(public_key(&dir, &address), Some(first.clone()));
        }
        let second = public_key(&dir, &format!("WWW.{}.Onion.", SERVICE_2.to_uppercase())).unwrap();
        assert_ne!(first, second);

        // The line is the public half of the key in the file, which has C Tor's name for it.
        for (service, printed) in [(SERVICE_1, first), (SERVICE_2, second)] {
            let path = dir.join(format!("{service}.auth_private"));
            let text = fs::read_to_string(&path).unwrap();
            assert!(text.starts_with(&line(service, "")), "{text}");
            let key = PublicKey::from(&parse(&text).unwrap().1);
            assert_eq!(printed, format!("descriptor:x25519:{}\n", BASE32_NOPAD.encode(key.as_bytes())));
            #[cfg(unix)]
            for (path, mode) in [(&path, 0o600), (&dir, 0o700)] {
                let permissions = fs::metadata(path).unwrap().permissions();
                assert_eq!(std::os::unix::fs::PermissionsExt::mode(&permissions) & 0o777, mode);
            }
        }
        let (keys, problems) = read(&dir).unwrap();
        assert_eq!((keys.len(), problems.len()), (2, 0));
    }

    /// Several runs at once all find no key for the service. The public key that each of them prints must
    /// be that of the private key that is kept.
    #[test]
    fn several_runs_at_once() {
        for _ in 0..10 {
            let dir = dir_with(&[]);
            let start = std::sync::Barrier::new(8);
            let run = || {
                start.wait();
                public_key(dir.path(), SERVICE_1)
            };
            let printed: Vec<_> = thread::scope(|scope| {
                let runs: Vec<_> = (0..8).map(|_| scope.spawn(run)).collect();
                runs.into_iter().map(|run| run.join().unwrap()).collect()
            });
            let kept = public_key(dir.path(), SERVICE_1);
            assert!(printed.iter().all(|line| *line == kept), "{printed:?}, but {kept:?} is kept");
        }
    }

    /// Another run has not finished its file yet, which can happen where there are no hard links.
    #[test]
    fn waits_for_other_run() {
        let name = format!("{SERVICE_1}.auth_private");
        let dir = dir_with(&[(&name, "")]);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(100));
                fs::write(dir.path().join(&name), line(SERVICE_1, KEY_1)).unwrap();
            });
            let key = PublicKey::from(&parse(&line(SERVICE_1, KEY_1)).unwrap().1);
            let want = format!("descriptor:x25519:{}\n", BASE32_NOPAD.encode(key.as_bytes()));
            assert_eq!(public_key(dir.path(), SERVICE_1), Some(want));
        });
    }

    /// It never replaces a file.
    #[test]
    fn cannot_make_key() {
        let (name, broken) = (format!("{SERVICE_1}.auth_private"), line(SERVICE_1, KEY_1) + "x");
        let dir = dir_with(&[(&name, &broken)]);
        for address in [SERVICE_1, "example.com", &format!("../{}", &SERVICE_1[3..])] {
            assert_eq!(public_key(dir.path(), address), None);
        }
        let without_dir = print_public_key(None, SERVICE_1, &mut Vec::new(), &mut Vec::new());
        assert!(without_dir.unwrap_err().to_string().ends_with("directory for your keys with -onion-auth-dir"));
        assert_eq!(fs::read_to_string(dir.path().join(&name)).unwrap(), broken);
    }
}
