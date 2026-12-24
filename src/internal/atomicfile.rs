//! Creates and replaces files in one step.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How old a temporary file must be before it counts as left over from a crash. A younger one
/// may be in use by another process.
const LEFTOVER_AGE: Duration = Duration::from_secs(3600);

/// Writes `data` to the file at `path`. If that fails, for example because the disk is full,
/// or the computer crashes meanwhile, the old file stays as it was. A new file can only be
/// read by its owner; an existing one keeps its permissions.
pub(crate) fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    write_with(path, data, |temp, path| fs::rename(temp, path))
}

/// Like [`write()`], but never replaces a file: if there is one at `path`, the error is
/// [`io::ErrorKind::AlreadyExists`]. So only one of several programs that do this at the same
/// time succeeds.
pub(crate) fn create(path: &Path, data: &[u8]) -> io::Result<()> {
    create_with(path, data, |temp, path| fs::hard_link(temp, path))
}

/// [`create`], with the function that gives a file a second name.
fn create_with(path: &Path, data: &[u8], link: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    let result = write_with(path, data, |temp, path| {
        link(temp, path)?; // Unlike a rename, it fails if there is a file at path
        let _ = fs::remove_file(temp);
        Ok(())
    });
    match result {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => {}
        done => return done,
    }
    // Some file systems, such as FAT, have no hard links, and Android does not allow them.
    // This replaces nothing either, but a crash can leave an incomplete file.
    let file = create_new(path)?;
    fill(file, data).inspect_err(|_| {
        let _ = fs::remove_file(path);
    })
}

/// Writes `data` to a temporary file, which `place` then puts at `path`.
fn write_with(path: &Path, data: &[u8], place: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    remove_leftovers(path);
    let (file, temp) = create_temp(path)?;
    if let Ok(old) = fs::metadata(path) {
        let _ = file.set_permissions(old.permissions()); // some file systems cannot do that
    }
    fill(file, data).and_then(|()| place(&temp, path)).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

/// Creates a file next to `path`, with a name that no other has.
fn create_temp(path: &Path) -> io::Result<(File, PathBuf)> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    loop {
        let mut temp = name.to_owned();
        temp.push(format!(".{}.tmp", rand::random::<u32>()));
        let temp = path.with_file_name(temp);
        match create_new(&temp) {
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            result => return Ok((result?, temp)),
        }
    }
}

/// Creates a file that only its owner can read.
fn create_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Writes `data` to a new file, makes sure that it is on the disk, and closes the file.
fn fill(mut file: File, data: &[u8]) -> io::Result<()> {
    file.write_all(data)?;
    file.sync_all()
}

/// Removes the temporary files of writes to `path` that a crash cut off.
fn remove_leftovers(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|name| name.to_str())) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let file = entry.file_name();
        let is_temp = file.to_str().and_then(|file| file.strip_prefix(name)?.strip_suffix(".tmp"));
        if !is_temp.is_some_and(|rest| rest.starts_with('.')) {
            continue;
        }
        let modified = entry.metadata().and_then(|info| info.modified());
        if modified.is_ok_and(|at| at.elapsed().is_ok_and(|age| age > LEFTOVER_AGE)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::SystemTime;

    use tempfile::tempdir;

    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let entries = fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// The old file is replaced and not changed, which could leave a mixture or a part of it.
    /// A second name for the old file shows that.
    #[test]
    fn write_replaces() {
        let dir = tempdir().unwrap();
        let (path, old) = (dir.path().join("a.json"), dir.path().join("old"));
        write(&path, b"the first").unwrap();
        fs::hard_link(&path, &old).unwrap();
        write(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(fs::read(&old).unwrap(), b"the first");
        assert_eq!(names(dir.path()), ["a.json", "old"]);
    }

    /// The target is a directory, which a file cannot replace.
    #[test]
    fn write_fails_without_leftovers() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.json");
        fs::create_dir_all(path.join("sub")).unwrap();
        write(&path, b"data").unwrap_err();
        assert_eq!(names(dir.path()), ["a.json"]);
        write(&dir.path().join("missing").join("a.json"), b"data").unwrap_err();
    }

    /// A file is never replaced, also where there are no hard links.
    #[test]
    fn create_never_replaces() {
        type Link = fn(&Path, &Path) -> io::Result<()>;
        let hard_link: Link = |temp, path| fs::hard_link(temp, path);
        let no_links: Link = |_, _| Err(io::ErrorKind::Unsupported.into());
        for (name, link) in [("hard links", hard_link), ("no hard links", no_links)] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("a.key");
            let created = AtomicU32::new(0);
            std::thread::scope(|scope| {
                for i in 0..8 {
                    let (path, created) = (&path, &created);
                    scope.spawn(move || {
                        let data = format!("from {i}");
                        match create_with(path, data.as_bytes(), link) {
                            Ok(()) => {
                                created.fetch_add(1, Ordering::Relaxed);
                                assert_eq!(fs::read_to_string(path).unwrap(), data);
                            }
                            Err(err) => assert_eq!(err.kind(), io::ErrorKind::AlreadyExists),
                        }
                    });
                }
            });
            assert_eq!(created.into_inner(), 1, "{name}: how many of 8 calls succeeded");
            assert_eq!(names(dir.path()), ["a.key"], "{name}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{name}");
            }
            let missing = create_with(&dir.path().join("missing").join("a.key"), b"", link).unwrap_err();
            assert_eq!(missing.kind(), io::ErrorKind::NotFound, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_keeps_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.json");
        for want in [0o600, 0o640, 0o400] {
            if want != 0o600 {
                fs::set_permissions(&path, fs::Permissions::from_mode(want)).unwrap();
            }
            write(&path, b"data").unwrap();
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, want);
        }
    }

    /// Crashes do not fill the disk with temporary files, and nothing else is removed.
    #[test]
    fn write_removes_leftovers() {
        let dir = tempdir().unwrap();
        let old = SystemTime::now() - 2 * LEFTOVER_AGE;
        for (name, modified) in [
            ("a.json.1.tmp", old),
            ("a.json.2.tmp", SystemTime::now()), // in use by another process
            ("b.json.1.tmp", old),
            ("a.json.backup", old),
            ("a.jsonx.tmp", old),
        ] {
            File::create(dir.path().join(name)).unwrap().set_modified(modified).unwrap();
        }
        write(&dir.path().join("a.json"), b"data").unwrap();
        assert_eq!(names(dir.path()), ["a.json", "a.json.2.tmp", "a.json.backup", "a.jsonx.tmp", "b.json.1.tmp"]);
    }
}
