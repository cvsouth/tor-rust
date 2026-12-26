//! What the client tells the user.
//!
//! The normal output often ends up in a file or in a bug report. The relays that the client used
//! could then show who its guards are and which onion services it visited, so [`hide_relays`]
//! takes them out of everything, also of errors. The debug log names them, but not the bridges,
//! which [`hide_bridges`] takes out.

use std::borrow::Cow;
use std::fmt::{Debug, Write as _};
use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::LazyLock;
#[cfg(not(test))]
use std::sync::OnceLock;

use jiff::ZonedDateTime;
use regex::{Captures, Regex};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::task::block_in_place;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::error::{Context as _, Result};

/// Like `println!`, but goes on if nobody reads the output any more, and names no relay.
macro_rules! say {
    ($($arg:tt)*) => { $crate::client::log::print(&$crate::client::log::hide_relays(&format!($($arg)*))) };
}
pub(super) use say;

/// Writes a line to the standard output.
pub(super) fn print(line: &str) {
    #[cfg(not(test))]
    may_block(|| {
        let _ = writeln!(std::io::stdout(), "{line}");
    });
    #[cfg(test)]
    println!("{line}"); // Only this is hidden while tests succeed
}

/// Runs what can take as long as nobody reads the output. For example, a console of Windows stands
/// still while the user has text in it selected. The other tasks go on meanwhile.
fn may_block(write: impl FnOnce()) {
    match Handle::try_current().map(|runtime| runtime.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => block_in_place(write),
        _ => write(),
    }
}

/// Texts to be replaced by others.
#[derive(Default)]
pub(super) struct Secrets(Option<(Regex, Vec<String>)>);

impl Secrets {
    /// Takes secrets and their replacements. If several fit, the longest one counts, and of the
    /// same ones the last.
    pub(super) fn new(mut secrets: Vec<(String, String)>) -> Secrets {
        secrets.reverse();
        secrets.sort_by_key(|(secret, _)| std::cmp::Reverse(secret.len()));
        if secrets.is_empty() {
            return Secrets(None);
        }
        let groups: Vec<_> = secrets.iter().map(|(secret, _)| format!("({})", regex::escape(secret))).collect();
        let regex = Regex::new(&format!("(?i){}", groups.join("|"))).expect("escaped texts");
        Secrets(Some((regex, secrets.into_iter().map(|(_, replacement)| replacement).collect())))
    }

    pub(super) fn hide<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let Some((regex, replacements)) = &self.0 else { return text.into() };
        regex.replace_all(text, |found: &Captures<'_>| {
            let which = found.iter().skip(1).position(|group| group.is_some());
            which.map_or("[bridge]", |i| &replacements[i]).to_string()
        })
    }
}

/// Has [`hide_bridges`] take these out from now on. Call it before anything is logged.
pub(super) fn set_bridges(secrets: Secrets) {
    bridges::set(secrets);
}

/// Takes out what could tell others which bridges the user has.
pub(super) fn hide_bridges(text: &str) -> Cow<'_, str> {
    bridges::hide(text)
}

#[cfg(not(test))]
mod bridges {
    use super::*;

    static SECRETS: OnceLock<Secrets> = OnceLock::new();

    pub(super) fn set(secrets: Secrets) {
        let _ = SECRETS.set(secrets);
    }

    pub(super) fn hide(text: &str) -> Cow<'_, str> {
        SECRETS.get().map_or(text.into(), |secrets| secrets.hide(text))
    }
}

/// Every test has a thread of its own. A thread that belongs to no test takes out what was set first, which
/// is right if the program itself is tested.
#[cfg(test)]
mod bridges {
    use std::cell::RefCell;
    use std::sync::{Arc, OnceLock};

    use super::*;

    static FIRST: OnceLock<Arc<Secrets>> = OnceLock::new();

    thread_local! {
        static SECRETS: RefCell<Option<Arc<Secrets>>> = const { RefCell::new(None) };
    }

    pub(super) fn set(secrets: Secrets) {
        let secrets = Arc::new(secrets);
        let _ = FIRST.set(secrets.clone());
        SECRETS.set(Some(secrets));
    }

    pub(super) fn hide(text: &str) -> Cow<'_, str> {
        let secrets = SECRETS.with_borrow(Clone::clone).or_else(|| FIRST.get().cloned());
        secrets.map_or(text.into(), |secrets| secrets.hide(text).into_owned().into())
    }
}

/// Takes out what may be an address, an identity or a key of a relay, and the bridges.
pub(crate) fn hide_relays(text: &str) -> String {
    /// An IPv4 address, 8 bytes or more in hex, or an IPv6 address. The latter two can have a port.
    static MARKS: LazyLock<Regex> = LazyLock::new(|| {
        const IPV6: &str = "[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}";
        let marks = format!(r"\d{{1,3}}(?:\.\d{{1,3}}){{3}}(?::\d+)?|[0-9A-Fa-f]{{16,}}|\[{IPV6}\](?::\d+)?|{IPV6}");
        Regex::new(&marks).expect("valid expression")
    });
    let text = hide_bridges(text);
    let hidden = MARKS.replace_all(&text, |found: &Captures<'_>| {
        // The expression for IPv6 can take a colon that follows, and also finds times.
        let mark = &found[0];
        let bare = mark.trim_start_matches('[').trim_end_matches(']');
        let ip = |text: &str| text.parse::<IpAddr>().ok();
        let (addr, colon) = match ip(bare).or_else(|| mark.parse::<SocketAddr>().ok().map(|addr| addr.ip())) {
            Some(ip) => (Some(ip), ""),
            None => (bare.strip_suffix(':').and_then(ip), ":"),
        };
        match addr {
            // That is this computer, for example its proxy, and no relay.
            Some(ip) if ip.is_loopback() => mark.to_string(),
            Some(_) => format!("[relay]{colon}"),
            None if mark.contains(':') && !mark.contains('.') => mark.to_string(),
            None => "[relay]".to_string(),
        }
    });
    hidden.into_owned()
}

/// Logs with a function that writes a line to the standard output and, in more detail, to a file if
/// there is one.
pub(super) struct Logger<W> {
    normal: W,
    debug: Option<File>,
}

/// Has the messages of this program appear on the standard output, and in more detail in the
/// file if there is one.
pub(super) fn start(debug_log: Option<&Path>) -> Result<()> {
    let mut options = File::options();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let open = |path: &Path| options.create(true).write(true).truncate(true).open(path);
    let file = debug_log.map(open).transpose().context("failed to create log file")?;
    let logger = Logger { normal: print, debug: file.as_ref().map(File::try_clone).transpose()? };
    tracing::subscriber::set_global_default(logger).expect("only the client logs");
    if let (Some(path), Some(file)) = (debug_log, file) {
        keep_private(path, &file);
    }
    Ok(())
}

/// Makes sure that other users cannot read the debug log. They cannot if the client has created
/// the file, but one that was there before can have any mode. If the client cannot change that,
/// it warns the user.
fn keep_private(path: &Path, file: &File) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use tracing::{info, warn};

        let readable = || {
            let metadata = file.metadata().ok()?;
            (metadata.is_file() && metadata.mode() & 0o044 != 0).then_some(metadata)
        };
        let Some(opened) = readable() else { return };
        // A link such as /dev/stderr can lead to a file that others are meant to read.
        let named = path.symlink_metadata();
        if named.is_ok_and(|named| (named.dev(), named.ino()) == (opened.dev(), opened.ino())) {
            let _ = file.set_permissions(PermissionsExt::from_mode(opened.mode() & 0o700));
        }
        if readable().is_some() {
            warn!("other users can read the debug log, which names your guard and the other relays used");
        } else {
            info!("other users could read the debug log file, so its permissions were changed");
        }
    }
    #[cfg(not(unix))]
    let _ = (path, file);
}

impl<W> Logger<W> {
    fn max_level(&self) -> LevelFilter {
        if self.debug.is_some() { LevelFilter::DEBUG } else { LevelFilter::INFO }
    }
}

impl<W: Fn(&str) + Send + Sync + 'static> Subscriber for Logger<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && *metadata.level() <= self.max_level()
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.max_level())
    }

    fn event(&self, event: &Event<'_>) {
        let level = event.metadata().level();
        let now = ZonedDateTime::now();
        // If a line cannot be written, there is nobody to tell.
        if *level <= Level::INFO {
            let mut line = TextLine(format!("time={} level={level}", now.strftime("%Y-%m-%dT%H:%M:%S%.3f%:z")));
            event.record(&mut line);
            (self.normal)(&line.0);
        }
        if let Some(mut file) = self.debug.as_ref() {
            let mut line =
                JsonLine(format!(r#"{{"time":"{}","level":"{level}""#, now.strftime("%Y-%m-%dT%H:%M:%S%.9f%:z")));
            event.record(&mut line);
            line.0.push_str("}\n");
            may_block(|| {
                let _ = file.write_all(line.0.as_bytes()); // In one piece, as others may write too
            });
        }
    }

    // There are no spans.
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Collects the message and the fields as `name=value`.
struct TextLine(String);

impl TextLine {
    fn add(&mut self, field: &Field, value: &str) {
        let value = hide_relays(value);
        let plain = |c: char| !c.is_whitespace() && !c.is_control() && c != '=' && c != '"';
        let _ = match !value.is_empty() && value.chars().all(plain) {
            true => write!(self.0, " {}={value}", name(field)),
            false => write!(self.0, " {}={value:?}", name(field)),
        };
    }
}

impl Visit for TextLine {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.add(field, value);
    }
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.add(field, &format!("{value:?}"));
    }
}

/// Collects them as JSON.
struct JsonLine(String);

impl JsonLine {
    fn add(&mut self, field: &Field, value: &str) {
        let _ = write!(self.0, ",\"{}\":{value}", name(field));
    }
}

impl Visit for JsonLine {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.add(field, &serde_json::Value::from(hide_bridges(value)).to_string());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.add(field, &value.to_string());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.add(field, &value.to_string());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.add(field, &value.to_string());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

fn name(field: &Field) -> &str {
    if field.name() == "message" { "msg" } else { field.name() }
}

#[cfg(test)]
pub(super) mod testing {
    use std::io::{Read, Seek};
    use std::sync::{Arc, Mutex};

    use tracing::subscriber::DefaultGuard;

    use super::Logger;
    use crate::internal::testing::listen;

    /// The output of the client in a test, from when this is created.
    pub(crate) struct Logs {
        normal: Arc<Mutex<String>>,
        debug: std::fs::File,
        _guard: DefaultGuard,
    }

    impl Logs {
        /// Begins to collect what this thread logs.
        pub(crate) fn new() -> Logs {
            let (normal, debug) = (Arc::new(Mutex::new(String::new())), tempfile::tempfile().unwrap());
            let lines = normal.clone();
            let print = move |line: &str| lines.lock().unwrap().extend([line, "\n"]);
            let logger = Logger { normal: print, debug: Some(debug.try_clone().unwrap()) };
            Logs { normal, debug, _guard: listen(logger) }
        }

        pub(crate) fn normal(&self) -> String {
            self.normal.lock().unwrap().clone()
        }

        pub(crate) fn debug(&mut self) -> String {
            let mut text = String::new();
            self.debug.rewind().unwrap();
            self.debug.read_to_string(&mut text).unwrap();
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use tracing::{debug, info, warn};

    use super::testing::Logs;
    use super::*;
    use crate::error::Error;

    #[test]
    fn hides_relays() {
        let identity = "AB".repeat(20);
        for (text, want) in [
            ("connect to 192.0.2.1:443: refused", "connect to [relay]: refused"),
            ("connect to 192.0.2.1: refused", "connect to [relay]: refused"),
            ("connect to [2001:db8::1]:443: refused", "connect to [relay]: refused"),
            ("relay IP not IPv4: 2001:db8:0:1::2", "relay IP not IPv4: [relay]"),
            ("bad address 2001:db8::1: refused", "bad address [relay]: refused"),
            ("bad address [2001:db8::1]", "bad address [relay]"),
            ("999.999.999.999", "[relay]"),
            (&format!("guard {identity} failed"), "guard [relay] failed"),
            (&format!("expected {}", identity.to_lowercase()), "expected [relay]"),
            // That is this computer.
            ("SOCKS5 proxy on 127.0.0.1:9050", "SOCKS5 proxy on 127.0.0.1:9050"),
            ("SOCKS5 proxy on 127.0.0.2:19050", "SOCKS5 proxy on 127.0.0.2:19050"),
            ("SOCKS5 proxy on [::1]:19050", "SOCKS5 proxy on [::1]:19050"),
            ("bad address ::1: refused", "bad address ::1: refused"),
            ("no route to 127.0.0.1", "no route to 127.0.0.1"),
            // These only look similar.
            ("closing circuit 0x80abcdef after 1m30.5s", "closing circuit 0x80abcdef after 1m30.5s"),
            ("valid until 2026-01-02T15:04:05Z", "valid until 2026-01-02T15:04:05Z"),
            ("the clock says 2026-01-02 15:04:05: wrong", "the clock says 2026-01-02 15:04:05: wrong"),
        ] {
            assert_eq!(hide_relays(text), want);
        }
    }

    #[test]
    fn secrets() {
        let secrets = [("abc", "[1]"), ("abcd", "[2]"), ("1.2", "[3]"), ("abc", "[4]")];
        let secrets = Secrets::new(secrets.map(|(secret, name)| (secret.to_string(), name.to_string())).into());
        assert_eq!(secrets.hide("abc abcde ABC 1.2 1x2"), "[4] [2]e [4] [3] 1x2");
        assert_eq!(Secrets::default().hide("abc"), "abc");
        assert_eq!(Secrets::new(Vec::new()).hide("abc"), "abc");
    }

    /// Whatever way a message carries an address, it is not in the normal output.
    #[test]
    fn lines() {
        let mut logs = Logs::new();
        let err = Error::msg("read from 192.0.2.1:443: \"reset\"\n").context("handshake");
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        warn!(error = %err, ?addr, circuit = "0x80abcdef", n = 7, last = true, empty = "", "lost {addr}");
        info!(eq = "a=b", "plain");
        debug!(less = -1, more = 1_u64, "detail");

        let normal = logs.normal();
        let lines: Vec<_> = normal.lines().map(|line| line.split_once(' ').unwrap()).collect();
        let want = [
            r#"level=WARN msg="lost [relay]" error="handshake: read from [relay]: \"reset\"\n" addr=[relay] circuit=0x80abcdef n=7 last=true empty="""#,
            r#"level=INFO msg=plain eq="a=b""#,
        ];
        assert_eq!(lines.iter().map(|(_, rest)| *rest).collect::<Vec<_>>(), want);
        let time: jiff::Timestamp = lines[0].0.strip_prefix("time=").unwrap().parse().unwrap();
        assert!(jiff::Timestamp::now().duration_since(time).as_secs() < 60);

        let debug = logs.debug();
        let mut lines = debug.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap());
        let first = lines.next().unwrap();
        assert!(first["time"].as_str().unwrap().parse::<jiff::Timestamp>().is_ok());
        assert_eq!((&first["level"], &first["msg"]), (&"WARN".into(), &"lost 192.0.2.1:443".into()));
        assert_eq!(first["error"], "handshake: read from 192.0.2.1:443: \"reset\"\n");
        assert_eq!((&first["n"], &first["last"], &first["empty"]), (&7.into(), &true.into(), &"".into()));
        assert_eq!(lines.next().unwrap()["eq"], "a=b");
        let last = lines.next().unwrap();
        assert_eq!((&last["less"], &last["more"]), (&(-1).into(), &1.into()));
        assert_eq!(lines.next(), None);
    }

    /// Other users cannot read the debug log, also if it was there before. But a link is left alone.
    #[cfg(unix)]
    #[test]
    fn debug_log_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (path, link) = (dir.path().join("log"), dir.path().join("link"));
        let set = |mode| std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
        let mode = || path.metadata().unwrap().permissions().mode() & 0o777;
        let file = File::create(&path).unwrap();
        std::os::unix::fs::symlink(&path, &link).unwrap();
        for (name, before, after, want) in [
            (&path, 0o600, 0o600, ""),
            (&path, 0o644, 0o600, "permissions were changed"),
            (&path, 0o640, 0o600, "permissions were changed"),
            (&link, 0o644, 0o644, "other users can read the debug log"),
        ] {
            let logs = Logs::new();
            set(before);
            keep_private(name, &file);
            let text = logs.normal();
            assert_eq!((mode(), text.is_empty()), (after, want.is_empty()), "{text}");
            assert!(text.contains(want), "{text}");
        }
    }
}
