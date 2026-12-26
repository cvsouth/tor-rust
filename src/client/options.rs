//! The command line.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::bridge;
use crate::error::{Context as _, Error, Result, bail};

/// The options that have a value: their names, what the value is, and what they do.
const OPTIONS: &[(&str, &str, &str)] = &[
    (
        "bridge",
        "line",
        "connect to the Tor network only through the bridge that this line describes. Can be given several times. \
         Other users of this computer can see it; -bridge-file avoids that",
    ),
    ("bridge-file", "file", "like -bridge, for the bridge lines in this file"),
    (
        "debug-log",
        "file",
        "write a debug log to file. It names your guard and the other relays used, which can show which onion \
         services you visited",
    ),
    (
        "dns-addr",
        "address",
        "also answer DNS questions, by looking names up through Tor, at this loopback address, for example \
         127.0.0.1:9053",
    ),
    (
        "onion-auth-dir",
        "directory",
        "read your keys for onion services with client authorization from the files in directory, which have the \
         format of C Tor's ClientOnionAuthDir",
    ),
    (
        "onion-auth-key",
        "address",
        "print your public key for the onion service with this address, which its owner needs to let you in, and \
         exit. If there is no key in -onion-auth-dir, one is made",
    ),
    (
        "socks-addr",
        "address",
        "accept connections from applications that use SOCKS or an HTTP proxy at this loopback address (default \
         127.0.0.1:9050)",
    ),
    (
        "transport",
        "name=program",
        "connect to bridges that need a pluggable transport by means of the program for it, given as name=program, \
         for example obfs4=/usr/bin/lyrebird. Can be given several times",
    ),
];

/// The options that have none.
const SWITCHES: &[(&str, &str)] = &[
    ("help", "print this text and exit"),
    ("no-bridges", "connect to Tor directly from now on, although this client has used bridges"),
    (
        "socks-extended-errors",
        "tell applications with the SOCKS5 replies 0xF4 and 0xF5 that a key for an onion service is missing or wrong",
    ),
    ("version", "print the version and exit"),
];

/// What the user has asked for. An address is still to be checked.
#[derive(Debug)]
pub(super) struct Options {
    pub(super) bridges: Vec<bridge::Line>,
    pub(super) debug_log: Option<PathBuf>,
    pub(super) dns_addr: Option<String>,
    pub(super) help: bool,
    pub(super) no_bridges: bool,
    pub(super) onion_auth_dir: Option<PathBuf>,
    pub(super) onion_auth_key: Option<String>,
    pub(super) socks_addr: String,
    pub(super) socks_extended_errors: bool,
    pub(super) transports: Transports,
    pub(super) version: bool,
}

/// The path of the program for each pluggable transport that the user has set.
pub(super) type Transports = BTreeMap<String, PathBuf>;

/// Returns what all options do.
pub(super) fn usage() -> String {
    let switches = SWITCHES.iter().map(|(name, help)| (*name, "", *help));
    let mut all: Vec<_> = OPTIONS.iter().copied().chain(switches).collect();
    all.sort_unstable();
    all.iter().fold("Usage of tor-client:\n".to_string(), |mut text, (name, value, help)| {
        let _ = writeln!(text, "  {}\n    \t{help}", format!("-{name} {value}").trim_end());
        text
    })
}

impl Options {
    /// Reads the arguments, without the name of the program. An option has the form `-name value`,
    /// `-name=value` or `-name`, also with two dashes.
    ///
    /// Without the bridges that the user has set, the client would connect to Tor directly, which
    /// can be dangerous. So all that looks as if it was meant to be an option for them is an error,
    /// also as the value of an option whose own value is missing. The errors do not say what is in
    /// it, as that would show which bridges the user has.
    pub(super) fn parse(args: impl IntoIterator<Item = String>) -> Result<Options> {
        let mut args = args.into_iter();
        let mut options = Options {
            bridges: Vec::new(),
            debug_log: None,
            dns_addr: None,
            help: false,
            no_bridges: false,
            onion_auth_dir: None,
            onion_auth_key: None,
            socks_addr: "127.0.0.1:9050".to_string(),
            socks_extended_errors: false,
            transports: Transports::new(),
            version: false,
        };
        let not_empty = |value: String| (!value.is_empty()).then_some(value);
        // These are only read when all arguments make sense. A bridge line without quotes is several
        // arguments, and the user is to learn that instead of what is wrong with its first word.
        let mut later = Vec::new();
        while let Some(arg) = args.next() {
            let Some(option) = arg.strip_prefix("--").or(arg.strip_prefix('-')) else {
                check_misread(&arg)?;
                if later.iter().any(|(name, _)| name != "transport") {
                    bail!("unexpected argument. Has the bridge line quotes around it?");
                }
                bail!("unexpected argument: {arg}. See -help for all options");
            };
            let (name, value) = option.split_once('=').map_or((option, None), |(name, value)| (name, Some(value)));
            let name = if name == "h" { "help" } else { name };
            if SWITCHES.iter().any(|(switch, _)| *switch == name) {
                let on = match value {
                    None | Some("true" | "1") => true,
                    Some("false" | "0") => false,
                    Some(_) => bail!("the value of -{name} can only be true or false"),
                };
                match name {
                    "help" => options.help = on,
                    "no-bridges" => options.no_bridges = on,
                    "socks-extended-errors" => options.socks_extended_errors = on,
                    _ => options.version = on,
                }
                continue;
            }
            if !OPTIONS.iter().any(|(option, ..)| *option == name) {
                bail!("unknown option: -{name}. See -help for all options");
            }
            let Some(value) = value.map(str::to_string).or_else(|| args.next()) else {
                bail!("the value of -{name} is missing. See -help for all options");
            };
            if value.starts_with('-') {
                bail!(
                    "the value of -{name} is missing: what follows begins with a dash, like an option. If it is the \
                     name of a file, put ./ before it"
                );
            }
            if !matches!(name, "bridge" | "transport") {
                check_misread(&value)?;
            }
            match name {
                "bridge" | "bridge-file" | "transport" => later.push((name.to_string(), value)),
                "debug-log" => options.debug_log = not_empty(value).map(PathBuf::from),
                "dns-addr" => options.dns_addr = not_empty(value),
                "onion-auth-dir" => options.onion_auth_dir = not_empty(value).map(PathBuf::from),
                "onion-auth-key" => options.onion_auth_key = not_empty(value),
                _ => options.socks_addr = value,
            }
        }
        for (name, value) in later {
            match name.as_str() {
                "bridge" => options.bridges.push(value.parse().context("invalid bridge line")?),
                "bridge-file" => options.bridges.extend(read_bridges(&value)?),
                _ => add_transports(&mut options.transports, &value)?,
            }
        }
        Ok(options)
    }
}

/// Fails if an argument that is no option looks like one for bridges or transports, without its
/// dash or with one that a text editor or messenger has put in its place.
fn check_misread(arg: &str) -> Result<()> {
    static MISREAD: LazyLock<Regex> = LazyLock::new(|| {
        const DASH: &str = r"[\p{Pd}\u{2212}]"; // All kinds of dashes and hyphens, and the minus sign
        let misread = format!("(?i)^(?:{DASH}+(?:(bridge)|transport)|(?:(bridge)(?:{DASH}file)?|transport)=)");
        Regex::new(&misread).expect("valid expression")
    });
    let Some(found) = MISREAD.captures(arg) else { return Ok(()) };
    let name = if found.get(1).or(found.get(2)).is_some() { "bridges" } else { "transports" };
    bail!(
        "an option for {name} was not understood. Is the value of the option before it missing? Does it begin with an \
         ordinary dash?"
    );
}

fn read_bridges(name: &str) -> Result<Vec<bridge::Line>> {
    let text = std::fs::read(name).context("cannot read the bridges")?;
    let lines = bridge::parse_list(&String::from_utf8_lossy(&text)).context("file with bridges")?;
    if lines.is_empty() {
        // Going on without any would be the opposite of what the user wants.
        bail!("file with bridges: there are none in it");
    }
    Ok(lines)
}

/// Adds what `-transport` says, for example `obfs4=/usr/bin/lyrebird`. As in a torrc, there can be
/// more than one name: `obfs4,snowflake=/usr/bin/lyrebird`.
fn add_transports(transports: &mut Transports, value: &str) -> Result<()> {
    let Some((names, program)) = value.split_once('=').filter(|(names, _)| !names.is_empty()) else {
        bail!("the value of -transport does not have the form name=program");
    };
    let path = find_program(program).with_context(|| format!("cannot use the program for {names}"))?;
    if is_tor(&path) {
        bail!(
            "tor is not a program for pluggable transports, and it would connect to the Tor network directly. The one \
             in the Tor Expert Bundle is lyrebird, in the folder pluggable_transports next to tor"
        );
    }
    transports.extend(names.split(',').map(|name| (name.trim().to_lowercase(), path.clone())));
    Ok(())
}

/// Returns the path of a program, which is searched for in the usual places if it is only a name.
fn find_program(program: &str) -> Result<PathBuf> {
    let usual = std::env::var_os("PATH").unwrap_or_default();
    let mut places = vec![PathBuf::from(program)];
    if places[0].components().count() == 1 && !program.contains(std::path::is_separator) {
        places = std::env::split_paths(&usual).filter(|dir| dir.is_absolute()).map(|dir| dir.join(program)).collect();
    }
    if cfg!(windows) {
        places = places.into_iter().flat_map(|path| [path.with_added_extension("exe"), path]).collect();
    }
    places.into_iter().find(|path| is_program(path)).ok_or(Error::msg("there is no such program"))
}

fn is_program(path: &Path) -> bool {
    path.metadata().is_ok_and(|metadata| {
        #[cfg(unix)]
        let executable = std::os::unix::fs::MetadataExt::mode(&metadata) & 0o111 != 0;
        #[cfg(not(unix))]
        let executable = true;
        metadata.is_file() && executable
    })
}

/// Tells whether the program is C Tor, going by its name or that of the file that it is a symbolic
/// link to. Without arguments, Tor starts as an ordinary client.
fn is_tor(path: &Path) -> bool {
    let named_tor = |path: &Path| {
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        name.strip_suffix(".exe").unwrap_or(&name) == "tor"
    };
    named_tor(path) || path.canonicalize().is_ok_and(|target| named_tor(&target))
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use tempfile::tempdir;

    use super::*;

    fn parse(args: &[&str]) -> Result<Options> {
        Options::parse(args.iter().map(|arg| arg.to_string()))
    }

    /// Checks that the arguments are refused with a reason that contains `want`.
    fn refused(args: &[&str], want: &str) {
        let err = parse(args).expect_err(&format!("{args:?}")).to_string();
        assert!(err.contains(want), "{args:?}: {err}");
        assert!(!err.contains("77"), "{args:?}: the error tells which bridge it is: {err}");
    }

    #[test]
    fn options() {
        let default = parse(&[]).unwrap();
        assert_eq!(default.socks_addr, "127.0.0.1:9050");
        assert!(default.dns_addr.is_none() && default.debug_log.is_none() && !default.version && !default.help);

        let args = ["-socks-addr", "[::1]:1", "--dns-addr=127.0.0.1:2", "-debug-log=a=b", "-onion-auth-dir", "keys"];
        let options = parse(&[&args[..], &["--onion-auth-key", "x.onion", "-socks-extended-errors"]].concat()).unwrap();
        assert_eq!((&*options.socks_addr, options.dns_addr.as_deref()), ("[::1]:1", Some("127.0.0.1:2")));
        assert_eq!((options.debug_log, options.onion_auth_dir), (Some("a=b".into()), Some("keys".into())));
        assert_eq!((options.onion_auth_key.as_deref(), options.socks_extended_errors), (Some("x.onion"), true));

        assert!(parse(&["-version"]).unwrap().version);
        assert!(parse(&["-h"]).unwrap().help && parse(&["--help"]).unwrap().help);
        assert!(parse(&["-no-bridges=true"]).unwrap().no_bridges);
        assert!(!parse(&["-no-bridges=false"]).unwrap().no_bridges);
        for (args, want) in [
            (&["-verison"][..], "unknown option: -verison"),
            (&["-"], "unknown option"),
            (&["version"], "unexpected argument: version"),
            (&["-version", "", "-help"], "unexpected argument"),
            (&["-version=yes"], "only be true or false"),
            (&["-debug-log"], "value of -debug-log is missing"),
        ] {
            refused(args, want);
        }
    }

    #[test]
    fn usage_has_all_options() {
        let usage = usage();
        for (name, value, _) in OPTIONS {
            assert!(usage.contains(&format!("\n  -{name} {value}\n    \t")), "{name}");
        }
        for (name, _) in SWITCHES {
            assert!(usage.contains(&format!("\n  -{name}\n    \t")), "{name}");
            assert!(parse(&[&format!("-{name}")]).is_ok(), "{name}");
        }
    }

    #[test]
    fn bridges() {
        const FINGERPRINT: &str = "4352E58420E68F5E40BADE7FADDFCC63A84E4D2B";
        let dir = tempdir().unwrap();
        let file = |name: &str, text: &str| {
            let path = dir.path().join(name);
            write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let good = file("good", "# mine\n192.0.2.77:2\n\nobfs4 192.0.2.77:3 cert=a\n");
        let (none, bad) = (file("none", "# none yet\n"), file("bad", "192.0.2.77:1\n192.0.2.77:x\n"));
        let line = format!("192.0.2.77:443 {FINGERPRINT}");
        let of = |name: &str| format!("-bridge-file={}", file(name, "192.0.2.77:443\n"));

        for (args, want) in [
            (&["-bridge", &line][..], &["192.0.2.77:443"][..]),
            (
                &["-bridge=[2001:db8::77]:1", "-bridge-file", &good, "-bridge", "192.0.2.77:4"],
                &["[2001:db8::77]:1", "192.0.2.77:2", "192.0.2.77:3", "192.0.2.77:4"],
            ),
            (&["-debug-log", "log", "-bridge=192.0.2.77:443"], &["192.0.2.77:443"]),
            // These are no options.
            (&["-debug-log", "bridge.log"], &[]),
            (&["-debug-log", "bridge", "-bridge", "192.0.2.77:443"], &["192.0.2.77:443"]),
        ] {
            let bridges = parse(args).unwrap_or_else(|err| panic!("{args:?}: {err}")).bridges;
            assert_eq!(bridges.iter().map(|line| line.addr.to_string()).collect::<Vec<_>>(), want, "{args:?}");
        }

        for (args, want) in [
            (&["-bridge", &format!("{line}77")][..], "invalid bridge line: "),
            (&["-bridge", "192.0.2.77:443", "-bridge", "bridge77.example.com:443"], "invalid bridge line: "),
            (&["-bridge", ""], "invalid bridge line: "),
            (&["-bridge", "192.0.2.77:443", FINGERPRINT], "quotes"),
            (&["-bridge", "obfs4", "192.0.2.77:443", FINGERPRINT], "quotes"),
            (&["-bridge-file", "/nonexistent/file", "-transport", "x", "192.0.2.77:443"], "quotes"),
            (&["-bridge-file", ""], "cannot read the bridges"),
            (&["-bridge-file", "/nonexistent/file"], "cannot read the bridges"),
            (&["-bridge-file", &none], "file with bridges: there are none"),
            (&["-bridge-file", &bad], "file with bridges: line 2"),
            (&["-debug-log", &format!("-bridge={line}")], "value of -debug-log is missing"),
            (&["-debug-log", &of("a")], "value of -debug-log is missing"),
            (&["-debug-log", "--", "-bridge=192.0.2.77:443"], "value of -debug-log is missing"),
            (&["-transport", "-bridge=192.0.2.77:443"], "value of -transport is missing"),
            (&["-debug-log", "\u{2013}bridge=192.0.2.77:443"], "option for bridges was not understood"),
            (&["-debug-log=\u{2013}bridge", "192.0.2.77:443"], "option for bridges was not understood"),
            (&["-debug-log", "\u{2014}Bridge-file=77"], "option for bridges was not understood"),
            (&["\u{2212}bridge=192.0.2.77:443"], "option for bridges was not understood"),
            (&["-debug-log", "\u{ff0d}bridge-file=77"], "option for bridges was not understood"),
            (&["-debug-log", "\u{2e3a}\u{2212}bridge\u{2010}file=77"], "option for bridges was not understood"),
            (&["-debug-log", "bridge-file=77"], "option for bridges was not understood"),
            (&["-debug-log", "bridge\u{2010}file=77"], "option for bridges was not understood"),
            (&["-debug-log", "Bridge=192.0.2.77:443"], "option for bridges was not understood"),
            (&["bridge=192.0.2.77:443"], "option for bridges was not understood"),
        ] {
            refused(args, want);
        }
    }

    #[test]
    fn transports() {
        let program = std::env::current_exe().unwrap();
        let program = program.to_str().unwrap();
        let of = |names: &str| format!("{names}={program}");
        for (args, want) in [
            (vec![], ""),
            (vec![of("obfs4")], "obfs4"),
            (vec![of("obfs4,webtunnel"), of("snowflake")], "obfs4 snowflake webtunnel"),
            (vec![of("snowflake, OBFS4 ")], "obfs4 snowflake"),
        ] {
            let args: Vec<_> = args.iter().flat_map(|value| ["-transport", value]).collect();
            let transports = parse(&args).unwrap().transports;
            assert_eq!(transports.keys().map(String::as_str).collect::<Vec<_>>().join(" "), want);
            assert!(transports.values().all(|path| path == Path::new(program)));
        }

        for (args, want) in [
            (&["-transport", "obfs4"][..], "form name=program"),
            (&["-transport", &of("")], "form name=program"),
            (&["-transport", "obfs4="], "cannot use the program for obfs4"),
            (&["-transport", "obfs4=/nonexistent/program"], "cannot use the program for obfs4"),
            (&["-transport", "obfs4=nonexistent-program"], "cannot use the program for obfs4"),
            (&["-debug-log", &format!("\u{2013}transport={}", of("a"))], "option for transports was not understood"),
            (&["-debug-log", &format!("transport={}", of("a"))], "option for transports was not understood"),
        ] {
            refused(args, want);
        }
    }

    #[cfg(unix)]
    #[test]
    fn programs() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        for (name, mode) in [("Tor.exe", 0o700), ("torrent", 0o700), ("text", 0o600)] {
            write(path(name), "").unwrap();
            std::fs::set_permissions(path(name), PermissionsExt::from_mode(mode)).unwrap();
        }
        symlink(path("Tor.exe"), path("lyrebird")).unwrap();
        let transport = |name: &str| {
            let value = format!("obfs4={}", path(name).display());
            parse(&["-transport", &value]).map(|options| options.transports["obfs4"].clone())
        };
        assert_eq!(transport("torrent").unwrap(), path("torrent"));
        for (name, want) in
            [("Tor.exe", "tor is not"), ("lyrebird", "tor is not"), ("text", "cannot use"), (".", "cannot use")]
        {
            assert!(transport(name).unwrap_err().to_string().contains(want), "{name}");
        }
        assert!(find_program("sh").unwrap().is_absolute(), "a name is searched for in PATH");
    }
}
