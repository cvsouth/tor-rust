//! Reads documents in the format of dir-spec: items that begin with a keyword, each with the
//! object that may follow it.

use std::borrow::Cow;
use std::net::SocketAddrV6;
use std::sync::LazyLock;

use data_encoding::{Encoding, Specification};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;

use crate::error::{Error, Result, bail};

/// An item of a document.
#[derive(Clone, Copy)]
pub(crate) struct Item<'a> {
    pub(crate) keyword: &'a str,
    /// The rest of the line.
    pub(crate) args: &'a str,
    /// The label of the object in the lines after it, and what is in that.
    object: Option<(&'a str, &'a str)>,
}

impl<'a> Item<'a> {
    /// Returns one of the words in `args`, or an empty one if there are fewer.
    pub(crate) fn word(&self, n: usize) -> &'a str {
        self.args.split_ascii_whitespace().nth(n).unwrap_or_default()
    }

    /// Returns what is in the object, which must have this label.
    pub(crate) fn object(&self, label: &str) -> Result<Vec<u8>> {
        match self.object {
            Some((found, text)) if found == label => {
                base64(text).ok_or_else(|| self.error("the object is not in base64"))
            }
            _ => Err(self.error("the object is missing")),
        }
    }

    /// Stores what the item says. Those that a document must not have twice use this.
    pub(crate) fn only_once<T>(&self, place: &mut Option<T>, value: T) -> Result<()> {
        match place.replace(value) {
            None => Ok(()),
            Some(_) => Err(self.error("appears more than once")),
        }
    }

    /// Returns the time in it.
    pub(crate) fn time(&self) -> Result<Timestamp> {
        let time = DateTime::strptime("%Y-%m-%d %H:%M:%S", self.args);
        time.and_then(|time| TimeZone::UTC.to_timestamp(time)).map_err(|_| self.error("not a time"))
    }

    /// Returns an error that names the item, but does not quote it.
    pub(crate) fn error(&self, what: &str) -> Error {
        Error::msg(format!("{}: {what}", self.keyword))
    }
}

/// Returns the text of a document. Every byte that is not UTF-8 is replaced with one other
/// character, so that everything is still where it was: signatures and hashes are for the bytes.
pub(crate) fn text(document: &[u8]) -> Cow<'_, str> {
    let mut chunks = document.utf8_chunks();
    match (chunks.next(), chunks.next()) {
        (Some(all), None) if all.invalid().is_empty() => Cow::Borrowed(all.valid()),
        _ => {
            document.utf8_chunks().flat_map(|chunk| [chunk.valid().into(), "?".repeat(chunk.invalid().len())]).collect()
        }
    }
}

/// Goes through the items of a document, up to the first object that is not complete.
pub(crate) fn items(text: &str) -> Items<'_> {
    Items { rest: text }
}

pub(crate) struct Items<'a> {
    rest: &'a str,
}

impl<'a> Items<'a> {
    fn object(&mut self) -> Result<Option<(&'a str, &'a str)>> {
        let Some(rest) = self.rest.strip_prefix("-----BEGIN ") else { return Ok(None) };
        let found = rest.split_once("-----\n").and_then(|(label, rest)| {
            let (text, rest) = rest.split_once("-----END ")?;
            let rest = rest.strip_prefix(label)?.strip_prefix("-----")?;
            Some((label, text, rest))
        });
        let Some((label, text, rest)) = found else { bail!("an object is not complete") };
        self.rest = rest.strip_prefix('\n').unwrap_or(rest);
        Ok(Some((label, text)))
    }
}

impl<'a> Iterator for Items<'a> {
    type Item = Result<Item<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let (line, rest) = self.rest.split_once('\n').unwrap_or((self.rest, ""));
        self.rest = rest;
        let line = line.trim_ascii_end();
        let (keyword, args) = line.split_once([' ', '\t']).unwrap_or((line, ""));
        let item = self.object().map(|object| Item { keyword, args: args.trim_ascii(), object });
        if item.is_err() {
            self.rest = ""; // Else each such object could mean to search the whole rest again
        }
        Some(item)
    }
}

/// Decodes base64. As in C Tor, there can be white space in it, and padding or none.
pub(crate) fn base64(text: &str) -> Option<Vec<u8>> {
    static LENIENT: LazyLock<Encoding> = LazyLock::new(|| {
        let mut spec = Specification::new();
        spec.symbols.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
        spec.check_trailing_bits = false;
        spec.ignore.push_str(" \t\r\n");
        spec.encoding().expect("this is a valid encoding")
    });
    LENIENT.decode(text.trim_ascii_end().trim_end_matches('=').as_bytes()).ok()
}

/// Reads the IPv6 address and port of a relay, unless they are the ones that mean that it has
/// none, or it is an IPv4 address in the form of one.
pub(crate) fn ipv6(text: &str) -> Option<SocketAddrV6> {
    let addr: SocketAddrV6 = text.parse().ok()?;
    let ip = addr.ip();
    (addr.port() != 0 && !ip.is_unspecified() && ip.to_ipv4_mapped().is_none()).then_some(addr)
}

/// Does the same as [`base64`] for something of a fixed length, such as a key.
pub(crate) fn base64_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    base64(text)?.try_into().ok()
}

#[cfg(any(test, fuzzing))]
pub(crate) mod testing {
    use data_encoding::BASE64;

    /// Returns an object with this label and content.
    pub(crate) fn object(label: &str, content: &[u8]) -> String {
        let text = BASE64.encode(content);
        let lines: Vec<_> = text.as_bytes().chunks(64).map(|line| str::from_utf8(line).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::object;
    use super::*;

    #[test]
    fn reads_items() {
        let content = [7; 100];
        let text = format!("first\nsecond \t some  args \r\n{}third x", object("SOME THING", &content));
        let found: Vec<_> = items(&text).map(Result::unwrap).collect();
        let words: Vec<_> = found.iter().map(|item| (item.keyword, item.args)).collect();
        assert_eq!(words, [("first", ""), ("second", "some  args"), ("third", "x")]);
        assert_eq!(found[1].object("SOME THING").unwrap(), content);
        assert!(found[1].object("THING").is_err() && found[0].object("SOME THING").is_err());
        assert_eq!([0, 1, 2].map(|n| found[1].word(n)), ["some", "args", ""]);
        assert_eq!(items("").count(), 0);
    }

    #[test]
    fn objects_must_be_complete() {
        let whole = format!("item\n{}", object("KEY", b"content"));
        assert!(items(&whole).next().unwrap().is_ok());
        for text in [
            whole.replace("END KEY", "END ANOTHER"),
            whole.replace("END KEY-----", "END KEY"),
            whole.replace("BEGIN KEY-----", "BEGIN KEY"),
            whole.replace("-----END KEY-----", ""),
        ] {
            assert!(items(&text).next().unwrap().is_err(), "{text}");
        }
        let text = whole.replace('Y', "!");
        assert!(items(&text).next().unwrap().is_ok_and(|item| item.object("KEY").is_err()), "{text}");
    }

    /// Reading a document takes no longer if somebody has made it for that.
    #[test]
    fn ends_at_incomplete_object() {
        let text = "item\n-----BEGIN KEY-----\n".repeat(10);
        let found: Vec<_> = items(&text).map(|item| item.is_ok()).collect();
        assert_eq!(found, [false]);
    }

    #[test]
    fn keeps_places_in_text() {
        assert!(matches!(text("größe\n".as_bytes()), Cow::Borrowed("größe\n")));
        assert_eq!(text(b""), "");
        assert_eq!(text(b"a\xff"), "a?");
        assert_eq!(text(b"a\xffb\xe2\x82c\xc3\xa9\n\xff"), "a?b??cé\n?");
    }

    #[test]
    fn reads_times() {
        let time = |args| Item { keyword: "published", args, object: None }.time();
        assert_eq!(time("2025-01-15 12:03:04").unwrap(), "2025-01-15T12:03:04Z".parse().unwrap());
        for args in ["", "2025-01-15", "2025-01-15 12:03", "2025-13-15 12:03:04", "2025-01-15 12:03:04 x", "x"] {
            assert!(time(args).is_err(), "{args}");
        }
    }

    #[test]
    fn reads_ipv6() {
        assert_eq!(ipv6("[2001:db8::1]:443"), Some("[2001:db8::1]:443".parse().unwrap()));
        for text in ["[::]:443", "[2001:db8::1]:0", "[::ffff:192.0.2.1]:443", "192.0.2.1:443", "2001:db8::1", ""] {
            assert_eq!(ipv6(text), None, "{text}");
        }
    }

    #[test]
    fn decodes_base64() {
        for text in ["YWI=", "YWI", " YW\nI=\r\n", "YWJ"] {
            assert_eq!(base64(text).unwrap(), b"ab", "{text:?}");
        }
        assert!(base64("Y").is_none() && base64("YW-I").is_none() && base64("YW=I").is_none());
        assert_eq!(base64_array("YWI"), Some(*b"ab"));
        assert_eq!(base64_array::<3>("YWI"), None);
    }
}
