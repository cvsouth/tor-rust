//! Applies the changes from one consensus to the next (dir-spec, "Consensus diffs").

use data_encoding::HEXUPPER_PERMISSIVE;
use sha3::{Digest, Sha3_256};

use crate::error::{Result, into_error};

/// How a diff begins. A second line has the hashes of the old and the new consensus. After that
/// come commands of the editor ed.
pub(super) const HEADER: &[u8] = b"network-status-diff-version 1\n";

/// A directory server has sent changes that do not fit the consensus of the client. So it is best
/// to ask another one, and for the whole new consensus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad consensus diff: {0}")]
pub struct BadDiff(pub(crate) &'static str);

into_error!(BadDiff);

/// Returns what a diff makes of the consensus that has this signed part. The hashes in it only
/// show that they belong together, so the result must be verified like any other consensus. It can
/// have at most `max` bytes.
pub(super) fn apply(signed: &[u8], diff: &[u8], max: usize) -> Result<Vec<u8>> {
    let diff = diff.strip_prefix(HEADER).ok_or(BadDiff("no header"))?;
    let (hashes, commands) = cut_line(diff).ok_or(BadDiff("no hashes"))?;
    let words: Vec<_> = hashes.split(|byte| *byte == b' ').collect();
    let [b"hash", from, to] = words[..] else { return Err(BadDiff("no hashes").into()) };
    let is_hash = |hash: &[u8], text: &[u8]| {
        HEXUPPER_PERMISSIVE.decode(hash).is_ok_and(|hash| hash == Sha3_256::digest(text)[..])
    };
    if !is_hash(from, signed) {
        return Err(BadDiff("it is for another consensus").into());
    }
    // The signatures of the old consensus can be other ones than those that the server has. So a
    // diff deletes all from the first of them to the end, whatever that is. It takes at least
    // two lines: the one that the signed part ends in, and here an empty one.
    let result = edit(&[signed, b"\n\n"].concat(), commands, max)?;
    if !is_hash(to, &result) {
        return Err(BadDiff("the result is not what it should be").into());
    }
    Ok(result)
}

/// Splits off the first line, which must be complete.
fn cut_line(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = text.iter().position(|byte| *byte == b'\n')?;
    Some((&text[..end], &text[end + 1..]))
}

/// Applies the commands to a text of whole lines. They come in reverse order, so that each one
/// only changes lines before those of the last one. This way a hostile diff neither takes more
/// time than others, nor can it make more of a text than what is in both.
fn edit(text: &[u8], mut commands: &[u8], max: usize) -> Result<Vec<u8>, BadDiff> {
    // The start of the text, and then the end of each line.
    let mut ends = vec![0];
    ends.extend(text.iter().enumerate().filter(|(_, byte)| **byte == b'\n').map(|(at, _)| at + 1));
    let total = ends.len() - 1;
    let mut left = total; // No command has reached these lines yet
    let mut parts = Vec::new(); // Of the result, the last one first
    while !commands.is_empty() {
        let (line, rest) = cut_line(commands).ok_or(BadDiff("the last line is not complete"))?;
        let command = Command::parse(line, left, total).ok_or(BadDiff("invalid command"))?;
        commands = rest;
        parts.push(&text[ends[command.last]..ends[left]]);
        left = if command.action == Action::Append { command.last } else { command.first - 1 };
        if command.action != Action::Delete {
            // The new lines end with one that is only a dot. The line break before the first
            // one belongs to the command.
            let end = commands.windows(3).position(|bytes| bytes == b"\n.\n").filter(|_| !commands.starts_with(b".\n"));
            let end = end.ok_or(BadDiff("no new lines, or no end of them"))?;
            parts.push(&commands[..=end]);
            commands = &commands[end + 3..];
        }
    }
    parts.push(&text[..ends[left]]);
    if parts.iter().map(|part| part.len()).sum::<usize>() > max {
        return Err(BadDiff("the result is too long"));
    }
    parts.reverse();
    Ok(parts.concat())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    /// New lines follow after the line `last`.
    Append,
    /// Replaces the lines from `first` to `last`.
    Change,
    Delete,
}

struct Command {
    action: Action,
    first: usize,
    last: usize,
}

impl Command {
    /// Reads a command for a text of which only the first lines are left.
    fn parse(line: &[u8], left: usize, total: usize) -> Option<Command> {
        let (action, lines) =
            str::from_utf8(line).ok()?.split_at_checked(line.len().checked_sub(1)?).map(|(a, b)| (b, a))?;
        let action = match action {
            "a" => Action::Append,
            "c" => Action::Change,
            "d" => Action::Delete,
            _ => return None,
        };
        // No sign, which the parser of Rust would accept.
        let number = |digits: &str| digits.bytes().all(|byte| byte.is_ascii_digit()).then(|| digits.parse().ok())?;
        let (first, last) = match lines.split_once(',') {
            None => (number(lines)?, number(lines)?),
            Some((first, "$")) if action == Action::Delete => (number(first)?, total),
            Some((first, last)) => (number(first)?, number(last)?),
        };
        let valid = match action {
            Action::Append => !lines.contains(','),
            _ => first > 0 && (first < last || !lines.contains(',')),
        };
        (valid && last <= left).then_some(Command { action, first, last })
    }
}

#[cfg(any(test, fuzzing))]
pub(super) mod testing {
    use std::sync::LazyLock;

    use regex::Regex;

    use super::*;

    pub(super) const MAX: usize = 10_000_000;

    /// Returns a diff with these commands from a consensus with this signed part to another one.
    pub(super) fn diff(signed: &str, to: &str, commands: &str) -> String {
        let hash = |text: &str| HEXUPPER_PERMISSIVE.encode(&Sha3_256::digest(text));
        let header = str::from_utf8(HEADER).unwrap();
        format!("{header}hash {} {}\n{commands}", hash(signed), hash(to).to_lowercase())
    }

    /// Does the same as [`edit`], to check it. It is slow and simple: it keeps all lines in a
    /// list, and changes that.
    fn model(text: &str, script: &str) -> Option<String> {
        static COMMAND: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^(?:([0-9]+)(a)|([0-9]+)([cd])|([0-9]+),([0-9]+)([cd])|([0-9]+),\$(d))\n$").unwrap()
        });
        let mut lines: Vec<_> = text.split_inclusive('\n').collect();
        let (total, mut before) = (lines.len(), lines.len());
        let mut script: Vec<_> = script.split_inclusive('\n').collect();
        while !script.is_empty() {
            let found = COMMAND.captures(script.remove(0))?;
            let number = |i| found.get(i).map(|digits| digits.as_str().parse().unwrap_or(1 << 40));
            let one = number(1).or(number(3)).map(|n: usize| (n, n));
            let (first, last) = one.or(number(5).zip(number(6))).or(number(8).map(|n| (n, total)))?;
            let action = found.iter().flatten().last()?.as_str();
            let keep = if action == "a" { first } else { first.checked_sub(1)? };
            if last > before || one.is_none() && first >= last {
                return None;
            }
            let mut added = Vec::new();
            if action != "d" {
                let end = script.iter().position(|line| *line == ".\n").filter(|end| *end > 0)?;
                added = script.drain(..=end).collect();
                added.pop();
            }
            lines.splice(keep..last, added);
            before = keep;
        }
        Some(lines.concat())
    }

    /// Applies the commands to a consensus with this signed part. Returns the result, if they are
    /// right.
    pub(crate) fn check(signed: &str, commands: &str) -> Option<String> {
        let want = model(&[signed, "\n\n"].concat(), commands);
        // A server can have the hash of the result fit, so the commands have to be refused on
        // their own.
        let edited = edit(&[signed, "\n\n"].concat().into_bytes(), commands.as_bytes(), MAX).ok();
        assert_eq!(edited.as_deref(), want.as_ref().map(|want| want.as_bytes()), "{signed:?} {commands:?}");
        let diff = diff(signed, want.as_deref().unwrap_or_default(), commands);
        match apply(signed.as_bytes(), diff.as_bytes(), MAX) {
            Ok(result) => assert_eq!(result, want.as_ref().unwrap().as_bytes(), "{signed:?} {commands:?}"),
            Err(err) => assert!(want.is_none() && err.is::<BadDiff>(), "{signed:?} {commands:?}: {err}"),
        }
        want
    }
}

#[cfg(test)]
mod tests {
    use rand::RngExt;

    use super::testing::*;
    use super::*;

    const SIGNATURE: &str = "directory-signature C D\nnew signature\nend\n";

    /// Returns the signed part of a consensus that has `n` lines before the signatures.
    fn numbered(n: usize) -> String {
        (1..=n).map(|i| format!("line {i}\n")).collect::<String>() + "directory-signature "
    }

    #[test]
    fn applies_commands() {
        for (name, commands, want) in [
            ("nothing else", "", "line 1\nline 2\nline 3\nline 4\nline 5\n"),
            (
                "all commands",
                "4,5d\n3c\nthree\nand a half\n.\n1a\none and a half\n.\n0a\nzero\n.\n",
                "zero\nline 1\none and a half\nline 2\nthree\nand a half\n",
            ),
            ("one line deleted", "1d\n", "line 2\nline 3\nline 4\nline 5\n"),
            ("lines replaced", "1,5c\nx\n.\n", "x\n"),
            ("twice at the same place", "2a\nb\n.\n2a\na\n.\n", "line 1\nline 2\na\nb\nline 3\nline 4\nline 5\n"),
            ("empty and dotted lines", "1c\n\n..\n. \n.\n", "\n..\n. \nline 2\nline 3\nline 4\nline 5\n"),
            ("line endings", "1c\none\r\n.\n", "one\r\nline 2\nline 3\nline 4\nline 5\n"),
        ] {
            let commands = format!("6,$d\n5a\n{SIGNATURE}.\n{commands}");
            assert_eq!(check(&numbered(5), &commands), Some([want, SIGNATURE].concat()), "{name}");
        }
        assert_eq!(check(&numbered(5), ""), Some(numbered(5) + "\n\n"));
    }

    #[test]
    fn refuses_wrong_commands() {
        for (name, commands) in [
            ("overlap", "3,4d\n2,3d\n"),
            ("same line twice", "3d\n3d\n"),
            ("line 0 deleted", "0d\n"),
            ("range from line 0", "0,2d\n"),
            ("backward range", "3,2d\n"),
            ("range of one line", "3,3d\n"),
            ("append after a range", "1,2a\nx\n.\n"),
            ("negative line", "-1d\n"),
            ("line with a sign", "+1d\n"),
            ("line number that wraps to 1 in 32 bits", "4294967297d\n"),
            ("line number that wraps to 1 in 64 bits", "18446744073709551617d\n"),
            ("no line number", "d\n"),
            ("no end of the range", "1,d\n"),
            ("three numbers", "1,2,3d\n"),
            ("unknown command", "1s\n"),
            ("long command", "1dd\n"),
            ("space", "1 d\n"),
            ("empty command", "\n1d\n"),
            ("no dot", "1a\nx\n"),
            ("no new lines", "1a\n.\n"),
            ("no new lines before another command", "2a\n.\n1c\nx\n.\n"),
            ("nothing after a command", "1a\n"),
            ("no line break at the end", "1d"),
            ("no line break after the dot", "1a\nx\n."),
            ("not ASCII", "1é\n"),
        ] {
            assert_eq!(check(&numbered(5), &format!("6,$d\n5a\n{SIGNATURE}.\n{commands}")), None, "{name}");
        }
        for (name, commands) in [
            ("wrong order", "2d\n6,$d\n"),
            ("line after the end", "8d\n"),
            ("range after the end", "7,8d\n"),
            ("append after the end", "8a\nx\n.\n"),
            ("end used twice", "6,$d\n2,$d\n"),
            ("end with another command", "6,$c\nx\n.\n"),
        ] {
            assert_eq!(check(&numbered(5), commands), None, "{name}");
        }
    }

    /// A diff is refused if either of its hashes does not fit, whatever its commands do.
    #[test]
    fn checks_hashes() {
        let (base, commands, want) = (numbered(1), "2,$d\n0a\nzero\n.\n", "zero\nline 1\n");
        let good = diff(&base, want, commands);
        assert_eq!(apply(base.as_bytes(), good.as_bytes(), MAX).unwrap(), want.as_bytes());
        let hashes = good.lines().nth(1).unwrap();
        for (name, diff) in [
            ("for another consensus", diff(&numbered(6), want, commands)),
            ("another result", diff(&base, &format!("{want}\n"), commands)),
            ("no hashes", good.replace(&format!("{hashes}\n"), "")),
            ("no line with hashes", good.replace(&format!("{hashes}\n{commands}"), "")),
            ("one hash", good.replace(&hashes[..5 + 65], "hash ")),
            ("no space", good.replace("hash ", "hash")),
            ("not hexadecimal", good.replace(&hashes[5..5 + 64], &"g".repeat(64))),
            ("long hash", good.replace(hashes, &format!("{hashes}00"))),
            ("three hashes", good.replace(hashes, &format!("{hashes} {}", &hashes[5..5 + 64]))),
            ("no header", good.replace("network-status-diff-version 1\n", "")),
        ] {
            let result = apply(base.as_bytes(), diff.as_bytes(), MAX);
            assert!(result.is_err_and(|err| err.is::<BadDiff>()), "{name}");
        }
    }

    #[test]
    fn result_can_be_too_long() {
        let base = numbered(5);
        let want = ["y\n", &base, "\n\n"].concat();
        let diff = diff(&base, &want, "0a\ny\n.\n");
        assert_eq!(apply(base.as_bytes(), diff.as_bytes(), want.len()).unwrap(), want.as_bytes());
        assert!(apply(base.as_bytes(), diff.as_bytes(), want.len() - 1).is_err_and(|err| err.is::<BadDiff>()));
    }

    /// An authority that runs C Tor 0.4.9.18 has made this diff. The result has to be what it sends
    /// as a whole.
    #[test]
    fn applies_diff_of_ctor() {
        let base = include_str!("../../testdata/consdiff-base.txt");
        let end = "\ndirectory-signature ";
        let signed = &base[..base.find(end).unwrap() + end.len()];
        let result = apply(signed.as_bytes(), include_bytes!("../../testdata/consdiff-diff.txt"), MAX).unwrap();
        assert_eq!(result, include_bytes!("../../testdata/consdiff-full.txt"));
    }

    /// The time that a diff takes depends on its length alone. If that was not so, this test would
    /// run for hours.
    #[test]
    fn hostile_diffs_take_no_longer() {
        const LEN: usize = 1024 * 1024;
        let base = numbered(LEN / 12);
        let deletions: String = (1..LEN / 12).rev().step_by(2).map(|line| format!("{line}d\n")).collect();
        for commands in [
            deletions,
            "0a\n\n.\n".repeat(LEN / 6),
            "0a\nx\n.\n".repeat(1000) + "0a\n" + &".x\n".repeat(LEN / 3),
            "0".repeat(LEN) + "1d\n",
            "\n".repeat(LEN),
            "1".repeat(LEN),
        ] {
            let _ = apply(base.as_bytes(), diff(&base, "", &commands).as_bytes(), MAX);
        }
    }

    /// Applies random commands, as a server would make them, to random texts.
    #[test]
    fn random_diffs() {
        let mut rng = rand::rng();
        for _ in 0..2000 {
            let lines = rng.random_range(0..12);
            let mut left = lines + 2;
            let mut commands = String::new();
            while left > 0 {
                let first = left - rng.random_range(0..left.min(4));
                let action = ["a", "c", "d"][rng.random_range(0..3)];
                match action {
                    "a" => commands += &format!("{left}a\n"),
                    _ if first == left => commands += &format!("{left}{action}\n"),
                    _ => commands += &format!("{first},{left}{action}\n"),
                }
                if action != "d" {
                    commands += &("new\n".repeat(rng.random_range(1..4)) + ".\n");
                }
                left = if action == "a" { left } else { first - 1 };
                left -= rng.random_range(0..3).min(left);
            }
            assert!(check(&numbered(lines), &commands).is_some(), "the model refuses {commands:?}");
        }
    }

    /// Applies commands that somebody has changed at random.
    #[test]
    fn damaged_diffs() {
        const COMMANDS: &[u8] = b"6,$d\n5a\ndirectory-signature C D\nx\n.\n3,4c\nx\n.\n1d\n0a\ny\n.\n";
        let mut rng = rand::rng();
        for _ in 0..20_000 {
            let mut commands = COMMANDS.to_vec();
            for _ in 0..rng.random_range(1..4) {
                let at = rng.random_range(0..commands.len());
                match rng.random_range(0..3) {
                    0 => drop(commands.remove(at)),
                    1 => commands.insert(at, b"0123456789,$acd.\nx"[rng.random_range(0..18)]),
                    _ => commands[at] = b"0123456789,$acd.\nx"[rng.random_range(0..18)],
                }
            }
            check(&numbered(5), str::from_utf8(&commands).unwrap());
        }
    }
}
