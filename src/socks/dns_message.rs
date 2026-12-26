//! Reads DNS questions, and writes the answers (RFC 1035 and 3596).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::host::{MAX_NAME, Network};

/// Types of questions.
pub(super) const A: u16 = 1;
/// The name of an address.
pub(super) const PTR: u16 = 12;
pub(super) const AAAA: u16 = 28;
/// For services in general.
pub(super) const SVCB: u16 = 64;
/// The same for web sites.
pub(super) const HTTPS: u16 = 65;

/// The class that all questions have.
pub(super) const INTERNET: u16 = 1;

/// Flags of a message. An answer has its code in the lowest bits.
const IS_ANSWER: u16 = 0x8000;
/// 0 for an ordinary question.
const OPCODE: u16 = 0x7800;
/// Recursion desired, and checking disabled: an answer repeats them.
const ECHO: u16 = 0x0110;
const RECURSION_AVAILABLE: u16 = 0x0080;

/// For how many seconds an answer can be used again. C Tor's exits give the same for every name.
/// With a higher one from the exit, a wrong answer would last longer.
const TTL: u32 = 60;

/// A DNS question from an application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Question {
    id: u16,
    flags: u16,
    /// It has no dot at the end, and a backslash before each dot that does not separate labels.
    pub(super) name: String,
    pub(super) kind: u16,
    pub(super) class: u16,
    /// Name, type and class, as the application wrote them.
    text: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Code {
    Success = 0,
    BadFormat = 1,
    Failure = 2,
    /// The name does not exist.
    NoName = 3,
    Unsupported = 4,
}

/// What has been found out for a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Answer {
    Addrs(Vec<IpAddr>),
    Name(String),
    Nothing(Code),
}

impl Question {
    /// Returns the question in a message, or `None` if that is not a message with one question, as
    /// all are that programs send.
    pub(super) fn parse(message: &[u8]) -> Option<Question> {
        // ID(2) FLAGS(2) QUESTIONS(2) ANSWERS(2) AUTHORITIES(2) OTHERS(2), and the question:
        // NAME TYPE(2) CLASS(2)
        let (head, rest) = message.split_first_chunk::<12>()?;
        let field = |i: usize| u16::from_be_bytes([head[2 * i], head[2 * i + 1]]);
        let (id, flags) = (field(0), field(1));
        if field(2) != 1 || flags & IS_ANSWER != 0 {
            return None;
        }
        let (name, size) = decode_name(rest)?;
        let (kind, after) = rest[size..].split_first_chunk()?;
        let (class, _) = after.split_first_chunk()?;
        let text = rest[..size + 4].to_vec();
        Some(Question { id, flags, name, kind: u16::from_be_bytes(*kind), class: u16::from_be_bytes(*class), text })
    }

    /// Reports whether it is an ordinary question, not one of the other things that a message can
    /// ask a server for.
    pub(super) fn is_ordinary(&self) -> bool {
        self.flags & OPCODE == 0
    }

    /// Returns the message with the answer. It has one record at most, like those of C Tor.
    pub(super) fn answer(&self, answer: &Answer) -> Vec<u8> {
        let (code, record) = match answer {
            Answer::Addrs(addrs) => (Code::Success, addrs.iter().find_map(|addr| self.record(*addr))),
            Answer::Name(name) => (Code::Success, encode_name(name)),
            Answer::Nothing(code) => (*code, None),
        };
        let flags = IS_ANSWER | self.flags & (OPCODE | ECHO) | RECURSION_AVAILABLE | code as u16;
        let head = [self.id, flags, 1, record.is_some().into(), 0, 0];
        let mut message: Vec<u8> = head.iter().flat_map(|field| field.to_be_bytes()).collect();
        message.extend(&self.text);
        if let Some(record) = record {
            message.extend([0xc0, 12]); // The name is the one at offset 12,
            message.extend(&self.text[self.text.len() - 4..]); // and type and class are those of the question
            message.extend(TTL.to_be_bytes());
            message.extend((record.len() as u16).to_be_bytes());
            message.extend(record);
        }
        message
    }

    /// Returns the record with an address, if the question is about such addresses.
    fn record(&self, addr: IpAddr) -> Option<Vec<u8>> {
        match (self.kind, addr) {
            (A, IpAddr::V4(ip)) => Some(ip.octets().to_vec()),
            (AAAA, IpAddr::V6(ip)) => Some(ip.octets().to_vec()),
            _ => None,
        }
    }
}

/// Returns the name at the beginning of some data, and how long it is there. It consists of labels,
/// each with its length before it, and a 0.
fn decode_name(data: &[u8]) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut rest = data;
    loop {
        let (&len, after) = rest.split_first()?;
        if len == 0 {
            let size = data.len() - after.len();
            return (size <= MAX_NAME).then(|| (labels.join("."), size));
        }
        if len > 63 {
            return None; // 192 and more refer to another name
        }
        let (label, after) = after.split_at_checked(len.into())?;
        // With a dot in it, a label would look like two.
        labels.push(String::from_utf8_lossy(label).replace('.', r"\."));
        rest = after;
    }
}

/// Reverses [`decode_name`]. It returns `None` if there is no such name.
fn encode_name(name: &str) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        data.push(label.len() as u8);
        data.extend(label.as_bytes());
    }
    data.push(0);
    (data.len() <= MAX_NAME).then_some(data)
}

/// Returns the network that a name belongs to under which DNS has the names of addresses:
/// 192.0.2.1/32 for `1.2.0.192.in-addr.arpa`, and 192.0.2.0/24 for `2.0.192.in-addr.arpa` and for
/// `a.2.0.192.in-addr.arpa`. The second result is whether the name is just that of an address.
pub(super) fn reverse_network(name: &str) -> Option<(Network, bool)> {
    let name = name.to_ascii_lowercase();
    let (labels, all_bits, label_bits) = match name.strip_suffix(".in-addr.arpa") {
        Some(labels) => (labels, 32, 8),
        None => (name.strip_suffix(".ip6.arpa")?, 128, 4),
    };
    let number = |label: &str| {
        let (number, text) = match label_bits {
            8 => label.parse::<u8>().map(|number| (number, number.to_string())).ok()?,
            _ => u8::from_str_radix(label, 16).map(|number| (number, format!("{number:x}"))).ok()?,
        };
        (text == label && u32::from(number) < 1 << label_bits).then_some(number)
    };
    let (mut addr, mut known) = (0_u128, 0);
    let mut labels = labels.rsplit('.').peekable();
    while known < all_bits
        && let Some(number) = labels.peek().copied().and_then(number)
    {
        labels.next();
        known += label_bits;
        addr |= u128::from(number) << (all_bits - known);
    }
    let addr = match all_bits {
        32 => Ipv4Addr::from_bits(addr as u32).into(),
        _ => Ipv6Addr::from_bits(addr).into(),
    };
    Some((Network(addr, known), known == all_bits && labels.peek().is_none()))
}
