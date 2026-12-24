use std::fmt;

/// The ports that an exit relay connects to at most addresses. It can still refuse particular
/// addresses. The default allows none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortPolicy {
    /// Whether it allows all ports but those listed.
    rejects: bool,
    /// The first and the last of each range.
    ports: Vec<(u16, u16)>,
}

impl PortPolicy {
    /// Reads a summary like `accept 80,443,6660-6669`. A malformed one allows nothing.
    pub fn parse(summary: &str) -> PortPolicy {
        let read = || {
            let (action, list) = summary.split_once(' ')?;
            let rejects = match action {
                "accept" => false,
                "reject" => true,
                _ => return None,
            };
            let ranges = list.split(',').map(|range| {
                let (first, last) = range.split_once('-').unwrap_or((range, range));
                Some((first.parse().ok()?, last.parse().ok()?))
            });
            Some(PortPolicy { rejects, ports: ranges.collect::<Option<_>>()? })
        };
        read().unwrap_or_default()
    }

    /// Reports whether it allows a port.
    pub fn allows(&self, port: u16) -> bool {
        let listed = self.ports.iter().any(|&(first, last)| (first..=last).contains(&port));
        port != 0 && listed != self.rejects
    }
}

impl fmt::Display for PortPolicy {
    /// Writes the summary that it was read from.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ports.is_empty() {
            return f.write_str("reject 1-65535");
        }
        f.write_str(if self.rejects { "reject " } else { "accept " })?;
        for (i, (first, last)) in self.ports.iter().enumerate() {
            let comma = if i == 0 { "" } else { "," };
            match first == last {
                true => write!(f, "{comma}{first}")?,
                false => write!(f, "{comma}{first}-{last}")?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_policy() {
        for (summary, allowed, refused) in [
            ("accept 80,443,6660-6669", vec![80, 443, 6660, 6665, 6669], vec![0, 81, 6659, 6670, 65535]),
            ("reject 25,119,135-139", vec![1, 24, 26, 134, 140, 65535], vec![0, 25, 119, 135, 137, 139]),
            ("accept 1-65535", vec![1, 65535], vec![0]),
            ("reject 1-65535", vec![], vec![0, 1, 80, 65535]),
        ] {
            let policy = PortPolicy::parse(summary);
            assert!(allowed.into_iter().all(|port| policy.allows(port)), "{summary}");
            assert!(!refused.into_iter().any(|port| policy.allows(port)), "{summary}");
            assert_eq!(policy.to_string(), summary);
        }
    }

    #[test]
    fn malformed_policy_allows_nothing() {
        for summary in [
            "",
            "accept",
            "accept ",
            "reject ",
            "reject",
            "reject x",
            "reject 25,",
            "accept 80,x",
            "accept 65536",
            "accept 80 443",
            "allow 80",
            "reject 25-",
            "reject -25",
            "accept 443-80",
        ] {
            let policy = PortPolicy::parse(summary);
            assert!((0..=65535).all(|port| !policy.allows(port)), "{summary}");
        }
        assert_eq!(PortPolicy::default().to_string(), "reject 1-65535");
        assert!(!PortPolicy::parse(&PortPolicy::default().to_string()).allows(80));
    }
}
