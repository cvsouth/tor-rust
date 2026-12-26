//! Asks the system which applications have closed their connections.

use std::collections::HashMap;
use std::net::SocketAddr;

/// Where Linux lists its TCP sockets for IPv4. Other systems have no such file.
pub(super) const SOCKET_TABLE: &str = "/proc/net/tcp";

/// The two ends of a connection: the application's and this one.
pub(super) type Ends = (SocketAddr, SocketAddr);

/// Returns for each connection whether the application still has its end open. If not, the system
/// may go on sending what is left. It is `None` if the table does not tell: an application can also
/// be on another computer or in a container, and then the table does not have its end.
pub(super) fn are_open(table: &str, connections: &[Option<Ends>]) -> Vec<Option<bool>> {
    let mut open = vec![None; connections.len()];
    let wanted: HashMap<_, _> = connections
        .iter()
        .enumerate()
        .filter_map(|(i, ends)| Some(([in_table(ends.as_ref()?.0)?, in_table(ends.as_ref()?.1)?], i)))
        .collect();
    for line in table.lines() {
        // Number, both addresses, state, queues, timer, retransmits, user, timeout, inode. A closed
        // socket has no inode.
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (Some(from), Some(to), Some(inode)) = (fields.next(), fields.next(), fields.nth(6)) else { continue };
        if let Some(i) = wanted.get(&[from.to_owned(), to.to_owned()]) {
            open[*i] = Some(inode != "0");
        }
    }
    open
}

/// Returns an address as it is written in the table, or `None` if it cannot be in it.
fn in_table(addr: SocketAddr) -> Option<String> {
    match addr {
        SocketAddr::V4(addr) => Some(format!("{:08X}:{:04X}", u32::from_ne_bytes(addr.ip().octets()), addr.port())),
        SocketAddr::V6(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The addresses are in the order of bytes of the processor, which nearly always is little endian.
    #[cfg(target_endian = "little")]
    #[test]
    fn table_is_understood() {
        const TABLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:235A 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41 1 0 100 0 0 10 0
   1: 0100007F:235A 0100007F:C001 01 00000000:00000000 00:00000000 00000000  1000        0 42 1 0 20 4 30 10 -1
   2: 0100007F:C001 0100007F:235A 01 00000000:00000000 00:00000000 00000000  1000        0 43 1 0 20 4 30 10 -1
   3: 0100007F:C002 0100007F:235A 04 0000FFFF:00000000 01:00000014 00000000     0        0 0 2 0 20 4 24 10 -1
   4: 0100007F:C003 0100007F
";
        let here = "127.0.0.1:9050".parse().unwrap();
        let ends = |app: &str| Some((app.parse().unwrap(), here));
        let connections =
            [ends("127.0.0.1:49153"), ends("127.0.0.1:49154"), ends("127.0.0.1:49155"), None, ends("[::1]:49153")];
        assert_eq!(are_open(TABLE, &connections), [Some(true), Some(false), None, None, None]);
        assert_eq!(are_open("", &connections), [None; 5]);
    }
}
