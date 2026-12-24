//! The cells that Tor relays and clients exchange.

use std::{fmt, io};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::{Context, Result, bail};

pub(crate) const PADDING: u8 = 0;
pub(crate) const RELAY: u8 = 3;
pub(crate) const DESTROY: u8 = 4;
pub(crate) const CREATE_FAST: u8 = 5;
pub(crate) const CREATED_FAST: u8 = 6;
pub(crate) const VERSIONS: u8 = 7;
pub(crate) const NETINFO: u8 = 8;
pub(crate) const RELAY_EARLY: u8 = 9;
pub(crate) const CREATE2: u8 = 10;
pub(crate) const CREATED2: u8 = 11;
pub(crate) const VPADDING: u8 = 128;
pub(crate) const CERTS: u8 = 129;
pub(crate) const AUTH_CHALLENGE: u8 = 130;

/// The length of the payload of a cell with a fixed length.
pub(crate) const PAYLOAD_LEN: usize = 509;
/// The length of a whole one: circuit ID (4), command (1) and payload.
pub(crate) const CELL_LEN: usize = 4 + 1 + PAYLOAD_LEN;
/// The longest payload that is accepted in a cell of variable length.
const MAX_VAR_PAYLOAD_LEN: usize = 10000;

/// Reports whether cells with the command have a length in them.
fn is_variable_length(command: u8) -> bool {
    command == VERSIONS || command >= 128
}

/// A cell in the form in which it is sent, with a circuit ID of 4 bytes.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Cell(Vec<u8>);

impl Cell {
    /// Returns a cell of the fixed length, with zeros as the payload.
    pub(crate) fn new(circuit: u32, command: u8) -> Cell {
        debug_assert!(!is_variable_length(command));
        let mut cell = vec![0; CELL_LEN];
        cell[..4].copy_from_slice(&circuit.to_be_bytes());
        cell[4] = command;
        Cell(cell)
    }

    pub(crate) fn circuit(&self) -> u32 {
        u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    pub(crate) fn command(&self) -> u8 {
        self.0[4]
    }

    fn payload_start(&self) -> usize {
        if is_variable_length(self.command()) { 7 } else { 5 }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.0[self.payload_start()..]
    }

    pub(crate) fn payload_mut(&mut self) -> &mut [u8] {
        let start = self.payload_start();
        &mut self.0[start..]
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Without the payload, which can be secret.
impl fmt::Debug for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cell(circuit {:#010x}, command {})", self.circuit(), self.command())
    }
}

/// Returns a VERSIONS cell. Unlike all others, it has a circuit ID of 2 bytes.
pub(crate) fn versions_cell(versions: &[u16]) -> Vec<u8> {
    let mut cell = vec![0, 0, VERSIONS];
    cell.extend(((versions.len() * 2) as u16).to_be_bytes());
    cell.extend(versions.iter().flat_map(|version| version.to_be_bytes()));
    cell
}

/// Reads cells. All its functions can be dropped and called again without losing anything.
pub(crate) struct Reader<R> {
    from: R,
    /// What was read and not returned yet is at `start..end`.
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(crate) fn new(from: R) -> Reader<R> {
        // Holds the 31 cells that C Tor puts into one TLS record, and any single cell.
        Reader { from, buf: vec![0; 16 << 10], start: 0, end: 0 }
    }

    pub(crate) async fn cell(&mut self) -> Result<Cell> {
        self.fill(5).await.context("read cell header")?;
        let len = if is_variable_length(self.buf[self.start + 4]) {
            self.fill(7).await.context("read length of cell")?;
            let len = self.u16_at(5);
            if len > MAX_VAR_PAYLOAD_LEN {
                bail!("cell of variable length is too long: {len} bytes (at most {MAX_VAR_PAYLOAD_LEN})");
            }
            7 + len
        } else {
            CELL_LEN
        };
        self.fill(len).await.context("read payload of cell")?;
        Ok(Cell(self.take(len)))
    }

    /// Reads a VERSIONS cell and returns the versions in it.
    pub(crate) async fn versions(&mut self) -> Result<Vec<u16>> {
        self.fill(5).await.context("read header of VERSIONS")?;
        let command = self.buf[self.start + 2];
        if command != VERSIONS {
            bail!("expected VERSIONS ({VERSIONS}), got command {command}");
        }
        let len = self.u16_at(3);
        if !len.is_multiple_of(2) {
            // Tor-spec asks for the connection to be closed then.
            bail!("VERSIONS has an odd length: {len}");
        }
        if len > MAX_VAR_PAYLOAD_LEN {
            bail!("VERSIONS is too long: {len} bytes (at most {MAX_VAR_PAYLOAD_LEN})");
        }
        self.fill(5 + len).await.context("read payload of VERSIONS")?;
        let cell = self.take(5 + len);
        Ok(cell[5..].as_chunks().0.iter().map(|&version| u16::from_be_bytes(version)).collect())
    }

    fn u16_at(&self, at: usize) -> usize {
        u16::from_be_bytes([self.buf[self.start + at], self.buf[self.start + at + 1]]).into()
    }

    /// Reads until there are `len` bytes.
    async fn fill(&mut self, len: usize) -> io::Result<()> {
        if self.start + len > self.buf.len() {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        while self.end - self.start < len {
            match self.from.read(&mut self.buf[self.end..]).await? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => self.end += n,
            }
        }
        Ok(())
    }

    fn take(&mut self, len: usize) -> Vec<u8> {
        let bytes = self.buf[self.start..self.start + len].to_vec();
        self.start += len;
        if self.start == self.end {
            (self.start, self.end) = (0, 0);
        }
        bytes
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Returns a cell of variable length.
    pub(crate) fn var_cell(circuit: u32, command: u8, payload: &[u8]) -> Cell {
        assert!(is_variable_length(command));
        let mut cell = circuit.to_be_bytes().to_vec();
        cell.push(command);
        cell.extend((payload.len() as u16).to_be_bytes());
        cell.extend(payload);
        Cell(cell)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    use super::testing::var_cell;
    use super::*;

    #[tokio::test]
    async fn reads_what_was_written() {
        let mut fixed = Cell::new(0x8000_0001, NETINFO);
        fixed.payload_mut()[0] = 0xab;
        assert_eq!((fixed.as_bytes().len(), fixed.payload().len()), (514, 509));
        assert_eq!((fixed.circuit(), fixed.command()), (0x8000_0001, NETINFO));
        let var = var_cell(0, CERTS, &[1, 2, 3]);
        assert_eq!((var.as_bytes().len(), var.command(), var.payload()), (10, CERTS, &[1, 2, 3][..]));
        let long = var_cell(7, VPADDING, &[9; MAX_VAR_PAYLOAD_LEN]);

        // More than the buffer holds, so that it has to be used again.
        let cells = [&fixed, &var, &long, &fixed, &long, &var, &fixed];
        let sent: Vec<u8> = cells.iter().flat_map(|cell| cell.as_bytes()).copied().collect();
        let mut reader = Reader::new(&sent[..]);
        for cell in cells {
            assert_eq!(&reader.cell().await.unwrap(), cell);
        }
        let err = reader.cell().await.unwrap_err();
        assert_eq!(err.find::<io::Error>().unwrap().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn versions() {
        let cell = versions_cell(&[4, 5]);
        assert_eq!(cell, [0, 0, VERSIONS, 0, 4, 0, 4, 0, 5]);
        assert_eq!(Reader::new(&cell[..]).versions().await.unwrap(), [4, 5]);

        let mut odd = cell.clone();
        odd.push(0);
        odd[4] += 1;
        assert!(Reader::new(&odd[..]).versions().await.is_err(), "odd length");
        let mut other = cell.clone();
        other[2] = NETINFO;
        assert!(Reader::new(&other[..]).versions().await.is_err(), "another command");
        assert!(Reader::new(&cell[..8]).versions().await.is_err(), "cut off");
    }

    #[tokio::test]
    async fn refuses_long_cells() {
        let mut cell = var_cell(0, CERTS, &[0; MAX_VAR_PAYLOAD_LEN]);
        cell.0.push(0);
        let len = (MAX_VAR_PAYLOAD_LEN + 1) as u16;
        cell.0[5..7].copy_from_slice(&len.to_be_bytes());
        assert!(Reader::new(cell.as_bytes()).cell().await.is_err());
    }

    /// A cell can be read in several calls, of which all but the last are dropped.
    #[tokio::test(start_paused = true)]
    async fn loses_nothing_when_dropped() {
        let (mut near, far) = tokio::io::duplex(1024);
        let mut reader = Reader::new(far);
        let mut cell = Cell::new(1, RELAY);
        cell.payload_mut()[508] = 1;
        for part in cell.as_bytes().chunks(100) {
            assert!(timeout(Duration::from_secs(1), reader.cell()).await.is_err());
            near.write_all(part).await.unwrap();
        }
        assert_eq!(reader.cell().await.unwrap(), cell);
    }
}
