//! A Tor client. See the [guide](https://github.com/cvsouth/tor-rust/blob/main/docs/guide.md).

pub mod bridge;
mod cell;
pub mod circpool;
pub mod circuit;
pub mod descriptor;
pub mod directory;
mod error;
mod internal;
pub mod link;
mod ntor;
pub mod onion;
pub mod pathselect;
pub mod pt;
pub mod socks;
pub mod stream;

pub use error::{Error, Result, find_in};
