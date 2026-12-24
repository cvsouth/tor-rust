//! A Tor client. See the [guide](https://github.com/cvsouth/tor-rust/blob/main/docs/guide.md).

mod cell;
mod error;
mod internal;
pub mod link;
mod ntor;

pub use error::{Error, Result, find_in};
