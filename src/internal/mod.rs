//! What several modules need and no user of the library does.

use std::pin::Pin;

pub(crate) mod alarm;
pub(crate) mod atomicfile;
pub(crate) mod clock;
pub(crate) mod document;
pub(crate) mod outgoing;
pub(crate) mod rsa_key;
#[cfg(test)]
pub(crate) mod testing;
pub(crate) mod torcert;
pub(crate) mod warnlimit;

/// A future that can be kept in a field, and sent to another thread.
pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
