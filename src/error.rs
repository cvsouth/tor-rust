//! The error type of this crate.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::sync::Arc;
use std::{fmt, io};

/// What went wrong. It prints as one line that has all causes in it, for people.
///
/// A program can tell some causes apart: those have types of their own, and [`Error::find`]
/// looks for them. The documentation of the functions that return them says which.
#[derive(Clone)]
pub struct Error(Arc<Repr>);

/// A result with an [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

type Cause = Box<dyn StdError + Send + Sync>;

enum Repr {
    Text(Cow<'static, str>),
    Cause(Cause),
    Context(Cow<'static, str>, Error),
    Marked(Cause, Error),
}

impl Error {
    /// An error that is only a text.
    pub fn msg(text: impl Into<Cow<'static, str>>) -> Error {
        Error(Arc::new(Repr::Text(text.into())))
    }

    /// An error of another type, which [`Error::find`] finds again.
    pub fn new(cause: impl StdError + Send + Sync + 'static) -> Error {
        Error(Arc::new(Repr::Cause(Box::new(cause))))
    }

    /// Puts what was being done in front of the error.
    pub fn context(self, text: impl Into<Cow<'static, str>>) -> Error {
        Error(Arc::new(Repr::Context(text.into(), self)))
    }

    /// Puts an error of another type in front, which says what this one means.
    pub fn marked(self, cause: impl StdError + Send + Sync + 'static) -> Error {
        Error(Arc::new(Repr::Marked(Box::new(cause), self)))
    }

    /// Returns the first cause of the given type.
    pub fn find<T: StdError + 'static>(&self) -> Option<&T> {
        match &*self.0 {
            Repr::Text(_) => None,
            Repr::Cause(cause) => find_in(&**cause),
            Repr::Context(_, source) => source.find(),
            Repr::Marked(cause, source) => find_in(&**cause).or_else(|| source.find()),
        }
    }

    /// Reports whether there is a cause of the given type.
    pub fn is<T: StdError + 'static>(&self) -> bool {
        self.find::<T>().is_some()
    }
}

/// [`Error::find`] for any error, such as an [`io::Error`] that a stream has returned.
pub fn find_in<'a, T: StdError + 'static>(mut err: &'a (dyn StdError + 'static)) -> Option<&'a T> {
    loop {
        if let Some(found) = err.downcast_ref::<T>() {
            return Some(found);
        }
        if let Some(own) = err.downcast_ref::<Error>() {
            return own.find();
        }
        // The source of an io::Error is that of the error in it, which would be left out.
        err = match err.downcast_ref::<io::Error>().and_then(io::Error::get_ref) {
            Some(inner) => inner,
            None => err.source()?,
        };
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.0 {
            Repr::Text(text) => f.write_str(text),
            Repr::Cause(cause) => cause.fmt(f),
            Repr::Context(text, source) => write!(f, "{text}: {source}"),
            Repr::Marked(cause, source) => write!(f, "{cause}: {source}"),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error({:?})", self.to_string())
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &*self.0 {
            Repr::Text(_) => None,
            Repr::Cause(cause) => cause.source(),
            Repr::Context(_, source) | Repr::Marked(_, source) => Some(source),
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Error {
        // One that was only packed into an io::Error comes out again.
        match err.downcast::<Error>() {
            Ok(own) => own,
            Err(err) => Error::new(err),
        }
    }
}

impl From<Error> for io::Error {
    fn from(err: Error) -> io::Error {
        io::Error::other(err)
    }
}

/// Adds [`Error::context`] to results.
pub(crate) trait Context<T> {
    fn context(self, text: impl Into<Cow<'static, str>>) -> Result<T>;
    fn with_context<S: Into<Cow<'static, str>>>(self, text: impl FnOnce() -> S) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for Result<T, E> {
    fn context(self, text: impl Into<Cow<'static, str>>) -> Result<T> {
        self.map_err(|err| err.into().context(text))
    }

    fn with_context<S: Into<Cow<'static, str>>>(self, text: impl FnOnce() -> S) -> Result<T> {
        self.map_err(|err| err.into().context(text()))
    }
}

/// Has `?` turn a type of error into an [`Error`] that contains it.
macro_rules! into_error {
    ($($type:ty),+ $(,)?) => {
        $(impl From<$type> for $crate::Error {
            fn from(err: $type) -> $crate::Error {
                $crate::Error::new(err)
            }
        })+
    };
}
pub(crate) use into_error;

/// Returns an [`Error`] with a text that is formatted like that of `format!`.
macro_rules! bail {
    ($($arg:tt)+) => {
        return Err($crate::Error::msg(format!($($arg)+)))
    };
}
pub(crate) use bail;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, thiserror::Error)]
    #[error("reason {0}")]
    struct Reason(u8);

    #[derive(Debug, thiserror::Error)]
    #[error("no answer")]
    struct NoAnswer;

    #[test]
    fn prints_all_causes() {
        let err = Error::new(Reason(3)).context("open stream").marked(NoAnswer).context("connect");
        assert_eq!(err.to_string(), "connect: no answer: open stream: reason 3");
        assert_eq!(format!("{err:?}"), r#"Error("connect: no answer: open stream: reason 3")"#);
    }

    #[test]
    fn finds_causes() {
        let err = Error::new(Reason(3)).context("open stream").marked(NoAnswer).context("connect");
        assert_eq!(err.find(), Some(&Reason(3)));
        assert!(err.is::<NoAnswer>());
        assert!(!err.is::<io::Error>());
        assert!(!Error::msg("reason 3").is::<Reason>());
    }

    #[test]
    fn finds_causes_in_io_errors() {
        let err = io::Error::other(Error::new(Reason(3)).context("read"));
        assert_eq!(find_in(&err), Some(&Reason(3)));
        let direct = io::Error::new(io::ErrorKind::UnexpectedEof, Reason(4));
        assert_eq!(find_in(&direct), Some(&Reason(4)));
        assert_eq!(Error::from(direct).context("read").find(), Some(&Reason(4)));
        assert_eq!(Error::from(err).to_string(), "read: reason 3");
        assert!(find_in::<Reason>(&io::Error::from(io::ErrorKind::BrokenPipe)).is_none());
    }

    #[test]
    fn walks_the_sources() {
        let err = Error::msg("the cause").context("outer");
        assert_eq!(err.source().unwrap().to_string(), "the cause");
        assert!(err.source().unwrap().source().is_none());
    }
}
