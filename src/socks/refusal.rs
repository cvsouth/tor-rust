//! Why the server does not do what an application asks for.

use crate::error::into_error;

/// Why the server refuses a request, whatever the state of the Tor network. It usually takes a
/// change to the application's settings, so the user has to see it. It is logged, so it contains
/// nothing from the request, which would show what the user does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum Refusal {
    #[error(
        "it is a request to a web server, not to a proxy: an application may have a wrong setting, or a web page \
         may be looking for programs on this computer"
    )]
    WebServer,
    #[error("it is not a valid HTTP request")]
    BadHttp,
    #[error("the headers of the HTTP request are too long")]
    LongHttp,
    #[error("an HTTP request with a body has to give its length")]
    NoLength,
    #[error(
        "only pages with http:// can be requested like this: for others the application has to ask for a \
         connection (CONNECT)"
    )]
    Scheme,
    #[error("Tor's own HTTP headers only work with CONNECT: Proxy-Authorization can be used instead")]
    TorField,
    #[error("Arti's RPC is not supported")]
    Rpc,
    #[error("it is neither a valid SOCKS request nor one to an HTTP proxy")]
    Protocol,
    #[error("the application offers no supported authentication method")]
    NoMethod,
    #[error("unsupported format of extended SOCKS credentials")]
    Extended,
    #[error(
        "only TCP connections and lookups of names are supported, not UDP, incoming connections or lookups of \
         addresses"
    )]
    Command,
    #[error("not a valid host name or IP address")]
    BadHost,
    #[error("it has no port to connect to, or port 0")]
    NoPort,
    #[error("internal addresses cannot be reached through Tor")]
    InternalHost,
    #[error("a .onion name has no address to look up: the application has to connect to the name")]
    OnionLookup,
}

into_error!(Refusal);
