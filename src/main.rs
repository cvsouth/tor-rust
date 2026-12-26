//! The program `tor-client`, a Tor client that other programs use as a proxy.

use std::process::ExitCode;

fn main() -> ExitCode {
    tor_rust::client::main()
}
