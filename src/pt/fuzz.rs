use super::*;
use crate::fuzzing::{Target, block_on, seeds};

pub(crate) const TARGETS: &[Target] = &[Target { name: "transport_output", run: transport_output, seeds: outputs }];

/// What a program writes to its standard output.
fn transport_output(input: &[u8]) -> bool {
    let (program, supervisor) = Program::new("fake".into(), str::to_owned);
    let result = block_on(Arc::new(supervisor).follow(input));
    if let State::Ready(methods) = &*program.state.borrow() {
        for (transport, addr) in methods {
            assert!(addr.ip().is_loopback() && addr.port() != 0, "{transport} is at {addr}");
        }
        return result.is_ok();
    }
    false
}

fn outputs() -> Vec<Vec<u8>> {
    seeds([
        "VERSION 1\nCMETHOD fake socks5 127.0.0.1:1\nCMETHOD other socks5 [::1]:1\nCMETHODS DONE\n",
        "VERSION 1\nCMETHOD-ERROR fake no\nLOG SEVERITY=error MESSAGE=\"a \\\"b\\\" \\303\\244\\n\"\nCMETHODS DONE\n",
        "VERSION-ERROR no-version\n",
        "VERSION 1\nSTATUS TYPE=version VERSION=\"1\" x=y =\nPROXY-ERROR a\nENV-ERROR b\n",
    ])
}
