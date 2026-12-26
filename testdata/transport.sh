#!/bin/sh
# Has the test binary, which a link next to the one to this file leads to, act as a program for pluggable
# transports. See src/client/tests/transports.rs.
exec "$(dirname "$0")/tests" client::tests::transports::program --exact --nocapture
