# Tor Rust

A complete Tor client implementation in Rust, ported from [tor-go](https://github.com/cvsouth/tor-go).

## CI

All checks in `.github/workflows/test.yml` must pass before any changes are considered complete. This includes:

- `cargo fmt --check`: all files formatted
- `cargo clippy`: no warnings, neither with `--all-targets` nor for the library alone (`--lib --no-default-features`)
- `cargo doc --no-deps`: no warnings
- `cargo deny check`: no known vulnerabilities, and only the licenses in `deny.toml`
- `typos`: no misspellings
- `cargo test`: all tests pass, also on Windows and macOS, and with `-- --ignored` those that use the Tor network
- Coverage: minimum 50% (excluding the program in `src/client`)
- It builds with the oldest Rust version that `Cargo.toml` allows
- LICENSE file exists
