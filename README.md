# Tor-Rust

A [Tor](https://www.torproject.org) client in Rust. Run it standalone, or build it into your own program.

[![Test](https://github.com/cvsouth/tor-rust/actions/workflows/test.yml/badge.svg)](https://github.com/cvsouth/tor-rust/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cvsouth/tor-rust/badge)](https://scorecard.dev/viewer/?uri=github.com/cvsouth/tor-rust)

## Standalone

Download the [latest release](https://github.com/cvsouth/tor-rust/releases/latest) for Linux, macOS or Windows. For example:

```sh
curl -fLO https://github.com/cvsouth/tor-rust/releases/latest/download/tor-client-linux-amd64
chmod +x tor-client-linux-amd64
./tor-client-linux-amd64
```

It is a SOCKS and HTTP proxy at `127.0.0.1:9050`. Point your programs at it:

```sh
curl --proxy socks5h://127.0.0.1:9050 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"..."}
```

The [guide](docs/guide.md#install) shows how to check its signature, or to build it with Cargo.

## Library

```sh
cargo add --git https://github.com/cvsouth/tor-rust --no-default-features tor-rust
```

Give your program a Tor proxy of its own:

```rust
let proxy = Server::new(Pool::new(builder));
let address = listener.local_addr()?;
tokio::spawn(async move { proxy.serve(listener).await });

let client = reqwest::Client::builder().proxy(reqwest::Proxy::all(format!("socks5h://{address}"))?).build()?;
let page = client.get("https://check.torproject.org/api/ip").send().await?.text().await?;
```

The [example](examples/fetch.rs) is the complete program, with the `builder` that makes the circuits. Start from it: [some protections](docs/guide.md#library) only exist if the modules are put together that way.

---

The **[guide](docs/guide.md)** covers the rest: onion services, bridges, DNS and how to stay safe.

Found a vulnerability? Please [report it privately](SECURITY.md). Licensed under [MIT](LICENSE).
