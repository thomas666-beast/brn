# BRN

Authenticated client/server communication in Rust, over two transports that
share the same `Authenticator` and `ClientIdentity`.

| | TCP (default) | QUIC (`quic` feature) |
|---|---|---|
| API | `brn` | `brn::quic` |
| Style | blocking | async, plus a blocking client |
| Requests per connection | one at a time | many in parallel |
| Large data | file transfer service | streamed upload and download |
| Message protection | TLS 1.3 and an application AEAD layer | TLS 1.3 |
| Full duplex | live sessions | not yet |

Use QUIC for concurrency. Use TCP where UDP is blocked, or for live sessions.

> **Not independently audited.** No post-quantum security guarantee is claimed.
> See [docs/security.md](docs/security.md).

## Install

```toml
[dependencies]
brn = { path = "../brn", features = ["quic"] }   # omit `features` for TCP only
```

Rust 2024 edition. A C compiler is needed to build `aws-lc-rs`.

## Quick start: QUIC

```rust
use brn::quic::{Limits, Server};

// inside a tokio runtime
let mut server = Server::bind(address, certificates, private_key, authenticator, Limits::default())?;
server.register("echo", |_identity, body| Ok(body))?;
server.run().await;
```

```rust
use brn::quic::{Client, Limits};

let client = Client::connect(address, "host", ca_certificates, token, Limits::default()).await?;
let reply = client.call("echo", b"hello").await?;
```

Certificates are DER and the private key is PKCS#8 DER. More in
[docs/quic.md](docs/quic.md).

## Quick start: TCP

The TCP API, its connection states, live sessions, padding and limits are in
[docs/tcp.md](docs/tcp.md). Runnable programs are in [examples/](examples/).

## Source layout

| Folder in `src/` | Contents |
|---|---|
| `connection/` | TCP client, server, handshake, session state |
| `auth/` | credentials and identities |
| `crypto/` | application keys, sealing, padding |
| `protocol/` | frames and encoding |
| `files/` | file transfer |
| `live/` | full-duplex sessions |
| `quic/` | the QUIC transport |
| `fuzzing/` | harnesses used by [fuzz/](fuzz/) |

## Development

```bash
bash scripts/generate-test-certs.sh      # once; the TCP tests need it
cargo test
cargo test --features quic
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all
```

## License

MIT
