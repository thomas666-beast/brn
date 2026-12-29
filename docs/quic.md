# BRN over QUIC (`brn/4`)

QUIC supplies encryption (TLS 1.3), loss recovery, flow control and independent
streams. BRN adds authentication, method routing and limits.

## Protocol
```text
first stream    client: credential             server: 0 (accepted)
each request    client: u8 n ++ method ++ u64 length ++ body
                server: u8 status ++ u64 length ++ body
```
- Only the hybrid X25519MLKEM768 key exchange is offered.
- 0-RTT and session resumption are off, because early data can be replayed.
- There is no second encryption layer. The TCP protocol's application keys are
  delivered inside TLS, so they do not protect against a failure of TLS.

## API
| Server | `Client`, `BlockingClient` | For |
|---|---|---|
| `register` | `call` | small request and reply, held in memory |
| `register_upload` | `upload` | large request, read as it arrives |
| `register_download` | `download` | large reply |

Handlers may block. An upload handler never sees a clean end of a body that did
not arrive whole. A failed download may leave partial output, so write to a
temporary file and rename it. `BlockingClient` must not be used inside an async
runtime. Calls are not retried. Handler errors are not sent to the client.

## Limits
`Limits` sets connections in total and per identity, streams per connection,
message and upload size, the memory budget for request data, and timeouts.
Before login a client has one stream and a 16 KiB window.

Not counted against the memory budget: replies from unary handlers, and QUIC's
own buffers (up to 8 MiB per authenticated connection).

## Throughput
```bash
cargo run --release --features quic --example quic_bench
```
It measures streamed transfers and parallel messages on loopback for several
packet sizes and both congestion controllers. Always measure a release build.

## Before production
- A minimum transfer rate: a very slow upload can hold memory and a thread.
- Metrics, draining shutdown, load tests, fuzzing of this transport.
- An independent security audit.
- Deployment: the server needs its UDP port open.
