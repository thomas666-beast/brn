# BRN over TCP

BRN is a Rust library for blocking, authenticated client/server communication with sequential encrypted request/response exchanges.

It combines authenticated TLS 1.3, application-level client authentication, and short-lived directional application-encryption keys. Application-operation failures permanently close the local connection rather than allowing reuse after a partially completed exchange.

BRN also includes development work on protocol-v2 application-message padding and file-transfer examples.

> Status: version 0.2.*, under development.
>
> Targeted reviews, regression tests, and initial local fuzz campaigns have been performed. BRN has not undergone an independent security audit.
>
> Tests, successful demonstrations, fuzz campaigns, and multiple encryption layers are not claims of production security readiness. BRN makes no established post-quantum security guarantee.

## Contents

- [Project goals](#project-goals)
- [Current scope](#current-scope)
- [Architecture](#architecture)
- [Security model and boundaries](#security-model-and-boundaries)
- [Protocol versions](#protocol-versions)
- [Connection lifecycle](#connection-lifecycle)
- [Using BRN](#using-brn)
- [Authentication and authorization](#authentication-and-authorization)
- [Application encryption and key lifecycle](#application-encryption-and-key-lifecycle)
- [Optional application-message padding](#optional-application-message-padding)
- [Limits](#limits)
- [Timeouts and expiration](#timeouts-and-expiration)
- [Failure, retries, and shutdown](#failure-retries-and-shutdown)
- [Examples](#examples)
- [File-transfer considerations](#file-transfer-considerations)
- [Development certificates](#development-certificates)
- [Development checks](#development-checks)
- [Fuzzing](#fuzzing)
- [Continuous integration](#continuous-integration)
- [Validation status](#validation-status)
- [Troubleshooting](#troubleshooting)
- [Deployment considerations](#deployment-considerations)
- [SDK direction](#sdk-direction)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Reporting security issues](#reporting-security-issues)

## Project goals

BRN focuses on a deliberately narrow communication model:

1. Establish an authenticated TLS connection.
2. Authenticate the client using application-supplied credentials.
3. Establish and confirm temporary application keys.
4. Exchange bounded requests and responses in sequence.
5. Permanently close the local connection when an application operation fails.

The design emphasizes explicit lifecycle transitions, bounded protocol inputs, directional key ownership, and terminal failure behavior.

The application remains responsible for defining what request and response bytes mean.

BRN is not a replacement for application authorization, safe request handling, durable storage, or deployment security.

## Current scope

The blocking request/response core provides:

- Blocking TCP communication through rustls.
- TLS 1.3 with certificate-chain and expected-server-name verification.
- A v1 protocol path using ALPN `brn/1`.
- Application-supplied client credential verification.
- Authenticated client identities supplied by the verifier.
- Temporary AES-256-GCM application keys, separated by direction.
- Encrypted, role-specific key confirmation.
- Sequential client requests followed by server responses.
- Bounded payload sizes, message counts, and plaintext-byte usage.
- Per-operation socket timeouts and absolute protocol-phase deadlines.
- Fail-closed application operations and local closed-state reporting.
- Deterministic regression tests and fuzz harnesses.

Development additions include:

- A v2 protocol path using ALPN `brn/2`.
- Optional negotiated application-message padding.
- A required-padding policy.
- Padded echo examples.
- Padded file-upload demonstrations.
- Padding-specific fuzz harnesses.

Check the checked-out revision for the exact availability of development examples and workflow changes.

### Not currently provided

The core API does not currently provide:

- Async I/O.
- Multiplexed requests on one connection.
- Server-initiated application messages in request/response mode (see the optional live mode, which provides independent messages in both directions).
- General streaming request or response bodies.
- Automatic reconnection.
- Automatic request retries.
- Exactly-once application execution.
- In-connection application-key renewal.

File-transfer examples divide files into multiple bounded application exchanges; they do not turn the core request/response API into a streaming-body API.

## Architecture

```text
Application request/response bytes
              |
              v
Optional negotiated application padding (v2)
              |
              v
Temporary application-key encryption
AES-256-GCM + direction + purpose + sequence
              |
              v
BRN framing
              |
              v
Authenticated TLS 1.3 (rustls)
              |
              v
Blocking TCP
```

The server generates temporary application keys and delivers them inside the established authenticated TLS connection.

This is not an independent public-key key-agreement protocol. The trust and confidentiality of application-key delivery depend on the authenticated TLS channel.

The application-key layer provides explicit application-message authentication, direction/purpose binding, sequencing, and bounded key usage.

It does not replace TLS verification, create an independent endpoint identity system, or protect plaintext from a compromised endpoint.

### Separation of responsibilities

| Layer | Responsibility |
|---|---|
| TCP | Transporting bytes between endpoints |
| TLS | Protecting the transport and authenticating the server |
| BRN authentication | Verifying application client credentials |
| BRN key establishment | Delivering and confirming temporary directional application keys |
| BRN application envelope | Protecting application messages with purpose, direction, and sequence binding |
| Optional v2 padding | Coarsening application-message lengths |
| Application | Authorization, request semantics, storage, retries, and business rules |

## Security model and boundaries

### Intended protections

BRN is designed around:

- Server authentication through verified TLS.
- Client authentication through an application verifier.
- Confidentiality and integrity of application-message envelopes.
- Separation between client-to-server and server-to-client application keys.
- Sequence-aware application-message processing.
- Bounded application-key usage.
- Terminal failure after unsuccessful application operations.

These are design properties, not a substitute for independent verification of the implementation.

### Important dependencies

The design depends on:

- Correct TLS configuration and certificate verification.
- Correct operation of the configured cryptographic provider.
- Secure random-number generation.
- Correct credential verification.
- Unique and correctly managed application-key owners and sequence allocators.
- Secure endpoint operation.

### Outside the current guarantees

BRN does not claim to protect against:

- A compromised client or server.
- Malicious application code running at an endpoint.
- Application authorization mistakes.
- Secrets deliberately logged or copied by callers.
- All traffic-analysis techniques.
- All denial-of-service attacks.
- All implementation vulnerabilities.
- Quantum attacks through an established project-wide post-quantum guarantee.

### TLS and the application-key layer

The additional application-encryption layer does not make TLS verification optional.

Because application keys are delivered through TLS, the two layers must not be described as independent protection against compromise of the key-delivery channel.

Do not assume that having two encryption layers automatically doubles security.

### Post-quantum status

BRN makes no established post-quantum security claim.

A TLS build option or preference for a hybrid key exchange does not prove that every connection negotiated that exchange. A future claim would need to define the supported configuration, negotiated algorithms, authentication assumptions, and relevant tests.

Padding is unrelated to post-quantum key establishment.

## Protocol versions

| Protocol path | ALPN | Purpose |
|---|---|---|
| v1 | `brn/1` | Existing blocking authenticated request/response path |
| v2 | `brn/2` | Development path supporting padding negotiation |
| v3 | `brn/3` | Explicit padding and session-mode negotiation; adds optional full-duplex live sessions |

The interactive `brn_client` discussed here uses the v1 path.

Padding-specific examples use the v2 path.

Do not assume that a v1 client and a v2 server are interchangeable. Protocol compatibility and padding-policy compatibility must both be handled explicitly.

A required-padding configuration is intended to reject a connection that cannot establish the required padding behavior.

Plain/padded mismatch tests should be retained as regression tests before compatibility claims are made.

## Connection lifecycle

BRN exposes different connection types for different protocol stages.

Application operations become available only after authentication and application-key establishment succeed.

### Client

```text
PendingClient::connect(...)
    |
    v
PendingClient
    |
    +-- authenticate(...)
    v
AuthenticatedClient
    |
    +-- establish_keys(...)
    v
ReadyClient
    |
    +-- request(...)
    +-- request(...)
    +-- ...
    |
    v
close / terminal failure
```

### Server

```text
Application accepts a TCP socket
    |
    v
Server::accept(...)
    |
    v
PendingServer
    |
    +-- authenticate(...)
    v
AuthenticatedServer
    |
    +-- establish_keys(...)
    v
ReadyServer
    |
    +-- receive_request(...)
    +-- respond(...)
    +-- repeat
    |
    v
close / terminal failure
```

A successful server authentication supplies a `ClientIdentity`.

That identity tells the application who authenticated. The application must still decide which operations that identity is allowed to perform.

### Listener and concurrency ownership

The application owns:

- Its TCP listener.
- Connection admission.
- Worker threads or other concurrency management.
- Connection limits.
- Shutdown coordination.

`Server` does not bind a listener or start worker threads.

## Using BRN

BRN uses Rust edition 2024.

For a local checkout, add the library to another project's `Cargo.toml` using the appropriate relative path:

```toml
[dependencies]
brn = { path = "../brn" }
```

This example does not assume that a crates.io release exists.

### Client request

```rust
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use brn::{ConnectionTimeouts, PendingClient};

fn exchange(
    address: SocketAddr,
    expected_server_name: &str,
    trusted_ca_der: &[u8],
    credentials: &[u8],
    request_body: &[u8],
) -> io::Result<Vec<u8>> {
    let timeouts = ConnectionTimeouts::new(
        Duration::from_secs(5), // TLS handshake
        Duration::from_secs(3), // BRN negotiation
        Duration::from_secs(2), // Per-operation socket timeout
    )?;

    let mut client = PendingClient::connect(
        address,
        expected_server_name,
        &[trusted_ca_der],
        Duration::from_secs(2), // TCP connect timeout
        timeouts,
    )?
    .authenticate(credentials, Duration::from_secs(3))?
    .establish_keys(Duration::from_secs(3))?;

    let response = client.request(
        request_body,
        Duration::from_secs(5),
    )?;

    client.close();
    Ok(response)
}
```

Each trust input must contain one DER-encoded certificate.

The expected server name is verified independently of the destination socket address. For example, connecting to a loopback IP does not remove the need to verify the configured server name.

Obtain credentials securely. Do not log or hard-code deployment credentials.

### Server responsibilities

1. Create a `Server` using its DER certificate chain, unencrypted PKCS#8 DER private key, and timeout policy.
2. Accept TCP sockets under the application's admission policy.
3. Pass each accepted socket to `Server::accept`.
4. Supply an `Authenticator` implementation.
5. Establish application keys.
6. Alternate `receive_request` and `respond`.
7. Authorize and validate each application operation.
8. Stop using the connection after a terminal failure.

See the repository's server examples for constructor signatures and complete runnable setup.

## Authentication and authorization

An `Authenticator` returns either:

- A `ClientIdentity`.
- An `AuthenticationError`.

The application defines the credential format and verification backend.

### Callback timeouts

The authentication callback is synchronous.

It must enforce its own backend-operation timeouts. A BRN phase budget cannot interrupt a callback that does not return.

This matters when verification accesses a database, remote service, or another potentially blocking dependency.

### Authorization is separate

Successful authentication does not grant unrestricted access.

For example, a file service must separately decide whether the authenticated identity may:

- Upload a file.
- Download a particular object.
- Replace an existing object.
- Access a destination directory.
- Consume a particular amount of storage.

The protocol library cannot infer these application-specific permissions.

### Demonstration credentials

The examples may use a fixed local-development credential, such as:

```text
brn-local-demo-only
```

Such credentials demonstrate the protocol flow only.

Replace demonstration verification with an application-specific verifier before any deployment evaluation.

## Application encryption and key lifecycle

BRN uses temporary AES-256-GCM application keys separated by direction.

Application-envelope processing binds messages to their intended direction, purpose, and sequence.

### Key confirmation

After key delivery, the peers exchange encrypted, role-specific confirmation messages.

Confirmation messages consume the same directional message counters and plaintext-byte budgets as later application messages.

Counters are not reset after confirmation.

### Key ownership

Application key owners and sequence allocators must never be recreated for an existing key.

Do not restore an old key with fresh counters or clone key ownership outside the design's permitted ownership model.

### Expiration and replacement

Application keys have bounded lifetime and usage.

The core API does not renew them inside an existing connection. When the connection becomes unusable or reaches a key limit, reconnect and establish fresh keys.

### Secret-memory boundaries

- Credential and key-bearing BRN buffers use zeroizing storage where implemented.
- Sensitive debug fields are redacted.
- Returned application payloads are ordinary owned `Vec<u8>` values.
- Returned payloads are not automatically zeroized.
- Cleanup does not guarantee erasure of caller copies, verifier copies, provider-internal buffers, operating-system memory, or previously logged data.
- Dropping a key owner releases BRN's ownership; it is not a blanket guarantee about all copies of key material.

Do not log credentials, raw keys, or encoded credential/key offers.

## Live sessions (optional full-duplex mode)

Request/response (v1, v2) is unchanged. Live mode is a separate, explicitly
negotiated session mode for applications that need either side to send at
any time without waiting for a request or response.

Live mode uses its own ALPN identifier, `brn/3`. A v3 hello carries the
padding profiles (as in v2) and the session modes the sender will accept.
The server never grants a mode the client did not request, there is no
fallback to another mode or protocol version, and a mismatch closes the
connection. A server enables v3 with `Server::with_session_modes`, which
advertises only `brn/3`; use a separate listener to also offer v1/v2.

```rust
// Client
let pending = PendingClient::connect_with_mode(
    address, "server.example", &[ca], connect_timeout, timeouts,
    PaddingPolicy::Optional, SessionMode::Live,
)?;
let session = pending
    .authenticate(credentials, Duration::from_secs(5))?
    .establish_live(Duration::from_secs(5), LiveConfig::new())?;

// Either endpoint, at any time, from any thread:
session.send(b"update", Duration::from_secs(1))?;
match session.recv(Duration::from_secs(1))? {
    LiveRecv::Message(bytes) => { /* ... */ }
    LiveRecv::Timeout => {}
    LiveRecv::Closed(reason) => { /* orderly end */ }
}
session.close()?;
```

On a server, `Server::with_session_modes(padding, ModePolicy::LiveOnly)` and
`AuthenticatedServer::establish_live` return the same `LiveSession`, with
`identity()` available. `LiveSession::split` separates the two directions.

### Message protocol

Every live message is one encrypted envelope with purpose `Live`. The
message type is the first byte of the encrypted plaintext, so it is
authenticated and (with padding) not visible on the wire:

| Type | Body | Meaning |
|---|---|---|
| 1 Data | application bytes | One application message |
| 2 Ping | 8-byte nonce | Liveness probe |
| 3 Pong | echoed nonce | Reply to the one outstanding ping |
| 4 Close | 1-byte reason | Authenticated end of session |

Decoding is strict: unknown types, wrong lengths, and unknown close reasons
are protocol failures. Close reasons are `Normal`, `ProtocolError`,
`Timeout`, `KeyLimit`, `Overloaded`, `Shutdown`, and `KeyExpired`.

### Key and counter ownership

After key confirmation the epoch is split into a sending half and a
receiving half. Each owns exactly one directional key and its own sequence
counter, neither is `Clone`, and counters continue from where key
confirmation left them. A reflected frame fails (different direction key),
and a replayed, skipped, or reordered frame fails (sequence check).

### Bounds and backpressure

Every value in `LiveConfig` is bounded and validated before any key
material is exchanged:

| Setting | Default | Hard bound |
|---|---|---|
| Message size | 16 KiB | 32 KiB (`MAX_LIVE_MESSAGE_LEN`) |
| Outbound queue | 64 messages / 256 KiB | 1024 messages / 4 MiB |
| Inbound queue | 64 messages / 256 KiB | 1024 messages / 4 MiB |
| Heartbeat interval | 15 s | 100 ms - 1 h |
| Pong timeout | 10 s | 100 ms - 10 min |
| Write-stall timeout | 10 s | 100 ms - 10 min |
| Incomplete-frame timeout | 10 s | 100 ms - 10 min |
| Close timeout | 3 s | 100 ms - 1 min |
| Inbound-stall limit | 30 s | 100 ms - 1 h |
| Poll interval | 10 ms | 1 ms - 1 s |

- A full outbound queue makes `send` wait up to its own timeout, then
  report `TimedOut` (or `WouldBlock` for `try_send`). That is backpressure,
  not failure: the session stays open and usable.
- A full inbound queue stops socket reads, so TCP slows the peer. If the
  application still does not call `recv` for the inbound-stall limit, the
  session ends with `Overloaded`.
- A peer message above the local size limit, or an inbound queue that
  would overflow, is a protocol failure. Peers should use compatible
  `max_message_len` values.
- Pings from the peer are rate-limited and at most one pong is ever pending,
  so a peer cannot drive unbounded sealing work.

`send` returning `Ok` means "queued", not "delivered".

### Heartbeat and timeouts

After `heartbeat_interval` without any authenticated frame, an endpoint
sends a ping. Any authenticated frame counts as a sign of life; an
unanswered ping for `pong_timeout` ends the session. A frame that starts
but does not finish within `frame_timeout`, and a write that cannot make
progress for `write_stall_timeout`, also end it. Heartbeats are paused
(not blamed on the peer) while the local application is the bottleneck.

### Orderly close and truncation

`close()` flushes queued messages, sends an authenticated Close, and waits
for the peer's Close. Messages received before a peer's close are always
delivered first. A connection that ends *without* an authenticated Close
(including a TLS `close_notify` with no BRN Close) is reported as a
failure with `UnexpectedEof`, so truncation cannot masquerade as an orderly
end. Dropping the last handle starts the same orderly close in the
background (queued messages are still written, then a `Shutdown` close is
sent) without blocking the dropping thread.

### Key lifetime and usage limits

The existing limits apply unchanged: a 15-minute lifetime and the
per-direction message and byte limits. There is no in-place rekey. The I/O
thread reserves budget for a final close message, and ends the session in
an orderly way with `KeyLimit` before a limit is exceeded, or `KeyExpired`
`key_expiry_margin` before the lifetime ends. Queued but unsent messages
are discarded at that point. Reconnect to continue.

### Terminal failure

Any protocol or cryptographic failure (authentication failure, replay,
sequence gap, wrong direction, malformed message, oversize message,
heartbeat or frame timeout, stalled write, or I/O error) ends the session
once, for both directions at the same moment:

- pending and future `send` and `recv` calls return the error,
- queued inbound messages are discarded rather than delivered from a
  failed session,
- both directional keys are dropped, and
- a best-effort Close naming the reason is sent where the transport still
  works (not after a stream error).

The first failure wins; later errors do not replace it.

### Threading model

One I/O thread owns the TLS stream and both key owners. Application threads
only touch bounded queues, so they never block each other or the I/O. The
thread polls reads with a short timeout (`poll_interval`) and writes at
most a few frames per pass, so heavy two-way traffic cannot starve either
direction. The cost is up to `poll_interval` of latency before a message
queued on an idle connection starts to be written. This is a deliberately
simple design for a modest number of connections; it is not an
event-driven many-connection server.

### Limits of this mode

- No rekeying: long-lived streams must reconnect.
- No multiplexing, fragmentation, or message priorities. A large message
  occupies one frame; use application-level chunking.
- Traffic analysis: with padding, message *types* are hidden and sizes are
  rounded, but timing and rough volume remain visible.
- Heartbeat interval and message cadence are visible to a network observer.

## Optional application-message padding

Protocol-v2 padding is a research-focused feature intended to reduce disclosure of exact application-message lengths.

### Processing order

```text
Original application payload
    |
    v
Length prefix + payload + padding
    |
    v
Existing application encryption and authentication
    |
    v
BRN framing and TLS transport
```

Padding is applied before application encryption.

The original length, payload, and padding are protected by the existing keyed application envelope.

Padding does not introduce a separate encryption key or a new cryptographic primitive.

### Length encoding and limits

The padded representation includes a four-byte length prefix.

Padding consumes space within the existing plaintext limit. Consequently, the maximum application payload for a padded message can be smaller than the unpadded ceiling.

Use the negotiated payload limit and the relevant sizing helpers rather than assuming that every padded message can carry 61,440 application bytes.

### Required-padding policy

`PaddingPolicy` is exposed by the library.

The `Required` policy is intended for connections that must not continue without negotiated padding.

Consult the checked-out API documentation for the complete policy and padding-profile variants.

### Receiver processing

The implementation excerpts examined during development indicate that:

1. Envelope authentication occurs before padding decoding.
2. Padding is decoded only after successful envelope authentication.
3. Relevant opening failures disable the opener.

These observations are not an independent full-code audit.

### What padding helps with

Padding groups different plaintext lengths into larger observable size categories.

It can make exact application-message length less directly visible.

### What padding does not hide

Padding does not hide:

- Connection endpoints.
- Connection duration.
- Packet timing.
- Message frequency.
- The number of exchanges.
- Approximate total transfer size.
- All application behavior inferred from traffic patterns.

A large file remains a large transfer even if every application chunk is padded.

Padding is not anonymity, cover traffic, or a general traffic-analysis defense.

## Limits

These are implementation policies, not a general security proof.

| Item | Current limit |
|---|---:|
| Unpadded application request or response plaintext ceiling | 1 MiB − 64 bytes / 1,048,512 bytes |
| Client credentials | 1 through 4,096 bytes |
| Outer frame body | 64 KiB / 65,536 bytes |
| Application-key epoch lifetime | 15 minutes |
| Messages per directional application key | 2^20 / 1,048,576 |
| Plaintext bytes per directional application key | 1 GiB / 1,073,741,824 bytes |

For padded messages, representation overhead reduces the application bytes that fit within the plaintext ceiling.

### Empty messages

Empty application payloads are supported.

They still consume message sequences even though they add no application plaintext bytes to the byte budget.

### Application sizing

Use `brn::MAX_APPLICATION_PAYLOAD_LEN` rather than duplicating the unpadded limit in application code.

For negotiated padded transfers, use the applicable negotiated limit and chunk-sizing logic as well.

An oversized send through a ready connection is a terminal operation error.

### Transfers and key budgets

A nominal file size is not the same as the complete protocol plaintext budget.

Key confirmation and application-protocol metadata also consume resources. Padded representations may introduce additional overhead.

Do not infer a required connection count from file size alone.

## Timeouts and expiration

BRN distinguishes several timeout mechanisms.

### Connection timeouts

`ConnectionTimeouts::new(...)` configures:

```rust
let timeouts = ConnectionTimeouts::new(
    tls_handshake_timeout,
    brn_negotiation_timeout,
    socket_operation_timeout,
)?;
```

The client separately supplies a TCP connection timeout.

### Phase budgets

Authentication, key establishment, and ready-connection operations accept explicit phase budgets.

- A client request budget covers sending the request and receiving the response together.
- Server receive and respond operations each have their own budget.
- Application processing between server receive and respond is not included in either operation's budget.
- Application-operation budgets are capped by the epoch's remaining lifetime.
- Phase deadlines are absolute.
- Repeated I/O does not restart an absolute deadline.
- Deadline checks do not provide hard real-time execution or preempt arbitrary CPU work.

### Idle connections

Expiration is checked during operations.

There is no background timer that automatically closes every idle expired connection.

An example server may also impose a receive budget that effectively limits how long it waits for the next request. That is distinct from a background idle timer.

The interactive example announces an approximately 30-second server wait. Check the actual server configuration before changing the client.

Increasing a client timeout does not extend a server's receive budget.

### Interactive input

Waiting for a user to type at a local prompt is separate from a network exchange.

The server may reach its receive deadline while the client is waiting for terminal input.

When increasing the demonstration's idle allowance, review the server receive budget and socket timeout, not just the client's request budget.

## Failure, retries, and shutdown

### Terminal application failures

Any error from a ready connection's application operation:

- Closes its local session.
- Closes its exchange state.
- Disables its application-key epoch.

Do not retry on that connection.

This includes local validation failures such as an oversized application send.

### Ambiguous request outcomes

A failed request does not establish whether the server already processed it.

For example:

```text
Client sends request
Server performs operation
Connection fails before response arrives
Client receives an error
```

The client cannot safely conclude that the operation never happened.

BRN does not automatically retry requests or provide exactly-once application execution.

Applications that need retryable operations should define their own request identifiers, duplicate handling, and persistence rules.

### Local closed-state reporting

`is_closed()` reports local session state only.

It:

- Performs no network I/O.
- Does not detect an unobserved peer disconnect.
- Does not check key expiration.

A false result is not a promise that the next operation will succeed.

### Explicit close

Public `close` methods release the connection without performing a graceful TLS shutdown.

Do not treat local close as proof that a peer received or committed an application response.

## Examples

Known example names include:

| Example | Purpose |
|---|---|
| `brn_server` | Development server for the interactive v1 demonstration |
| `brn_client` | Interactive v1 client |
| `hello_api_server` | Small API-oriented server example |
| `hello_api_client` | Small API-oriented client example |
| `file_server` | File-transfer server example |
| `file_client` | File-upload client example |
| `file_download_client` | File-download client example |
| `padded_echo_server` | Required-padding echo server |
| `padded_echo_client` | Required-padding echo client |

Padded file examples were also developed. Check the repository's `examples/` directory for their final names and availability.

### Interactive demonstration

Generate the disposable TLS fixtures first, then start the server:

```sh
cargo run --example brn_server
```

In another terminal:

```sh
cargo run --example brn_client
```

The discussed interactive configuration connects to:

```text
127.0.0.1:7443
```

and verifies:

```text
localhost
```

Check the example constants if you change the address or certificate configuration.

The client supports:

- One message per input line.
- Empty application messages.
- Echo-response verification.
- A `quit` command to end the demonstration.

The current demonstration sends `quit` as an application message before exiting.

### Padded echo

```sh
cargo run --example padded_echo_server
```

In another terminal:

```sh
cargo run --example padded_echo_client
```

Use the address and configuration defined by those examples. Do not assume that padded examples listen on the interactive v1 port.

## File-transfer considerations

File transfer is implemented as application behavior above bounded BRN exchanges.

### Chunk sizing

A file chunk must fit after accounting for:

- File-protocol metadata.
- The negotiated application payload limit.
- Padding representation overhead, when enabled.

The development implementation uses `max_chunk_len_for_payload_limit` to adapt file chunks to the available payload capacity.

Avoid hard-coded chunk sizes that assume the full unpadded plaintext ceiling is always available.

### Application responsibilities

A deployable file service must define:

- Filename and path validation.
- Authorization for each object.
- Storage quotas.
- Maximum file sizes.
- Handling of incomplete uploads.
- Overwrite behavior.
- Publication of completed files.
- Integrity verification.
- Retry and duplicate semantics.
- Cleanup after disconnects.

A successful encrypted transfer alone does not establish that these storage and authorization rules are safe.

### Reconnection and rotation

The core API does not automatically reconnect or renew application keys in place.

Any multi-connection transfer behavior belongs to the file-transfer layer and must preserve its own transfer state correctly.

Do not assume that a successful large upload proves that a particular rotation path executed. Instrument or test the connection count explicitly.

## Development certificates

The TLS tests require:

```text
certs/ca.cert.der
certs/server.cert.der
certs/server.key.der
```

Generate disposable fixtures using OpenSSL:

```sh
bash scripts/generate-test-certs.sh
```

The script refuses to replace existing fixtures.

To intentionally regenerate only those disposable test files:

```sh
bash scripts/generate-test-certs.sh --force
```

Do not use `--force` against deployment credentials.

The script creates short-lived fixtures. Regenerate them when needed.

Never use the repository's disposable fixture keys as deployment credentials.

## Development checks

Run from the project root:

```sh
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --all --check

cargo test --locked --all-targets
cargo test --locked --release --all-targets

cargo clippy --locked --all-targets -- -D warnings
cargo doc --locked --no-deps
```

Run the adversarial regression batches:

```sh
cargo test --locked --lib adversarial_tests
```

The suite includes coverage of:

- Framing.
- Session failures.
- Phase orchestration.
- Transport deadlines.
- Authentication.
- Key establishment.
- Envelope opening and sealing.
- Epoch lifecycle.
- Encrypted-phase cleanup.

Run the final checks after the latest code, example, and workflow edits. A passing result from an earlier revision does not validate later changes.

## Fuzzing

Fuzzing complements deterministic regression tests.

It does not prove the absence of vulnerabilities or replace protocol review.

### Tooling

Install the tooling without changing the default development toolchain:

```sh
rustup toolchain install nightly
cargo install --locked cargo-fuzz
```

Build the harnesses:

```sh
cargo +nightly fuzz build
```

### Core targets

| Target | Coverage |
|---|---|
| `frame_header` | Outer-header parsing and canonical encoding |
| `authentication` | Credential-message and reply parsing |
| `key_offer` | Key-offer validation and canonical reconstruction |
| `envelope_header` | Envelope metadata and associated-data layout |
| `open_arbitrary` | Arbitrary input, successful-opening invariants, and disabled-owner behavior |
| `open_mutated` | Valid round-trips followed by tampering, wrong-key/purpose, replay, or skipped-sequence cases |

### Padding-development targets

Additional harnesses discussed and exercised during padding development are:

| Target | Area |
|---|---|
| `padding` | Padding representation and decoding |
| `v2_hello` | v2 negotiation-message handling |
| `open_padded` | Padded-envelope opening |

Confirm that all nine targets are present in the revision being tested before relying on the complete list.

### Example campaigns

```sh
cargo +nightly fuzz run open_mutated -- \
  -max_total_time=60 \
  -max_len=65536
```

For a checkout containing the padding harnesses:

```sh
cargo +nightly fuzz run padding -- \
  -max_total_time=60 \
  -max_len=65536

cargo +nightly fuzz run v2_hello -- \
  -max_total_time=60 \
  -max_len=65536

cargo +nightly fuzz run open_padded -- \
  -max_total_time=60 \
  -max_len=65536
```

Short campaigns are smoke tests, not exhaustive security validation.

### Corpora and artifacts

Preserve useful regression seeds in:

```text
fuzz/corpus/
```

Keep both the root and fuzz-project lockfiles committed.

Generated findings and logs may contain fuzz input. Review artifacts before sharing them.

Fuzz-only access modules are compiled for tests or `cfg(fuzzing)` and are absent from ordinary library builds.

## Continuous integration

The documented workflow setup includes:

- `.github/workflows/ci.yml` for formatting, debug/release tests, strict Clippy, and documentation.
- `.github/workflows/fuzz.yml` for bounded fuzz campaigns.

Development work expanded the fuzz workflow from six core targets toward all nine targets, including padding.

Verify the committed workflow files for the actual target list, campaign duration, triggers, and schedule.

CI should generate fresh disposable TLS fixtures rather than depend on expired local test certificates.

Check the repository's Actions tab for actual results.

Workflow configuration alone is not evidence that a GitHub run passed.

## Validation status

The following distinguishes reported development observations from guarantees.

### Reported successful demonstrations

- Padded echo payloads of 0, 1, 255, 256, 257, and 1000 bytes were verified.
- A padded 16 MB upload completed.
- The client and published server file had matching SHA-256 values:

```text
455e140780afa1df0cab5991103f11dadcfda3c04316bb6c2b6f438aef9a8d3d
```

- A padded 1 GB upload was reported to complete successfully.
- Local tests and fuzz campaigns were reported to pass.
- The interactive v1 client worked after resolving a terminal-input issue.

### Limits of those observations

- The 1 GB demonstration did not include a confirmed connection-rotation count.
- A final file hash was not provided for that demonstration.
- Reported CI success is not independently reproduced by this document.
- Matching one file hash demonstrates that transfer's result, not the absence of all protocol or storage bugs.
- Partial source excerpts are not an independent audit.

### Items still requiring confirmation

- Plain-client versus required-padding-server rejection tests.
- Required-padding-client versus incompatible-server rejection tests.
- Padded download-client coverage.
- Final committed status of new examples, harnesses, and workflow edits.
- A complete final formatting, Clippy, and test run after the latest changes.

Update this section as these items are completed.

## Troubleshooting

### `WouldBlock` immediately at the interactive prompt

Example:

```text
brn> Exchange failed with WouldBlock:
Resource temporarily unavailable (os error 11)
```

If this appears before any input is entered, do not immediately conclude that the network timed out.

The example's outer error handler covers both terminal input and network operations, so the label `Exchange failed` does not identify the failing operation.

In the reported development case, running with a normal terminal-input environment resolved the problem. Non-blocking stdin was the suspected cause.

Try launching from a plain Bash environment:

```sh
bash --norc --noprofile
cargo run --example brn_client
```

A piped test can help separate interactive-input behavior from exchange behavior:

```sh
printf 'hello\nquit\n' | cargo run --example brn_client
```

For diagnosis, add error context separately around:

- `stdin.read_line(...)`.
- `ready.request(...)`.

A `WouldBlock` error by itself does not identify which one failed.

### Failure after waiting at the prompt

Check the server's receive budget.

The server may stop waiting before the client sends its next request.

Increase the server-side wait only if that behavior is appropriate for the demonstration. Changing only the client timeout does not keep the server connection alive.

### Certificate verification failure

Check:

- The trusted CA certificate.
- The server certificate chain.
- The expected server name.
- Certificate validity dates.
- Whether the disposable fixtures need regeneration.

Do not bypass certificate verification to hide a configuration problem.

### Protocol negotiation failure

Confirm that the client and server use compatible:

- ALPN protocol versions.
- Padding policies.
- Padding profiles.

A v1 example is not automatically compatible with a required-padding v2 example.

### Payload rejected

Check the effective payload limit.

A padded payload needs room for the length prefix and padding. A file chunk also needs room for file-protocol metadata.

### Connection closed after an operation error

This is intentional.

Discard the connection. Establish a new one if retrying is safe under the application's semantics.

### Transfer stops near a key limit

Check:

- Epoch lifetime.
- Directional message counters.
- Directional plaintext-byte budgets.
- Confirmation-message usage.
- Transfer metadata overhead.
- The transfer layer's reconnect behavior.

## Deployment considerations

BRN is under development and has not undergone an independent security audit.

Before deployment evaluation:

- Replace demonstration credentials and authentication.
- Use an appropriate certificate issuance and rotation process.
- Protect private keys and credential material.
- Define authorization rules.
- Set connection and worker limits.
- Bound authentication-backend operations.
- Define request-processing timeouts.
- Enforce storage and payload quotas.
- Define retry and duplicate handling.
- Avoid secret-bearing logs.
- Review dependencies and security advisories.
- Exercise failure and cleanup paths.
- Obtain independent design and implementation review.

### Resource management

Bounded messages do not automatically bound total server resource use.

The application must still manage:

- Concurrent connections.
- Threads or workers.
- Idle authenticated clients.
- Authentication attempts.
- Application processing.
- File handles.
- Disk usage.
- Logging volume.

### Operational observability

Useful non-secret diagnostics include:

- Connection-stage failures.
- Timeout stage.
- Authentication outcome without credential contents.
- Protocol version.
- Negotiated padding behavior.
- Connection closure reason.
- Transfer byte counts.
- Reconnection or rotation counts.

Do not include raw credentials, keys, or sensitive payloads in diagnostics.

## SDK direction

A separate `brn-sdk` is planned or in development.

This README documents the core library and examples; it does not promise a stable SDK API.

An SDK should preserve the core's boundaries:

- No reuse after terminal application-operation failure.
- No silent retries of potentially non-idempotent requests.
- Explicit timeout configuration.
- Explicit authorization responsibility.
- Correct payload-limit handling.
- Clear distinction between local connection state and peer availability.
- No weakening of TLS verification.
- No hidden reset of key counters or key ownership.

Convenience APIs should simplify safe use without hiding ambiguous request outcomes.

## Roadmap

Current priorities include:

1. Consolidate v1 and v2 documentation against the committed implementation.
2. Complete protocol and padding-policy mismatch tests.
3. Complete padded download coverage.
4. Confirm clean CI runs after the latest changes.
5. Extend fuzz campaigns and retain regression seeds.
6. Measure latency, throughput, padding overhead, and resource use.
7. Document large-transfer reconnection and rotation behavior.
8. Develop the SDK while preserving core failure semantics.
9. Write a reviewable threat model and wire-protocol description.
10. Obtain independent security review.

Multiplexing, server-initiated messaging, streaming bodies, and in-connection rekeying require separate designs. They are not commitments of the current API.

## Contributing

Keep changes focused and include regression tests for bug fixes.

Preserve:

- Protocol ordering.
- Key-owner uniqueness.
- Sequence allocation rules.
- Bounded resource use.
- Absolute deadline behavior.
- Terminal-failure semantics.
- TLS verification.
- Version and padding-policy separation.

Changes to the wire format, cryptographic construction, key lifecycle, or security policy require explicit review.

When reporting a bug, include:

- The repository revision.
- Relevant platform and toolchain information.
- The example or API involved.
- A minimal reproduction.
- Sanitized error output.
- Whether the failure occurred during input, connection setup, authentication, key establishment, or an application exchange.

Never include deployment keys, live credentials, or sensitive production payloads in issues, tests, logs, or fuzz corpora.

## Reporting security issues

Do not publish live secrets or sensitive exploit details in a public issue.

The project should publish a private reporting channel and disclosure process in `SECURITY.md` before inviting external security reports.

Until that channel is documented, do not assume that a monitored private reporting address exists.
