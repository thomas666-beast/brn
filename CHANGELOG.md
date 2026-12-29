# Changelog

## 0.3.0
- `Limits::max_datagram` (default 1452) and `Limits::congestion`.
- `examples/quic_bench.rs` compares throughput for those settings.
- New: `brn::quic` behind the `quic` feature: multiplexed requests, streamed
  upload and download, async and blocking clients, limits.
- Source files grouped into folders. The public TCP API is unchanged.
- The README is now an overview; the full TCP reference is `docs/tcp.md`, with
  the payload ceiling corrected to 1 MiB - 64 bytes.
