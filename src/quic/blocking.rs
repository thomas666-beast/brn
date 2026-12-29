//! A client for programs without async code. Do not use it inside a tokio
//! runtime; use [`Client`] there.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;

use super::{Client, Limits};

/// Calls take `&self`, so threads can share one connection.
pub struct BlockingClient {
    // Declared first: it must be dropped before its runtime
    client: Client,
    runtime: Runtime,
}

// `block_on` runs these on the caller's thread, never on the connection's, so
// blocking reads and writes do not stall the network.
struct Reader<R>(R);
struct Writer<W>(W);

impl<R: Read + Unpin> AsyncRead for Reader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = self.get_mut().0.read(buffer.initialize_unfilled());
        Poll::Ready(count.map(|n| buffer.advance(n)))
    }
}

impl<W: Write + Unpin> AsyncWrite for Writer<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.get_mut().0.write(data))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().0.flush())
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(context)
    }
}

impl BlockingClient {
    pub fn connect(
        address: SocketAddr,
        server_name: &str,
        trusted_ca_certificates: Vec<Vec<u8>>,
        credentials: &[u8],
        limits: Limits,
    ) -> io::Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let client = runtime.block_on(Client::connect(
            address,
            server_name,
            trusted_ca_certificates,
            credentials,
            limits,
        ))?;
        Ok(Self { client, runtime })
    }

    pub fn call(&self, method: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        self.runtime.block_on(self.client.call(method, body))
    }

    pub fn upload<R: Read + Unpin>(
        &self,
        method: &str,
        length: u64,
        source: R,
    ) -> io::Result<Vec<u8>> {
        let mut source = Reader(source);
        self.runtime.block_on(self.client.upload(method, length, &mut source))
    }

    pub fn download<W: Write + Unpin>(
        &self,
        method: &str,
        body: &[u8],
        sink: W,
    ) -> io::Result<u64> {
        let mut sink = Writer(sink);
        self.runtime.block_on(self.client.download(method, body, &mut sink))
    }

    /// Dropping does the same.
    pub fn close(self) {}
}

/// Tells the server, so the connection does not linger until it times out.
impl Drop for BlockingClient {
    fn drop(&mut self) {
        let client = self.client.clone();
        self.runtime.block_on(async move {
            let _ = timeout(Duration::from_secs(1), client.close()).await;
        });
    }
}
