use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use quinn::{Connection, Endpoint, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use super::{CHUNK, Limits, MAX_CREDENTIAL_LEN, tls, wire};

/// One authenticated connection. Cloning is cheap, and clones can call at the
/// same time: each call has its own stream.
#[derive(Clone)]
pub struct Client {
    endpoint: Endpoint,
    connection: Connection,
    limits: Limits,
}

impl Client {
    pub async fn connect(
        address: SocketAddr,
        server_name: &str,
        trusted_ca_certificates: Vec<Vec<u8>>,
        credentials: &[u8],
        limits: Limits,
    ) -> io::Result<Self> {
        if credentials.is_empty() || credentials.len() > MAX_CREDENTIAL_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad credential length"));
        }
        let local: SocketAddr = if address.is_ipv6() {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };
        let mut endpoint = tls::endpoint(local, None, limits.max_datagram)?;
        endpoint.set_default_client_config(tls::client(trusted_ca_certificates, &limits)?);

        let deadline = limits.handshake_timeout;
        let connecting = endpoint.connect(address, server_name).map_err(io::Error::other)?;
        let connection = timeout(deadline, async { connecting.await })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
            .map_err(io::Error::other)?;

        let accepted = timeout(deadline, sign_in(&connection, credentials)).await;
        if !matches!(accepted, Ok(Ok(ref reply)) if reply.as_slice() == [wire::OK]) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "authentication rejected"));
        }
        Ok(Self { endpoint, connection, limits })
    }

    fn head(method: &str) -> io::Result<Vec<u8>> {
        let length = u8::try_from(method.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "method name too long"))?;
        let mut head = vec![length];
        head.extend_from_slice(method.as_bytes());
        Ok(head)
    }

    fn check(status: u8) -> io::Result<()> {
        match status {
            wire::OK => Ok(()),
            wire::UNKNOWN_METHOD => Err(io::Error::new(io::ErrorKind::Unsupported, "unknown method")),
            _ => Err(io::Error::other("remote handler failed")),
        }
    }

    /// Nothing is retried: the caller knows whether the method is safe to
    /// repeat.
    pub async fn call(&self, method: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        if body.len() > self.limits.max_message {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "message too large"));
        }
        let exchange = self.exchange(Self::head(method)?, body);
        let (status, reply) = timeout(self.limits.request_timeout, exchange).await??;
        Self::check(status)?;
        Ok(reply)
    }

    /// Streams exactly `length` bytes from `source` and returns the reply.
    pub async fn upload<R: AsyncRead + Unpin>(
        &self,
        method: &str,
        length: u64,
        source: &mut R,
    ) -> io::Result<Vec<u8>> {
        let deadline = self.limits.request_timeout;
        let head = Self::head(method)?;
        let (mut send, mut recv) = timeout(deadline, self.connection.open_bi())
            .await?
            .map_err(io::Error::other)?;
        timeout(deadline, wire::write_head(&mut send, &head, length)).await??;

        let mut buffer = vec![0_u8; CHUNK];
        let mut remaining = length;
        while remaining > 0 {
            let want = remaining.min(CHUNK as u64) as usize;
            let count = source.read(&mut buffer[..want]).await;
            let count = match count {
                Ok(n) if n > 0 => n,
                other => {
                    // Never let a partial body look complete
                    let _ = send.reset(VarInt::from_u32(1));
                    return Err(match other {
                        Err(error) => error,
                        Ok(_) => io::ErrorKind::UnexpectedEof.into(),
                    });
                }
            };
            timeout(deadline, send.write_all(&buffer[..count]))
                .await?
                .map_err(io::Error::other)?;
            remaining -= count as u64;
        }
        send.finish().map_err(io::Error::other)?;

        let response = wire::read_response(&mut recv, self.limits.max_message);
        let (status, reply) = timeout(deadline, response).await??;
        Self::check(status)?;
        Ok(reply)
    }

    /// Streams the reply into `sink` and returns its length. On error `sink`
    /// may hold part of it, so write to a temporary file and rename.
    pub async fn download<W: AsyncWrite + Unpin>(
        &self,
        method: &str,
        body: &[u8],
        sink: &mut W,
    ) -> io::Result<u64> {
        if body.len() > self.limits.max_message {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "message too large"));
        }
        let deadline = self.limits.request_timeout;
        let head = Self::head(method)?;
        let (mut send, mut recv) = timeout(deadline, self.connection.open_bi())
            .await?
            .map_err(io::Error::other)?;
        timeout(deadline, wire::write_message(&mut send, &head, body)).await??;

        let status = timeout(deadline, wire::read_status(&mut recv)).await??;
        Self::check(status)?;
        let length =
            timeout(deadline, wire::read_length(&mut recv, self.limits.max_upload)).await??;
        let mut buffer = vec![0_u8; CHUNK];
        let mut remaining = length;
        while remaining > 0 {
            let want = remaining.min(CHUNK as u64) as usize;
            let count = timeout(deadline, recv.read(&mut buffer[..want]))
                .await?
                .map_err(io::Error::other)?
                .ok_or_else(|| wire::invalid_data("reply ended early"))?;
            sink.write_all(&buffer[..count]).await?;
            remaining -= count as u64;
        }
        timeout(deadline, wire::expect_end(&mut recv)).await??;
        sink.flush().await?;
        Ok(length)
    }

    async fn exchange(&self, head: Vec<u8>, body: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let (mut send, mut recv) = self.connection.open_bi().await.map_err(io::Error::other)?;
        wire::write_message(&mut send, &head, body).await?;
        wire::read_response(&mut recv, self.limits.max_message).await
    }

    /// Closes the connection and waits for the close to be sent.
    pub async fn close(self) {
        self.connection.close(VarInt::from_u32(0), b"done");
        self.endpoint.wait_idle().await;
    }
}

/// Sends the credential on the first stream and returns the server's answer.
async fn sign_in(connection: &Connection, credentials: &[u8]) -> io::Result<Vec<u8>> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
    send.write_all(credentials).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    recv.read_to_end(1).await.map_err(io::Error::other)
}
