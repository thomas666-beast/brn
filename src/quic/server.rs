use std::collections::HashMap;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::{Authenticator, ClientIdentity};
use quinn::{Connection, Endpoint, Incoming, RecvStream, SendStream, VarInt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::timeout;

use super::{CHUNK, Limits, MAX_CREDENTIAL_LEN, STREAM_MEMORY, tls, wire};

type Unary = Arc<dyn Fn(&ClientIdentity, Vec<u8>) -> io::Result<Vec<u8>> + Send + Sync>;
type Upload =
    Arc<dyn Fn(&ClientIdentity, u64, &mut dyn Read) -> io::Result<Vec<u8>> + Send + Sync>;
type Source = Arc<dyn Fn(&ClientIdentity, Vec<u8>) -> io::Result<Download> + Send + Sync>;

/// A streamed reply: exactly `length` bytes read from `reader`.
pub struct Download {
    pub length: u64,
    pub reader: Box<dyn Read + Send>,
}

#[derive(Clone)]
enum Route {
    Unary(Unary),
    Upload(Upload),
    Download(Source),
}

/// State shared by all connections.
struct Shared {
    authenticator: Arc<dyn Authenticator>,
    routes: HashMap<String, Route>,
    /// Permits are KiB of request data held in memory.
    memory: Arc<Semaphore>,
    limits: Limits,
    identities: Mutex<HashMap<String, usize>>,
}

/// One connection's share of its identity's allowance.
struct IdentitySlot {
    shared: Arc<Shared>,
    identity: String,
}

impl IdentitySlot {
    fn claim(shared: &Arc<Shared>, identity: &str) -> Option<Self> {
        let mut counts = shared.identities.lock().ok()?;
        let count = counts.entry(identity.to_owned()).or_insert(0);
        if *count >= shared.limits.per_identity {
            return None;
        }
        *count += 1;
        Some(Self { shared: Arc::clone(shared), identity: identity.to_owned() })
    }
}

impl Drop for IdentitySlot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.shared.identities.lock() {
            if let Some(count) = counts.get_mut(&self.identity) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&self.identity);
                }
            }
        }
    }
}

pub struct Server {
    endpoint: Endpoint,
    shared: Shared,
}

/// Stops a running server.
#[derive(Clone)]
pub struct ShutdownHandle(Endpoint);

impl ShutdownHandle {
    /// Closes every connection and makes `run` return.
    pub fn shutdown(&self) {
        self.0.close(VarInt::from_u32(0), b"server shutting down");
    }
}

impl Server {
    /// Must be called inside a tokio runtime. `certificates` are DER, leaf
    /// first; `private_key` is PKCS#8 DER.
    pub fn bind<A: Authenticator + 'static>(
        address: SocketAddr,
        certificates: Vec<Vec<u8>>,
        private_key: Vec<u8>,
        authenticator: A,
        limits: Limits,
    ) -> io::Result<Self> {
        if limits.max_connections == 0 || limits.per_identity == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "limits must not be zero"));
        }
        let kib = limits.memory_budget / 1024;
        if limits.max_message > limits.memory_budget
            || limits.memory_budget < STREAM_MEMORY
            || kib > Semaphore::MAX_PERMITS
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "memory budget too small or large"));
        }
        let config = tls::server(certificates, private_key, &limits)?;
        let endpoint = tls::endpoint(address, Some(config), limits.max_datagram)?;
        let shared = Shared {
            authenticator: Arc::new(authenticator),
            routes: HashMap::new(),
            memory: Arc::new(Semaphore::new(kib)),
            limits,
            identities: Mutex::default(),
        };
        Ok(Self { endpoint, shared })
    }

    fn route(&mut self, method: &str, route: Route) -> io::Result<()> {
        if method.is_empty()
            || method.len() > usize::from(u8::MAX)
            || self.shared.routes.contains_key(method)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad or repeated method name"));
        }
        self.shared.routes.insert(method.to_owned(), route);
        Ok(())
    }

    /// Small request and reply. Handlers may block; they run on tokio's
    /// blocking threads.
    pub fn register<F>(&mut self, method: &str, handler: F) -> io::Result<()>
    where
        F: Fn(&ClientIdentity, Vec<u8>) -> io::Result<Vec<u8>> + Send + Sync + 'static,
    {
        self.route(method, Route::Unary(Arc::new(handler)))
    }

    /// Large request. The handler gets the declared length and a reader, which
    /// returns an error, never a clean end, if the body does not arrive whole.
    pub fn register_upload<F>(&mut self, method: &str, handler: F) -> io::Result<()>
    where
        F: Fn(&ClientIdentity, u64, &mut dyn Read) -> io::Result<Vec<u8>> + Send + Sync + 'static,
    {
        self.route(method, Route::Upload(Arc::new(handler)))
    }

    /// Large reply.
    pub fn register_download<F>(&mut self, method: &str, handler: F) -> io::Result<()>
    where
        F: Fn(&ClientIdentity, Vec<u8>) -> io::Result<Download> + Send + Sync + 'static,
    {
        self.route(method, Route::Download(Arc::new(handler)))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle(self.endpoint.clone())
    }

    /// Serves until shut down.
    pub async fn run(self) {
        let maximum = self.shared.limits.max_connections.min(Semaphore::MAX_PERMITS);
        let slots = Arc::new(Semaphore::new(maximum));
        let shared = Arc::new(self.shared);

        while let Some(incoming) = self.endpoint.accept().await {
            // Under load, make the client prove its address before spending
            // anything on it
            if slots.available_permits() < maximum / 2 && !incoming.remote_address_validated() {
                let _ = incoming.retry();
                continue;
            }
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            tokio::spawn(serve_connection(incoming, Arc::clone(&shared), permit));
        }
        self.endpoint.wait_idle().await;
    }
}

async fn authenticate(connection: &Connection, shared: &Shared) -> Option<ClientIdentity> {
    let (mut send, mut recv) = connection.accept_bi().await.ok()?;
    let credentials = recv.read_to_end(MAX_CREDENTIAL_LEN).await.ok()?;
    let authenticator = Arc::clone(&shared.authenticator);
    let identity = tokio::task::spawn_blocking(move || authenticator.authenticate(&credentials))
        .await
        .ok()?
        .ok()?;
    send.write_all(&[wire::OK]).await.ok()?;
    send.finish().ok()?;
    Some(identity)
}

async fn serve_connection(incoming: Incoming, shared: Arc<Shared>, _permit: OwnedSemaphorePermit) {
    let deadline = shared.limits.handshake_timeout;
    let Ok(Ok(connection)) = timeout(deadline, async { incoming.await }).await else {
        return;
    };
    // No further stream is looked at until the client is authenticated
    let Ok(Some(identity)) = timeout(deadline, authenticate(&connection, &shared)).await else {
        connection.close(VarInt::from_u32(1), b"authentication rejected");
        return;
    };
    let Some(_slot) = IdentitySlot::claim(&shared, identity.as_str()) else {
        connection.close(VarInt::from_u32(2), b"too many connections");
        return;
    };
    let identity = Arc::new(identity);
    connection.set_receive_window(VarInt::from_u32(tls::AUTHENTICATED_WINDOW));
    connection.set_max_concurrent_bi_streams(VarInt::from_u32(shared.limits.streams_per_connection));

    // The transport limits how many of these can be open at once
    while let Ok((send, recv)) = connection.accept_bi().await {
        tokio::spawn(serve_request(send, recv, Arc::clone(&shared), Arc::clone(&identity)));
    }
}

/// Waits for room in the server's memory budget.
async fn reserve(shared: &Shared, bytes: usize) -> io::Result<OwnedSemaphorePermit> {
    let kib = u32::try_from(bytes.div_ceil(1024).max(1)).map_err(io::Error::other)?;
    Arc::clone(&shared.memory)
        .acquire_many_owned(kib)
        .await
        .map_err(io::Error::other)
}

async fn serve_request(
    mut send: SendStream,
    mut recv: RecvStream,
    shared: Arc<Shared>,
    identity: Arc<ClientIdentity>,
) {
    // A bad or slow request fails alone; the connection stays usable
    if handle(&mut send, &mut recv, &shared, identity).await.is_err() {
        let _ = send.reset(VarInt::from_u32(1));
    }
}

async fn handle(
    send: &mut SendStream,
    recv: &mut RecvStream,
    shared: &Shared,
    identity: Arc<ClientIdentity>,
) -> io::Result<()> {
    let deadline = shared.limits.request_timeout;
    let method = timeout(deadline, wire::read_method(recv)).await??;

    match shared.routes.get(&method).cloned() {
        None => respond(send, shared, wire::UNKNOWN_METHOD, &[]).await,
        Some(Route::Unary(handler)) => {
            let (body, _memory) = timeout(deadline, small_body(recv, shared)).await??;
            let outcome = tokio::task::spawn_blocking(move || handler(&identity, body)).await;
            reply(send, shared, outcome).await
        }
        Some(Route::Upload(handler)) => upload(send, recv, shared, identity, handler).await,
        Some(Route::Download(handler)) => {
            let (body, _memory) = timeout(deadline, small_body(recv, shared)).await??;
            let outcome = tokio::task::spawn_blocking(move || handler(&identity, body)).await;
            match outcome {
                Ok(Ok(source)) => download(send, shared, source).await,
                _ => respond(send, shared, wire::FAILED, &[]).await,
            }
        }
    }
}

/// A whole request body and the memory it is charged for.
async fn small_body(
    recv: &mut RecvStream,
    shared: &Shared,
) -> io::Result<(Vec<u8>, OwnedSemaphorePermit)> {
    let length = wire::read_length(recv, shared.limits.max_message as u64).await?;
    let memory = reserve(shared, length as usize).await?;
    Ok((wire::read_body(recv, length).await?, memory))
}

async fn respond(send: &mut SendStream, shared: &Shared, status: u8, body: &[u8]) -> io::Result<()> {
    // Named, so it lives as long as the future that borrows it
    let status = [status];
    let write = wire::write_message(send, &status, body);
    timeout(shared.limits.request_timeout, write).await?
}

/// Handler errors may hold internal detail, so none is sent.
async fn reply(
    send: &mut SendStream,
    shared: &Shared,
    outcome: Result<io::Result<Vec<u8>>, tokio::task::JoinError>,
) -> io::Result<()> {
    match outcome {
        Ok(Ok(body)) if body.len() <= shared.limits.max_message => {
            respond(send, shared, wire::OK, &body).await
        }
        _ => respond(send, shared, wire::FAILED, &[]).await,
    }
}

type Piece = io::Result<Vec<u8>>;

/// The blocking side of an upload.
struct ChannelReader {
    pieces: mpsc::Receiver<Piece>,
    current: Vec<u8>,
    used: usize,
    remaining: u64,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.used == self.current.len() {
            if self.remaining == 0 {
                return Ok(0);
            }
            self.current = match self.pieces.blocking_recv() {
                Some(piece) => piece?,
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            };
            self.used = 0;
            self.remaining = self.remaining.saturating_sub(self.current.len() as u64);
        }
        let count = out.len().min(self.current.len() - self.used);
        out[..count].copy_from_slice(&self.current[self.used..self.used + count]);
        self.used += count;
        Ok(count)
    }
}

/// Moves a body from the stream to the handler. The last piece is handed over
/// only after the stream has ended where it said it would.
async fn pump(
    recv: &mut RecvStream,
    length: u64,
    pieces: &mpsc::Sender<Piece>,
    deadline: std::time::Duration,
) -> io::Result<()> {
    if length == 0 {
        return timeout(deadline, wire::expect_end(recv)).await?;
    }
    let mut remaining = length;
    while remaining > 0 {
        let mut piece = vec![0_u8; remaining.min(CHUNK as u64) as usize];
        let count = timeout(deadline, recv.read(&mut piece))
            .await?
            .map_err(io::Error::other)?
            .ok_or_else(|| wire::invalid_data("body ended early"))?;
        piece.truncate(count);
        remaining -= count as u64;
        if remaining == 0 {
            timeout(deadline, wire::expect_end(recv)).await??;
        }
        timeout(deadline, pieces.send(Ok(piece)))
            .await?
            .map_err(|_| io::Error::other("handler stopped reading"))?;
    }
    Ok(())
}

async fn upload(
    send: &mut SendStream,
    recv: &mut RecvStream,
    shared: &Shared,
    identity: Arc<ClientIdentity>,
    handler: Upload,
) -> io::Result<()> {
    let deadline = shared.limits.request_timeout;
    let length = timeout(deadline, wire::read_length(recv, shared.limits.max_upload)).await??;
    let _memory = timeout(deadline, reserve(shared, STREAM_MEMORY)).await??;

    let (sender, pieces) = mpsc::channel::<Piece>(2);
    let worker = tokio::task::spawn_blocking(move || {
        let mut reader = ChannelReader { pieces, current: Vec::new(), used: 0, remaining: length };
        handler(&identity, length, &mut reader)
    });
    let received = pump(recv, length, &sender, deadline).await;
    let complete = received.is_ok();
    drop(sender);
    let outcome = worker.await;

    if complete {
        reply(send, shared, outcome).await
    } else {
        // Success is never reported for a partial body
        let _ = recv.stop(VarInt::from_u32(1));
        respond(send, shared, wire::FAILED, &[]).await
    }
}

async fn download(send: &mut SendStream, shared: &Shared, source: Download) -> io::Result<()> {
    let deadline = shared.limits.request_timeout;
    let _memory = timeout(deadline, reserve(shared, STREAM_MEMORY)).await??;
    let Download { length, mut reader } = source;
    timeout(deadline, wire::write_head(send, &[wire::OK], length)).await??;

    let mut remaining = length;
    while remaining > 0 {
        let size = remaining.min(CHUNK as u64) as usize;
        let (returned, piece) = tokio::task::spawn_blocking(move || {
            let mut piece = vec![0_u8; size];
            let result = reader.read_exact(&mut piece).map(|()| piece);
            (reader, result)
        })
        .await
        .map_err(io::Error::other)?;
        reader = returned;
        // A short source resets the stream, so the client sees a failure
        let piece = piece?;
        timeout(deadline, send.write_all(&piece))
            .await?
            .map_err(io::Error::other)?;
        remaining -= size as u64;
    }
    send.finish().map_err(io::Error::other)
}
