//! Bounded-chunk downloads of application-registered, immutable files.
//!
//! The application supplies file handles and authenticated identities.
//! This catalog is in memory only. Protect registered files against mutation.
//! Registration hashes files synchronously; socket deadlines do not interrupt it.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::time::Duration;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;

use aws_lc_rs::digest;

use crate::{ClientIdentity, ReadyClient};

const META: &[u8] = b"BRND1M";
const CHUNK: &[u8] = b"BRND1C";
const CHUNK_LEN: usize = 32 * 1024;
const MAX_NAME: usize = 128;
/// Large-chunk request: the v1 chunk request plus a 4-byte length.
/// v1 requests (62 bytes) keep their fixed 32 KiB chunk for old peers.
const LARGE_CHUNK_LEN: usize = 256 * 1024;
const V1_REQUEST_LEN: usize = 62;
const V2_REQUEST_LEN: usize = 66;
/// Reconnect only because of key capacity, not a small exchange count.
const ROTATE_AFTER: u64 = 1 << 16;
const CAPACITY_BYTES: u64 = 512 * 1024;

/// Metadata for one immutable downloadable object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadInfo {
    pub size: u64,
    pub sha256: [u8; 32],
    /// Display metadata, never a server or client filesystem path.
    pub original_name: String,
}

struct Entry {
    owner: ClientIdentity,
    file: File,
    info: DownloadInfo,
}

/// Application-owned, nonpersistent download catalog.
///
/// Each object remains private to its registered owner. Supply read-only
/// regular-file handles; the application must prevent subsequent mutation.
/// Limits cover registered logical bytes, not physical filesystem usage.
/// This implementation retains one file handle per registered object.
pub struct DownloadCatalog {
    entries: HashMap<[u8; 16], Entry>,
    max_files: usize,
    max_bytes: u64,
    bytes: u64,
}

impl DownloadCatalog {
    pub fn new(max_files: usize, max_bytes: u64) -> io::Result<Self> {
        if max_files == 0 {
            return Err(invalid("download catalog requires a nonzero file limit"));
        }
        Ok(Self {
            entries: HashMap::new(),
            max_files,
            max_bytes,
            bytes: 0,
        })
    }

    /// Registers an application-authorized publication under its download ID.
    /// Hashes synchronously with a fixed-size buffer. Does not publish or delete.
    /// Existing IDs are rejected, not replaced.
    pub fn register(
        &mut self,
        owner: ClientIdentity,
        id: [u8; 16],
        original_name: &str,
        mut file: File,
    ) -> io::Result<DownloadInfo> {
        if self.entries.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "download ID exists",
            ));
        }
        if self.entries.len() >= self.max_files {
            return Err(io::Error::other("download catalog file limit exceeded"));
        }
        if original_name.is_empty()
            || original_name.len() > MAX_NAME
            || original_name.chars().any(char::is_control)
        {
            return Err(invalid("invalid original filename metadata"));
        }
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > u64::MAX / 8 {
            return Err(invalid("invalid downloadable file"));
        }
        let size = metadata.len();
        let reserved = self
            .bytes
            .checked_add(size)
            .filter(|total| *total <= self.max_bytes)
            .ok_or_else(|| io::Error::other("download catalog byte limit exceeded"))?;
        file.seek(SeekFrom::Start(0))?;
        let mut context = digest::Context::new(&digest::SHA256);
        let mut buffer = [0_u8; CHUNK_LEN];
        let mut measured = 0_u64;
        loop {
            let count = match file.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if count == 0 {
                break;
            }
            measured = measured
                .checked_add(count as u64)
                .filter(|value| *value <= size)
                .ok_or_else(|| invalid_data("file changed during registration"))?;
            context.update(&buffer[..count]);
        }
        if measured != size || file.metadata()?.len() != size {
            return Err(invalid_data("file changed during registration"));
        }
        let mut sha256 = [0_u8; 32];
        sha256.copy_from_slice(context.finish().as_ref());
        let info = DownloadInfo {
            size,
            sha256,
            original_name: original_name.to_owned(),
        };
        self.entries.insert(
            id,
            Entry {
                owner,
                file,
                info: info.clone(),
            },
        );
        self.bytes = reserved;
        Ok(info)
    }

    /// Fails fast when a file of `size` bytes would not fit.
    pub fn check_capacity(&self, size: u64) -> io::Result<()> {
        if self.entries.len() >= self.max_files {
            return Err(io::Error::other("download catalog file limit exceeded"));
        }
        self.bytes
            .checked_add(size)
            .filter(|total| *total <= self.max_bytes)
            .ok_or_else(|| io::Error::other("download catalog byte limit exceeded"))?;
        Ok(())
    }

    /// Registers a file whose size and SHA-256 were computed earlier
    /// (see `hash_file`), without reading it again. Clients still verify
    /// the SHA-256 on download, so a wrong record is detected, not served silently.
    pub fn register_hashed(
        &mut self,
        owner: ClientIdentity,
        id: [u8; 16],
        original_name: &str,
        file: File,
        size: u64,
        sha256: [u8; 32],
    ) -> io::Result<DownloadInfo> {
        if self.entries.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "download ID exists",
            ));
        }
        self.check_capacity(size)?;
        if original_name.is_empty()
            || original_name.len() > MAX_NAME
            || original_name.chars().any(char::is_control)
        {
            return Err(invalid("invalid original filename metadata"));
        }
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != size {
            return Err(invalid_data("file length differs from its recorded size"));
        }
        let reserved = self.bytes + size; // check_capacity guarantees no overflow
        let info = DownloadInfo {
            size,
            sha256,
            original_name: original_name.to_owned(),
        };
        self.entries.insert(
            id,
            Entry {
                owner,
                file,
                info: info.clone(),
            },
        );
        self.bytes = reserved;
        Ok(info)
    }

    /// Processes one decoded application request, outside encrypted I/O phases.
    /// Checks application authorization and registered ownership on every call.
    /// Errors should be sent to the peer as a generic bounded rejection.
    pub fn respond(
        &mut self,
        owner: &ClientIdentity,
        request: &[u8],
        authorize: impl FnOnce(&ClientIdentity) -> bool,
    ) -> io::Result<Vec<u8>> {
        if !authorize(owner) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "download denied",
            ));
        }
        let meta = request.starts_with(META);
        let chunk = request.starts_with(CHUNK);
        let chunk_len = request.len() == V1_REQUEST_LEN || request.len() == V2_REQUEST_LEN;
        if (!meta && !chunk) || (meta && request.len() != 22) || (chunk && !chunk_len) {
            return Err(invalid("invalid download request"));
        }
        let mut id = [0_u8; 16];
        id.copy_from_slice(&request[6..22]);
        let entry = self
            .entries
            .get_mut(&id)
            .filter(|entry| &entry.owner == owner)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "download not found"))?;
        if entry.file.metadata()?.len() != entry.info.size {
            return Err(invalid_data("registered file length changed"));
        }
        if meta {
            let name = entry.info.original_name.as_bytes();
            let mut response = Vec::with_capacity(43 + name.len());
            response.push(b'M');
            response.extend_from_slice(&entry.info.size.to_be_bytes());
            response.extend_from_slice(&entry.info.sha256);
            response.extend_from_slice(&(name.len() as u16).to_be_bytes());
            response.extend_from_slice(name);
            return Ok(response);
        }
        if request[22..54] != entry.info.sha256 {
            return Err(invalid_data("download version mismatch"));
        }
        let mut encoded_offset = [0_u8; 8];
        encoded_offset.copy_from_slice(&request[54..62]);
        let offset = u64::from_be_bytes(encoded_offset);
        if offset >= entry.info.size {
            return Err(invalid("download offset out of range"));
        }
        let limit = if request.len() == V2_REQUEST_LEN {
            let mut encoded = [0_u8; 4];
            encoded.copy_from_slice(&request[62..66]);
            let requested = u32::from_be_bytes(encoded) as usize;
            if requested == 0 {
                return Err(invalid("invalid download chunk length"));
            }
            requested.min(LARGE_CHUNK_LEN)
        } else {
            CHUNK_LEN
        };
        let length = (entry.info.size - offset).min(limit as u64) as usize;
        let mut response = vec![0_u8; 9 + length];
        response[0] = b'D';
        response[1..9].copy_from_slice(&encoded_offset);
        entry.file.seek(SeekFrom::Start(offset))?;
        entry.file.read_exact(&mut response[9..])?;
        Ok(response)
    }
}

/// Whether an application request selects the download protocol.
pub fn is_download_request(request: &[u8]) -> bool {
    request.starts_with(META) || request.starts_with(CHUNK)
}

fn metadata(
    connection: &mut ReadyClient,
    id: [u8; 16],
    budget: Duration,
) -> io::Result<DownloadInfo> {
    let mut request = META.to_vec();
    request.extend_from_slice(&id);
    let response = connection.request(&request, budget)?;
    if response.len() < 43 || response[0] != b'M' {
        return Err(invalid_data("download metadata rejected or malformed"));
    }
    let name_len = u16::from_be_bytes([response[41], response[42]]) as usize;
    if name_len == 0 || name_len > MAX_NAME || response.len() != 43 + name_len {
        return Err(invalid_data("invalid download filename metadata"));
    }
    let mut encoded_size = [0_u8; 8];
    encoded_size.copy_from_slice(&response[1..9]);
    let size = u64::from_be_bytes(encoded_size);
    if size > u64::MAX / 8 {
        return Err(invalid_data("download exceeds digest limit"));
    }
    let mut sha256 = [0_u8; 32];
    sha256.copy_from_slice(&response[9..41]);
    let original_name = std::str::from_utf8(&response[43..])
        .map_err(|_| invalid_data("download filename is not UTF-8"))?
        .to_owned();
    if original_name.chars().any(char::is_control) {
        return Err(invalid_data(
            "download filename contains control characters",
        ));
    }
    Ok(DownloadInfo {
        size,
        sha256,
        original_name,
    })
}

/// Downloads into an empty caller-provided file and verifies size and SHA-256.
///
/// The connector returns fresh authenticated keys, WITHOUT an upload routing
/// handshake. It is called initially and when rotation/capacity requires it.
/// The application chooses/provisions the destination and finalizes it only on
/// success. This helper never uses remote filename metadata as a local path.
///
/// Errors may leave partial output. No failed exchange is automatically retried.
/// This initial helper supports connection rotation during a running download,
/// not persisted checkpoints or cross-process resume.
pub fn download_to<C>(
    connect: C,
    id: [u8; 16],
    output: &mut File,
    max_size: u64,
    budget: Duration,
) -> io::Result<DownloadInfo>
where
    C: FnMut() -> io::Result<ReadyClient>,
{
    download_to_with_progress(connect, id, output, max_size, budget, |_, _| {})
}

/// Same as `download_to`, calling `progress(done, total)` after each chunk.
pub fn download_to_with_progress<C, P>(
    mut connect: C,
    id: [u8; 16],
    output: &mut File,
    max_size: u64,
    budget: Duration,
    mut progress: P,
) -> io::Result<DownloadInfo>
where
    C: FnMut() -> io::Result<ReadyClient>,
    P: FnMut(u64, u64),
{
    let required_lifetime = budget
        .checked_add(Duration::from_secs(5))
        .filter(|_| !budget.is_zero())
        .ok_or_else(|| invalid("invalid download budget"))?;
    if !output.metadata()?.is_file() || output.metadata()?.len() != 0 {
        return Err(invalid(
            "download destination must be an empty regular file",
        ));
    }
    output.seek(SeekFrom::Start(0))?;
    let mut connection = connect()?;
    ensure_capacity(&mut connection, required_lifetime)?;
    let info = metadata(&mut connection, id, budget)?;
    if info.size > max_size {
        return Err(invalid("download exceeds application size limit"));
    }

    progress(0, info.size);

    let mut exchanges = 1_u64;
    let mut offset = 0_u64;
    // Try large chunks first; fall back once if the peer is an older server.
    let mut chunk_len = LARGE_CHUNK_LEN;
    let mut context = digest::Context::new(&digest::SHA256);
    while offset < info.size {
        let usable =
            exchanges < ROTATE_AFTER && ensure_capacity(&mut connection, required_lifetime).is_ok();
        if !usable {
            connection.close();
            connection = connect()?;
            ensure_capacity(&mut connection, required_lifetime)?;
            if metadata(&mut connection, id, budget)? != info {
                return Err(invalid_data("download metadata changed after reconnect"));
            }
            exchanges = 1;
        }
        let mut request = CHUNK.to_vec();
        request.extend_from_slice(&id);
        request.extend_from_slice(&info.sha256);
        request.extend_from_slice(&offset.to_be_bytes());
        if chunk_len != CHUNK_LEN {
            request.extend_from_slice(&(chunk_len as u32).to_be_bytes());
        }
        let response = match connection.request(&request, budget) {
            Ok(response) => response,
            Err(error) if offset == 0 && chunk_len != CHUNK_LEN => {
                // An older server rejects the large-chunk request and
                // closes. Reconnect and use the original 32 KiB chunks.
                let _ = error;
                chunk_len = CHUNK_LEN;
                connection.close();
                connection = connect()?;
                ensure_capacity(&mut connection, required_lifetime)?;
                if metadata(&mut connection, id, budget)? != info {
                    return Err(invalid_data("download metadata changed after reconnect"));
                }
                exchanges = 1;
                continue;
            }
            Err(error) => return Err(error),
        };
        let expected = (info.size - offset).min(chunk_len as u64) as usize;
        if response.len() != 9 + expected
            || response[0] != b'D'
            || response[1..9] != offset.to_be_bytes()
        {
            return Err(invalid_data("download chunk rejected or malformed"));
        }
        output.write_all(&response[9..])?;
        context.update(&response[9..]);
        offset += expected as u64;
        exchanges += 1;
        progress(offset, info.size);
    }
    connection.close();
    if context.finish().as_ref() != info.sha256 || output.metadata()?.len() != info.size {
        return Err(invalid_data("download size or SHA-256 mismatch"));
    }
    output.sync_all()?;
    Ok(info)
}

/// Size and SHA-256 of a regular file, with a fixed-size buffer.
/// Call it outside any shared lock for large files.
pub fn hash_file(file: &mut File) -> io::Result<(u64, [u8; 32])> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > u64::MAX / 8 {
        return Err(invalid("invalid downloadable file"));
    }
    let size = metadata.len();
    file.seek(SeekFrom::Start(0))?;
    let mut context = digest::Context::new(&digest::SHA256);
    let mut buffer = [0_u8; CHUNK_LEN];
    let mut measured = 0_u64;
    loop {
        let count = match file.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            break;
        }
        measured = measured
            .checked_add(count as u64)
            .filter(|value| *value <= size)
            .ok_or_else(|| invalid_data("file changed during hashing"))?;
        context.update(&buffer[..count]);
    }
    if measured != size || file.metadata()?.len() != size {
        return Err(invalid_data("file changed during hashing"));
    }
    let mut sha256 = [0_u8; 32];
    sha256.copy_from_slice(context.finish().as_ref());
    Ok((size, sha256))
}

const SEGMENT_LEN: u64 = 8 * 1024 * 1024;
pub const MAX_PARALLEL_STREAMS: usize = 16;

/// Downloads with several connections at once, each fetching different
/// 8 MiB segments with positional writes, then verifies size and SHA-256.
///
/// `connect` must return fresh authenticated keys without an upload route,
/// like `download_to`. `progress(done, total)` may be called from several
/// threads. Errors may leave partial output; nothing is retried.
pub fn download_parallel<C, P>(
    connect: C,
    id: [u8; 16],
    output: &File,
    max_size: u64,
    budget: Duration,
    streams: usize,
    progress: P,
) -> io::Result<DownloadInfo>
where
    C: Fn() -> io::Result<ReadyClient> + Sync,
    P: Fn(u64, u64) + Sync,
{
    let required_lifetime = budget
        .checked_add(Duration::from_secs(5))
        .filter(|_| !budget.is_zero())
        .ok_or_else(|| invalid("invalid download budget"))?;
    let destination = output.metadata()?;
    if !destination.is_file() || destination.len() != 0 {
        return Err(invalid("download destination must be an empty regular file"));
    }

    let info = {
        let mut connection = connect()?;
        ensure_capacity(&mut connection, required_lifetime)?;
        let info = metadata(&mut connection, id, budget)?;
        connection.close();
        info
    };
    if info.size > max_size {
        return Err(invalid("download exceeds application size limit"));
    }
    output.set_len(info.size)?;
    progress(0, info.size);

    let segments = info.size.div_ceil(SEGMENT_LEN).max(1);
    let workers = streams.clamp(1, MAX_PARALLEL_STREAMS).min(segments as usize);
    let next = AtomicU64::new(0);
    let done = AtomicU64::new(0);
    let failed = AtomicBool::new(false);
    let first_error: Mutex<Option<io::Error>> = Mutex::new(None);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let result = download_worker(
                    &connect, id, &info, output, budget, required_lifetime,
                    &next, &done, &failed, &progress,
                );
                if let Err(error) = result {
                    failed.store(true, Ordering::SeqCst);
                    let mut slot = first_error.lock().unwrap_or_else(|p| p.into_inner());
                    if slot.is_none() {
                        *slot = Some(error);
                    }
                }
            });
        }
    });

    if let Some(error) = first_error.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(error);
    }
    verify_output(output, &info)?;
    output.sync_all()?;
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
fn download_worker<C, P>(
    connect: &C,
    id: [u8; 16],
    info: &DownloadInfo,
    output: &File,
    budget: Duration,
    required_lifetime: Duration,
    next: &AtomicU64,
    done: &AtomicU64,
    failed: &AtomicBool,
    progress: &P,
) -> io::Result<()>
where
    C: Fn() -> io::Result<ReadyClient>,
    P: Fn(u64, u64),
{
    let mut connection: Option<ReadyClient> = None;
    let mut exchanges = 0_u64;
    let mut chunk_len = LARGE_CHUNK_LEN;
    let mut large_proven = false;

    loop {
        if failed.load(Ordering::SeqCst) {
            break;
        }
        let start = next.fetch_add(1, Ordering::SeqCst).saturating_mul(SEGMENT_LEN);
        if start >= info.size {
            break;
        }
        let end = start.saturating_add(SEGMENT_LEN).min(info.size);
        let mut offset = start;

        while offset < end {
            if failed.load(Ordering::SeqCst) {
                break;
            }
            let usable = match connection.as_mut() {
                Some(c) => exchanges < ROTATE_AFTER && ensure_capacity(c, required_lifetime).is_ok(),
                None => false,
            };
            if !usable {
                if let Some(old) = connection.take() {
                    old.close();
                }
                let mut fresh = connect()?;
                ensure_capacity(&mut fresh, required_lifetime)?;
                if metadata(&mut fresh, id, budget)? != *info {
                    return Err(invalid_data("download metadata changed after reconnect"));
                }
                connection = Some(fresh);
                exchanges = 1;
            }
            let active = connection.as_mut().expect("connection established above");

            let mut request = CHUNK.to_vec();
            request.extend_from_slice(&id);
            request.extend_from_slice(&info.sha256);
            request.extend_from_slice(&offset.to_be_bytes());
            if chunk_len != CHUNK_LEN {
                request.extend_from_slice(&(chunk_len as u32).to_be_bytes());
            }
            let response = match active.request(&request, budget) {
                Ok(response) => response,
                Err(_) if !large_proven && chunk_len != CHUNK_LEN => {
                    // Older server: it rejected large chunks and closed.
                    chunk_len = CHUNK_LEN;
                    if let Some(old) = connection.take() {
                        old.close();
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            let expected = (info.size - offset).min(chunk_len as u64) as usize;
            if response.len() != 9 + expected
                || response[0] != b'D'
                || response[1..9] != offset.to_be_bytes()
            {
                return Err(invalid_data("download chunk rejected or malformed"));
            }
            large_proven = true;
            write_all_at(output, &response[9..], offset)?;
            offset += expected as u64;
            exchanges += 1;
            let total_done = done.fetch_add(expected as u64, Ordering::SeqCst) + expected as u64;
            progress(total_done, info.size);
        }
    }
    if let Some(c) = connection.take() {
        c.close();
    }
    Ok(())
}

fn verify_output(output: &File, info: &DownloadInfo) -> io::Result<()> {
    let mut reader = output;
    reader.seek(SeekFrom::Start(0))?;
    let mut context = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total = 0_u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            break;
        }
        total += count as u64;
        context.update(&buffer[..count]);
    }
    if total != info.size || context.finish().as_ref() != info.sha256 {
        return Err(invalid_data("download size or SHA-256 mismatch"));
    }
    Ok(())
}

#[cfg(unix)]
fn write_all_at(file: &File, buffer: &[u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buffer, offset)
}

#[cfg(windows)]
fn write_all_at(file: &File, mut buffer: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buffer.is_empty() {
        let written = file.seek_write(buffer, offset)?;
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "failed to write"));
        }
        buffer = &buffer[written..];
        offset += written as u64;
    }
    Ok(())
}

fn ensure_capacity(connection: &mut ReadyClient, lifetime: Duration) -> io::Result<()> {
    let capacity = connection.application_key_capacity()?;
    if capacity.send_plaintext_bytes < CAPACITY_BYTES
        || capacity.receive_plaintext_bytes < CAPACITY_BYTES
        || capacity.send_messages < 2
        || capacity.receive_messages < 2
        || capacity.remaining_lifetime <= lifetime
    {
        return Err(io::Error::other("insufficient download key capacity"));
    }
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        directory: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            loop {
                let number = NEXT.fetch_add(1, Ordering::Relaxed);
                let directory = std::env::temp_dir()
                    .join(format!("brn-download-test-{}-{number}", std::process::id()));
                match std::fs::create_dir(&directory) {
                    Ok(()) => return Self { directory },
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("test directory: {error}"),
                }
            }
        }
        fn file(&self, bytes: &[u8]) -> File {
            let path = self.directory.join("source");
            std::fs::write(&path, bytes).unwrap();
            File::open(path).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
    fn owner() -> ClientIdentity {
        ClientIdentity::new("test:alice").unwrap()
    }
    fn meta_request(id: [u8; 16]) -> Vec<u8> {
        let mut request = META.to_vec();
        request.extend_from_slice(&id);
        request
    }
    fn chunk_request(id: [u8; 16], hash: [u8; 32], offset: u64) -> Vec<u8> {
        let mut request = CHUNK.to_vec();
        request.extend_from_slice(&id);
        request.extend_from_slice(&hash);
        request.extend_from_slice(&offset.to_be_bytes());
        request
    }
    #[test]
    fn metadata_and_chunks_match_registered_file() {
        let fixture = Fixture::new();
        let mut catalog = DownloadCatalog::new(2, 1_000_000).unwrap();
        let bytes = vec![0x5a; CHUNK_LEN + 3];
        let id = [1; 16];
        let info = catalog
            .register(owner(), id, "james.mp4", fixture.file(&bytes))
            .unwrap();
        assert_eq!(info.size, bytes.len() as u64);
        assert_eq!(
            info.sha256.as_slice(),
            digest::digest(&digest::SHA256, &bytes).as_ref()
        );
        let response = catalog
            .respond(&owner(), &meta_request(id), |_| true)
            .unwrap();
        assert_eq!(&response[43..], b"james.mp4");
        let response = catalog
            .respond(&owner(), &chunk_request(id, info.sha256, 0), |_| true)
            .unwrap();
        assert_eq!(&response[9..], &bytes[..CHUNK_LEN]);
        let response = catalog
            .respond(
                &owner(),
                &chunk_request(id, info.sha256, CHUNK_LEN as u64),
                |_| true,
            )
            .unwrap();
        assert_eq!(&response[9..], &bytes[CHUNK_LEN..]);
    }
    #[test]
    fn authorization_and_ownership_are_required() {
        let fixture = Fixture::new();
        let mut catalog = DownloadCatalog::new(1, 100).unwrap();
        let id = [2; 16];
        catalog
            .register(owner(), id, "a", fixture.file(b"abc"))
            .unwrap();
        assert_eq!(
            catalog
                .respond(&owner(), &meta_request(id), |_| false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let other = ClientIdentity::new("test:bob").unwrap();
        assert_eq!(
            catalog
                .respond(&other, &meta_request(id), |_| true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }
    #[test]
    fn rejects_wrong_version_and_end_offset() {
        let fixture = Fixture::new();
        let mut catalog = DownloadCatalog::new(1, 100).unwrap();
        let id = [3; 16];
        let info = catalog
            .register(owner(), id, "a", fixture.file(b"abc"))
            .unwrap();
        assert!(
            catalog
                .respond(&owner(), &chunk_request(id, [0; 32], 0), |_| true)
                .is_err()
        );
        assert!(
            catalog
                .respond(&owner(), &chunk_request(id, info.sha256, 3), |_| true)
                .is_err()
        );
        assert!(catalog.respond(&owner(), b"BRND1M", |_| true).is_err());
    }
    #[test]
    fn supports_empty_files_and_enforces_registration_limits() {
        let fixture = Fixture::new();
        let mut catalog = DownloadCatalog::new(1, 0).unwrap();
        let id = [4; 16];
        let info = catalog
            .register(owner(), id, "empty", fixture.file(b""))
            .unwrap();
        assert_eq!(info.size, 0);
        assert_eq!(
            info.sha256.as_slice(),
            digest::digest(&digest::SHA256, b"").as_ref()
        );
        assert!(
            catalog
                .register(owner(), [5; 16], "another", fixture.file(b""))
                .is_err()
        );
        let mut catalog = DownloadCatalog::new(1, 2).unwrap();
        assert!(
            catalog
                .register(owner(), id, "too-big", fixture.file(b"abc"))
                .is_err()
        );
    }
}
