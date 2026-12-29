use std::io;

use quinn::{RecvStream, SendStream};

pub const OK: u8 = 0;
pub const FAILED: u8 = 1;
pub const UNKNOWN_METHOD: u8 = 2;

pub fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

async fn read_array<const N: usize>(recv: &mut RecvStream) -> io::Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    recv.read_exact(&mut bytes).await.map_err(io::Error::other)?;
    Ok(bytes)
}

pub async fn read_method(recv: &mut RecvStream) -> io::Result<String> {
    let [length] = read_array::<1>(recv).await?;
    let mut name = vec![0_u8; usize::from(length)];
    recv.read_exact(&mut name).await.map_err(io::Error::other)?;
    String::from_utf8(name).map_err(|_| invalid_data("bad method name"))
}

/// A declared body length, refused before anything is reserved for it.
pub async fn read_length(recv: &mut RecvStream, limit: u64) -> io::Result<u64> {
    let length = u64::from_be_bytes(read_array(recv).await?);
    if length > limit {
        return Err(invalid_data("message too large"));
    }
    Ok(length)
}

/// Anything after the declared length is a protocol error.
pub async fn expect_end(recv: &mut RecvStream) -> io::Result<()> {
    recv.read_to_end(0).await.map(drop).map_err(io::Error::other)
}

pub async fn read_body(recv: &mut RecvStream, length: u64) -> io::Result<Vec<u8>> {
    let length = usize::try_from(length).map_err(|_| invalid_data("message too large"))?;
    let mut body = vec![0_u8; length];
    recv.read_exact(&mut body).await.map_err(io::Error::other)?;
    expect_end(recv).await?;
    Ok(body)
}

pub async fn read_status(recv: &mut RecvStream) -> io::Result<u8> {
    let [status] = read_array::<1>(recv).await?;
    Ok(status)
}

pub async fn read_response(recv: &mut RecvStream, limit: usize) -> io::Result<(u8, Vec<u8>)> {
    let status = read_status(recv).await?;
    let length = read_length(recv, limit as u64).await?;
    Ok((status, read_body(recv, length).await?))
}

/// `head ++ u64 length`, the start of every message.
pub async fn write_head(send: &mut SendStream, head: &[u8], length: u64) -> io::Result<()> {
    let mut start = head.to_vec();
    start.extend_from_slice(&length.to_be_bytes());
    send.write_all(&start).await.map_err(io::Error::other)
}

/// Writes a whole message and ends the stream.
pub async fn write_message(send: &mut SendStream, head: &[u8], body: &[u8]) -> io::Result<()> {
    write_head(send, head, body.len() as u64).await?;
    send.write_all(body).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)
}
