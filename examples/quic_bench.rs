//! Loopback throughput of `brn::quic` for several transport settings.
//!
//! cargo run --release --features quic --example quic_bench

use std::io;
use std::sync::Arc;
use std::time::Instant;

use brn::quic::{Client, Congestion, Download, Limits, Server};
use brn::{AuthenticationError, Authenticator, ClientIdentity};
use tokio::io::AsyncReadExt;

const TOTAL: u64 = 256 << 20;
const MESSAGE: usize = 790 * 1024;
const PARALLEL: usize = 4;

struct Token;

impl Authenticator for Token {
    fn authenticate(&self, credentials: &[u8]) -> Result<ClientIdentity, AuthenticationError> {
        if credentials != b"bench" {
            return Err(AuthenticationError::Rejected);
        }
        ClientIdentity::new("bench").map_err(|_| AuthenticationError::Rejected)
    }
}

fn speed(started: Instant, bytes: u64) -> f64 {
    bytes as f64 / (1 << 20) as f64 / started.elapsed().as_secs_f64()
}

/// Request/response traffic shaped like YOROI's block transfers.
async fn messages(client: &Client, method: &'static str, send: usize) -> io::Result<f64> {
    let rounds = TOTAL as usize / MESSAGE / PARALLEL;
    let body = Arc::new(vec![7_u8; send]);
    let started = Instant::now();
    for _ in 0..rounds {
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..PARALLEL {
            let (client, body) = (client.clone(), Arc::clone(&body));
            calls.spawn(async move { client.call(method, &body).await });
        }
        while let Some(reply) = calls.join_next().await {
            reply.map_err(io::Error::other)??;
        }
    }
    Ok(speed(started, (rounds * PARALLEL * MESSAGE) as u64))
}

async fn measure(limits: Limits) -> io::Result<()> {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .map_err(io::Error::other)?;
    let certificate = made.cert.der().to_vec();
    let address = "127.0.0.1:0".parse().map_err(io::Error::other)?;
    let mut server = Server::bind(
        address,
        vec![certificate.clone()],
        made.key_pair.serialize_der(),
        Token,
        limits.clone(),
    )?;
    server.register("put", |_, _| Ok(Vec::new()))?;
    server.register("get", |_, _| Ok(vec![7_u8; MESSAGE]))?;
    server.register_upload("up", |_, _, body| {
        io::copy(body, &mut io::sink())?;
        Ok(Vec::new())
    })?;
    server.register_download("down", |_, _| {
        Ok(Download { length: TOTAL, reader: Box::new(io::Read::take(io::repeat(7), TOTAL)) })
    })?;
    let address = server.local_addr()?;
    let stop = server.shutdown_handle();
    let running = tokio::spawn(server.run());

    let client =
        Client::connect(address, "localhost", vec![certificate], b"bench", limits.clone()).await?;

    let started = Instant::now();
    let mut source = tokio::io::repeat(7).take(TOTAL);
    client.upload("up", TOTAL, &mut source).await?;
    let up = speed(started, TOTAL);

    let started = Instant::now();
    client.download("down", b"", &mut tokio::io::sink()).await?;
    let down = speed(started, TOTAL);

    let put = messages(&client, "put", MESSAGE).await?;
    let get = messages(&client, "get", 0).await?;

    println!(
        "{:>8}  {:<6?} {up:>9.0} {down:>9.0} {put:>9.0} {get:>9.0}",
        limits.max_datagram, limits.congestion
    );
    client.close().await;
    stop.shutdown();
    running.await.map_err(io::Error::other)
}

#[tokio::main]
async fn main() -> io::Result<()> {
    println!("MiB/s      stream up and down, then {PARALLEL} parallel messages");
    println!("datagram  cc        upload  download  msg-put   msg-get");
    for max_datagram in [1452, 4000, 8000] {
        for congestion in [Congestion::Cubic, Congestion::Bbr] {
            let limits = Limits { max_datagram, congestion, ..Limits::default() };
            if let Err(error) = measure(limits).await {
                println!("{max_datagram:>8}  {congestion:<6?} failed: {error}");
            }
        }
    }
    Ok(())
}
