use std::io::{self, Read};
use std::net::SocketAddr;

use brn::quic::{
    AuthenticationError, Authenticator, BlockingClient, Client, ClientIdentity, Download, Limits,
    Server,
};

struct Token;

impl Authenticator for Token {
    fn authenticate(&self, credentials: &[u8]) -> Result<ClientIdentity, AuthenticationError> {
        if credentials != b"secret" {
            return Err(AuthenticationError::Rejected);
        }
        ClientIdentity::new("alice").map_err(|_| AuthenticationError::Rejected)
    }
}

fn certificate() -> (Vec<u8>, Vec<u8>) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    (made.cert.der().to_vec(), made.key_pair.serialize_der())
}

/// A running echo server and the certificate to trust.
fn start(limits: Limits) -> (SocketAddr, Vec<u8>) {
    let (cert, key) = certificate();
    let address = "127.0.0.1:0".parse().unwrap();
    let mut server = Server::bind(address, vec![cert.clone()], key, Token, limits).unwrap();
    server.register("echo", |_, body| Ok(body)).unwrap();
    server
        .register("who", |identity, _| Ok(identity.as_str().as_bytes().to_vec()))
        .unwrap();
    server.register("fail", |_, _| Err(io::Error::other("private detail"))).unwrap();
    server
        .register_upload("sum", |_, length, body| {
            let mut data = Vec::new();
            body.read_to_end(&mut data)?;
            assert_eq!(data.len() as u64, length);
            let sum: u64 = data.iter().map(|b| u64::from(*b)).sum();
            Ok(sum.to_be_bytes().to_vec())
        })
        .unwrap();
    server
        .register_download("zeros", |_, body| {
            let length = u64::from_be_bytes(body.try_into().map_err(|_| io::ErrorKind::InvalidInput)?);
            Ok(Download { length, reader: Box::new(io::repeat(0).take(length)) })
        })
        .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(server.run());
    (address, cert)
}

async fn connect(address: SocketAddr, cert: &[u8], credentials: &[u8]) -> io::Result<Client> {
    let trusted = vec![cert.to_vec()];
    Client::connect(address, "localhost", trusted, credentials, Limits::default()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_share_one_connection() {
    let (address, cert) = start(Limits::default());
    let client = connect(address, &cert, b"secret").await.unwrap();
    assert_eq!(client.call("who", b"").await.unwrap(), b"alice");

    let mut calls = tokio::task::JoinSet::new();
    for i in 0..500_u32 {
        let client = client.clone();
        calls.spawn(async move {
            let body = i.to_be_bytes().repeat(1000);
            assert_eq!(client.call("echo", &body).await.unwrap(), body);
        });
    }
    while let Some(result) = calls.join_next().await {
        result.unwrap();
    }
    client.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failures_stay_local_to_one_request() {
    let (address, cert) = start(Limits { max_message: 100, ..Limits::default() });
    let client = connect(address, &cert, b"secret").await.unwrap();
    let error = client.call("fail", b"").await.unwrap_err();
    assert!(!error.to_string().contains("private"));
    let error = client.call("nothing", b"").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    // Over the server's limit, though within the client's
    assert!(client.call("echo", &[0; 101]).await.is_err());
    assert_eq!(client.call("echo", b"still works").await.unwrap(), b"still works");
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_refused() {
    let (address, cert) = start(Limits::default());
    assert!(connect(address, &cert, b"wrong").await.is_err());
    let (other, _) = certificate();
    assert!(connect(address, &other, b"secret").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_identity_cannot_take_every_slot() {
    let (address, cert) = start(Limits { per_identity: 1, ..Limits::default() });
    let first = connect(address, &cert, b"secret").await.unwrap();
    first.call("echo", b"a").await.unwrap();
    // It authenticates, and is then closed for being over the limit
    if let Ok(second) = connect(address, &cert, b"secret").await {
        assert!(second.call("echo", b"b").await.is_err());
    }
    assert!(first.call("echo", b"c").await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn large_bodies_stream_both_ways() {
    // Far larger than the unary limit and the memory budget per message
    let limits = Limits { max_message: 100, memory_budget: 1 << 20, ..Limits::default() };
    let (address, cert) = start(limits);
    let client = connect(address, &cert, b"secret").await.unwrap();

    let data = vec![1_u8; 5 << 20];
    let reply = client.upload("sum", data.len() as u64, &mut data.as_slice()).await.unwrap();
    assert_eq!(reply, (5_u64 << 20).to_be_bytes());

    let mut out = Vec::new();
    let length = 3_u64 << 20;
    assert_eq!(client.download("zeros", &length.to_be_bytes(), &mut out).await.unwrap(), length);
    assert_eq!(out.len() as u64, length);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_short_source_fails_and_the_connection_survives() {
    let (address, cert) = start(Limits::default());
    let client = connect(address, &cert, b"secret").await.unwrap();
    assert!(client.upload("sum", 10, &mut [1_u8; 3].as_slice()).await.is_err());
    assert_eq!(client.call("echo", b"ok").await.unwrap(), b"ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_client() {
    let (address, cert) = start(Limits::default());
    tokio::task::spawn_blocking(move || {
        let client = BlockingClient::connect(
            address,
            "localhost",
            vec![cert],
            b"secret",
            Limits::default(),
        )
        .unwrap();
        assert_eq!(client.call("echo", b"hi").unwrap(), b"hi");
        let reply = client.upload("sum", 4, &[2_u8; 4][..]).unwrap();
        assert_eq!(reply, 8_u64.to_be_bytes());
        client.close();
    })
    .await
    .unwrap();
}
