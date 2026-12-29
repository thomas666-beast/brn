use std::io;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use std::net::{SocketAddr, UdpSocket};

use quinn::congestion::BbrConfig;
use quinn::{Endpoint, EndpointConfig, IdleTimeout, MtuDiscoveryConfig, TransportConfig, VarInt};
use socket2::{Domain, Protocol, Socket, Type};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::{ALPN, Congestion, Limits};

/// Only the hybrid post-quantum group is offered, so a connection either uses
/// X25519MLKEM768 or does not happen.
fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Connection window before and after login.
const ANONYMOUS_WINDOW: u32 = 16 << 10;
pub const AUTHENTICATED_WINDOW: u32 = 8 << 20;

fn transport(limits: &Limits, incoming_streams: u32, window: u32) -> io::Result<TransportConfig> {
    let idle = IdleTimeout::try_from(limits.idle_timeout).map_err(io::Error::other)?;
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(idle))
        .max_concurrent_bidi_streams(VarInt::from_u32(incoming_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(None)
        .stream_receive_window(VarInt::from_u32(2 << 20))
        .receive_window(VarInt::from_u32(window));
    // Probe for larger packets (loopback and jumbo-frame networks). Paths that
    // cannot carry them stay at their normal size.
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.upper_bound(limits.max_datagram);
    transport.mtu_discovery_config(Some(discovery));
    if limits.congestion == Congestion::Bbr {
        transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    }
    Ok(transport)
}

pub fn server(
    certificates: Vec<Vec<u8>>,
    private_key: Vec<u8>,
    limits: &Limits,
) -> io::Result<quinn::ServerConfig> {
    let chain = certificates.into_iter().map(CertificateDer::from).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.send_tls13_tickets = 0;

    let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    // One stream and little data until the client has logged in
    config.transport_config(Arc::new(transport(limits, 1, ANONYMOUS_WINDOW)?));
    Ok(config)
}

/// Trusts only the given CA certificates.
pub fn client(trusted: Vec<Vec<u8>>, limits: &Limits) -> io::Result<quinn::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in trusted {
        roots.add(CertificateDer::from(certificate)).map_err(io::Error::other)?;
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();

    let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    // The server never opens streams towards the client
    let mut transport = transport(limits, 0, AUTHENTICATED_WINDOW)?;
    transport.keep_alive_interval(Some(limits.idle_timeout / 3));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// The operating system may grant less.
const SOCKET_BUFFER: usize = 4 << 20;

/// A server endpoint if `server` is given, otherwise a client one. Must be
/// called inside a tokio runtime.
pub fn endpoint(
    address: SocketAddr,
    server: Option<quinn::ServerConfig>,
    max_datagram: u16,
) -> io::Result<Endpoint> {
    let socket = Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
    // Refusal only costs speed, so it is not an error
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    socket.bind(&address.into())?;

    let mut config = EndpointConfig::default();
    config
        .max_udp_payload_size(max_datagram.max(1472))
        .map_err(io::Error::other)?;
    let socket: UdpSocket = socket.into();
    Endpoint::new(config, server, socket, Arc::new(quinn::TokioRuntime))
}
