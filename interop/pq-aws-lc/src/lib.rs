//! Interop checks for `minip2p-quic`'s pure-Rust `X25519MLKEM768`
//! (RFC 10024) against independent implementations: rustls's AWS-LC
//! provider (in memory and over QUIC) and quic-go (Go's `crypto/tls`).
//!
//! The package sits outside the minip2p workspace so `aws-lc-rs` never
//! reaches the workspace's `Cargo.lock`. Helpers here build the peers; the
//! checks live in `tests/`.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

use bytes::BytesMut;
use minip2p_identity::Keypair;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig, Event,
    ServerConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{DigitallySignedStruct, DistinguishedName, NamedGroup, SignatureScheme};

/// The libp2p ALPN.
pub const LIBP2P: &[u8] = b"libp2p";

/// rustls's AWS-LC provider offering only `X25519MLKEM768`.
pub fn aws_lc_hybrid_only() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// rustls's `ring` provider with the groups `minip2p-quic` uses under
/// `policy`, `X25519MLKEM768` among them.
#[expect(
    deprecated,
    reason = "rustls 0.23.48 deprecates ring's provider for lacking post-quantum groups; minip2p-quic supplies them"
)]
pub fn minip2p(policy: minip2p_quic::PqKexPolicy) -> CryptoProvider {
    CryptoProvider {
        kx_groups: minip2p_quic::tls_kx_groups(policy).expect("pq kx groups"),
        ..rustls::crypto::ring::default_provider()
    }
}

/// The names of `provider`'s key-exchange groups.
pub fn group_names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<NamedGroup> {
    groups.iter().map(|group| group.name()).collect()
}

/// A libp2p TLS certificate for `keypair` and its P-256 signing key.
pub fn libp2p_identity(
    keypair: &Keypair,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let (cert, key) = minip2p_tls::generate_certificate(keypair).expect("libp2p certificate");
    (
        vec![CertificateDer::from(cert)],
        PrivateKeyDer::try_from(key).expect("pkcs8 key"),
    )
}

/// `identity`, loaded for signing by `provider`.
pub fn certified(
    provider: &CryptoProvider,
    identity: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
) -> Arc<SingleCertAndKey> {
    let (chain, key) = identity;
    let key = provider
        .key_provider
        .load_private_key(key)
        .expect("signing key");
    Arc::new(SingleCertAndKey::from(CertifiedKey::new(chain, key)))
}

/// Accepts any peer certificate: these checks are about key exchange, and
/// `minip2p-quic` is the one verifying libp2p identities.
#[derive(Debug)]
pub struct AcceptAnything(pub Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnything {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for AcceptAnything {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A TLS 1.3 client on `provider`, presenting a fresh libp2p certificate.
pub fn client_config(provider: CryptoProvider, alpn: &[u8]) -> rustls::ClientConfig {
    let provider = Arc::new(provider);
    let identity = certified(&provider, libp2p_identity(&Keypair::generate_ed25519()));
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnything(provider)))
        .with_client_cert_resolver(identity);
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

/// A TLS 1.3 server on `provider`, presenting `keypair`'s libp2p certificate
/// and requiring a client certificate.
pub fn server_config(
    provider: CryptoProvider,
    keypair: &Keypair,
    alpn: &[u8],
) -> rustls::ServerConfig {
    let provider = Arc::new(provider);
    let identity = certified(&provider, libp2p_identity(keypair));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_client_cert_verifier(Arc::new(AcceptAnything(provider)))
        .with_cert_resolver(identity);
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

/// The client's view of an in-memory TLS handshake: the negotiated group
/// and 32 bytes of exporter output, with the server's alongside.
pub struct InMemory {
    pub client_group: Option<NamedGroup>,
    pub server_group: Option<NamedGroup>,
    pub client_export: [u8; 32],
    pub server_export: [u8; 32],
}

/// Runs a TLS handshake in memory.
pub fn handshake(
    client: rustls::ClientConfig,
    server: rustls::ServerConfig,
) -> Result<InMemory, rustls::Error> {
    let name = ServerName::try_from("l").expect("server name");
    let mut client = rustls::ClientConnection::new(Arc::new(client), name)?;
    let mut server = rustls::ServerConnection::new(Arc::new(server))?;
    for _ in 0..10 {
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            let label = b"minip2p pq interop";
            return Ok(InMemory {
                client_group: client.negotiated_key_exchange_group().map(|g| g.name()),
                server_group: server.negotiated_key_exchange_group().map(|g| g.name()),
                client_export: client.export_keying_material([0; 32], label, None)?,
                server_export: server.export_keying_material([0; 32], label, None)?,
            });
        }
    }
    Err(rustls::Error::General("handshake did not finish".into()))
}

fn transfer(
    from: &mut impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl rustls::SideData>>,
    to: &mut impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl rustls::SideData>>,
) -> Result<(), rustls::Error> {
    let io = |e: std::io::Error| rustls::Error::General(e.to_string());
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).map_err(io)?;
    }
    let mut read = buf.as_slice();
    while !read.is_empty() {
        to.read_tls(&mut read).map_err(io)?;
        to.process_new_packets()?;
    }
    Ok(())
}

/// A quinn-proto endpoint on one loopback socket, pumped by hand.
pub struct RawPeer {
    socket: UdpSocket,
    endpoint: Endpoint,
    conns: Vec<(ConnectionHandle, Connection)>,
    /// Whether any connection has reported `Connected`.
    pub connected: bool,
    /// Whether any connection was lost, and why.
    pub lost: Option<String>,
}

impl RawPeer {
    /// Binds a peer; with `server`, it accepts connections.
    pub fn bind(server: Option<rustls::ServerConfig>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind raw peer");
        socket.set_nonblocking(true).expect("nonblocking");
        let server = server.map(|tls| {
            Arc::new(ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(tls).expect("quic server tls"),
            )))
        });
        Self {
            socket,
            endpoint: Endpoint::new(Arc::new(EndpointConfig::default()), server, true, None),
            conns: Vec::new(),
            connected: false,
            lost: None,
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().expect("local addr")
    }

    /// Starts a connection to `server`.
    pub fn connect(&mut self, server: SocketAddr, tls: rustls::ClientConfig) {
        let config = ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).expect("quic client tls"),
        ));
        let conn = self
            .endpoint
            .connect(Instant::now(), config, server, "l")
            .expect("connect");
        self.conns.push(conn);
        self.pump();
    }

    /// Receives what is queued, then services every connection.
    pub fn pump(&mut self) {
        let now = Instant::now();
        let mut buf = vec![0u8; 65_535];
        let mut reply = Vec::new();
        while let Ok((len, from)) = self.socket.recv_from(&mut buf) {
            reply.clear();
            let data = BytesMut::from(buf.get(..len).expect("received length"));
            match self
                .endpoint
                .handle(now, from, None, None, data, &mut reply)
            {
                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                    if let Some((_, conn)) = self.conns.iter_mut().find(|(h, _)| *h == handle) {
                        conn.handle_event(event);
                    }
                }
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if let Ok(accepted) = self.endpoint.accept(incoming, now, &mut reply, None) {
                        self.conns.push(accepted);
                    }
                }
                Some(DatagramEvent::Response(transmit)) => {
                    send(&self.socket, &reply, &transmit);
                }
                None => {}
            }
        }
        for (handle, conn) in &mut self.conns {
            if conn.poll_timeout().is_some_and(|timeout| timeout <= now) {
                conn.handle_timeout(now);
            }
            while let Some(event) = conn.poll() {
                match event {
                    Event::Connected => self.connected = true,
                    Event::ConnectionLost { reason } => self.lost = Some(reason.to_string()),
                    _ => {}
                }
            }
            while let Some(event) = conn.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(*handle, event) {
                    conn.handle_event(event);
                }
            }
            loop {
                reply.clear();
                let Some(transmit) = conn.poll_transmit(now, 1, &mut reply) else {
                    break;
                };
                send(&self.socket, &reply, &transmit);
            }
        }
    }
}

fn send(socket: &UdpSocket, buf: &[u8], transmit: &quinn_proto::Transmit) {
    socket
        .send_to(
            buf.get(..transmit.size).expect("transmit fits its buffer"),
            transmit.destination,
        )
        .expect("raw send");
}
