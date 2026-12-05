//! libp2p TLS on rustls (ring), as the QUIC engine's crypto.
//!
//! Peers are authenticated inside the handshake. The verifiers here require
//! exactly one certificate, verify it as a libp2p certificate at the host's
//! wall-clock time, check the TLS 1.3 CertificateVerify signature against the
//! certificate's own key, and, on a dial, require the `PeerId` the caller
//! named. Any rejection aborts the handshake with a TLS alert, so neither end
//! reports the connection as established.
//!
//! A socket that also serves WebTransport offers ALPN `libp2p` and `h3`,
//! picks its certificate by ALPN, and makes the client certificate optional;
//! the connection then requires one for `libp2p` once ALPN is known.
//!
//! The provider's key-exchange groups follow the node's [`PqKexPolicy`]: with
//! the `pq` feature, `Prefer` offers `X25519MLKEM768` first and keeps the
//! classical groups, `Require` offers it alone, and `Classical` (or a build
//! without `pq`) keeps `ring`'s default groups. TLS 1.3 resumption is off on
//! both sides (no session storage, no tickets, no client resumption), so every
//! handshake runs a fresh key exchange under the configured groups.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{QuicBindError, QuicTlsStage};
use minip2p_core::{PeerId, PqAuthPolicy, PqKexPolicy, PqPolicyError, validate_pq_policy};
use minip2p_identity::Keypair;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, SignatureScheme,
};

/// The ALPN protocol id libp2p uses for QUIC.
pub(crate) const ALPN: &[u8] = b"libp2p";
/// The ALPN protocol id of HTTP/3, which WebTransport runs on.
pub(crate) const H3_ALPN: &[u8] = b"h3";

/// The TLS key-exchange groups a [`QuicTransport`](crate::QuicTransport)
/// offers and accepts under `policy`, in preference order.
///
/// With the `pq` feature: [`PqKexPolicy::Prefer`] is `X25519MLKEM768`
/// (RFC 10024, pure-Rust ML-KEM-768 with `ring`'s X25519), X25519, P-256,
/// P-384; [`PqKexPolicy::Require`] is `X25519MLKEM768` alone; and
/// [`PqKexPolicy::Classical`] is `ring`'s default groups. Without `pq`,
/// [`PqKexPolicy::Prefer`] and [`PqKexPolicy::Classical`] yield `ring`'s
/// defaults, while [`PqKexPolicy::Require`] fails with
/// [`PqPolicyError::NotCompiledIn`]. Useful for building a rustls config that
/// matches the transport, such as a test client.
#[cfg(feature = "pq")]
pub fn kx_groups(policy: PqKexPolicy) -> Result<Vec<&'static dyn SupportedKxGroup>, PqPolicyError> {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
    validate_pq_policy(policy, PqAuthPolicy::Prefer, false, true)?;
    Ok(match policy {
        PqKexPolicy::Prefer => vec![&crate::pq_kx::X25519_MLKEM768, X25519, SECP256R1, SECP384R1],
        PqKexPolicy::Require => vec![&crate::pq_kx::X25519_MLKEM768],
        PqKexPolicy::Classical => rustls::crypto::ring::default_provider().kx_groups,
    })
}

/// The TLS key-exchange groups a [`QuicTransport`](crate::QuicTransport)
/// offers and accepts under `policy`, in preference order.
///
/// This build lacks the `pq` feature, so [`PqKexPolicy::Prefer`] and
/// [`PqKexPolicy::Classical`] yield `ring`'s default groups, while
/// [`PqKexPolicy::Require`] fails with [`PqPolicyError::NotCompiledIn`].
#[cfg(not(feature = "pq"))]
pub fn kx_groups(policy: PqKexPolicy) -> Result<Vec<&'static dyn SupportedKxGroup>, PqPolicyError> {
    validate_pq_policy(policy, PqAuthPolicy::Prefer, false, false)?;
    Ok(rustls::crypto::ring::default_provider().kx_groups)
}

/// The `ring` provider with the key-exchange groups `policy` allows.
pub(crate) fn crypto_provider(policy: PqKexPolicy) -> Result<CryptoProvider, PqPolicyError> {
    Ok(CryptoProvider {
        kx_groups: kx_groups(policy)?,
        ..rustls::crypto::ring::default_provider()
    })
}

/// Wall-clock time since the Unix epoch, or zero if the clock reads earlier.
pub(crate) fn system_time() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// The host's wall-clock time, as rustls sees it when checking certificates.
///
/// The transport stores each poll's `Now::unix_seconds` here; while the host
/// has supplied none, the system clock answers instead.
#[derive(Debug)]
pub(crate) struct HostTime(AtomicU64);

/// Stored while the host has supplied no sample. Zero can't be the marker:
/// the Unix epoch is a valid (if unlikely) sample.
const NO_SAMPLE: u64 = u64::MAX;

impl Default for HostTime {
    fn default() -> Self {
        Self(AtomicU64::new(NO_SAMPLE))
    }
}

impl HostTime {
    /// Records the host's latest sample; `None` falls back to the system clock.
    pub(crate) fn set(&self, unix_seconds: Option<u64>) {
        self.0.store(unix_seconds.unwrap_or(NO_SAMPLE), Relaxed);
    }

    /// The current wall-clock time on the host's timeline.
    pub(crate) fn now(&self) -> Duration {
        match self.0.load(Relaxed) {
            NO_SAMPLE => system_time(),
            seconds => Duration::from_secs(seconds),
        }
    }
}

impl TimeProvider for HostTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(self.now()))
    }
}

/// Why a peer's certificate was rejected; carried in the rustls error.
#[derive(Debug)]
struct Rejection(String);

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Rejection {}

fn reject(message: String) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(Rejection(
        message,
    )))))
}

/// Verifies a peer's libp2p certificate, for either side of the handshake.
#[derive(Debug)]
struct Libp2pVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    /// The peer a dial named; the listener side expects anyone.
    expected: Option<PeerId>,
    /// Whether a listener requires a client certificate. Sockets serving
    /// WebTransport do not (browsers present none), and the libp2p
    /// requirement is enforced once ALPN is known instead.
    client_auth_mandatory: bool,
}

impl Libp2pVerifier {
    fn verify_certificate(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        if !intermediates.is_empty() {
            return Err(reject(format!(
                "peer presented {} certificates; libp2p TLS requires exactly one",
                intermediates.len() + 1
            )));
        }
        let verified =
            minip2p_tls::verify_libp2p_certificate(end_entity, Duration::from_secs(now.as_secs()))
                .map_err(|e| reject(format!("peer TLS certificate verification failed: {e}")))?;
        match &self.expected {
            Some(expected) if *expected != verified => Err(reject(format!(
                "peer id mismatch: dialed {expected} but the certificate proves {verified}"
            ))),
            _ => Ok(()),
        }
    }

    /// Checks CertificateVerify against the certificate's own key, so webpki
    /// never parses libp2p's critical extension.
    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let spki = minip2p_tls::certificate_spki(cert)
            .map_err(|e| reject(format!("peer TLS certificate verification failed: {e}")))?;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.algorithms,
        )
    }
}

impl ServerCertVerifier for Libp2pVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verify_certificate(end_entity, intermediates, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for Libp2pVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        self.client_auth_mandatory
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verify_certificate(end_entity, intermediates, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The current WebTransport certificate, swapped in place on rotation.
pub(crate) type WebTransportCertificate = Arc<RwLock<Arc<CertifiedKey>>>;

/// Picks a WebTransport-serving socket's certificate by ALPN: on a socket
/// that also serves `quic-v1`, a client offering `libp2p` negotiates it (the
/// server's preference) and gets the libp2p certificate; any other client,
/// and every client of an `h3`-only socket, gets the WebTransport
/// certificate.
#[derive(Debug)]
struct AlpnResolver {
    /// Set when the socket also serves `quic-v1`.
    libp2p: Option<Arc<CertifiedKey>>,
    webtransport: WebTransportCertificate,
}

impl ResolvesServerCert for AlpnResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offers_libp2p = client_hello
            .alpn()
            .is_some_and(|mut offered| offered.any(|protocol| protocol == ALPN));
        if let Some(libp2p) = self.libp2p.as_ref().filter(|_| offers_libp2p) {
            return Some(Arc::clone(libp2p));
        }
        let current = match self.webtransport.read() {
            Ok(current) => Arc::clone(&current),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        };
        Some(current)
    }
}

/// A node's TLS identity: its libp2p certificate and key, the crypto
/// provider, and the host clock its verifiers read. Shared by every config it
/// builds, so a per-dial client config costs a few `Arc` clones.
#[derive(Clone)]
pub(crate) struct TlsIdentity {
    provider: Arc<CryptoProvider>,
    key: Arc<CertifiedKey>,
    time: Arc<HostTime>,
}

impl TlsIdentity {
    /// Generates a libp2p certificate for `keypair`; `time` is the clock the
    /// verifiers check certificate validity against, and `pq_kex` picks the
    /// key-exchange groups every config built from it offers.
    pub(crate) fn new(
        keypair: &Keypair,
        time: Arc<HostTime>,
        pq_kex: PqKexPolicy,
    ) -> Result<Self, QuicBindError> {
        let provider = Arc::new(crypto_provider(pq_kex).map_err(QuicBindError::PqPolicy)?);
        let (cert, key) =
            minip2p_tls::generate_certificate(keypair).map_err(QuicBindError::Certificate)?;
        let key = PrivateKeyDer::try_from(key)
            .map_err(|error| QuicBindError::tls(QuicTlsStage::LoadKey, error))?;
        let key = CertifiedKey::from_der(vec![CertificateDer::from(cert)], key, &provider)
            .map_err(|error| QuicBindError::tls(QuicTlsStage::LoadCertificate, error))?;
        Ok(Self {
            provider,
            key: Arc::new(key),
            time,
        })
    }

    fn verifier(
        &self,
        expected: Option<PeerId>,
        client_auth_mandatory: bool,
    ) -> Arc<Libp2pVerifier> {
        Arc::new(Libp2pVerifier {
            algorithms: self.provider.signature_verification_algorithms,
            expected,
            client_auth_mandatory,
        })
    }

    /// The WebTransport certificate for `period`, derived from `keypair`,
    /// loaded for serving; swap it into a [`WebTransportCertificate`] to
    /// rotate.
    pub(crate) fn webtransport_key(
        &self,
        keypair: &Keypair,
        period: u64,
    ) -> Result<Arc<CertifiedKey>, QuicBindError> {
        let (cert, key) = minip2p_tls::webtransport::webtransport_certificate(keypair, period)
            .map_err(QuicBindError::Certificate)?;
        let load_key = |error: String| QuicBindError::tls(QuicTlsStage::LoadKey, error);
        let key = PrivateKeyDer::try_from(key).map_err(|error| load_key(error.to_string()))?;
        let key = CertifiedKey::from_der(vec![CertificateDer::from(cert)], key, &self.provider)
            .map_err(|error| load_key(error.to_string()))?;
        Ok(Arc::new(key))
    }

    /// An operator's CA-signed chain and key, loaded for serving; refused if
    /// the key does not match the leaf.
    pub(crate) fn provided_key(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Arc<CertifiedKey>, String> {
        CertifiedKey::from_der(chain, key, &self.provider)
            .map(Arc::new)
            .map_err(|error| match error {
                rustls::Error::InconsistentKeys(_) => {
                    "the private key does not match the leaf certificate".into()
                }
                other => format!("loading the chain and key: {other}"),
            })
    }

    /// The host's wall clock, as the verifiers read it.
    pub(crate) fn now(&self) -> Duration {
        self.time.now()
    }

    /// The config of a libp2p-only listening socket: TLS 1.3, ALPN
    /// `libp2p`, a mandatory client certificate, and no session resumption
    /// (a resumed session would skip the peer's certificate).
    pub(crate) fn server_config(&self) -> Result<rustls::ServerConfig, rustls::Error> {
        self.build_server_config(
            true,
            Arc::new(SingleCertAndKey::from(Arc::clone(&self.key))),
            vec![ALPN.to_vec()],
        )
    }

    /// The config of a socket that serves WebTransport: ALPN `h3`, after
    /// `libp2p` when the socket also serves `quic-v1` (the server's order
    /// wins), the certificate chosen by ALPN, and an optional client
    /// certificate. A presented one is still fully verified; `on_connected`
    /// requires one for `libp2p`.
    pub(crate) fn webtransport_server_config(
        &self,
        webtransport: WebTransportCertificate,
        libp2p: bool,
    ) -> Result<rustls::ServerConfig, rustls::Error> {
        let resolver = AlpnResolver {
            libp2p: libp2p.then(|| Arc::clone(&self.key)),
            webtransport,
        };
        let alpns = if libp2p {
            vec![ALPN.to_vec(), H3_ALPN.to_vec()]
        } else {
            vec![H3_ALPN.to_vec()]
        };
        self.build_server_config(false, Arc::new(resolver), alpns)
    }

    fn build_server_config(
        &self,
        client_auth_mandatory: bool,
        resolver: Arc<dyn ResolvesServerCert>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<rustls::ServerConfig, rustls::Error> {
        let mut config = rustls::ServerConfig::builder_with_details(
            Arc::clone(&self.provider),
            Arc::clone(&self.time) as Arc<dyn TimeProvider>,
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(self.verifier(None, client_auth_mandatory))
        .with_cert_resolver(resolver);
        config.alpn_protocols = alpn_protocols;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(config)
    }

    /// A dialer's config, rejecting any listener that does not prove
    /// `expected`.
    pub(crate) fn client_config(
        &self,
        expected: Option<PeerId>,
    ) -> Result<rustls::ClientConfig, rustls::Error> {
        let mut config = rustls::ClientConfig::builder_with_details(
            Arc::clone(&self.provider),
            Arc::clone(&self.time) as Arc<dyn TimeProvider>,
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(self.verifier(expected, true))
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::clone(&self.key))));
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

/// The `PeerId` a completed handshake's peer certificate proves.
///
/// The handshake only completed because [`Libp2pVerifier`] accepted exactly
/// this certificate, so the peer id is read from it rather than verified a
/// second time (a full verification costs a few hundred microseconds).
pub(crate) fn peer_id_from_identity(identity: Option<Box<dyn std::any::Any>>) -> Option<PeerId> {
    let certs = identity?.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let [leaf] = certs.as_slice() else {
        return None;
    };
    minip2p_tls::certificate_peer_id(leaf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use minip2p_identity::Ed25519Keypair;
    use rustls::{ClientConnection, ServerConnection};

    #[test]
    fn host_time_distinguishes_the_epoch_from_no_sample() {
        let time = HostTime::default();
        assert!(
            time.now() > Duration::from_secs(1),
            "no sample: system clock"
        );
        time.set(Some(0));
        assert_eq!(time.now(), Duration::ZERO, "the epoch is a real sample");
        time.set(None);
        assert!(time.now() > Duration::from_secs(1));
    }

    /// A certificate and key that are not a valid libp2p identity pair.
    fn certified(cert: Vec<u8>, key: Vec<u8>) -> Arc<CertifiedKey> {
        let provider = rustls::crypto::ring::default_provider();
        let key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::try_from(key).expect("pkcs8"))
            .expect("signing key");
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(cert)], key))
    }

    fn identity(time: &Arc<HostTime>) -> (TlsIdentity, PeerId) {
        let keypair = Keypair::generate_ed25519();
        let identity =
            TlsIdentity::new(&keypair, Arc::clone(time), PqKexPolicy::default()).expect("identity");
        (identity, keypair.peer_id())
    }

    /// Runs a TLS handshake in memory; the first error either side hits.
    fn handshake(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> Result<(), rustls::Error> {
        connect(Arc::new(client), Arc::new(server)).map(|_| ())
    }

    /// Runs a TLS handshake in memory and returns both finished ends.
    fn connect(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let name = ServerName::try_from("l").map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut client = ClientConnection::new(client, name)?;
        let mut server = ServerConnection::new(server)?;
        for _ in 0..10 {
            transfer(&mut *client, &mut *server)?;
            transfer(&mut *server, &mut *client)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok((client, server));
            }
        }
        Err(rustls::Error::General("handshake did not finish".into()))
    }

    /// Moves everything `from` wants to write into `to`.
    fn transfer(
        from: &mut rustls::ConnectionCommon<impl rustls::SideData>,
        to: &mut rustls::ConnectionCommon<impl rustls::SideData>,
    ) -> Result<(), rustls::Error> {
        let io = |e: std::io::Error| rustls::Error::General(e.to_string());
        let mut buf = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buf).map_err(io)?;
        }
        let mut read = &buf[..];
        while !read.is_empty() {
            to.read_tls(&mut read).map_err(io)?;
            to.process_new_packets()?;
        }
        Ok(())
    }

    fn rejection(result: Result<(), rustls::Error>) -> String {
        match result {
            Err(rustls::Error::InvalidCertificate(error)) => error.to_string(),
            other => panic!("expected a certificate rejection, got {other:?}"),
        }
    }

    #[test]
    fn mutual_libp2p_identities_complete_the_handshake() {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity(&time);
        let (listener, listener_id) = identity(&time);
        handshake(
            dialer.client_config(Some(listener_id)).expect("client"),
            listener.server_config().expect("server"),
        )
        .expect("handshake");
    }

    #[test]
    fn a_listener_requires_a_client_certificate() {
        let time = Arc::new(HostTime::default());
        let (listener, _) = identity(&time);
        let anonymous = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(listener.verifier(None, true))
        .with_no_client_auth();
        let result = handshake(anonymous, listener.server_config().expect("server"));
        assert!(
            matches!(result, Err(rustls::Error::NoCertificatesPresented)),
            "{result:?}"
        );
    }

    #[test]
    fn a_certificate_chain_is_rejected() {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity(&time);
        let (listener, _) = identity(&time);
        let (extra, _) =
            minip2p_tls::generate_certificate(&Keypair::generate_ed25519()).expect("extra");
        let mut chain = (*listener.key).clone();
        chain.cert.push(CertificateDer::from(extra));
        let mut server = listener.server_config().expect("server");
        server.cert_resolver = Arc::new(SingleCertAndKey::from(chain));

        let message = rejection(handshake(
            dialer.client_config(None).expect("client"),
            server,
        ));
        assert!(message.contains("presented 2 certificates"), "{message}");
    }

    /// The libp2p TLS spec's invalid test vector: a well-formed, self-signed
    /// certificate whose extension's host signature does not cover its key.
    const MISMATCHED_EXTENSION_CERT_HEX: &str = "308201f73082019da0030201020204499602d2300a06082a8648ce3d040302302031123010060355040a13096c69627032702e696f310a300806035504051301313020170d3735303130313133303030305a180f34303936303130313133303030305a302031123010060355040a13096c69627032702e696f310a300806035504051301313059301306072a8648ce3d020106082a8648ce3d030107034200040c901d423c831ca85e27c73c263ba132721bb9d7a84c4f0380b2a6756fd601331c8870234dec878504c174144fa4b14b66a651691606d8173e55bd37e381569ea381c23081bf3081bc060a2b0601040183a25a01010481ad3081aa045f0803125b3059301306072a8648ce3d020106082a8648ce3d03010703420004bf30511f909414ebdd3242178fd290f093a551cf75c973155de0bb5a96fedf6cb5d52da7563e794b512f66e60c7f55ba8a3acf3dd72a801980d205e8a1ad29f204473045022100bb6e03577b7cc7a3cd1558df0da2b117dfdcc0399bc2504ebe7de6f65cade72802206de96e2a5be9b6202adba24ee0362e490641ac45c240db71fe955f2c5cf8df6e300a06082a8648ce3d0403020348003045022100e847f267f43717358f850355bdcabbefb2cfbf8a3c043b203a14788a092fe8db022027c1d04a2d41fd6b57a7e8b3989e470325de4406e52e084e34a3fd56eef0d0df";

    #[test]
    fn an_extension_that_does_not_sign_the_certificate_key_is_rejected() {
        let hex = MISMATCHED_EXTENSION_CERT_HEX.as_bytes();
        let cert: Vec<u8> = hex
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex")
            })
            .collect();
        let verifier = Libp2pVerifier {
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
            expected: None,
            client_auth_mandatory: true,
        };
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));
        let error = verifier
            .verify_client_cert(&CertificateDer::from(cert), &[], now)
            .expect_err("mismatched extension");
        assert!(
            error
                .to_string()
                .contains("extension signature verification failed"),
            "{error}"
        );
    }

    #[test]
    fn a_certificate_verify_by_another_key_is_rejected() {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity(&time);
        let (listener, _) = identity(&time);
        let (cert, _) = minip2p_tls::generate_certificate(&Keypair::generate_ed25519()).expect("a");
        let (_, other_key) =
            minip2p_tls::generate_certificate(&Keypair::generate_ed25519()).expect("b");
        let mut server = listener.server_config().expect("server");
        server.cert_resolver = Arc::new(SingleCertAndKey::from(certified(cert, other_key)));

        let result = handshake(dialer.client_config(None).expect("client"), server);
        assert!(
            matches!(&result, Err(rustls::Error::InvalidCertificate(error))
                if !matches!(error, CertificateError::Other(_))),
            "{result:?}"
        );
    }

    #[test]
    fn validity_is_judged_at_host_time_not_the_system_clock() {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity(&time);
        let (listener, _) = identity(&time);
        time.set(Some(system_time().as_secs() + 200 * 365 * 24 * 60 * 60));

        let message = rejection(handshake(
            dialer.client_config(None).expect("client"),
            listener.server_config().expect("server"),
        ));
        assert!(message.contains("is not valid at"), "{message}");

        time.set(None);
        handshake(
            dialer.client_config(None).expect("client"),
            listener.server_config().expect("server"),
        )
        .expect("the system clock answers once the host supplies no time");
    }

    #[test]
    fn the_webtransport_certificate_loads_through_the_checked_rustls_path() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([7; 32]));
        let (cert, key) =
            minip2p_tls::webtransport::webtransport_certificate(&keypair, 2_000).expect("cert");
        let provider = rustls::crypto::ring::default_provider();
        CertifiedKey::from_der(
            vec![CertificateDer::from(cert)],
            PrivateKeyDer::try_from(key).expect("pkcs8"),
            &provider,
        )
        .expect("webpki parses the certificate and its key matches");
    }

    #[test]
    fn a_dial_rejects_a_listener_proving_another_peer_id() {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity(&time);
        let (listener, _) = identity(&time);
        let other = Keypair::generate_ed25519().peer_id();

        let message = rejection(handshake(
            dialer.client_config(Some(other)).expect("client"),
            listener.server_config().expect("server"),
        ));
        assert!(message.contains("peer id mismatch"), "{message}");
    }

    fn identity_with(time: &Arc<HostTime>, pq_kex: PqKexPolicy) -> (TlsIdentity, PeerId) {
        let keypair = Keypair::generate_ed25519();
        let identity = TlsIdentity::new(&keypair, Arc::clone(time), pq_kex).expect("identity");
        (identity, keypair.peer_id())
    }

    /// Each end's view of a handshake: the group it negotiated and whether
    /// it took a HelloRetryRequest.
    type Negotiated = [(Option<rustls::NamedGroup>, Option<rustls::HandshakeKind>); 2];

    /// Both ends agreeing on `group` and `kind`.
    fn both(group: rustls::NamedGroup, kind: rustls::HandshakeKind) -> Negotiated {
        [(Some(group), Some(kind)); 2]
    }

    /// Runs a handshake between a dialer and a listener under the given
    /// policies.
    fn negotiate(dialer: PqKexPolicy, listener: PqKexPolicy) -> Result<Negotiated, rustls::Error> {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity_with(&time, dialer);
        let (listener, listener_id) = identity_with(&time, listener);
        let (client, server) = connect(
            Arc::new(dialer.client_config(Some(listener_id))?),
            Arc::new(listener.server_config()?),
        )?;
        Ok([
            (
                client.negotiated_key_exchange_group().map(|g| g.name()),
                client.handshake_kind(),
            ),
            (
                server.negotiated_key_exchange_group().map(|g| g.name()),
                server.handshake_kind(),
            ),
        ])
    }

    #[test]
    fn classical_policies_negotiate_x25519() {
        assert_eq!(
            negotiate(PqKexPolicy::Classical, PqKexPolicy::Classical).expect("handshake"),
            both(rustls::NamedGroup::X25519, rustls::HandshakeKind::Full)
        );
    }

    #[test]
    fn resumption_is_disabled_so_every_handshake_is_full() {
        let time = Arc::new(HostTime::default());
        let (dialer, _) = identity(&time);
        let (listener, _) = identity(&time);
        let client = Arc::new(dialer.client_config(None).expect("client"));
        let server = Arc::new(listener.server_config().expect("server"));
        assert_eq!(server.send_tls13_tickets, 0);
        for _ in 0..2 {
            let (client, server) =
                connect(Arc::clone(&client), Arc::clone(&server)).expect("handshake");
            assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
            assert_eq!(server.handshake_kind(), Some(rustls::HandshakeKind::Full));
        }
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn without_pq_prefer_and_classical_use_classical_and_require_fails() {
        for policy in [PqKexPolicy::Prefer, PqKexPolicy::Classical] {
            assert_eq!(
                negotiate(policy, policy).expect("handshake"),
                both(rustls::NamedGroup::X25519, rustls::HandshakeKind::Full)
            );
        }
        assert!(matches!(
            kx_groups(PqKexPolicy::Require),
            Err(PqPolicyError::NotCompiledIn)
        ));
    }

    #[cfg(feature = "pq")]
    mod pq {
        use super::*;
        use rustls::{HandshakeKind, NamedGroup};

        fn groups(policy: PqKexPolicy) -> Vec<NamedGroup> {
            kx_groups(policy)
                .expect("pq policy groups")
                .iter()
                .map(|group| group.name())
                .collect()
        }

        #[test]
        fn each_policy_offers_its_groups_in_order() {
            assert_eq!(
                groups(PqKexPolicy::Prefer),
                [
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1
                ]
            );
            assert_eq!(groups(PqKexPolicy::Require), [NamedGroup::X25519MLKEM768]);
            assert!(!groups(PqKexPolicy::Classical).contains(&NamedGroup::X25519MLKEM768));
        }

        #[test]
        fn prefer_and_prefer_negotiate_the_hybrid_group() {
            assert_eq!(
                negotiate(PqKexPolicy::Prefer, PqKexPolicy::Prefer).expect("handshake"),
                both(NamedGroup::X25519MLKEM768, HandshakeKind::Full)
            );
        }

        #[test]
        fn prefer_and_classical_negotiate_x25519_without_a_retry() {
            for (dialer, listener) in [
                (PqKexPolicy::Prefer, PqKexPolicy::Classical),
                (PqKexPolicy::Classical, PqKexPolicy::Prefer),
            ] {
                assert_eq!(
                    negotiate(dialer, listener).expect("handshake"),
                    both(NamedGroup::X25519, HandshakeKind::Full),
                    "{dialer:?} -> {listener:?}"
                );
            }
        }

        #[test]
        fn require_and_prefer_negotiate_the_hybrid_group() {
            for (dialer, listener) in [
                (PqKexPolicy::Require, PqKexPolicy::Prefer),
                (PqKexPolicy::Prefer, PqKexPolicy::Require),
                (PqKexPolicy::Require, PqKexPolicy::Require),
            ] {
                assert_eq!(
                    negotiate(dialer, listener).expect("handshake"),
                    both(NamedGroup::X25519MLKEM768, HandshakeKind::Full),
                    "{dialer:?} -> {listener:?}"
                );
            }
        }

        #[test]
        fn require_and_classical_never_complete() {
            for (dialer, listener) in [
                (PqKexPolicy::Require, PqKexPolicy::Classical),
                (PqKexPolicy::Classical, PqKexPolicy::Require),
            ] {
                let result = negotiate(dialer, listener);
                assert!(
                    matches!(
                        result,
                        Err(rustls::Error::PeerIncompatible(_) | rustls::Error::AlertReceived(_))
                    ),
                    "{dialer:?} -> {listener:?}: {result:?}"
                );
            }
        }

        #[test]
        fn a_dual_alpn_listener_negotiates_the_hybrid_group_for_libp2p() {
            let time = Arc::new(HostTime::default());
            let (dialer, _) = identity_with(&time, PqKexPolicy::Prefer);
            let keypair = Keypair::generate_ed25519();
            let listener =
                TlsIdentity::new(&keypair, Arc::clone(&time), PqKexPolicy::Prefer).expect("id");
            let certificate = Arc::new(RwLock::new(
                listener.webtransport_key(&keypair, 2_000).expect("wt key"),
            ));
            let server = Arc::new(
                listener
                    .webtransport_server_config(certificate, true)
                    .expect("server"),
            );
            let (client, _) = connect(
                Arc::new(
                    dialer
                        .client_config(Some(keypair.peer_id()))
                        .expect("client"),
                ),
                Arc::clone(&server),
            )
            .expect("libp2p handshake");
            assert_eq!(
                client.negotiated_key_exchange_group().map(|g| g.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
            assert_eq!(client.alpn_protocol(), Some(ALPN));
        }
    }
}
