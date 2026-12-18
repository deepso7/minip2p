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
//! A node's libp2p certificates follow its identity and [`PqAuthPolicy`]
//! (see [`Libp2pCertSet`]): an Ed25519 node serves one ECDSA P-256
//! certificate; with the `pq` feature, a hybrid (RFC 10073) node also serves
//! a throwaway ML-DSA-65 certificate to any peer that offers the `mldsa65`
//! signature scheme, and under [`PqAuthPolicy::Require`] serves and accepts
//! only ML-DSA-65 certificates carrying post-quantum identities.
//!
//! The provider's key-exchange groups follow the node's [`PqKexPolicy`]: with
//! the `pq` feature, `Prefer` offers `X25519MLKEM768` first, then X25519 and
//! P-256, `Require` offers it alone, and `Classical` (or a build without `pq`)
//! offers X25519 and P-256. TLS 1.3 resumption is off on
//! both sides (no session storage, no tickets, no client resumption), so every
//! handshake runs a fresh key exchange under the configured groups.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{QuicBindError, QuicTlsStage};
use minip2p_core::{PeerId, PqAuthPolicy, PqKexPolicy, PqPolicyError, validate_pq_policy};
use minip2p_identity::Keypair;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::time_provider::TimeProvider;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, PeerMisbehaved,
    SignatureScheme,
};

/// The ALPN protocol id libp2p uses for QUIC.
pub(crate) const ALPN: &[u8] = b"libp2p";
/// The ALPN protocol id of HTTP/3, which WebTransport runs on.
pub(crate) const H3_ALPN: &[u8] = b"h3";

/// The TLS key-exchange groups a [`QuicTransport`](crate::QuicTransport)
/// offers and accepts under `policy`, in preference order.
///
/// With the `pq` feature: [`PqKexPolicy::Prefer`] is `X25519MLKEM768`
/// (RFC 10024, pure-Rust ML-KEM-768 with `ring`'s X25519), X25519, P-256;
/// [`PqKexPolicy::Require`] is `X25519MLKEM768` alone; and
/// [`PqKexPolicy::Classical`] is X25519, P-256. Without `pq`,
/// [`PqKexPolicy::Prefer`] and [`PqKexPolicy::Classical`] yield X25519, P-256,
/// while [`PqKexPolicy::Require`] fails with [`PqPolicyError::NotCompiledIn`].
/// P-384 is never offered. A listener picks `X25519MLKEM768` over any
/// classical group the dialer offers (rustls 0.23.48+ ranks post-quantum
/// hybrids first) and breaks ties among classical groups by the dialer's
/// order. Useful for building a rustls config that matches the transport,
/// such as a test client.
#[cfg(feature = "pq")]
pub fn kx_groups(policy: PqKexPolicy) -> Result<Vec<&'static dyn SupportedKxGroup>, PqPolicyError> {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
    validate_pq_policy(policy, PqAuthPolicy::Prefer, false, true)?;
    Ok(match policy {
        PqKexPolicy::Prefer => vec![&crate::pq_kx::X25519_MLKEM768, X25519, SECP256R1],
        PqKexPolicy::Require => vec![&crate::pq_kx::X25519_MLKEM768],
        PqKexPolicy::Classical => vec![X25519, SECP256R1],
    })
}

/// The TLS key-exchange groups a [`QuicTransport`](crate::QuicTransport)
/// offers and accepts under `policy`, in preference order.
///
/// This build lacks the `pq` feature, so [`PqKexPolicy::Prefer`] and
/// [`PqKexPolicy::Classical`] yield X25519, P-256, while
/// [`PqKexPolicy::Require`] fails with [`PqPolicyError::NotCompiledIn`].
#[cfg(not(feature = "pq"))]
pub fn kx_groups(policy: PqKexPolicy) -> Result<Vec<&'static dyn SupportedKxGroup>, PqPolicyError> {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
    validate_pq_policy(policy, PqAuthPolicy::Prefer, false, false)?;
    Ok(vec![X25519, SECP256R1])
}

/// rustls's `ring` provider with `ring`'s default key-exchange groups.
///
/// Every TLS config the transport builds replaces those groups with
/// [`kx_groups`]; other callers use only the provider's cipher suites,
/// signature algorithms and CSPRNG.
#[expect(
    deprecated,
    reason = "rustls 0.23.48 deprecates it for lacking post-quantum groups; callers set their own"
)]
pub(crate) fn ring_default_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// The `ring` provider with the key-exchange groups `policy` allows.
pub(crate) fn crypto_provider(policy: PqKexPolicy) -> Result<CryptoProvider, PqPolicyError> {
    Ok(CryptoProvider {
        kx_groups: kx_groups(policy)?,
        ..ring_default_provider()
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
    /// Under [`PqAuthPolicy::Require`], only ML-DSA-65 certificates carrying
    /// post-quantum host keys, proven with `mldsa65` CertificateVerify.
    pq_auth: PqAuthPolicy,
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
        if self.pq_auth == PqAuthPolicy::Require
            && !(verified.cert_is_pq && verified.identity_is_pq)
        {
            return Err(reject(format!(
                "PqAuthPolicy::Require: peer {} has a {} certificate key and a {} host key; both must be post-quantum",
                verified.peer_id,
                if verified.cert_is_pq {
                    "ML-DSA-65"
                } else {
                    "classical"
                },
                if verified.identity_is_pq {
                    "post-quantum"
                } else {
                    "classical"
                },
            )));
        }
        match &self.expected {
            Some(expected) if *expected != verified.peer_id => Err(reject(format!(
                "peer id mismatch: dialed {expected} but the certificate proves {}",
                verified.peer_id
            ))),
            _ => Ok(()),
        }
    }

    /// Checks CertificateVerify against the certificate's own key, so webpki
    /// never parses libp2p's critical extension: `mldsa65` with `ml-dsa`
    /// (empty context, RFC 9881 key), anything else with `ring`, which
    /// [`PqAuthPolicy::Require`] refuses.
    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let spki = minip2p_tls::certificate_spki(cert)
            .map_err(|e| reject(format!("peer TLS certificate verification failed: {e}")))?;
        if dss.scheme == SignatureScheme::ML_DSA_65 {
            return verify_mldsa65(&spki, message, dss.signature());
        }
        if self.pq_auth == PqAuthPolicy::Require {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.algorithms,
        )
    }

    /// The CertificateVerify schemes this side accepts, in preference order:
    /// `mldsa65` first when built with `pq`, then `ring`'s classical
    /// schemes unless [`PqAuthPolicy::Require`].
    fn schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = Vec::new();
        if cfg!(feature = "pq") {
            schemes.push(SignatureScheme::ML_DSA_65);
        }
        if self.pq_auth != PqAuthPolicy::Require {
            schemes.extend(self.algorithms.supported_schemes());
        }
        schemes
    }
}

/// Verifies an `mldsa65` CertificateVerify against the certificate key.
#[cfg(feature = "pq")]
fn verify_mldsa65(
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<HandshakeSignatureValid, rustls::Error> {
    minip2p_tls::verify_mldsa65_signature(spki, message, signature)
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|error| match error {
            minip2p_tls::TlsError::SignatureVerification(_) => {
                rustls::Error::InvalidCertificate(CertificateError::BadSignature)
            }
            other => reject(format!("peer TLS certificate verification failed: {other}")),
        })
}

/// Without `pq`, `mldsa65` is never advertised, so a peer using it
/// misbehaves.
#[cfg(not(feature = "pq"))]
fn verify_mldsa65(
    _spki: &[u8],
    _message: &[u8],
    _signature: &[u8],
) -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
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
        self.schemes()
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
        self.schemes()
    }
}

/// A node's libp2p certificates, picked per handshake by the signature
/// schemes the peer accepts.
///
/// | Local identity | [`PqAuthPolicy`] | `mldsa` | `ecdsa` |
/// |---|---|---|---|
/// | Ed25519 | `Prefer` | none | P-256 |
/// | Ed25519 | `Require` | rejected at construction | |
/// | Hybrid (with `pq`) | `Prefer` | ML-DSA-65 | P-256 |
/// | Hybrid (with `pq`) | `Require` | ML-DSA-65 | none |
///
/// An ML-DSA-65 certificate costs a hybrid node about 5 KB more per flight
/// (key and signature), so only peers offering `mldsa65` get it; everyone
/// else, external libp2p implementations included, gets P-256.
#[derive(Clone, Debug)]
pub(crate) struct Libp2pCertSet {
    mldsa: Option<Arc<CertifiedKey>>,
    ecdsa: Option<Arc<CertifiedKey>>,
}

impl Libp2pCertSet {
    /// The ML-DSA-65 certificate if the peer accepts `mldsa65` and this node
    /// has one, else the P-256 certificate, if any.
    fn resolve_for_schemes(&self, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.mldsa
            .as_ref()
            .filter(|_| schemes.contains(&SignatureScheme::ML_DSA_65))
            .or(self.ecdsa.as_ref())
            .map(Arc::clone)
    }

    /// Every certificate this node serves, ML-DSA-65 first.
    #[cfg(test)]
    pub(crate) fn keys(&self) -> impl Iterator<Item = &Arc<CertifiedKey>> {
        self.mldsa.iter().chain(&self.ecdsa)
    }
}

impl ResolvesServerCert for Libp2pCertSet {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_for_schemes(client_hello.signature_schemes())
    }
}

impl ResolvesClientCert for Libp2pCertSet {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.resolve_for_schemes(sigschemes)
    }

    fn has_certs(&self) -> bool {
        self.mldsa.is_some() || self.ecdsa.is_some()
    }
}

/// The current WebTransport certificate, swapped in place on rotation.
pub(crate) type WebTransportCertificate = Arc<RwLock<Arc<CertifiedKey>>>;

/// Picks a WebTransport-serving socket's certificate by ALPN: on a socket
/// that also serves `quic-v1`, a client offering `libp2p` negotiates it (the
/// server's preference) and gets a libp2p certificate; any other client, and
/// every client of an `h3`-only socket (even one also offering `libp2p`),
/// gets the WebTransport certificate.
#[derive(Debug)]
struct AlpnResolver {
    /// Set when the socket also serves `quic-v1`.
    libp2p: Option<Libp2pCertSet>,
    webtransport: WebTransportCertificate,
}

impl AlpnResolver {
    fn current_webtransport(&self) -> Arc<CertifiedKey> {
        match self.webtransport.read() {
            Ok(current) => Arc::clone(&current),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }
}

impl ResolvesServerCert for AlpnResolver {
    /// A `libp2p` client that no libp2p certificate suits gets none, so the
    /// handshake fails rather than falling through to the WebTransport
    /// certificate, which rustls would then pair with ALPN `libp2p`.
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offers_libp2p = client_hello
            .alpn()
            .is_some_and(|mut offered| offered.any(|protocol| protocol == ALPN));
        match &self.libp2p {
            Some(set) if offers_libp2p => set.resolve_for_schemes(client_hello.signature_schemes()),
            _ => Some(self.current_webtransport()),
        }
    }
}

/// A node's TLS identity: its libp2p certificates and keys, the crypto
/// provider, its [`PqAuthPolicy`], and the host clock its verifiers read.
/// Shared by every config it builds, so a per-dial client config costs a few
/// `Arc` clones.
#[derive(Clone)]
pub(crate) struct TlsIdentity {
    provider: Arc<CryptoProvider>,
    libp2p: Libp2pCertSet,
    pq_auth: PqAuthPolicy,
    time: Arc<HostTime>,
}

impl TlsIdentity {
    /// Generates `keypair`'s libp2p certificates (see [`Libp2pCertSet`]);
    /// `time` is the clock the verifiers check certificate validity against,
    /// `pq_kex` picks the key-exchange groups every config built from it
    /// offers, and `pq_auth` what peers must prove.
    ///
    /// The policy pair is checked first, as
    /// [`QuicTransport::bind`](crate::QuicTransport::bind) does.
    pub(crate) fn new(
        keypair: &Keypair,
        time: Arc<HostTime>,
        pq_kex: PqKexPolicy,
        pq_auth: PqAuthPolicy,
    ) -> Result<Self, QuicBindError> {
        validate_pq_policy(pq_kex, pq_auth, keypair.is_pq(), cfg!(feature = "pq"))
            .map_err(QuicBindError::PqPolicy)?;
        let provider = Arc::new(crypto_provider(pq_kex).map_err(QuicBindError::PqPolicy)?);
        let ecdsa = match pq_auth {
            PqAuthPolicy::Require => None,
            PqAuthPolicy::Prefer => Some(ecdsa_certified_key(keypair, &provider)?),
        };
        Ok(Self {
            provider,
            libp2p: Libp2pCertSet {
                mldsa: mldsa_certified_key(keypair)?,
                ecdsa,
            },
            pq_auth,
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
            pq_auth: self.pq_auth,
        })
    }

    /// The libp2p certificates this identity serves.
    #[cfg(test)]
    pub(crate) fn libp2p_certificates(&self) -> &Libp2pCertSet {
        &self.libp2p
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
        self.build_server_config(true, Arc::new(self.libp2p.clone()), vec![ALPN.to_vec()])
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
            libp2p: libp2p.then(|| self.libp2p.clone()),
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
        .with_client_cert_resolver(Arc::new(self.libp2p.clone()));
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

/// `keypair`'s ECDSA P-256 libp2p certificate, loaded for serving.
fn ecdsa_certified_key(
    keypair: &Keypair,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, QuicBindError> {
    let (cert, key) =
        minip2p_tls::generate_certificate(keypair).map_err(QuicBindError::Certificate)?;
    let key = PrivateKeyDer::try_from(key)
        .map_err(|error| QuicBindError::tls(QuicTlsStage::LoadKey, error))?;
    CertifiedKey::from_der(vec![CertificateDer::from(cert)], key, provider)
        .map(Arc::new)
        .map_err(|error| QuicBindError::tls(QuicTlsStage::LoadCertificate, error))
}

/// A throwaway ML-DSA-65 libp2p certificate for a post-quantum `keypair`.
#[cfg(feature = "pq")]
fn mldsa_certified_key(keypair: &Keypair) -> Result<Option<Arc<CertifiedKey>>, QuicBindError> {
    if keypair.is_pq() {
        crate::pq_sig::mldsa65_certified_key(keypair).map(Some)
    } else {
        Ok(None)
    }
}

/// Without `pq`, no ML-DSA-65 certificate, whatever the identity.
#[cfg(not(feature = "pq"))]
fn mldsa_certified_key(_keypair: &Keypair) -> Result<Option<Arc<CertifiedKey>>, QuicBindError> {
    Ok(None)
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
    use rustls::sign::SingleCertAndKey;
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
        let provider = ring_default_provider();
        let key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::try_from(key).expect("pkcs8"))
            .expect("signing key");
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(cert)], key))
    }

    fn identity(time: &Arc<HostTime>) -> (TlsIdentity, PeerId) {
        let keypair = Keypair::generate_ed25519();
        let identity = TlsIdentity::new(
            &keypair,
            Arc::clone(time),
            PqKexPolicy::default(),
            PqAuthPolicy::default(),
        )
        .expect("identity");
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
        connect_counting(client, server).map(|(client, server, _)| (client, server))
    }

    /// Runs a TLS handshake in memory and returns both finished ends and
    /// the round trips (client flight, then server flight) it took.
    fn connect_counting(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> Result<(ClientConnection, ServerConnection, usize), rustls::Error> {
        let name = ServerName::try_from("l").map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut client = ClientConnection::new(client, name)?;
        let mut server = ServerConnection::new(server)?;
        for round in 1..=10 {
            transfer(&mut *client, &mut *server)?;
            transfer(&mut *server, &mut *client)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok((client, server, round));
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
        let anonymous =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_default_provider()))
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
        let mut chain = (**listener
            .libp2p_certificates()
            .keys()
            .next()
            .expect("a certificate"))
        .clone();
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
            algorithms: ring_default_provider().signature_verification_algorithms,
            expected: None,
            client_auth_mandatory: true,
            pq_auth: PqAuthPolicy::Prefer,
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
        let provider = ring_default_provider();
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
        let identity = TlsIdentity::new(&keypair, Arc::clone(time), pq_kex, PqAuthPolicy::Prefer)
            .expect("identity");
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
                    NamedGroup::secp256r1
                ]
            );
            assert_eq!(groups(PqKexPolicy::Require), [NamedGroup::X25519MLKEM768]);
            assert_eq!(
                groups(PqKexPolicy::Classical),
                [NamedGroup::X25519, NamedGroup::secp256r1]
            );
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
            let listener = TlsIdentity::new(
                &keypair,
                Arc::clone(&time),
                PqKexPolicy::Prefer,
                PqAuthPolicy::Prefer,
            )
            .expect("id");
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

    /// A client verifier that accepts any certificate and offers `schemes`,
    /// standing in for a WebTransport client or a peer with another scheme
    /// list.
    #[derive(Debug)]
    struct AcceptAny(Vec<SignatureScheme>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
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
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.clone()
        }
    }

    /// An anonymous client offering `alpns` and accepting signatures in
    /// `schemes`.
    fn anonymous_client(alpns: &[&[u8]], schemes: Vec<SignatureScheme>) -> rustls::ClientConfig {
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            crypto_provider(PqKexPolicy::Prefer).expect("provider"),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(schemes)))
        .with_no_client_auth();
        config.alpn_protocols = alpns.iter().map(|alpn| alpn.to_vec()).collect();
        config
    }

    fn classical_schemes() -> Vec<SignatureScheme> {
        ring_default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }

    /// The leaf a finished connection's peer presented.
    fn peer_leaf(connection: &rustls::CommonState) -> CertificateDer<'static> {
        connection
            .peer_certificates()
            .and_then(|certs| certs.first())
            .expect("a peer certificate")
            .clone()
    }

    /// Whether `cert` is a libp2p certificate with an ML-DSA-65 key.
    fn is_mldsa(cert: &CertificateDer<'_>) -> bool {
        minip2p_tls::verify_libp2p_certificate(cert, system_time())
            .expect("a libp2p certificate")
            .cert_is_pq
    }

    fn webtransport_cert(listener: &TlsIdentity, keypair: &Keypair) -> WebTransportCertificate {
        Arc::new(RwLock::new(
            listener.webtransport_key(keypair, 2_000).expect("wt key"),
        ))
    }

    #[test]
    fn verify_tls12_signature_rejects_every_scheme_including_ml_dsa_65() {
        use rustls::internal::msgs::codec::{Codec, Reader};
        let verifier = Libp2pVerifier {
            algorithms: ring_default_provider().signature_verification_algorithms,
            expected: None,
            client_auth_mandatory: true,
            pq_auth: PqAuthPolicy::Prefer,
        };
        let (cert, _) =
            minip2p_tls::generate_certificate(&Keypair::generate_ed25519()).expect("cert");
        let cert = CertificateDer::from(cert);
        for scheme in [
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ] {
            let mut encoded = Vec::new();
            scheme.encode(&mut encoded);
            encoded.extend_from_slice(&[0, 1, 0]);
            let dss = DigitallySignedStruct::read(&mut Reader::init(&encoded)).expect("dss");
            for result in [
                ServerCertVerifier::verify_tls12_signature(&verifier, b"m", &cert, &dss),
                ClientCertVerifier::verify_tls12_signature(&verifier, b"m", &cert, &dss),
            ] {
                assert!(
                    matches!(
                        result,
                        Err(rustls::Error::PeerIncompatible(
                            rustls::PeerIncompatible::Tls12NotOffered
                        ))
                    ),
                    "{scheme:?}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn verifier_schemes_follow_the_feature_and_policy() {
        let verifier = |pq_auth| Libp2pVerifier {
            algorithms: ring_default_provider().signature_verification_algorithms,
            expected: None,
            client_auth_mandatory: true,
            pq_auth,
        };
        let prefer = verifier(PqAuthPolicy::Prefer).schemes();
        if cfg!(feature = "pq") {
            assert_eq!(prefer.first(), Some(&SignatureScheme::ML_DSA_65));
            assert_eq!(prefer[1..], classical_schemes()[..]);
            assert_eq!(
                verifier(PqAuthPolicy::Require).schemes(),
                [SignatureScheme::ML_DSA_65]
            );
        } else {
            assert_eq!(prefer, classical_schemes());
        }
    }

    #[test]
    fn an_ed25519_identity_serves_one_p256_certificate() {
        let time = Arc::new(HostTime::default());
        let (identity, _) = identity(&time);
        let keys: Vec<_> = identity.libp2p_certificates().keys().collect();
        assert_eq!(keys.len(), 1);
        assert!(!is_mldsa(&keys[0].cert[0]));
        keys[0].keys_match().expect("the key is the certificate's");
    }

    #[test]
    fn an_h3_only_listener_serves_webtransport_to_a_dual_offer() {
        let time = Arc::new(HostTime::default());
        let keypair = Keypair::generate_ed25519();
        let listener = TlsIdentity::new(&keypair, time, PqKexPolicy::Prefer, PqAuthPolicy::Prefer)
            .expect("id");
        let certificate = webtransport_cert(&listener, &keypair);
        let expected = certificate.read().expect("lock").cert[0].clone();
        let server = listener
            .webtransport_server_config(certificate, false)
            .expect("server");
        for alpns in [&[H3_ALPN][..], &[ALPN, H3_ALPN]] {
            let (client, _) = connect(
                Arc::new(anonymous_client(alpns, classical_schemes())),
                Arc::new(server.clone()),
            )
            .expect("h3 handshake");
            assert_eq!(client.alpn_protocol(), Some(H3_ALPN));
            assert_eq!(peer_leaf(&client), expected);
        }
        let only_libp2p = connect(
            Arc::new(anonymous_client(&[ALPN], classical_schemes())),
            Arc::new(server),
        );
        only_libp2p
            .map(|_| ())
            .expect_err("an h3-only listener has no libp2p");
    }

    #[test]
    fn a_dual_listener_picks_the_certificate_by_alpn() {
        let time = Arc::new(HostTime::default());
        let keypair = Keypair::generate_ed25519();
        let listener = TlsIdentity::new(&keypair, time, PqKexPolicy::Prefer, PqAuthPolicy::Prefer)
            .expect("id");
        let certificate = webtransport_cert(&listener, &keypair);
        let webtransport = certificate.read().expect("lock").cert[0].clone();
        let server = Arc::new(
            listener
                .webtransport_server_config(certificate, true)
                .expect("server"),
        );
        for (alpns, negotiated) in [
            (&[ALPN][..], ALPN),
            (&[ALPN, H3_ALPN], ALPN),
            (&[H3_ALPN], H3_ALPN),
        ] {
            let (client, _) = connect(
                Arc::new(anonymous_client(alpns, classical_schemes())),
                Arc::clone(&server),
            )
            .expect("handshake");
            assert_eq!(client.alpn_protocol(), Some(negotiated));
            assert_eq!(peer_leaf(&client) == webtransport, negotiated == H3_ALPN);
        }
    }

    #[test]
    fn a_dual_listener_never_falls_through_from_a_rejected_libp2p_to_h3() {
        let time = Arc::new(HostTime::default());
        let keypair = Keypair::generate_ed25519();
        let listener = TlsIdentity::new(&keypair, time, PqKexPolicy::Prefer, PqAuthPolicy::Prefer)
            .expect("id");
        let certificate = webtransport_cert(&listener, &keypair);
        let p256 = listener.libp2p.ecdsa.clone().expect("p256");
        let resolver = AlpnResolver {
            libp2p: Some(Libp2pCertSet {
                mldsa: None,
                ecdsa: None,
            }),
            webtransport: Arc::clone(&certificate),
        };
        let server = listener
            .build_server_config(
                false,
                Arc::new(resolver),
                vec![ALPN.to_vec(), H3_ALPN.to_vec()],
            )
            .expect("server");
        let result = connect(
            Arc::new(anonymous_client(&[ALPN, H3_ALPN], classical_schemes())),
            Arc::new(server),
        );
        assert!(
            matches!(
                result,
                Err(rustls::Error::General(_) | rustls::Error::AlertReceived(_))
            ),
            "{:?}",
            result.map(|(client, _)| client.alpn_protocol().map(<[u8]>::to_vec))
        );

        let resolver = AlpnResolver {
            libp2p: Some(Libp2pCertSet {
                mldsa: None,
                ecdsa: Some(Arc::clone(&p256)),
            }),
            webtransport: certificate,
        };
        let server = listener
            .build_server_config(
                false,
                Arc::new(resolver),
                vec![ALPN.to_vec(), H3_ALPN.to_vec()],
            )
            .expect("server");
        let (client, _) = connect(
            Arc::new(anonymous_client(&[ALPN, H3_ALPN], classical_schemes())),
            Arc::new(server),
        )
        .expect("libp2p handshake");
        assert_eq!(client.alpn_protocol(), Some(ALPN));
        assert_eq!(peer_leaf(&client), p256.cert[0]);
    }

    #[cfg(feature = "pq")]
    mod pq_auth {
        use super::*;
        use minip2p_identity::HybridKeypair;

        fn hybrid() -> Keypair {
            Keypair::from(HybridKeypair::generate())
        }

        fn tls(keypair: &Keypair, time: &Arc<HostTime>, auth: PqAuthPolicy) -> TlsIdentity {
            let kex = match auth {
                PqAuthPolicy::Require => PqKexPolicy::Require,
                PqAuthPolicy::Prefer => PqKexPolicy::Prefer,
            };
            TlsIdentity::new(keypair, Arc::clone(time), kex, auth).expect("identity")
        }

        #[test]
        fn certificate_sets_follow_identity_and_policy() {
            let time = Arc::new(HostTime::default());
            let keypair = hybrid();
            for (auth, mldsa, ecdsa) in [
                (PqAuthPolicy::Prefer, true, true),
                (PqAuthPolicy::Require, true, false),
            ] {
                let set = tls(&keypair, &time, auth).libp2p;
                assert_eq!(set.mldsa.is_some(), mldsa, "{auth:?}");
                assert_eq!(set.ecdsa.is_some(), ecdsa, "{auth:?}");
                for key in set.keys() {
                    key.keys_match().expect("the key is the certificate's");
                }
                if let Some(key) = &set.mldsa {
                    assert!(is_mldsa(&key.cert[0]));
                    assert_eq!(
                        key.key.algorithm(),
                        rustls::SignatureAlgorithm::Unknown(0x09)
                    );
                }
            }
            let classical = Keypair::generate_ed25519();
            assert!(matches!(
                TlsIdentity::new(
                    &classical,
                    Arc::clone(&time),
                    PqKexPolicy::Require,
                    PqAuthPolicy::Require
                ),
                Err(QuicBindError::PqPolicy(
                    PqPolicyError::ClassicalLocalIdentity
                ))
            ));
        }

        #[test]
        fn mutual_ml_dsa_65_through_every_config_path() {
            for auth in [PqAuthPolicy::Prefer, PqAuthPolicy::Require] {
                let time = Arc::new(HostTime::default());
                let dialer_key = hybrid();
                let listener_key = hybrid();
                let dialer = tls(&dialer_key, &time, auth);
                let listener = tls(&listener_key, &time, auth);
                let dialer_cert = dialer.libp2p.mldsa.clone().expect("mldsa");
                let listener_cert = listener.libp2p.mldsa.clone().expect("mldsa");
                for key in [&dialer_cert, &listener_cert] {
                    key.keys_match().expect("keys match");
                }
                let mut servers = vec![("server_config", listener.server_config().expect("s"))];
                if auth == PqAuthPolicy::Prefer {
                    let certificate = webtransport_cert(&listener, &listener_key);
                    servers.push((
                        "AlpnResolver",
                        listener
                            .webtransport_server_config(certificate, true)
                            .expect("dual"),
                    ));
                }
                for (path, server) in servers {
                    let (client, server) = connect(
                        Arc::new(
                            dialer
                                .client_config(Some(listener_key.peer_id()))
                                .expect("client_config"),
                        ),
                        Arc::new(server),
                    )
                    .unwrap_or_else(|error| panic!("{auth:?} {path}: {error}"));
                    assert_eq!(peer_leaf(&client), listener_cert.cert[0], "{auth:?} {path}");
                    assert_eq!(peer_leaf(&server), dialer_cert.cert[0], "{auth:?} {path}");
                    assert_eq!(client.alpn_protocol(), Some(ALPN));
                    assert_eq!(
                        client.negotiated_key_exchange_group().map(|g| g.name()),
                        Some(rustls::NamedGroup::X25519MLKEM768)
                    );
                }
            }
        }

        #[test]
        fn hybrid_and_ed25519_prefer_nodes_meet_on_what_each_serves() {
            let time = Arc::new(HostTime::default());
            let hybrid_key = hybrid();
            let classical_key = Keypair::generate_ed25519();
            let hybrid_node = tls(&hybrid_key, &time, PqAuthPolicy::Prefer);
            let classical = tls(&classical_key, &time, PqAuthPolicy::Prefer);

            let (client, server) = connect(
                Arc::new(hybrid_node.client_config(None).expect("client")),
                Arc::new(classical.server_config().expect("server")),
            )
            .expect("hybrid dials Ed25519");
            assert!(
                !is_mldsa(&peer_leaf(&client)),
                "an Ed25519 node serves P-256"
            );
            assert!(
                is_mldsa(&peer_leaf(&server)),
                "a pq listener accepts ML-DSA"
            );

            let (client, server) = connect(
                Arc::new(classical.client_config(None).expect("client")),
                Arc::new(hybrid_node.server_config().expect("server")),
            )
            .expect("Ed25519 dials hybrid");
            assert!(is_mldsa(&peer_leaf(&client)));
            assert!(!is_mldsa(&peer_leaf(&server)));

            let classical_only = anonymous_client(&[ALPN], classical_schemes());
            let result = connect(
                Arc::new(classical_only),
                Arc::new(hybrid_node.server_config().expect("server")),
            );
            assert!(
                matches!(result, Err(rustls::Error::NoCertificatesPresented)),
                "a hybrid Prefer node serves P-256 to a classical peer and then wants a client cert: {result:?}"
            );
        }

        #[test]
        fn an_ed25519_node_costs_no_extra_round_trips() {
            let time = Arc::new(HostTime::default());
            let (classical_dialer, _) = identity(&time);
            let (classical_listener, _) = identity(&time);
            let hybrid_dialer = tls(&hybrid(), &time, PqAuthPolicy::Prefer);
            let rounds = |client: &TlsIdentity| {
                let (_, server, rounds) = connect_counting(
                    Arc::new(client.client_config(None).expect("client")),
                    Arc::new(classical_listener.server_config().expect("server")),
                )
                .expect("handshake");
                (rounds, server.handshake_kind())
            };
            let baseline = rounds(&classical_dialer);
            assert_eq!(baseline, (2, Some(rustls::HandshakeKind::Full)));
            assert_eq!(rounds(&hybrid_dialer), baseline);
        }

        #[test]
        fn require_refuses_classical_certificates_and_identities() {
            let time = Arc::new(HostTime::default());
            let strict_key = hybrid();
            let strict = tls(&strict_key, &time, PqAuthPolicy::Require);
            let (classical, _) = identity_with(&time, PqKexPolicy::Require);
            let hybrid_prefer = tls(&hybrid(), &time, PqAuthPolicy::Prefer);

            for (name, result) in [
                (
                    "Ed25519 dials strict",
                    handshake(
                        classical.client_config(None).expect("c"),
                        strict.server_config().expect("s"),
                    ),
                ),
                (
                    "strict dials Ed25519",
                    handshake(
                        strict.client_config(None).expect("c"),
                        classical.server_config().expect("s"),
                    ),
                ),
            ] {
                result.expect_err(name);
            }
            handshake(
                hybrid_prefer.client_config(None).expect("c"),
                strict.server_config().expect("s"),
            )
            .expect("a hybrid Prefer dialer proves ML-DSA-65 to a strict listener");
            handshake(
                strict.client_config(None).expect("c"),
                hybrid_prefer.server_config().expect("s"),
            )
            .expect("a strict dialer gets ML-DSA-65 from a hybrid Prefer listener");

            let (cert, _seed) =
                minip2p_tls::generate_mldsa65_certificate(&Keypair::generate_ed25519())
                    .expect("cert");
            let classical_identity_mldsa_cert = CertificateDer::from(cert);
            let verifier = strict.verifier(None, true);
            let error = verifier
                .verify_client_cert(&classical_identity_mldsa_cert, &[], UnixTime::now())
                .expect_err("a classical host key fails Require");
            assert!(
                error.to_string().contains("PqAuthPolicy::Require"),
                "{error}"
            );
        }

        #[test]
        fn require_refuses_a_classical_certificate_verify_and_ml_dsa_checks_the_key() {
            use rustls::internal::msgs::codec::{Codec, Reader};
            let time = Arc::new(HostTime::default());
            let strict = tls(&hybrid(), &time, PqAuthPolicy::Require);
            let prefer = tls(&hybrid(), &time, PqAuthPolicy::Prefer);
            let mldsa = prefer.libp2p.mldsa.clone().expect("mldsa");
            let p256 = prefer.libp2p.ecdsa.clone().expect("p256");
            let dss = |scheme: SignatureScheme, signature: &[u8]| {
                let mut encoded = Vec::new();
                scheme.encode(&mut encoded);
                u16::try_from(signature.len())
                    .expect("short")
                    .encode(&mut encoded);
                encoded.extend_from_slice(signature);
                DigitallySignedStruct::read(&mut Reader::init(&encoded)).expect("dss")
            };
            let signer = mldsa
                .key
                .choose_scheme(&[SignatureScheme::ML_DSA_65])
                .expect("mldsa65");
            let signature = signer.sign(b"transcript").expect("signs");
            assert_eq!(signature.len(), 3_309);
            let verifier = strict.verifier(None, true);
            ServerCertVerifier::verify_tls13_signature(
                &*verifier,
                b"transcript",
                &mldsa.cert[0],
                &dss(SignatureScheme::ML_DSA_65, &signature),
            )
            .expect("a hedged mldsa65 CertificateVerify verifies");
            ServerCertVerifier::verify_tls13_signature(
                &*verifier,
                b"another transcript",
                &mldsa.cert[0],
                &dss(SignatureScheme::ML_DSA_65, &signature),
            )
            .expect_err("the signature covers another transcript");
            ServerCertVerifier::verify_tls13_signature(
                &*verifier,
                b"transcript",
                &p256.cert[0],
                &dss(SignatureScheme::ML_DSA_65, &signature),
            )
            .expect_err("an mldsa65 signature needs an ML-DSA-65 certificate key");
            assert!(
                mldsa
                    .key
                    .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                    .is_none()
            );
            let p256_signer = p256
                .key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .expect("p256");
            let p256_signature = p256_signer.sign(b"transcript").expect("signs");
            let classical = dss(SignatureScheme::ECDSA_NISTP256_SHA256, &p256_signature);
            prefer
                .verifier(None, true)
                .verify_signature(b"transcript", &p256.cert[0], &classical)
                .expect("Prefer accepts a classical CertificateVerify");
            assert!(matches!(
                verifier.verify_signature(b"transcript", &p256.cert[0], &classical),
                Err(rustls::Error::PeerMisbehaved(
                    PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
                ))
            ));
        }
    }
}
