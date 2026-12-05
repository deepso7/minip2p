//! libp2p TLS certificate generation and verification for minip2p.
//!
//! Implements the [libp2p TLS spec](https://github.com/libp2p/specs/blob/master/tls/tls.md)
//! for peer authentication over TLS 1.3. Transport-agnostic: reusable by
//! QUIC, TCP, WebSocket, and future transport adapters.
//!
//! Both verification and generation are `no_std + alloc` compatible. The
//! `std` feature adds a convenience wrapper ([`generate_certificate`]) that
//! uses OS randomness and a default validity window.
//!
//! Certificate generation takes any [`Keypair`](minip2p_identity::Keypair)
//! as the host identity and signs the certificate with a throwaway ECDSA
//! P-256 key, or, with the `pq` feature, a throwaway ML-DSA-65 key (RFC 9881,
//! [`generate_mldsa65_certificate_with_rng`]). Verification accepts both
//! certificate kinds and Ed25519, ECDSA P-256 and (with `pq`) RFC 10073
//! `ML-DSA-65 + Ed25519` composite host keys, reporting which were
//! post-quantum in a [`VerifiedCertificate`]; secp256k1 and RSA are
//! deliberately unsupported for now. Verification takes the current time
//! from the caller, so the crate stays sans-I/O.
//!
//! The [`webtransport`] module builds the deterministic, period-based
//! certificates a WebTransport listener presents to browsers.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod error;
mod generate;
mod verify;
pub mod webtransport;

#[cfg(test)]
mod test_rng;

pub use error::TlsError;
#[cfg(feature = "std")]
pub use generate::generate_certificate;
pub use generate::generate_certificate_with_rng;
#[cfg(all(feature = "std", feature = "pq"))]
pub use generate::generate_mldsa65_certificate;
#[cfg(feature = "pq")]
pub use generate::{encode_mldsa65_spki, generate_mldsa65_certificate_with_rng};
#[cfg(feature = "pq")]
pub use verify::verify_mldsa65_signature;
pub use verify::{
    VerifiedCertificate, certificate_peer_id, certificate_spki, certificate_validity,
    verify_libp2p_certificate,
};
pub use x509_cert::time::Validity;

/// OID for the libp2p Public Key Extension: `1.3.6.1.4.1.53594.1.1`.
///
/// Allocated by IANA to the libp2p project at Protocol Labs.
pub(crate) const LIBP2P_EXTENSION_OID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.53594.1.1");

/// Prefix prepended to the SubjectPublicKeyInfo before signing with the host key.
pub(crate) const SIGNATURE_PREFIX: &[u8] = b"libp2p-tls-handshake:";
