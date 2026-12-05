//! Crypto-agile host keypair.

use alloc::vec::Vec;
use core::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(feature = "ed25519")]
use crate::Ed25519Keypair;
use crate::{KeyType, PeerId, PublicKey};

/// A host identity keypair of any supported key type.
///
/// The enum is `#[non_exhaustive]`: dispatch through its methods
/// ([`Keypair::sign`], [`Keypair::public_key`], [`Keypair::key_type`], …)
/// rather than matching on variants, so code keeps compiling as key types
/// are added.
///
/// Equality compares the key type and public key only, never secret bytes,
/// and `Debug` prints the variant and peer id, never secret material.
#[derive(Clone)]
#[non_exhaustive]
pub enum Keypair {
    /// An Ed25519 keypair.
    #[cfg(feature = "ed25519")]
    Ed25519(Ed25519Keypair),
}

/// Errors from [`Keypair::sign`].
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SignError {
    /// The keypair's key type cannot sign in this build.
    #[error("signing is unsupported for key type {0:?}")]
    UnsupportedKeyType(KeyType),
    /// The signing primitive failed.
    #[error("signing failed")]
    Failed,
}

impl Keypair {
    /// Generates a new Ed25519 keypair using OS randomness.
    #[cfg(all(feature = "std", feature = "ed25519"))]
    pub fn generate_ed25519() -> Self {
        Self::Ed25519(Ed25519Keypair::generate())
    }

    /// Returns this keypair's key type.
    pub fn key_type(&self) -> KeyType {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => KeyType::Ed25519,
        }
    }

    /// Returns this keypair's public key as a libp2p `PublicKey` wrapper.
    pub fn public_key(&self) -> PublicKey {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref keypair) => keypair.public_key(),
        }
    }

    /// Computes this keypair's peer id.
    pub fn peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.public_key())
    }

    /// Returns whether this keypair's signatures resist a quantum attacker.
    pub fn is_pq(&self) -> bool {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => false,
        }
    }

    /// Signs `message` with this keypair's secret key.
    ///
    /// Signing is deterministic: it never draws OS randomness, so it is safe
    /// to call from sans-I/O code. The signature verifies with
    /// `PublicKey::verify` on [`Keypair::public_key`].
    #[cfg_attr(
        not(feature = "ed25519"),
        expect(unused_variables, reason = "no key type is enabled")
    )]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref keypair) => Ok(keypair.sign(message).to_vec()),
        }
    }

    /// Returns the 32-byte input keying material for deriving this host's
    /// WebTransport certificate keys.
    ///
    /// For Ed25519 this is the secret seed, so certificates match those
    /// derived before [`Keypair`] existed. Not a stable API.
    #[doc(hidden)]
    pub fn webtransport_hkdf_ikm(&self) -> Zeroizing<[u8; 32]> {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref keypair) => Zeroizing::new(keypair.secret_key_bytes()),
        }
    }
}

#[cfg(feature = "ed25519")]
impl From<Ed25519Keypair> for Keypair {
    fn from(keypair: Ed25519Keypair) -> Self {
        Self::Ed25519(keypair)
    }
}

impl PartialEq for Keypair {
    fn eq(&self, other: &Self) -> bool {
        self.key_type() == other.key_type() && self.public_key() == other.public_key()
    }
}

impl Eq for Keypair {}

impl fmt::Debug for Keypair {
    #[cfg_attr(
        not(feature = "ed25519"),
        expect(unused_variables, reason = "no key type is enabled")
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref keypair) => write!(f, "Keypair::Ed25519({})", keypair.peer_id()),
        }
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use alloc::format;

    use super::*;

    fn keypair(seed: u8) -> Keypair {
        Ed25519Keypair::from_secret_key_bytes([seed; 32]).into()
    }

    #[test]
    fn ed25519_keypair_dispatches_to_inner_key() {
        let inner = Ed25519Keypair::from_secret_key_bytes([3u8; 32]);
        let keypair = Keypair::from(inner.clone());

        assert_eq!(keypair.key_type(), KeyType::Ed25519);
        assert_eq!(keypair.public_key(), inner.public_key());
        assert_eq!(keypair.peer_id(), inner.peer_id());
        assert!(!keypair.is_pq());
        assert!(!keypair.public_key().is_pq());
        assert_eq!(*keypair.webtransport_hkdf_ikm(), inner.secret_key_bytes());
    }

    #[test]
    fn signature_matches_inner_key_and_verifies() {
        let inner = Ed25519Keypair::from_secret_key_bytes([4u8; 32]);
        let keypair = Keypair::from(inner.clone());
        let signature = keypair.sign(b"minip2p").expect("ed25519 signs");

        assert_eq!(signature, inner.sign(b"minip2p").to_vec());
        assert_eq!(
            Some(signature.len()),
            keypair.public_key().expected_signature_len()
        );
        keypair
            .public_key()
            .verify(b"minip2p", &signature)
            .expect("signature verifies");
    }

    #[test]
    fn equality_follows_public_key() {
        assert_eq!(keypair(1), keypair(1));
        assert_ne!(keypair(1), keypair(2));
    }

    #[test]
    fn debug_shows_peer_id_not_secret() {
        let keypair = keypair(5);
        let rendered = format!("{keypair:?}");
        let ikm_debug = format!("{:?}", keypair.webtransport_hkdf_ikm());

        assert_eq!(rendered, format!("Keypair::Ed25519({})", keypair.peer_id()));
        assert!(!ikm_debug.contains('5'));
    }

    #[test]
    fn ed25519_peer_id_inlines_public_key() {
        assert!(keypair(6).peer_id().is_inline_public_key());
    }
}
