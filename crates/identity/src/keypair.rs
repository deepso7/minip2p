//! Crypto-agile host keypair.

use alloc::vec::Vec;
use core::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(feature = "ed25519")]
use crate::Ed25519Keypair;
#[cfg(feature = "pq")]
use crate::HybridKeypair;
#[cfg(feature = "ed25519")]
use crate::peer_id::write_uvarint;
use crate::peer_id::{VarintError, read_uvarint_with_remainder};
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
    /// An RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite keypair
    /// (`pq` feature).
    #[cfg(feature = "pq")]
    HybridEd25519MlDsa65(HybridKeypair),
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

/// Errors from [`Keypair::from_protobuf_bytes`].
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SecretKeyError {
    /// A field tag other than the one canonical encoding puts here: a
    /// missing, reordered, duplicate or unknown field.
    #[error("invalid private key protobuf field tag: expected 0x{expected:02x}, found {found:?}")]
    InvalidFieldTag {
        /// The tag canonical encoding requires.
        expected: u8,
        /// The byte found, or `None` at the end of input.
        found: Option<u8>,
    },
    /// A truncated, overlong or non-minimal varint.
    #[error("invalid private key protobuf varint: {0}")]
    Varint(VarintError),
    /// The key type value is not one libp2p or minip2p defines.
    #[error("unknown private key type value: {0}")]
    UnknownKeyType(u64),
    /// The key type is known but this build cannot load it.
    #[error("private keys of type {0:?} are unsupported in this build")]
    UnsupportedKeyType(KeyType),
    /// The `Data` field length does not match the encoded length, or bytes
    /// follow it.
    #[error("invalid private key protobuf length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Total length the encoding declares.
        expected: usize,
        /// Total length of the input.
        actual: usize,
    },
    /// The key material has the wrong length for its key type.
    #[error("invalid {key_type:?} private key length: {actual} bytes")]
    InvalidKeyLength {
        /// The key type.
        key_type: KeyType,
        /// Length of the `Data` field.
        actual: usize,
    },
    /// A 64-byte libp2p Ed25519 key whose public half is not derived from
    /// its seed.
    #[error("ed25519 private key's public half does not match its seed")]
    Ed25519PublicKeyMismatch,
}

impl Keypair {
    /// Generates a new Ed25519 keypair using OS randomness.
    #[cfg(all(feature = "std", feature = "ed25519"))]
    pub fn generate_ed25519() -> Self {
        Self::Ed25519(Ed25519Keypair::generate())
    }

    /// Generates a new RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite
    /// keypair from 64 fresh bytes of OS randomness.
    #[cfg(all(feature = "std", feature = "pq"))]
    pub fn generate_hybrid() -> Self {
        Self::HybridEd25519MlDsa65(HybridKeypair::generate())
    }

    /// Returns this keypair's key type.
    pub fn key_type(&self) -> KeyType {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => KeyType::Ed25519,
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(_) => KeyType::HybridEd25519MlDsa65,
        }
    }

    /// Returns this keypair's public key as a libp2p `PublicKey` wrapper.
    pub fn public_key(&self) -> PublicKey {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref keypair) => keypair.public_key(),
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(ref keypair) => keypair.public_key(),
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
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(_) => true,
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
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(ref keypair) => keypair.sign(message),
        }
    }

    /// Signs `message`, hedging with `rng` where the key type can use it.
    ///
    /// A composite key signs with FIPS 204's randomized ML-DSA-65 variant;
    /// Ed25519 is deterministic by design and ignores `rng`. The signature
    /// verifies exactly like one from [`Keypair::sign`].
    #[cfg(feature = "ed25519")]
    #[cfg_attr(
        not(feature = "pq"),
        expect(unused_variables, reason = "only composite keys draw randomness")
    )]
    pub fn sign_with_rng<R: rand_core::TryCryptoRng + ?Sized>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, SignError> {
        match *self {
            Self::Ed25519(ref keypair) => Ok(keypair.sign(message).to_vec()),
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(ref keypair) => keypair.sign_with_rng(message, rng),
        }
    }

    /// Returns the 32-byte input keying material for deriving this host's
    /// WebTransport certificate keys.
    ///
    /// For Ed25519 this is the secret seed, so certificates match those
    /// derived before [`Keypair`] existed. For a composite key it is
    /// `SHA-256("minip2p-webtransport-ikm" || ml_dsa_65_seed || ed25519_seed)`.
    /// Not a stable API.
    #[doc(hidden)]
    pub fn webtransport_hkdf_ikm(&self) -> Zeroizing<[u8; 32]> {
        match *self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(ref keypair) => Zeroizing::new(keypair.secret_key_bytes()),
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(ref keypair) => keypair.webtransport_hkdf_ikm(),
        }
    }

    /// Encodes this keypair as a canonical libp2p `PrivateKey` protobuf:
    /// field `Type` (tag 1), then `Data` (tag 2).
    ///
    /// - Ed25519: the standard libp2p 64-byte `seed || public_key` (68 bytes
    ///   in all).
    /// - Composite ([`KeyType::HybridEd25519MlDsa65`]): the 64-byte
    ///   `ml_dsa_65_seed || ed25519_seed` (70 bytes in all).
    ///
    /// The result is secret key material and is wiped on drop.
    #[cfg(not(feature = "ed25519"))]
    pub fn to_protobuf_bytes(&self) -> Zeroizing<Vec<u8>> {
        match *self {}
    }

    /// Encodes this keypair as a canonical libp2p `PrivateKey` protobuf:
    /// field `Type` (tag 1), then `Data` (tag 2).
    ///
    /// - Ed25519: the standard libp2p 64-byte `seed || public_key` (68 bytes
    ///   in all).
    /// - Composite ([`KeyType::HybridEd25519MlDsa65`]): the 64-byte
    ///   `ml_dsa_65_seed || ed25519_seed` (70 bytes in all).
    ///
    /// The result is secret key material and is wiped on drop.
    #[cfg(feature = "ed25519")]
    pub fn to_protobuf_bytes(&self) -> Zeroizing<Vec<u8>> {
        let data: Zeroizing<[u8; 64]> = match *self {
            Self::Ed25519(ref keypair) => {
                let mut data = Zeroizing::new([0u8; 64]);
                let (seed, public) = data.split_at_mut(32);
                seed.copy_from_slice(&keypair.secret_key_bytes());
                public.copy_from_slice(&keypair.public_key_bytes());
                data
            }
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(ref keypair) => {
                let mut data = Zeroizing::new([0u8; 64]);
                data.copy_from_slice(keypair.seed_bytes());
                data
            }
        };
        let mut out = Zeroizing::new(Vec::with_capacity(PRIVATE_KEY_PROTOBUF_CAPACITY));
        out.push(0x08);
        write_uvarint(self.key_type() as u64, &mut out);
        out.push(0x12);
        write_uvarint(data.len() as u64, &mut out);
        out.extend_from_slice(&*data);
        out
    }

    /// Decodes a canonical libp2p `PrivateKey` protobuf, as produced by
    /// [`Keypair::to_protobuf_bytes`].
    ///
    /// Strict: field `Type` (tag `0x08`) then `Data` (tag `0x12`), each
    /// exactly once, with minimal varints and nothing after; anything else,
    /// including raw unwrapped key bytes, is an error.
    ///
    /// - Ed25519 accepts the standard libp2p 64-byte `seed || public_key`,
    ///   checking that the public half derives from the seed, or a bare
    ///   32-byte seed.
    /// - [`KeyType::HybridEd25519MlDsa65`] requires exactly 64 bytes,
    ///   `ml_dsa_65_seed || ed25519_seed`, and the `pq` feature; without it
    ///   it fails with [`SecretKeyError::UnsupportedKeyType`].
    ///
    /// Key separation: importing a composite key restores one that a
    /// composite key generation produced. Neither component seed may ever be
    /// used as a standalone key or inside another composite; where the seed
    /// came from is the caller's responsibility.
    pub fn from_protobuf_bytes(bytes: &[u8]) -> Result<Self, SecretKeyError> {
        let rest = expect_tag(bytes, 0x08)?;
        let (key_type_raw, rest) =
            read_uvarint_with_remainder(rest).map_err(SecretKeyError::Varint)?;
        let key_type = KeyType::try_from(key_type_raw)
            .ok()
            .ok_or(SecretKeyError::UnknownKeyType(key_type_raw))?;
        let rest = expect_tag(rest, 0x12)?;
        let (data_len, data) = read_uvarint_with_remainder(rest).map_err(SecretKeyError::Varint)?;
        let header_len = bytes.len() - data.len();
        let expected = usize::try_from(data_len)
            .ok()
            .and_then(|len| header_len.checked_add(len))
            .unwrap_or(usize::MAX);
        if expected != bytes.len() {
            return Err(SecretKeyError::InvalidLength {
                expected,
                actual: bytes.len(),
            });
        }
        Self::from_key_data(key_type, data)
    }

    #[cfg_attr(
        not(feature = "ed25519"),
        expect(unused_variables, reason = "no key type is enabled")
    )]
    fn from_key_data(key_type: KeyType, data: &[u8]) -> Result<Self, SecretKeyError> {
        let invalid_length = || SecretKeyError::InvalidKeyLength {
            key_type,
            actual: data.len(),
        };
        match key_type {
            #[cfg(feature = "ed25519")]
            KeyType::Ed25519 => {
                let (seed, public) = match data.len() {
                    32 => (data, None),
                    64 => {
                        let (seed, public) = data.split_at(32);
                        (seed, Some(public))
                    }
                    _ => return Err(invalid_length()),
                };
                let mut secret = Zeroizing::new([0u8; 32]);
                secret.copy_from_slice(seed);
                let keypair = Ed25519Keypair::from_secret_key_bytes(*secret);
                if public.is_some_and(|public| public != keypair.public_key_bytes()) {
                    return Err(SecretKeyError::Ed25519PublicKeyMismatch);
                }
                Ok(Self::Ed25519(keypair))
            }
            #[cfg(feature = "pq")]
            KeyType::HybridEd25519MlDsa65 => {
                let mut seed = Zeroizing::new([0u8; crate::HYBRID_SEED_LENGTH]);
                if data.len() != seed.len() {
                    return Err(invalid_length());
                }
                seed.copy_from_slice(data);
                Ok(Self::HybridEd25519MlDsa65(HybridKeypair::from_seed_bytes(
                    *seed,
                )))
            }
            other => Err(SecretKeyError::UnsupportedKeyType(other)),
        }
    }
}

/// Capacity for the longest canonical private key encoding: tag, 3-byte
/// key type, tag, length, 64 bytes of key data.
#[cfg(feature = "ed25519")]
const PRIVATE_KEY_PROTOBUF_CAPACITY: usize = 70;

/// Returns `input` after its leading `tag`, or the mismatch.
fn expect_tag(input: &[u8], tag: u8) -> Result<&[u8], SecretKeyError> {
    match input.split_first() {
        Some((&found, rest)) if found == tag => Ok(rest),
        other => Err(SecretKeyError::InvalidFieldTag {
            expected: tag,
            found: other.map(|(&found, _)| found),
        }),
    }
}

#[cfg(feature = "ed25519")]
impl From<Ed25519Keypair> for Keypair {
    fn from(keypair: Ed25519Keypair) -> Self {
        Self::Ed25519(keypair)
    }
}

#[cfg(feature = "pq")]
impl From<HybridKeypair> for Keypair {
    fn from(keypair: HybridKeypair) -> Self {
        Self::HybridEd25519MlDsa65(keypair)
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
            #[cfg(feature = "pq")]
            Self::HybridEd25519MlDsa65(ref keypair) => {
                write!(f, "Keypair::HybridEd25519MlDsa65({})", keypair.peer_id())
            }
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

    fn private_key(key_type: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = alloc::vec![0x08];
        out.extend_from_slice(key_type);
        out.push(0x12);
        out.push(data.len() as u8);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn ed25519_private_key_is_the_libp2p_68_byte_protobuf() {
        let inner = Ed25519Keypair::from_secret_key_bytes([21u8; 32]);
        let keypair = Keypair::from(inner.clone());
        let encoded = keypair.to_protobuf_bytes();
        let mut data = inner.secret_key_bytes().to_vec();
        data.extend_from_slice(&inner.public_key_bytes());
        assert_eq!(encoded.len(), 68);
        assert_eq!(*encoded, private_key(&[0x01], &data));
        assert_eq!(Keypair::from_protobuf_bytes(&encoded), Ok(keypair));
    }

    #[test]
    fn ed25519_private_key_accepts_a_bare_32_byte_seed() {
        let inner = Ed25519Keypair::from_secret_key_bytes([22u8; 32]);
        let decoded =
            Keypair::from_protobuf_bytes(&private_key(&[0x01], &[22u8; 32])).expect("32-byte seed");
        assert_eq!(decoded, Keypair::from(inner.clone()));
        assert_eq!(*decoded.webtransport_hkdf_ikm(), inner.secret_key_bytes());
    }

    #[test]
    fn ed25519_private_key_with_a_foreign_public_half_is_rejected() {
        let mut data = [23u8; 32].to_vec();
        data.extend_from_slice(
            &Ed25519Keypair::from_secret_key_bytes([24u8; 32]).public_key_bytes(),
        );
        assert_eq!(
            Keypair::from_protobuf_bytes(&private_key(&[0x01], &data)),
            Err(SecretKeyError::Ed25519PublicKeyMismatch)
        );
    }

    #[test]
    fn ed25519_private_key_of_another_length_is_rejected() {
        assert_eq!(
            Keypair::from_protobuf_bytes(&private_key(&[0x01], &[1u8; 33])),
            Err(SecretKeyError::InvalidKeyLength {
                key_type: KeyType::Ed25519,
                actual: 33
            })
        );
    }

    #[test]
    fn malformed_private_key_protobufs_are_rejected() {
        let valid = Keypair::from(Ed25519Keypair::from_secret_key_bytes([25u8; 32]))
            .to_protobuf_bytes()
            .to_vec();

        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            Keypair::from_protobuf_bytes(&trailing),
            Err(SecretKeyError::InvalidLength {
                expected: 68,
                actual: 69
            })
        );
        assert_eq!(
            Keypair::from_protobuf_bytes(&valid[..67]),
            Err(SecretKeyError::InvalidLength {
                expected: 68,
                actual: 67
            })
        );

        let mut duplicate_type = alloc::vec![0x08, 0x01];
        duplicate_type.extend_from_slice(&valid);
        assert_eq!(
            Keypair::from_protobuf_bytes(&duplicate_type),
            Err(SecretKeyError::InvalidFieldTag {
                expected: 0x12,
                found: Some(0x08)
            })
        );

        let mut duplicate_data = valid.clone();
        duplicate_data.extend_from_slice(&valid[2..]);
        assert!(matches!(
            Keypair::from_protobuf_bytes(&duplicate_data),
            Err(SecretKeyError::InvalidLength { .. })
        ));

        let mut unknown_field = valid.clone();
        unknown_field.extend_from_slice(&[0x18, 0x01]);
        assert!(matches!(
            Keypair::from_protobuf_bytes(&unknown_field),
            Err(SecretKeyError::InvalidLength { .. })
        ));

        let mut reordered = valid[2..].to_vec();
        reordered.extend_from_slice(&valid[..2]);
        assert_eq!(
            Keypair::from_protobuf_bytes(&reordered),
            Err(SecretKeyError::InvalidFieldTag {
                expected: 0x08,
                found: Some(0x12)
            })
        );

        assert_eq!(
            Keypair::from_protobuf_bytes(&private_key(&[0x81, 0x00], &[25u8; 32])),
            Err(SecretKeyError::Varint(VarintError::NonCanonical))
        );
        let mut long_length = alloc::vec![0x08, 0x01, 0x12, 0xc0, 0x00];
        long_length.extend_from_slice(&[25u8; 64]);
        assert_eq!(
            Keypair::from_protobuf_bytes(&long_length),
            Err(SecretKeyError::Varint(VarintError::NonCanonical))
        );

        assert_eq!(
            Keypair::from_protobuf_bytes(&private_key(&[0x07], &[25u8; 32])),
            Err(SecretKeyError::UnknownKeyType(7))
        );
        assert_eq!(
            Keypair::from_protobuf_bytes(&private_key(&[0x02], &[25u8; 32])),
            Err(SecretKeyError::UnsupportedKeyType(KeyType::Secp256k1))
        );
        assert_eq!(
            Keypair::from_protobuf_bytes(&[]),
            Err(SecretKeyError::InvalidFieldTag {
                expected: 0x08,
                found: None
            })
        );
    }

    #[test]
    fn raw_32_byte_seeds_are_not_private_key_protobufs() {
        assert_eq!(
            Keypair::from_protobuf_bytes(&[0u8; 32]),
            Err(SecretKeyError::InvalidFieldTag {
                expected: 0x08,
                found: Some(0)
            })
        );
        assert_eq!(
            Keypair::from_protobuf_bytes(&[0x08; 32]),
            Err(SecretKeyError::UnknownKeyType(8))
        );
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn hybrid_private_keys_need_the_pq_feature() {
        assert_eq!(
            Keypair::from_protobuf_bytes(&private_key(&[0xd1, 0xa0, 0x01], &[26u8; 64])),
            Err(SecretKeyError::UnsupportedKeyType(
                KeyType::HybridEd25519MlDsa65
            ))
        );
    }

    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_private_key_is_the_70_byte_protobuf() {
        let mut seed = [0u8; crate::HYBRID_SEED_LENGTH];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let keypair = Keypair::from(crate::HybridKeypair::from_seed_bytes(seed));
        let encoded = keypair.to_protobuf_bytes();
        assert_eq!(encoded.len(), 70);
        assert_eq!(*encoded, private_key(&[0xd1, 0xa0, 0x01], &seed));
        let decoded = Keypair::from_protobuf_bytes(&encoded).expect("decodes");
        assert_eq!(decoded, keypair);
        assert_eq!(
            decoded.sign(b"m").expect("signs"),
            keypair.sign(b"m").expect("signs")
        );

        for len in [32, 63, 65] {
            assert_eq!(
                Keypair::from_protobuf_bytes(&private_key(
                    &[0xd1, 0xa0, 0x01],
                    &alloc::vec![1u8; len]
                )),
                Err(SecretKeyError::InvalidKeyLength {
                    key_type: KeyType::HybridEd25519MlDsa65,
                    actual: len
                })
            );
        }
    }
}
