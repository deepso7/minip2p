use alloc::vec::Vec;
use core::fmt;
use thiserror::Error;

use crate::peer_id::{read_uvarint, uvarint_len, write_uvarint};

#[cfg(feature = "ed25519")]
use ed25519_dalek::{Signature, VerifyingKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
#[non_exhaustive]
/// Key type values used by libp2p key protobuf wrappers.
///
/// `#[non_exhaustive]`: matches outside this crate need a wildcard arm.
pub enum KeyType {
    /// RSA key (protobuf field value 0).
    Rsa = 0,
    /// Ed25519 key (protobuf field value 1).
    Ed25519 = 1,
    /// Secp256k1 key (protobuf field value 2).
    Secp256k1 = 2,
    /// ECDSA key (protobuf field value 3).
    Ecdsa = 3,
    /// RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite key (protobuf field
    /// value `0x5051`, a private-use value outside libp2p's assigned range).
    ///
    /// Decodes in every build; verifying and signing need the `pq` feature,
    /// and without it fail as an unsupported key type.
    HybridEd25519MlDsa65 = 0x5051,
}

/// Converts a protobuf key type integer to the corresponding `KeyType` variant.
impl TryFrom<u64> for KeyType {
    type Error = PublicKeyError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Rsa),
            1 => Ok(Self::Ed25519),
            2 => Ok(Self::Secp256k1),
            3 => Ok(Self::Ecdsa),
            0x5051 => Ok(Self::HybridEd25519MlDsa65),
            _ => Err(PublicKeyError::UnknownKeyType(value)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// libp2p `PublicKey` protobuf wrapper.
///
/// `data` is key-type-specific encoded key bytes.
pub struct PublicKey {
    key_type: KeyType,
    data: Vec<u8>,
}

impl PublicKey {
    /// Creates a new public key wrapper.
    pub fn new(key_type: KeyType, data: Vec<u8>) -> Self {
        Self { key_type, data }
    }

    /// Returns the protobuf key type value.
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Returns the raw key bytes stored in the protobuf `Data` field.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Encodes this key as deterministic protobuf bytes.
    ///
    /// Encoding order is fixed: field `Type` (tag 1), then `Data` (tag 2).
    pub fn encode_protobuf(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(1 + 1 + 1 + uvarint_len(self.data.len() as u64) + self.data.len());
        out.push(0x08);
        write_uvarint(self.key_type as u64, &mut out);
        out.push(0x12);
        write_uvarint(self.data.len() as u64, &mut out);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decodes a deterministic libp2p `PublicKey` protobuf byte sequence.
    pub fn decode_protobuf(input: &[u8]) -> Result<Self, PublicKeyError> {
        if input.is_empty() {
            return Err(PublicKeyError::EmptyInput);
        }

        let mut idx = 0usize;
        if input.get(idx).copied() != Some(0x08) {
            return Err(PublicKeyError::InvalidFieldTag {
                expected: 0x08,
                found: input.get(idx).copied(),
            });
        }

        idx += 1;
        let remaining = input.get(idx..).ok_or(PublicKeyError::InvalidLength {
            expected_total: idx,
            actual_total: input.len(),
        })?;
        let (key_type_raw, used) = read_uvarint(remaining).map_err(PublicKeyError::Varint)?;
        idx += used;
        let key_type = KeyType::try_from(key_type_raw)?;

        if input.get(idx).copied() != Some(0x12) {
            return Err(PublicKeyError::InvalidFieldTag {
                expected: 0x12,
                found: input.get(idx).copied(),
            });
        }

        idx += 1;
        let remaining = input.get(idx..).ok_or(PublicKeyError::InvalidLength {
            expected_total: idx,
            actual_total: input.len(),
        })?;
        let (data_len, used) = read_uvarint(remaining).map_err(PublicKeyError::Varint)?;
        idx += used;

        let data_len: usize = match data_len.try_into() {
            Ok(data_len) => data_len,
            Err(_) => return Err(PublicKeyError::LengthOverflow),
        };
        let expected_total = idx
            .checked_add(data_len)
            .ok_or(PublicKeyError::LengthOverflow)?;

        if expected_total != input.len() {
            return Err(PublicKeyError::InvalidLength {
                expected_total,
                actual_total: input.len(),
            });
        }

        let data = input.get(idx..).ok_or(PublicKeyError::InvalidLength {
            expected_total,
            actual_total: input.len(),
        })?;

        Ok(Self {
            key_type,
            data: data.to_vec(),
        })
    }

    /// Returns the signature length this key's verifier accepts, or `None`
    /// when this build cannot verify the key type.
    pub fn expected_signature_len(&self) -> Option<usize> {
        match self.key_type {
            #[cfg(feature = "ed25519")]
            KeyType::Ed25519 => Some(64),
            #[cfg(feature = "pq")]
            KeyType::HybridEd25519MlDsa65 => Some(crate::HYBRID_SIGNATURE_LENGTH),
            _ => None,
        }
    }

    /// Returns whether signatures under this key resist a quantum attacker.
    ///
    /// A property of the key type: [`KeyType::HybridEd25519MlDsa65`] is
    /// post-quantum even in builds that cannot verify it.
    pub fn is_pq(&self) -> bool {
        self.key_type == KeyType::HybridEd25519MlDsa65
    }

    /// Verifies `signature` over `message` against this public key.
    ///
    /// Supports Ed25519 and, with the `pq` feature, the RFC 10073
    /// `id-MLDSA65-Ed25519-SHA512` composite, which accepts a signature only
    /// when both its Ed25519 and ML-DSA-65 halves verify. A signature of the
    /// wrong length fails with [`VerifyError::InvalidSignatureLength`].
    #[cfg(feature = "ed25519")]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        match self.key_type {
            KeyType::Ed25519 => {
                let public_key_bytes: &[u8; 32] = match self.data.as_slice().try_into() {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        return Err(VerifyError::InvalidEd25519PublicKeyLength {
                            actual: self.data.len(),
                        });
                    }
                };
                let verifying_key = match VerifyingKey::from_bytes(public_key_bytes) {
                    Ok(key) => key,
                    Err(_) => return Err(VerifyError::InvalidEd25519PublicKey),
                };

                let Ok(signature) = <&[u8; 64]>::try_from(signature) else {
                    return Err(VerifyError::InvalidSignatureLength {
                        expected: 64,
                        actual: signature.len(),
                    });
                };
                let signature = Signature::from_bytes(signature);

                if verifying_key.verify_strict(message, &signature).is_err() {
                    Err(VerifyError::InvalidSignature)
                } else {
                    Ok(())
                }
            }
            #[cfg(feature = "pq")]
            KeyType::HybridEd25519MlDsa65 => crate::hybrid::verify(&self.data, message, signature),
            other => Err(VerifyError::UnsupportedKeyType(other)),
        }
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}:", self.key_type)?;
        for byte in &self.data {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

impl fmt::LowerHex for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.data {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

/// Errors from decoding a libp2p public key protobuf.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PublicKeyError {
    #[error("public key protobuf input is empty")]
    EmptyInput,
    #[error("invalid protobuf field tag: expected 0x{expected:02x}, found {found:?}")]
    InvalidFieldTag { expected: u8, found: Option<u8> },
    #[error("invalid protobuf varint: {0}")]
    Varint(crate::peer_id::VarintError),
    #[error("unknown key type value: {0}")]
    UnknownKeyType(u64),
    #[error("protobuf length does not fit in usize")]
    LengthOverflow,
    #[error("invalid protobuf length: expected total {expected_total} bytes, got {actual_total}")]
    InvalidLength {
        expected_total: usize,
        actual_total: usize,
    },
}

/// Errors from signature verification.
#[cfg(feature = "ed25519")]
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VerifyError {
    #[error("signature verification is unsupported for key type {0:?}")]
    UnsupportedKeyType(KeyType),
    #[error("invalid ed25519 public key length: expected 32, got {actual}")]
    InvalidEd25519PublicKeyLength { actual: usize },
    #[error("invalid public key length: expected {expected}, got {actual}")]
    InvalidPublicKeyLength { expected: usize, actual: usize },
    #[error("invalid ed25519 public key bytes")]
    InvalidEd25519PublicKey,
    #[error("invalid signature length: expected {expected}, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },
    #[error("signature verification failed")]
    InvalidSignature,
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[cfg(feature = "ed25519")]
    use crate::Ed25519Keypair;
    use crate::test_util::decode_hex;

    #[test]
    fn encodes_and_decodes_public_key_protobuf() {
        let key = PublicKey::new(KeyType::Ed25519, vec![1, 2, 3, 4]);
        let encoded = key.encode_protobuf();
        assert_eq!(encoded, vec![0x08, 0x01, 0x12, 0x04, 1, 2, 3, 4]);

        let decoded = PublicKey::decode_protobuf(&encoded).expect("decode should succeed");
        assert_eq!(decoded, key);
    }

    #[test]
    fn decodes_spec_ed25519_public_key() {
        let encoded =
            decode_hex("080112201ed1e8fae2c4a144b8be8fd4b47bf3d3b34b871c3cacf6010f0e42d474fce27e");

        let key = PublicKey::decode_protobuf(&encoded).expect("must decode");
        assert_eq!(key.key_type(), KeyType::Ed25519);
        assert_eq!(key.encode_protobuf(), encoded);
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn verifies_ed25519_signature() {
        let keypair = Ed25519Keypair::from_secret_key_bytes([9u8; 32]);
        let message = b"minip2p-signature";
        let signature = keypair.sign(message);

        keypair
            .public_key()
            .verify(message, &signature)
            .expect("signature must verify");
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn rejects_tampered_ed25519_signature() {
        let keypair = Ed25519Keypair::from_secret_key_bytes([11u8; 32]);
        let message = b"minip2p-signature";
        let mut signature = keypair.sign(message);
        signature[0] ^= 0x01;

        let err = keypair
            .public_key()
            .verify(message, &signature)
            .expect_err("tampered signature must fail");
        assert_eq!(err, VerifyError::InvalidSignature);
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn rejects_unsupported_key_type_for_verification() {
        let key = PublicKey::new(KeyType::Rsa, vec![1, 2, 3, 4]);
        let err = key
            .verify(b"msg", &[0u8; 64])
            .expect_err("unsupported key type must fail");

        assert_eq!(err, VerifyError::UnsupportedKeyType(KeyType::Rsa));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn rejects_wrong_length_signature() {
        let keypair = Ed25519Keypair::from_secret_key_bytes([12u8; 32]);
        let signature = keypair.sign(b"msg");

        let err = keypair
            .public_key()
            .verify(b"msg", &signature[..63])
            .expect_err("short signature must fail");
        assert_eq!(
            err,
            VerifyError::InvalidSignatureLength {
                expected: 64,
                actual: 63
            }
        );
    }

    #[test]
    fn expected_signature_len_follows_key_type() {
        let rsa = PublicKey::new(KeyType::Rsa, vec![1, 2, 3, 4]);
        assert_eq!(rsa.expected_signature_len(), None);
        assert!(!rsa.is_pq());
        #[cfg(feature = "ed25519")]
        assert_eq!(
            PublicKey::new(KeyType::Ed25519, vec![0; 32]).expected_signature_len(),
            Some(64)
        );
    }

    #[test]
    fn decodes_hybrid_public_key_in_every_build() {
        let key = PublicKey::new(KeyType::HybridEd25519MlDsa65, vec![7; 1_984]);
        let encoded = key.encode_protobuf();
        assert_eq!(encoded.len(), 1_991);
        assert_eq!(&encoded[..6], &[0x08, 0xd1, 0xa0, 0x01, 0x12, 0xc0]);
        assert_eq!(PublicKey::decode_protobuf(&encoded), Ok(key.clone()));
        assert!(key.is_pq());
    }

    #[cfg(all(feature = "ed25519", not(feature = "pq")))]
    #[test]
    fn hybrid_keys_verify_only_with_the_pq_feature() {
        let key = PublicKey::new(KeyType::HybridEd25519MlDsa65, vec![7; 1_984]);
        assert_eq!(key.expected_signature_len(), None);
        assert_eq!(
            key.verify(b"msg", &[0; 3_373]),
            Err(VerifyError::UnsupportedKeyType(
                KeyType::HybridEd25519MlDsa65
            ))
        );
    }
}
