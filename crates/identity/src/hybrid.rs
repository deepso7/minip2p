//! RFC 10073 composite `id-MLDSA65-Ed25519-SHA512` host keys.
//!
//! Every encoding puts the ML-DSA-65 component first, as RFC 10073 does:
//!
//! - public key: `ml_dsa_65_pk (1,952 B) || ed25519_pk (32 B)` = 1,984 B;
//! - signature: `ml_dsa_65_sig (3,309 B) || ed25519_sig (64 B)` = 3,373 B;
//! - private seed: `ml_dsa_65_seed (32 B) || ed25519_seed (32 B)` = 64 B.
//!
//! Both components sign the same domain-separated message representative
//! `M' = Prefix || Label || 0x00 || SHA-512(message)` (an empty application
//! context), ML-DSA-65 with `Label` as its FIPS 204 context string. A
//! signature verifies only when both component signatures do.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, TryCryptoRng};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{KeyType, PeerId, PublicKey, SignError, VerifyError};

/// Length of a composite public key: ML-DSA-65 (1,952 B) then Ed25519 (32 B).
pub const HYBRID_PUBLIC_KEY_LENGTH: usize = 1_984;

/// Length of a composite signature: ML-DSA-65 (3,309 B) then Ed25519 (64 B).
pub const HYBRID_SIGNATURE_LENGTH: usize = 3_373;

/// Length of a composite private seed: the ML-DSA-65 seed (32 B) then the
/// Ed25519 seed (32 B).
pub const HYBRID_SEED_LENGTH: usize = 64;

const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;
const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;
const COMPONENT_SEED_LENGTH: usize = 32;

/// RFC 10073 §2.2 message representative prefix.
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 §6 label for `id-MLDSA65-Ed25519-SHA512`.
const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Length of `M'` with an empty context: prefix, label, `len(ctx) = 0`, and
/// the 64-byte SHA-512 pre-hash.
const MESSAGE_REPRESENTATIVE_LENGTH: usize = PREFIX.len() + LABEL.len() + 1 + 64;

/// Domain separator for [`HybridKeypair::webtransport_hkdf_ikm`].
const WEBTRANSPORT_IKM_DOMAIN: &[u8] = b"minip2p-webtransport-ikm";

/// An RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite keypair.
///
/// Holds the 64-byte private seed and the ML-DSA-65 and Ed25519 signing keys
/// derived from it once, behind an [`Arc`], so cloning is `O(1)`. Secret
/// material is wiped on drop of the last clone. There is deliberately no
/// accessor for either component key: a component key must never sign on
/// its own or as part of another composite.
///
/// Equality compares public keys, and `Debug` prints the peer id, never
/// secret material.
#[derive(Clone)]
pub struct HybridKeypair {
    inner: Arc<HybridKeypairInner>,
}

struct HybridKeypairInner {
    seed: Zeroizing<[u8; HYBRID_SEED_LENGTH]>,
    ml_dsa: SigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
    public_key: Vec<u8>,
}

impl HybridKeypair {
    /// Restores a composite keypair from its 64-byte private seed,
    /// `ml_dsa_65_seed || ed25519_seed` (RFC 10073 §3.1 order).
    ///
    /// The seed must come from a previous composite key generation: neither
    /// half may ever be used as a standalone key or inside another composite.
    pub fn from_seed_bytes(seed: [u8; HYBRID_SEED_LENGTH]) -> Self {
        Self::from_seed(Zeroizing::new(seed))
    }

    /// Generates a composite keypair from 64 fresh bytes of `rng`.
    pub fn generate_with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; HYBRID_SEED_LENGTH]);
        rng.fill_bytes(&mut *seed);
        Self::from_seed(seed)
    }

    /// Generates a composite keypair using OS randomness.
    #[cfg(feature = "std")]
    pub fn generate() -> Self {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        Self::generate_with_rng(&mut rng)
    }

    fn from_seed(seed: Zeroizing<[u8; HYBRID_SEED_LENGTH]>) -> Self {
        let (ml_dsa_seed, ed25519_seed) = split_seed(&seed);
        let ml_dsa_seed = Zeroizing::new(ml_dsa::Seed::from(*ml_dsa_seed));
        let ml_dsa = SigningKey::<MlDsa65>::from_seed(&ml_dsa_seed);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);
        let mut public_key = Vec::with_capacity(HYBRID_PUBLIC_KEY_LENGTH);
        public_key.extend_from_slice(ml_dsa.expanded_key().verifying_key().encode().as_slice());
        public_key.extend_from_slice(ed25519.verifying_key().as_bytes());
        Self {
            inner: Arc::new(HybridKeypairInner {
                seed,
                ml_dsa,
                ed25519,
                public_key,
            }),
        }
    }

    /// Returns the 1,984-byte composite public key,
    /// `ml_dsa_65_pk || ed25519_pk`.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.inner.public_key
    }

    /// Returns this keypair's public key as a libp2p `PublicKey` wrapper.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyType::HybridEd25519MlDsa65, self.inner.public_key.clone())
    }

    /// Computes this keypair's peer id: a SHA-256 multihash, since the
    /// encoded key is too long to inline.
    pub fn peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.public_key())
    }

    /// Signs `message` deterministically: ML-DSA-65's deterministic variant
    /// and Ed25519, both over `M'`. Never draws randomness, so it is safe in
    /// sans-I/O code. Fails only if ML-DSA rejection sampling exhausts its
    /// bound, which a valid key practically never does.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let representative = message_representative(message);
        #[expect(
            clippy::map_err_ignore,
            reason = "ml-dsa's error is opaque and carries no detail to keep"
        )]
        let ml_dsa = self
            .inner
            .ml_dsa
            .expanded_key()
            .sign_deterministic(&representative, LABEL)
            .map_err(|_| SignError::Failed)?;
        Ok(self.combine(&ml_dsa, &representative))
    }

    /// Signs `message` with hedged ML-DSA-65 randomness from `rng` (FIPS 204
    /// randomized variant) and Ed25519, both over `M'`. Fails when `rng`
    /// fails or rejection sampling exhausts its bound.
    pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, SignError> {
        let representative = message_representative(message);
        #[expect(
            clippy::map_err_ignore,
            reason = "ml-dsa's error is opaque and carries no detail to keep"
        )]
        let ml_dsa = self
            .inner
            .ml_dsa
            .expanded_key()
            .sign_randomized(&representative, LABEL, rng)
            .map_err(|_| SignError::Failed)?;
        Ok(self.combine(&ml_dsa, &representative))
    }

    fn combine(
        &self,
        ml_dsa: &MlDsaSignature<MlDsa65>,
        representative: &[u8; MESSAGE_REPRESENTATIVE_LENGTH],
    ) -> Vec<u8> {
        let ed25519 = self.inner.ed25519.sign(representative);
        let mut signature = Vec::with_capacity(HYBRID_SIGNATURE_LENGTH);
        signature.extend_from_slice(ml_dsa.encode().as_slice());
        signature.extend_from_slice(&ed25519.to_bytes());
        signature
    }

    /// The 64-byte private seed, for canonical serialization.
    pub(crate) fn seed_bytes(&self) -> &[u8; HYBRID_SEED_LENGTH] {
        &self.inner.seed
    }

    /// `SHA-256("minip2p-webtransport-ikm" || ml_dsa_65_seed || ed25519_seed)`.
    pub(crate) fn webtransport_hkdf_ikm(&self) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(WEBTRANSPORT_IKM_DOMAIN);
        hasher.update(self.inner.seed.as_slice());
        let mut ikm = Zeroizing::new([0u8; 32]);
        ikm.copy_from_slice(&hasher.finalize());
        ikm
    }
}

impl PartialEq for HybridKeypair {
    fn eq(&self, other: &Self) -> bool {
        self.inner.public_key == other.inner.public_key
    }
}

impl Eq for HybridKeypair {}

impl fmt::Debug for HybridKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridKeypair({})", self.peer_id())
    }
}

/// Copies a composite seed's ML-DSA-65 and Ed25519 halves into wiped
/// buffers.
fn split_seed(
    seed: &[u8; HYBRID_SEED_LENGTH],
) -> (
    Zeroizing<[u8; COMPONENT_SEED_LENGTH]>,
    Zeroizing<[u8; COMPONENT_SEED_LENGTH]>,
) {
    let mut ml_dsa = Zeroizing::new([0u8; COMPONENT_SEED_LENGTH]);
    let mut ed25519 = Zeroizing::new([0u8; COMPONENT_SEED_LENGTH]);
    let (ml_dsa_half, ed25519_half) = seed.split_at(COMPONENT_SEED_LENGTH);
    for (out, byte) in ml_dsa.iter_mut().zip(ml_dsa_half) {
        *out = *byte;
    }
    for (out, byte) in ed25519.iter_mut().zip(ed25519_half) {
        *out = *byte;
    }
    (ml_dsa, ed25519)
}

/// RFC 10073 §4.2 `M' = Prefix || Label || len(ctx) || ctx || PH(M)` with an
/// empty `ctx` and `PH = SHA-512`.
fn message_representative(message: &[u8]) -> [u8; MESSAGE_REPRESENTATIVE_LENGTH] {
    let mut representative = [0u8; MESSAGE_REPRESENTATIVE_LENGTH];
    let (prefix, rest) = representative.split_at_mut(PREFIX.len());
    prefix.copy_from_slice(PREFIX);
    let (label, rest) = rest.split_at_mut(LABEL.len());
    label.copy_from_slice(LABEL);
    let (_context_len, digest) = rest.split_at_mut(1);
    digest.copy_from_slice(&Sha512::digest(message));
    representative
}

/// Returns whether `bytes` encodes a canonical Ed25519 y-coordinate (`y < 2^255 - 19`).
fn is_canonical_ed25519_encoding(bytes: &[u8; 32]) -> bool {
    let [first, middle @ .., last] = *bytes;
    let high_y_bits_all_ones = (last & 0x7f) == 0x7f && middle == [0xff; 30];
    !(high_y_bits_all_ones && first >= 0xed)
}

/// Verifies a composite signature: exact lengths, then Ed25519 (the cheap
/// filter), then ML-DSA-65. Both must pass.
pub(crate) fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    if public_key.len() != HYBRID_PUBLIC_KEY_LENGTH {
        return Err(VerifyError::InvalidPublicKeyLength {
            expected: HYBRID_PUBLIC_KEY_LENGTH,
            actual: public_key.len(),
        });
    }
    if signature.len() != HYBRID_SIGNATURE_LENGTH {
        return Err(VerifyError::InvalidSignatureLength {
            expected: HYBRID_SIGNATURE_LENGTH,
            actual: signature.len(),
        });
    }
    let (ml_dsa_key, ed25519_key) = public_key.split_at(ML_DSA_65_PUBLIC_KEY_LENGTH);
    let (ml_dsa_signature, ed25519_signature) = signature.split_at(ML_DSA_65_SIGNATURE_LENGTH);
    let representative = message_representative(message);

    let ed25519_key = <&[u8; 32]>::try_from(ed25519_key)
        .ok()
        .filter(|bytes| is_canonical_ed25519_encoding(bytes))
        .and_then(|bytes| ed25519_dalek::VerifyingKey::from_bytes(bytes).ok())
        .ok_or(VerifyError::InvalidEd25519PublicKey)?;
    let ed25519_signature = <&[u8; 64]>::try_from(ed25519_signature)
        .map(ed25519_dalek::Signature::from_bytes)
        .ok()
        .ok_or(VerifyError::InvalidSignature)?;
    if ed25519_key
        .verify_strict(&representative, &ed25519_signature)
        .is_err()
    {
        return Err(VerifyError::InvalidSignature);
    }

    let ml_dsa_key = EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_key)
        .ok()
        .map(|encoded| VerifyingKey::<MlDsa65>::decode(&encoded))
        .ok_or(VerifyError::InvalidSignature)?;
    let ml_dsa_signature = MlDsaSignature::<MlDsa65>::try_from(ml_dsa_signature)
        .ok()
        .ok_or(VerifyError::InvalidSignature)?;
    if ml_dsa_key.verify_with_context(&representative, LABEL, &ml_dsa_signature) {
        Ok(())
    } else {
        Err(VerifyError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::test_util::decode_hex;
    use crate::{Ed25519Keypair, Keypair};

    /// The RFC 10073 Appendix E `id-MLDSA65-Ed25519-SHA512` vector, one hex
    /// value per line: message, public key, private key, empty-context
    /// signature.
    const RFC_10073_VECTOR: &str = include_str!("../testdata/rfc10073-mldsa65-ed25519.hex");

    struct Vector {
        message: Vec<u8>,
        public_key: Vec<u8>,
        seed: [u8; HYBRID_SEED_LENGTH],
        signature: Vec<u8>,
    }

    fn vector() -> Vector {
        let mut lines = RFC_10073_VECTOR.lines().map(decode_hex);
        let mut next = || lines.next().expect("vector line");
        let message = next();
        let public_key = next();
        let seed = next().try_into().expect("64-byte private key");
        let signature = next();
        Vector {
            message,
            public_key,
            seed,
            signature,
        }
    }

    fn keypair(seed: u8) -> HybridKeypair {
        HybridKeypair::from_seed_bytes([seed; HYBRID_SEED_LENGTH])
    }

    fn flip_bit(bytes: &[u8], index: usize) -> Vec<u8> {
        let mut flipped = bytes.to_vec();
        flipped[index] ^= 0x01;
        flipped
    }

    #[test]
    fn rfc_10073_vector_keys_are_ml_dsa_first() {
        let vector = vector();
        assert_eq!(
            vector.message,
            b"The quick brown fox jumps over the lazy dog."
        );
        assert_eq!(vector.public_key.len(), HYBRID_PUBLIC_KEY_LENGTH);
        assert_eq!(vector.signature.len(), HYBRID_SIGNATURE_LENGTH);

        let keypair = HybridKeypair::from_seed_bytes(vector.seed);
        assert_eq!(keypair.public_key_bytes(), vector.public_key.as_slice());

        let (ml_dsa_seed, ed25519_seed) = vector.seed.split_at(32);
        let ml_dsa = SigningKey::<MlDsa65>::from_seed(
            &ml_dsa::Seed::try_from(ml_dsa_seed).expect("32-byte seed"),
        );
        let ed25519 =
            ed25519_dalek::SigningKey::from_bytes(ed25519_seed.try_into().expect("32-byte seed"));
        assert_eq!(
            &vector.public_key[..ML_DSA_65_PUBLIC_KEY_LENGTH],
            ml_dsa.expanded_key().verifying_key().encode().as_slice()
        );
        assert_eq!(
            &vector.public_key[ML_DSA_65_PUBLIC_KEY_LENGTH..],
            ed25519.verifying_key().as_bytes()
        );
    }

    #[test]
    fn rfc_10073_vector_signature_is_ml_dsa_first_and_verifies() {
        let vector = vector();
        let public_key = PublicKey::new(KeyType::HybridEd25519MlDsa65, vector.public_key.clone());
        public_key
            .verify(&vector.message, &vector.signature)
            .expect("RFC 10073 signature verifies");

        let representative = message_representative(&vector.message);
        let (ml_dsa_key, ed25519_key) = vector.public_key.split_at(ML_DSA_65_PUBLIC_KEY_LENGTH);
        let (ml_dsa_signature, ed25519_signature) =
            vector.signature.split_at(ML_DSA_65_SIGNATURE_LENGTH);
        let ed25519_key =
            ed25519_dalek::VerifyingKey::from_bytes(ed25519_key.try_into().expect("32 bytes"))
                .expect("valid point");
        let ed25519_signature =
            ed25519_dalek::Signature::from_slice(ed25519_signature).expect("64 bytes");
        ed25519_key
            .verify_strict(&representative, &ed25519_signature)
            .expect("trailing 64 bytes are the Ed25519 signature over M'");
        let ml_dsa_key = VerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_key).expect("1,952 bytes"),
        );
        let ml_dsa_signature =
            MlDsaSignature::<MlDsa65>::try_from(ml_dsa_signature).expect("3,309 bytes");
        assert!(ml_dsa_key.verify_with_context(&representative, LABEL, &ml_dsa_signature));
    }

    #[test]
    fn rfc_10073_private_key_signs_what_its_public_key_verifies() {
        let vector = vector();
        let keypair = HybridKeypair::from_seed_bytes(vector.seed);
        let public_key = PublicKey::new(KeyType::HybridEd25519MlDsa65, vector.public_key);
        for message in [&b"minip2p fresh message"[..], &vector.message, b""] {
            let signature = keypair.sign(message).expect("signs");
            assert_eq!(signature.len(), HYBRID_SIGNATURE_LENGTH);
            public_key.verify(message, &signature).expect("verifies");
        }
    }

    #[test]
    fn message_representative_matches_rfc_10073_layout() {
        let representative = message_representative(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut expected =
            b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-Ed25519-SHA512\0".to_vec();
        expected.extend_from_slice(&Sha512::digest([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]));
        assert_eq!(representative.as_slice(), expected.as_slice());
        assert_eq!(
            &representative[63..],
            decode_hex(
                "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f\
                 202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
            )
            .as_slice()
        );
    }

    #[test]
    fn signing_is_deterministic_and_hedged_signing_verifies() {
        let keypair = keypair(1);
        let first = keypair.sign(b"payload").expect("signs");
        assert_eq!(first, keypair.sign(b"payload").expect("signs"));

        let mut rng = crate::test_util::TestRng::new(7);
        let hedged = keypair
            .sign_with_rng(b"payload", &mut rng)
            .expect("hedged signing");
        assert_ne!(hedged, first);
        keypair
            .public_key()
            .verify(b"payload", &hedged)
            .expect("hedged signature verifies");
    }

    #[test]
    fn single_bit_tamper_in_either_half_is_rejected() {
        let keypair = keypair(2);
        let public_key = keypair.public_key();
        let signature = keypair.sign(b"payload").expect("signs");
        for index in [
            0,
            ML_DSA_65_SIGNATURE_LENGTH - 1,
            ML_DSA_65_SIGNATURE_LENGTH,
            HYBRID_SIGNATURE_LENGTH - 1,
        ] {
            assert_eq!(
                public_key.verify(b"payload", &flip_bit(&signature, index)),
                Err(VerifyError::InvalidSignature),
                "signature bit {index}"
            );
        }
        for index in [
            0,
            ML_DSA_65_PUBLIC_KEY_LENGTH - 1,
            HYBRID_PUBLIC_KEY_LENGTH - 1,
        ] {
            let tampered = PublicKey::new(
                KeyType::HybridEd25519MlDsa65,
                flip_bit(keypair.public_key_bytes(), index),
            );
            tampered
                .verify(b"payload", &signature)
                .expect_err("a tampered key rejects the signature");
        }
    }

    #[test]
    fn components_do_not_verify_on_their_own() {
        let keypair = keypair(3);
        let signature = keypair.sign(b"payload").expect("signs");
        let (ml_dsa_key, ed25519_key) = keypair
            .public_key_bytes()
            .split_at(ML_DSA_65_PUBLIC_KEY_LENGTH);
        let (ml_dsa_signature, ed25519_signature) = signature.split_at(ML_DSA_65_SIGNATURE_LENGTH);

        let ed25519 = PublicKey::new(KeyType::Ed25519, ed25519_key.to_vec());
        assert_eq!(
            ed25519.verify(b"payload", ed25519_signature),
            Err(VerifyError::InvalidSignature)
        );

        let ml_dsa_key = VerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_key).expect("1,952 bytes"),
        );
        let ml_dsa_signature =
            MlDsaSignature::<MlDsa65>::try_from(ml_dsa_signature).expect("3,309 bytes");
        assert!(!ml_dsa_key.verify_with_context(b"payload", &[], &ml_dsa_signature));
        assert!(!ml_dsa_key.verify_with_context(b"payload", LABEL, &ml_dsa_signature));
    }

    #[test]
    fn substituted_components_are_rejected() {
        let (alice, mallory) = (keypair(4), keypair(5));
        let alice_signature = alice.sign(b"payload").expect("signs");
        let mallory_signature = mallory.sign(b"payload").expect("signs");

        let mut mixed_key = mallory.public_key_bytes()[..ML_DSA_65_PUBLIC_KEY_LENGTH].to_vec();
        mixed_key.extend_from_slice(&alice.public_key_bytes()[ML_DSA_65_PUBLIC_KEY_LENGTH..]);
        let mixed_key = PublicKey::new(KeyType::HybridEd25519MlDsa65, mixed_key);
        for signature in [&alice_signature, &mallory_signature] {
            assert_eq!(
                mixed_key.verify(b"payload", signature),
                Err(VerifyError::InvalidSignature)
            );
        }

        let mut mixed_signature = mallory_signature[..ML_DSA_65_SIGNATURE_LENGTH].to_vec();
        mixed_signature.extend_from_slice(&alice_signature[ML_DSA_65_SIGNATURE_LENGTH..]);
        assert_eq!(
            alice.public_key().verify(b"payload", &mixed_signature),
            Err(VerifyError::InvalidSignature)
        );

        let classical = Ed25519Keypair::from_secret_key_bytes([5; 32]);
        let mut ed25519_swapped = alice.public_key_bytes()[..ML_DSA_65_PUBLIC_KEY_LENGTH].to_vec();
        ed25519_swapped.extend_from_slice(&classical.public_key_bytes());
        let ed25519_swapped = PublicKey::new(KeyType::HybridEd25519MlDsa65, ed25519_swapped);
        assert_eq!(
            ed25519_swapped.verify(b"payload", &alice_signature),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn signatures_do_not_replay_across_messages_or_key_types() {
        let keypair = keypair(6);
        let signature = keypair.sign(b"/minip2p/purpose-a").expect("signs");
        assert_eq!(
            keypair
                .public_key()
                .verify(b"/minip2p/purpose-b", &signature),
            Err(VerifyError::InvalidSignature)
        );

        let classical = Keypair::from(Ed25519Keypair::from_secret_key_bytes([6; 32]));
        let classical_signature = classical.sign(b"/minip2p/purpose-a").expect("signs");
        assert_eq!(
            keypair
                .public_key()
                .verify(b"/minip2p/purpose-a", &classical_signature),
            Err(VerifyError::InvalidSignatureLength {
                expected: HYBRID_SIGNATURE_LENGTH,
                actual: 64
            })
        );
        assert_eq!(
            classical
                .public_key()
                .verify(b"/minip2p/purpose-a", &signature),
            Err(VerifyError::InvalidSignatureLength {
                expected: 64,
                actual: HYBRID_SIGNATURE_LENGTH
            })
        );
    }

    #[test]
    fn wrong_lengths_are_rejected_before_any_crypto() {
        let keypair = keypair(7);
        let signature = keypair.sign(b"payload").expect("signs");
        let short_key = PublicKey::new(
            KeyType::HybridEd25519MlDsa65,
            keypair.public_key_bytes()[1..].to_vec(),
        );
        assert_eq!(
            short_key.verify(b"payload", &signature),
            Err(VerifyError::InvalidPublicKeyLength {
                expected: HYBRID_PUBLIC_KEY_LENGTH,
                actual: HYBRID_PUBLIC_KEY_LENGTH - 1
            })
        );
        let mut long_signature = signature.clone();
        long_signature.push(0);
        assert_eq!(
            keypair.public_key().verify(b"payload", &long_signature),
            Err(VerifyError::InvalidSignatureLength {
                expected: HYBRID_SIGNATURE_LENGTH,
                actual: HYBRID_SIGNATURE_LENGTH + 1
            })
        );
    }

    #[test]
    fn keypair_wrapper_dispatches_to_the_composite() {
        let inner = keypair(8);
        let keypair = Keypair::from(inner.clone());
        assert_eq!(keypair.key_type(), KeyType::HybridEd25519MlDsa65);
        assert!(keypair.is_pq());
        assert!(keypair.public_key().is_pq());
        assert_eq!(
            keypair.public_key().expected_signature_len(),
            Some(HYBRID_SIGNATURE_LENGTH)
        );
        assert!(!keypair.peer_id().is_inline_public_key());
        assert_eq!(keypair.public_key().encode_protobuf().len(), 1_991);
        assert_eq!(keypair, Keypair::from(self::keypair(8)));
        assert_ne!(keypair, Keypair::from(self::keypair(9)));
        assert_eq!(
            format!("{keypair:?}"),
            format!("Keypair::HybridEd25519MlDsa65({})", keypair.peer_id())
        );
        assert_eq!(
            format!("{inner:?}"),
            format!("HybridKeypair({})", inner.peer_id())
        );
        assert_eq!(
            keypair.sign(b"x").expect("signs"),
            inner.sign(b"x").expect("signs")
        );
    }

    #[test]
    fn webtransport_ikm_hashes_the_domain_and_both_seeds() {
        let mut seed = [0u8; HYBRID_SEED_LENGTH];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let keypair = Keypair::from(HybridKeypair::from_seed_bytes(seed));
        let mut preimage = b"minip2p-webtransport-ikm".to_vec();
        preimage.extend_from_slice(&seed);
        assert_eq!(
            keypair.webtransport_hkdf_ikm().as_slice(),
            Sha256::digest(&preimage).as_slice()
        );
        assert_ne!(*keypair.webtransport_hkdf_ikm(), [0u8; 32]);
        let other = Keypair::from(HybridKeypair::from_seed_bytes([1; HYBRID_SEED_LENGTH]));
        assert_ne!(
            *keypair.webtransport_hkdf_ikm(),
            *other.webtransport_hkdf_ikm()
        );
    }

    #[test]
    fn noncanonical_ed25519_public_key_encoding_is_rejected() {
        let mut noncanonical_ed = [0xffu8; 32];
        noncanonical_ed[0] = 0xee;
        noncanonical_ed[31] = 0x7f;
        ed25519_dalek::VerifyingKey::from_bytes(&noncanonical_ed).expect("dalek accepts y = p + 1");

        let keypair = keypair(10);
        let mut pk_bytes = keypair.public_key().data().to_vec();
        pk_bytes[ML_DSA_65_PUBLIC_KEY_LENGTH..].copy_from_slice(&noncanonical_ed);
        let signature = keypair.sign(b"m").expect("signs");

        assert_eq!(
            verify(&pk_bytes, b"m", &signature),
            Err(VerifyError::InvalidEd25519PublicKey)
        );
    }
}
