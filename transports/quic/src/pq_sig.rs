//! ML-DSA-65 TLS 1.3 CertificateVerify signing for libp2p certificates.
//!
//! [`mldsa65_certified_key`] wraps a throwaway ML-DSA-65 certificate from
//! `minip2p-tls` and the signing key derived from its seed as a rustls
//! [`CertifiedKey`]. The signer offers only `mldsa65` (`0x0905`), signs with
//! pure, hedged ML-DSA-65 (FIPS 204 randomized variant, empty context, no
//! extra prehash, per `draft-ietf-tls-mldsa`), and draws its randomness from
//! rustls's `ring` provider, so the build needs no `aws-lc-rs`.
//!
//! The ML-DSA-65 key proves possession in CertificateVerify only; the peer's
//! identity is the RFC 10073 composite (or Ed25519) host key that signs this
//! certificate's SubjectPublicKeyInfo inside the libp2p extension.
//!
//! RustCrypto's `ml-dsa` has not had an independent security audit; see the
//! crate README's post-quantum section for the audit policy.

use std::sync::Arc;

use minip2p_identity::Keypair;
use ml_dsa::{MlDsa65, SigningKey as MlDsaSigningKey};
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use zeroize::Zeroizing;

use crate::{QuicBindError, QuicTlsStage};

/// The TLS `SignatureAlgorithm` byte of the `mldsa65` scheme (`0x0905`).
/// TLS 1.3 never sends it; rustls only reports it.
const ML_DSA_ALGORITHM: u8 = 0x09;

/// rustls's `ring` CSPRNG as the [`rand_core::TryCryptoRng`] `ml-dsa`
/// draws hedging randomness from.
struct RustlsRandom;

impl rand_core::TryRng for RustlsRandom {
    type Error = rustls::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(dst)?;
        Ok(())
    }
}

impl rand_core::TryCryptoRng for RustlsRandom {}

/// A throwaway ML-DSA-65 certificate key, signing TLS 1.3 CertificateVerify
/// with the `mldsa65` scheme only.
#[derive(Debug)]
pub(crate) struct MlDsa65SigningKey {
    key: Arc<MlDsaSigningKey<MlDsa65>>,
    spki: Vec<u8>,
}

impl SigningKey for MlDsa65SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ML_DSA_65)
            .then(|| Box::new(MlDsa65Signer(Arc::clone(&self.key))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(ML_DSA_ALGORITHM)
    }
}

/// Signs one CertificateVerify with pure, hedged ML-DSA-65.
#[derive(Debug)]
struct MlDsa65Signer(Arc<MlDsaSigningKey<MlDsa65>>);

impl Signer for MlDsa65Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let signature = self
            .0
            .expanded_key()
            .sign_randomized(message, b"", &mut RustlsRandom)
            .map_err(|error| rustls::Error::General(format!("ML-DSA-65 signing: {error}")))?;
        Ok(signature.encode().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ML_DSA_65
    }
}

/// A fresh ML-DSA-65 libp2p certificate for `keypair`, loaded for serving.
///
/// Built with [`CertifiedKey::new`] (rustls's `ring` key loader knows no
/// ML-DSA) and refused unless [`CertifiedKey::keys_match`] proves the
/// seed-derived signer key matches the certificate's SubjectPublicKeyInfo.
pub(crate) fn mldsa65_certified_key(keypair: &Keypair) -> Result<Arc<CertifiedKey>, QuicBindError> {
    let (cert, seed) =
        minip2p_tls::generate_mldsa65_certificate(keypair).map_err(QuicBindError::Certificate)?;
    mldsa65_certified_key_from_parts(cert, seed)
}

/// Pairs `cert` with the ML-DSA-65 signer derived from `seed`, checking that
/// the seed-derived SPKI matches the certificate's SPKI.
fn mldsa65_certified_key_from_parts(
    cert: Vec<u8>,
    seed: Zeroizing<[u8; 32]>,
) -> Result<Arc<CertifiedKey>, QuicBindError> {
    let seed = Zeroizing::new(ml_dsa::Seed::from(*seed));
    let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
    let encoded_vk = signing_key.expanded_key().verifying_key().encode();
    let spki = minip2p_tls::encode_mldsa65_spki(encoded_vk.as_slice())
        .map_err(QuicBindError::Certificate)?;
    let key = MlDsa65SigningKey {
        key: Arc::new(signing_key),
        spki,
    };
    let certified = CertifiedKey::new(vec![CertificateDer::from(cert)], Arc::new(key));
    certified
        .keys_match()
        .map_err(|error| QuicBindError::tls(QuicTlsStage::LoadCertificate, error))?;
    Ok(Arc::new(certified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatched_seed_is_rejected_by_keys_match() {
        let keypair = Keypair::generate_hybrid();
        let (cert, mut seed) =
            minip2p_tls::generate_mldsa65_certificate(&keypair).expect("mldsa cert");
        mldsa65_certified_key_from_parts(cert.clone(), seed.clone()).expect("matching seed");
        seed[0] ^= 0x01;
        let error = mldsa65_certified_key_from_parts(cert, seed).expect_err("mismatched seed");
        assert!(
            matches!(
                error,
                QuicBindError::Tls {
                    stage: QuicTlsStage::LoadCertificate,
                    ..
                }
            ),
            "{error:?}"
        );
    }
}
