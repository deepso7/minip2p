//! Certificate generation per the libp2p TLS spec.
//!
//! Generates a self-signed X.509 certificate with an embedded libp2p Public
//! Key Extension. The certificate uses an ephemeral ECDSA P-256 key for
//! signing, while the libp2p host identity (a [`Keypair`]) is carried in the
//! extension.
//!
//! The core function [`generate_certificate_with_rng`] is `no_std + alloc`
//! compatible — the caller provides the validity period and CSPRNG. The
//! [`generate_certificate`] convenience wrapper (requires `std`) fills in
//! OS randomness and a validity window from one hour ago to 100 years out.
//!
//! With the `pq` feature, [`generate_mldsa65_certificate_with_rng`] (and its
//! `std` wrapper [`generate_mldsa65_certificate`]) builds the same libp2p
//! certificate around a throwaway ML-DSA-65 key instead (RFC 9881).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use der::Encode;
use minip2p_identity::Keypair;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate;
use rand_core::CryptoRng;
use spki::{EncodePublicKey, SubjectPublicKeyInfoOwned};
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::ext::{Criticality, Extension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
#[cfg(feature = "pq")]
use zeroize::Zeroizing;

use crate::{SIGNATURE_PREFIX, TlsError};

/// Generates a libp2p TLS certificate from a host keypair using OS
/// randomness and a validity window from one hour ago to 100 years from now.
///
/// NotBefore is backdated (as go-libp2p does) because verifiers reject a
/// certificate that is not yet valid: without the margin, a peer whose clock
/// runs slightly behind ours would reject a freshly generated certificate.
///
/// This is a convenience wrapper around [`generate_certificate_with_rng`].
///
/// Returns `(cert_der, private_key_der)` where `cert_der` is the DER-encoded
/// X.509 certificate and `private_key_der` is the DER-encoded PKCS#8
/// ephemeral private key.
#[cfg(feature = "std")]
pub fn generate_certificate(keypair: &Keypair) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
    let validity = default_validity()?;
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_certificate_with_rng(keypair, validity, &mut rng)
}

/// Generates a libp2p TLS certificate from a host keypair.
///
/// `no_std + alloc` compatible — the caller provides the certificate validity
/// period and a CSPRNG source.
///
/// Returns `(cert_der, private_key_der)` where `cert_der` is the DER-encoded
/// X.509 certificate and `private_key_der` is the DER-encoded PKCS#8
/// ephemeral private key.
pub fn generate_certificate_with_rng(
    keypair: &Keypair,
    validity: Validity,
    rng: &mut (impl CryptoRng + ?Sized),
) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
    build_certificate(keypair, validity, rng, &[])
}

/// Generates a libp2p TLS certificate whose own key is a fresh, throwaway
/// ML-DSA-65 key (RFC 9881), using OS randomness and the same validity
/// window as [`generate_certificate`].
///
/// Returns `(cert_der, ml_dsa_seed)`: the DER-encoded X.509 certificate and
/// the 32-byte FIPS 204 seed of its key, wiped on drop. See
/// [`generate_mldsa65_certificate_with_rng`].
#[cfg(all(feature = "std", feature = "pq"))]
pub fn generate_mldsa65_certificate(
    keypair: &Keypair,
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_DSA_SEED_LENGTH]>), TlsError> {
    let validity = default_validity()?;
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_mldsa65_certificate_with_rng(keypair, validity, &mut rng)
}

/// Generates a libp2p TLS certificate whose own key is a fresh, throwaway
/// ML-DSA-65 key.
///
/// The certificate's SubjectPublicKeyInfo is RFC 9881's: algorithm
/// `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`) with absent parameters and the
/// 1,952-byte public key as an octet-aligned `BIT STRING`. The libp2p
/// extension carries `keypair`'s signature over
/// `"libp2p-tls-handshake:" || SPKI_DER`, exactly as for
/// [`generate_certificate_with_rng`], and the certificate is self-signed with
/// pure ML-DSA-65 (hedged with `rng`, empty FIPS 204 context).
///
/// `no_std + alloc` compatible. Returns `(cert_der, ml_dsa_seed)`: the
/// DER-encoded certificate and the 32-byte FIPS 204 seed of its key, wiped on
/// drop, from which a TLS stack derives the signing key for
/// CertificateVerify.
#[cfg(feature = "pq")]
pub fn generate_mldsa65_certificate_with_rng(
    keypair: &Keypair,
    validity: Validity,
    rng: &mut (impl CryptoRng + ?Sized),
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_DSA_SEED_LENGTH]>), TlsError> {
    build_mldsa65_certificate(keypair, validity, rng, &[])
}

/// Encodes a raw 1,952-byte ML-DSA-65 public key as an RFC 9881 DER
/// `SubjectPublicKeyInfo`.
#[cfg(feature = "pq")]
pub fn encode_mldsa65_spki(public_key: &[u8]) -> Result<Vec<u8>, TlsError> {
    use der::asn1::BitString;

    fn gen_err(e: impl core::fmt::Display) -> TlsError {
        TlsError::CertificateGeneration(format!("{e}"))
    }

    if public_key.len() != crate::verify::ML_DSA_65_PUBLIC_KEY_LENGTH {
        return Err(TlsError::InvalidPublicKey(format!(
            "ML-DSA-65 public key must be {} bytes, got {}",
            crate::verify::ML_DSA_65_PUBLIC_KEY_LENGTH,
            public_key.len()
        )));
    }
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: crate::verify::ml_dsa_65_algorithm(),
        subject_public_key: BitString::from_bytes(public_key).map_err(gen_err)?,
    };
    spki.to_der().map_err(gen_err)
}

/// Builds an ML-DSA-65 libp2p certificate carrying `extra_extensions` after
/// the libp2p extension, like [`build_certificate`].
#[cfg(feature = "pq")]
pub(crate) fn build_mldsa65_certificate(
    keypair: &Keypair,
    validity: Validity,
    rng: &mut (impl CryptoRng + ?Sized),
    extra_extensions: &[Extension],
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_DSA_SEED_LENGTH]>), TlsError> {
    use der::asn1::BitString;
    use ml_dsa::{MlDsa65, SigningKey as MlDsaSigningKey};

    fn gen_err(e: impl core::fmt::Display) -> TlsError {
        TlsError::CertificateGeneration(format!("{e}"))
    }

    let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_LENGTH]);
    rng.fill_bytes(&mut *seed);
    let ml_dsa_seed = Zeroizing::new(ml_dsa::Seed::from(*seed));
    let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_dsa_seed);
    let encoded_key = signing_key.expanded_key().verifying_key().encode();
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: crate::verify::ml_dsa_65_algorithm(),
        subject_public_key: BitString::from_bytes(encoded_key.as_slice()).map_err(gen_err)?,
    };
    let signer = MlDsa65CertificateKey(MlDsa65PublicKey(spki.clone()));
    let spki_der = spki.to_der().map_err(gen_err)?;

    let mut builder = libp2p_certificate_builder(keypair, validity, &spki_der, spki)?;
    for extension in extra_extensions {
        builder.add_extension(extension.clone()).map_err(gen_err)?;
    }
    let tbs_der = builder.finalize(&signer).map_err(gen_err)?;
    let signature = signing_key
        .expanded_key()
        .sign_randomized(&tbs_der, b"", rng)
        .map_err(gen_err)?;
    let signature = BitString::from_bytes(signature.encode().as_slice()).map_err(gen_err)?;
    let cert = builder.assemble(signature, &signer).map_err(gen_err)?;
    Ok((cert.to_der().map_err(gen_err)?, seed))
}

/// Bytes of a FIPS 204 ML-DSA key-generation seed.
#[cfg(feature = "pq")]
const ML_DSA_SEED_LENGTH: usize = 32;

/// A certificate builder over `spki` with the libp2p extension: `keypair`'s
/// signature over `"libp2p-tls-handshake:" || spki_der`.
pub(crate) fn libp2p_certificate_builder(
    keypair: &Keypair,
    validity: Validity,
    spki_der: &[u8],
    spki: SubjectPublicKeyInfoOwned,
) -> Result<CertificateBuilder<Libp2pProfile>, TlsError> {
    fn gen_err(e: impl core::fmt::Display) -> TlsError {
        TlsError::CertificateGeneration(format!("{e}"))
    }

    let mut sign_message = Vec::with_capacity(SIGNATURE_PREFIX.len() + spki_der.len());
    sign_message.extend_from_slice(SIGNATURE_PREFIX);
    sign_message.extend_from_slice(spki_der);
    let host_signature = keypair.sign(&sign_message).map_err(gen_err)?;

    let public_key_protobuf = keypair.public_key().encode_protobuf();
    let signed_key_der =
        encode_signed_key(&public_key_protobuf, &host_signature).map_err(gen_err)?;

    let serial_number = SerialNumber::new(&[0x49, 0x96, 0x02, 0xd2]).map_err(gen_err)?;
    let mut builder =
        CertificateBuilder::new(Libp2pProfile, serial_number, validity, spki).map_err(gen_err)?;
    builder
        .add_extension(&Libp2pExtension(signed_key_der))
        .map_err(gen_err)?;
    Ok(builder)
}

/// An ML-DSA-65 certificate key as `x509-cert`'s builder sees it: its
/// public key and signature algorithm. The builder only reads these; the
/// signature itself is made with the `ml-dsa` signing key.
#[cfg(feature = "pq")]
struct MlDsa65CertificateKey(MlDsa65PublicKey);

/// An RFC 9881 ML-DSA-65 SubjectPublicKeyInfo.
#[cfg(feature = "pq")]
#[derive(Clone)]
struct MlDsa65PublicKey(SubjectPublicKeyInfoOwned);

#[cfg(feature = "pq")]
impl signature::Keypair for MlDsa65CertificateKey {
    type VerifyingKey = MlDsa65PublicKey;

    fn verifying_key(&self) -> MlDsa65PublicKey {
        self.0.clone()
    }
}

#[cfg(feature = "pq")]
impl spki::DynSignatureAlgorithmIdentifier for MlDsa65CertificateKey {
    fn signature_algorithm_identifier(&self) -> spki::Result<spki::AlgorithmIdentifierOwned> {
        Ok(crate::verify::ml_dsa_65_algorithm())
    }
}

#[cfg(feature = "pq")]
impl EncodePublicKey for MlDsa65PublicKey {
    fn to_public_key_der(&self) -> spki::Result<spki::Document> {
        Ok(spki::Document::encode_msg(&self.0)?)
    }
}

/// The validity window [`generate_certificate`] uses: from one hour ago to
/// 100 years from now.
#[cfg(feature = "std")]
fn default_validity() -> Result<Validity, TlsError> {
    use core::time::Duration;
    use x509_cert::time::Time;

    const CLOCK_SKEW_MARGIN: Duration = Duration::from_secs(60 * 60);
    const LIFETIME: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

    let gen_err = |e: der::Error| TlsError::CertificateGeneration(format!("{e}"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| TlsError::CertificateGeneration(format!("system clock: {e}")))?;
    let not_before = der::DateTime::from_unix_duration(now.saturating_sub(CLOCK_SKEW_MARGIN))
        .map_err(gen_err)?;
    let not_after = der::DateTime::from_unix_duration(now + LIFETIME).map_err(gen_err)?;
    Ok(Validity::new(Time::from(not_before), Time::from(not_after)))
}

/// Builds a libp2p TLS certificate carrying `extra_extensions` after the
/// libp2p extension. Production callers pass none; tests use it to craft
/// certificates the verifier must reject.
pub(crate) fn build_certificate(
    keypair: &Keypair,
    validity: Validity,
    rng: &mut (impl CryptoRng + ?Sized),
    extra_extensions: &[Extension],
) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
    use p256::pkcs8::EncodePrivateKey;

    fn gen_err(e: impl core::fmt::Display) -> TlsError {
        TlsError::CertificateGeneration(format!("{e}"))
    }

    let ephemeral_signing_key = SigningKey::generate_from_rng(rng);
    let ephemeral_verifying_key = ephemeral_signing_key.verifying_key();

    let spki_doc = ephemeral_verifying_key
        .to_public_key_der()
        .map_err(gen_err)?;
    let spki_owned =
        SubjectPublicKeyInfoOwned::from_key(ephemeral_verifying_key).map_err(gen_err)?;

    let mut builder =
        libp2p_certificate_builder(keypair, validity, spki_doc.as_bytes(), spki_owned)?;
    for extension in extra_extensions {
        builder.add_extension(extension.clone()).map_err(gen_err)?;
    }

    let cert = builder
        .build::<_, ecdsa::der::Signature<p256::NistP256>>(&ephemeral_signing_key)
        .map_err(gen_err)?;

    let cert_der = cert.to_der().map_err(gen_err)?;

    let key_doc = ephemeral_signing_key.to_pkcs8_der().map_err(gen_err)?;

    Ok((cert_der, key_doc.as_bytes().to_vec()))
}

/// DER-encodes the `SignedKey` ASN.1 structure.
///
/// ```text
/// SignedKey ::= SEQUENCE {
///   publicKey  OCTET STRING,
///   signature  OCTET STRING
/// }
/// ```
fn encode_signed_key(public_key: &[u8], signature: &[u8]) -> Result<Vec<u8>, der::Error> {
    use der::asn1::OctetStringRef;

    let pk = OctetStringRef::new(public_key)?;
    let sig = OctetStringRef::new(signature)?;

    let pk_encoded_len = pk.encoded_len()?;
    let sig_encoded_len = sig.encoded_len()?;
    let content_len = (pk_encoded_len + sig_encoded_len)?;

    let mut buf = Vec::new();
    buf.push(0x30);
    #[expect(
        clippy::map_err_ignore,
        reason = "DER length conversion failures intentionally use the sequence value error"
    )]
    let len_val = usize::try_from(content_len).map_err(|_| der::Tag::Sequence.value_error())?;
    if len_val < 128 {
        buf.push(len_val as u8);
    } else if len_val < 256 {
        buf.push(0x81);
        buf.push(len_val as u8);
    } else {
        buf.push(0x82);
        buf.push((len_val >> 8) as u8);
        buf.push((len_val & 0xff) as u8);
    }

    let offset = buf.len();
    buf.resize(offset + len_val, 0);
    let mut writer = der::SliceWriter::new(
        buf.get_mut(offset..)
            .expect("buffer was resized from the captured offset"),
    );
    pk.encode(&mut writer)?;
    sig.encode(&mut writer)?;
    writer.finish()?;

    Ok(buf)
}

/// Builder profile for libp2p TLS certificates.
///
/// Produces self-signed certs with `O=libp2p.io, serialNumber=1`.
pub(crate) struct Libp2pProfile;

impl x509_cert::builder::profile::BuilderProfile for Libp2pProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        "O=libp2p.io,serialNumber=1"
            .parse()
            .expect("hardcoded libp2p subject name must parse")
    }

    fn build_extensions(
        &self,
        _spk: spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<vec::Vec<Extension>> {
        Ok(vec![])
    }
}

/// Wrapper for the libp2p extension value.
struct Libp2pExtension(Vec<u8>);

impl Criticality for Libp2pExtension {
    fn criticality(&self, _subject: &Name, _extensions: &[Extension]) -> bool {
        false
    }
}

impl const_oid::AssociatedOid for Libp2pExtension {
    const OID: const_oid::ObjectIdentifier = crate::LIBP2P_EXTENSION_OID;
}

impl der::Encode for Libp2pExtension {
    fn encoded_len(&self) -> Result<der::Length, der::Error> {
        der::Length::try_from(self.0.len())
    }

    fn encode(&self, encoder: &mut impl der::Writer) -> Result<(), der::Error> {
        encoder.write(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use x509_cert::time::Time;

    use minip2p_identity::Ed25519Keypair;

    use super::*;
    use crate::test_rng::TestRng;
    use crate::verify::verify_libp2p_certificate;

    fn test_validity() -> Validity {
        let not_before = der::DateTime::from_unix_duration(Duration::from_secs(1_600_000_000))
            .expect("valid not_before");
        let not_after = der::DateTime::from_unix_duration(Duration::from_secs(4_700_000_000))
            .expect("valid not_after");
        Validity::new(Time::from(not_before), Time::from(not_after))
    }

    fn generate_test_certificate(keypair: &Keypair, seed: u64) -> (Vec<u8>, Vec<u8>) {
        let mut rng = TestRng(seed);
        generate_certificate_with_rng(keypair, test_validity(), &mut rng).expect("must generate")
    }

    #[test]
    fn round_trip_generate_and_verify() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([7u8; 32]));
        let (cert_der, _key_der) = generate_test_certificate(&keypair, 1);

        let peer_id = verify_libp2p_certificate(&cert_der, Duration::from_secs(1_700_000_000))
            .expect("must verify")
            .peer_id;
        assert_eq!(peer_id, keypair.peer_id());
    }

    #[test]
    fn different_keypairs_produce_different_peer_ids() {
        let kp1 = Keypair::from(Ed25519Keypair::from_secret_key_bytes([1u8; 32]));
        let kp2 = Keypair::from(Ed25519Keypair::from_secret_key_bytes([2u8; 32]));

        let (cert1, _) = generate_test_certificate(&kp1, 11);
        let (cert2, _) = generate_test_certificate(&kp2, 22);

        let pid1 = verify_libp2p_certificate(&cert1, Duration::from_secs(1_700_000_000))
            .unwrap()
            .peer_id;
        let pid2 = verify_libp2p_certificate(&cert2, Duration::from_secs(1_700_000_000))
            .unwrap()
            .peer_id;

        assert_ne!(pid1, pid2);
        assert_eq!(pid1, kp1.peer_id());
        assert_eq!(pid2, kp2.peer_id());
    }

    #[cfg(feature = "std")]
    #[test]
    fn generated_certificate_accepts_verifier_clock_slightly_behind() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([5u8; 32]));
        let (cert_der, _) = generate_certificate(&keypair).expect("must generate");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();

        let peer_id =
            verify_libp2p_certificate(&cert_der, now.saturating_sub(Duration::from_secs(30 * 60)))
                .expect("a verifier 30 minutes behind must accept a fresh certificate")
                .peer_id;
        assert_eq!(peer_id, keypair.peer_id());
    }

    #[cfg(all(feature = "std", feature = "pq"))]
    #[test]
    fn generated_mldsa65_certificate_verifies_as_post_quantum_now() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([5u8; 32]));
        let (cert_der, _seed) = generate_mldsa65_certificate(&keypair).expect("must generate");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let verified = verify_libp2p_certificate(&cert_der, now).expect("verifies");
        assert_eq!(verified.peer_id, keypair.peer_id());
        assert!(verified.cert_is_pq);
        assert!(!verified.identity_is_pq);
    }
}
