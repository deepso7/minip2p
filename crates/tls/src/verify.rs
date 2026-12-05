//! Certificate verification per the libp2p TLS spec.
//!
//! Parses a DER-encoded X.509 certificate, checks its validity period and
//! extensions, extracts the libp2p Public Key Extension, verifies the
//! host-key signature over the certificate's SubjectPublicKeyInfo, and
//! derives the remote peer's `PeerId`. Certificates are self-signed with
//! ECDSA P-256 or, with the `pq` feature, ML-DSA-65 (RFC 9881).

use alloc::format;
use alloc::vec::Vec;
use core::time::Duration;

use const_oid::ObjectIdentifier;
use der::{Decode, Encode, Reader, SliceReader};
use minip2p_identity::{KeyType, PeerId, PublicKey, VerifyError};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::Certificate;
use x509_cert::ext::Extension;
use x509_cert::time::Validity;

use crate::{LIBP2P_EXTENSION_OID, SIGNATURE_PREFIX, TlsError};

/// What [`verify_libp2p_certificate`] proved about a peer's certificate.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct VerifiedCertificate {
    /// The peer the certificate's host key identifies.
    pub peer_id: PeerId,
    /// Whether the certificate's own key, the one TLS CertificateVerify
    /// proves possession of, is ML-DSA-65 rather than ECDSA P-256.
    pub cert_is_pq: bool,
    /// Whether the host key in the libp2p extension is post-quantum (an
    /// RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite).
    pub identity_is_pq: bool,
}

/// Verifies a DER-encoded X.509 certificate per the libp2p TLS spec and
/// returns the remote peer's `PeerId` and whether its keys are post-quantum.
///
/// `now` is the current wall-clock time as a duration since the Unix epoch.
/// The crate reads no clock itself, so the transport adapter samples the time.
///
/// Performs the following checks:
/// 1. Parses the X.509 certificate from DER bytes.
/// 2. Requires the outer `signatureAlgorithm` to equal the TBSCertificate's
///    `signature` field, and verifies the self-signature over the
///    TBSCertificate: ECDSA P-256 with SHA-256 (`1.2.840.10045.4.3.2`), or,
///    with the `pq` feature, pure ML-DSA-65 (RFC 9881 `id-ml-dsa-65`,
///    `2.16.840.1.101.3.4.3.18`, empty FIPS 204 context). An ML-DSA-65
///    certificate must have absent algorithm parameters, an `id-ml-dsa-65`
///    key, and octet-aligned `BIT STRING`s holding exactly a 1,952-byte key
///    and a 3,309-byte signature. Without `pq` it fails with
///    [`TlsError::UnsupportedSignatureAlgorithm`].
/// 3. Checks that `now` lies within the certificate's validity period
///    (NotBefore and NotAfter, inclusive).
/// 4. Locates exactly one libp2p Public Key Extension (OID
///    `1.3.6.1.4.1.53594.1.1`), rejecting any other critical extension.
///    Unknown non-critical extensions are ignored.
/// 5. Decodes the `SignedKey` ASN.1 structure from the extension value.
/// 6. Verifies the host-key signature over `"libp2p-tls-handshake:" || SPKI_DER`.
/// 7. Derives the `PeerId` from the verified host public key.
///
/// Ed25519 and ECDSA P-256 host keys are supported, as are RFC 10073
/// `id-MLDSA65-Ed25519-SHA512` composite host keys with the `pq` feature.
/// secp256k1 and RSA (which the spec makes optional) are deliberately
/// deferred and fail with [`TlsError::UnsupportedKeyType`], as does ECDSA on
/// any other curve.
///
/// This verifies one certificate. The spec also requires rejecting a peer
/// that presents a chain of more than one certificate; the transport, which
/// sees the whole chain, enforces that.
pub fn verify_libp2p_certificate(
    cert_der: &[u8],
    now: Duration,
) -> Result<VerifiedCertificate, TlsError> {
    let cert = Certificate::from_der(cert_der).map_err(|e| TlsError::Der(format!("{e}")))?;

    let cert_is_pq = verify_self_signature(cert_der, &cert)?;

    check_validity(&cert, now)?;

    let tbs = cert.tbs_certificate();
    let libp2p_ext = find_libp2p_extension(tbs.extensions().map_or(&[], |exts| exts))?;

    let ext_bytes = libp2p_ext.extn_value.as_bytes();
    let (public_key_bytes, signature_bytes) =
        decode_signed_key(ext_bytes).map_err(|e| TlsError::InvalidExtension(format!("{e}")))?;

    let libp2p_public_key = PublicKey::decode_protobuf(&public_key_bytes)
        .map_err(|e| TlsError::InvalidPublicKey(format!("{e}")))?;

    let spki_der = tbs
        .subject_public_key_info()
        .to_der()
        .map_err(|e| TlsError::Der(format!("{e}")))?;

    let mut message = Vec::with_capacity(SIGNATURE_PREFIX.len() + spki_der.len());
    message.extend_from_slice(SIGNATURE_PREFIX);
    message.extend_from_slice(&spki_der);

    verify_host_signature(&libp2p_public_key, &message, &signature_bytes)?;

    Ok(VerifiedCertificate {
        peer_id: PeerId::from_public_key(&libp2p_public_key),
        cert_is_pq,
        identity_is_pq: libp2p_public_key.is_pq(),
    })
}

/// Verifies a pure ML-DSA-65 `signature` (empty FIPS 204 context) over
/// `message` with the key in `spki_der`, a DER-encoded RFC 9881
/// SubjectPublicKeyInfo.
///
/// This is the check a TLS 1.3 CertificateVerify with signature scheme
/// `mldsa65` (`0x0905`) needs: the same strict SPKI rules as
/// [`verify_libp2p_certificate`] (absent parameters, octet-aligned 1,952-byte
/// key) and an exactly 3,309-byte signature.
#[cfg(feature = "pq")]
pub fn verify_mldsa65_signature(
    spki_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| TlsError::InvalidPublicKey(format!("ML-DSA-65 key: {e}")))?;
    let public_key = ml_dsa_65_public_key(&spki)?;
    mldsa::verify(public_key, message, signature)
        .map_err(|()| TlsError::SignatureVerification("ML-DSA-65 signature".into()))
}

/// Returns the DER-encoded SubjectPublicKeyInfo of a DER-encoded X.509
/// certificate.
///
/// A TLS 1.3 handshake proves possession of this key in CertificateVerify, so
/// a transport checks that signature against it. It does not verify the
/// certificate; [`verify_libp2p_certificate`] does.
pub fn certificate_spki(cert_der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let cert = Certificate::from_der(cert_der).map_err(|e| TlsError::Der(format!("{e}")))?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| TlsError::Der(format!("{e}")))
}

/// Returns a DER-encoded X.509 certificate's validity window, **without
/// verifying anything**.
///
/// For any certificate, not only libp2p ones: a transport checks a
/// CA-signed certificate it was handed has not expired before serving it.
pub fn certificate_validity(cert_der: &[u8]) -> Result<Validity, TlsError> {
    let cert = Certificate::from_der(cert_der).map_err(|e| TlsError::Der(format!("{e}")))?;
    Ok(*cert.tbs_certificate().validity())
}

/// Returns the `PeerId` a libp2p certificate's extension names, **without
/// verifying anything**: no self-signature, validity or host-key signature
/// check.
///
/// Only for a certificate that [`verify_libp2p_certificate`] already
/// accepted, such as the one a completed TLS handshake's verifier checked;
/// verifying costs a few hundred microseconds, reading the extension does
/// not. Never use it to authenticate a peer.
pub fn certificate_peer_id(cert_der: &[u8]) -> Result<PeerId, TlsError> {
    let cert = Certificate::from_der(cert_der).map_err(|e| TlsError::Der(format!("{e}")))?;
    let tbs = cert.tbs_certificate();
    let libp2p_ext = find_libp2p_extension(tbs.extensions().map_or(&[], |exts| exts))?;
    let (public_key_bytes, _) = decode_signed_key(libp2p_ext.extn_value.as_bytes())
        .map_err(|e| TlsError::InvalidExtension(format!("{e}")))?;
    let public_key = PublicKey::decode_protobuf(&public_key_bytes)
        .map_err(|e| TlsError::InvalidPublicKey(format!("{e}")))?;
    Ok(PeerId::from_public_key(&public_key))
}

/// Rejects a certificate whose validity period does not contain `now`.
/// Both bounds are inclusive, per RFC 5280 Section 4.1.2.5.
fn check_validity(cert: &Certificate, now: Duration) -> Result<(), TlsError> {
    let validity = cert.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration();
    let not_after = validity.not_after.to_unix_duration();
    if now < not_before || now > not_after {
        return Err(TlsError::OutsideValidityPeriod {
            now_unix_secs: now.as_secs(),
            not_before_unix_secs: not_before.as_secs(),
            not_after_unix_secs: not_after.as_secs(),
        });
    }
    Ok(())
}

/// Returns the one libp2p extension, rejecting a certificate that lacks it,
/// repeats it (RFC 5280 forbids duplicate extension OIDs), or carries any
/// other critical extension (the libp2p extension is the only one we
/// understand; unknown non-critical extensions are ignored).
fn find_libp2p_extension(extensions: &[Extension]) -> Result<&Extension, TlsError> {
    let mut libp2p_ext = None;
    for ext in extensions {
        if ext.extn_id == LIBP2P_EXTENSION_OID {
            if libp2p_ext.replace(ext).is_some() {
                return Err(TlsError::DuplicateExtension);
            }
        } else if ext.critical {
            return Err(TlsError::UnsupportedCriticalExtension(format!(
                "{}",
                ext.extn_id
            )));
        }
    }
    libp2p_ext.ok_or(TlsError::MissingExtension)
}

/// `ecdsa-with-SHA256`, the self-signature algorithm of ECDSA P-256 libp2p
/// certificates.
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// RFC 9881 `id-ml-dsa-65`, both the key and the signature algorithm of
/// ML-DSA-65 certificates.
pub(crate) const ID_ML_DSA_65: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

/// Bytes of an ML-DSA-65 public key.
pub(crate) const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;

/// Bytes of an ML-DSA-65 signature.
pub(crate) const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;

/// RFC 9881's `id-ml-dsa-65` AlgorithmIdentifier: the OID with parameters
/// absent.
pub(crate) fn ml_dsa_65_algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_ML_DSA_65,
        parameters: None,
    }
}

/// Verifies the certificate's self-signature over the TBSCertificate and
/// returns whether its key is ML-DSA-65.
///
/// The outer `signatureAlgorithm` must equal the TBSCertificate's
/// `signature` field. Extracts the raw TBS bytes from the original DER
/// encoding (rather than re-encoding) to guarantee byte-exact matching for
/// signature verification.
fn verify_self_signature(cert_der: &[u8], cert: &Certificate) -> Result<bool, TlsError> {
    let algorithm = cert.signature_algorithm();
    let is_pq = if algorithm.oid == ECDSA_WITH_SHA256 {
        false
    } else if algorithm.oid == ID_ML_DSA_65 {
        true
    } else {
        return Err(TlsError::UnsupportedSignatureAlgorithm(format!(
            "{}",
            algorithm.oid
        )));
    };
    if cert.tbs_certificate().signature() != algorithm {
        return Err(TlsError::InvalidSelfSignature);
    }

    let tbs_der = extract_tbs_der(cert_der)?;
    if is_pq {
        verify_mldsa65_self_signature(tbs_der, cert)?;
    } else {
        verify_ecdsa_self_signature(tbs_der, cert)?;
    }
    Ok(is_pq)
}

/// Verifies an ECDSA P-256 with SHA-256 self-signature over `tbs_der`.
fn verify_ecdsa_self_signature(tbs_der: &[u8], cert: &Certificate) -> Result<(), TlsError> {
    use ecdsa::signature::Verifier;
    use p256::ecdsa::{DerSignature, VerifyingKey};

    let tbs = cert.tbs_certificate();
    let spki = tbs.subject_public_key_info();
    let pk_bytes = spki.subject_public_key.raw_bytes();
    #[expect(
        clippy::map_err_ignore,
        reason = "invalid self-signatures intentionally have one public error"
    )]
    let verifying_key =
        VerifyingKey::from_sec1_bytes(pk_bytes).map_err(|_| TlsError::InvalidSelfSignature)?;

    let sig_bytes = cert.signature().raw_bytes();
    #[expect(
        clippy::map_err_ignore,
        reason = "invalid self-signatures intentionally have one public error"
    )]
    let signature =
        DerSignature::from_der(sig_bytes).map_err(|_| TlsError::InvalidSelfSignature)?;

    #[expect(
        clippy::map_err_ignore,
        reason = "invalid self-signatures intentionally have one public error"
    )]
    verifying_key
        .verify(tbs_der, &signature)
        .map_err(|_| TlsError::InvalidSelfSignature)
}

/// Verifies a pure ML-DSA-65 self-signature over `tbs_der` (RFC 9881:
/// absent parameters, empty FIPS 204 context).
fn verify_mldsa65_self_signature(tbs_der: &[u8], cert: &Certificate) -> Result<(), TlsError> {
    if cert.signature_algorithm().parameters.is_some() {
        return Err(TlsError::UnsupportedSignatureAlgorithm(
            "id-ml-dsa-65 with parameters".into(),
        ));
    }
    let public_key = ml_dsa_65_public_key(cert.tbs_certificate().subject_public_key_info())?;
    let signature = cert
        .signature()
        .as_bytes()
        .filter(|signature| signature.len() == ML_DSA_65_SIGNATURE_LENGTH)
        .ok_or(TlsError::InvalidSelfSignature)?;
    verify_mldsa65(public_key, tbs_der, signature)
}

#[cfg(feature = "pq")]
fn verify_mldsa65(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), TlsError> {
    mldsa::verify(public_key, message, signature).map_err(|()| TlsError::InvalidSelfSignature)
}

#[cfg(not(feature = "pq"))]
fn verify_mldsa65(_public_key: &[u8], _message: &[u8], _signature: &[u8]) -> Result<(), TlsError> {
    Err(TlsError::UnsupportedSignatureAlgorithm(
        "id-ml-dsa-65 (needs the `pq` feature)".into(),
    ))
}

/// The 1,952-byte key of an RFC 9881 ML-DSA-65 SubjectPublicKeyInfo:
/// algorithm `id-ml-dsa-65` with parameters absent, and the key as an
/// octet-aligned `BIT STRING`.
fn ml_dsa_65_public_key(spki: &SubjectPublicKeyInfoOwned) -> Result<&[u8], TlsError> {
    if spki.algorithm != ml_dsa_65_algorithm() {
        return Err(TlsError::InvalidPublicKey(format!(
            "expected an id-ml-dsa-65 key with absent parameters, got {}",
            spki.algorithm.oid
        )));
    }
    spki.subject_public_key
        .as_bytes()
        .filter(|key| key.len() == ML_DSA_65_PUBLIC_KEY_LENGTH)
        .ok_or_else(|| {
            TlsError::InvalidPublicKey(
                "an ML-DSA-65 key is an octet-aligned 1,952-byte BIT STRING".into(),
            )
        })
}

/// Pure ML-DSA-65 verification with an empty FIPS 204 context.
#[cfg(feature = "pq")]
mod mldsa {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

    /// Verifies `signature` over `message` under `public_key`; `Err` for
    /// malformed input or a bad signature alike.
    pub(super) fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), ()> {
        let key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
            .map(|encoded| VerifyingKey::<MlDsa65>::decode(&encoded))
            .map_err(drop)?;
        let signature = Signature::<MlDsa65>::try_from(signature).map_err(drop)?;
        if key.verify_with_context(message, b"", &signature) {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// Extracts the raw TBSCertificate DER bytes from the certificate's outer
/// SEQUENCE without re-encoding, so signature verification uses the exact
/// original bytes.
fn extract_tbs_der(cert_der: &[u8]) -> Result<&[u8], TlsError> {
    let map_err = |e: der::Error| TlsError::Der(format!("{e}"));

    let mut reader = SliceReader::new(cert_der).map_err(map_err)?;

    let _outer_header = der::Header::decode(&mut reader).map_err(map_err)?;

    let remaining_before = usize::try_from(reader.remaining_len()).map_err(map_err)?;
    let tbs_start = cert_der
        .len()
        .checked_sub(remaining_before)
        .ok_or(TlsError::Der("TBS starts beyond certificate".into()))?;

    let tbs_header = der::Header::decode(&mut reader).map_err(map_err)?;
    let remaining_after = usize::try_from(reader.remaining_len()).map_err(map_err)?;
    let tbs_header_len = remaining_before
        .checked_sub(remaining_after)
        .ok_or(TlsError::Der("TBS header exceeds certificate".into()))?;
    #[expect(
        clippy::map_err_ignore,
        reason = "a length conversion failure has one compact TLS error"
    )]
    let tbs_value_len = usize::try_from(tbs_header.length())
        .map_err(|_| TlsError::Der("TBS length overflow".into()))?;

    let tbs_end = tbs_start
        .checked_add(tbs_header_len)
        .and_then(|offset| offset.checked_add(tbs_value_len))
        .ok_or(TlsError::Der("TBS length overflow".into()))?;

    cert_der
        .get(tbs_start..tbs_end)
        .ok_or(TlsError::Der("TBS extends beyond certificate".into()))
}

/// Decodes the `SignedKey` ASN.1 structure from DER bytes.
///
/// ```text
/// SignedKey ::= SEQUENCE {
///   publicKey  OCTET STRING,
///   signature  OCTET STRING
/// }
/// ```
///
/// Returns `(public_key_bytes, signature_bytes)`.
fn decode_signed_key(der_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), der::Error> {
    let mut reader = SliceReader::new(der_bytes)?;
    let result = reader.sequence(|seq| -> Result<_, der::Error> {
        let public_key = der::asn1::OctetString::decode(seq)?;
        let signature = der::asn1::OctetString::decode(seq)?;
        Ok((
            public_key.as_bytes().to_vec(),
            signature.as_bytes().to_vec(),
        ))
    })?;
    reader.finish()?;
    Ok(result)
}

/// Verifies the host-key signature from the libp2p extension.
///
/// Supports Ed25519 and ECDSA P-256 host keys, and composite
/// `id-MLDSA65-Ed25519-SHA512` host keys in builds with the `pq` feature.
/// secp256k1 and RSA (optional in the spec) are deliberately unsupported for
/// now, as is ECDSA on any other curve; they fail with
/// [`TlsError::UnsupportedKeyType`].
fn verify_host_signature(
    public_key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    match public_key.key_type() {
        KeyType::Ed25519 | KeyType::HybridEd25519MlDsa65 => public_key
            .verify(message, signature)
            .map_err(|error| match error {
                VerifyError::UnsupportedKeyType(key_type) => {
                    TlsError::UnsupportedKeyType(format!("{key_type:?}"))
                }
                other => TlsError::SignatureVerification(format!("{other}")),
            }),
        KeyType::Ecdsa => verify_ecdsa_p256(public_key.data(), message, signature),
        other => Err(TlsError::UnsupportedKeyType(format!("{other:?}"))),
    }
}

/// Verifies an ECDSA host-key signature. Per the libp2p peer-id spec, the key
/// is a DER-encoded SubjectPublicKeyInfo and the signature is a DER-encoded
/// ECDSA signature over the SHA-256 digest of `message`.
fn verify_ecdsa_p256(spki_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), TlsError> {
    use ecdsa::signature::Verifier;
    use p256::ecdsa::{DerSignature, VerifyingKey};

    const ID_EC_PUBLIC_KEY: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const SECP256R1: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

    let spki = spki::SubjectPublicKeyInfoRef::from_der(spki_der)
        .map_err(|e| TlsError::InvalidPublicKey(format!("ECDSA key: {e}")))?;
    if spki.algorithm.oid != ID_EC_PUBLIC_KEY {
        return Err(TlsError::InvalidPublicKey(format!(
            "ECDSA key has algorithm {}, expected id-ecPublicKey",
            spki.algorithm.oid
        )));
    }
    let curve = spki
        .algorithm
        .parameters_oid()
        .map_err(|e| TlsError::InvalidPublicKey(format!("ECDSA curve: {e}")))?;
    if curve != SECP256R1 {
        return Err(TlsError::UnsupportedKeyType(format!(
            "ECDSA on curve {curve}"
        )));
    }

    let verifying_key = VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
        .map_err(|e| TlsError::InvalidPublicKey(format!("ECDSA P-256 key: {e}")))?;
    let signature = DerSignature::from_der(signature)
        .map_err(|e| TlsError::SignatureVerification(format!("ECDSA signature: {e}")))?;
    verifying_key
        .verify(message, &signature)
        .map_err(|e| TlsError::SignatureVerification(format!("{e}")))
}

#[cfg(test)]
mod tests {
    use minip2p_identity::{Ed25519Keypair, Keypair};
    use x509_cert::time::{Time, Validity};

    use super::*;
    use crate::generate::build_certificate;
    use crate::test_rng::TestRng;
    /// Decodes a hex string into bytes.
    fn decode_hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);
        let mut out = Vec::with_capacity(input.len() / 2);
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = (bytes[i] as char).to_digit(16).expect("invalid hex") as u8;
            let lo = (bytes[i + 1] as char).to_digit(16).expect("invalid hex") as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    const ED25519_CERT_HEX: &str = "308201ae30820156a0030201020204499602d2300a06082a8648ce3d040302302031123010060355040a13096c69627032702e696f310a300806035504051301313020170d3735303130313133303030305a180f34303936303130313133303030305a302031123010060355040a13096c69627032702e696f310a300806035504051301313059301306072a8648ce3d020106082a8648ce3d030107034200040c901d423c831ca85e27c73c263ba132721bb9d7a84c4f0380b2a6756fd601331c8870234dec878504c174144fa4b14b66a651691606d8173e55bd37e381569ea37c307a3078060a2b0601040183a25a0101046a3068042408011220a77f1d92fedb59dddaea5a1c4abd1ac2fbde7d7b879ed364501809923d7c11b90440d90d2769db992d5e6195dbb08e706b6651e024fda6cfb8846694a435519941cac215a8207792e42849cccc6cd8136c6e4bde92a58c5e08cfd4206eb5fe0bf909300a06082a8648ce3d0403020346003043021f50f6b6c52711a881778718238f650c9fb48943ae6ee6d28427dc6071ae55e702203625f116a7a454db9c56986c82a25682f7248ea1cb764d322ea983ed36a31b77";
    const ED25519_PEER_ID: &str = "12D3KooWM6CgA9iBFZmcYAHA6A2qvbAxqfkmrYiRQuz3XEsk4Ksv";

    const ECDSA_CERT_HEX: &str = "308201f63082019da0030201020204499602d2300a06082a8648ce3d040302302031123010060355040a13096c69627032702e696f310a300806035504051301313020170d3735303130313133303030305a180f34303936303130313133303030305a302031123010060355040a13096c69627032702e696f310a300806035504051301313059301306072a8648ce3d020106082a8648ce3d030107034200040c901d423c831ca85e27c73c263ba132721bb9d7a84c4f0380b2a6756fd601331c8870234dec878504c174144fa4b14b66a651691606d8173e55bd37e381569ea381c23081bf3081bc060a2b0601040183a25a01010481ad3081aa045f0803125b3059301306072a8648ce3d020106082a8648ce3d03010703420004bf30511f909414ebdd3242178fd290f093a551cf75c973155de0bb5a96fedf6cb5d52da7563e794b512f66e60c7f55ba8a3acf3dd72a801980d205e8a1ad29f2044730450220064ea8124774caf8f50e57f436aa62350ce652418c019df5d98a3ac666c9386a022100aa59d704a931b5f72fb9222cb6cc51f954d04a4e2e5450f8805fe8918f71eaae300a06082a8648ce3d04030203470030440220799395b0b6c1e940a7e4484705f610ab51ed376f19ff9d7c16757cfbf61b8d4302206205c03fbb0f95205c779be86581d3e31c01871ad5d1f3435bcf375cb0e5088a";
    const ECDSA_PEER_ID: &str = "QmfXbAwNjJLXfesgztEHe8HwgVDCMMpZ9Eax1HYq6hn9uE";

    const SECP256K1_CERT_HEX: &str = "308201ba3082015fa0030201020204499602d2300a06082a8648ce3d040302302031123010060355040a13096c69627032702e696f310a300806035504051301313020170d3735303130313133303030305a180f34303936303130313133303030305a302031123010060355040a13096c69627032702e696f310a300806035504051301313059301306072a8648ce3d020106082a8648ce3d030107034200040c901d423c831ca85e27c73c263ba132721bb9d7a84c4f0380b2a6756fd601331c8870234dec878504c174144fa4b14b66a651691606d8173e55bd37e381569ea38184308181307f060a2b0601040183a25a01010471306f0425080212210206dc6968726765b820f050263ececf7f71e4955892776c0970542efd689d2382044630440220145e15a991961f0d08cd15425bb95ec93f6ffa03c5a385eedc34ecf464c7a8ab022026b3109b8a3f40ef833169777eb2aa337cfb6282f188de0666d1bcec2a4690dd300a06082a8648ce3d0403020349003046022100e1a217eeef9ec9204b3f774a08b70849646b6a1e6b8b27f93dc00ed58545d9fe022100b00dafa549d0f03547878338c7b15e7502888f6d45db387e5ae6b5d46899cef0";

    /// Unix time inside the spec vectors' validity window (1975..4096).
    const VECTOR_NOW: Duration = Duration::from_secs(1_700_000_000);

    const INVALID_CERT_HEX: &str = "308201f73082019da0030201020204499602d2300a06082a8648ce3d040302302031123010060355040a13096c69627032702e696f310a300806035504051301313020170d3735303130313133303030305a180f34303936303130313133303030305a302031123010060355040a13096c69627032702e696f310a300806035504051301313059301306072a8648ce3d020106082a8648ce3d030107034200040c901d423c831ca85e27c73c263ba132721bb9d7a84c4f0380b2a6756fd601331c8870234dec878504c174144fa4b14b66a651691606d8173e55bd37e381569ea381c23081bf3081bc060a2b0601040183a25a01010481ad3081aa045f0803125b3059301306072a8648ce3d020106082a8648ce3d03010703420004bf30511f909414ebdd3242178fd290f093a551cf75c973155de0bb5a96fedf6cb5d52da7563e794b512f66e60c7f55ba8a3acf3dd72a801980d205e8a1ad29f204473045022100bb6e03577b7cc7a3cd1558df0da2b117dfdcc0399bc2504ebe7de6f65cade72802206de96e2a5be9b6202adba24ee0362e490641ac45c240db71fe955f2c5cf8df6e300a06082a8648ce3d0403020348003045022100e847f267f43717358f850355bdcabbefb2cfbf8a3c043b203a14788a092fe8db022027c1d04a2d41fd6b57a7e8b3989e470325de4406e52e084e34a3fd56eef0d0df";

    #[test]
    fn verifies_ed25519_test_vector() {
        let cert_der = decode_hex(ED25519_CERT_HEX);
        let peer_id = verify_libp2p_certificate(&cert_der, VECTOR_NOW)
            .expect("must verify")
            .peer_id;
        assert_eq!(peer_id.to_base58(), ED25519_PEER_ID);
    }

    #[test]
    fn rejects_invalid_cert_signature_mismatch() {
        let cert_der = decode_hex(INVALID_CERT_HEX);
        let result = verify_libp2p_certificate(&cert_der, VECTOR_NOW);
        assert!(
            matches!(result, Err(TlsError::SignatureVerification(_))),
            "invalid cert must fail host-key verification, got {result:?}"
        );
    }

    #[test]
    fn verifies_ecdsa_test_vector() {
        let cert_der = decode_hex(ECDSA_CERT_HEX);
        let peer_id = verify_libp2p_certificate(&cert_der, VECTOR_NOW)
            .expect("must verify")
            .peer_id;
        assert_eq!(peer_id.to_base58(), ECDSA_PEER_ID);
    }

    #[test]
    fn rejects_secp256k1_test_vector_as_unsupported() {
        let cert_der = decode_hex(SECP256K1_CERT_HEX);
        assert_eq!(
            verify_libp2p_certificate(&cert_der, VECTOR_NOW),
            Err(TlsError::UnsupportedKeyType("Secp256k1".into()))
        );
    }

    const NOT_BEFORE: u64 = 1_600_000_000;
    const NOT_AFTER: u64 = 1_700_000_000;

    /// Generates an Ed25519-identity certificate valid from `NOT_BEFORE` to
    /// `NOT_AFTER` (Unix seconds), with `extra` extensions appended.
    fn test_certificate(extra: &[Extension]) -> (Vec<u8>, PeerId) {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([9u8; 32]));
        let (cert_der, _key_der) = build_certificate(
            &keypair,
            test_certificate_validity(),
            &mut TestRng(3),
            extra,
        )
        .expect("must generate");
        (cert_der, keypair.peer_id())
    }

    fn test_certificate_validity() -> Validity {
        Validity::new(
            Time::from(der::DateTime::from_unix_duration(Duration::from_secs(NOT_BEFORE)).unwrap()),
            Time::from(der::DateTime::from_unix_duration(Duration::from_secs(NOT_AFTER)).unwrap()),
        )
    }

    #[test]
    fn accepts_certificate_inside_validity_period() {
        let (cert_der, peer_id) = test_certificate(&[]);
        for now in [NOT_BEFORE, NOT_AFTER] {
            let verified = verify_libp2p_certificate(&cert_der, Duration::from_secs(now))
                .expect("validity bounds are inclusive");
            assert_eq!(verified.peer_id, peer_id);
        }
    }

    #[test]
    fn rejects_certificate_before_not_before() {
        let (cert_der, _) = test_certificate(&[]);
        let now = Duration::from_secs(NOT_BEFORE - 1);
        assert_eq!(
            verify_libp2p_certificate(&cert_der, now),
            Err(TlsError::OutsideValidityPeriod {
                now_unix_secs: NOT_BEFORE - 1,
                not_before_unix_secs: NOT_BEFORE,
                not_after_unix_secs: NOT_AFTER,
            })
        );
    }

    #[test]
    fn rejects_expired_certificate() {
        let (cert_der, _) = test_certificate(&[]);
        let now = Duration::from_secs(NOT_AFTER + 1);
        assert!(matches!(
            verify_libp2p_certificate(&cert_der, now),
            Err(TlsError::OutsideValidityPeriod { now_unix_secs, .. }) if now_unix_secs == NOT_AFTER + 1
        ));
    }

    /// An extension with an OID the verifier doesn't know about.
    fn unknown_extension(critical: bool) -> Extension {
        Extension {
            extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1"),
            critical,
            extn_value: der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
        }
    }

    #[test]
    fn rejects_unknown_critical_extension() {
        let (cert_der, _) = test_certificate(&[unknown_extension(true)]);
        assert_eq!(
            verify_libp2p_certificate(&cert_der, Duration::from_secs(NOT_BEFORE)),
            Err(TlsError::UnsupportedCriticalExtension(
                "1.3.6.1.4.1.99999.1".into()
            ))
        );
    }

    #[test]
    fn ignores_unknown_non_critical_extension() {
        let (cert_der, peer_id) = test_certificate(&[unknown_extension(false)]);
        let verified = verify_libp2p_certificate(&cert_der, Duration::from_secs(NOT_BEFORE))
            .expect("non-critical unknown extensions are ignored");
        assert_eq!(verified.peer_id, peer_id);
    }

    #[test]
    fn rejects_duplicate_libp2p_extension() {
        let duplicate = Extension {
            extn_id: LIBP2P_EXTENSION_OID,
            critical: false,
            extn_value: der::asn1::OctetString::new([0x30, 0x00]).unwrap(),
        };
        let (cert_der, _) = test_certificate(&[duplicate]);
        assert_eq!(
            verify_libp2p_certificate(&cert_der, Duration::from_secs(NOT_BEFORE)),
            Err(TlsError::DuplicateExtension)
        );
    }

    #[test]
    fn certificate_spki_is_the_key_the_extension_signs() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([9u8; 32]));
        let (cert_der, key_der) =
            build_certificate(&keypair, test_certificate_validity(), &mut TestRng(3), &[])
                .expect("must generate");
        let spki = certificate_spki(&cert_der).expect("spki");

        let signing_key = {
            use p256::pkcs8::DecodePrivateKey;
            p256::ecdsa::SigningKey::from_pkcs8_der(&key_der).expect("pkcs8 key")
        };
        let expected = {
            use spki::EncodePublicKey;
            signing_key
                .verifying_key()
                .to_public_key_der()
                .expect("public key der")
        };
        assert_eq!(spki, expected.as_bytes());
        assert!(matches!(
            certificate_spki(&[0x30, 0x00]),
            Err(TlsError::Der(_))
        ));
    }

    #[test]
    fn certificate_peer_id_reads_the_extension_verify_accepts() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([9u8; 32]));
        let (cert_der, _) =
            build_certificate(&keypair, test_certificate_validity(), &mut TestRng(3), &[])
                .expect("must generate");
        let verified =
            verify_libp2p_certificate(&cert_der, Duration::from_secs(NOT_BEFORE)).expect("valid");
        assert_eq!(certificate_peer_id(&cert_der), Ok(verified.peer_id));
        assert_eq!(verified.peer_id, keypair.peer_id());
        assert!(!verified.cert_is_pq && !verified.identity_is_pq);
        assert!(matches!(
            certificate_peer_id(&[0x30, 0x00]),
            Err(TlsError::Der(_))
        ));
    }

    const ECDSA_WITH_SHA256_OID_DER: [u8; 10] =
        [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const ECDSA_WITH_SHA384_OID_DER: [u8; 10] =
        [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

    /// Signs `tbs_der` with `key_der` and wraps it in a certificate whose
    /// outer `signatureAlgorithm` is ecdsa-with-SHA256.
    fn resign_certificate(tbs_der: &[u8], key_der: &[u8]) -> Vec<u8> {
        use der::asn1::BitString;
        use ecdsa::signature::Signer;
        use p256::pkcs8::DecodePrivateKey;

        let signing_key = p256::ecdsa::SigningKey::from_pkcs8_der(key_der).expect("pkcs8 key");
        let signature: p256::ecdsa::DerSignature = signing_key.sign(tbs_der);
        let outer_algorithm = [&[0x30, 0x0a][..], &ECDSA_WITH_SHA256_OID_DER].concat();
        let signature = BitString::from_bytes(signature.as_bytes())
            .unwrap()
            .to_der()
            .unwrap();
        let body = [tbs_der, &outer_algorithm, &signature].concat();
        let header = der::Header::new(
            der::Tag::Sequence,
            der::Length::try_from(body.len()).unwrap(),
        );
        [header.to_der().unwrap(), body].concat()
    }

    #[test]
    fn rejects_outer_signature_algorithm_that_disagrees_with_tbs_signature() {
        let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([9u8; 32]));
        let (cert_der, key_der) =
            build_certificate(&keypair, test_certificate_validity(), &mut TestRng(3), &[])
                .expect("must generate");
        let mut tbs_der = extract_tbs_der(&cert_der).unwrap().to_vec();
        let now = Duration::from_secs(NOT_BEFORE);

        let resigned = resign_certificate(&tbs_der, &key_der);
        assert_eq!(
            verify_libp2p_certificate(&resigned, now).map(|verified| verified.peer_id),
            Ok(keypair.peer_id())
        );

        let tbs_signature_oid = tbs_der
            .windows(ECDSA_WITH_SHA256_OID_DER.len())
            .position(|window| window == ECDSA_WITH_SHA256_OID_DER)
            .expect("TBS signature field names ecdsa-with-SHA256");
        tbs_der[tbs_signature_oid..tbs_signature_oid + ECDSA_WITH_SHA384_OID_DER.len()]
            .copy_from_slice(&ECDSA_WITH_SHA384_OID_DER);
        let mismatched = resign_certificate(&tbs_der, &key_der);
        let cert = Certificate::from_der(&mismatched).unwrap();
        assert_ne!(
            cert.signature_algorithm().oid,
            cert.tbs_certificate().signature().oid
        );

        assert_eq!(
            verify_libp2p_certificate(&mismatched, now),
            Err(TlsError::InvalidSelfSignature)
        );
    }

    #[test]
    fn rejects_valid_certificate_with_trailing_bytes() {
        let (mut cert_der, peer_id) = test_certificate(&[]);
        let now = Duration::from_secs(NOT_BEFORE);
        assert_eq!(
            verify_libp2p_certificate(&cert_der, now).map(|verified| verified.peer_id),
            Ok(peer_id)
        );

        cert_der.extend_from_slice(&[0x00, 0xde, 0xad]);
        assert!(matches!(
            verify_libp2p_certificate(&cert_der, now),
            Err(TlsError::Der(_))
        ));
    }

    #[test]
    fn signed_key_with_trailing_bytes_is_rejected() {
        let signed_key = [0x30, 0x06, 0x04, 0x01, 0xaa, 0x04, 0x01, 0xbb];
        assert_eq!(decode_signed_key(&signed_key), Ok((vec![0xaa], vec![0xbb])));
        let trailing = [&signed_key[..], &[0x00]].concat();
        decode_signed_key(&trailing).expect_err("trailing bytes after the SignedKey are rejected");
    }

    #[test]
    fn rejects_cert_without_extension() {
        verify_libp2p_certificate(&[0x30, 0x00], VECTOR_NOW)
            .expect_err("certificate without the libp2p extension must fail");
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn hybrid_host_keys_need_the_pq_feature() {
        let public_key = PublicKey::new(KeyType::HybridEd25519MlDsa65, alloc::vec![0; 1_984]);
        assert_eq!(
            verify_host_signature(&public_key, b"message", &[0; 3_373]),
            Err(TlsError::UnsupportedKeyType("HybridEd25519MlDsa65".into()))
        );
    }

    #[cfg(feature = "pq")]
    mod hybrid {
        use minip2p_identity::{HYBRID_SIGNATURE_LENGTH, HybridKeypair};

        use super::*;

        const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;
        const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;

        fn hybrid(seed: u8) -> Keypair {
            HybridKeypair::from_seed_bytes([seed; 64]).into()
        }

        fn certificate(keypair: &Keypair) -> (Vec<u8>, Vec<u8>) {
            build_certificate(keypair, test_certificate_validity(), &mut TestRng(5), &[])
                .expect("must generate")
        }

        fn handshake_message(cert_der: &[u8]) -> Vec<u8> {
            [SIGNATURE_PREFIX, &certificate_spki(cert_der).expect("spki")].concat()
        }

        /// `cert_der`'s TBS with `original` replaced by `edit(original)`,
        /// re-signed with the certificate key so only the libp2p extension
        /// is wrong.
        fn edited(
            cert_der: &[u8],
            key_der: &[u8],
            original: &[u8],
            edit: impl FnOnce(&mut [u8]),
        ) -> Vec<u8> {
            let mut tbs_der = extract_tbs_der(cert_der).expect("tbs").to_vec();
            let start = tbs_der
                .windows(original.len())
                .position(|window| window == original)
                .expect("TBS carries the bytes");
            edit(&mut tbs_der[start..start + original.len()]);
            resign_certificate(&tbs_der, key_der)
        }

        #[test]
        fn verifies_a_hybrid_host_key_on_a_p256_certificate() {
            let keypair = hybrid(1);
            let (cert_der, _) = certificate(&keypair);
            let now = Duration::from_secs(NOT_BEFORE);
            assert_eq!(
                verify_libp2p_certificate(&cert_der, now),
                Ok(VerifiedCertificate {
                    peer_id: keypair.peer_id(),
                    cert_is_pq: false,
                    identity_is_pq: true,
                })
            );
            assert_eq!(certificate_peer_id(&cert_der), Ok(keypair.peer_id()));
            let cert = Certificate::from_der(&cert_der).expect("certificate");
            assert_eq!(
                cert.tbs_certificate()
                    .subject_public_key_info()
                    .algorithm
                    .oid
                    .to_string(),
                "1.2.840.10045.2.1"
            );
        }

        #[test]
        fn single_bit_tamper_in_either_signature_half_is_rejected() {
            let keypair = hybrid(2);
            let (cert_der, key_der) = certificate(&keypair);
            let signature = keypair.sign(&handshake_message(&cert_der)).expect("signs");
            assert_eq!(signature.len(), HYBRID_SIGNATURE_LENGTH);
            for index in [0, ML_DSA_65_SIGNATURE_LENGTH + 1] {
                let tampered = edited(&cert_der, &key_der, &signature, |bytes| {
                    bytes[index] ^= 0x01;
                });
                assert!(matches!(
                    verify_libp2p_certificate(&tampered, Duration::from_secs(NOT_BEFORE)),
                    Err(TlsError::SignatureVerification(_))
                ));
            }
        }

        #[test]
        fn a_substituted_host_key_is_rejected() {
            let keypair = hybrid(3);
            let (cert_der, key_der) = certificate(&keypair);
            let original = keypair.public_key().data().to_vec();
            for substitute in [hybrid(4).public_key().data().to_vec(), {
                let mut mixed = original.clone();
                mixed[..ML_DSA_65_PUBLIC_KEY_LENGTH]
                    .copy_from_slice(&hybrid(4).public_key().data()[..ML_DSA_65_PUBLIC_KEY_LENGTH]);
                mixed
            }] {
                let swapped = edited(&cert_der, &key_der, &original, |bytes| {
                    bytes.copy_from_slice(&substitute);
                });
                assert!(matches!(
                    verify_libp2p_certificate(&swapped, Duration::from_secs(NOT_BEFORE)),
                    Err(TlsError::SignatureVerification(_))
                ));
            }
        }

        #[test]
        fn the_ed25519_component_does_not_verify_as_an_ed25519_host_key() {
            let keypair = hybrid(5);
            let (cert_der, _) = certificate(&keypair);
            let message = handshake_message(&cert_der);
            let signature = keypair.sign(&message).expect("signs");
            let component = PublicKey::new(
                KeyType::Ed25519,
                keypair.public_key().data()[ML_DSA_65_PUBLIC_KEY_LENGTH..].to_vec(),
            );
            assert!(matches!(
                verify_host_signature(
                    &component,
                    &message,
                    &signature[ML_DSA_65_SIGNATURE_LENGTH..]
                ),
                Err(TlsError::SignatureVerification(_))
            ));
        }

        #[test]
        fn a_signature_for_another_purpose_is_rejected() {
            let keypair = hybrid(6);
            let (cert_der, _) = certificate(&keypair);
            let spki = certificate_spki(&cert_der).expect("spki");
            let noise = keypair
                .sign(&[&b"noise-libp2p-static-key:"[..], &spki].concat())
                .expect("signs");
            assert!(matches!(
                verify_host_signature(&keypair.public_key(), &handshake_message(&cert_der), &noise),
                Err(TlsError::SignatureVerification(_))
            ));
        }
    }

    /// ML-DSA-65 certificates shaped by hand, to check every RFC 9881 rule
    /// the verifier enforces. Built without `ml-dsa`, so the structural
    /// rules are checked in builds without `pq` too.
    mod mldsa_certificates {
        use der::asn1::BitString;
        use spki::{DynSignatureAlgorithmIdentifier, EncodePublicKey};

        use super::*;
        use crate::generate::libp2p_certificate_builder;

        /// A certificate key with whatever algorithm identifier and SPKI a
        /// test names.
        struct Shaped {
            algorithm: AlgorithmIdentifierOwned,
            spki: ShapedKey,
        }

        #[derive(Clone)]
        struct ShapedKey(SubjectPublicKeyInfoOwned);

        impl signature::Keypair for Shaped {
            type VerifyingKey = ShapedKey;

            fn verifying_key(&self) -> ShapedKey {
                self.spki.clone()
            }
        }

        impl DynSignatureAlgorithmIdentifier for Shaped {
            fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
                Ok(self.algorithm.clone())
            }
        }

        impl EncodePublicKey for ShapedKey {
            fn to_public_key_der(&self) -> spki::Result<spki::Document> {
                Ok(spki::Document::encode_msg(&self.0)?)
            }
        }

        /// What a test changes about an otherwise valid certificate.
        struct Shape {
            algorithm: AlgorithmIdentifierOwned,
            key_algorithm: AlgorithmIdentifierOwned,
            key: BitString,
            signature: fn(Vec<u8>) -> BitString,
        }

        fn aligned(bytes: Vec<u8>) -> BitString {
            BitString::from_bytes(&bytes).unwrap()
        }

        impl Shape {
            fn valid(key: &[u8]) -> Self {
                Self {
                    algorithm: ml_dsa_65_algorithm(),
                    key_algorithm: ml_dsa_65_algorithm(),
                    key: BitString::from_bytes(key).unwrap(),
                    signature: aligned,
                }
            }
        }

        /// A certificate for `keypair` shaped by `shape`, its TBS signed by
        /// `sign`.
        fn shaped(keypair: &Keypair, shape: Shape, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
            let spki = SubjectPublicKeyInfoOwned {
                algorithm: shape.key_algorithm,
                subject_public_key: shape.key,
            };
            let key = Shaped {
                algorithm: shape.algorithm,
                spki: ShapedKey(spki.clone()),
            };
            let spki_der = spki.to_der().unwrap();
            let mut builder =
                libp2p_certificate_builder(keypair, test_certificate_validity(), &spki_der, spki)
                    .unwrap();
            use x509_cert::builder::Builder;
            let tbs = builder.finalize(&key).unwrap();
            let signature = (shape.signature)(sign(&tbs));
            builder.assemble(signature, &key).unwrap().to_der().unwrap()
        }

        fn ed25519() -> Keypair {
            Keypair::from(Ed25519Keypair::from_secret_key_bytes([4u8; 32]))
        }

        fn now() -> Duration {
            Duration::from_secs(NOT_BEFORE)
        }

        #[cfg(not(feature = "pq"))]
        #[test]
        fn ml_dsa_65_certificates_need_the_pq_feature() {
            let cert = shaped(
                &ed25519(),
                Shape::valid(&[3; ML_DSA_65_PUBLIC_KEY_LENGTH]),
                |_| alloc::vec![0; ML_DSA_65_SIGNATURE_LENGTH],
            );
            assert!(matches!(
                verify_libp2p_certificate(&cert, now()),
                Err(TlsError::UnsupportedSignatureAlgorithm(_))
            ));
        }

        #[cfg(feature = "pq")]
        mod pq {
            use der::asn1::Any;
            use ml_dsa::{MlDsa65, SigningKey};

            use super::*;
            use crate::generate::build_mldsa65_certificate;

            fn null() -> Option<Any> {
                Some(Any::from(der::asn1::Null))
            }

            fn signing_key() -> SigningKey<MlDsa65> {
                SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from([8u8; 32]))
            }

            fn public_key() -> Vec<u8> {
                signing_key()
                    .expanded_key()
                    .verifying_key()
                    .encode()
                    .to_vec()
            }

            fn sign(tbs: &[u8]) -> Vec<u8> {
                signing_key()
                    .expanded_key()
                    .sign_deterministic(tbs, b"")
                    .unwrap()
                    .encode()
                    .to_vec()
            }

            fn verify(shape: Shape) -> Result<VerifiedCertificate, TlsError> {
                verify_libp2p_certificate(&shaped(&ed25519(), shape, sign), now())
            }

            #[test]
            fn generated_certificates_report_what_is_post_quantum() {
                let hybrid =
                    Keypair::from(minip2p_identity::HybridKeypair::from_seed_bytes([6; 64]));
                for (keypair, identity_is_pq) in [(ed25519(), false), (hybrid, true)] {
                    let (cert, _) = build_mldsa65_certificate(
                        &keypair,
                        test_certificate_validity(),
                        &mut TestRng(9),
                        &[],
                    )
                    .expect("generates");
                    assert_eq!(
                        verify_libp2p_certificate(&cert, now()),
                        Ok(VerifiedCertificate {
                            peer_id: keypair.peer_id(),
                            cert_is_pq: true,
                            identity_is_pq,
                        })
                    );
                }
            }

            #[test]
            fn the_seed_derives_the_rfc_9881_key_the_certificate_carries() {
                let (cert_der, seed) = build_mldsa65_certificate(
                    &ed25519(),
                    test_certificate_validity(),
                    &mut TestRng(10),
                    &[],
                )
                .expect("generates");
                let cert = Certificate::from_der(&cert_der).unwrap();
                assert_eq!(cert.tbs_certificate().version(), x509_cert::Version::V3);
                assert_eq!(cert.signature_algorithm(), &ml_dsa_65_algorithm());
                let spki = cert.tbs_certificate().subject_public_key_info();
                assert_eq!(spki.algorithm.oid.to_string(), "2.16.840.1.101.3.4.3.18");
                assert!(spki.algorithm.parameters.is_none());
                assert_eq!(spki.subject_public_key.unused_bits(), 0);
                let key = SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(*seed));
                assert_eq!(
                    spki.subject_public_key.as_bytes(),
                    Some(key.expanded_key().verifying_key().encode().as_slice())
                );
                assert_eq!(cert.signature().as_bytes().map(<[u8]>::len), Some(3_309));

                let spki_der = certificate_spki(&cert_der).unwrap();
                let signature = key
                    .expanded_key()
                    .sign_deterministic(b"certificate verify", b"")
                    .unwrap()
                    .encode();
                assert_eq!(
                    verify_mldsa65_signature(&spki_der, b"certificate verify", &signature),
                    Ok(())
                );
                assert!(matches!(
                    verify_mldsa65_signature(&spki_der, b"another message", &signature),
                    Err(TlsError::SignatureVerification(_))
                ));
                let with_context = key
                    .expanded_key()
                    .sign_deterministic(b"certificate verify", b"ctx")
                    .unwrap()
                    .encode();
                verify_mldsa65_signature(&spki_der, b"certificate verify", &with_context)
                    .expect_err("only the empty FIPS 204 context verifies");
            }

            #[test]
            fn a_hand_shaped_valid_certificate_verifies() {
                let verified = verify(Shape::valid(&public_key())).expect("valid");
                assert!(verified.cert_is_pq);
            }

            #[test]
            fn present_signature_algorithm_parameters_are_rejected() {
                let mut shape = Shape::valid(&public_key());
                shape.algorithm.parameters = null();
                assert!(matches!(
                    verify(shape),
                    Err(TlsError::UnsupportedSignatureAlgorithm(_))
                ));
            }

            #[test]
            fn present_key_parameters_or_another_key_algorithm_are_rejected() {
                let mut with_parameters = Shape::valid(&public_key());
                with_parameters.key_algorithm.parameters = null();
                let mut ecdsa_key = Shape::valid(&public_key());
                ecdsa_key.key_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
                for shape in [with_parameters, ecdsa_key] {
                    assert!(matches!(verify(shape), Err(TlsError::InvalidPublicKey(_))));
                }
            }

            #[test]
            fn a_key_that_is_not_an_octet_aligned_1952_byte_bit_string_is_rejected() {
                let key = public_key();
                let mut unaligned = Shape::valid(&key);
                unaligned.key = BitString::new(1, key.clone()).unwrap();
                let short = Shape::valid(&key[..key.len() - 1]);
                let long = Shape::valid(&[&key[..], &[0]].concat());
                for shape in [unaligned, short, long] {
                    assert!(matches!(verify(shape), Err(TlsError::InvalidPublicKey(_))));
                }
            }

            #[test]
            fn a_signature_that_is_not_an_octet_aligned_3309_byte_bit_string_is_rejected() {
                let shapes: [fn(Vec<u8>) -> BitString; 4] = [
                    |signature| BitString::new(1, signature).unwrap(),
                    |signature| aligned(signature[..3_308].to_vec()),
                    |signature| aligned([&signature[..], &[0]].concat()),
                    |mut signature| {
                        signature[100] ^= 1;
                        aligned(signature)
                    },
                ];
                for signature in shapes {
                    let mut shape = Shape::valid(&public_key());
                    shape.signature = signature;
                    assert_eq!(verify(shape), Err(TlsError::InvalidSelfSignature));
                }
            }

            /// `tbs_der` signed with `signature` under outer algorithm
            /// `algorithm`, whatever the TBS's own `signature` field says.
            fn with_outer(tbs_der: &[u8], algorithm: &AlgorithmIdentifierOwned) -> Vec<u8> {
                let body = [
                    tbs_der,
                    &algorithm.to_der().unwrap(),
                    &aligned(sign(tbs_der)).to_der().unwrap(),
                ]
                .concat();
                let header = der::Header::new(
                    der::Tag::Sequence,
                    der::Length::try_from(body.len()).unwrap(),
                );
                [header.to_der().unwrap(), body].concat()
            }

            #[test]
            fn mismatched_inner_and_outer_signature_algorithms_are_rejected() {
                let ecdsa = AlgorithmIdentifierOwned {
                    oid: ECDSA_WITH_SHA256,
                    parameters: None,
                };
                let (mldsa_cert, _) = build_mldsa65_certificate(
                    &ed25519(),
                    test_certificate_validity(),
                    &mut TestRng(11),
                    &[],
                )
                .unwrap();
                let (ecdsa_cert, _) = test_certificate(&[]);
                for (cert, outer) in [(mldsa_cert, ecdsa), (ecdsa_cert, ml_dsa_65_algorithm())] {
                    let tbs = extract_tbs_der(&cert).unwrap();
                    assert_eq!(
                        verify_libp2p_certificate(&with_outer(tbs, &outer), now()),
                        Err(TlsError::InvalidSelfSignature)
                    );
                }
            }

            #[test]
            fn a_certificate_verify_key_must_be_ml_dsa_65() {
                let (cert, _) = test_certificate(&[]);
                let spki = certificate_spki(&cert).unwrap();
                assert!(matches!(
                    verify_mldsa65_signature(&spki, b"m", &[0; 3_309]),
                    Err(TlsError::InvalidPublicKey(_))
                ));
            }
        }
    }
}
