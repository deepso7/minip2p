# minip2p-tls

libp2p TLS certificate generation and verification for minip2p.

Implements the [libp2p TLS spec](https://github.com/libp2p/specs/blob/master/tls/tls.md) for peer authentication over TLS 1.3. Transport-agnostic: reusable by QUIC, TCP, WebSocket, and future transport adapters.

## What it does

- **Certificate generation**: creates a self-signed X.509 certificate with an ephemeral ECDSA P-256 signing key and a libp2p Public Key Extension (OID `1.3.6.1.4.1.53594.1.1`) carrying the host identity, signed by its `Keypair` (`generate_certificate*` and `webtransport_certificate` take `&Keypair`; a key that cannot sign is `TlsError::CertificateGeneration`). The `std` wrapper backdates NotBefore by one hour, so a verifier whose clock runs slightly behind still accepts a fresh certificate. With the `pq` feature, `generate_mldsa65_certificate*` builds the same certificate around a throwaway [ML-DSA-65 key](#ml-dsa-65-certificates) instead.
- **Certificate verification**: parses a peer's DER-encoded certificate, verifies the self-signature (ECDSA P-256 with SHA-256, or ML-DSA-65 with `pq`), and derives the remote peer's `PeerId` from the extension's host-key signature. It rejects a certificate whose outer `signatureAlgorithm` differs from its TBSCertificate's `signature` field, that is expired or not yet valid, carries the libp2p extension more than once, or carries any other critical extension. Each rejection is a distinct `TlsError` variant.

The crate reads no clock, so the caller passes the current time. Verification returns a `VerifiedCertificate`: the peer's `PeerId`, and whether the certificate key (`cert_is_pq`) and the host key (`identity_is_pq`) are post-quantum:

```rust
use minip2p_tls::verify_libp2p_certificate;

// `now` is a `core::time::Duration` since the Unix epoch.
let verified = verify_libp2p_certificate(&cert_der, now)?;
let peer_id = verified.peer_id;
```

`certificate_spki(&cert_der)` returns a certificate's DER-encoded SubjectPublicKeyInfo, so a TLS stack can check the handshake's CertificateVerify signature against the key the libp2p extension vouches for. `certificate_validity(&cert_der)` reads any certificate's validity window without verifying it, so a transport can refuse to serve an operator's CA-signed certificate that has already expired.

The spec also forbids certificate chains. The verifier sees one certificate, so the transport must reject a peer that presents more than one (the QUIC transport does).

### ML-DSA-65 certificates

With the `pq` feature, `generate_mldsa65_certificate_with_rng(&keypair, validity, &mut rng)` (and the `std` wrapper `generate_mldsa65_certificate(&keypair)`) returns `(cert_der, seed)`: a libp2p certificate whose own key is a fresh ML-DSA-65 key, and that key's 32-byte FIPS 204 seed in a `Zeroizing` buffer, from which a TLS stack derives the signer for CertificateVerify. The certificate is built with `x509-cert`, `spki` and `der`:

- the SubjectPublicKeyInfo is RFC 9881's: algorithm `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`) with parameters absent, and the 1,952-byte public key as an octet-aligned `BIT STRING`;
- the libp2p extension carries the host key's signature over `"libp2p-tls-handshake:" || SPKI_DER`, exactly as for a P-256 certificate (for an RFC 10073 composite host, the composite signature);
- the certificate is self-signed with pure, hedged ML-DSA-65 over the TBSCertificate (empty FIPS 204 context), a 3,309-byte signature.

Verification accepts such a certificate only in that exact shape: matching inner and outer `id-ml-dsa-65` with absent parameters, an `id-ml-dsa-65` key, and octet-aligned `BIT STRING`s holding exactly 1,952 and 3,309 bytes. Without `pq` it fails with `TlsError::UnsupportedSignatureAlgorithm`. `verify_mldsa65_signature(spki_der, message, signature)` applies the same key rules to a TLS 1.3 CertificateVerify with the `mldsa65` scheme (`0x0905`, empty context).

The ML-DSA-65 key only proves possession of the certificate in the handshake. The peer's identity is the host key in the extension, so a composite host's binding is RFC 10073's `ML-DSA-65 + Ed25519`, while its live CertificateVerify is a single, pure ML-DSA-65 signature by the throwaway key. An Ed25519 host can also carry an ML-DSA-65 certificate (`cert_is_pq` without `identity_is_pq`).

RustCrypto's `ml-dsa` has not had an independent security audit; see `minip2p-quic`'s README for the audit policy.

### WebTransport certificates

The `webtransport` module builds the certificates a WebTransport listener presents to browsers. They are self-signed X.509v3 ECDSA P-256 end-entity certificates (critical basic constraints `CA:false` and key usage `digitalSignature`, extended key usage server + client auth) with no libp2p extension (Noise proves the peer identity instead) and are a pure function of the host key and a certificate period, so a restarted node serves the same certificate:

```rust
use minip2p_tls::webtransport::{certhash, next_boundary, period_at, webtransport_certificate};

let period = period_at(now_unix_secs);
let (cert_der, pkcs8_key_der) = webtransport_certificate(&keypair, period)?;
let hash = certhash(&cert_der); // sha2-256 multihash for /certhash/<hash>
let rotate_at = next_boundary(now_unix_secs);
```

- Periods are 13 days long; period `k` starts at `k · 13 days` Unix seconds.
- Certificate `k` is valid from 1 h before its period starts for exactly 14 days (the browser maximum).
- The key is HKDF-SHA256 over the host secret (salt = the big-endian period, info = `"minip2p webtransport certificate"`, with a counter appended on the rare out-of-range scalar), and the signature is RFC 6979 deterministic. For an Ed25519 host the secret is its 32-byte seed (certhashes are pinned by a test); for an RFC 10073 composite host it is `SHA-256("minip2p-webtransport-ikm" || ml_dsa_65_seed || ed25519_seed)`, so the certificate never matches one derived from the Ed25519 half alone.

### Host key types

| Key type | Verified |
| --- | --- |
| Ed25519 | yes |
| RFC 10073 `ML-DSA-65 + Ed25519` composite (`KeyType` `0x5051`) | with the `pq` feature (both halves must verify); otherwise `TlsError::UnsupportedKeyType`. The certificate key is ECDSA P-256 or ML-DSA-65 |
| ECDSA P-256 | yes |
| ECDSA on other curves | no, `TlsError::UnsupportedKeyType` |
| secp256k1 | no, deferred (would need a `k256` dependency); `TlsError::UnsupportedKeyType` |
| RSA | no, optional in the spec; `TlsError::UnsupportedKeyType` |

## `no_std` support

Verification and generation (including ML-DSA-65 with `pq`) both work in `no_std + alloc`. The core generation function accepts caller-provided `Validity` and `CryptoRng`:

```rust
use minip2p_tls::{generate_certificate_with_rng, Validity};

let (cert_der, key_der) = generate_certificate_with_rng(&keypair, validity, &mut rng)?;
```

The `std` feature adds a convenience wrapper that uses OS randomness and a default validity window:

```rust
use minip2p_tls::generate_certificate;

let (cert_der, key_der) = generate_certificate(&keypair)?;
```

```sh
# Verify no_std builds (verification + generation)
cargo check -p minip2p-tls --no-default-features
```

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `std` | yes | OS randomness convenience wrapper (`generate_certificate`) |
| `pq` | no | Verify and sign with RFC 10073 `ML-DSA-65 + Ed25519` composite host keys (`minip2p-identity/pq`), and generate and verify [ML-DSA-65 certificates](#ml-dsa-65-certificates) (`ml-dsa`) |
