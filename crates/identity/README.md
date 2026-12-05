# minip2p-identity

Small, `no_std`-friendly libp2p identity crate focused on public and private key protobuf encoding, peer ID derivation, the crypto-agile host `Keypair`, feature-gated Ed25519 key generation, and (`pq` feature) RFC 10073 `ML-DSA-65 + Ed25519` composite keys.

## Features

- Deterministic protobuf encoding/decoding for `PublicKey` (`Type`, then `Data`).
- Key type enum values matching libp2p: `RSA`, `Ed25519`, `Secp256k1`, `ECDSA`, plus the private-use `HybridEd25519MlDsa65 = 0x5051`, which decodes in every build.
- Peer ID derivation from protobuf-encoded public keys:
  - `identity` multihash for encoded key length `<= 42` bytes.
  - `sha2-256` multihash for encoded key length `> 42` bytes.
- Peer ID string support:
  - Legacy base58btc multihash form (`Qm...`, `12D3Koo...`).
  - CIDv1 with `libp2p-key` multicodec (`0x72`) in base32 multibase (`b...`).
- Typed multihash API via `PeerMultihash` (`multihash::Multihash<64>`), also exported as `Multihash` for non-peer uses such as WebTransport certhashes.
- Public `multibase` module with the text codecs peer ids use, for other multibase values: `encode_base58btc`/`decode_base58btc`, `encode_base32_lower`/`decode_base32` (case-insensitive) and `decode_base16`. They take the payload without its multibase prefix and fail with `MultibaseError`.
- Ed25519 keypair generation (`ed25519` feature, enabled by default) with:
  - `generate()` for `std` users.
  - `generate_with_rng(...)` for `no_std` users.
- Ed25519 signatures (`ed25519` feature):
  - `Ed25519Keypair::sign(...)` for message signing.
  - `PublicKey::verify(message, signature: &[u8])` for signature verification with typed errors; `PublicKey::expected_signature_len()` gives the length a key type's verifier accepts (`Some(64)` for Ed25519).
- `Keypair`, the host identity every transport and protocol takes: a `#[non_exhaustive]` enum over key types (today `Keypair::Ed25519`), built with `Keypair::from(ed25519_keypair)` or `Keypair::generate_ed25519()`. It exposes `public_key()`, `peer_id()`, `key_type()`, `is_pq()` and a deterministic `sign(...) -> Result<Vec<u8>, SignError>` that never draws randomness. Equality compares public keys only, and `Debug` prints the peer ID, never secret bytes. Dispatch through these methods rather than matching on variants.
- `PeerId::is_inline_public_key()` reports whether a peer ID embeds its public key (an `identity` multihash) or hashes it.
- Canonical libp2p `PrivateKey` protobuf for every key type: `Keypair::to_protobuf_bytes()` (wiped on drop) and the strict `Keypair::from_protobuf_bytes()` (tag order `Type` then `Data`, minimal varints, no duplicate, unknown or trailing fields; typed `SecretKeyError`). Ed25519 is the standard 64-byte `seed || public_key` (68 bytes in all, the public half checked against the seed on import; a bare 32-byte seed is also accepted); a composite key is its 64-byte seed (70 bytes in all).

## Post-quantum composite keys (`pq` feature)

`HybridKeypair` (and `Keypair::HybridEd25519MlDsa65`, `Keypair::generate_hybrid()`) implements RFC 10073 `id-MLDSA65-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.48`) on the pure-Rust `ml-dsa` crate. Every encoding puts ML-DSA-65 first:

| Value | Layout | Size |
| --- | --- | --- |
| Public key | `ml_dsa_65_pk \|\| ed25519_pk` | 1,984 B (1,991 B as a `PublicKey` protobuf) |
| Signature | `ml_dsa_65_sig \|\| ed25519_sig` | 3,373 B |
| Private seed | `ml_dsa_65_seed \|\| ed25519_seed` | 64 B |

Both components sign `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || 0x00 || SHA-512(message)`, ML-DSA-65 with the label as its context string. `PublicKey::verify` checks exact lengths, then Ed25519 (the cheap filter), then ML-DSA-65, and fails unless both verify. `Keypair::sign` is deterministic (FIPS 204's deterministic variant, no randomness, safe in sans-I/O code); `Keypair::sign_with_rng` hedges ML-DSA with caller randomness. Clones share one `Arc` holding the seed and the expanded keys, all wiped on drop, and `Debug` prints only the peer ID. Composite peer IDs are SHA-256 multihashes. Without `pq`, a composite public key still decodes, but verification fails with `VerifyError::UnsupportedKeyType` and `from_protobuf_bytes` with `SecretKeyError::UnsupportedKeyType`.

Key separation: there is no accessor for either component key, and fresh keys draw 64 independent random bytes. A composite seed imported with `from_protobuf_bytes` or `HybridKeypair::from_seed_bytes` must come from a previous composite key generation; neither half may ever be used as a standalone key or in another composite, and that provenance is the caller's obligation. RustCrypto `ml-dsa` has not had an independent audit; the composite keeps Ed25519's classical security if ML-DSA is broken, but not against implementation bugs or side channels.

The official RFC 10073 Appendix E test vector for this algorithm is checked in `testdata/` and verified by the unit tests.

On bare-metal `thumbv7em-none-eabi` release builds, upstream `ml-dsa 0.1.2` allocates ~90 KiB of stack for composite signing (~49 KiB for verification) inside its internal routines, so stack-constrained MCUs should leave the `pq` feature off.

## Usage

Quick start (default features / `std`):

```rust
use minip2p_identity::Ed25519Keypair;

let keypair = Ed25519Keypair::generate();
let peer_id = keypair.peer_id();

println!("peer id (base58): {}", peer_id.to_base58());
println!("peer id (cidv1): {}", peer_id.to_cid_base32());
```

Recover from secret key bytes:

```rust
use minip2p_identity::Ed25519Keypair;

let generated = Ed25519Keypair::generate();
let restored = Ed25519Keypair::from_secret_key_bytes(generated.secret_key_bytes());

assert_eq!(restored.public_key_bytes(), generated.public_key_bytes());
assert_eq!(restored.peer_id(), generated.peer_id());
```

Generate in `no_std` by supplying your own CSPRNG (`ed25519` feature):

```rust
use minip2p_identity::Ed25519Keypair;
use rand_core::CryptoRngCore;

fn generate_with_rng<R: CryptoRngCore + ?Sized>(rng: &mut R) -> Ed25519Keypair {
    Ed25519Keypair::generate_with_rng(rng)
}
```

Sign and verify messages with the host `Keypair`:

```rust
use minip2p_identity::{Ed25519Keypair, Keypair};

let keypair = Keypair::from(Ed25519Keypair::from_secret_key_bytes([42u8; 32]));
let message = b"payload";
let signature = keypair.sign(message)?;

keypair.public_key().verify(message, &signature)?;

// Recommended for protocol payloads: sign a domain-separated byte string,
// e.g. b"/minip2p/ping/1" || payload.
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Error semantics

`PeerId` parsing returns typed errors (`PeerIdError`) with context useful for callers:

- `UnsupportedMultibase(char)`: CID text had an unsupported multibase prefix.
- `InvalidBase58Character { character, index }`: base58 decode failed with exact character position.
- `InvalidBase32Character { character, index }`: base32 decode failed with exact character position.
- `InvalidCidVersionVarint(..)`: failed to decode CID version varint.
- `InvalidCidMulticodecVarint(..)`: failed to decode CID multicodec varint.
- `UnsupportedCidVersion(u64)` / `UnsupportedMulticodec(u64)`: CID decoded but did not match required libp2p values.
- `InvalidMultihash(String)`: multihash parser rejected bytes (includes parser message).
- `InvalidSha256DigestLength { actual }`: SHA2-256 code was present with a non-32-byte digest.

`PublicKey` decoding returns `PublicKeyError` for deterministic protobuf violations (wrong tags/order, invalid varints, unknown key type, or mismatched data length).

Example caller-side error handling:

```rust
use minip2p_identity::{PeerId, PeerIdError, VarintError};

fn parse_peer_id(input: &str) -> Result<PeerId, String> {
    match input.parse::<PeerId>() {
        Ok(peer_id) => Ok(peer_id),
        Err(PeerIdError::InvalidBase58Character { character, index }) => {
            Err(format!("base58 error at index {index}: '{character}'"))
        }
        Err(PeerIdError::InvalidBase32Character { character, index }) => {
            Err(format!("base32 error at index {index}: '{character}'"))
        }
        Err(PeerIdError::InvalidCidVersionVarint(VarintError::BufferTooShort)) => {
            Err("cid version is truncated".to_string())
        }
        Err(other) => Err(other.to_string()),
    }
}
```

`no_std`-friendly classification (no formatting/allocation in the handler):

```rust
use minip2p_identity::{PeerId, PeerIdError, VarintError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseClass {
    InvalidBase58Char { character: char, index: usize },
    InvalidBase32Char { character: char, index: usize },
    TruncatedCidVersion,
    Other,
}

fn classify_peer_id_error(err: PeerIdError) -> ParseClass {
    match err {
        PeerIdError::InvalidBase58Character { character, index } => {
            ParseClass::InvalidBase58Char { character, index }
        }
        PeerIdError::InvalidBase32Character { character, index } => {
            ParseClass::InvalidBase32Char { character, index }
        }
        PeerIdError::InvalidCidVersionVarint(VarintError::BufferTooShort) => {
            ParseClass::TruncatedCidVersion
        }
        _ => ParseClass::Other,
    }
}

fn parse_peer_id_no_std(input: &str) -> Result<PeerId, ParseClass> {
    input.parse::<PeerId>().map_err(classify_peer_id_error)
}
```

Mapping classes to stable numeric codes (useful for embedded telemetry):

```rust
fn parse_class_code(class: ParseClass) -> u16 {
    match class {
        ParseClass::InvalidBase58Char { .. } => 1001,
        ParseClass::InvalidBase32Char { .. } => 1002,
        ParseClass::TruncatedCidVersion => 1003,
        ParseClass::Other => 1999,
    }
}
```

## no_std

Disable default features:

```toml
[dependencies]
minip2p-identity = { path = "crates/identity", default-features = false }
```

Enable Ed25519 key generation in `no_std`:

```toml
[dependencies]
minip2p-identity = { path = "crates/identity", default-features = false, features = [
  "ed25519",
] }
```

```bash
cargo add rand_core --no-default-features
```

## Scope

This crate covers key container encoding and peer ID computation/parsing. It includes feature-gated Ed25519 key generation and signature primitives (`ed25519`, enabled by default) and RFC 10073 composite keys (`pq`, off by default; it implies `ed25519`).
