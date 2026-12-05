//! Peer identity primitives for minip2p.
//!
//! Provides the crypto-agile host [`Keypair`], Ed25519 key generation, the
//! RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite key (`pq` feature),
//! public and private key protobuf encoding, peer id derivation and parsing,
//! and signature verification. `no_std` + `alloc` compatible.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "ed25519")]
mod ed25519;
#[cfg(feature = "pq")]
mod hybrid;
mod key;
mod keypair;
pub mod multibase;
mod peer_id;

#[cfg(feature = "ed25519")]
pub use ed25519::{
    ED25519_PUBLIC_KEY_LENGTH, ED25519_SECRET_KEY_LENGTH, ED25519_SIGNATURE_LENGTH, Ed25519Keypair,
};
#[cfg(feature = "pq")]
pub use hybrid::{
    HYBRID_PUBLIC_KEY_LENGTH, HYBRID_SEED_LENGTH, HYBRID_SIGNATURE_LENGTH, HybridKeypair,
};
#[cfg(feature = "ed25519")]
pub use key::VerifyError;
pub use key::{KeyType, PublicKey, PublicKeyError};
pub use keypair::{Keypair, SecretKeyError, SignError};
pub use peer_id::{
    PEER_ID_MULTIHASH_SIZE, PeerId, PeerIdError, PeerMultihash, VarintError, read_uvarint,
    read_uvarint_with_remainder, uvarint_len, write_uvarint,
};

/// Multihash with up to 64 digest bytes (`multihash::Multihash<64>`).
///
/// The same type as [`PeerMultihash`], named for uses beyond peer ids such as
/// WebTransport certificate hashes.
pub type Multihash = PeerMultihash;

/// Helpers shared by this crate's unit tests.
#[cfg(test)]
pub(crate) mod test_util {
    use alloc::vec::Vec;

    /// A deterministic linear congruential generator posing as a CSPRNG.
    #[cfg(feature = "ed25519")]
    pub(crate) struct TestRng(u64);

    #[cfg(feature = "ed25519")]
    impl TestRng {
        pub(crate) fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    #[cfg(feature = "ed25519")]
    impl rand_core::TryRng for TestRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            Ok(self.0)
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                let len = chunk.len();
                chunk.copy_from_slice(&bytes[..len]);
            }
            Ok(())
        }
    }

    #[cfg(feature = "ed25519")]
    impl rand_core::TryCryptoRng for TestRng {}

    /// Decodes an even-length hex string into bytes; panics on invalid input.
    pub(crate) fn decode_hex(input: &str) -> Vec<u8> {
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
}
