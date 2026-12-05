//! The member protocol ([`MEMBER_PROTOCOL_ID`]): how two mesh nodes show
//! each other that the relay's public identity vouches for their backbone
//! keys (ADR 0028).
//!
//! Every node holds the public identity's secret key, so at startup it signs
//! [`member_proof_message`] for its own backbone peer id. On each new
//! backbone connection both sides open a member stream, send that signature
//! and half-close. The receiver checks it against the public key
//! and the connection's remote peer id (authenticated by the transport's
//! handshake), answers [`MEMBER_ACCEPT`] and half-closes. Each message is
//! judged only at its sender's half-close, so a short or long one is a
//! rejection; [`MemberReader`] buffers it, never past the expected length.

use alloc::vec::Vec;

use minip2p_core::PeerId;
use minip2p_identity::{Keypair, PublicKey, SignError};

/// The member protocol, opened by both sides of every backbone connection.
pub const MEMBER_PROTOCOL_ID: &str = "/minip2p/relay-mesh/member/1.0.0";

/// The receiver's whole answer to a valid proof.
pub const MEMBER_ACCEPT: u8 = 0x01;

/// How long a new backbone connection may stay unverified before it is
/// closed, in milliseconds.
pub const MEMBER_PROOF_TIMEOUT_MS: u64 = 5_000;

const PROOF_DOMAIN: &[u8] = b"minip2p relay mesh member v1";

/// What the public identity signs for `backbone`: a domain string, then the
/// backbone peer id's bytes. Shared by signing and verification.
pub fn member_proof_message(backbone: &PeerId) -> Vec<u8> {
    let mut message = PROOF_DOMAIN.to_vec();
    message.extend_from_slice(&backbone.to_bytes());
    message
}

/// Signs the member proof for `backbone` with the public identity.
pub fn sign_member_proof(public: &Keypair, backbone: &PeerId) -> Result<Vec<u8>, SignError> {
    public.sign(&member_proof_message(backbone))
}

/// Whether `proof` is `public_key`'s signature for `backbone`.
pub fn verify_member_proof(public_key: &PublicKey, backbone: &PeerId, proof: &[u8]) -> bool {
    public_key
        .verify(&member_proof_message(backbone), proof)
        .is_ok()
}

/// Why a member message was malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MemberMessageError {
    /// More bytes arrived than the message holds.
    #[error("more bytes than the message holds")]
    TooLong,
    /// The sender half-closed before the whole message arrived.
    #[error("ended before the whole message arrived")]
    TooShort,
}

/// Buffers one fixed-size member message (a proof, or an accept) until its
/// sender half-closes. The buffer never grows past the expected length,
/// however much an unverified peer sends: bytes past the message only mark
/// it too long, judged at the half-close like a short one.
#[derive(Clone, Debug)]
pub struct MemberReader {
    buf: Vec<u8>,
    expected: usize,
    too_long: bool,
}

impl MemberReader {
    /// A reader for a peer's `expected_len`-byte proof: the public key's
    /// [`expected_signature_len`](PublicKey::expected_signature_len).
    pub const fn proof(expected_len: usize) -> Self {
        Self::exactly(expected_len)
    }

    /// A reader for the one-byte answer to this node's proof.
    pub const fn accept() -> Self {
        Self::exactly(1)
    }

    const fn exactly(expected: usize) -> Self {
        Self {
            buf: Vec::new(),
            expected,
            too_long: false,
        }
    }

    /// Takes one read. Bytes past the message are dropped and make
    /// [`finish`](Self::finish) fail.
    pub fn push(&mut self, data: &[u8]) {
        if self.buf.len().saturating_add(data.len()) <= self.expected {
            self.buf.extend_from_slice(data);
        } else {
            self.too_long = true;
        }
    }

    /// The whole message, at the sender's half-close.
    pub fn finish(&self) -> Result<&[u8], MemberMessageError> {
        if self.too_long {
            return Err(MemberMessageError::TooLong);
        }
        if self.buf.len() < self.expected {
            return Err(MemberMessageError::TooShort);
        }
        Ok(&self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use minip2p_identity::Ed25519Keypair;

    fn keypair(seed: u8) -> Keypair {
        Ed25519Keypair::from_secret_key_bytes([seed; 32]).into()
    }

    #[test]
    fn a_proof_verifies_only_for_its_backbone_and_public_key() {
        let (public, other) = (keypair(1), keypair(2));
        let (backbone, stranger) = (keypair(3).peer_id(), keypair(4).peer_id());
        let proof = sign_member_proof(&public, &backbone).expect("ed25519 signs");
        assert!(verify_member_proof(&public.public_key(), &backbone, &proof));
        assert!(!verify_member_proof(
            &public.public_key(),
            &stranger,
            &proof
        ));
        assert!(!verify_member_proof(&other.public_key(), &backbone, &proof));
    }

    #[test]
    fn a_reader_takes_split_reads_and_rejects_short_or_long_messages() {
        let mut reader = MemberReader::proof(64);
        reader.push(&[7; 10]);
        assert_eq!(reader.finish(), Err(MemberMessageError::TooShort));
        reader.push(&[7; 54]);
        assert_eq!(reader.finish(), Ok(&[7; 64][..]));
        reader.push(&[7]);
        assert_eq!(reader.finish(), Err(MemberMessageError::TooLong));

        let mut accept = MemberReader::accept();
        assert_eq!(accept.finish(), Err(MemberMessageError::TooShort));
        accept.push(&[MEMBER_ACCEPT]);
        assert_eq!(accept.finish(), Ok(&[MEMBER_ACCEPT][..]));
        accept.push(&[0]);
        assert_eq!(accept.finish(), Err(MemberMessageError::TooLong));
    }
}
