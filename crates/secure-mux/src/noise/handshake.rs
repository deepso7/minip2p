//! The Noise XX and `XXhfs` handshake state machines.
//!
//! [`NoiseVariant::Xx`] is libp2p's `Noise_XX_25519_ChaChaPoly_SHA256`.
//! [`NoiseVariant::XxHfsMlKem768`] (feature `pq`) is
//! `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` (`noise_hfs_spec` rev 1):
//! XX with an ML-KEM-768 key encapsulation mixed into the chaining key
//! between `ee` and `s`, protecting recorded session traffic unless both
//! X25519 and ML-KEM-768 are broken. Its handshake payloads sign the
//! transcript hash with a role label rather than only the static key (see
//! [`Binding::Transcript`]); under [`PqAuthPolicy::Prefer`] a peer proving an
//! Ed25519 identity is still accepted, while active post-quantum peer
//! authentication requires a composite remote identity and is enforced by
//! [`PqAuthPolicy::Require`].

#[cfg(feature = "pq")]
use alloc::boxed::Box;
use alloc::vec::Vec;

use minip2p_core::PqAuthPolicy;
use minip2p_identity::{Keypair, PeerId, PublicKey};
#[cfg(feature = "pq")]
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
#[cfg(feature = "pq")]
use zeroize::Zeroizing;

use crate::noise::cipher::CipherState;
#[cfg(feature = "pq")]
use crate::noise::cipher::TAG_LEN;
use crate::noise::hkdf;
use crate::noise::payload::{NoiseExtensions, NoiseHandshakePayload};
use crate::noise::{NoiseConfig, NoiseError, NoiseRole, NoiseVariant};

const PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_ChaChaPoly_SHA256";
const SIGNATURE_PREFIX: &[u8] = b"noise-libp2p-static-key:";

/// `XXhfs` protocol name; at 44 bytes it is hashed into the initial `h`.
#[cfg(feature = "pq")]
const HFS_PROTOCOL_NAME: &[u8] = b"Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256";
/// Role label the `XXhfs` responder signs its message-2 payload under.
#[cfg(feature = "pq")]
const HFS_RESPONDER_PREFIX: &[u8] = b"minip2p-noise-hfs-v1:responder:";
/// Role label the `XXhfs` initiator signs its message-3 payload under.
#[cfg(feature = "pq")]
const HFS_INITIATOR_PREFIX: &[u8] = b"minip2p-noise-hfs-v1:initiator:";

/// Bytes of an ML-KEM-768 encapsulation key.
#[cfg(feature = "pq")]
pub(crate) const MLKEM_EK_LEN: usize = 1184;
/// Bytes of an ML-KEM-768 ciphertext.
#[cfg(feature = "pq")]
pub(crate) const MLKEM_CT_LEN: usize = 1088;
/// Bytes of `XXhfs` message 1 (`-> e, e1`): `e` and the plaintext
/// encapsulation key, with an empty payload.
#[cfg(feature = "pq")]
pub(crate) const HFS_MESSAGE1_LEN: usize = 32 + MLKEM_EK_LEN;
/// Bytes of `XXhfs` message 2 (`<- e, ee, ekem1, s, es`) before its payload
/// ciphertext.
#[cfg(feature = "pq")]
const HFS_MESSAGE2_HEAD_LEN: usize = 32 + MLKEM_CT_LEN + TAG_LEN + 32 + TAG_LEN;

pub(crate) struct HandshakeResult {
    pub(crate) send: CipherState,
    pub(crate) receive: CipherState,
    pub(crate) peer: PeerId,
    pub(crate) identity_key: PublicKey,
    /// Extensions from the verified remote payload, when it sent any.
    pub(crate) remote_extensions: Option<NoiseExtensions>,
    /// Final handshake hash `h`, identical on both ends.
    pub(crate) handshake_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    InitiatorWriteMessage1,
    InitiatorReadMessage2,
    InitiatorWriteMessage3,
    ResponderReadMessage1,
    ResponderWriteMessage2,
    ResponderReadMessage3,
    Complete,
}

/// What a handshake payload's `identity_sig` signs, besides the static key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Binding {
    /// libp2p Noise: `"noise-libp2p-static-key:" || static_pub`.
    StaticKey,
    /// `XXhfs`: `role_label || h_before_payload || static_pub`, where
    /// `h_before_payload` is the handshake hash just before the payload is
    /// encrypted, committing to the protocol name and every key and
    /// ciphertext so far. A payload signed for one handshake (or one role)
    /// fails in any other.
    #[cfg(feature = "pq")]
    Transcript {
        /// The role that signed the payload.
        signer: NoiseRole,
        /// The handshake hash just before the payload.
        hash: [u8; 32],
    },
}

impl Binding {
    fn signed_message(self, static_public: &[u8; 32]) -> Vec<u8> {
        match self {
            Self::StaticKey => [SIGNATURE_PREFIX, static_public].concat(),
            #[cfg(feature = "pq")]
            Self::Transcript { signer, hash } => {
                let label = match signer {
                    NoiseRole::Initiator => HFS_INITIATOR_PREFIX,
                    NoiseRole::Responder => HFS_RESPONDER_PREFIX,
                };
                [label, &hash, static_public].concat()
            }
        }
    }
}

pub(crate) struct HandshakeState {
    role: NoiseRole,
    step: Step,
    identity: Keypair,
    local_static: [u8; 32],
    local_ephemeral: [u8; 32],
    expected_peer: Option<PeerId>,
    local_extensions: Option<NoiseExtensions>,
    variant: NoiseVariant,
    pq_auth: PqAuthPolicy,
    /// ML-KEM randomness until it is used: the initiator's key-generation
    /// seed, or (its first half) the responder's encapsulation randomness.
    #[cfg(feature = "pq")]
    kem_seed: Option<Zeroizing<[u8; 64]>>,
    /// The initiator's ML-KEM decapsulation key between messages 1 and 2;
    /// `ml-kem` wipes it on drop.
    #[cfg(feature = "pq")]
    decapsulation_key: Option<Box<DecapsulationKey<MlKem768>>>,
    symmetric: SymmetricState,
}

/// Identity verified from a remote handshake payload.
#[derive(Debug, Eq, PartialEq)]
struct VerifiedRemote {
    peer: PeerId,
    identity_key: PublicKey,
    extensions: Option<NoiseExtensions>,
}

impl HandshakeState {
    pub(crate) fn new(config: NoiseConfig) -> Self {
        let step = match config.role {
            NoiseRole::Initiator => Step::InitiatorWriteMessage1,
            NoiseRole::Responder => Step::ResponderReadMessage1,
        };
        let protocol_name = match config.variant {
            NoiseVariant::Xx => PROTOCOL_NAME,
            #[cfg(feature = "pq")]
            NoiseVariant::XxHfsMlKem768 => HFS_PROTOCOL_NAME,
        };
        Self {
            role: config.role,
            step,
            identity: config.identity,
            local_static: config.static_secret,
            local_ephemeral: config.ephemeral_secret,
            expected_peer: config.expected_peer,
            local_extensions: config.local_extensions,
            variant: config.variant,
            pq_auth: config.pq_auth,
            #[cfg(feature = "pq")]
            kem_seed: Some(config.kem_seed),
            #[cfg(feature = "pq")]
            decapsulation_key: None,
            symmetric: SymmetricState::new(protocol_name, b""),
        }
    }

    pub(crate) fn start(&mut self) -> Result<Option<Vec<u8>>, NoiseError> {
        match self.step {
            Step::InitiatorWriteMessage1 => {
                let public = public_key(self.local_ephemeral);
                self.symmetric.mix_hash(&public);
                let mut message = public.to_vec();
                #[cfg(feature = "pq")]
                if self.variant == NoiseVariant::XxHfsMlKem768 {
                    self.write_e1(&mut message)?;
                }
                self.symmetric.encrypt_and_hash(&mut message, b"")?;
                self.step = Step::InitiatorReadMessage2;
                Ok(Some(message))
            }
            Step::ResponderReadMessage1 => Ok(None),
            _ => Err(NoiseError::AlreadyStarted),
        }
    }

    /// `e1`: the initiator's ephemeral ML-KEM-768 encapsulation key, sent in
    /// the clear (no key is set yet) and mixed into `h`.
    #[cfg(feature = "pq")]
    fn write_e1(&mut self, message: &mut Vec<u8>) -> Result<(), NoiseError> {
        let seed = self
            .kem_seed
            .take()
            .ok_or(NoiseError::InvalidState("ML-KEM seed already used"))?;
        let decapsulation_key = mlkem::generate(&seed);
        let encapsulation_key = mlkem::encapsulation_key_bytes(&decapsulation_key);
        self.symmetric
            .encrypt_and_hash(message, encapsulation_key.as_slice())?;
        self.decapsulation_key = Some(decapsulation_key);
        Ok(())
    }

    pub(crate) fn read_message(
        &mut self,
        message: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<HandshakeResult>), NoiseError> {
        match self.step {
            Step::ResponderReadMessage1 => {
                let response = match self.variant {
                    NoiseVariant::Xx => {
                        let remote = exact_array::<32>(message, "invalid Noise message 1 length")?;
                        self.symmetric.mix_hash(&remote);
                        let plaintext = self.symmetric.decrypt_and_hash(b"")?;
                        debug_assert!(plaintext.is_empty());
                        self.step = Step::ResponderWriteMessage2;
                        self.write_message2(remote)?
                    }
                    #[cfg(feature = "pq")]
                    NoiseVariant::XxHfsMlKem768 => {
                        let (remote, encapsulation_key) = self.read_hfs_message1(message)?;
                        self.step = Step::ResponderWriteMessage2;
                        self.write_hfs_message2(remote, &encapsulation_key)?
                    }
                };
                Ok((Some(response), None))
            }
            Step::InitiatorReadMessage2 => {
                let (remote_e, remote) = match self.variant {
                    NoiseVariant::Xx => self.read_message2(message)?,
                    #[cfg(feature = "pq")]
                    NoiseVariant::XxHfsMlKem768 => self.read_hfs_message2(message)?,
                };
                self.step = Step::InitiatorWriteMessage3;
                let response = self.write_message3(remote_e)?;
                let result = self.finish_with_peer(remote);
                Ok((Some(response), Some(result)))
            }
            Step::ResponderReadMessage3 => {
                let remote = self.read_message3(message)?;
                let result = self.finish_with_peer(remote);
                Ok((None, Some(result)))
            }
            _ => Err(NoiseError::UnexpectedHandshakeMessage),
        }
    }

    fn write_message2(&mut self, remote_e: [u8; 32]) -> Result<Vec<u8>, NoiseError> {
        debug_assert_eq!(self.role, NoiseRole::Responder);
        debug_assert_eq!(self.step, Step::ResponderWriteMessage2);
        let local_e_public = public_key(self.local_ephemeral);
        let mut out = local_e_public.to_vec();
        self.symmetric.mix_hash(&local_e_public);
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, remote_e)?)?;
        let local_s_public = self.write_s(&mut out, remote_e)?;
        self.write_payload(&mut out, local_s_public)?;
        self.step = Step::ResponderReadMessage3;
        Ok(out)
    }

    /// `s` then `es` (responder) or `se` (initiator): the encrypted static
    /// key, then its DH with the remote ephemeral. Returns the static key.
    fn write_s(&mut self, out: &mut Vec<u8>, remote_e: [u8; 32]) -> Result<[u8; 32], NoiseError> {
        let local_s_public = public_key(self.local_static);
        self.symmetric.encrypt_and_hash(out, &local_s_public)?;
        self.symmetric.mix_key(&dh(self.local_static, remote_e)?)?;
        Ok(local_s_public)
    }

    /// Signs and appends this side's encrypted handshake payload.
    fn write_payload(
        &mut self,
        out: &mut Vec<u8>,
        local_s_public: [u8; 32],
    ) -> Result<(), NoiseError> {
        let payload = self.local_payload(local_s_public, self.binding(self.role))?;
        self.symmetric.encrypt_and_hash(out, &payload)
    }

    /// What the next payload signed by `signer` binds to, given the
    /// handshake so far.
    fn binding(&self, signer: NoiseRole) -> Binding {
        match self.variant {
            NoiseVariant::Xx => {
                let _ = signer;
                Binding::StaticKey
            }
            #[cfg(feature = "pq")]
            NoiseVariant::XxHfsMlKem768 => Binding::Transcript {
                signer,
                hash: self.symmetric.hash,
            },
        }
    }

    /// Reads `XXhfs` message 1, returning the initiator's ephemeral X25519
    /// key and its ML-KEM-768 encapsulation key, checked as FIPS 203 §7.2
    /// requires (every coefficient below the modulus).
    #[cfg(feature = "pq")]
    fn read_hfs_message1(
        &mut self,
        message: &[u8],
    ) -> Result<([u8; 32], EncapsulationKey<MlKem768>), NoiseError> {
        if message.len() != HFS_MESSAGE1_LEN {
            return Err(NoiseError::InvalidHandshakeMessage(
                "invalid Noise message 1 length",
            ));
        }
        let (remote, encapsulation_key) =
            message
                .split_first_chunk::<32>()
                .ok_or(NoiseError::InvalidHandshakeMessage(
                    "invalid Noise message 1 length",
                ))?;
        self.symmetric.mix_hash(remote);
        let encapsulation_key = self.symmetric.decrypt_and_hash(encapsulation_key)?;
        let encapsulation_key = mlkem::checked_encapsulation_key(&encapsulation_key)?;
        let plaintext = self.symmetric.decrypt_and_hash(b"")?;
        debug_assert!(plaintext.is_empty());
        Ok((*remote, encapsulation_key))
    }

    /// Writes `XXhfs` message 2: `e, ee, ekem1, s, es` and the payload.
    #[cfg(feature = "pq")]
    fn write_hfs_message2(
        &mut self,
        remote_e: [u8; 32],
        encapsulation_key: &EncapsulationKey<MlKem768>,
    ) -> Result<Vec<u8>, NoiseError> {
        debug_assert_eq!(self.role, NoiseRole::Responder);
        let (mut out, local_s_public) =
            self.write_hfs_message2_tokens(remote_e, encapsulation_key)?;
        self.write_payload(&mut out, local_s_public)?;
        self.step = Step::ResponderReadMessage3;
        Ok(out)
    }

    /// The tokens of `XXhfs` message 2, without its payload, paired with the
    /// local static public key written by `s`.
    #[cfg(feature = "pq")]
    fn write_hfs_message2_tokens(
        &mut self,
        remote_e: [u8; 32],
        encapsulation_key: &EncapsulationKey<MlKem768>,
    ) -> Result<(Vec<u8>, [u8; 32]), NoiseError> {
        let local_e_public = public_key(self.local_ephemeral);
        let mut out = local_e_public.to_vec();
        self.symmetric.mix_hash(&local_e_public);
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, remote_e)?)?;

        let seed = self
            .kem_seed
            .take()
            .ok_or(NoiseError::InvalidState("ML-KEM seed already used"))?;
        let (ciphertext, shared_secret) = mlkem::encapsulate(encapsulation_key, &seed);
        self.symmetric
            .encrypt_and_hash(&mut out, ciphertext.as_slice())?;
        self.symmetric.mix_key(shared_secret.as_slice())?;

        let local_s_public = self.write_s(&mut out, remote_e)?;
        Ok((out, local_s_public))
    }

    /// Reads `XXhfs` message 2, returning the remote ephemeral key that
    /// message 3 needs alongside the verified identity.
    #[cfg(feature = "pq")]
    fn read_hfs_message2(
        &mut self,
        message: &[u8],
    ) -> Result<([u8; 32], VerifiedRemote), NoiseError> {
        const TOO_SHORT: NoiseError =
            NoiseError::InvalidHandshakeMessage("Noise message 2 is too short");
        if message.len() < HFS_MESSAGE2_HEAD_LEN + TAG_LEN {
            return Err(TOO_SHORT);
        }
        let (remote_e, rest) = message.split_first_chunk::<32>().ok_or(TOO_SHORT)?;
        self.symmetric.mix_hash(remote_e);
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, *remote_e)?)?;

        let (ciphertext, rest) = rest
            .split_at_checked(MLKEM_CT_LEN + TAG_LEN)
            .ok_or(TOO_SHORT)?;
        let ciphertext = self.symmetric.decrypt_and_hash(ciphertext)?;
        let ciphertext = Ciphertext::<MlKem768>::try_from(ciphertext.as_slice())
            .map_err(invalid_kem_ciphertext)?;
        let decapsulation_key = self
            .decapsulation_key
            .take()
            .ok_or(NoiseError::InvalidState("ML-KEM decapsulation key is gone"))?;
        let shared_secret = mlkem::decapsulate(&decapsulation_key, &ciphertext);
        drop(decapsulation_key);
        self.symmetric.mix_key(shared_secret.as_slice())?;

        let (remote_s, payload) = rest.split_at_checked(32 + TAG_LEN).ok_or(TOO_SHORT)?;
        let remote_s = self.read_s(remote_s)?;
        let verified = self.read_payload(payload, remote_s)?;
        Ok((*remote_e, verified))
    }

    /// Reads XX message 2, returning the remote ephemeral key that message 3
    /// needs alongside the verified identity.
    fn read_message2(&mut self, message: &[u8]) -> Result<([u8; 32], VerifiedRemote), NoiseError> {
        if message.len() < 32 + 48 + 16 {
            return Err(NoiseError::InvalidHandshakeMessage(
                "Noise message 2 is too short",
            ));
        }
        let remote_e = exact_array(
            message
                .get(..32)
                .ok_or(NoiseError::InvalidHandshakeMessage(
                    "Noise message 2 is too short",
                ))?,
            "invalid remote ephemeral key",
        )?;
        self.symmetric.mix_hash(&remote_e);
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, remote_e)?)?;

        let remote_s = self.read_s(message.get(32..80).ok_or(
            NoiseError::InvalidHandshakeMessage("Noise message 2 is too short"),
        )?)?;
        let verified = self.read_payload(
            message
                .get(80..)
                .ok_or(NoiseError::InvalidHandshakeMessage(
                    "Noise message 2 is too short",
                ))?,
            remote_s,
        )?;
        Ok((remote_e, verified))
    }

    /// Decrypts the remote static key, then mixes its DH with the local
    /// ephemeral (`es` for the initiator, `se` for the responder).
    fn read_s(&mut self, ciphertext: &[u8]) -> Result<[u8; 32], NoiseError> {
        let remote_s_bytes = self.symmetric.decrypt_and_hash(ciphertext)?;
        let remote_s = exact_array::<32>(&remote_s_bytes, "invalid remote static key")?;
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, remote_s)?)?;
        Ok(remote_s)
    }

    /// Decrypts and verifies the remote's handshake payload, signed by the
    /// other role over the handshake so far.
    fn read_payload(
        &mut self,
        ciphertext: &[u8],
        remote_static: [u8; 32],
    ) -> Result<VerifiedRemote, NoiseError> {
        let binding = self.binding(self.role.peer());
        let payload = self.symmetric.decrypt_and_hash(ciphertext)?;
        self.verify_payload(&payload, remote_static, binding)
    }

    fn write_message3(&mut self, remote_e: [u8; 32]) -> Result<Vec<u8>, NoiseError> {
        debug_assert_eq!(self.role, NoiseRole::Initiator);
        debug_assert_eq!(self.step, Step::InitiatorWriteMessage3);
        let mut out = Vec::new();
        let local_s_public = self.write_s(&mut out, remote_e)?;
        self.write_payload(&mut out, local_s_public)?;
        self.step = Step::Complete;
        Ok(out)
    }

    fn read_message3(&mut self, message: &[u8]) -> Result<VerifiedRemote, NoiseError> {
        if message.len() < 48 + 16 {
            return Err(NoiseError::InvalidHandshakeMessage(
                "Noise message 3 is too short",
            ));
        }
        let remote_s = self.read_s(message.get(..48).ok_or(
            NoiseError::InvalidHandshakeMessage("Noise message 3 is too short"),
        )?)?;
        let verified = self.read_payload(
            message
                .get(48..)
                .ok_or(NoiseError::InvalidHandshakeMessage(
                    "Noise message 3 is too short",
                ))?,
            remote_s,
        )?;
        self.step = Step::Complete;
        Ok(verified)
    }

    fn local_payload(
        &self,
        static_public: [u8; 32],
        binding: Binding,
    ) -> Result<Vec<u8>, NoiseError> {
        let signature = self
            .identity
            .sign(&binding.signed_message(&static_public))
            .map_err(NoiseError::SigningFailed)?;
        Ok(NoiseHandshakePayload::new(
            self.identity.public_key(),
            signature,
            self.local_extensions.clone(),
        )
        .encode())
    }

    fn verify_payload(
        &self,
        payload: &[u8],
        remote_static: [u8; 32],
        binding: Binding,
    ) -> Result<VerifiedRemote, NoiseError> {
        let payload = NoiseHandshakePayload::decode(payload)?;
        #[expect(
            clippy::map_err_ignore,
            reason = "NoiseError deliberately exposes a stable identity-key error."
        )]
        let identity_key = PublicKey::decode_protobuf(&payload.identity_key)
            .map_err(|_| NoiseError::InvalidIdentityKey)?;
        #[expect(
            clippy::map_err_ignore,
            reason = "Signature verification details are intentionally not exposed to peers."
        )]
        identity_key
            .verify(
                &binding.signed_message(&remote_static),
                &payload.identity_sig,
            )
            .map_err(|_| NoiseError::InvalidIdentitySignature)?;
        if self.pq_auth == PqAuthPolicy::Require && !identity_key.is_pq() {
            return Err(NoiseError::ClassicalRemoteIdentity);
        }
        let peer = PeerId::from_public_key(&identity_key);
        if self
            .expected_peer
            .as_ref()
            .is_some_and(|expected| expected != &peer)
        {
            return Err(NoiseError::IdentityMismatch);
        }
        Ok(VerifiedRemote {
            peer,
            identity_key,
            extensions: payload.extensions,
        })
    }

    fn finish_with_peer(&mut self, remote: VerifiedRemote) -> HandshakeResult {
        let (first, second) = self.symmetric.split();
        let (send, receive) = match self.role {
            NoiseRole::Initiator => (first, second),
            NoiseRole::Responder => (second, first),
        };
        HandshakeResult {
            send,
            receive,
            peer: remote.peer,
            identity_key: remote.identity_key,
            remote_extensions: remote.extensions,
            handshake_hash: self.symmetric.hash,
        }
    }
}

struct SymmetricState {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    cipher: CipherState,
}

impl SymmetricState {
    #[cfg(test)]
    fn with_prologue(prologue: &[u8]) -> Self {
        Self::new(PROTOCOL_NAME, prologue)
    }

    fn new(protocol_name: &[u8], prologue: &[u8]) -> Self {
        let mut initial = [0u8; 32];
        match initial.get_mut(..protocol_name.len()) {
            Some(prefix) => prefix.copy_from_slice(protocol_name),
            None => initial = Sha256::digest(protocol_name).into(),
        }
        let mut state = Self {
            chaining_key: initial,
            hash: initial,
            cipher: CipherState::new(),
        };
        state.mix_hash(prologue);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hash = Sha256::new();
        hash.update(self.hash);
        hash.update(data);
        self.hash = hash.finalize().into();
    }

    fn mix_key(&mut self, input: &[u8]) -> Result<(), NoiseError> {
        let (chaining_key, temp_key) = hkdf::derive2(&self.chaining_key, input);
        self.chaining_key = chaining_key;
        self.cipher.initialize_key(temp_key);
        Ok(())
    }

    /// Appends `plaintext` to `out`, encrypted, and mixes that ciphertext into `h`.
    fn encrypt_and_hash(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) -> Result<(), NoiseError> {
        let start = out.len();
        out.extend_from_slice(plaintext);
        self.cipher.encrypt_with_ad(&self.hash, out, start)?;
        self.mix_hash(out.get(start..).unwrap_or_default());
        Ok(())
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut plaintext = ciphertext.to_vec();
        self.cipher.decrypt_with_ad(&self.hash, &mut plaintext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let (first, second) = hkdf::derive2(&self.chaining_key, b"");
        let mut first_cipher = CipherState::new();
        first_cipher.initialize_key(first);
        let mut second_cipher = CipherState::new();
        second_cipher.initialize_key(second);
        (first_cipher, second_cipher)
    }
}

fn public_key(secret: [u8; 32]) -> [u8; 32] {
    X25519PublicKey::from(&StaticSecret::from(secret)).to_bytes()
}

fn dh(secret: [u8; 32], public: [u8; 32]) -> Result<[u8; 32], NoiseError> {
    let shared = StaticSecret::from(secret).diffie_hellman(&X25519PublicKey::from(public));
    let bytes = shared.to_bytes();
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(NoiseError::NonContributory);
    }
    Ok(bytes)
}

/// The ML-KEM-768 operations `XXhfs` needs, each kept out of line: their
/// working sets are tens of kilobytes of stack, and inlined into the
/// handshake they would enlarge the frames classical XX runs through too.
#[cfg(feature = "pq")]
mod mlkem {
    use alloc::boxed::Box;

    use ml_kem::kem::Decapsulate;
    use ml_kem::{
        B32, Ciphertext, DecapsulationKey, EncapsulationKey, Key, KeyExport, MlKem768, SharedKey,
    };
    use zeroize::Zeroizing;

    use super::invalid_kem_key;
    use crate::noise::NoiseError;

    /// The initiator's ephemeral key pair, derived from all 64 seed bytes.
    #[inline(never)]
    pub(super) fn generate(seed: &Zeroizing<[u8; 64]>) -> Box<DecapsulationKey<MlKem768>> {
        Box::new(DecapsulationKey::<MlKem768>::from_seed((**seed).into()))
    }

    /// The peer's encapsulation key, checked as FIPS 203 §7.2 requires
    /// (every coefficient below the modulus) and its length.
    #[inline(never)]
    pub(super) fn checked_encapsulation_key(
        bytes: &[u8],
    ) -> Result<EncapsulationKey<MlKem768>, NoiseError> {
        let bytes = Key::<EncapsulationKey<MlKem768>>::try_from(bytes).map_err(invalid_kem_key)?;
        EncapsulationKey::<MlKem768>::new(&bytes).map_err(invalid_kem_key)
    }

    /// Encapsulates to `encapsulation_key` with the first 32 seed bytes as
    /// the FIPS 203 randomness `m`.
    #[inline(never)]
    pub(super) fn encapsulate(
        encapsulation_key: &EncapsulationKey<MlKem768>,
        seed: &Zeroizing<[u8; 64]>,
    ) -> (Ciphertext<MlKem768>, Zeroizing<SharedKey>) {
        let mut randomness = Zeroizing::new(B32::default());
        randomness
            .as_mut_slice()
            .copy_from_slice(seed.get(..32).unwrap_or_default());
        let (ciphertext, shared_secret) = encapsulation_key.encapsulate_deterministic(&randomness);
        (ciphertext, Zeroizing::new(shared_secret))
    }

    /// Decapsulates `ciphertext` (implicit rejection: a bad one yields an
    /// unrelated secret, so the next AEAD check fails).
    #[inline(never)]
    pub(super) fn decapsulate(
        decapsulation_key: &DecapsulationKey<MlKem768>,
        ciphertext: &Ciphertext<MlKem768>,
    ) -> Zeroizing<SharedKey> {
        Zeroizing::new(decapsulation_key.decapsulate(ciphertext))
    }

    /// The encapsulation key a decapsulation key pairs with, as sent in `e1`.
    pub(super) fn encapsulation_key_bytes(
        decapsulation_key: &DecapsulationKey<MlKem768>,
    ) -> Key<EncapsulationKey<MlKem768>> {
        decapsulation_key.encapsulation_key().to_bytes()
    }
}

/// The error for an encapsulation key that is the wrong length or fails
/// FIPS 203 §7.2; which one is not exposed to peers.
#[cfg(feature = "pq")]
fn invalid_kem_key<E>(_error: E) -> NoiseError {
    NoiseError::InvalidKemKey
}

/// The error for a ciphertext of the wrong length.
#[cfg(feature = "pq")]
fn invalid_kem_ciphertext<E>(_error: E) -> NoiseError {
    NoiseError::InvalidHandshakeMessage("invalid ML-KEM ciphertext")
}

fn exact_array<const N: usize>(input: &[u8], reason: &'static str) -> Result<[u8; N], NoiseError> {
    #[expect(
        clippy::map_err_ignore,
        reason = "NoiseError intentionally reports the caller-provided handshake parse reason."
    )]
    input
        .try_into()
        .map_err(|_| NoiseError::InvalidHandshakeMessage(reason))
}

#[cfg(test)]
mod tests {
    use minip2p_identity::Ed25519Keypair;
    use zeroize::Zeroizing;

    use super::*;

    const VECTOR: &str = include_str!("../../tests/fixtures/noise/noise-c-basic-xx.txt");

    /// A handshake state whose secrets all derive from `seed`.
    fn state_with(
        role: NoiseRole,
        identity: Keypair,
        seed: u8,
        variant: NoiseVariant,
        pq_auth: PqAuthPolicy,
    ) -> HandshakeState {
        HandshakeState::new(NoiseConfig {
            role,
            identity,
            static_secret: [seed; 32],
            ephemeral_secret: [seed.wrapping_add(1); 32],
            expected_peer: None,
            local_extensions: None,
            variant,
            kem_seed: Zeroizing::new([seed.wrapping_add(2); 64]),
            pq_auth,
        })
    }

    fn ed25519(seed: u8) -> Keypair {
        Ed25519Keypair::from_secret_key_bytes([seed; 32]).into()
    }

    #[test]
    fn rejects_bad_identity_signature() {
        let remote_identity = Ed25519Keypair::from_secret_key_bytes([8; 32]);
        let remote_static = public_key([9; 32]);
        let mut signed = Vec::from(SIGNATURE_PREFIX);
        signed.extend_from_slice(&remote_static);
        let mut signature = remote_identity.sign(&signed);
        signature[0] ^= 1;
        let payload =
            NoiseHandshakePayload::new(remote_identity.public_key(), signature.to_vec(), None)
                .encode();
        let state = state_with(
            NoiseRole::Initiator,
            ed25519(1),
            2,
            NoiseVariant::Xx,
            PqAuthPolicy::Prefer,
        );
        assert_eq!(
            state.verify_payload(&payload, remote_static, Binding::StaticKey),
            Err(NoiseError::InvalidIdentitySignature)
        );
    }

    #[test]
    fn classic_signature_binds_only_the_static_key() {
        let state = state_with(
            NoiseRole::Initiator,
            ed25519(1),
            2,
            NoiseVariant::Xx,
            PqAuthPolicy::Prefer,
        );
        assert_eq!(state.binding(NoiseRole::Responder), Binding::StaticKey);
        assert_eq!(
            Binding::StaticKey.signed_message(&[7; 32]),
            [SIGNATURE_PREFIX, &[7; 32]].concat()
        );
    }

    #[cfg(feature = "pq")]
    mod hybrid {
        use minip2p_identity::{HybridKeypair, KeyType};

        use super::*;

        const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;
        const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;

        fn state() -> HandshakeState {
            state_with(
                NoiseRole::Initiator,
                ed25519(1),
                2,
                NoiseVariant::Xx,
                PqAuthPolicy::Prefer,
            )
        }

        fn hybrid(seed: u8) -> Keypair {
            Keypair::from(HybridKeypair::from_seed_bytes([seed; 64]))
        }

        fn signed(remote_static: &[u8; 32]) -> Vec<u8> {
            [SIGNATURE_PREFIX, remote_static].concat()
        }

        fn payload(identity_key: PublicKey, signature: Vec<u8>) -> Vec<u8> {
            NoiseHandshakePayload::new(identity_key, signature, None).encode()
        }

        #[test]
        fn accepts_a_hybrid_identity_signature() {
            let identity = hybrid(8);
            let remote_static = public_key([9; 32]);
            let signature = identity.sign(&signed(&remote_static)).expect("signs");
            let verified = state()
                .verify_payload(
                    &payload(identity.public_key(), signature),
                    remote_static,
                    Binding::StaticKey,
                )
                .expect("valid hybrid payload");
            assert_eq!(verified.peer, identity.peer_id());
        }

        #[test]
        fn rejects_tampered_substituted_extracted_and_replayed_signatures() {
            let identity = hybrid(8);
            let remote_static = public_key([9; 32]);
            let signature = identity.sign(&signed(&remote_static)).expect("signs");
            let reject = |identity_key: PublicKey, signature: Vec<u8>| {
                assert_eq!(
                    state().verify_payload(
                        &payload(identity_key, signature),
                        remote_static,
                        Binding::StaticKey
                    ),
                    Err(NoiseError::InvalidIdentitySignature)
                );
            };

            for index in [0, ML_DSA_65_SIGNATURE_LENGTH + 1] {
                let mut tampered = signature.clone();
                tampered[index] ^= 0x01;
                reject(identity.public_key(), tampered);
            }
            reject(hybrid(10).public_key(), signature.clone());
            reject(
                PublicKey::new(
                    KeyType::Ed25519,
                    identity.public_key().data()[ML_DSA_65_PUBLIC_KEY_LENGTH..].to_vec(),
                ),
                signature[ML_DSA_65_SIGNATURE_LENGTH..].to_vec(),
            );
            let tls = identity
                .sign(&[&b"libp2p-tls-handshake:"[..], &remote_static].concat())
                .expect("signs");
            reject(identity.public_key(), tls);
            let other_static = identity
                .sign(&signed(&public_key([11; 32])))
                .expect("signs");
            reject(identity.public_key(), other_static);
        }
    }

    #[cfg(feature = "pq")]
    mod hfs {
        use minip2p_identity::HybridKeypair;
        use sha2::{Digest, Sha256};

        use super::*;

        fn hybrid(seed: u8) -> Keypair {
            Keypair::from(HybridKeypair::from_seed_bytes([seed; 64]))
        }

        fn hfs(role: NoiseRole, identity: Keypair, seed: u8) -> HandshakeState {
            state_with(
                role,
                identity,
                seed,
                NoiseVariant::XxHfsMlKem768,
                PqAuthPolicy::Prefer,
            )
        }

        /// What one complete handshake put on the wire and agreed on.
        struct Transcript {
            messages: [Vec<u8>; 3],
            initiator_hash: [u8; 32],
            responder_hash: [u8; 32],
            initiator_saw: PeerId,
            responder_saw: PeerId,
        }

        fn run(mut initiator: HandshakeState, mut responder: HandshakeState) -> Transcript {
            assert_eq!(responder.start(), Ok(None));
            let message1 = initiator.start().expect("start").expect("message 1");
            let (message2, done) = responder.read_message(&message1).expect("message 1");
            assert!(done.is_none());
            let message2 = message2.expect("message 2");
            let (message3, at_initiator) = initiator.read_message(&message2).expect("message 2");
            let message3 = message3.expect("message 3");
            let at_initiator = at_initiator.expect("initiator done");
            let (none, at_responder) = responder.read_message(&message3).expect("message 3");
            assert!(none.is_none());
            let at_responder = at_responder.expect("responder done");
            Transcript {
                messages: [message1, message2, message3],
                initiator_hash: at_initiator.handshake_hash,
                responder_hash: at_responder.handshake_hash,
                initiator_saw: at_initiator.peer,
                responder_saw: at_responder.peer,
            }
        }

        fn payload_len(identity: &Keypair) -> usize {
            let signature_len = identity.sign(b"length probe").expect("signs").len();
            NoiseHandshakePayload::new(identity.public_key(), alloc::vec![0; signature_len], None)
                .encode()
                .len()
        }

        #[test]
        fn messages_have_the_specified_lengths() {
            let transcript = run(
                hfs(NoiseRole::Initiator, ed25519(1), 10),
                hfs(NoiseRole::Responder, ed25519(2), 20),
            );
            let [message1, message2, message3] = &transcript.messages;
            assert_eq!(message1.len(), 32 + 1_184);
            assert_eq!(message1.len(), HFS_MESSAGE1_LEN);
            assert_eq!(
                message2.len(),
                32 + 1_104 + 48 + payload_len(&ed25519(2)) + 16
            );
            assert_eq!(message3.len(), 48 + payload_len(&ed25519(1)) + 16);
            assert_eq!(transcript.initiator_hash, transcript.responder_hash);
            assert_eq!(transcript.initiator_saw, ed25519(2).peer_id());
            assert_eq!(transcript.responder_saw, ed25519(1).peer_id());
        }

        #[test]
        fn the_transcript_is_deterministic_and_pinned() {
            let first = run(
                hfs(NoiseRole::Initiator, ed25519(1), 10),
                hfs(NoiseRole::Responder, ed25519(2), 20),
            );
            let second = run(
                hfs(NoiseRole::Initiator, ed25519(1), 10),
                hfs(NoiseRole::Responder, ed25519(2), 20),
            );
            assert_eq!(first.messages, second.messages);
            assert_eq!(first.initiator_hash, second.initiator_hash);

            let mut digest = Sha256::new();
            for message in &first.messages {
                digest.update(message);
            }
            let digest: [u8; 32] = digest.finalize().into();
            assert_eq!(hex_string(&digest), PINNED_TRANSCRIPT_SHA256);
            assert_eq!(
                hex_string(&first.initiator_hash),
                PINNED_HANDSHAKE_HASH,
                "the wire format or key schedule changed"
            );
        }

        const PINNED_TRANSCRIPT_SHA256: &str =
            "24ee2e4d266d82abf29b8c952e03d43c768ae5f94c847e982253da88fe0fa50b";
        const PINNED_HANDSHAKE_HASH: &str =
            "69ec932a39a70c2cda5ab7e0db599040d7cc1f551c3d3da4ef2722f569602ed3";

        fn hex_string(bytes: &[u8]) -> alloc::string::String {
            bytes
                .iter()
                .map(|byte| alloc::format!("{byte:02x}"))
                .collect()
        }

        #[test]
        fn hfs_and_xx_derive_unrelated_sessions() {
            let hfs_run = run(
                hfs(NoiseRole::Initiator, ed25519(1), 10),
                hfs(NoiseRole::Responder, ed25519(2), 20),
            );
            let xx_run = run(
                state_with(
                    NoiseRole::Initiator,
                    ed25519(1),
                    10,
                    NoiseVariant::Xx,
                    PqAuthPolicy::Prefer,
                ),
                state_with(
                    NoiseRole::Responder,
                    ed25519(2),
                    20,
                    NoiseVariant::Xx,
                    PqAuthPolicy::Prefer,
                ),
            );
            assert_eq!(xx_run.messages[0].len(), 32);
            assert_ne!(hfs_run.initiator_hash, xx_run.initiator_hash);
        }

        #[test]
        fn hybrid_identities_round_trip_with_large_payloads() {
            let transcript = run(
                hfs(NoiseRole::Initiator, hybrid(1), 10),
                hfs(NoiseRole::Responder, hybrid(2), 20),
            );
            let [_, message2, message3] = &transcript.messages;
            assert_eq!(message2.len(), 1_200 + payload_len(&hybrid(2)));
            assert_eq!(message3.len(), 64 + payload_len(&hybrid(1)));
            assert!(
                (6_400..6_800).contains(&message2.len()),
                "message 2 is {} bytes",
                message2.len()
            );
            assert!(
                (5_300..5_700).contains(&message3.len()),
                "message 3 is {} bytes",
                message3.len()
            );
            assert_eq!(transcript.initiator_saw, hybrid(2).peer_id());
            assert_eq!(transcript.responder_saw, hybrid(1).peer_id());
            assert_eq!(transcript.initiator_hash, transcript.responder_hash);
        }

        #[test]
        fn rejects_an_encapsulation_key_outside_fips_203_bounds() {
            let mut initiator = hfs(NoiseRole::Initiator, ed25519(1), 10);
            let mut message1 = initiator.start().expect("start").expect("message 1");
            message1[32] = 0xff;
            message1[33] |= 0x0f;
            let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
            assert_eq!(
                responder.read_message(&message1).map(|_| ()),
                Err(NoiseError::InvalidKemKey)
            );
        }

        #[test]
        fn rejects_message_1_of_the_wrong_length() {
            let mut initiator = hfs(NoiseRole::Initiator, ed25519(1), 10);
            let message1 = initiator.start().expect("start").expect("message 1");
            for bad in [&message1[..32], &message1[..HFS_MESSAGE1_LEN - 1]] {
                let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
                assert!(matches!(
                    responder.read_message(bad),
                    Err(NoiseError::InvalidHandshakeMessage(_))
                ));
            }
            let mut padded = message1;
            padded.push(0);
            let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
            assert!(matches!(
                responder.read_message(&padded),
                Err(NoiseError::InvalidHandshakeMessage(_))
            ));
        }

        #[test]
        fn rejects_non_contributory_ephemeral_keys() {
            let mut initiator = hfs(NoiseRole::Initiator, ed25519(1), 10);
            let mut message1 = initiator.start().expect("start").expect("message 1");
            message1[..32].fill(0);
            let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
            assert_eq!(
                responder.read_message(&message1).map(|_| ()),
                Err(NoiseError::NonContributory)
            );

            let mut initiator = hfs(NoiseRole::Initiator, ed25519(1), 10);
            let message1 = initiator.start().expect("start").expect("message 1");
            let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
            let (message2, _) = responder.read_message(&message1).expect("message 1");
            let mut message2 = message2.expect("message 2");
            message2[..32].fill(0);
            assert_eq!(
                initiator.read_message(&message2).map(|_| ()),
                Err(NoiseError::NonContributory)
            );
        }

        #[test]
        fn rejects_a_tampered_kem_ciphertext() {
            let mut initiator = hfs(NoiseRole::Initiator, ed25519(1), 10);
            let message1 = initiator.start().expect("start").expect("message 1");
            let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
            let (message2, _) = responder.read_message(&message1).expect("message 1");
            let mut message2 = message2.expect("message 2");
            message2[32 + 10] ^= 1;
            assert_eq!(
                initiator.read_message(&message2).map(|_| ()),
                Err(NoiseError::Decryption)
            );
        }

        /// The headline transcript-binding property: a payload whose identity
        /// signature is valid, carried under a cipher state that decrypts
        /// it, still fails in any handshake but the one it was signed in.
        #[test]
        fn a_validly_encrypted_payload_from_another_session_is_rejected() {
            let responder_identity = hybrid(2);

            let mut initiator_a = hfs(NoiseRole::Initiator, hybrid(1), 10);
            let mut responder_a = hfs(NoiseRole::Responder, responder_identity.clone(), 20);
            let message1 = initiator_a.start().expect("start").expect("message 1");
            let (remote_e, encapsulation_key) =
                responder_a.read_hfs_message1(&message1).expect("message 1");
            let (mut message2, local_s) = responder_a
                .write_hfs_message2_tokens(remote_e, &encapsulation_key)
                .expect("tokens");
            let captured = responder_a
                .local_payload(local_s, responder_a.binding(NoiseRole::Responder))
                .expect("payload");
            responder_a
                .symmetric
                .encrypt_and_hash(&mut message2, &captured)
                .expect("encrypt");
            initiator_a
                .read_message(&message2)
                .expect("the captured payload is valid in its own session");

            let mut initiator_b = hfs(NoiseRole::Initiator, hybrid(1), 30);
            let mut responder_b = hfs(NoiseRole::Responder, responder_identity, 40);
            responder_b.local_static = responder_a.local_static;
            let message1 = initiator_b.start().expect("start").expect("message 1");
            let (remote_e, encapsulation_key) =
                responder_b.read_hfs_message1(&message1).expect("message 1");
            let (mut message2, _) = responder_b
                .write_hfs_message2_tokens(remote_e, &encapsulation_key)
                .expect("tokens");
            responder_b
                .symmetric
                .encrypt_and_hash(&mut message2, &captured)
                .expect("encrypt under session B's keys");
            assert_eq!(
                initiator_b.read_message(&message2).map(|_| ()),
                Err(NoiseError::InvalidIdentitySignature)
            );
        }

        #[test]
        fn a_signature_for_one_role_fails_for_the_other() {
            let identity = hybrid(5);
            let static_public = public_key([6; 32]);
            let hash = [7; 32];
            let as_responder = Binding::Transcript {
                signer: NoiseRole::Responder,
                hash,
            };
            let as_initiator = Binding::Transcript {
                signer: NoiseRole::Initiator,
                hash,
            };
            let signature = identity
                .sign(&as_responder.signed_message(&static_public))
                .expect("signs");
            let payload =
                NoiseHandshakePayload::new(identity.public_key(), signature, None).encode();
            let verifier = hfs(NoiseRole::Responder, ed25519(1), 10);
            verifier
                .verify_payload(&payload, static_public, as_responder)
                .expect("valid under the role it was signed for");
            assert_eq!(
                verifier.verify_payload(&payload, static_public, as_initiator),
                Err(NoiseError::InvalidIdentitySignature)
            );
            assert_eq!(
                verifier.verify_payload(&payload, static_public, Binding::StaticKey),
                Err(NoiseError::InvalidIdentitySignature)
            );
        }

        #[test]
        fn role_labels_and_hash_are_bound_in_order() {
            let binding = Binding::Transcript {
                signer: NoiseRole::Initiator,
                hash: [3; 32],
            };
            assert_eq!(
                binding.signed_message(&[4; 32]),
                [&b"minip2p-noise-hfs-v1:initiator:"[..], &[3; 32], &[4; 32]].concat()
            );
        }

        #[test]
        fn strict_authentication_refuses_a_classical_remote() {
            let strict = |role, identity, seed| {
                state_with(
                    role,
                    identity,
                    seed,
                    NoiseVariant::XxHfsMlKem768,
                    PqAuthPolicy::Require,
                )
            };
            let mut initiator = strict(NoiseRole::Initiator, hybrid(1), 10);
            let message1 = initiator.start().expect("start").expect("message 1");
            let mut responder = hfs(NoiseRole::Responder, ed25519(2), 20);
            let (message2, _) = responder.read_message(&message1).expect("message 1");
            assert_eq!(
                initiator
                    .read_message(&message2.expect("message 2"))
                    .map(|_| ()),
                Err(NoiseError::ClassicalRemoteIdentity)
            );

            let transcript = run(
                strict(NoiseRole::Initiator, hybrid(1), 10),
                strict(NoiseRole::Responder, hybrid(2), 20),
            );
            assert_eq!(transcript.initiator_saw, hybrid(2).peer_id());
        }
    }

    #[test]
    fn matches_noise_c_xx_known_answer_vector() {
        let prologue = hex(value("prologue"));
        let initiator_static = array(value("init_static"));
        let initiator_ephemeral = array(value("init_ephemeral"));
        let responder_static = array(value("resp_static"));
        let responder_ephemeral = array(value("resp_ephemeral"));
        let payloads = (1..=6)
            .map(|number| hex(value(&alloc::format!("payload{number}"))))
            .collect::<Vec<_>>();
        let expected = (1..=6)
            .map(|number| hex(value(&alloc::format!("ciphertext{number}"))))
            .collect::<Vec<_>>();

        let mut initiator = SymmetricState::with_prologue(&prologue);
        let mut responder = SymmetricState::with_prologue(&prologue);

        let initiator_e = public_key(initiator_ephemeral);
        let mut message1 = initiator_e.to_vec();
        initiator.mix_hash(&initiator_e);
        initiator
            .encrypt_and_hash(&mut message1, &payloads[0])
            .unwrap();
        assert_eq!(message1, expected[0]);

        responder.mix_hash(&message1[..32]);
        assert_eq!(
            responder.decrypt_and_hash(&message1[32..]).unwrap(),
            payloads[0]
        );

        let responder_e = public_key(responder_ephemeral);
        let mut message2 = responder_e.to_vec();
        responder.mix_hash(&responder_e);
        responder
            .mix_key(&dh(responder_ephemeral, initiator_e).unwrap())
            .unwrap();
        let responder_s = public_key(responder_static);
        responder
            .encrypt_and_hash(&mut message2, &responder_s)
            .unwrap();
        responder
            .mix_key(&dh(responder_static, initiator_e).unwrap())
            .unwrap();
        responder
            .encrypt_and_hash(&mut message2, &payloads[1])
            .unwrap();
        assert_eq!(message2, expected[1]);

        initiator.mix_hash(&message2[..32]);
        initiator
            .mix_key(&dh(initiator_ephemeral, responder_e).unwrap())
            .unwrap();
        assert_eq!(
            initiator.decrypt_and_hash(&message2[32..80]).unwrap(),
            responder_s
        );
        initiator
            .mix_key(&dh(initiator_ephemeral, responder_s).unwrap())
            .unwrap();
        assert_eq!(
            initiator.decrypt_and_hash(&message2[80..]).unwrap(),
            payloads[1]
        );

        let initiator_s = public_key(initiator_static);
        let mut message3 = Vec::new();
        initiator
            .encrypt_and_hash(&mut message3, &initiator_s)
            .unwrap();
        initiator
            .mix_key(&dh(initiator_static, responder_e).unwrap())
            .unwrap();
        initiator
            .encrypt_and_hash(&mut message3, &payloads[2])
            .unwrap();
        assert_eq!(message3, expected[2]);

        assert_eq!(
            responder.decrypt_and_hash(&message3[..48]).unwrap(),
            initiator_s
        );
        responder
            .mix_key(&dh(responder_ephemeral, initiator_s).unwrap())
            .unwrap();
        assert_eq!(
            responder.decrypt_and_hash(&message3[48..]).unwrap(),
            payloads[2]
        );

        let (mut initiator_send, mut initiator_receive) = initiator.split();
        let (responder_receive, mut responder_send) = responder.split();

        let mut message4 = payloads[3].clone();
        responder_send
            .encrypt_with_ad(b"", &mut message4, 0)
            .unwrap();
        assert_eq!(message4, expected[3]);
        initiator_receive
            .decrypt_with_ad(b"", &mut message4)
            .unwrap();
        assert_eq!(message4, payloads[3]);

        let mut message5 = payloads[4].clone();
        initiator_send
            .encrypt_with_ad(b"", &mut message5, 0)
            .unwrap();
        assert_eq!(message5, expected[4]);
        let mut responder_receive = responder_receive;
        responder_receive
            .decrypt_with_ad(b"", &mut message5)
            .unwrap();
        assert_eq!(message5, payloads[4]);

        let mut message6 = payloads[5].clone();
        responder_send
            .encrypt_with_ad(b"", &mut message6, 0)
            .unwrap();
        assert_eq!(message6, expected[5]);
        initiator_receive
            .decrypt_with_ad(b"", &mut message6)
            .unwrap();
        assert_eq!(message6, payloads[5]);
    }

    fn value(name: &str) -> &str {
        VECTOR
            .lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(field, value)| (field == name).then_some(value))
            .unwrap_or_else(|| panic!("missing fixture field {name}"))
    }

    fn array(input: &str) -> [u8; 32] {
        hex(input).try_into().expect("32-byte fixture value")
    }

    fn hex(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let text = core::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }
}
