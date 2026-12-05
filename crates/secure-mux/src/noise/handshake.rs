use alloc::vec::Vec;

use minip2p_identity::{Keypair, PeerId, PublicKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::noise::cipher::CipherState;
use crate::noise::hkdf;
use crate::noise::payload::{NoiseExtensions, NoiseHandshakePayload};
use crate::noise::{NoiseError, NoiseRole};

const PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_ChaChaPoly_SHA256";
const SIGNATURE_PREFIX: &[u8] = b"noise-libp2p-static-key:";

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

pub(crate) struct HandshakeState {
    role: NoiseRole,
    step: Step,
    identity: Keypair,
    local_static: [u8; 32],
    local_ephemeral: [u8; 32],
    expected_peer: Option<PeerId>,
    local_extensions: Option<NoiseExtensions>,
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
    pub(crate) fn new(
        role: NoiseRole,
        identity: Keypair,
        local_static: [u8; 32],
        local_ephemeral: [u8; 32],
        expected_peer: Option<PeerId>,
        local_extensions: Option<NoiseExtensions>,
    ) -> Self {
        let step = match role {
            NoiseRole::Initiator => Step::InitiatorWriteMessage1,
            NoiseRole::Responder => Step::ResponderReadMessage1,
        };
        Self {
            role,
            step,
            identity,
            local_static,
            local_ephemeral,
            expected_peer,
            local_extensions,
            symmetric: SymmetricState::with_prologue(b""),
        }
    }

    pub(crate) fn start(&mut self) -> Result<Option<Vec<u8>>, NoiseError> {
        match self.step {
            Step::InitiatorWriteMessage1 => {
                let public = public_key(self.local_ephemeral);
                self.symmetric.mix_hash(&public);
                let mut message = public.to_vec();
                self.symmetric.encrypt_and_hash(&mut message, b"")?;
                self.step = Step::InitiatorReadMessage2;
                Ok(Some(message))
            }
            Step::ResponderReadMessage1 => Ok(None),
            _ => Err(NoiseError::AlreadyStarted),
        }
    }

    pub(crate) fn read_message(
        &mut self,
        message: &[u8],
    ) -> Result<(Option<Vec<u8>>, Option<HandshakeResult>), NoiseError> {
        match self.step {
            Step::ResponderReadMessage1 => {
                let remote = exact_array::<32>(message, "invalid Noise message 1 length")?;
                self.symmetric.mix_hash(&remote);
                let plaintext = self.symmetric.decrypt_and_hash(b"")?;
                debug_assert!(plaintext.is_empty());
                self.step = Step::ResponderWriteMessage2;
                let response = self.write_message2(remote)?;
                Ok((Some(response), None))
            }
            Step::InitiatorReadMessage2 => {
                let (remote_e, remote) = self.read_message2(message)?;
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

        let local_s_public = public_key(self.local_static);
        self.symmetric.encrypt_and_hash(&mut out, &local_s_public)?;
        self.symmetric.mix_key(&dh(self.local_static, remote_e)?)?;
        let payload = self.local_payload(local_s_public)?;
        self.symmetric.encrypt_and_hash(&mut out, &payload)?;
        self.step = Step::ResponderReadMessage3;
        Ok(out)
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

        let remote_s_bytes = self.symmetric.decrypt_and_hash(message.get(32..80).ok_or(
            NoiseError::InvalidHandshakeMessage("Noise message 2 is too short"),
        )?)?;
        let remote_s = exact_array::<32>(&remote_s_bytes, "invalid remote static key")?;
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, remote_s)?)?;
        let payload = self.symmetric.decrypt_and_hash(message.get(80..).ok_or(
            NoiseError::InvalidHandshakeMessage("Noise message 2 is too short"),
        )?)?;
        Ok((remote_e, self.verify_payload(&payload, remote_s)?))
    }

    fn write_message3(&mut self, remote_e: [u8; 32]) -> Result<Vec<u8>, NoiseError> {
        debug_assert_eq!(self.role, NoiseRole::Initiator);
        debug_assert_eq!(self.step, Step::InitiatorWriteMessage3);
        let local_s_public = public_key(self.local_static);
        let mut out = Vec::new();
        self.symmetric.encrypt_and_hash(&mut out, &local_s_public)?;
        self.symmetric.mix_key(&dh(self.local_static, remote_e)?)?;
        let payload = self.local_payload(local_s_public)?;
        self.symmetric.encrypt_and_hash(&mut out, &payload)?;
        self.step = Step::Complete;
        Ok(out)
    }

    fn read_message3(&mut self, message: &[u8]) -> Result<VerifiedRemote, NoiseError> {
        if message.len() < 48 + 16 {
            return Err(NoiseError::InvalidHandshakeMessage(
                "Noise message 3 is too short",
            ));
        }
        let remote_s_bytes = self.symmetric.decrypt_and_hash(message.get(..48).ok_or(
            NoiseError::InvalidHandshakeMessage("Noise message 3 is too short"),
        )?)?;
        let remote_s = exact_array::<32>(&remote_s_bytes, "invalid remote static key")?;
        self.symmetric
            .mix_key(&dh(self.local_ephemeral, remote_s)?)?;
        let payload = self.symmetric.decrypt_and_hash(message.get(48..).ok_or(
            NoiseError::InvalidHandshakeMessage("Noise message 3 is too short"),
        )?)?;
        let verified = self.verify_payload(&payload, remote_s)?;
        self.step = Step::Complete;
        Ok(verified)
    }

    fn local_payload(&self, static_public: [u8; 32]) -> Result<Vec<u8>, NoiseError> {
        let mut signed = Vec::with_capacity(SIGNATURE_PREFIX.len() + static_public.len());
        signed.extend_from_slice(SIGNATURE_PREFIX);
        signed.extend_from_slice(&static_public);
        let signature = self
            .identity
            .sign(&signed)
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
    ) -> Result<VerifiedRemote, NoiseError> {
        let payload = NoiseHandshakePayload::decode(payload)?;
        #[expect(
            clippy::map_err_ignore,
            reason = "NoiseError deliberately exposes a stable identity-key error."
        )]
        let identity_key = PublicKey::decode_protobuf(&payload.identity_key)
            .map_err(|_| NoiseError::InvalidIdentityKey)?;
        let mut signed = Vec::with_capacity(SIGNATURE_PREFIX.len() + remote_static.len());
        signed.extend_from_slice(SIGNATURE_PREFIX);
        signed.extend_from_slice(&remote_static);
        #[expect(
            clippy::map_err_ignore,
            reason = "Signature verification details are intentionally not exposed to peers."
        )]
        identity_key
            .verify(&signed, &payload.identity_sig)
            .map_err(|_| NoiseError::InvalidIdentitySignature)?;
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
    fn with_prologue(prologue: &[u8]) -> Self {
        let mut initial = [0u8; 32];
        if PROTOCOL_NAME.len() <= initial.len() {
            initial
                .get_mut(..PROTOCOL_NAME.len())
                .expect("protocol name length was checked against the hash buffer")
                .copy_from_slice(PROTOCOL_NAME);
        } else {
            initial = Sha256::digest(PROTOCOL_NAME).into();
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

    use super::*;

    const VECTOR: &str = include_str!("../../tests/fixtures/noise/noise-c-basic-xx.txt");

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
        let state = HandshakeState::new(
            NoiseRole::Initiator,
            Ed25519Keypair::from_secret_key_bytes([1; 32]).into(),
            [2; 32],
            [3; 32],
            None,
            None,
        );
        assert_eq!(
            state.verify_payload(&payload, remote_static),
            Err(NoiseError::InvalidIdentitySignature)
        );
    }

    #[cfg(feature = "pq")]
    mod hybrid {
        use minip2p_identity::{HybridKeypair, KeyType};

        use super::*;

        const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;
        const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;

        fn state() -> HandshakeState {
            HandshakeState::new(
                NoiseRole::Initiator,
                Ed25519Keypair::from_secret_key_bytes([1; 32]).into(),
                [2; 32],
                [3; 32],
                None,
                None,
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
                .verify_payload(&payload(identity.public_key(), signature), remote_static)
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
                    state().verify_payload(&payload(identity_key, signature), remote_static),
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
