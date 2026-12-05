//! Wire codec for the libp2p pubsub RPC as spoken by meshsub (gossipsub):
//! protobuf encode/decode, varint-length-prefixed stream framing, and
//! StrictSign message signing/verification.
//!
//! Field framing uses the shared protobuf vocabulary in [`minip2p_core`];
//! this module keeps pubsub message types, StrictSign canonicalization, and
//! contextual [`GossipsubWireError`] values.
//!
//! Verification matches upstream (go-libp2p / rust-libp2p) exactly: the
//! decoded message is canonically re-encoded with `signature` and `key`
//! omitted, and the signature is checked over `"libp2p-pubsub:" ++ that
//! encoding`. The received bytes (`RawMessage::raw`) are kept only so
//! forwarding can embed them verbatim.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use minip2p_core::{
    PeerId, WIRE_LEN, WIRE_VARINT, WireError, encode_bytes_field, encode_varint_field,
    read_len_delimited, read_string, read_tag, read_varint_value, skip_field, uvarint_len,
    write_uvarint,
};
use minip2p_identity::{Keypair, PublicKey, SignError};

/// Protocol id for gossipsub v1.0 RPC streams.
pub const MESHSUB_PROTOCOL_ID_V10: &str = "/meshsub/1.0.0";

/// Protocol id for gossipsub v1.1 RPC streams.
pub const MESHSUB_PROTOCOL_ID_V11: &str = "/meshsub/1.1.0";

/// Protocol ids gossipsub advertises, in preference order.
pub const GOSSIPSUB_PROTOCOL_IDS: &[&str] = &[MESHSUB_PROTOCOL_ID_V11, MESHSUB_PROTOCOL_ID_V10];

/// Maximum encoded RPC size accepted or produced (libp2p pubsub default).
pub const MAX_RPC_SIZE: usize = 65536;

/// Maximum topic length in bytes, enforced on subscribe and publish alike.
pub const MAX_TOPIC_LEN: usize = 1024;

/// Maximum accepted `seqno` length in bytes. Implementations disagree on
/// the format (go: 8 big-endian bytes, rust-libp2p floodsub: 20 random
/// bytes), so the seqno is treated as opaque; the cap bounds what the
/// seen-cache stores per message id.
pub(crate) const MAX_SEQNO_LEN: usize = 64;

/// Domain-separation prefix for StrictSign signatures.
const SIGN_PREFIX: &[u8] = b"libp2p-pubsub:";

/// One pubsub RPC: subscription changes and/or published messages.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Rpc {
    /// Field 1: subscription additions/removals.
    pub subscriptions: Vec<SubOpts>,
    /// Field 2: published (or forwarded) messages.
    pub publish: Vec<RawMessage>,
    /// Field 3: gossipsub mesh and gossip control messages.
    pub control: Option<ControlMessage>,
}

/// Gossipsub control messages carried by field 3 of an [`Rpc`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlMessage {
    /// Field 1: advertisements of cached message ids.
    pub ihave: Vec<ControlIHave>,
    /// Field 2: requests for advertised message ids.
    pub iwant: Vec<ControlIWant>,
    /// Field 3: requests to join topic meshes.
    pub graft: Vec<ControlGraft>,
    /// Field 4: requests to leave topic meshes.
    pub prune: Vec<ControlPrune>,
}

/// An IHAVE advertisement for recent messages on a topic.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlIHave {
    /// Field 1: topic whose cached ids are advertised.
    pub topic_id: Option<String>,
    /// Field 2: opaque message ids. Despite the protobuf `string` type,
    /// upstream implementations permit arbitrary bytes here.
    pub message_ids: Vec<Vec<u8>>,
}

/// An IWANT request for advertised messages.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlIWant {
    /// Field 1: opaque message ids requested from the peer.
    pub message_ids: Vec<Vec<u8>>,
}

/// A GRAFT request to join a topic mesh.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlGraft {
    /// Field 1: topic whose mesh should include the sender.
    pub topic_id: Option<String>,
}

/// A PRUNE request to leave a topic mesh.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlPrune {
    /// Field 1: topic whose mesh should exclude the sender.
    pub topic_id: Option<String>,
    /// Field 2: peer-exchange entries. minip2p preserves these on decode
    /// even when the router elects not to use PX.
    pub peers: Vec<PeerInfo>,
    /// Field 3: v1.1 prune backoff in seconds.
    pub backoff: Option<u64>,
}

/// Peer-exchange information embedded in a [`ControlPrune`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerInfo {
    /// Field 1: binary libp2p peer id.
    pub peer_id: Option<Vec<u8>>,
    /// Field 2: signed peer record envelope.
    pub signed_peer_record: Option<Vec<u8>>,
}

/// One subscription change inside an RPC.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SubOpts {
    /// Field 1: `true` = subscribe, `false` = unsubscribe.
    pub subscribe: Option<bool>,
    /// Field 2: the topic the change applies to.
    pub topic_id: Option<String>,
}

/// A publish entry.
///
/// `raw` preserves the exact received (or locally constructed) encoding of
/// the `Message` submessage; forwarding embeds `raw` verbatim so a relayed
/// message reaches downstream verifiers byte-identical. The decoded fields
/// are for local routing and verification only — verification re-encodes
/// them canonically (via the internal `RawMessage::sign_bytes`) rather than
/// trusting `raw`, matching upstream libp2p behavior.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RawMessage {
    /// The exact wire encoding of this message submessage.
    pub raw: Vec<u8>,
    /// Field 1: the publisher's `PeerId` bytes.
    pub from: Option<Vec<u8>>,
    /// Field 2: application payload.
    pub data: Option<Vec<u8>>,
    /// Field 3: publisher-assigned sequence number (8 big-endian bytes).
    pub seqno: Option<Vec<u8>>,
    /// Field 4: topics this message belongs to. minip2p always emits
    /// exactly one; multiple entries are decoded for legacy compatibility.
    pub topic_ids: Vec<String>,
    /// Field 5: StrictSign signature.
    pub signature: Option<Vec<u8>>,
    /// Field 6: the publisher's public key (protobuf-encoded). minip2p
    /// emits it only when `from` does not inline the key (e.g. a hashed
    /// composite-key peer id); an inline-Ed25519 `from` already carries it.
    pub key: Option<Vec<u8>>,
}

/// Decode errors for RPC/message protobuf payloads.
///
/// Shared framing failures are wrapped as [`Self::Wire`] so callers retain
/// pubsub context while reusing the core protobuf vocabulary.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GossipsubWireError {
    /// A shared protobuf framing failure.
    #[error(transparent)]
    Wire(#[from] WireError),
}

/// Why an inbound message failed StrictSign verification.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MessageVerifyError {
    /// The `from` field is missing.
    #[error("message has no from field")]
    MissingFrom,
    /// The `from` field does not parse as a peer id.
    #[error("message from field is not a valid peer id")]
    InvalidFrom,
    /// The `seqno` field is missing, empty, or longer than
    /// `MAX_SEQNO_LEN` bytes (currently 64).
    #[error("message seqno must be 1..=64 bytes")]
    InvalidSeqno,
    /// The message carries no signature and unsigned messages are refused.
    #[error("message is unsigned")]
    MissingSignature,
    /// A `key` field without a `signature` is always invalid.
    #[error("message carries a key but no signature")]
    KeyWithoutSignature,
    /// The signature is not the length its signing key produces.
    #[error("signature has the wrong length for its key")]
    InvalidSignatureLength,
    /// The embedded `key` field does not decode as a public key.
    #[error("message key field does not decode as a public key")]
    InvalidKey,
    /// The signing key does not correspond to the `from` peer id — either
    /// the embedded `key` mismatches, or `from` does not inline its key.
    #[error("signing key does not match the from peer id")]
    KeyPeerIdMismatch,
    /// The signature check failed.
    #[error("invalid signature")]
    SignatureInvalid,
    /// Post-quantum authentication is required, but the author signed with
    /// a classical key.
    #[error("author's key is not post-quantum")]
    ClassicalAuthor,
}

impl SubOpts {
    /// Encodes the SubOpts message body (without length prefix).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(subscribe) = self.subscribe {
            encode_varint_field(&mut out, 1, if subscribe { 1 } else { 0 });
        }
        if let Some(topic) = &self.topic_id {
            encode_bytes_field(&mut out, 2, topic.as_bytes());
        }
        out
    }

    /// Decodes a SubOpts message body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut opts = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_VARINT) => {
                    opts.subscribe = Some(read_varint_value(input, &mut idx)? != 0);
                }
                (2, WIRE_LEN) => {
                    opts.topic_id = Some(read_string(input, &mut idx)?);
                }
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(opts)
    }
}

impl RawMessage {
    /// Builds a StrictSign-signed message for `topic` from our identity.
    ///
    /// `seqno` must be strictly increasing per publisher; it becomes the 8
    /// big-endian `seqno` bytes and half of the message's dedup id.
    ///
    /// When the publisher's peer id does not inline its public key (a
    /// composite `HybridEd25519MlDsa65` key hashes to a SHA-256 peer id),
    /// the protobuf-encoded key travels in field 6 after the signature, so
    /// receivers can verify. Signing covers fields 1–4 only, as StrictSign
    /// requires.
    ///
    /// Fails only when `keypair` cannot sign.
    pub fn build_signed(
        keypair: &Keypair,
        topic: &str,
        data: Vec<u8>,
        seqno: u64,
    ) -> Result<Self, SignError> {
        let peer_id = keypair.peer_id();
        let key = (!peer_id.is_inline_public_key()).then(|| keypair.public_key().encode_protobuf());
        let mut message = Self {
            raw: Vec::new(),
            from: Some(peer_id.to_bytes()),
            data: Some(data),
            seqno: Some(seqno.to_be_bytes().to_vec()),
            topic_ids: alloc::vec![String::from(topic)],
            signature: None,
            key: None,
        };
        let mut raw = Vec::with_capacity(message.fields_len(false));
        message.write_fields(&mut raw, false);
        let mut sign_bytes = Vec::with_capacity(SIGN_PREFIX.len() + raw.len());
        sign_bytes.extend_from_slice(SIGN_PREFIX);
        sign_bytes.extend_from_slice(&raw);
        let signature = keypair.sign(&sign_bytes)?;
        raw.reserve_exact(
            bytes_field_len(signature.len())
                + key.as_ref().map_or(0, |key| bytes_field_len(key.len())),
        );
        encode_bytes_field(&mut raw, 5, &signature);
        if let Some(key) = &key {
            encode_bytes_field(&mut raw, 6, key);
        }
        message.signature = Some(signature);
        message.key = key;
        message.raw = raw;
        Ok(message)
    }

    /// The bytes StrictSign signs: `"libp2p-pubsub:"` ++ the canonical
    /// encoding of the decoded `from`/`data`/`seqno`/`topic_ids` fields with
    /// `signature`/`key` omitted. Upstream verifies by decoding, clearing
    /// those two fields, and re-encoding — this is that re-encoding, shared
    /// by our build and verify paths.
    ///
    /// Every decoded topic participates, in order. Current go treats field
    /// 4 as singular (its re-encode keeps only the last duplicate), but no
    /// implementation *emits* duplicate field-4 entries in signed messages,
    /// so the rules only diverge on hand-crafted input — where including
    /// everything fails toward rejection, the safe direction.
    pub(crate) fn sign_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGN_PREFIX.len() + self.fields_len(false));
        out.extend_from_slice(SIGN_PREFIX);
        self.write_fields(&mut out, false);
        out
    }

    /// The wire encoding of this message: the preserved `raw` bytes when
    /// present (decoded or built messages), otherwise a fresh canonical
    /// encoding of the fields.
    pub fn to_wire(&self) -> Vec<u8> {
        self.wire().into_owned()
    }

    /// [`Self::to_wire`] without copying preserved `raw` bytes.
    fn wire(&self) -> Cow<'_, [u8]> {
        if self.raw.is_empty() {
            Cow::Owned(self.encode_fields(true))
        } else {
            Cow::Borrowed(&self.raw)
        }
    }

    /// Encodes fields 1–4 in field order, plus `signature`/`key` when
    /// `include_signature` is set.
    fn encode_fields(&self, include_signature: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.fields_len(include_signature));
        self.write_fields(&mut out, include_signature);
        out
    }

    /// Exact length of [`Self::encode_fields`].
    fn fields_len(&self, include_signature: bool) -> usize {
        let optional =
            |field: &Option<Vec<u8>>| field.as_ref().map_or(0, |v| bytes_field_len(v.len()));
        let mut len = optional(&self.from)
            + optional(&self.data)
            + optional(&self.seqno)
            + self
                .topic_ids
                .iter()
                .map(|topic| bytes_field_len(topic.len()))
                .sum::<usize>();
        if include_signature {
            len += optional(&self.signature) + optional(&self.key);
        }
        len
    }

    /// Appends [`Self::encode_fields`] to `out`.
    fn write_fields(&self, out: &mut Vec<u8>, include_signature: bool) {
        if let Some(from) = &self.from {
            encode_bytes_field(out, 1, from);
        }
        if let Some(data) = &self.data {
            encode_bytes_field(out, 2, data);
        }
        if let Some(seqno) = &self.seqno {
            encode_bytes_field(out, 3, seqno);
        }
        for topic in &self.topic_ids {
            encode_bytes_field(out, 4, topic.as_bytes());
        }
        if include_signature {
            if let Some(signature) = &self.signature {
                encode_bytes_field(out, 5, signature);
            }
            if let Some(key) = &self.key {
                encode_bytes_field(out, 6, key);
            }
        }
    }

    /// Decodes a Message submessage body, preserving `input` as `raw`.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut message = Self {
            raw: input.to_vec(),
            ..Self::default()
        };
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => message.from = Some(read_len_delimited(input, &mut idx)?.to_vec()),
                (2, WIRE_LEN) => message.data = Some(read_len_delimited(input, &mut idx)?.to_vec()),
                (3, WIRE_LEN) => {
                    message.seqno = Some(read_len_delimited(input, &mut idx)?.to_vec());
                }
                (4, WIRE_LEN) => {
                    message.topic_ids.push(read_string(input, &mut idx)?);
                }
                (5, WIRE_LEN) => {
                    message.signature = Some(read_len_delimited(input, &mut idx)?.to_vec());
                }
                (6, WIRE_LEN) => message.key = Some(read_len_delimited(input, &mut idx)?.to_vec()),
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(message)
    }

    /// Parses only the fields needed for the default dedup id. Routers use
    /// this cheap path to discard known replays before signature verification;
    /// unseen messages still pass through [`Self::verify`] before acceptance.
    pub(crate) fn source_and_seqno(&self) -> Result<(PeerId, Vec<u8>), MessageVerifyError> {
        let from_bytes = self
            .from
            .as_deref()
            .ok_or(MessageVerifyError::MissingFrom)?;
        #[expect(
            clippy::map_err_ignore,
            reason = "the verification API intentionally exposes one invalid-publisher category"
        )]
        let from = PeerId::from_bytes(from_bytes).map_err(|_| MessageVerifyError::InvalidFrom)?;
        let seqno = self
            .seqno
            .as_deref()
            .filter(|seqno| !seqno.is_empty() && seqno.len() <= MAX_SEQNO_LEN)
            .ok_or(MessageVerifyError::InvalidSeqno)?
            .to_vec();
        Ok((from, seqno))
    }

    /// Verifies this message per StrictSign and returns its publisher,
    /// dedup seqno bytes, and whether it carried a verified signature.
    ///
    /// Rules (see the crate README for the interop rationale):
    /// - `from` must parse as a peer id; `seqno` must be 1..=64 bytes —
    ///   required even for unsigned messages, they form the dedup id.
    ///   Length varies by implementation (go emits 8 big-endian bytes,
    ///   rust-libp2p floodsub 20 random bytes), so the seqno is opaque
    ///   bytes; the cap only bounds the seen-cache's per-id memory.
    /// - A present signature is always verified, `allow_unsigned` or not.
    /// - `key` without `signature` is invalid.
    /// - The signing key must round-trip to `from`
    ///   (`PeerId::from_public_key(key) == from`) whether it came from the
    ///   `key` field or was recovered from an inline-Ed25519 `from`.
    /// - With `require_pq_auth`, unsigned messages are refused even when
    ///   `allow_unsigned` is set, and the original author's key (the one
    ///   bound to `from`, never the forwarding peer's) must be post-quantum
    ///   ([`PublicKey::is_pq`]); a classical author fails with
    ///   [`MessageVerifyError::ClassicalAuthor`].
    pub fn verify(
        &self,
        allow_unsigned: bool,
        require_pq_auth: bool,
    ) -> Result<(PeerId, Vec<u8>, bool), MessageVerifyError> {
        let (from, seqno) = self.source_and_seqno()?;

        let Some(signature) = self.signature.as_deref() else {
            if self.key.is_some() {
                return Err(MessageVerifyError::KeyWithoutSignature);
            }
            if allow_unsigned && !require_pq_auth {
                return Ok((from, seqno, false));
            }
            return Err(MessageVerifyError::MissingSignature);
        };
        let public_key = match self.key.as_deref() {
            Some(key) =>
            {
                #[expect(
                    clippy::map_err_ignore,
                    reason = "wire decode details intentionally collapse into the public invalid-key category"
                )]
                PublicKey::decode_protobuf(key).map_err(|_| MessageVerifyError::InvalidKey)?
            }
            None =>
            {
                #[expect(
                    clippy::map_err_ignore,
                    reason = "a non-inline peer id has no recoverable signing key and maps to a key-peer mismatch"
                )]
                PublicKey::decode_protobuf(from.digest_bytes())
                    .map_err(|_| MessageVerifyError::KeyPeerIdMismatch)?
            }
        };
        if PeerId::from_public_key(&public_key) != from {
            return Err(MessageVerifyError::KeyPeerIdMismatch);
        }
        if require_pq_auth && !public_key.is_pq() {
            return Err(MessageVerifyError::ClassicalAuthor);
        }
        if public_key
            .expected_signature_len()
            .is_some_and(|len| len != signature.len())
        {
            return Err(MessageVerifyError::InvalidSignatureLength);
        }

        #[expect(
            clippy::map_err_ignore,
            reason = "signature verifier details must not distinguish malformed keys from invalid signatures to callers"
        )]
        public_key
            .verify(&self.sign_bytes(), signature)
            .map_err(|_| MessageVerifyError::SignatureInvalid)?;
        Ok((from, seqno, true))
    }
}

impl ControlMessage {
    /// Encodes the ControlMessage body (without its enclosing RPC field).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for ihave in &self.ihave {
            encode_bytes_field(&mut out, 1, &ihave.encode());
        }
        for iwant in &self.iwant {
            encode_bytes_field(&mut out, 2, &iwant.encode());
        }
        for graft in &self.graft {
            encode_bytes_field(&mut out, 3, &graft.encode());
        }
        for prune in &self.prune {
            encode_bytes_field(&mut out, 4, &prune.encode());
        }
        out
    }

    /// Decodes a ControlMessage body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut control = Self::default();
        control.merge_from(input)?;
        Ok(control)
    }

    /// Applies protobuf message-merge semantics to another encoded
    /// ControlMessage occurrence: repeated fields append in wire order.
    fn merge_from(&mut self, input: &[u8]) -> Result<(), GossipsubWireError> {
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => {
                    self.ihave
                        .push(ControlIHave::decode(read_len_delimited(input, &mut idx)?)?);
                }
                (2, WIRE_LEN) => {
                    self.iwant
                        .push(ControlIWant::decode(read_len_delimited(input, &mut idx)?)?);
                }
                (3, WIRE_LEN) => {
                    self.graft
                        .push(ControlGraft::decode(read_len_delimited(input, &mut idx)?)?);
                }
                (4, WIRE_LEN) => {
                    self.prune
                        .push(ControlPrune::decode(read_len_delimited(input, &mut idx)?)?);
                }
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(())
    }
}

impl ControlIHave {
    /// Encodes the ControlIHave message body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(topic_id) = &self.topic_id {
            encode_bytes_field(&mut out, 1, topic_id.as_bytes());
        }
        for message_id in &self.message_ids {
            encode_bytes_field(&mut out, 2, message_id);
        }
        out
    }

    /// Decodes a ControlIHave message body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut message = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => {
                    message.topic_id = Some(read_string(input, &mut idx)?);
                }
                (2, WIRE_LEN) => {
                    message
                        .message_ids
                        .push(read_len_delimited(input, &mut idx)?.to_vec());
                }
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(message)
    }
}

impl ControlIWant {
    /// Encodes the ControlIWant message body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for message_id in &self.message_ids {
            encode_bytes_field(&mut out, 1, message_id);
        }
        out
    }

    /// Decodes a ControlIWant message body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut message = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => message
                    .message_ids
                    .push(read_len_delimited(input, &mut idx)?.to_vec()),
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(message)
    }
}

impl ControlGraft {
    /// Encodes the ControlGraft message body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(topic_id) = &self.topic_id {
            encode_bytes_field(&mut out, 1, topic_id.as_bytes());
        }
        out
    }

    /// Decodes a ControlGraft message body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut message = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => message.topic_id = Some(read_string(input, &mut idx)?),
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(message)
    }
}

impl ControlPrune {
    /// Encodes the ControlPrune message body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(topic_id) = &self.topic_id {
            encode_bytes_field(&mut out, 1, topic_id.as_bytes());
        }
        for peer in &self.peers {
            encode_bytes_field(&mut out, 2, &peer.encode());
        }
        if let Some(backoff) = self.backoff {
            encode_varint_field(&mut out, 3, backoff);
        }
        out
    }

    /// Decodes a ControlPrune message body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut message = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => message.topic_id = Some(read_string(input, &mut idx)?),
                (2, WIRE_LEN) => message
                    .peers
                    .push(PeerInfo::decode(read_len_delimited(input, &mut idx)?)?),
                (3, WIRE_VARINT) => message.backoff = Some(read_varint_value(input, &mut idx)?),
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(message)
    }
}

impl PeerInfo {
    /// Encodes the PeerInfo message body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(peer_id) = &self.peer_id {
            encode_bytes_field(&mut out, 1, peer_id);
        }
        if let Some(record) = &self.signed_peer_record {
            encode_bytes_field(&mut out, 2, record);
        }
        out
    }

    /// Decodes a PeerInfo message body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut peer = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => {
                    peer.peer_id = Some(read_len_delimited(input, &mut idx)?.to_vec());
                }
                (2, WIRE_LEN) => {
                    peer.signed_peer_record = Some(read_len_delimited(input, &mut idx)?.to_vec());
                }
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(peer)
    }
}

impl Rpc {
    /// Encodes the RPC body (without length prefix).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for sub in &self.subscriptions {
            encode_bytes_field(&mut out, 1, &sub.encode());
        }
        for message in &self.publish {
            encode_bytes_field(&mut out, 2, &message.wire());
        }
        if let Some(control) = &self.control {
            encode_bytes_field(&mut out, 3, &control.encode());
        }
        out
    }

    /// Decodes an RPC body.
    pub fn decode(input: &[u8]) -> Result<Self, GossipsubWireError> {
        let mut rpc = Self::default();
        let mut idx = 0;
        while let Some((field, wire_type)) = read_tag(input, &mut idx)? {
            match (field, wire_type) {
                (1, WIRE_LEN) => {
                    let nested = read_len_delimited(input, &mut idx)?;
                    rpc.subscriptions.push(SubOpts::decode(nested)?);
                }
                (2, WIRE_LEN) => {
                    let nested = read_len_delimited(input, &mut idx)?;
                    rpc.publish.push(RawMessage::decode(nested)?);
                }
                (3, WIRE_LEN) => {
                    let nested = read_len_delimited(input, &mut idx)?;
                    rpc.control
                        .get_or_insert_with(ControlMessage::default)
                        .merge_from(nested)?;
                }
                (_, wire_type) => skip_field(input, &mut idx, wire_type)?,
            }
        }
        Ok(rpc)
    }
}

pub use minip2p_core::FrameDecode;

/// Attempts to decode one varint-length-prefixed frame from `input`.
///
/// Returns `Incomplete` while bytes are missing. A declared length greater
/// than [`MAX_RPC_SIZE`] is rejected with [`FrameDecode::TooLarge`] before
/// any buffering, so callers never buffer toward a frame that can never
/// legally complete.
pub fn decode_frame(input: &[u8]) -> FrameDecode<'_> {
    minip2p_core::decode_frame(input, MAX_RPC_SIZE)
}

/// Encodes `payload` with a varint length prefix.
///
/// Callers keep payloads within [`MAX_RPC_SIZE`] — receivers reject larger
/// frames unread. The agent's outbound paths are all bounded (publish and
/// snapshot sizes are validated; forwards re-wrap an accepted inbound
/// frame), so an oversized frame here is a caller bug.
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    debug_assert!(
        payload.len() <= MAX_RPC_SIZE,
        "frame payload exceeds MAX_RPC_SIZE"
    );
    minip2p_core::encode_frame(payload)
}

/// Length of a field-`1..=15` length-delimited field carrying `len` bytes.
fn bytes_field_len(len: usize) -> usize {
    1 + uvarint_len(len as u64) + len
}

/// The framed single-message RPC carrying `message`: byte-identical to
/// [`encode_frame`] over an [`Rpc`] whose only content is `message`, in one
/// exact-sized allocation that borrows preserved `raw` bytes.
///
/// Returns `None` when the RPC body would exceed [`MAX_RPC_SIZE`].
pub(crate) fn encode_publish_frame(message: &RawMessage) -> Option<Vec<u8>> {
    let raw_len = if message.raw.is_empty() {
        message.fields_len(true)
    } else {
        message.raw.len()
    };
    let body_len = bytes_field_len(raw_len);
    if body_len > MAX_RPC_SIZE {
        return None;
    }
    let mut out = Vec::with_capacity(uvarint_len(body_len as u64) + body_len);
    write_uvarint(body_len as u64, &mut out);
    if message.raw.is_empty() {
        out.push((2 << 3) | WIRE_LEN);
        write_uvarint(raw_len as u64, &mut out);
        message.write_fields(&mut out, true);
    } else {
        encode_bytes_field(&mut out, 2, &message.raw);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use minip2p_core::{tag_byte, write_uvarint};
    use minip2p_identity::Ed25519Keypair;

    fn keypair() -> Keypair {
        Keypair::from(Ed25519Keypair::from_secret_key_bytes([7u8; 32]))
    }

    fn other_keypair() -> Keypair {
        Keypair::from(Ed25519Keypair::from_secret_key_bytes([9u8; 32]))
    }

    fn tag(field: u8, wire: u8) -> u8 {
        tag_byte(field, wire).expect("test field numbers fit in one byte")
    }

    #[test]
    fn empty_rpc_round_trips_as_empty_bytes() {
        let rpc = Rpc::default();
        let encoded = rpc.encode();
        assert!(encoded.is_empty());
        assert_eq!(Rpc::decode(&encoded).unwrap(), rpc);
    }

    #[test]
    fn subscriptions_round_trip() {
        let rpc = Rpc {
            subscriptions: vec![
                SubOpts {
                    subscribe: Some(true),
                    topic_id: Some(String::from("news")),
                },
                SubOpts {
                    subscribe: Some(false),
                    topic_id: Some(String::from("olds")),
                },
            ],
            publish: Vec::new(),
            control: None,
        };
        assert_eq!(Rpc::decode(&rpc.encode()).unwrap(), rpc);
    }

    #[test]
    fn signed_message_round_trips_with_raw_preserved() {
        let message = RawMessage::build_signed(&keypair(), "chat", b"hello".to_vec(), 42)
            .expect("ed25519 signs");
        let rpc = Rpc {
            subscriptions: Vec::new(),
            publish: vec![message.clone()],
            control: None,
        };
        let decoded = Rpc::decode(&rpc.encode()).unwrap();
        assert_eq!(decoded.publish.len(), 1);
        assert_eq!(decoded.publish[0], message);
        assert_eq!(decoded.publish[0].raw, message.raw);
    }

    #[test]
    fn multi_topic_message_decodes_all_topics() {
        let message = RawMessage {
            topic_ids: vec![String::from("a"), String::from("b")],
            ..RawMessage::default()
        };
        let decoded = RawMessage::decode(&message.encode_fields(true)).unwrap();
        assert_eq!(decoded.topic_ids, vec!["a", "b"]);
    }

    #[test]
    fn control_golden_vector_matches_hand_encoding() {
        let expected: &[u8] = &[
            0x1a, 0x27, 0x0a, 0x0a, 0x0a, 0x01, b't', 0x12, 0x02, 0xaa, 0xbb, 0x12, 0x01, 0xff,
            0x12, 0x04, 0x0a, 0x02, 0x01, 0x02, 0x1a, 0x03, 0x0a, 0x01, b't', 0x22, 0x0e, 0x0a,
            0x01, b't', 0x12, 0x07, 0x0a, 0x02, 0x01, 0x02, 0x12, 0x01, 0x03, 0x18, 0x3c,
        ];
        let control = ControlMessage {
            ihave: vec![ControlIHave {
                topic_id: Some(String::from("t")),
                message_ids: vec![vec![0xaa, 0xbb], vec![0xff]],
            }],
            iwant: vec![ControlIWant {
                message_ids: vec![vec![1, 2]],
            }],
            graft: vec![ControlGraft {
                topic_id: Some(String::from("t")),
            }],
            prune: vec![ControlPrune {
                topic_id: Some(String::from("t")),
                peers: vec![PeerInfo {
                    peer_id: Some(vec![1, 2]),
                    signed_peer_record: Some(vec![3]),
                }],
                backoff: Some(60),
            }],
        };
        let rpc = Rpc {
            subscriptions: Vec::new(),
            publish: Vec::new(),
            control: Some(control.clone()),
        };
        assert_eq!(rpc.encode(), expected);
        assert_eq!(Rpc::decode(expected).unwrap().control, Some(control));
    }

    #[test]
    fn repeated_rpc_control_fields_merge() {
        let first = ControlMessage {
            graft: vec![ControlGraft {
                topic_id: Some(String::from("a")),
            }],
            ..ControlMessage::default()
        };
        let second = ControlMessage {
            prune: vec![ControlPrune {
                topic_id: Some(String::from("b")),
                backoff: Some(30),
                ..ControlPrune::default()
            }],
            ..ControlMessage::default()
        };
        let mut encoded = Vec::new();
        encode_bytes_field(&mut encoded, 3, &first.encode());
        encode_bytes_field(&mut encoded, 3, &second.encode());

        let merged = Rpc::decode(&encoded).unwrap().control.unwrap();
        assert_eq!(merged.graft, first.graft);
        assert_eq!(merged.prune, second.prune);
        let reencoded = Rpc {
            control: Some(merged),
            ..Rpc::default()
        }
        .encode();
        assert_eq!(reencoded.first(), Some(&tag(3, WIRE_LEN)));
        assert_eq!(
            Rpc::decode(&reencoded)
                .unwrap()
                .control
                .unwrap()
                .graft
                .len(),
            1
        );
    }

    #[test]
    fn control_rejects_invalid_field_numbers_and_skips_unknown_fields() {
        assert_eq!(
            ControlMessage::decode(&[0x00, 0x01]),
            Err(invalid_field(0, 0))
        );
        assert_eq!(
            ControlGraft::decode(&FIELD_2_POW_29),
            Err(invalid_field(1 << 29, 0))
        );

        let mut with_unknown = ControlGraft {
            topic_id: Some(String::from("t")),
        }
        .encode();
        with_unknown.extend_from_slice(&[tag(15, WIRE_LEN), 1, 0xff]);
        assert_eq!(
            ControlGraft::decode(&with_unknown)
                .unwrap()
                .topic_id
                .as_deref(),
            Some("t")
        );
    }

    #[test]
    fn decode_rejects_malformed_control() {
        let mut graft = Vec::new();
        encode_bytes_field(&mut graft, 1, b"t");
        graft.extend_from_slice(&[0x00, 0x01]);
        let mut control = Vec::new();
        encode_bytes_field(&mut control, 3, &graft);
        let mut encoded = Vec::new();
        encode_bytes_field(&mut encoded, 3, &control);
        encode_bytes_field(
            &mut encoded,
            1,
            &SubOpts {
                subscribe: Some(true),
                topic_id: Some(String::from("t")),
            }
            .encode(),
        );

        assert_eq!(Rpc::decode(&encoded), Err(invalid_field(0, 3)));
    }

    #[test]
    fn golden_vector_matches_hand_encoding() {
        let expected: &[u8] = &[
            0x0a, 0x05, 0x08, 0x01, 0x12, 0x01, b't', 0x12, 0x14, 0x0a, 0x01, 0xab, 0x12, 0x02,
            0x01, 0x02, 0x1a, 0x08, 0, 0, 0, 0, 0, 0, 0, 1, 0x22, 0x01, b't',
        ];
        let rpc = Rpc {
            subscriptions: vec![SubOpts {
                subscribe: Some(true),
                topic_id: Some(String::from("t")),
            }],
            publish: vec![RawMessage {
                from: Some(vec![0xAB]),
                data: Some(vec![1, 2]),
                seqno: Some(1u64.to_be_bytes().to_vec()),
                topic_ids: vec![String::from("t")],
                ..RawMessage::default()
            }],
            control: None,
        };
        assert_eq!(rpc.encode(), expected);
        let decoded = Rpc::decode(expected).unwrap();
        assert_eq!(decoded.subscriptions, rpc.subscriptions);
        assert_eq!(decoded.publish[0].from, rpc.publish[0].from);
        assert_eq!(decoded.publish[0].seqno, rpc.publish[0].seqno);
    }

    #[test]
    fn unknown_fields_are_skipped() {
        let mut encoded = SubOpts {
            subscribe: Some(true),
            topic_id: Some(String::from("t")),
        }
        .encode();
        encoded.extend_from_slice(&[tag(15, WIRE_LEN), 3, 0xde, 0xad, 0xbe]);
        let decoded = SubOpts::decode(&encoded).unwrap();
        assert_eq!(decoded.subscribe, Some(true));
        assert_eq!(decoded.topic_id.as_deref(), Some("t"));
    }

    #[test]
    fn invalid_utf8_topic_errors() {
        let encoded = [tag(4, WIRE_LEN), 2, 0xff, 0xfe];
        assert!(matches!(
            RawMessage::decode(&encoded),
            Err(GossipsubWireError::Wire(WireError::InvalidUtf8 { .. }))
        ));
    }

    #[test]
    fn invalid_field_numbers_are_rejected() {
        let encoded = [0x00, 0x01];
        assert_eq!(RawMessage::decode(&encoded), Err(invalid_field(0, 0)));
        assert_eq!(SubOpts::decode(&encoded), Err(invalid_field(0, 0)));
        assert_eq!(Rpc::decode(&encoded), Err(invalid_field(0, 0)));
        assert_eq!(Rpc::decode(&FIELD_2_POW_29), Err(invalid_field(1 << 29, 0)));
    }

    /// Tag for field `2^29` (one past the protobuf maximum), wire type varint, then a value.
    const FIELD_2_POW_29: [u8; 6] = [0x80, 0x80, 0x80, 0x80, 0x10, 0x00];

    fn invalid_field(field: u64, offset: usize) -> GossipsubWireError {
        GossipsubWireError::Wire(WireError::InvalidFieldNumber { field, offset })
    }

    /// Wrapper binds [`MAX_RPC_SIZE`]; generic framing goldens live in
    /// `minip2p_core::frame`.
    #[test]
    fn frame_size_limit_is_exact() {
        let mut at_limit = Vec::new();
        write_uvarint(MAX_RPC_SIZE as u64, &mut at_limit);
        at_limit.extend_from_slice(&vec![0u8; MAX_RPC_SIZE]);
        assert!(matches!(
            decode_frame(&at_limit),
            FrameDecode::Complete { .. }
        ));

        let mut over = Vec::new();
        write_uvarint(MAX_RPC_SIZE as u64 + 1, &mut over);
        assert!(matches!(decode_frame(&over), FrameDecode::TooLarge { .. }));
    }

    fn publish_rpc_frame(message: &RawMessage) -> Vec<u8> {
        encode_frame(
            &Rpc {
                subscriptions: Vec::new(),
                publish: vec![message.clone()],
                control: None,
            }
            .encode(),
        )
    }

    #[test]
    fn publish_frame_matches_rpc_framing() {
        let signed = RawMessage::build_signed(&keypair(), "chat", vec![0x5a; 300], 42)
            .expect("ed25519 signs");
        assert_eq!(
            encode_publish_frame(&signed).as_deref(),
            Some(publish_rpc_frame(&signed).as_slice())
        );

        let fields_only = RawMessage {
            raw: Vec::new(),
            ..signed
        };
        assert_eq!(
            encode_publish_frame(&fields_only).as_deref(),
            Some(publish_rpc_frame(&fields_only).as_slice())
        );
    }

    #[test]
    fn publish_frame_size_limit_is_exact() {
        let with_raw_len = |len: usize| RawMessage {
            raw: vec![0x5a; len],
            ..RawMessage::default()
        };
        let at_limit = with_raw_len(MAX_RPC_SIZE - 1 - uvarint_len(MAX_RPC_SIZE as u64));
        let frame = encode_publish_frame(&at_limit).expect("body of exactly MAX_RPC_SIZE");
        assert_eq!(frame, publish_rpc_frame(&at_limit));
        assert!(matches!(
            decode_frame(&frame),
            FrameDecode::Complete { payload, .. } if payload.len() == MAX_RPC_SIZE
        ));

        let over = with_raw_len(at_limit.raw.len() + 1);
        assert_eq!(encode_publish_frame(&over), None);
    }

    #[test]
    fn build_signed_raw_is_the_canonical_encoding() {
        let message = RawMessage::build_signed(&keypair(), "chat", vec![0x5a; 300], 42)
            .expect("ed25519 signs");
        assert_eq!(message.raw, message.encode_fields(true));
        let mut expected_sign_bytes = SIGN_PREFIX.to_vec();
        expected_sign_bytes.extend_from_slice(&message.encode_fields(false));
        assert_eq!(message.sign_bytes(), expected_sign_bytes);
        message
            .verify(false, false)
            .expect("built message verifies");
    }

    #[test]
    fn signed_message_verifies_and_yields_identity() {
        let kp = keypair();
        let message =
            RawMessage::build_signed(&kp, "chat", b"hello".to_vec(), 42).expect("ed25519 signs");
        assert!(message.key.is_none(), "key must be omitted on the wire");
        let (from, seqno, signed) = message.verify(false, false).expect("verify");
        assert_eq!(from, kp.peer_id());
        assert_eq!(seqno, 42u64.to_be_bytes().to_vec());
        assert!(signed);
    }

    #[test]
    fn tampering_breaks_the_signature() {
        let kp = keypair();
        let good =
            RawMessage::build_signed(&kp, "chat", b"hello".to_vec(), 42).expect("ed25519 signs");

        let mut bad_data = good.clone();
        bad_data.data = Some(b"hellp".to_vec());
        assert_eq!(
            bad_data.verify(false, false),
            Err(MessageVerifyError::SignatureInvalid)
        );

        let mut bad_topic = good.clone();
        bad_topic.topic_ids = vec![String::from("chas")];
        assert_eq!(
            bad_topic.verify(false, false),
            Err(MessageVerifyError::SignatureInvalid)
        );

        let mut bad_seqno = good.clone();
        bad_seqno.seqno = Some(43u64.to_be_bytes().to_vec());
        assert_eq!(
            bad_seqno.verify(false, false),
            Err(MessageVerifyError::SignatureInvalid)
        );
    }

    #[test]
    fn explicit_key_field_is_honored_but_must_match_from() {
        let kp = keypair();
        let mut message =
            RawMessage::build_signed(&kp, "chat", b"hi".to_vec(), 7).expect("ed25519 signs");
        message.key = Some(kp.public_key().encode_protobuf());
        message
            .verify(false, false)
            .expect("matching key field verifies");

        let attacker = other_keypair();
        let mut forged = RawMessage {
            raw: Vec::new(),
            from: Some(kp.peer_id().to_bytes()),
            data: Some(b"evil".to_vec()),
            seqno: Some(1u64.to_be_bytes().to_vec()),
            topic_ids: vec![String::from("chat")],
            signature: None,
            key: Some(attacker.public_key().encode_protobuf()),
        };
        forged.signature = Some(attacker.sign(&forged.sign_bytes()).expect("ed25519 signs"));
        assert_eq!(
            forged.verify(false, false),
            Err(MessageVerifyError::KeyPeerIdMismatch)
        );
    }

    #[test]
    fn verification_recovers_the_key_from_an_inline_from() {
        let message =
            RawMessage::build_signed(&keypair(), "chat", b"hi".to_vec(), 7).expect("ed25519 signs");
        assert!(message.key.is_none());
        message.verify(false, false).expect("inline key verifies");
    }

    #[test]
    fn unsigned_messages_need_allow_unsigned_and_a_valid_id() {
        let kp = keypair();
        let unsigned = RawMessage {
            from: Some(kp.peer_id().to_bytes()),
            seqno: Some(9u64.to_be_bytes().to_vec()),
            data: Some(b"hi".to_vec()),
            topic_ids: vec![String::from("chat")],
            ..RawMessage::default()
        };
        assert_eq!(
            unsigned.verify(false, false),
            Err(MessageVerifyError::MissingSignature)
        );
        let (from, seqno, signed) = unsigned
            .verify(true, false)
            .expect("allow_unsigned accepts");
        assert_eq!(from, kp.peer_id());
        assert_eq!(seqno, 9u64.to_be_bytes().to_vec());
        assert!(!signed);

        let mut rust_seqno = unsigned.clone();
        rust_seqno.seqno = Some(vec![7; 20]);
        rust_seqno
            .verify(true, false)
            .expect("20-byte seqno verifies");

        let mut no_from = unsigned.clone();
        no_from.from = None;
        assert_eq!(
            no_from.verify(true, false),
            Err(MessageVerifyError::MissingFrom)
        );
        let mut empty_seqno = unsigned.clone();
        empty_seqno.seqno = Some(Vec::new());
        assert_eq!(
            empty_seqno.verify(true, false),
            Err(MessageVerifyError::InvalidSeqno)
        );
        let mut huge_seqno = unsigned.clone();
        huge_seqno.seqno = Some(vec![0; MAX_SEQNO_LEN + 1]);
        assert_eq!(
            huge_seqno.verify(true, false),
            Err(MessageVerifyError::InvalidSeqno)
        );
    }

    #[test]
    fn key_without_signature_is_invalid_even_when_unsigned_is_allowed() {
        let kp = keypair();
        let message = RawMessage {
            from: Some(kp.peer_id().to_bytes()),
            seqno: Some(9u64.to_be_bytes().to_vec()),
            key: Some(kp.public_key().encode_protobuf()),
            ..RawMessage::default()
        };
        assert_eq!(
            message.verify(true, false),
            Err(MessageVerifyError::KeyWithoutSignature)
        );
    }

    #[test]
    fn verification_recanonicalizes_instead_of_trusting_raw() {
        let kp = keypair();
        let signed =
            RawMessage::build_signed(&kp, "chat", b"hi".to_vec(), 7).expect("ed25519 signs");
        let mut wire = signed.encode_fields(true);
        wire.extend_from_slice(&[tag(12, WIRE_LEN), 2, 0xca, 0xfe]);

        let decoded = RawMessage::decode(&wire).unwrap();
        assert_eq!(decoded.raw, wire, "raw keeps the original bytes");
        assert!(
            decoded.verify(false, false).is_ok(),
            "unknown fields are not part of the canonical sign bytes"
        );
        assert_eq!(decoded.to_wire(), wire, "forwarding embeds raw verbatim");
    }

    #[test]
    fn require_pq_auth_refuses_classical_and_unsigned_authors() {
        let message =
            RawMessage::build_signed(&keypair(), "chat", b"hi".to_vec(), 7).expect("ed25519 signs");
        assert_eq!(
            message.verify(false, true),
            Err(MessageVerifyError::ClassicalAuthor)
        );
        let unsigned = RawMessage {
            signature: None,
            raw: Vec::new(),
            ..message
        };
        assert_eq!(
            unsigned.verify(true, true),
            Err(MessageVerifyError::MissingSignature)
        );
    }

    #[cfg(feature = "pq")]
    mod hybrid {
        use minip2p_identity::{HYBRID_SIGNATURE_LENGTH, HybridKeypair};

        use super::*;

        const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;

        fn hybrid(seed: u8) -> Keypair {
            Keypair::from(HybridKeypair::from_seed_bytes([seed; 64]))
        }

        #[test]
        fn hybrid_messages_carry_their_key_after_the_signature() {
            let author = hybrid(1);
            let message =
                RawMessage::build_signed(&author, "chat", b"hi".to_vec(), 7).expect("signs");
            let key = author.public_key().encode_protobuf();
            assert_eq!(message.key.as_deref(), Some(key.as_slice()));
            assert_eq!(
                message.signature.as_ref().map(Vec::len),
                Some(HYBRID_SIGNATURE_LENGTH)
            );
            assert_eq!(message.raw, message.encode_fields(true));
            assert!(message.raw.ends_with(&key));
            assert_eq!(RawMessage::decode(&message.raw), Ok(message.clone()));

            let (from, _, signed) = message.verify(false, true).expect("pq author verifies");
            assert_eq!(from, author.peer_id());
            assert!(signed);
            message
                .verify(false, false)
                .expect("verifies without the policy");
        }

        #[test]
        fn hybrid_overhead_is_counted_against_the_rpc_size_limit() {
            let author = hybrid(2);
            let overhead = RawMessage::build_signed(&author, "chat", Vec::new(), 1)
                .expect("signs")
                .raw
                .len();
            assert!(overhead > 5_400, "{overhead}");
            let fits = MAX_RPC_SIZE - overhead - 6;
            let at_limit =
                RawMessage::build_signed(&author, "chat", vec![0; fits], 1).expect("signs");
            assert_eq!(
                encode_publish_frame(&at_limit).map(|frame| frame.len()),
                Some(MAX_RPC_SIZE + 3)
            );
            let over =
                RawMessage::build_signed(&author, "chat", vec![0; fits + 1], 1).expect("signs");
            assert_eq!(encode_publish_frame(&over), None);
            let classical =
                RawMessage::build_signed(&keypair(), "chat", vec![0; fits + 1], 1).expect("signs");
            assert!(encode_publish_frame(&classical).is_some());
        }

        #[test]
        fn single_bit_tamper_in_either_half_is_rejected() {
            let message =
                RawMessage::build_signed(&hybrid(3), "chat", b"hi".to_vec(), 7).expect("signs");
            for index in [0, ML_DSA_65_SIGNATURE_LENGTH + 1] {
                let mut tampered = message.clone();
                if let Some(signature) = tampered.signature.as_mut() {
                    signature[index] ^= 0x01;
                }
                assert_eq!(
                    tampered.verify(false, true),
                    Err(MessageVerifyError::SignatureInvalid)
                );
            }
        }

        #[test]
        fn a_substituted_key_or_foreign_signature_is_rejected() {
            let (author, mallory) = (hybrid(4), hybrid(5));
            let message =
                RawMessage::build_signed(&author, "chat", b"hi".to_vec(), 7).expect("signs");

            let mut swapped_key = message.clone();
            swapped_key.key = Some(mallory.public_key().encode_protobuf());
            assert_eq!(
                swapped_key.verify(false, true),
                Err(MessageVerifyError::KeyPeerIdMismatch)
            );

            let mut forged = message.clone();
            forged.signature = Some(mallory.sign(&message.sign_bytes()).expect("signs"));
            assert_eq!(
                forged.verify(false, true),
                Err(MessageVerifyError::SignatureInvalid)
            );

            let mut keyless = message;
            keyless.key = None;
            assert_eq!(
                keyless.verify(false, true),
                Err(MessageVerifyError::KeyPeerIdMismatch)
            );
        }

        #[test]
        fn a_signature_for_another_purpose_is_rejected() {
            let author = hybrid(6);
            let mut message =
                RawMessage::build_signed(&author, "chat", b"hi".to_vec(), 7).expect("signs");
            let unprefixed = message.encode_fields(false);
            message.signature = Some(author.sign(&unprefixed).expect("signs"));
            assert_eq!(
                message.verify(false, true),
                Err(MessageVerifyError::SignatureInvalid)
            );
        }
    }
}
