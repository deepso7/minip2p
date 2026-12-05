use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[cfg(feature = "pq")]
use crate::noise::NOISE_PQ_PROTOCOL_ID;
use crate::noise::{
    FRAME_PREFIX_LEN, NOISE_PROTOCOL_ID, NoiseConfig, NoiseError, NoiseOutput, NoiseRole,
    NoiseSession, NoiseVariant, TAG_LEN,
};
use crate::yamux::{FrameRoom, YAMUX_PROTOCOL_ID, YamuxOutput, YamuxRole, YamuxSession};
use minip2p_core::platform::{Deadline, Now};
use minip2p_core::{Bytes, PqAuthPolicy, PqKexPolicy, PqPolicyError, validate_pq_policy};
use minip2p_identity::{Keypair, PeerId};
use minip2p_multistream_select::{MultistreamOutput, MultistreamSelect};
use minip2p_transport::{ConnectionCloseReason, StreamId};
use thiserror::Error;
use zeroize::Zeroizing;

pub use crate::yamux::{
    KEEPALIVE_ACK_TIMEOUT_MS, KEEPALIVE_HANDOFF_TIMEOUT_MS, KEEPALIVE_INTERVAL_MS, YamuxConfig,
    YamuxError,
};

/// Which end of the session opened the underlying byte stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    /// Dials: sends the multistream proposals and drives Noise as initiator.
    Initiator,
    /// Accepts: listens for proposals and drives Noise as responder.
    Responder,
}

/// Everything needed to start one session.
pub struct SessionConfig {
    /// Which end of the byte stream this is.
    pub role: SessionRole,
    /// Local identity, proven to the remote during the Noise handshake.
    pub identity: Keypair,
    /// Noise static key material.
    pub static_secret: [u8; 32],
    /// Noise ephemeral key material.
    pub ephemeral_secret: [u8; 32],
    /// Fresh ML-KEM randomness for a negotiated `XXhfs` handshake (see
    /// [`NoiseConfig::kem_seed`]). Draw it for every session that may
    /// negotiate `XXhfs` (`pq_kex != PqKexPolicy::Classical` with the `pq`
    /// feature), like the X25519 secrets: which handshake runs is only known
    /// once multistream-select finishes. Classical-only sessions ignore it.
    /// Wiped on drop.
    pub kem_seed: Zeroizing<[u8; 64]>,
    /// Key-exchange policy: which Noise handshakes this session offers and
    /// accepts.
    ///
    /// | Policy | `pq` feature | Proposed or accepted, in order |
    /// |---|---|---|
    /// | [`Prefer`](PqKexPolicy::Prefer) | on | `NOISE_PQ_PROTOCOL_ID`, `/noise` |
    /// | [`Require`](PqKexPolicy::Require) | on | `NOISE_PQ_PROTOCOL_ID` |
    /// | [`Classical`](PqKexPolicy::Classical), or `Prefer` without `pq` | any | `/noise` |
    ///
    /// A `Prefer` dialer whose listener only speaks `/noise` pays one extra
    /// round trip for the refused proposal; a listener pays none. Once a
    /// protocol is selected there is no fallback: a failed `XXhfs` handshake
    /// fails the session rather than retrying `/noise`.
    pub pq_kex: PqKexPolicy,
    /// Peer-authentication policy. Under [`PqAuthPolicy::Require`] the remote
    /// must prove a post-quantum identity in the `XXhfs` handshake before
    /// [`SessionOutput::Established`].
    pub pq_auth: PqAuthPolicy,
    /// Peer the remote must prove itself to be.
    ///
    /// `None` accepts whichever identity authenticates, which is right for an
    /// inbound connection whose peer is not known in advance.
    pub expected_peer: Option<PeerId>,
    /// Limits applied to the multiplexed session.
    pub yamux: YamuxConfig,
}

/// Something the caller must act on.
///
/// Bytes to write leave separately, through
/// [`SecureMuxSession::poll_write`], so received data never waits behind
/// them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionOutput {
    /// The upgrade completed and `peer` is cryptographically verified.
    ///
    /// Emitted once, before any stream output.
    Established {
        /// The authenticated remote identity.
        peer: PeerId,
        /// The final Noise handshake hash. Both ends of the session see the
        /// same value, so it can name the connection on either side.
        handshake_hash: [u8; 32],
    },
    /// The remote opened a substream.
    IncomingStream {
        /// The new substream.
        stream: StreamId,
    },
    /// A local substream's SYN was pulled into the encrypted write queue.
    StreamOpened {
        /// Locally allocated substream.
        stream: StreamId,
    },
    /// Data arrived on a substream.
    StreamData {
        /// Substream the data belongs to.
        stream: StreamId,
        /// Payload.
        data: Bytes,
    },
    /// A substream whose [`send`](SecureMuxSession::send) was Full can queue
    /// again. Fires once per Full and never after its write side ended.
    StreamWritable {
        /// Substream that can accept writes again.
        stream: StreamId,
    },
    /// The remote half-closed its write side of a substream.
    StreamRemoteWriteClosed {
        /// Substream the remote finished writing to.
        stream: StreamId,
    },
    /// A substream closed in both directions.
    StreamClosed {
        /// Substream that closed.
        stream: StreamId,
    },
}

/// Why a [`SessionConfig`] cannot start a session.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SessionConfigError {
    /// The `(pq_kex, pq_auth)` pair cannot be enforced with this identity
    /// and build (see [`minip2p_core::validate_pq_policy`]).
    #[error(transparent)]
    PqPolicy(#[from] PqPolicyError),
}

/// Why a session operation failed.
#[derive(Debug, Error)]
pub enum SessionError {
    /// The session failed and cannot continue; tear the connection down.
    /// Open substreams end with it, without a [`SessionOutput::StreamClosed`]
    /// each.
    #[error("{0}")]
    Protocol(String),
    /// A stream operation was attempted before the upgrade completed.
    #[error("session is still negotiating")]
    NotEstablished,
    /// The stream id does not name a substream of this session.
    #[error("unknown substream {stream}")]
    UnknownStream {
        /// The id that was passed in.
        stream: StreamId,
    },
    /// The remote ended the session with a Yamux `GoAway`.
    ///
    /// Fatal like [`SessionError::Protocol`], but kept separate because a
    /// `code` of 0 is an orderly shutdown rather than a fault: a caller that
    /// surfaces failures to its host can close quietly instead of reporting an
    /// error the remote never made.
    ///
    /// The shutdown takes every open substream with it, so draining outputs
    /// after this error yields a [`SessionOutput::StreamClosed`] for each --
    /// the same lifecycle notification a local
    /// [`go_away`](SecureMuxSession::go_away) produces.
    #[error("remote closed the Yamux session with code {code}")]
    GoAway {
        /// Yamux `GoAway` code; 0 is a normal shutdown.
        code: u32,
    },
    /// Yamux rejected the operation.
    ///
    /// Kept distinct so callers can tell a full stream
    /// ([`YamuxError::Full`]) from a fatal protocol failure.
    #[error(transparent)]
    Yamux(#[from] YamuxError),
}

impl SessionError {
    fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }

    /// Why the connection ends when this error tears its session down: a
    /// remote `GoAway` is [`ConnectionCloseReason::Remote`] with its code, a
    /// keepalive that went unanswered is [`ConnectionCloseReason::TimedOut`],
    /// and anything else is a fault.
    pub fn close_reason(&self) -> ConnectionCloseReason {
        match self {
            Self::GoAway { code } => ConnectionCloseReason::Remote {
                code: u64::from(*code),
            },
            Self::Yamux(YamuxError::KeepaliveTimeout) => ConnectionCloseReason::TimedOut,
            error => ConnectionCloseReason::Error(error.to_string()),
        }
    }
}

enum Phase {
    /// Choosing the Noise handshake. Its session is built once one is
    /// selected; `noise_config` carries everything but the variant.
    SelectNoise {
        select: MultistreamSelect,
        noise_config: NoiseConfig,
        pq_kex: PqKexPolicy,
    },
    Noise {
        noise: NoiseSession,
    },
    SelectYamux {
        noise: NoiseSession,
        select: MultistreamSelect,
        peer: PeerId,
    },
    /// Boxed: the established session is far larger than the handshake
    /// phases, and a connection lives here once.
    Ready {
        noise: NoiseSession,
        yamux: Box<YamuxSession>,
        peer: PeerId,
    },
    /// A fatal error ended the session. Keeps Yamux's unsettled counts from
    /// when it was dropped, for [`SecureMuxSession::unsettled_streams`].
    Failed {
        unsettled: Vec<(StreamId, usize)>,
    },
}

impl Phase {
    /// The placeholder left while a phase is taken out to be advanced: an
    /// error that returns early leaves the session failed.
    const FAILED: Self = Self::Failed {
        unsettled: Vec::new(),
    };
}

/// multistream-select + Noise XX + Yamux over one ordered byte stream.
///
/// See the [crate docs](crate) for the shape of the upgrade and for what the
/// caller is responsible for.
pub struct SecureMuxSession {
    role: SessionRole,
    yamux_config: YamuxConfig,
    phase: Phase,
    outputs: VecDeque<SessionOutput>,
    /// Bytes ready for the underlying stream: negotiation and handshake
    /// messages, and encrypted Yamux frames already pulled.
    writes: WriteQueue,
}

/// The most input [`SecureMuxSession::handle_input`] feeds the decoders at
/// once; larger input is split. It bounds what one call can leave in a
/// decoder's buffer.
pub const MAX_INPUT_BATCH: usize = 64 * 1024;

/// Unread negotiation and handshake bytes a session holds before it fails.
///
/// An honest upgrade queues well under a kilobyte at a time. Without a bound,
/// a peer that keeps proposing protocols and never reads the replies would
/// grow this queue for as long as it kept sending, since the downstream stops
/// pulling once its own buffer is full (ADR 0012).
const MAX_HANDSHAKE_BACKLOG: usize = 64 * 1024;

/// Byte messages for the underlying stream, with their total length.
#[derive(Default)]
struct WriteQueue {
    messages: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl WriteQueue {
    fn push(&mut self, message: Vec<u8>) {
        self.bytes = self.bytes.saturating_add(message.len());
        self.messages.push_back(message);
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let message = self.messages.pop_front()?;
        self.bytes = self.bytes.saturating_sub(message.len());
        Some(message)
    }

    fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

impl SecureMuxSession {
    /// Creates a session in its initial state, or refuses a policy it cannot
    /// enforce ([`minip2p_core::validate_pq_policy`] against the identity and
    /// this crate's `pq` feature).
    ///
    /// Nothing is written until [`start`](Self::start) runs.
    pub fn new(config: SessionConfig) -> Result<Self, SessionConfigError> {
        validate_pq_policy(
            config.pq_kex,
            config.pq_auth,
            config.identity.is_pq(),
            cfg!(feature = "pq"),
        )?;
        let protocols = noise_protocols(config.pq_kex);
        let select = match config.role {
            SessionRole::Initiator => {
                let mut protocols = protocols.into_iter().map(String::from);
                let first = protocols.next().unwrap_or_default();
                MultistreamSelect::dialer_with_fallback(first, protocols)
            }
            SessionRole::Responder => {
                MultistreamSelect::listener(protocols.into_iter().map(String::from))
            }
        };
        let noise_config = NoiseConfig {
            role: match config.role {
                SessionRole::Initiator => NoiseRole::Initiator,
                SessionRole::Responder => NoiseRole::Responder,
            },
            identity: config.identity,
            static_secret: config.static_secret,
            ephemeral_secret: config.ephemeral_secret,
            expected_peer: config.expected_peer,
            local_extensions: None,
            variant: NoiseVariant::Xx,
            kem_seed: config.kem_seed,
            pq_auth: config.pq_auth,
        };

        Ok(Self {
            role: config.role,
            yamux_config: config.yamux,
            phase: Phase::SelectNoise {
                select,
                noise_config,
                pq_kex: config.pq_kex,
            },
            outputs: VecDeque::new(),
            writes: WriteQueue::default(),
        })
    }

    /// Begins the upgrade, queueing the first multistream proposal.
    pub fn start(&mut self) -> Result<(), SessionError> {
        let phase = self.take_phase()?;
        let phase = match phase {
            Phase::SelectNoise {
                mut select,
                noise_config,
                pq_kex,
            } => {
                select.start();
                self.drain_raw_select(&mut select)?;
                Phase::SelectNoise {
                    select,
                    noise_config,
                    pq_kex,
                }
            }
            other => other,
        };
        self.phase = phase;
        Ok(())
    }

    /// Feeds bytes read from the underlying stream.
    ///
    /// Input longer than [`MAX_INPUT_BATCH`] is fed in batches of at most
    /// that, so a large read cannot grow the decoders' buffers.
    pub fn handle_input(&mut self, data: Vec<u8>) -> Result<(), SessionError> {
        if data.len() <= MAX_INPUT_BATCH {
            return self.feed_batch(data);
        }
        data.chunks(MAX_INPUT_BATCH)
            .try_for_each(|batch| self.feed_batch(batch.to_vec()))
    }

    fn feed_batch(&mut self, data: Vec<u8>) -> Result<(), SessionError> {
        if data.is_empty() {
            return Ok(());
        }
        let phase = self.take_phase()?;
        let phase = self.feed_phase(phase, data)?;
        self.phase = phase;
        Ok(())
    }

    /// Takes the next output, if any.
    pub fn poll_output(&mut self) -> Option<SessionOutput> {
        self.outputs.pop_front()
    }

    /// Takes the next bytes to write to the underlying stream, if any.
    ///
    /// Call this only while the downstream (socket buffer or circuit bridge)
    /// has room: once the session is up, each call pulls and encrypts the
    /// next Yamux frame, and stream bytes count against Yamux's send caps
    /// until they are pulled here. That is what keeps ciphertext bounded
    /// (ADR 0012). Pulling may queue [`SessionOutput::StreamOpened`] when a
    /// SYN is framed, or [`SessionOutput::StreamWritable`] as send caps free.
    ///
    /// An error is fatal: the session cannot continue.
    pub fn poll_write(&mut self) -> Result<Option<Vec<u8>>, SessionError> {
        if let Some(bytes) = self.writes.pop() {
            return Ok(Some(bytes));
        }
        let Phase::Ready { noise, yamux, .. } = &mut self.phase else {
            return Ok(None);
        };
        let Some(frame) = yamux.poll_frame_with_room(SEAL_ROOM) else {
            return Ok(None);
        };
        let encrypted = seal_into(noise, frame, &mut self.writes);
        push_yamux_events(yamux, &mut self.outputs);
        if let Err(error) = encrypted {
            self.phase = Phase::Failed {
                unsettled: unsettled_of(yamux),
            };
            return Err(error);
        }
        Ok(self.writes.pop())
    }

    /// Whether [`poll_write`](Self::poll_write) has bytes to hand out now.
    pub fn has_pending_write(&self) -> bool {
        !self.writes.is_empty()
            || matches!(&self.phase, Phase::Ready { yamux, .. } if yamux.has_frames())
    }

    /// Whether the session still holds output: what
    /// [`has_pending_write`](Self::has_pending_write) reports, or stream
    /// bytes Yamux holds back behind the peer's window.
    pub fn has_unsent_writes(&self) -> bool {
        !self.writes.is_empty()
            || matches!(&self.phase, Phase::Ready { yamux, .. } if yamux.has_unsent())
    }

    /// Every substream holding delivered bytes not yet acknowledged, open or
    /// closed, with how many.
    ///
    /// A host tearing the connection down takes these over, so the bytes stay
    /// counted until they are acknowledged or abandoned (ADR 0012). They
    /// survive whatever ended the session: a GoAway, a Yamux protocol
    /// failure, or a fatal Noise or output error.
    pub fn unsettled_streams(&self) -> Vec<(StreamId, usize)> {
        match &self.phase {
            Phase::Ready { yamux, .. } => unsettled_of(yamux),
            Phase::Failed { unsettled } => unsettled.clone(),
            _ => Vec::new(),
        }
    }

    /// Returns whether the upgrade has completed.
    pub fn is_established(&self) -> bool {
        matches!(self.phase, Phase::Ready { .. })
    }

    /// Advances Yamux keepalive using the host's time sample.
    ///
    /// A no-op until the upgrade has finished: there is no Yamux session to
    /// ping during negotiation. After that, a session that has heard nothing
    /// from its peer for a while (no frame, no
    /// [`note_peer_acked`](Self::note_peer_acked)) queues a ping for [`poll_write`](Self::poll_write),
    /// and one whose ping is not pulled or not answered in time fails with
    /// [`YamuxError::KeepaliveTimeout`] (see [`YamuxSession::poll`]): the
    /// peer went silent. Its substreams end with the session, without a
    /// [`SessionOutput::StreamClosed`] each: the error is their cause.
    ///
    /// Call this whenever the deadline comes, even while the downstream is
    /// full: a backed-up write path is what the hand-off bound measures.
    pub fn poll(&mut self, now: Now) -> Result<(), SessionError> {
        match self.with_yamux(|yamux| yamux.poll(now)) {
            Ok(()) | Err(SessionError::NotEstablished) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Tells Yamux keepalive the peer acknowledged bytes this session wrote;
    /// see [`YamuxSession::note_peer_acked`] for what counts as evidence.
    /// A no-op until the upgrade has finished.
    pub fn note_peer_acked(&mut self) {
        if let Phase::Ready { yamux, .. } = &mut self.phase {
            yamux.note_peer_acked();
        }
    }

    /// When this session next wants a [`poll`](Self::poll) for keepalive.
    ///
    /// `None` until Yamux is up, and once the session has failed or gone away.
    pub fn next_deadline(&self) -> Option<Deadline> {
        match &self.phase {
            Phase::Ready { yamux, .. } => yamux.next_deadline(),
            _ => None,
        }
    }

    /// Returns the authenticated peer, once Noise has verified it.
    pub fn peer(&self) -> Option<&PeerId> {
        match &self.phase {
            Phase::SelectYamux { peer, .. } | Phase::Ready { peer, .. } => Some(peer),
            _ => None,
        }
    }

    /// Opens an outbound substream.
    pub fn open_stream(&mut self) -> Result<StreamId, SessionError> {
        let stream = self.with_yamux(|yamux| yamux.open_stream())?;
        Ok(StreamId::new(u64::from(stream)))
    }

    /// Writes to a substream.
    ///
    /// Accepts as much as the substream's send caps allow; the rest comes
    /// back as [`YamuxError::Full`] with the exact unsent suffix, and a
    /// [`SessionOutput::StreamWritable`] follows once it can queue again.
    pub fn send(&mut self, stream: StreamId, data: Bytes) -> Result<(), SessionError> {
        let yamux_stream = yamux_stream(stream)?;
        self.with_yamux_stream(stream, move |yamux| yamux.send(yamux_stream, data))
    }

    /// Half-closes the local write side of a substream. A
    /// [`SessionOutput::StreamWritable`] not yet polled for it is dropped.
    pub fn close_stream_write(&mut self, stream: StreamId) -> Result<(), SessionError> {
        let yamux_stream = yamux_stream(stream)?;
        self.drop_writable(stream);
        self.with_yamux_stream(stream, move |yamux| yamux.close_write(yamux_stream))
    }

    /// Abruptly closes a substream in both directions.
    pub fn reset_stream(&mut self, stream: StreamId) -> Result<(), SessionError> {
        let yamux_stream = yamux_stream(stream)?;
        self.drop_writable(stream);
        self.with_yamux_stream(stream, move |yamux| yamux.reset(yamux_stream))
    }

    /// Acknowledges `bytes` of a substream's delivered data as consumed,
    /// returning Yamux credit to the peer as it accumulates (ADR 0012).
    ///
    /// Acknowledging a settled or unknown substream, or a session that is
    /// not established, does nothing. More than the substream's
    /// unacknowledged bytes is [`YamuxError::AckExceedsDelivered`].
    pub fn ack_stream(&mut self, stream: StreamId, bytes: usize) -> Result<(), SessionError> {
        let Ok(yamux_stream) = yamux_stream(stream) else {
            return Ok(());
        };
        match self.with_yamux(move |yamux| yamux.ack(yamux_stream, bytes)) {
            Err(SessionError::NotEstablished) => Ok(()),
            result => result,
        }
    }

    /// Marks a substream as a control stream, which may queue into Yamux's
    /// [`control_stream_reserve`](crate::yamux::YamuxConfig::control_stream_reserve),
    /// or back as an application stream. Unknown substreams, and a session
    /// that is not established, are ignored; an error means flushing what the
    /// mark woke failed the session.
    pub fn set_control_stream(
        &mut self,
        stream: StreamId,
        control: bool,
    ) -> Result<(), SessionError> {
        let Ok(yamux_stream) = yamux_stream(stream) else {
            return Ok(());
        };
        match self.with_yamux(move |yamux| {
            yamux.set_control(yamux_stream, control);
            Ok(())
        }) {
            Err(SessionError::NotEstablished) => Ok(()),
            result => result,
        }
    }

    /// Writable never follows the end of a write side.
    fn drop_writable(&mut self, stream: StreamId) {
        self.outputs
            .retain(|output| *output != SessionOutput::StreamWritable { stream });
    }

    /// Ends the session cleanly, queueing a Yamux `GoAway` with `code`.
    ///
    /// Every open substream closes, so expect a
    /// [`SessionOutput::StreamClosed`] for each, and the frame from
    /// [`poll_write`](Self::poll_write). Writing it is the caller's job, as is
    /// closing the underlying stream afterwards; the session neither owns it
    /// nor knows when the bytes land.
    ///
    /// [`SessionError::NotEstablished`] means there is no Yamux session to
    /// shut down, so the caller should simply drop the underlying stream.
    pub fn go_away(&mut self, code: u32) -> Result<(), SessionError> {
        self.with_yamux(|yamux| {
            yamux.go_away(code);
            Ok(())
        })
    }

    /// Runs `operation` against the established Yamux session and drains
    /// the events it produced. Frames it queued wait for
    /// [`poll_write`](Self::poll_write).
    fn with_yamux<R>(
        &mut self,
        operation: impl FnOnce(&mut YamuxSession) -> Result<R, YamuxError>,
    ) -> Result<R, SessionError> {
        let (mut noise, mut yamux, peer) = match core::mem::replace(&mut self.phase, Phase::FAILED)
        {
            Phase::Ready { noise, yamux, peer } => (noise, yamux, peer),
            other => {
                self.phase = other;
                return Err(SessionError::NotEstablished);
            }
        };

        let result = operation(&mut yamux);
        if let Err(error @ YamuxError::ControlReserveExhausted { .. }) = result {
            let drained = self.drain_yamux(&mut noise, &mut yamux, true);
            self.phase = Phase::Failed {
                unsettled: unsettled_of(&yamux),
            };
            drained?;
            return Err(SessionError::protocol(format!(
                "Yamux protocol failed: {error}"
            )));
        }
        if let Err(error) = self.drain_yamux(&mut noise, &mut yamux, false) {
            self.phase = Phase::Failed {
                unsettled: unsettled_of(&yamux),
            };
            return Err(error);
        }
        self.phase = Phase::Ready { noise, yamux, peer };
        result.map_err(SessionError::Yamux)
    }

    fn with_yamux_stream<R>(
        &mut self,
        stream: StreamId,
        operation: impl FnOnce(&mut YamuxSession) -> Result<R, YamuxError>,
    ) -> Result<R, SessionError> {
        self.with_yamux(operation).map_err(|error| match error {
            SessionError::Yamux(YamuxError::UnknownStream(_)) => {
                SessionError::UnknownStream { stream }
            }
            other => other,
        })
    }

    fn take_phase(&mut self) -> Result<Phase, SessionError> {
        match core::mem::replace(&mut self.phase, Phase::FAILED) {
            phase @ Phase::Failed { .. } => {
                self.phase = phase;
                Err(SessionError::protocol("session already failed"))
            }
            phase => Ok(phase),
        }
    }

    fn feed_phase(&mut self, phase: Phase, data: Vec<u8>) -> Result<Phase, SessionError> {
        match phase {
            Phase::SelectNoise {
                mut select,
                mut noise_config,
                pq_kex,
            } => {
                select.on_data(&data);
                let mut negotiated = None;
                while let Some(output) = select.poll_output() {
                    match output {
                        MultistreamOutput::OutboundData(bytes) => self.write(bytes)?,
                        MultistreamOutput::Negotiated { protocol } => {
                            negotiated = Some(noise_variant(&protocol, pq_kex)?);
                        }
                        MultistreamOutput::NotAvailable if self.role == SessionRole::Responder => {}
                        MultistreamOutput::NotAvailable => {
                            return Err(SessionError::protocol("remote did not negotiate Noise"));
                        }
                        MultistreamOutput::ProtocolError { reason } => {
                            return Err(SessionError::protocol(format!(
                                "Noise multistream protocol error: {reason}"
                            )));
                        }
                    }
                }
                let Some(variant) = negotiated else {
                    return Ok(Phase::SelectNoise {
                        select,
                        noise_config,
                        pq_kex,
                    });
                };
                let remaining = select.take_remaining_buffer();
                noise_config.variant = variant;
                let mut noise = NoiseSession::new(noise_config).map_err(|error| {
                    SessionError::protocol(format!("Noise start failed: {error}"))
                })?;
                noise.start().map_err(|error| {
                    SessionError::protocol(format!("Noise start failed: {error}"))
                })?;
                let (peer, decrypted) = self.drain_noise(&mut noise)?;
                if peer.is_some() || !decrypted.is_empty() {
                    return Err(SessionError::protocol(
                        "Noise produced transport data before input",
                    ));
                }
                if remaining.is_empty() {
                    Ok(Phase::Noise { noise })
                } else {
                    self.feed_phase(Phase::Noise { noise }, remaining)
                }
            }
            Phase::Noise { mut noise } => {
                noise.on_data(data).map_err(|error| {
                    SessionError::protocol(format!("Noise handshake failed: {error}"))
                })?;
                let (peer, decrypted) = self.drain_noise(&mut noise)?;
                let Some(peer) = peer else {
                    if !decrypted.is_empty() {
                        return Err(SessionError::protocol(
                            "Noise decrypted data before authentication",
                        ));
                    }
                    return Ok(Phase::Noise { noise });
                };
                let mut select = match self.role {
                    SessionRole::Initiator => MultistreamSelect::dialer(YAMUX_PROTOCOL_ID),
                    SessionRole::Responder => {
                        MultistreamSelect::listener([YAMUX_PROTOCOL_ID.to_string()])
                    }
                };
                select.start();
                self.drain_encrypted_select(&mut noise, &mut select)?;
                let mut phase = Phase::SelectYamux {
                    noise,
                    select,
                    peer,
                };
                for plaintext in decrypted {
                    phase = self.feed_decrypted_transport(phase, plaintext)?;
                }
                Ok(phase)
            }
            Phase::SelectYamux {
                mut noise,
                select,
                peer,
            } => {
                noise.on_data(data).map_err(|error| {
                    SessionError::protocol(format!("Noise transport failed: {error}"))
                })?;
                let (unexpected_peer, decrypted) = self.drain_noise(&mut noise)?;
                if unexpected_peer.is_some() {
                    return Err(SessionError::protocol("Noise authenticated twice"));
                }
                let mut phase = Phase::SelectYamux {
                    noise,
                    select,
                    peer,
                };
                for plaintext in decrypted {
                    phase = self.feed_decrypted_transport(phase, plaintext)?;
                }
                Ok(phase)
            }
            Phase::Ready {
                mut noise,
                mut yamux,
                peer,
            } => {
                let fed = self.feed_ready(&mut noise, &mut yamux, data);
                self.keep_ready(fed, noise, yamux, peer)
            }
            failed @ Phase::Failed { .. } => Ok(failed),
        }
    }

    /// Routes plaintext Noise transport messages across the exact Yamux phase
    /// boundary. One read may decrypt both the selection reply and
    /// immediately-pipelined Yamux frames, so later plaintexts must use the
    /// `Ready` state produced by an earlier one in the same batch.
    fn feed_decrypted_transport(
        &mut self,
        phase: Phase,
        plaintext: Vec<u8>,
    ) -> Result<Phase, SessionError> {
        match phase {
            phase @ Phase::SelectYamux { .. } => self.feed_decrypted_yamux_select(phase, plaintext),
            Phase::Ready {
                mut noise,
                mut yamux,
                peer,
            } => {
                let fed = self.feed_yamux(&mut noise, &mut yamux, plaintext);
                self.keep_ready(fed, noise, yamux, peer)
            }
            _ => Err(SessionError::protocol(
                "decrypted transport data arrived before Yamux selection",
            )),
        }
    }

    /// Decrypts `data` and feeds the plaintext to the established Yamux.
    fn feed_ready(
        &mut self,
        noise: &mut NoiseSession,
        yamux: &mut YamuxSession,
        data: Vec<u8>,
    ) -> Result<(), SessionError> {
        noise
            .on_data(data)
            .map_err(|error| SessionError::protocol(format!("Noise transport failed: {error}")))?;
        let (unexpected_peer, decrypted) = self.drain_noise(noise)?;
        if unexpected_peer.is_some() {
            return Err(SessionError::protocol("Noise authenticated twice"));
        }
        for plaintext in decrypted {
            self.feed_yamux(noise, yamux, plaintext)?;
        }
        Ok(())
    }

    /// Feeds one plaintext to the established Yamux and publishes its events.
    fn feed_yamux(
        &mut self,
        noise: &mut NoiseSession,
        yamux: &mut YamuxSession,
        plaintext: Vec<u8>,
    ) -> Result<(), SessionError> {
        let result = yamux.handle_data(plaintext);
        self.drain_yamux(noise, yamux, result.is_err())?;
        result.map_err(|error| SessionError::protocol(format!("Yamux protocol failed: {error}")))
    }

    /// The `Ready` phase again after feeding it, or the error that ended it,
    /// keeping its unsettled counts for the host.
    fn keep_ready(
        &mut self,
        fed: Result<(), SessionError>,
        noise: NoiseSession,
        yamux: Box<YamuxSession>,
        peer: PeerId,
    ) -> Result<Phase, SessionError> {
        match fed {
            Ok(()) => Ok(Phase::Ready { noise, yamux, peer }),
            Err(error) => {
                self.phase = Phase::Failed {
                    unsettled: unsettled_of(&yamux),
                };
                Err(error)
            }
        }
    }

    fn feed_decrypted_yamux_select(
        &mut self,
        phase: Phase,
        plaintext: Vec<u8>,
    ) -> Result<Phase, SessionError> {
        let Phase::SelectYamux {
            mut noise,
            mut select,
            peer,
        } = phase
        else {
            return Err(SessionError::protocol(
                "Yamux selection completed before pipelined data",
            ));
        };
        select.on_data(&plaintext);
        let mut negotiated = false;
        while let Some(output) = select.poll_output() {
            match output {
                MultistreamOutput::OutboundData(bytes) => {
                    self.encrypt(&mut noise, bytes)?;
                }
                MultistreamOutput::Negotiated { protocol } if protocol == YAMUX_PROTOCOL_ID => {
                    negotiated = true;
                }
                MultistreamOutput::NotAvailable if self.role == SessionRole::Responder => {}
                MultistreamOutput::Negotiated { .. } | MultistreamOutput::NotAvailable => {
                    return Err(SessionError::protocol("remote did not negotiate Yamux"));
                }
                MultistreamOutput::ProtocolError { reason } => {
                    return Err(SessionError::protocol(format!(
                        "Yamux multistream protocol error: {reason}"
                    )));
                }
            }
        }
        if !negotiated {
            return Ok(Phase::SelectYamux {
                noise,
                select,
                peer,
            });
        }
        let remaining = select.take_remaining_buffer();
        let mut yamux = YamuxSession::with_config(
            match self.role {
                SessionRole::Initiator => YamuxRole::Client,
                SessionRole::Responder => YamuxRole::Server,
            },
            self.yamux_config.clone(),
        )
        .map_err(|error| SessionError::protocol(format!("invalid Yamux configuration: {error}")))?;
        let handshake_hash = noise
            .handshake_hash()
            .ok_or_else(|| SessionError::protocol("Noise handshake hash is unavailable"))?;

        let established_at = self.outputs.len();
        if !remaining.is_empty() {
            let handled = yamux.handle_data(remaining);
            let drained = self.drain_yamux(&mut noise, &mut yamux, handled.is_err());
            let outcome = drained.and_then(|()| {
                handled.map_err(|error| {
                    SessionError::protocol(format!("Yamux protocol failed: {error}"))
                })
            });
            if let Err(error) = outcome {
                self.outputs.truncate(established_at);
                return Err(error);
            }
        }
        self.outputs.insert(
            established_at,
            SessionOutput::Established {
                peer,
                handshake_hash,
            },
        );
        Ok(Phase::Ready {
            noise,
            yamux: Box::new(yamux),
            peer,
        })
    }

    fn drain_raw_select(&mut self, select: &mut MultistreamSelect) -> Result<(), SessionError> {
        while let Some(output) = select.poll_output() {
            if let MultistreamOutput::OutboundData(bytes) = output {
                self.write(bytes)?;
            }
        }
        Ok(())
    }

    fn drain_encrypted_select(
        &mut self,
        noise: &mut NoiseSession,
        select: &mut MultistreamSelect,
    ) -> Result<(), SessionError> {
        while let Some(output) = select.poll_output() {
            if let MultistreamOutput::OutboundData(bytes) = output {
                self.encrypt(noise, bytes)?;
            }
        }
        Ok(())
    }

    fn drain_noise(
        &mut self,
        noise: &mut NoiseSession,
    ) -> Result<(Option<PeerId>, Vec<Vec<u8>>), SessionError> {
        let mut peer = None;
        let mut decrypted = Vec::new();
        while let Some(output) = noise.poll_output() {
            match output {
                NoiseOutput::Outbound(bytes) => self.write(bytes)?,
                NoiseOutput::HandshakeComplete {
                    peer: authenticated,
                    ..
                } => peer = Some(authenticated),
                NoiseOutput::Decrypted(bytes) => decrypted.push(bytes),
            }
        }
        Ok((peer, decrypted))
    }

    /// Publishes Yamux's queued events, then reports a remote `GoAway`.
    ///
    /// A `GoAway` is followed by the terminal events for the substreams it
    /// closed, so failing on sight would swallow them: the phase stays taken
    /// after the error, and nothing would ever drain the rest. The error is
    /// held back until the queue is empty instead, which both keeps the
    /// lifecycle notifications and still kills the session.
    ///
    /// Frames normally wait for [`poll_write`](Self::poll_write). When Yamux
    /// just failed (`failed`), the session is about to be dropped, so its
    /// final frames -- the protocol `GoAway` -- are encrypted now or they
    /// would never reach the wire.
    fn drain_yamux(
        &mut self,
        noise: &mut NoiseSession,
        yamux: &mut YamuxSession,
        failed: bool,
    ) -> Result<(), SessionError> {
        if failed {
            while let Some(frame) = yamux.poll_frame_with_room(SEAL_ROOM) {
                seal_into(noise, frame, &mut self.writes)?;
            }
        }
        let go_away = push_yamux_events(yamux, &mut self.outputs);
        if yamux.has_failed() {
            self.outputs
                .retain(|output| !matches!(output, SessionOutput::StreamWritable { .. }));
        }
        match go_away {
            Some(code) => Err(SessionError::GoAway { code }),
            None => Ok(()),
        }
    }

    /// Encrypts and queues one negotiation message (before Yamux is up).
    fn encrypt(
        &mut self,
        noise: &mut NoiseSession,
        plaintext: Vec<u8>,
    ) -> Result<(), SessionError> {
        encrypt_into(noise, plaintext, &mut self.writes)?;
        self.check_handshake_backlog()
    }

    /// Queues one plaintext negotiation or handshake message.
    fn write(&mut self, bytes: Vec<u8>) -> Result<(), SessionError> {
        self.writes.push(bytes);
        self.check_handshake_backlog()
    }

    fn check_handshake_backlog(&self) -> Result<(), SessionError> {
        if self.writes.bytes > MAX_HANDSHAKE_BACKLOG {
            return Err(SessionError::protocol(
                "peer is not reading upgrade replies; handshake backlog exceeded",
            ));
        }
        Ok(())
    }
}

/// Encrypts one plaintext into Noise transport messages appended to
/// `writes`.
fn encrypt_into(
    noise: &mut NoiseSession,
    plaintext: Vec<u8>,
    writes: &mut WriteQueue,
) -> Result<(), SessionError> {
    let encrypted = noise.encrypt(&plaintext);
    queue_encrypted(noise, encrypted, writes)
}

/// The room Noise needs to seal a Yamux frame in its own buffer: the length
/// prefix before it and the tag after it.
const SEAL_ROOM: FrameRoom = FrameRoom {
    head: FRAME_PREFIX_LEN,
    tail: TAG_LEN,
};

/// [`encrypt_into`] for a Yamux frame polled with [`SEAL_ROOM`]. A frame that
/// fits one Noise message is sealed in place and its buffer goes to the wire;
/// a larger one is split and copied.
fn seal_into(
    noise: &mut NoiseSession,
    frame: Vec<u8>,
    writes: &mut WriteQueue,
) -> Result<(), SessionError> {
    let encrypted = noise.encrypt_in_place(frame);
    queue_encrypted(noise, encrypted, writes)
}

/// Moves what an encryption queued from Noise into `writes`.
fn queue_encrypted(
    noise: &mut NoiseSession,
    encrypted: Result<(), NoiseError>,
    writes: &mut WriteQueue,
) -> Result<(), SessionError> {
    encrypted
        .map_err(|error| SessionError::protocol(format!("Noise encryption failed: {error}")))?;
    while let Some(output) = noise.poll_output() {
        match output {
            NoiseOutput::Outbound(bytes) => writes.push(bytes),
            NoiseOutput::HandshakeComplete { .. } | NoiseOutput::Decrypted(_) => {
                return Err(SessionError::protocol(
                    "unexpected Noise output while encrypting",
                ));
            }
        }
    }
    Ok(())
}

/// The largest Noise transport message on the wire: a full frame and its
/// two-byte length prefix.
pub const NOISE_WIRE_FRAME: usize = crate::noise::MAX_FRAME_LEN + 2;

/// The Noise protocols a session under `pq_kex` offers (as a dialer, in
/// order) or accepts (as a listener).
fn noise_protocols(pq_kex: PqKexPolicy) -> Vec<&'static str> {
    #[cfg(feature = "pq")]
    match pq_kex {
        PqKexPolicy::Prefer => return alloc::vec![NOISE_PQ_PROTOCOL_ID, NOISE_PROTOCOL_ID],
        PqKexPolicy::Require => return alloc::vec![NOISE_PQ_PROTOCOL_ID],
        PqKexPolicy::Classical => {}
    }
    #[cfg(not(feature = "pq"))]
    let _ = pq_kex;
    alloc::vec![NOISE_PROTOCOL_ID]
}

/// The handshake for a negotiated Noise protocol, refusing one `pq_kex`
/// does not allow (which only a misbehaving remote could select).
fn noise_variant(protocol: &str, pq_kex: PqKexPolicy) -> Result<NoiseVariant, SessionError> {
    if !noise_protocols(pq_kex).contains(&protocol) {
        return Err(SessionError::protocol(format!(
            "remote selected `{protocol}`, which this session does not offer"
        )));
    }
    #[cfg(feature = "pq")]
    if protocol == NOISE_PQ_PROTOCOL_ID {
        return Ok(NoiseVariant::XxHfsMlKem768);
    }
    Ok(NoiseVariant::Xx)
}

/// Yamux's unsettled substreams, as session stream ids.
fn unsettled_of(yamux: &YamuxSession) -> Vec<(StreamId, usize)> {
    yamux
        .unsettled_streams()
        .map(|(stream, unacked)| (StreamId::new(u64::from(stream)), unacked))
        .collect()
}

/// Moves Yamux's queued events into `outputs`, returning the first remote
/// `GoAway` code seen.
fn push_yamux_events(
    yamux: &mut YamuxSession,
    outputs: &mut VecDeque<SessionOutput>,
) -> Option<u32> {
    let mut go_away = None;
    while let Some(output) = yamux.poll_event() {
        let stream = |id: u32| StreamId::new(u64::from(id));
        let output = match output {
            YamuxOutput::StreamOpened { stream: id } => {
                SessionOutput::StreamOpened { stream: stream(id) }
            }
            YamuxOutput::IncomingStream { stream: id } => {
                SessionOutput::IncomingStream { stream: stream(id) }
            }
            YamuxOutput::Data { stream: id, data } => SessionOutput::StreamData {
                stream: stream(id),
                data,
            },
            YamuxOutput::RemoteWriteClosed { stream: id } => {
                SessionOutput::StreamRemoteWriteClosed { stream: stream(id) }
            }
            YamuxOutput::StreamClosed { stream: id } => {
                let closed = stream(id);
                outputs
                    .retain(|output| *output != SessionOutput::StreamWritable { stream: closed });
                SessionOutput::StreamClosed { stream: closed }
            }
            YamuxOutput::Writable { stream: id } => {
                SessionOutput::StreamWritable { stream: stream(id) }
            }
            YamuxOutput::GoAwayReceived { code } => {
                go_away.get_or_insert(code);
                continue;
            }
            YamuxOutput::Outbound(_) => continue,
        };
        outputs.push_back(output);
    }
    go_away
}

/// Narrows a transport stream id to Yamux's 32-bit stream id.
///
/// Rejects anything that does not fit rather than truncating: a fabricated id
/// congruent to a live stream modulo 2^32 would otherwise alias onto it and
/// operate on somebody else's substream.
fn yamux_stream(stream: StreamId) -> Result<u32, SessionError> {
    #[expect(
        clippy::map_err_ignore,
        reason = "SessionError preserves the caller's stream id while intentionally hiding conversion details."
    )]
    u32::try_from(stream.as_u64()).map_err(|_| SessionError::UnknownStream { stream })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yamux::{FLAG_SYN, Frame};
    use minip2p_multistream_select::DEFAULT_MAX_REJECTED_PROPOSALS;

    #[test]
    fn session_errors_map_to_close_reasons() {
        assert_eq!(
            SessionError::GoAway { code: 2 }.close_reason(),
            ConnectionCloseReason::Remote { code: 2 }
        );
        assert_eq!(
            SessionError::Yamux(YamuxError::KeepaliveTimeout).close_reason(),
            ConnectionCloseReason::TimedOut
        );
        assert!(matches!(
            SessionError::protocol("bad frame").close_reason(),
            ConnectionCloseReason::Error(reason) if reason == "bad frame"
        ));
    }

    #[test]
    fn responder_allows_fallback_before_noise() {
        let mut responder = SecureMuxSession::new(SessionConfig {
            role: SessionRole::Responder,
            identity: Keypair::generate_ed25519(),
            static_secret: [1; 32],
            ephemeral_secret: [2; 32],
            kem_seed: Zeroizing::new([3; 64]),
            pq_kex: PqKexPolicy::Classical,
            pq_auth: PqAuthPolicy::Prefer,
            expected_peer: None,
            yamux: YamuxConfig::default(),
        })
        .expect("valid session config");
        responder.start().expect("start responder");
        while responder.poll_write().expect("write").is_some() {}

        let mut proposals = b"\x13/multistream/1.0.0\n\x0b/tls/1.0.0\n\x07/noise\n".to_vec();
        responder
            .handle_input(core::mem::take(&mut proposals))
            .expect("reject TLS and accept Noise on the same negotiation");

        assert!(matches!(responder.phase, Phase::Noise { .. }));
        let writes = core::iter::from_fn(|| responder.poll_write().expect("write"))
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(writes, b"\x03na\n\x07/noise\n");
    }

    fn started_responder() -> SecureMuxSession {
        let mut responder = SecureMuxSession::new(SessionConfig {
            role: SessionRole::Responder,
            identity: Keypair::generate_ed25519(),
            static_secret: [1; 32],
            ephemeral_secret: [2; 32],
            kem_seed: Zeroizing::new([3; 64]),
            pq_kex: PqKexPolicy::Classical,
            pq_auth: PqAuthPolicy::Prefer,
            expected_peer: None,
            yamux: YamuxConfig::default(),
        })
        .expect("valid session config");
        responder.start().expect("start responder");
        responder
    }

    #[test]
    fn a_peer_that_keeps_proposing_upgrades_we_refuse_is_cut_off() {
        let mut responder = started_responder();
        responder
            .handle_input(b"\x13/multistream/1.0.0\n".to_vec())
            .expect("header");

        for _ in 0..DEFAULT_MAX_REJECTED_PROPOSALS {
            responder
                .handle_input(b"\x0b/tls/1.0.0\n".to_vec())
                .expect("refused within the budget");
        }
        let failed = responder.handle_input(b"\x0b/tls/1.0.0\n".to_vec());
        assert!(
            matches!(failed, Err(SessionError::Protocol(ref reason)) if reason.contains("unsupported protocol proposals")),
            "the proposal past the budget fails the session: {failed:?}"
        );
    }

    #[test]
    fn the_handshake_backlog_is_bounded() {
        let mut responder = started_responder();
        let failed = responder.write(alloc::vec![0; MAX_HANDSHAKE_BACKLOG + 1]);
        assert!(
            matches!(failed, Err(SessionError::Protocol(ref reason)) if reason.contains("backlog")),
            "a write past the bound fails the session: {failed:?}"
        );
    }

    /// Runs two raw Noise sessions through their handshake, returning both in
    /// transport mode with their nonces in step.
    ///
    /// Driving Noise directly, rather than through two `SecureMuxSession`s,
    /// is what lets the test encrypt a message the peer never sent: a session
    /// auto-sends its Yamux confirmation, and dropping that ciphertext would
    /// desync the nonces.
    fn noise_pair(initiator_key: Keypair, responder_key: Keypair) -> (NoiseSession, NoiseSession) {
        let responder_peer = responder_key.peer_id();
        let mut initiator = NoiseSession::new(NoiseConfig {
            role: NoiseRole::Initiator,
            identity: initiator_key,
            static_secret: [1; 32],
            ephemeral_secret: [2; 32],
            expected_peer: Some(responder_peer),
            variant: NoiseVariant::Xx,
            kem_seed: Zeroizing::new([0; 64]),
            pq_auth: PqAuthPolicy::Prefer,
            local_extensions: None,
        })
        .expect("valid initiator Noise config");
        let mut responder = NoiseSession::new(NoiseConfig {
            role: NoiseRole::Responder,
            identity: responder_key,
            static_secret: [3; 32],
            ephemeral_secret: [4; 32],
            expected_peer: None,
            variant: NoiseVariant::Xx,
            kem_seed: Zeroizing::new([0; 64]),
            pq_auth: PqAuthPolicy::Prefer,
            local_extensions: None,
        })
        .expect("valid responder Noise config");
        initiator.start().expect("start");
        responder.start().expect("start");

        fn shuttle(from: &mut NoiseSession, to: &mut NoiseSession) -> (bool, bool) {
            let mut batch = Vec::new();
            while let Some(output) = from.poll_output() {
                match output {
                    NoiseOutput::Outbound(bytes) => batch.extend_from_slice(&bytes),
                    NoiseOutput::HandshakeComplete { .. } => {}
                    NoiseOutput::Decrypted(_) => panic!("no data during handshake"),
                }
            }
            if batch.is_empty() {
                return (false, false);
            }
            to.on_data(batch).expect("handshake");
            (true, false)
        }

        fn completed(session: &mut NoiseSession) -> bool {
            session.is_handshake_complete()
        }

        for _ in 0..16 {
            let (moved_forward, _) = shuttle(&mut initiator, &mut responder);
            let (moved_back, _) = shuttle(&mut responder, &mut initiator);
            if !moved_forward && !moved_back {
                break;
            }
        }
        assert!(
            completed(&mut initiator) && completed(&mut responder),
            "handshake must complete"
        );

        (initiator, responder)
    }

    #[test]
    fn responder_allows_fallback_before_yamux() {
        let initiator_key = Keypair::generate_ed25519();
        let initiator_peer = initiator_key.peer_id();
        let (mut initiator_noise, responder_noise) =
            noise_pair(initiator_key, Keypair::generate_ed25519());
        let mut select = MultistreamSelect::listener([YAMUX_PROTOCOL_ID.to_string()]);
        select.start();
        while select.poll_output().is_some() {}

        let mut responder = SecureMuxSession {
            role: SessionRole::Responder,
            yamux_config: YamuxConfig::default(),
            phase: Phase::SelectYamux {
                noise: responder_noise,
                select,
                peer: initiator_peer,
            },
            outputs: VecDeque::new(),
            writes: WriteQueue::default(),
        };
        let proposals = b"\x13/multistream/1.0.0\n\x0d/mplex/6.7.0\n\x0d/yamux/1.0.0\n".to_vec();
        initiator_noise
            .encrypt(&proposals)
            .expect("encrypt proposals");
        let ciphertext = core::iter::from_fn(|| initiator_noise.poll_output())
            .filter_map(|output| match output {
                NoiseOutput::Outbound(bytes) => Some(bytes),
                NoiseOutput::HandshakeComplete { .. } | NoiseOutput::Decrypted(_) => None,
            })
            .flatten()
            .collect::<Vec<_>>();

        responder
            .handle_input(ciphertext)
            .expect("reject mplex and accept Yamux on the same negotiation");

        assert!(matches!(responder.phase, Phase::Ready { .. }));
        assert!(responder.poll_write().expect("write").is_some());
        assert!(matches!(
            responder.poll_output(),
            Some(SessionOutput::Established { .. })
        ));
    }

    /// Builds a dialer select that has sent its header and `/yamux/1.0.0`
    /// proposal and received the peer's header, plus the exact echo the peer
    /// replies with.
    ///
    /// The echo is the message that completes negotiation, so anything a peer
    /// packs after it in the same write is what
    /// `take_remaining_buffer` hands to Yamux.
    fn dialer_awaiting_echo() -> (MultistreamSelect, Vec<u8>) {
        const MULTISTREAM_HEADER: &[u8] = b"\x13/multistream/1.0.0\n";

        let mut select = MultistreamSelect::dialer(YAMUX_PROTOCOL_ID);
        select.start();
        let mut first_write = Vec::new();
        while let Some(output) = select.poll_output() {
            if let MultistreamOutput::OutboundData(bytes) = output {
                first_write.extend_from_slice(&bytes);
            }
        }

        let echo = first_write
            .strip_prefix(MULTISTREAM_HEADER)
            .expect("dialer writes its header first")
            .to_vec();
        assert!(!echo.is_empty(), "dialer must propose a protocol");

        select.on_data(MULTISTREAM_HEADER);
        assert!(select.poll_output().is_none());

        (select, echo)
    }

    /// A peer that writes its Yamux confirmation and its first frames in one
    /// socket write lands both in a single Noise plaintext, so the
    /// confirmation's `take_remaining_buffer` carries those frames. If they
    /// are fatal the upgrade never completed, and nothing the remainder
    /// produced may be left pollable -- neither `Established` nor the
    /// substream traffic that preceded the failure. Callers drain outputs even
    /// after an error, to flush bytes the session had already queued, so
    /// anything left behind is something they will act on.
    ///
    /// A `SecureMuxSession` emits the two as separate plaintexts, so this
    /// packs them by hand. That needs crate internals, which is why the test
    /// lives here rather than in `tests/`.
    /// Builds a dialer awaiting its Yamux confirmation, and hands it one Noise
    /// plaintext holding that confirmation followed by `trailing` frames.
    ///
    /// Packing them by hand is the point: a real peer usually sends them as
    /// separate Noise messages, and those are handled after the phase is
    /// already `Ready`, so they never race the announcement. Only a single
    /// packed plaintext reaches `take_remaining_buffer`.
    fn feed_packed_remainder(trailing: Vec<u8>) -> (SecureMuxSession, Result<(), SessionError>) {
        let dialer_key = Keypair::generate_ed25519();
        let listener_key = Keypair::generate_ed25519();
        let listener_peer = listener_key.peer_id();
        let (dialer_noise, mut listener_noise) = noise_pair(dialer_key, listener_key);
        let (select, echo) = dialer_awaiting_echo();

        let mut dialer = SecureMuxSession {
            role: SessionRole::Initiator,
            yamux_config: YamuxConfig::default(),
            phase: Phase::SelectYamux {
                noise: dialer_noise,
                select,
                peer: listener_peer,
            },
            outputs: VecDeque::new(),
            writes: WriteQueue::default(),
        };

        let mut packed = echo;
        packed.extend_from_slice(&trailing);
        listener_noise
            .encrypt(&packed)
            .expect("encrypt the packed plaintext");
        let mut ciphertext = Vec::new();
        while let Some(output) = listener_noise.poll_output() {
            if let NoiseOutput::Outbound(bytes) = output {
                ciphertext.extend_from_slice(&bytes);
            }
        }
        assert!(!ciphertext.is_empty(), "packed plaintext must encrypt");

        let result = dialer.handle_input(ciphertext);
        (dialer, result)
    }

    fn syn_with_data() -> Vec<u8> {
        Frame::data(2, FLAG_SYN, b"pipelined".to_vec())
            .expect("well-formed frame")
            .encode()
    }

    /// The sound twin of the test below: substream traffic packed alongside the
    /// confirmation must still queue behind `Established`, so a host applying
    /// connection policy sees the peer before it has to decide anything about a
    /// stream.
    #[test]
    fn a_sound_pipelined_remainder_queues_behind_establishment() {
        let (mut dialer, result) = feed_packed_remainder(syn_with_data());
        result.expect("a sound remainder must complete the upgrade");
        assert!(dialer.is_established());

        let outputs: Vec<SessionOutput> = core::iter::from_fn(|| dialer.poll_output()).collect();
        let established = outputs
            .iter()
            .position(|output| matches!(output, SessionOutput::Established { .. }))
            .expect("the upgrade completed");
        let first_stream = outputs
            .iter()
            .position(|output| {
                matches!(
                    output,
                    SessionOutput::IncomingStream { .. } | SessionOutput::StreamData { .. }
                )
            })
            .expect("the packed frames must surface, or this proves nothing");
        assert!(
            established < first_stream,
            "Established must precede the remainder's stream output: {outputs:?}"
        );
    }

    #[test]
    fn a_fatal_pipelined_remainder_publishes_nothing_at_all() {
        let mut trailing = syn_with_data();
        trailing.extend_from_slice(&Frame::go_away(1).encode());
        let (mut dialer, result) = feed_packed_remainder(trailing);

        assert!(
            matches!(result, Err(SessionError::GoAway { code: 1 })),
            "a fatal remainder must fail the upgrade: {result:?}"
        );
        assert!(!dialer.is_established());

        let outputs: Vec<SessionOutput> = core::iter::from_fn(|| dialer.poll_output()).collect();
        assert!(
            outputs.is_empty(),
            "a failed upgrade may leave only queued writes behind: {outputs:?}"
        );
    }

    #[test]
    fn a_reset_that_exhausts_the_control_reserve_fails_the_session() {
        let initiator_key = Keypair::generate_ed25519();
        let responder_key = Keypair::generate_ed25519();
        let peer = responder_key.peer_id();
        let (noise, _) = noise_pair(initiator_key, responder_key);
        let mut yamux = YamuxSession::with_config(
            YamuxRole::Client,
            YamuxConfig {
                max_pending_control: 1,
                ..YamuxConfig::default()
            },
        )
        .unwrap();
        for stream in [2, 4] {
            let syn = Frame::window_update(stream, FLAG_SYN, 0).unwrap();
            yamux.handle_data(syn.encode()).unwrap();
        }
        let mut session = SecureMuxSession {
            role: SessionRole::Initiator,
            yamux_config: YamuxConfig::default(),
            phase: Phase::Ready {
                noise,
                yamux: Box::new(yamux),
                peer,
            },
            outputs: VecDeque::new(),
            writes: WriteQueue::default(),
        };

        session
            .reset_stream(StreamId::new(2))
            .expect("fits the reserve");
        let written = session.writes.bytes;
        let failed = session.reset_stream(StreamId::new(4));
        assert!(
            matches!(failed, Err(SessionError::Protocol(ref reason)) if reason.contains("reserve")),
            "a non-reading peer's resets fail the session: {failed:?}"
        );
        assert!(!session.is_established());
        assert!(session.writes.bytes > written, "the GoAway is flushed");
    }

    #[test]
    fn a_stream_that_ends_drops_its_pending_writable() {
        let initiator_key = Keypair::generate_ed25519();
        let responder_key = Keypair::generate_ed25519();
        let peer = responder_key.peer_id();
        let (noise, _) = noise_pair(initiator_key, responder_key);
        let mut yamux = YamuxSession::new(YamuxRole::Client);
        let syn = Frame::window_update(2, FLAG_SYN, 0).unwrap();
        yamux.handle_data(syn.encode()).unwrap();
        let stream = StreamId::new(2);
        let mut session = SecureMuxSession {
            role: SessionRole::Initiator,
            yamux_config: YamuxConfig::default(),
            phase: Phase::Ready {
                noise,
                yamux: Box::new(yamux),
                peer,
            },
            outputs: VecDeque::from([SessionOutput::StreamWritable { stream }]),
            writes: WriteQueue::default(),
        };

        session.go_away(0).expect("go away");

        let outputs: Vec<_> = core::iter::from_fn(|| session.poll_output()).collect();
        assert!(
            outputs.contains(&SessionOutput::StreamClosed { stream }),
            "{outputs:?}"
        );
        assert!(
            !outputs.contains(&SessionOutput::StreamWritable { stream }),
            "no Writable for a stream that ended: {outputs:?}"
        );
    }

    #[test]
    fn a_keepalive_timeout_drops_pending_writables() {
        let initiator_key = Keypair::generate_ed25519();
        let responder_key = Keypair::generate_ed25519();
        let peer = responder_key.peer_id();
        let (noise, _) = noise_pair(initiator_key, responder_key);
        let mut yamux = YamuxSession::new(YamuxRole::Client);
        let syn = Frame::window_update(2, FLAG_SYN, 0).unwrap();
        yamux.handle_data(syn.encode()).unwrap();
        let stream = StreamId::new(2);
        let mut session = SecureMuxSession {
            role: SessionRole::Initiator,
            yamux_config: YamuxConfig::default(),
            phase: Phase::Ready {
                noise,
                yamux: Box::new(yamux),
                peer,
            },
            outputs: VecDeque::from([SessionOutput::StreamWritable { stream }]),
            writes: WriteQueue::default(),
        };

        session
            .poll(Now::from_millis(0))
            .expect("quiet clock starts");
        session
            .poll(Now::from_millis(KEEPALIVE_INTERVAL_MS))
            .expect("ping queued");
        let failed = session.poll(Now::from_millis(
            KEEPALIVE_INTERVAL_MS + KEEPALIVE_HANDOFF_TIMEOUT_MS,
        ));
        assert!(
            matches!(
                failed,
                Err(SessionError::Yamux(YamuxError::KeepaliveTimeout))
            ),
            "{failed:?}"
        );

        let outputs: Vec<_> = core::iter::from_fn(|| session.poll_output()).collect();
        assert!(
            !outputs.contains(&SessionOutput::StreamWritable { stream }),
            "no Writable for a stream the failure ended: {outputs:?}"
        );
    }

    #[test]
    fn unknown_yamux_streams_preserve_the_transport_error_contract() {
        let initiator_key = Keypair::generate_ed25519();
        let responder_key = Keypair::generate_ed25519();
        let peer = responder_key.peer_id();
        let (noise, _) = noise_pair(initiator_key, responder_key);
        let mut session = SecureMuxSession {
            role: SessionRole::Initiator,
            yamux_config: YamuxConfig::default(),
            phase: Phase::Ready {
                noise,
                yamux: Box::new(YamuxSession::new(YamuxRole::Client)),
                peer,
            },
            outputs: VecDeque::new(),
            writes: WriteQueue::default(),
        };
        let stream = StreamId::new(77);

        for result in [
            session.send(stream, Bytes::from_static(b"data")),
            session.close_stream_write(stream),
            session.reset_stream(stream),
        ] {
            assert!(
                matches!(result, Err(SessionError::UnknownStream { stream: id }) if id == stream),
                "unknown stream must remain distinguishable: {result:?}"
            );
        }
    }
}
