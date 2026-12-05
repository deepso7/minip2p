//! Sans-I/O secure, multiplexed session over an ordered byte stream.
//!
//! Drives the libp2p upgrade stack that every stream-oriented transport needs:
//!
//! ```text
//! ordered byte stream
//!   -> multistream-select  (/minip2p/noise-mlkem768-hfs/1.0.0 or /noise)
//!   -> Noise XXhfs or XX   (authenticates the remote peer)
//!   -> multistream-select  (/yamux/1.0.0, encrypted)
//!   -> Yamux               (libp2p substreams)
//! ```
//!
//! The session owns no socket, no clock, and no executor. Callers feed it
//! bytes read from the underlying stream with [`SecureMuxSession::handle_input`]
//! drain [`SessionOutput`] events with [`SecureMuxSession::poll_output`],
//! and pull bytes for that stream with [`SecureMuxSession::poll_write`] while
//! it has room -- frames are encrypted only when pulled, so a full downstream
//! is backpressure rather than growing buffers. After the upgrade,
//! [`SecureMuxSession::poll`] / [`SecureMuxSession::next_deadline`] drive
//! Yamux keepalive from the host's time sample; a peer that stops answering
//! fails the session with [`YamuxError::KeepaliveTimeout`]. `no_std + alloc`.
//!
//! The Noise XX and Yamux state machines it drives are public as the
//! [`noise`] and [`yamux`] modules.
//!
//! Which Noise handshake runs follows [`SessionConfig::pq_kex`]: with the
//! `pq` feature the hybrid post-quantum `XXhfs` (see [`noise`]) is offered
//! first and `/noise` as the fallback, by default. [`SecureMuxSession::new`]
//! refuses a policy it cannot enforce before anything is written.
//!
//! Relay circuits and TCP connections differ only in what the byte stream is,
//! so both drive this same component rather than duplicating the state
//! machine.
//!
//! # Policy stays with the caller
//!
//! The session reports [`SessionOutput::Established`] once Yamux is up and the
//! remote identity is verified. It does not decide whether the connection
//! should be kept: a host that races a direct dial against a relayed one, or
//! that de-duplicates connections per peer, applies that policy when it drains
//! `Established` and tears the session down if it loses.
#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]

extern crate alloc;

pub mod noise;
mod session;
pub mod yamux;

pub use minip2p_core::{PqAuthPolicy, PqKexPolicy};
pub use session::{
    KEEPALIVE_ACK_TIMEOUT_MS, KEEPALIVE_HANDOFF_TIMEOUT_MS, KEEPALIVE_INTERVAL_MS, MAX_INPUT_BATCH,
    NOISE_WIRE_FRAME, SecureMuxSession, SessionConfig, SessionConfigError, SessionError,
    SessionOutput, SessionRole, YamuxConfig, YamuxError,
};
pub use zeroize::Zeroizing;
