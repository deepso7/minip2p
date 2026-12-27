//! Driver errors as numbers: which one it was, without the ids, text or bytes
//! it holds. 0 is one that has no number yet.

use minip2p::{DriverError, SwarmError, TransportError};
use minip2p_core::platform::IoErrorKind;

use crate::wire::Encoder;

/// `family: u8, code: u8, io: u8`, all 0 for no driver error. `code` is the
/// [`SwarmError`] of family 1 or the [`TransportError`] of family 2, and `io`
/// the [`IoErrorKind`] of the latter's `Io` and `ListenFailed`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DriverCode([u8; 3]);

impl DriverCode {
    pub(crate) fn put(self, out: &mut Encoder) {
        out.raw(&self.0);
    }
}

impl From<&DriverError> for DriverCode {
    fn from(error: &DriverError) -> Self {
        Self(match error {
            DriverError::Swarm(error) => [1, swarm_code(error), 0],
            DriverError::Transport(error) => {
                let [code, io] = transport_code(error);
                [2, code, io]
            }
            DriverError::Full { .. } => [3, 0, 0],
            DriverError::Invariant { .. } => [4, 0, 0],
            DriverError::Entropy => [5, 0, 0],
            _ => [u8::MAX, 0, 0],
        })
    }
}

fn swarm_code(error: &SwarmError) -> u8 {
    match error {
        SwarmError::NotConnected { .. } => 1,
        SwarmError::ProtocolNotRegistered { .. } => 2,
        SwarmError::ReservedProtocol { .. } => 3,
        SwarmError::ZeroTimeout { .. } => 4,
        SwarmError::RemoteDoesNotSupport { .. } => 5,
        SwarmError::StreamNotFound { .. } => 6,
        SwarmError::StreamNotReady { .. } => 7,
        SwarmError::PingError { .. } => 8,
        SwarmError::WriteClosed { .. } => 9,
        SwarmError::Full { .. } => 10,
        _ => 0,
    }
}

/// `code: u8, io: u8`, as in [`DriverCode`].
pub(crate) fn transport_code(error: &TransportError) -> [u8; 2] {
    let code = match error {
        TransportError::InvalidAddress { .. } => 1,
        TransportError::NotListening => 2,
        TransportError::LocalPeerAddr { .. } => 3,
        TransportError::Entropy(_) => 4,
        TransportError::Io { .. } => 5,
        TransportError::ResourceExhausted { .. } => 6,
        TransportError::Unsupported { .. } => 7,
        TransportError::ConnectionNotFound { .. } => 8,
        TransportError::ConnectionClosed { .. } => 9,
        TransportError::InvalidState { .. } => 10,
        TransportError::ListenFailed { .. } => 11,
        TransportError::DialFailed { .. } => 12,
        TransportError::StreamNotFound { .. } => 13,
        TransportError::StreamExists { .. } => 14,
        TransportError::Full { .. } => 15,
        TransportError::AckExceedsDelivered { .. } => 16,
        TransportError::StreamSendFailed { .. } => 17,
        TransportError::StreamCloseWriteFailed { .. } => 18,
        TransportError::StreamResetFailed { .. } => 19,
        TransportError::CloseFailed { .. } => 20,
        TransportError::PollError { .. } => 21,
        _ => 0,
    };
    let io = match error {
        TransportError::Io { kind, .. } | TransportError::ListenFailed { kind, .. } => {
            io_code(*kind)
        }
        _ => 0,
    };
    [code, io]
}

fn io_code(kind: IoErrorKind) -> u8 {
    match kind {
        IoErrorKind::NotFound => 1,
        IoErrorKind::PermissionDenied => 2,
        IoErrorKind::AddrInUse => 3,
        IoErrorKind::AddrNotAvailable => 4,
        IoErrorKind::NetworkUnreachable => 5,
        IoErrorKind::HostUnreachable => 6,
        IoErrorKind::ConnectionRefused => 7,
        IoErrorKind::ConnectionReset => 8,
        IoErrorKind::ConnectionAborted => 9,
        IoErrorKind::NotConnected => 10,
        IoErrorKind::BrokenPipe => 11,
        IoErrorKind::WouldBlock => 12,
        IoErrorKind::InvalidInput => 13,
        IoErrorKind::TimedOut => 14,
        IoErrorKind::Interrupted => 15,
        IoErrorKind::Unsupported => 16,
        IoErrorKind::OutOfMemory => 17,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use minip2p::{Bytes, ConnectionId, StreamId};

    use super::*;

    #[test]
    fn an_error_keeps_its_family_its_kind_and_its_io_class() {
        let (conn_id, stream_id) = (ConnectionId::new(1), StreamId::new(2));
        let unsent = Bytes::from_static(b"rest");
        let listen = TransportError::ListenFailed {
            addr: "/ip4/127.0.0.1/tcp/1".parse().expect("an address"),
            kind: IoErrorKind::AddrInUse,
            detail: String::new(),
        };
        let accept = TransportError::Io {
            operation: "accepting a connection",
            kind: IoErrorKind::OutOfMemory,
            detail: String::new(),
        };
        let poll = TransportError::PollError {
            reason: String::new(),
        };
        let full = SwarmError::Full {
            conn_id,
            stream_id,
            unsent: unsent.clone(),
        };
        for (error, code) in [
            (
                SwarmError::StreamNotReady { conn_id, stream_id }.into(),
                [1, 7, 0],
            ),
            (full.into(), [1, 10, 0]),
            (listen.into(), [2, 11, 3]),
            (accept.into(), [2, 5, 17]),
            (poll.into(), [2, 21, 0]),
            (
                DriverError::Full {
                    conn_id,
                    stream_id,
                    unsent,
                },
                [3, 0, 0],
            ),
            (DriverError::Invariant { reason: "" }, [4, 0, 0]),
            (DriverError::Entropy, [5, 0, 0]),
            (DriverError::EventBacklogExceeded { limit: 1 }, [255, 0, 0]),
        ] {
            assert_eq!(DriverCode::from(&error), DriverCode(code), "{error}");
        }
    }
}
