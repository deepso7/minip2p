//! The event record format and the bounded writer that fills a batch.

use core::mem::MaybeUninit;
use std::collections::VecDeque;

use minip2p::{Bytes, ConnectOutcome, ConnectionId, EndpointEvent, StreamId, StreamKey};

use crate::wire::Encoder;
use crate::{control, discovery, nat, pubsub, relay_server, transport};

/// `kind: u32, payload_len: u32, conn: u64, stream: u64`, little endian.
pub(crate) const HEADER: usize = 24;
/// Longest error message a record carries; longer ones are cut.
const MAX_MESSAGE: usize = 256;
/// Smallest batch buffer. Of the first eight kinds, any record but a data one
/// fits in it, unless its protocol's id has the longest possible name.
pub(crate) const MIN_BATCH: usize = HEADER + MAX_MESSAGE;
/// The stream id of a record about a whole connection; 0 is a QUIC stream.
pub(crate) const NO_STREAM: u64 = u64::MAX;

/// A record's kind, as the ABI numbers it. These go to every endpoint; the
/// ones from 16 on are the feature modules' own, for configured endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Kind(pub(crate) u32);

impl Kind {
    const CONNECTED: Self = Self(1);
    const STREAM_OPENED: Self = Self(2);
    const DATA: Self = Self(3);
    const CLOSED: Self = Self(4);
    const ERROR: Self = Self(5);
    const WRITABLE: Self = Self(6);
    const REMOTE_FINISHED: Self = Self(7);
    /// A dial ended: `stream` is its id, and `conn` is 0 when it failed.
    const CONNECT_SETTLED: Self = Self(8);
}

/// The records a batch is written from, oldest first.
pub(crate) type Queue = VecDeque<Record>;

/// One event waiting to be written.
#[derive(Debug)]
pub(crate) struct Record {
    kind: Kind,
    conn: u64,
    stream: u64,
    payload: Bytes,
    /// Whether the endpoint has acknowledged this data itself.
    acknowledged: bool,
}

impl Record {
    fn of_connection(kind: Kind, conn: u64, stream: u64) -> Self {
        Self {
            kind,
            conn,
            stream,
            payload: Bytes::new(),
            acknowledged: false,
        }
    }

    fn of_stream(kind: Kind, stream: StreamKey, payload: Bytes) -> Self {
        Self {
            kind,
            conn: stream.conn_id().as_u64(),
            stream: stream.stream_id().as_u64(),
            payload,
            acknowledged: false,
        }
    }

    fn with_message(kind: Kind, conn: u64, stream: u64, mut message: String) -> Self {
        message.truncate(message.floor_char_boundary(MAX_MESSAGE));
        Self {
            kind,
            conn,
            stream,
            payload: message.into(),
            acknowledged: false,
        }
    }

    /// A feature module's record. Only what [`crate::host::disconnect`] should
    /// drop along with a connection names one here; an event that outlives it
    /// carries the connection's id in its fields instead.
    pub(crate) fn of_event(kind: Kind, conn: Option<ConnectionId>, fields: Encoder) -> Self {
        Self {
            kind,
            conn: conn.map_or(0, |conn| conn.as_u64()),
            stream: NO_STREAM,
            payload: fields.into_vec().into(),
            acknowledged: false,
        }
    }

    /// A feature module's record about one stream, which
    /// [`crate::host::reset`] drops too.
    pub(crate) fn of_stream_event(kind: Kind, stream: StreamKey, fields: Encoder) -> Self {
        Self::of_stream(kind, stream, fields.into_vec().into())
    }

    /// Data of a stream that owes no credit for it.
    pub(crate) fn acknowledged_data(stream: StreamKey, data: Bytes) -> Self {
        Self {
            acknowledged: true,
            ..Self::of_stream(Kind::DATA, stream, data)
        }
    }

    /// The buffer this record needs to be written whole.
    pub(crate) fn size(&self) -> usize {
        HEADER + self.payload.len()
    }

    /// The stream and payload length still to be written, for a data record
    /// whose credit the caller has to return.
    pub(crate) fn unwritten_data(&self) -> Option<(StreamKey, usize)> {
        (self.kind == Kind::DATA && !self.acknowledged).then(|| {
            let stream = StreamKey::new(ConnectionId::new(self.conn), StreamId::new(self.stream));
            (stream, self.payload.len())
        })
    }

    /// Whether this is the end of a whole connection, and which.
    pub(crate) fn closed_connection(&self) -> Option<u64> {
        (self.kind == Kind::CLOSED && self.stream == NO_STREAM).then_some(self.conn)
    }

    /// Whether this is about one stream. [`Kind::CONNECTED`] and
    /// [`Kind::CONNECT_SETTLED`] use the field for something else.
    pub(crate) fn is_of_stream(&self, stream: StreamKey) -> bool {
        !matches!(self.kind, Kind::CONNECTED | Kind::CONNECT_SETTLED)
            && self.stream != NO_STREAM
            && self.conn == stream.conn_id().as_u64()
            && self.stream == stream.stream_id().as_u64()
    }

    /// Whether this is about something on `conn`, rather than its start, its
    /// end, or a dial that found it.
    pub(crate) fn is_within(&self, conn: u64) -> bool {
        self.conn == conn
            && !matches!(
                self.kind,
                Kind::CONNECTED | Kind::CONNECT_SETTLED | control::DIAL_OUTCOME
            )
            && self.closed_connection().is_none()
    }

    /// Turns a dial that settled on `conn` into a failed one.
    pub(crate) fn fail_dial_to(&mut self, conn: u64) {
        if self.conn != conn {
            return;
        }
        self.payload = match self.kind {
            Kind::CONNECT_SETTLED => Bytes::from_static(b"the connection was disconnected"),
            control::DIAL_OUTCOME => control::disconnected_outcome(&self.payload),
            _ => return,
        };
        self.conn = 0;
    }

    /// Queues what the ABI reports for `event`. Only a `configured` endpoint
    /// gets more than the first eight kinds as they first were.
    pub(crate) fn push_event(event: EndpointEvent, configured: bool, queue: &mut Queue) {
        if configured {
            control::push_event(&event, queue);
        }
        let record = match event {
            EndpointEvent::ConnectionEstablished { conn_id, .. } => {
                Self::of_connection(Kind::CONNECTED, conn_id.as_u64(), 0)
            }
            EndpointEvent::ConnectionClosed { conn_id, .. } => {
                Self::of_connection(Kind::CLOSED, conn_id.as_u64(), NO_STREAM)
            }
            EndpointEvent::ConnectionReplaced { old, new, .. } => {
                queue.push_back(Self::of_connection(Kind::CLOSED, old.as_u64(), NO_STREAM));
                Self::of_connection(Kind::CONNECTED, new.as_u64(), 0)
            }
            EndpointEvent::StreamReady {
                stream,
                initiated_locally,
                protocol_id,
                ..
            } => {
                let side: &'static [u8] = if initiated_locally { &[1] } else { &[0] };
                let payload = if configured {
                    [side, protocol_id.as_bytes()].concat().into()
                } else {
                    Bytes::from_static(side)
                };
                Self::of_stream(Kind::STREAM_OPENED, stream, payload)
            }
            EndpointEvent::StreamData { stream, data, .. } if !data.is_empty() => {
                Self::of_stream(Kind::DATA, stream, data)
            }
            EndpointEvent::StreamWritable { stream, .. } => {
                Self::of_stream(Kind::WRITABLE, stream, Bytes::new())
            }
            EndpointEvent::StreamRemoteWriteClosed { stream, .. } => {
                Self::of_stream(Kind::REMOTE_FINISHED, stream, Bytes::new())
            }
            EndpointEvent::StreamClosed { stream, .. } => {
                Self::of_stream(Kind::CLOSED, stream, Bytes::new())
            }
            EndpointEvent::StreamWriteStopped {
                stream, error_code, ..
            } => Self::with_message(
                Kind::ERROR,
                stream.conn_id().as_u64(),
                stream.stream_id().as_u64(),
                format!("the peer stopped reading (code {error_code})"),
            ),
            EndpointEvent::Error(error) => Self::with_message(
                Kind::ERROR,
                error.conn_id.map_or(0, |conn| conn.as_u64()),
                error.stream_id.map_or(NO_STREAM, |stream| stream.as_u64()),
                error.detail,
            ),
            EndpointEvent::ConnectSettled {
                connect_id,
                outcome,
                ..
            } => {
                let (conn, message) = match outcome {
                    ConnectOutcome::Connected { conn_id, .. } => (conn_id.as_u64(), String::new()),
                    ConnectOutcome::Failed(failure) => (0, failure.to_string()),
                    other => (0, format!("{other:?}")),
                };
                Self::with_message(Kind::CONNECT_SETTLED, conn, connect_id.as_u64(), message)
            }
            _ if !configured => return,
            EndpointEvent::Nat(event) => return nat::push_event(event, queue),
            EndpointEvent::RelayServer(event) => return relay_server::push_event(event, queue),
            EndpointEvent::Gossipsub(event) => return pubsub::push_event(event, queue),
            EndpointEvent::Discovery(event) => return discovery::push_event(event, queue),
            EndpointEvent::MdnsFailed { error } => {
                return discovery::push_mdns_failed(&error, queue);
            }
            EndpointEvent::MdnsRecovered => return discovery::push_mdns_recovered(queue),
            EndpointEvent::ListenAddressesChanged { addrs } => {
                return transport::push_listen_addrs_changed(&addrs, queue);
            }
            EndpointEvent::ListenerError { addr, error } => {
                return transport::push_listener_failed(&addr, &error, queue);
            }
            EndpointEvent::ListenerRecovered { addr } => {
                return transport::push_listener_recovered(&addr, queue);
            }
            _ => return,
        };
        queue.push_back(record);
    }
}

/// One byte of an output buffer: a caller's possibly uninitialized one, or a
/// plain one that tests can read back.
pub(crate) trait Slot {
    fn set(&mut self, byte: u8);
}

impl Slot for MaybeUninit<u8> {
    fn set(&mut self, byte: u8) {
        self.write(byte);
    }
}

#[cfg(test)]
impl Slot for u8 {
    fn set(&mut self, byte: u8) {
        *self = byte;
    }
}

/// Appends whole records to an output buffer.
pub(crate) struct Writer<'a, S> {
    free: &'a mut [S],
    written: usize,
}

impl<'a, S: Slot> Writer<'a, S> {
    pub(crate) fn new(out: &'a mut [S]) -> Self {
        Self {
            free: out,
            written: 0,
        }
    }

    pub(crate) fn written(&self) -> usize {
        self.written
    }

    /// Writes all of `bytes`, or nothing and `false` when they do not fit.
    pub(crate) fn put(&mut self, bytes: &[u8]) -> bool {
        let Some((head, rest)) = core::mem::take(&mut self.free).split_at_mut_checked(bytes.len())
        else {
            return false;
        };
        for (slot, byte) in head.iter_mut().zip(bytes) {
            slot.set(*byte);
        }
        self.free = rest;
        self.written += bytes.len();
        true
    }

    /// Writes `record` and returns whether all of it went out. A data record
    /// that does not fit is split, keeping its tail in `record`; any other
    /// is left whole for the next batch.
    pub(crate) fn record(&mut self, record: &mut Record) -> bool {
        let Some(room) = self.free.len().checked_sub(HEADER) else {
            return false;
        };
        let splits = record.kind == Kind::DATA && room > 0;
        if record.payload.len() > room && !splits {
            return false;
        }
        let payload = record.payload.split_to(record.payload.len().min(room));
        let Ok(payload_len) = u32::try_from(payload.len()) else {
            return false;
        };
        self.put(&(record.kind.0).to_le_bytes())
            && self.put(&payload_len.to_le_bytes())
            && self.put(&record.conn.to_le_bytes())
            && self.put(&record.stream.to_le_bytes())
            && self.put(&payload)
            && record.payload.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_record_splits_at_the_buffer_end_and_keeps_its_tail() {
        let stream = StreamKey::new(ConnectionId::new(7), StreamId::new(4));
        let mut record = Record::of_stream(Kind::DATA, stream, Bytes::from_static(b"abcde"));
        let mut out = [0u8; HEADER + 3];
        let mut writer = Writer::new(&mut out);
        assert!(!writer.record(&mut record), "a tail is left");
        assert_eq!(writer.written(), HEADER + 3);
        assert!(!writer.record(&mut record), "no room for a header");
        let expected = [
            &[3, 0, 0, 0, 3, 0, 0, 0][..],
            &[7, 0, 0, 0, 0, 0, 0, 0],
            &[4, 0, 0, 0, 0, 0, 0, 0],
            b"abc",
        ]
        .concat();
        assert_eq!(out.as_slice(), expected);
        assert_eq!(record.payload.as_ref(), b"de");
    }

    #[test]
    fn a_long_error_is_cut_at_a_character_and_never_split() {
        let mut record = Record::with_message(
            Kind::ERROR,
            1,
            NO_STREAM,
            "x".to_owned() + &"é".repeat(MAX_MESSAGE),
        );
        assert_eq!(record.payload.len(), MAX_MESSAGE - 1);
        let mut small = [0u8; HEADER + 10];
        let mut writer = Writer::new(&mut small);
        assert!(!writer.record(&mut record));
        assert_eq!(writer.written(), 0, "left whole for the next batch");
        assert!(Writer::new(&mut [0u8; MIN_BATCH]).record(&mut record));
    }
}
