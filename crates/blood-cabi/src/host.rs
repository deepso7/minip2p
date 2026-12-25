//! The handle table and what each ABI call does, in safe Rust.
//!
//! A handle is a never-reused key into a bounded table, so a stale or
//! invented one is an error rather than a dangling pointer. Each endpoint has
//! its own lock: calls on one handle run one at a time. A panic is caught
//! before it reaches the caller and poisons that lock, which leaves the handle
//! good only for [`close`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use minip2p::{
    BindError, ConnectionId, DriverError, Ed25519Keypair, Endpoint, EndpointEvent, Multiaddr,
    PeerAddr, PeerId, StreamId, StreamKey,
};

use crate::batch::{MIN_BATCH, Record, Slot, Writer};

const PROTOCOL: &str = "/echo/1";
const LISTEN: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
/// Longest protocol id [`open_with`] takes.
const MAX_PROTOCOL: usize = 256;
/// Most endpoints open at once.
pub(crate) const MAX_HANDLES: usize = 64;
/// Most bytes one [`send`] offers to the stream; the rest of a longer buffer is
/// left for later calls. The caller's buffer is never retained.
pub(crate) const MAX_SEND: usize = 256 * 1024;

/// Most bytes one [`poll_batch`] writes: the largest count it can return.
const MAX_BATCH: usize = i32::MAX as usize;

/// A failed call, returned as a negative number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub(crate) enum Status {
    /// The handle is unknown or closed.
    BadHandle = -1,
    /// A panic was caught, now or earlier on this handle.
    Panicked = -2,
    /// A null pointer, or a bad seed, protocol id, UTF-8 or address.
    InvalidArgument = -3,
    /// The output buffer is too small.
    BufferTooSmall = -4,
    /// The endpoint refused this one call; the endpoint still works.
    Refused = -5,
    /// The stream or connection has ended, or never existed.
    Gone = -6,
    /// Driving the endpoint failed: it is about no single stream.
    DriveFailed = -7,
}

impl Status {
    pub(crate) const fn code(self) -> i32 {
        self as i32
    }
}

/// `mp_deadline_ms` has nothing to wait for but input.
const NO_DEADLINE: i32 = -1;
/// `mp_deadline_ms` failed; -1 is taken.
const DEADLINE_ERROR: i32 = -2;

struct Host {
    endpoint: Endpoint,
    address: String,
    /// The one application protocol this endpoint speaks.
    protocol: String,
    /// The verified peer of every connection announced, until the caller has
    /// had the batch with its end.
    peers: BTreeMap<u64, PeerId>,
    /// Connections whose end was written out by the last batch.
    departed: Vec<u64>,
    /// Connections the caller disconnected that have not ended yet. All that
    /// is still reported about one is its end and failed dials.
    leaving: BTreeSet<u64>,
    /// Records pulled from the endpoint and not written out yet. The
    /// endpoint is driven only once this is empty, which bounds it.
    queue: VecDeque<Record>,
    /// Data bytes written out and not yet consumed, by stream; no entry is
    /// zero. The endpoint's own count also covers bytes the caller has not
    /// seen: here in `queue`, or still inside the endpoint.
    owed: BTreeMap<StreamKey, usize>,
}

impl Host {
    /// Drops the queued records `matches` picks and returns the data bytes
    /// that were in them, by stream.
    fn drop_records(&mut self, matches: impl Fn(&Record) -> bool) -> BTreeMap<StreamKey, usize> {
        let mut dropped = BTreeMap::new();
        self.queue.retain(|record| {
            if !matches(record) {
                return true;
            }
            if let Some((stream, bytes)) = record.unwritten_data() {
                *dropped.entry(stream).or_default() += bytes;
            }
            false
        });
        dropped
    }

    /// Gives back credit the caller never will. A stream that a reset already
    /// settled refuses it, which is as good.
    fn settle(&mut self, stream: StreamKey, bytes: usize) {
        if bytes > 0 {
            drop(self.endpoint.stream_consumed(stream, bytes));
        }
    }

    /// Drops everything queued and owed on the streams of `conn`, and fails the
    /// dials that settled on it.
    fn clear_connection(&mut self, conn: u64) {
        for record in &mut self.queue {
            record.fail_dial_to(conn);
        }
        let mut credit = self.drop_records(|record| record.is_within(conn));
        self.owed.retain(|stream, bytes| {
            let keep = stream.conn_id().as_u64() != conn;
            if !keep {
                *credit.entry(*stream).or_default() += *bytes;
            }
            keep
        });
        for (stream, bytes) in credit {
            self.settle(stream, bytes);
        }
    }

    /// Drives the endpoint once and queues what it reports.
    fn pull(&mut self) -> Result<(), Status> {
        for event in self.endpoint.poll().map_err(|_error| Status::DriveFailed)? {
            match &event {
                EndpointEvent::ConnectionEstablished { peer_id, conn_id }
                | EndpointEvent::ConnectionReplaced {
                    peer_id,
                    new: conn_id,
                    ..
                } => {
                    self.peers.insert(conn_id.as_u64(), *peer_id);
                }
                _ => {}
            }
            Record::push_event(event, &mut self.queue);
        }
        for conn in self.leaving.clone() {
            self.clear_connection(conn);
        }
        for conn in self.queue.iter().filter_map(Record::closed_connection) {
            self.leaving.remove(&conn);
        }
        Ok(())
    }
}

struct Table {
    last: u64,
    hosts: BTreeMap<u64, Arc<Mutex<Host>>>,
}

static TABLE: Mutex<Table> = Mutex::new(Table {
    last: 0,
    hosts: BTreeMap::new(),
});

/// Runs `body` on the table. Its critical sections only touch the map, so a
/// poisoned table is still consistent.
fn with_table<R>(body: impl FnOnce(&mut Table) -> R) -> R {
    body(&mut TABLE.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Runs `body`, turning a panic into [`Status::Panicked`].
fn contain<R>(body: impl FnOnce() -> Result<R, Status>) -> Result<R, Status> {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(Err(Status::Panicked))
}

/// Runs `body` on a handle's endpoint, under its lock and contained.
fn with_host<R>(
    handle: u64,
    body: impl FnOnce(&mut Host) -> Result<R, Status>,
) -> Result<R, Status> {
    contain(|| {
        let host =
            with_table(|table| table.hosts.get(&handle).cloned()).ok_or(Status::BadHandle)?;
        let mut host = host.lock().map_err(|_poisoned| Status::Panicked)?;
        body(&mut host)
    })
}

/// A result as the ABI returns it: a count (0 for a plain success) or a
/// negative status.
fn code(result: Result<usize, Status>) -> i32 {
    match result {
        Ok(count) => i32::try_from(count).unwrap_or(i32::MAX),
        Err(status) => status.code(),
    }
}

/// An id as the ABI returns it. Neither id type gets near 2^63.
fn id(result: Result<u64, Status>) -> i64 {
    result
        .and_then(|id| i64::try_from(id).map_err(refused))
        .unwrap_or_else(|status| status.code().into())
}

fn key(conn: u64, stream: u64) -> StreamKey {
    StreamKey::new(ConnectionId::new(conn), StreamId::new(stream))
}

/// Why an operation on one stream or connection failed.
fn stream_failure(error: DriverError) -> Status {
    if error.is_stream_gone() {
        Status::Gone
    } else {
        Status::Refused
    }
}

/// Any other failure of the endpoint.
fn refused<E>(_error: E) -> Status {
    Status::Refused
}

fn bind(identity: Option<Ed25519Keypair>, listen: &str, protocol: &str) -> Result<Host, Status> {
    let listen = listen
        .parse::<Multiaddr>()
        .ok()
        .filter(Multiaddr::is_quic_transport)
        .ok_or(Status::InvalidArgument)?;
    let mut builder = Endpoint::builder()
        .manual_ack_protocol(protocol)
        .listen_on_multiaddr(&listen)
        .map_err(|_error| Status::InvalidArgument)?;
    if let Some(identity) = identity {
        builder = builder.identity(identity);
    }
    let mut endpoint = builder.bind().map_err(|error| match error {
        BindError::Options(_) | BindError::Swarm(_) => Status::InvalidArgument,
        _ => Status::Refused,
    })?;
    let address = endpoint.listen().map_err(refused)?.to_string();
    Ok(Host {
        endpoint,
        address,
        protocol: protocol.to_owned(),
        peers: BTreeMap::new(),
        departed: Vec::new(),
        leaving: BTreeSet::new(),
        queue: VecDeque::new(),
        owed: BTreeMap::new(),
    })
}

/// Adds a bound endpoint to the table and returns its handle.
fn insert(host: Host) -> Result<u64, Status> {
    let host = Arc::new(Mutex::new(host));
    with_table(|table| {
        if table.hosts.len() >= MAX_HANDLES {
            return Err(Status::Refused);
        }
        table.last += 1;
        table.hosts.insert(table.last, host);
        Ok(table.last)
    })
}

/// See `mp_open`.
pub(crate) fn open() -> u64 {
    contain(|| insert(bind(None, LISTEN, PROTOCOL)?)).unwrap_or(0)
}

/// See `mp_open_with`.
pub(crate) fn open_with(seed: &[u8], listen: &[u8], protocol: &[u8]) -> i64 {
    id(contain(|| {
        let seed = seed.try_into().map_err(|_length| Status::InvalidArgument)?;
        let text = |bytes| core::str::from_utf8(bytes).map_err(|_error| Status::InvalidArgument);
        let (listen, protocol) = (text(listen)?, text(protocol)?);
        if protocol.len() > MAX_PROTOCOL || !protocol.starts_with('/') || protocol.contains('\n') {
            return Err(Status::InvalidArgument);
        }
        let identity = Ed25519Keypair::from_secret_key_bytes(seed);
        insert(bind(Some(identity), listen, protocol)?)
    }))
}

/// See `mp_fd`.
pub(crate) fn fd(handle: u64) -> i32 {
    with_host(handle, |host| Ok(host.endpoint.as_raw_fd())).unwrap_or_else(Status::code)
}

/// See `mp_deadline_ms`.
pub(crate) fn deadline_ms(handle: u64) -> i32 {
    with_host(handle, |host| {
        if !host.queue.is_empty() {
            return Ok(0);
        }
        Ok(host.endpoint.poll_timeout().map_or(NO_DEADLINE, |due| {
            i32::try_from(due.as_millis()).unwrap_or(i32::MAX)
        }))
    })
    .unwrap_or(DEADLINE_ERROR)
}

/// See `mp_addr`.
pub(crate) fn address(handle: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host(handle, |host| {
        if Writer::new(out).put(host.address.as_bytes()) {
            Ok(host.address.len())
        } else {
            Err(Status::BufferTooSmall)
        }
    }))
}

/// See `mp_peer_id`.
pub(crate) fn peer_id(handle: u64, conn: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host(handle, |host| {
        let peer = host.peers.get(&conn).ok_or(Status::Gone)?.to_string();
        if Writer::new(out).put(peer.as_bytes()) {
            Ok(peer.len())
        } else {
            Err(Status::BufferTooSmall)
        }
    }))
}

/// See `mp_connect`.
pub(crate) fn connect(handle: u64, address: &[u8]) -> i64 {
    id(with_host(handle, |host| {
        let address: PeerAddr = core::str::from_utf8(address)
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or(Status::InvalidArgument)?;
        let connect_id = host.endpoint.connect(address).map_err(refused)?;
        Ok(connect_id.as_u64())
    }))
}

/// See `mp_open_stream`.
pub(crate) fn open_stream(handle: u64, conn: u64) -> i64 {
    id(with_host(handle, |host| {
        let peer = host
            .endpoint
            .connection_info(ConnectionId::new(conn))
            .ok_or(Status::Gone)?
            .peer_id;
        let stream = host
            .endpoint
            .open_stream(&peer, host.protocol.as_str())
            .map_err(stream_failure)?;
        Ok(stream.stream_id().as_u64())
    }))
}

/// See `mp_send`.
pub(crate) fn send(handle: u64, conn: u64, stream: u64, data: &[u8]) -> i32 {
    code(with_host(handle, |host| {
        let data = data.get(..MAX_SEND).unwrap_or(data);
        if data.is_empty() {
            return Ok(0);
        }
        host.endpoint
            .try_send_slice(key(conn, stream), data)
            .map_err(stream_failure)
    }))
}

/// See `mp_consumed`.
///
/// More than is owed must take nothing, yet be a no-op on a settled or unknown
/// stream, which only the endpoint can tell. So it is passed on as
/// `usize::MAX`, which the endpoint refuses on every other stream: none has
/// that much delivered.
pub(crate) fn consumed(handle: u64, conn: u64, stream: u64, bytes: usize) -> i32 {
    code(with_host(handle, |host| {
        if host.leaving.contains(&conn) {
            return Ok(0);
        }
        let stream = key(conn, stream);
        let owed = host.owed.get(&stream).copied().unwrap_or(0);
        let left = owed.checked_sub(bytes);
        host.endpoint
            .stream_consumed(stream, left.map_or(usize::MAX, |_| bytes))
            .map_err(stream_failure)?;
        match left {
            Some(left) if left > 0 => {
                host.owed.insert(stream, left);
            }
            _ => {
                host.owed.remove(&stream);
            }
        }
        Ok(0)
    }))
}

/// See `mp_finish`.
pub(crate) fn finish(handle: u64, conn: u64, stream: u64) -> i32 {
    code(with_host(handle, |host| {
        host.endpoint
            .close_stream_write(key(conn, stream))
            .map_err(stream_failure)?;
        Ok(0)
    }))
}

/// See `mp_reset`.
///
/// Abandoning a live stream settles all of it. One that has ended still holds
/// its slot for the bytes the caller was owed or never saw.
pub(crate) fn reset(handle: u64, conn: u64, stream: u64) -> i32 {
    code(with_host(handle, |host| {
        let stream = key(conn, stream);
        match host.endpoint.abandon_stream(stream) {
            Err(error) if !error.is_stream_gone() => return Err(Status::Refused),
            Ok(()) | Err(_) => {}
        }
        let unseen = host.drop_records(|record| record.is_of_stream(stream));
        let bytes = unseen.values().sum::<usize>() + host.owed.remove(&stream).unwrap_or(0);
        host.settle(stream, bytes);
        Ok(0)
    }))
}

/// See `mp_disconnect`.
pub(crate) fn disconnect(handle: u64, conn: u64) -> i32 {
    code(with_host(handle, |host| {
        if let Some(info) = host.endpoint.connection_info(ConnectionId::new(conn)) {
            host.endpoint.disconnect(&info.peer_id).map_err(refused)?;
            host.leaving.insert(conn);
        }
        host.clear_connection(conn);
        Ok(0)
    }))
}

/// See `mp_pending`.
pub(crate) fn pending(handle: u64) -> i32 {
    code(with_host(handle, |host| {
        Ok(usize::from(host.endpoint.has_pending_writes()))
    }))
}

/// See `mp_poll_batch`.
pub(crate) fn poll_batch(handle: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host(handle, |host| {
        if out.len() < MIN_BATCH {
            return Err(Status::BufferTooSmall);
        }
        let (out, _) = out.split_at_mut(out.len().min(MAX_BATCH));
        for conn in host.departed.drain(..) {
            host.peers.remove(&conn);
        }
        if host.queue.is_empty() {
            host.pull()?;
        }
        let mut writer = Writer::new(out);
        while let Some(record) = host.queue.front_mut() {
            let data = record.unwritten_data();
            let finished = writer.record(record);
            if let Some((stream, before)) = data {
                let after = record.unwritten_data().map_or(0, |(_, after)| after);
                if before > after {
                    *host.owed.entry(stream).or_default() += before - after;
                }
            }
            if !finished {
                break;
            }
            host.departed.extend(record.closed_connection());
            host.queue.pop_front();
        }
        Ok(writer.written())
    }))
}

/// See `mp_close`. Dropping the endpoint disconnects its peers without
/// waiting. A call already running on another thread holds its own reference,
/// so this returns at once and that call drops the endpoint when it ends.
pub(crate) fn close(handle: u64) -> i32 {
    code(contain(|| {
        let host = with_table(|table| table.hosts.remove(&handle)).ok_or(Status::BadHandle)?;
        drop(host);
        Ok(0)
    }))
}

/// Runs `body` as a call on `handle` would, to stage a slow or panicking one.
#[cfg(test)]
pub(crate) fn run_inside(handle: u64, body: impl FnOnce()) -> i32 {
    code(with_host(handle, |_host| {
        body();
        Ok(0)
    }))
}
