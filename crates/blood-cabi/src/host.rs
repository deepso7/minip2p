//! The handle table and what each ABI call does, in safe Rust.
//!
//! A handle is a never-reused key into a bounded table, so a stale or
//! invented one is an error rather than a dangling pointer. Each endpoint has
//! its own lock: calls on one handle run one at a time. A panic is caught
//! before it reaches the caller and poisons that lock, which leaves the handle
//! good only for [`close`].

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use minip2p::{
    Bytes, ConnectionId, DriverError, Endpoint, PeerAddr, SendOutcome, StreamId, StreamKey,
};

use crate::batch::{MIN_BATCH, Record, Slot, Writer};

const PROTOCOL: &str = "/echo/1";
const LISTEN: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
/// Most endpoints open at once.
pub(crate) const MAX_HANDLES: usize = 64;
/// Most bytes one [`send`] copies, so a caller retrying a large payload
/// against a full stream does not copy all of it each time.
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
    /// A null pointer, or bad UTF-8 or address.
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
    /// Records pulled from the endpoint and not written out yet. The
    /// endpoint is driven only once this is empty, which bounds it.
    queue: VecDeque<Record>,
    /// Data bytes written out and not yet consumed, by stream; no entry is
    /// zero. The endpoint's own count also covers bytes the caller has not
    /// seen: here in `queue`, or still inside the endpoint.
    owed: BTreeMap<StreamKey, usize>,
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

fn bind() -> Result<Host, Status> {
    let mut endpoint = Endpoint::builder()
        .manual_ack_protocol(PROTOCOL)
        .listen_on(LISTEN)
        .map_err(refused)?
        .bind()
        .map_err(refused)?;
    let address = endpoint.listen().map_err(refused)?.to_string();
    Ok(Host {
        endpoint,
        address,
        queue: VecDeque::new(),
        owed: BTreeMap::new(),
    })
}

/// See `mp_open`.
pub(crate) fn open() -> u64 {
    contain(|| {
        let host = Arc::new(Mutex::new(bind()?));
        with_table(|table| {
            if table.hosts.len() >= MAX_HANDLES {
                return Err(Status::Refused);
            }
            table.last += 1;
            table.hosts.insert(table.last, host);
            Ok(table.last)
        })
    })
    .unwrap_or(0)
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
            .open_stream(&peer, PROTOCOL)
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
        match host
            .endpoint
            .try_send_stream(key(conn, stream), Bytes::copy_from_slice(data))
            .map_err(stream_failure)?
        {
            SendOutcome::Accepted => Ok(data.len()),
            SendOutcome::Full { unsent } => Ok(data.len().saturating_sub(unsent.len())),
        }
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

/// See `mp_poll_batch`.
pub(crate) fn poll_batch(handle: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host(handle, |host| {
        if out.len() < MIN_BATCH {
            return Err(Status::BufferTooSmall);
        }
        let (out, _) = out.split_at_mut(out.len().min(MAX_BATCH));
        if host.queue.is_empty() {
            for event in host.endpoint.poll().map_err(|_error| Status::DriveFailed)? {
                Record::push_event(event, &mut host.queue);
            }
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
