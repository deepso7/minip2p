//! The handle table and what each ABI call does, in safe Rust.
//!
//! A handle is a never-reused key into a bounded table, so a stale or
//! invented one is an error rather than a dangling pointer. Each endpoint has
//! its own lock: calls on one handle run one at a time. A panic is caught
//! before it reaches the caller and poisons that lock, which leaves the handle
//! good only for [`close`]. A portable endpoint is in its thread's own table
//! instead, see [`crate::portable`], and otherwise works the same.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use minip2p::{
    BindError, CloseReport, ConnectionId, DriverError, Ed25519Keypair, Endpoint, EndpointEvent,
    Multiaddr, PeerAddr, PeerId, Platform, QuicBindError, StdPlatform, StreamId, StreamKey,
    TransportError,
};
use minip2p_core::platform::IoErrorKind;

use crate::batch::{MIN_BATCH, Queue, Record, Slot, Writer};
use crate::control::{self, Protocol};
use crate::driver_error::DriverCode;
use crate::lane::{self, Failure, OpenCause, Out, Settings};
use crate::portable::{self, PortablePlatform};
use crate::wire::{Encoder, Reader};

const PROTOCOL: &str = "/echo/1";
const LISTEN: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
/// Longest protocol id [`open_with`] takes.
const MAX_PROTOCOL: usize = 256;
/// Most endpoints open at once.
pub(crate) const MAX_HANDLES: usize = 64;
/// Most bytes one [`send`] offers to the stream; the rest of a longer buffer is
/// left for later calls. The caller's buffer is never retained.
pub(crate) const MAX_SEND: usize = 256 * 1024;

/// What records about no particular connection name; no connection has it.
const NO_CONNECTION: u64 = 0;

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
    /// A portable endpoint was used from another thread than opened it.
    WrongThread = -8,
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

/// What [`Host`] needs from the platform its endpoint runs on.
pub(crate) trait HostPlatform: Platform + Sized {
    /// What the host keeps beside the endpoint.
    type Extra;

    fn descriptor(endpoint: &Endpoint<Self>) -> Result<i32, Status>;

    /// Runs right before the endpoint is driven.
    fn before_poll(_host: &mut Host<Self>) {}

    /// How long until the endpoint has to be driven again.
    fn timeout(host: &mut Host<Self>) -> Option<Duration>;

    /// Closes the endpoint, for at most `limit` where that can wait at all.
    fn close_within(endpoint: Endpoint<Self>, _limit: Duration) -> CloseReport {
        endpoint.close()
    }

    /// Hands an operation to its feature module.
    fn call(
        host: &mut Host<Self>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure>;
}

impl HostPlatform for StdPlatform {
    type Extra = ();

    fn descriptor(endpoint: &Endpoint) -> Result<i32, Status> {
        Ok(endpoint.as_raw_fd())
    }

    fn timeout(host: &mut Host<Self>) -> Option<Duration> {
        host.endpoint.poll_timeout()
    }

    fn close_within(endpoint: Endpoint, limit: Duration) -> CloseReport {
        endpoint.close_within(limit)
    }

    fn call(
        host: &mut Host<Self>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        lane::call_std(host, op, input, out)
    }
}

/// The endpoint, until [`Host::close_within`] takes it. Every call that needs
/// one is refused from then on, before it gets here.
pub(crate) struct Live<P: HostPlatform>(Option<Endpoint<P>>);

impl<P: HostPlatform> Deref for Live<P> {
    type Target = Endpoint<P>;

    fn deref(&self) -> &Endpoint<P> {
        self.0.as_ref().expect("refused after a close")
    }
}

impl<P: HostPlatform> DerefMut for Live<P> {
    fn deref_mut(&mut self) -> &mut Endpoint<P> {
        self.0.as_mut().expect("refused after a close")
    }
}

pub(crate) struct Host<P: HostPlatform = StdPlatform> {
    pub(crate) endpoint: Live<P>,
    pub(crate) extra: P::Extra,
    /// Whether it came from [`open_config`], whose callers know every kind.
    configured: bool,
    /// Why the last call that failed did, other than for a closed handle or
    /// too small a buffer.
    pub(crate) last_error: String,
    /// The driver error behind it, if there was one.
    pub(crate) last_driver_error: DriverCode,
    /// What `mp_addr` returns: the first dialable address, or empty.
    pub(crate) address: String,
    /// The protocol `mp_open_stream` opens; empty when there is none.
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
    pub(crate) queue: Queue,
    /// Data bytes written out and not yet consumed, by stream; no entry is
    /// zero. The endpoint's own count also covers bytes the caller has not
    /// seen: here in `queue`, or still inside the endpoint.
    owed: BTreeMap<StreamKey, usize>,
    /// The protocols whose data the endpoint acknowledges itself.
    auto_ack: BTreeSet<String>,
    /// The open streams that became ready while their protocol was one. Such a
    /// stream never owes anything.
    auto_ack_streams: BTreeSet<StreamKey>,
}

impl<P: HostPlatform> Host<P> {
    fn new(endpoint: Endpoint<P>, extra: P::Extra, address: String, protocol: String) -> Self {
        Self {
            endpoint: Live(Some(endpoint)),
            extra,
            configured: false,
            last_error: String::new(),
            last_driver_error: DriverCode::default(),
            address,
            protocol,
            peers: BTreeMap::new(),
            departed: Vec::new(),
            leaving: BTreeSet::new(),
            queue: Queue::new(),
            owed: BTreeMap::new(),
            auto_ack: BTreeSet::new(),
            auto_ack_streams: BTreeSet::new(),
        }
    }

    /// A host for an endpoint opened with these protocols by [`open_config`].
    pub(crate) fn configured(
        mut endpoint: Endpoint<P>,
        extra: P::Extra,
        protocols: Vec<Protocol>,
    ) -> Result<Self, Failure> {
        let address = match endpoint.listen_all() {
            Ok(addresses) => addresses.first().map(ToString::to_string),
            Err(DriverError::Transport(TransportError::NotListening)) => None,
            Err(error) => return Err(error.into()),
        };
        let first = protocols.first().map(|first| first.name.clone());
        let mut host = Self::new(
            endpoint,
            extra,
            address.unwrap_or_default(),
            first.unwrap_or_default(),
        );
        host.configured = true;
        host.auto_ack = protocols
            .into_iter()
            .filter_map(|protocol| protocol.auto_ack.then_some(protocol.name))
            .collect();
        Ok(host)
    }

    /// Adds an application protocol. As in the endpoint, one whose data the
    /// caller acknowledges stays that way, and one that turns so keeps its
    /// ready streams as they are, reported or not.
    pub(crate) fn add_protocol(&mut self, protocol: &str, auto_ack: bool) -> Result<(), Failure> {
        if auto_ack {
            let known = self.endpoint.protocol_id(protocol).is_some();
            self.endpoint.add_protocol(protocol)?;
            if !known {
                self.auto_ack.insert(protocol.to_owned());
            }
        } else {
            self.endpoint.add_manual_ack_protocol(protocol)?;
            if self.auto_ack.remove(protocol) {
                self.auto_ack_streams
                    .extend(self.endpoint.undelivered_streams(protocol));
            }
        }
        if self.protocol.is_empty() {
            protocol.clone_into(&mut self.protocol);
        }
        Ok(())
    }

    /// Closes the endpoint and queues its last events and its report.
    pub(crate) fn close_within(&mut self, limit: Duration) {
        let Some(endpoint) = self.endpoint.0.take() else {
            return;
        };
        let mut report = P::close_within(endpoint, limit);
        self.absorb(core::mem::take(&mut report.events));
        self.queue.push_back(control::endpoint_closed(&report));
    }

    fn is_closed(&self) -> bool {
        self.endpoint.0.is_none()
    }

    /// Fails once [`close_within`](Self::close_within) has run.
    fn check_open(&self) -> Result<(), Status> {
        if self.is_closed() {
            return Err(Status::BadHandle);
        }
        Ok(())
    }

    /// Starts opening a stream for `protocol` on `conn`.
    pub(crate) fn open_stream(&mut self, conn: u64, protocol: &str) -> Result<u64, Failure> {
        let peer = self
            .endpoint
            .connection_info(ConnectionId::new(conn))
            .ok_or(Status::Gone)?
            .peer_id;
        let stream = self.endpoint.open_stream(&peer, protocol)?;
        Ok(stream.stream_id().as_u64())
    }

    fn call(&mut self, op: u32, input: &[u8], out: &mut [impl Slot]) -> Result<usize, Status> {
        if !matches!(
            op,
            control::LAST_ERROR
                | control::LAST_DRIVER_ERROR
                | control::NEXT_RECORD
                | portable::TAKE_PACKET
        ) {
            self.check_open()?;
        }
        let mut result = Out::new(out.len());
        P::call(self, op, &mut Reader::new(input), &mut result)
            .and_then(|()| {
                if Writer::new(out).put(result.fields.as_slice()) {
                    Ok(result.fields.len())
                } else {
                    Err(Status::BufferTooSmall.into())
                }
            })
            .map_err(|failure| self.fail(failure))
    }

    /// Keeps why a call failed, for `LAST_ERROR` and `LAST_DRIVER_ERROR`.
    fn fail(&mut self, failure: impl Into<Failure>) -> Status {
        let failure = failure.into();
        if failure.status != Status::BufferTooSmall {
            self.last_error = failure.detail;
            self.last_driver_error = failure.driver;
        }
        failure.status
    }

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
        if bytes > 0 && !self.is_closed() {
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
        if self.is_closed() {
            return Ok(());
        }
        P::before_poll(self);
        match self.endpoint.poll() {
            Ok(events) => self.absorb(events),
            Err(error) => return Err(self.fail(Failure::drive(&error))),
        }
        Ok(())
    }

    /// Queues what the endpoint reported.
    fn absorb(&mut self, events: Vec<EndpointEvent>) {
        for event in events {
            match &event {
                EndpointEvent::ConnectionEstablished { peer_id, conn_id }
                | EndpointEvent::ConnectionReplaced {
                    peer_id,
                    new: conn_id,
                    ..
                } => {
                    self.peers.insert(conn_id.as_u64(), *peer_id);
                }
                EndpointEvent::StreamReady {
                    stream,
                    protocol_id,
                    ..
                } if self.auto_ack.contains(protocol_id) => {
                    self.auto_ack_streams.insert(*stream);
                }
                EndpointEvent::StreamClosed { stream, .. } => {
                    self.auto_ack_streams.remove(stream);
                }
                EndpointEvent::ListenAddressesChanged { addrs } => {
                    self.address = addrs.first().map(ToString::to_string).unwrap_or_default();
                }
                _ => {}
            }
            if let EndpointEvent::ConnectionClosed { conn_id, .. }
            | EndpointEvent::ConnectionReplaced { old: conn_id, .. } = &event
            {
                self.auto_ack_streams
                    .retain(|stream| stream.conn_id() != *conn_id);
            }
            match event {
                EndpointEvent::StreamData { stream, data, .. }
                    if !data.is_empty() && self.auto_ack_streams.contains(&stream) =>
                {
                    self.queue
                        .push_back(Record::acknowledged_data(stream, data));
                }
                event => Record::push_event(event, self.configured, &mut self.queue),
            }
        }
        for conn in self.leaving.clone() {
            self.clear_connection(conn);
        }
        for conn in self.queue.iter().filter_map(Record::closed_connection) {
            self.leaving.remove(&conn);
        }
    }
}

#[derive(Clone)]
enum Entry {
    Shared(Arc<Mutex<Host>>),
    /// A portable endpoint, in the table of the thread that opened it.
    Local,
}

struct Table {
    last: u64,
    hosts: BTreeMap<u64, Entry>,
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

fn entry(handle: u64) -> Result<Entry, Status> {
    with_table(|table| table.hosts.get(&handle).cloned()).ok_or(Status::BadHandle)
}

/// Runs `body` on a shared endpoint, under its lock.
fn with_shared<R>(
    host: &Mutex<Host>,
    body: impl FnOnce(&mut Host) -> Result<R, Status>,
) -> Result<R, Status> {
    body(&mut *host.lock().map_err(|_poisoned| Status::Panicked)?)
}

/// Runs a closure on a handle's endpoint, whichever its platform, and
/// contained.
macro_rules! with_host {
    ($handle:expr, |$host:ident| $body:expr) => {
        contain(|| match entry($handle)? {
            Entry::Shared(shared) => with_shared(&shared, |$host| $body),
            Entry::Local => portable::with_local($handle, |$host| $body),
        })
    };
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
    Ok(Host::new(endpoint, (), address, protocol.to_owned()))
}

/// Binds the sockets an endpoint's settings ask for.
fn bind_configured(mut settings: Settings) -> Result<Host, Failure> {
    let builder = settings.apply(Endpoint::builder())?;
    let builder = settings.apply_std(builder)?;
    let endpoint = builder.bind().map_err(|error| bind_failure(&error))?;
    Host::configured(endpoint, (), settings.control.protocols)
}

/// Tells settings that can never work from what may work later. Only the
/// endpoint's own listen addresses and QUIC interface (including when used for
/// a relay-mesh backbone) have a cause: for a mesh socket address or mDNS
/// socket, changing those would not help.
fn bind_failure(error: &BindError) -> Failure {
    let cause = match error {
        BindError::Listen(TransportError::ListenFailed { kind, .. })
        | BindError::Quic(QuicBindError::Socket { kind, .. }) => (*kind).into(),
        BindError::Quic(QuicBindError::Interface {
            operation: "validate",
            kind: IoErrorKind::InvalidInput,
            ..
        })
        | BindError::RelayMesh(QuicBindError::Interface {
            operation: "validate",
            kind: IoErrorKind::InvalidInput,
            ..
        }) => OpenCause::Other,
        BindError::Quic(
            QuicBindError::InterfaceNotFound { .. }
            | QuicBindError::InterfaceUnsupported { .. }
            | QuicBindError::Interface { .. },
        )
        | BindError::RelayMesh(
            QuicBindError::InterfaceNotFound { .. }
            | QuicBindError::InterfaceUnsupported { .. }
            | QuicBindError::Interface { .. },
        ) => OpenCause::InterfaceUnavailable,
        _ => OpenCause::Other,
    };
    let failure = match error {
        BindError::Quic(
            QuicBindError::PqPolicy(_)
            | QuicBindError::InvalidLimit { .. }
            | QuicBindError::InvalidAddress { .. }
            | QuicBindError::AddressFamilies { .. }
            | QuicBindError::WebTransportCertificate(_)
            | QuicBindError::Interface {
                operation: "validate",
                kind: IoErrorKind::InvalidInput,
                ..
            },
        )
        | BindError::RelayMesh(
            QuicBindError::PqPolicy(_)
            | QuicBindError::InvalidLimit { .. }
            | QuicBindError::InvalidAddress { .. }
            | QuicBindError::AddressFamilies { .. }
            | QuicBindError::WebTransportCertificate(_)
            | QuicBindError::Interface {
                operation: "validate",
                kind: IoErrorKind::InvalidInput,
                ..
            },
        ) => Failure::invalid(error),
        BindError::Entropy(_)
        | BindError::Listen(_)
        | BindError::MdnsSocket(_)
        | BindError::ReadinessPoll { .. }
        | BindError::Quic(_)
        | BindError::RelayMesh(_)
        | BindError::Signing(_)
        | BindError::Invariant { .. } => Failure::refused(error),
        _ => Failure::invalid(error),
    };
    Failure { cause, ..failure }
}

/// Why an endpoint that did open got no handle.
fn insert_failure(status: Status) -> Failure {
    match status {
        Status::Refused => Failure {
            cause: OpenCause::TooManyEndpoints,
            ..Failure::refused("too many endpoints are open")
        },
        other => other.into(),
    }
}

/// Whether an application protocol's id can be negotiated at all.
pub(crate) fn check_protocol(protocol: &str) -> Result<(), Failure> {
    if protocol.len() > MAX_PROTOCOL || !protocol.starts_with('/') || protocol.contains('\n') {
        return Err(Failure::invalid(
            "a protocol is a slash and at most 255 more bytes, without a line break",
        ));
    }
    Ok(())
}

/// Adds an entry to the table and returns its handle.
fn insert_entry(entry: Entry) -> Result<u64, Status> {
    with_table(|table| {
        if table.hosts.len() >= MAX_HANDLES {
            return Err(Status::Refused);
        }
        table.last += 1;
        table.hosts.insert(table.last, entry);
        Ok(table.last)
    })
}

fn insert(host: Host) -> Result<u64, Status> {
    insert_entry(Entry::Shared(Arc::new(Mutex::new(host))))
}

fn insert_local(host: Host<PortablePlatform>) -> Result<u64, Status> {
    let handle = insert_entry(Entry::Local)?;
    portable::insert(handle, host);
    Ok(handle)
}

/// Drops the entry of a portable endpoint that ended with its thread.
pub(crate) fn forget(handle: u64) {
    with_table(|table| table.hosts.remove(&handle));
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
        check_protocol(protocol).map_err(|failure| failure.status)?;
        let identity = Ed25519Keypair::from_secret_key_bytes(seed);
        insert(bind(Some(identity), listen, protocol)?)
    }))
}

/// See `mp_open_config`.
pub(crate) fn open_config(config: &[u8], error: &mut [impl Slot]) -> i64 {
    let mut detail = String::from("the library panicked");
    let mut cause = OpenCause::Other;
    let opened = contain(|| {
        Settings::read(config)
            .and_then(|settings| {
                if settings.portable.addresses.is_empty() {
                    insert(bind_configured(settings)?).map_err(insert_failure)
                } else {
                    insert_local(portable::bind(settings)?).map_err(insert_failure)
                }
            })
            .map_err(|failure| {
                detail = failure.detail;
                cause = failure.cause;
                failure.status
            })
    });
    if opened.is_err() {
        let room = error.len().saturating_sub(size_of::<u32>());
        detail.truncate(detail.floor_char_boundary(room));
        let mut text = Encoder::default();
        text.str(&detail);
        let mut error = Writer::new(error);
        if error.put(text.as_slice()) {
            error.put(&[cause as u8]);
        }
    }
    id(opened)
}

/// See `mp_call`.
pub(crate) fn call(handle: u64, op: u32, input: &[u8], out: &mut [impl Slot]) -> i64 {
    match with_host!(handle, |host| host.call(op, input, out)) {
        Ok(len) => i64::try_from(len).unwrap_or(i64::MAX),
        Err(status) => status.code().into(),
    }
}

/// See `mp_fd`.
pub(crate) fn fd(handle: u64) -> i32 {
    with_host!(handle, |host| {
        host.check_open()?;
        HostPlatform::descriptor(&host.endpoint)
    })
    .unwrap_or_else(Status::code)
}

/// See `mp_deadline_ms`.
pub(crate) fn deadline_ms(handle: u64) -> i32 {
    with_host!(handle, |host| {
        if !host.queue.is_empty() {
            return Ok(0);
        }
        if host.is_closed() {
            return Ok(NO_DEADLINE);
        }
        Ok(HostPlatform::timeout(host).map_or(NO_DEADLINE, |due| {
            i32::try_from(due.as_millis()).unwrap_or(i32::MAX)
        }))
    })
    .unwrap_or(DEADLINE_ERROR)
}

/// See `mp_addr`.
pub(crate) fn address(handle: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host!(handle, |host| {
        if Writer::new(out).put(host.address.as_bytes()) {
            Ok(host.address.len())
        } else {
            Err(Status::BufferTooSmall)
        }
    }))
}

/// See `mp_peer_id`.
pub(crate) fn peer_id(handle: u64, conn: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host!(handle, |host| {
        let Some(peer) = host.peers.get(&conn).map(ToString::to_string) else {
            return Err(host.fail(Status::Gone));
        };
        if Writer::new(out).put(peer.as_bytes()) {
            Ok(peer.len())
        } else {
            Err(Status::BufferTooSmall)
        }
    }))
}

/// See `mp_connect`.
pub(crate) fn connect(handle: u64, address: &[u8]) -> i64 {
    id(with_host!(handle, |host| {
        host.check_open()?;
        let address: PeerAddr = core::str::from_utf8(address)
            .map_err(Failure::invalid)
            .and_then(|text| text.parse().map_err(Failure::invalid))
            .map_err(|failure| host.fail(failure))?;
        let connect_id = host
            .endpoint
            .connect(address)
            .map_err(|error| host.fail(Failure::refused(error)))?;
        Ok(connect_id.as_u64())
    }))
}

/// See `mp_open_stream`.
pub(crate) fn open_stream(handle: u64, conn: u64) -> i64 {
    id(with_host!(handle, |host| {
        host.check_open()?;
        let protocol = host.protocol.clone();
        host.open_stream(conn, &protocol)
            .map_err(|failure| host.fail(failure))
    }))
}

/// See `mp_send`.
pub(crate) fn send(handle: u64, conn: u64, stream: u64, data: &[u8]) -> i32 {
    code(with_host!(handle, |host| {
        host.check_open()?;
        let data = data.get(..MAX_SEND).unwrap_or(data);
        if data.is_empty() {
            return Ok(0);
        }
        host.endpoint
            .try_send_slice(key(conn, stream), data)
            .map_err(|error| host.fail(error))
    }))
}

/// See `mp_consumed`.
///
/// More than is owed must take nothing, yet be a no-op on a settled or unknown
/// stream, which only the endpoint can tell. So it is passed on as
/// `usize::MAX`, which the endpoint refuses on every other stream: none has
/// that much delivered.
pub(crate) fn consumed(handle: u64, conn: u64, stream: u64, bytes: usize) -> i32 {
    code(with_host!(handle, |host| {
        if host.is_closed() || host.leaving.contains(&conn) {
            return Ok(0);
        }
        let stream = key(conn, stream);
        let owed = host.owed.get(&stream).copied().unwrap_or(0);
        let left = owed.checked_sub(bytes);
        host.endpoint
            .stream_consumed(stream, left.map_or(usize::MAX, |_| bytes))
            .map_err(|error| host.fail(error))?;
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
    code(with_host!(handle, |host| {
        host.check_open()?;
        host.endpoint
            .close_stream_write(key(conn, stream))
            .map_err(|error| host.fail(error))?;
        Ok(0)
    }))
}

/// See `mp_reset`.
///
/// Abandoning a live stream settles all of it. One that has ended still holds
/// its slot for the bytes the caller was owed or never saw.
pub(crate) fn reset(handle: u64, conn: u64, stream: u64) -> i32 {
    code(with_host!(handle, |host| {
        host.check_open()?;
        let stream = key(conn, stream);
        match host.endpoint.abandon_stream(stream) {
            Err(error) if !error.is_stream_gone() => return Err(host.fail(error)),
            Ok(()) | Err(_) => {}
        }
        host.auto_ack_streams.remove(&stream);
        let unseen = host.drop_records(|record| record.is_of_stream(stream));
        let bytes = unseen.values().sum::<usize>() + host.owed.remove(&stream).unwrap_or(0);
        host.settle(stream, bytes);
        Ok(0)
    }))
}

/// See `mp_disconnect`.
pub(crate) fn disconnect(handle: u64, conn: u64) -> i32 {
    code(with_host!(handle, |host| {
        host.check_open()?;
        if conn == NO_CONNECTION {
            return Ok(0);
        }
        if let Some(info) = host.endpoint.connection_info(ConnectionId::new(conn)) {
            host.endpoint.disconnect(&info.peer_id).map_err(|error| {
                host.fail(Failure {
                    status: Status::Refused,
                    ..error.into()
                })
            })?;
            host.leaving.insert(conn);
        }
        host.clear_connection(conn);
        Ok(0)
    }))
}

/// See `mp_pending`.
pub(crate) fn pending(handle: u64) -> i32 {
    code(with_host!(handle, |host| {
        host.check_open()?;
        Ok(usize::from(host.endpoint.has_pending_writes()))
    }))
}

/// See `mp_poll_batch`.
pub(crate) fn poll_batch(handle: u64, out: &mut [impl Slot]) -> i32 {
    code(with_host!(handle, |host| {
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
        if writer.written() == 0 && !host.queue.is_empty() {
            return Err(Status::BufferTooSmall);
        }
        Ok(writer.written())
    }))
}

/// See `mp_close`. Dropping the endpoint disconnects its peers without
/// waiting. A call already running on another thread holds its own reference,
/// so this returns at once and that call drops the endpoint when it ends.
pub(crate) fn close(handle: u64) -> i32 {
    code(contain(|| {
        if let Entry::Local = entry(handle)? {
            portable::remove(handle)?;
        }
        let host = with_table(|table| table.hosts.remove(&handle)).ok_or(Status::BadHandle)?;
        drop(host);
        Ok(0)
    }))
}

/// Runs `body` as a call on `handle` would, to stage a slow or panicking one.
#[cfg(test)]
pub(crate) fn run_inside(handle: u64, body: impl FnOnce()) -> i32 {
    code(with_host!(handle, |_host| {
        body();
        Ok(0)
    }))
}

/// How many streams owe credit, and how many the endpoint acknowledges.
#[cfg(test)]
pub(crate) fn credit_entries(handle: u64) -> Result<(usize, usize), Status> {
    with_host!(handle, |host| Ok((
        host.owed.len(),
        host.auto_ack_streams.len()
    )))
}

#[cfg(test)]
mod ack_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(kind: IoErrorKind) -> QuicBindError {
        QuicBindError::Socket {
            addr: ([127, 0, 0, 1], 1).into(),
            operation: "bind",
            kind,
            detail: String::new(),
        }
    }

    #[test]
    fn bind_failures_tell_settings_from_circumstances() {
        let check = |error: BindError, status, cause| {
            let failure = bind_failure(&error);
            assert_eq!((failure.status, failure.cause), (status, cause), "{error}");
            assert_eq!(failure.detail, error.to_string());
        };
        for (kind, cause) in [
            (IoErrorKind::AddrInUse, OpenCause::AddressInUse),
            (
                IoErrorKind::AddrNotAvailable,
                OpenCause::AddressNotAvailable,
            ),
            (IoErrorKind::PermissionDenied, OpenCause::PermissionDenied),
            (IoErrorKind::Other, OpenCause::Other),
        ] {
            check(BindError::Quic(socket(kind)), Status::Refused, cause);
            let listen = TransportError::ListenFailed {
                addr: LISTEN.parse().expect("an address"),
                kind,
                detail: String::new(),
            };
            check(BindError::Listen(listen), Status::Refused, cause);
            let mesh = BindError::RelayMesh(socket(kind));
            check(mesh, Status::Refused, OpenCause::Other);
        }
        let families = || QuicBindError::AddressFamilies { count: 2 };
        let invalid_interface = || QuicBindError::Interface {
            interface: String::new(),
            operation: "validate",
            kind: IoErrorKind::InvalidInput,
            detail: "interface name must not be empty".to_owned(),
        };
        for error in [
            BindError::Quic(families()),
            BindError::RelayMesh(families()),
            BindError::Quic(invalid_interface()),
            BindError::RelayMesh(invalid_interface()),
        ] {
            check(error, Status::InvalidArgument, OpenCause::Other);
        }
        let unavailable_interface = [
            QuicBindError::InterfaceNotFound {
                interface: "lan0".to_owned(),
            },
            QuicBindError::InterfaceUnsupported {
                interface: "lan0".to_owned(),
                reason: "only supported on Linux",
            },
            QuicBindError::Interface {
                interface: "lan0".to_owned(),
                operation: "SO_BINDTOIFINDEX",
                kind: IoErrorKind::PermissionDenied,
                detail: "operation not permitted".to_owned(),
            },
        ];
        for error in unavailable_interface {
            check(
                BindError::Quic(error.clone()),
                Status::Refused,
                OpenCause::InterfaceUnavailable,
            );
            check(
                BindError::RelayMesh(error),
                Status::Refused,
                OpenCause::InterfaceUnavailable,
            );
        }
        let defect = BindError::Invariant { reason: "a defect" };
        check(defect, Status::Refused, OpenCause::Other);
    }

    #[test]
    fn a_failed_drive_says_why() {
        let mut host = bind(None, LISTEN, PROTOCOL).expect("bind");
        let error = DriverError::Transport(TransportError::PollError {
            reason: "a defect".to_owned(),
        });
        let mut out = [0; 64];
        let mut last = |host: &mut Host, op| {
            let len = host.call(op, &[], &mut out).expect("an answer");
            out.get(..len).map(<[u8]>::to_vec)
        };
        assert_eq!(host.fail(Failure::drive(&error)), Status::DriveFailed);
        let text = last(&mut host, control::LAST_ERROR);
        assert_eq!(text, Some(error.to_string().into_bytes()));
        let code = last(&mut host, control::LAST_DRIVER_ERROR);
        assert_eq!(code, Some(vec![2, 21, 0]));
        host.fail(Status::Gone);
        let none = last(&mut host, control::LAST_DRIVER_ERROR);
        assert_eq!(none, Some(vec![0; 3]), "not the older one");
    }
}
