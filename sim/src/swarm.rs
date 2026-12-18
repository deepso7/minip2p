use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use minip2p_core::platform::{Clock, Deadline, EntropyError, EntropySource, ManualClock, Now};
use minip2p_core::{Bytes, Multiaddr, PeerAddr, PeerId};
use minip2p_identity::{Ed25519Keypair, Keypair};
use minip2p_swarm::{
    DriverError, SwarmBuilder, SwarmCore, SwarmErrorKind, SwarmEvent, SwarmTimeouts,
};
use minip2p_transport::{
    ConnectionCloseReason, ConnectionEndpoint, ConnectionId, ConnectionState, ConnectionToken,
    StreamId, Transport, TransportError, TransportEvent, UnsettledConnections,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};

const CAPPED_PROTO: &str = "/capped/1.0.0";
const ECHO_PROTO: &str = "/echo/1.0.0";
const STREAM_SEND_CAP: usize = 16;
const QUIESCE_LIMIT: usize = 512;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SwarmSimAction {
    Dial {
        from: usize,
    },
    AbortDial {
        peer: usize,
    },
    Disconnect {
        peer: usize,
    },
    OpenStream {
        peer: usize,
        capped: bool,
    },
    SendData {
        peer: usize,
        stream_idx: usize,
        len: usize,
    },
    AckData {
        peer: usize,
        stream_idx: usize,
        partial: bool,
    },
    CloseWrite {
        peer: usize,
        stream_idx: usize,
    },
    ResetStream {
        peer: usize,
        stream_idx: usize,
    },
    AbandonStream {
        peer: usize,
        stream_idx: usize,
    },
    Ping {
        peer: usize,
    },
    StepPeer {
        peer: usize,
        split_chunk: bool,
    },
    AdvanceClock {
        delta_ms: u64,
    },
    Quiesce,
}

struct SeqEntropy(u8);

impl EntropySource for SeqEntropy {
    fn fill_bytes(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        for byte in output.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

struct SimStream {
    local_write_closed: bool,
    remote_write_closed_queued: bool,
    closed_queued: bool,
    closed_emitted: bool,
    settled: bool,
    send_buf_used: usize,
    writable_armed: bool,
    unacked: usize,
    is_control: bool,
}

impl SimStream {
    fn new() -> Self {
        Self {
            local_write_closed: false,
            remote_write_closed_queued: false,
            closed_queued: false,
            closed_emitted: false,
            settled: false,
            send_buf_used: 0,
            writable_armed: false,
            unacked: 0,
            is_control: false,
        }
    }
}

struct SimConn {
    remote_conn: ConnectionId,
    outbound: bool,
    remote_addr: Multiaddr,
    connected_emitted: bool,
    closed_queued: bool,
    next_stream_id: u64,
    streams: BTreeMap<StreamId, SimStream>,
}

struct SimNetwork {
    peer_ids: [PeerId; 2],
    addrs: [Multiaddr; 2],
    listening: [Vec<Multiaddr>; 2],
    listening_rev: [u64; 2],
    next_conn_id: [u64; 2],
    next_pair_id: u64,
    conns: [BTreeMap<ConnectionId, SimConn>; 2],
    conn_pair_id: [BTreeMap<ConnectionId, u64>; 2],
    unsettled: [UnsettledConnections; 2],
    unsettled_counts: [BTreeMap<(ConnectionId, StreamId), usize>; 2],
    global_queues: [VecDeque<TransportEvent>; 2],
    conn_queues: [BTreeMap<ConnectionId, VecDeque<TransportEvent>>; 2],
    rr_cursor: [u64; 2],
    staged: [Vec<TransportEvent>; 2],
    over_ack_error: Option<String>,
}

impl SimNetwork {
    fn new(peer_ids: [PeerId; 2], addrs: [Multiaddr; 2]) -> Self {
        Self {
            peer_ids,
            addrs,
            listening: [Vec::new(), Vec::new()],
            listening_rev: [0, 0],
            next_conn_id: [1, 1],
            next_pair_id: 1,
            conns: [BTreeMap::new(), BTreeMap::new()],
            conn_pair_id: [BTreeMap::new(), BTreeMap::new()],
            unsettled: [UnsettledConnections::new(), UnsettledConnections::new()],
            unsettled_counts: [BTreeMap::new(), BTreeMap::new()],
            global_queues: [VecDeque::new(), VecDeque::new()],
            conn_queues: [BTreeMap::new(), BTreeMap::new()],
            rr_cursor: [0, 0],
            staged: [Vec::new(), Vec::new()],
            over_ack_error: None,
        }
    }

    fn push_conn_event(&mut self, peer: usize, conn_id: ConnectionId, event: TransportEvent) {
        self.conn_queues[peer]
            .entry(conn_id)
            .or_default()
            .push_back(event);
    }

    fn pending_count(&self, peer: usize) -> usize {
        self.global_queues[peer].len()
            + self.conn_queues[peer]
                .values()
                .map(VecDeque::len)
                .sum::<usize>()
    }

    fn has_pending_events(&self, peer: usize) -> bool {
        self.pending_count(peer) > 0
    }

    fn total_unacked(&self) -> usize {
        let mut total = 0usize;
        for peer in 0..2 {
            for conn in self.conns[peer].values() {
                for stream in conn.streams.values() {
                    total += stream.unacked;
                }
            }
            for count in self.unsettled_counts[peer].values() {
                total += *count;
            }
        }
        total
    }

    fn pair_id(&self, peer: usize, conn_id: ConnectionId) -> Option<u64> {
        self.conn_pair_id[peer].get(&conn_id).copied()
    }

    fn stage_one(&mut self, peer: usize, split_chunk: bool) -> bool {
        if let Some(ev) = self.global_queues[peer].pop_front() {
            self.staged[peer].push(ev);
            return true;
        }
        let cursor = self.rr_cursor[peer];
        let next_cid = self.conn_queues[peer]
            .range((
                std::ops::Bound::Excluded(ConnectionId::new(cursor)),
                std::ops::Bound::Unbounded,
            ))
            .find(|(_, q)| !q.is_empty())
            .or_else(|| self.conn_queues[peer].iter().find(|(_, q)| !q.is_empty()))
            .map(|(cid, _)| *cid);

        let Some(cid) = next_cid else {
            return false;
        };
        self.rr_cursor[peer] = cid.as_u64();

        let Some(queue) = self.conn_queues[peer].get_mut(&cid) else {
            return false;
        };
        let ev = if split_chunk {
            match queue.front_mut() {
                Some(TransportEvent::StreamData {
                    id,
                    stream_id,
                    data,
                }) if data.len() > 1 => {
                    let cut = if data.len() <= 4 { 1 } else { data.len() / 2 };
                    let head = data.slice(..cut);
                    *data = data.slice(cut..);
                    Some(TransportEvent::StreamData {
                        id: *id,
                        stream_id: *stream_id,
                        data: head,
                    })
                }
                _ => queue.pop_front(),
            }
        } else {
            queue.pop_front()
        };

        if queue.is_empty() {
            self.conn_queues[peer].remove(&cid);
        }
        if let Some(ev) = ev {
            self.staged[peer].push(ev);
            true
        } else {
            false
        }
    }

    fn drop_queued_stream_events(
        &mut self,
        peer: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        keep_stream_closed: bool,
    ) {
        let Some(queue) = self.conn_queues[peer].get_mut(&conn_id) else {
            return;
        };
        queue.retain(|ev| match ev {
            TransportEvent::StreamOpened { stream_id: s, .. }
            | TransportEvent::IncomingStream { stream_id: s, .. }
            | TransportEvent::StreamData { stream_id: s, .. }
            | TransportEvent::StreamWritable { stream_id: s, .. }
            | TransportEvent::StreamRemoteWriteClosed { stream_id: s, .. }
            | TransportEvent::StreamWriteStopped { stream_id: s, .. } => *s != stream_id,
            TransportEvent::StreamClosed { stream_id: s, .. } => {
                keep_stream_closed || *s != stream_id
            }
            _ => true,
        });
        if queue.is_empty() {
            self.conn_queues[peer].remove(&conn_id);
        }
    }

    fn drop_queued_writable(&mut self, peer: usize, conn_id: ConnectionId, stream_id: StreamId) {
        let Some(queue) = self.conn_queues[peer].get_mut(&conn_id) else {
            return;
        };
        queue.retain(|ev| {
            !matches!(
                ev,
                TransportEvent::StreamWritable {
                    id,
                    stream_id: s
                } if *id == conn_id && *s == stream_id
            )
        });
        if queue.is_empty() {
            self.conn_queues[peer].remove(&conn_id);
        }
    }

    fn release_sender_credit(
        &mut self,
        sender: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        bytes: usize,
    ) {
        let should_wake = if let Some(conn) = self.conns[sender].get_mut(&conn_id)
            && !conn.closed_queued
            && let Some(stream) = conn.streams.get_mut(&stream_id)
            && !stream.closed_queued
        {
            stream.send_buf_used = stream.send_buf_used.saturating_sub(bytes);
            if stream.writable_armed
                && !stream.local_write_closed
                && STREAM_SEND_CAP.saturating_sub(stream.send_buf_used) >= STREAM_SEND_CAP / 2
            {
                stream.writable_armed = false;
                true
            } else {
                false
            }
        } else {
            false
        };
        if should_wake {
            self.push_conn_event(
                sender,
                conn_id,
                TransportEvent::StreamWritable {
                    id: conn_id,
                    stream_id,
                },
            );
        }
    }

    fn apply_delivered(&mut self, peer: usize, event: &TransportEvent) {
        match event {
            TransportEvent::Connected { id, .. } => {
                if let Some(conn) = self.conns[peer].get_mut(id) {
                    conn.connected_emitted = true;
                }
            }
            TransportEvent::StreamData {
                id,
                stream_id,
                data,
            } => {
                if let Some(conn) = self.conns[peer].get_mut(id)
                    && let Some(stream) = conn.streams.get_mut(stream_id)
                {
                    stream.unacked += data.len();
                }
            }
            TransportEvent::StreamClosed { id, stream_id } => {
                if let Some(conn) = self.conns[peer].get_mut(id)
                    && let Some(stream) = conn.streams.get_mut(stream_id)
                {
                    stream.closed_emitted = true;
                    if stream.unacked == 0 {
                        stream.settled = true;
                    }
                }
            }
            TransportEvent::Closed { id, .. } => {
                if let Some(conn) = self.conns[peer].remove(id) {
                    let entries: Vec<(StreamId, usize)> = conn
                        .streams
                        .into_iter()
                        .filter(|(_, s)| s.unacked > 0)
                        .map(|(sid, s)| (sid, s.unacked))
                        .collect();
                    if !entries.is_empty() {
                        for &(sid, count) in &entries {
                            self.unsettled_counts[peer].insert((*id, sid), count);
                        }
                        self.unsettled[peer].insert(*id, entries);
                    }
                }
            }
            _ => {}
        }
    }
}

struct SimTransport {
    peer: usize,
    net: Arc<Mutex<SimNetwork>>,
}

impl SimTransport {
    fn new(peer: usize, net: Arc<Mutex<SimNetwork>>) -> Self {
        Self { peer, net }
    }
}

impl Transport for SimTransport {
    fn dial(&mut self, addr: &PeerAddr) -> Result<ConnectionId, TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;
        if addr.peer_id() != &net.peer_ids[other] {
            return Err(TransportError::InvalidAddress {
                context: "dial",
                reason: "unknown target peer".into(),
            });
        }
        if !net.listening[other].contains(addr.transport()) {
            return Err(TransportError::NotListening);
        }

        let local_id = ConnectionId::new(net.next_conn_id[self.peer]);
        net.next_conn_id[self.peer] += 1;
        let remote_id = ConnectionId::new(net.next_conn_id[other]);
        net.next_conn_id[other] += 1;
        let pair_id = net.next_pair_id;
        net.next_pair_id += 1;

        let mut token_bytes = [0u8; 32];
        token_bytes[..8].copy_from_slice(&pair_id.to_be_bytes());
        let token = ConnectionToken::new(token_bytes);

        let local_addr = net.addrs[self.peer].clone();
        let remote_addr = net.addrs[other].clone();
        let local_peer = net.peer_ids[self.peer];
        let remote_peer = net.peer_ids[other];

        net.conns[self.peer].insert(
            local_id,
            SimConn {
                remote_conn: remote_id,
                outbound: true,
                remote_addr: remote_addr.clone(),
                connected_emitted: false,
                closed_queued: false,
                next_stream_id: if self.peer == 0 { 2 } else { 1 },
                streams: BTreeMap::new(),
            },
        );
        net.conns[other].insert(
            remote_id,
            SimConn {
                remote_conn: local_id,
                outbound: false,
                remote_addr: local_addr.clone(),
                connected_emitted: false,
                closed_queued: false,
                next_stream_id: if other == 0 { 2 } else { 1 },
                streams: BTreeMap::new(),
            },
        );
        net.conn_pair_id[self.peer].insert(local_id, pair_id);
        net.conn_pair_id[other].insert(remote_id, pair_id);

        let mut dialer_ep = ConnectionEndpoint::with_peer_id(remote_addr, remote_peer);
        dialer_ep.set_token(token);
        net.push_conn_event(
            self.peer,
            local_id,
            TransportEvent::Connected {
                id: local_id,
                endpoint: Box::new(dialer_ep),
            },
        );

        let incoming_ep = ConnectionEndpoint::new(local_addr.clone());
        net.push_conn_event(
            other,
            remote_id,
            TransportEvent::IncomingConnection {
                id: remote_id,
                endpoint: Box::new(incoming_ep),
            },
        );
        let mut listener_ep = ConnectionEndpoint::with_peer_id(local_addr, local_peer);
        listener_ep.set_token(token);
        net.push_conn_event(
            other,
            remote_id,
            TransportEvent::Connected {
                id: remote_id,
                endpoint: Box::new(listener_ep),
            },
        );

        Ok(local_id)
    }

    fn listen(&mut self, addr: &Multiaddr) -> Result<Multiaddr, TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        if !net.listening[self.peer].contains(addr) {
            net.listening[self.peer].push(addr.clone());
            net.listening_rev[self.peer] += 1;
        }
        net.global_queues[self.peer].push_back(TransportEvent::Listening { addr: addr.clone() });
        Ok(addr.clone())
    }

    fn open_stream(&mut self, id: ConnectionId) -> Result<StreamId, TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;
        let (stream_id, remote_conn) = {
            let conn = net.conns[self.peer]
                .get_mut(&id)
                .ok_or(TransportError::ConnectionNotFound { id })?;
            if conn.closed_queued {
                return Err(TransportError::ConnectionClosed {
                    id,
                    reason: "connection closing".into(),
                });
            }
            if !conn.connected_emitted {
                return Err(TransportError::InvalidState {
                    id,
                    state: ConnectionState::Connecting,
                    expected: ConnectionState::Connected,
                });
            }
            let stream_id = StreamId::new(conn.next_stream_id);
            conn.next_stream_id += 2;
            conn.streams.insert(stream_id, SimStream::new());
            (stream_id, conn.remote_conn)
        };

        net.push_conn_event(
            self.peer,
            id,
            TransportEvent::StreamOpened { id, stream_id },
        );

        let push_remote = if let Some(rconn) = net.conns[other].get_mut(&remote_conn)
            && !rconn.closed_queued
        {
            rconn.streams.insert(stream_id, SimStream::new());
            true
        } else {
            false
        };
        if push_remote {
            net.push_conn_event(
                other,
                remote_conn,
                TransportEvent::IncomingStream {
                    id: remote_conn,
                    stream_id,
                },
            );
        }

        Ok(stream_id)
    }

    fn send_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        data: Bytes,
    ) -> Result<(), TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;
        let (remote_conn, accepted, unsent) = {
            let conn = net.conns[self.peer]
                .get_mut(&id)
                .ok_or(TransportError::ConnectionNotFound { id })?;
            if conn.closed_queued {
                return Err(TransportError::ConnectionClosed {
                    id,
                    reason: "connection closing".into(),
                });
            }
            let stream = conn
                .streams
                .get_mut(&stream_id)
                .ok_or(TransportError::StreamNotFound { id, stream_id })?;
            if stream.closed_queued || stream.closed_emitted {
                return Err(TransportError::StreamNotFound { id, stream_id });
            }
            if stream.local_write_closed {
                return Err(TransportError::StreamSendFailed {
                    id,
                    stream_id,
                    reason: "write side closed".into(),
                });
            }
            if data.is_empty() {
                return Ok(());
            }
            let avail = STREAM_SEND_CAP.saturating_sub(stream.send_buf_used);
            if avail >= data.len() {
                stream.send_buf_used += data.len();
                (conn.remote_conn, Some(data), None)
            } else if avail > 0 {
                let head = data.slice(..avail);
                let tail = data.slice(avail..);
                stream.send_buf_used += avail;
                stream.writable_armed = true;
                (conn.remote_conn, Some(head), Some(tail))
            } else {
                stream.writable_armed = true;
                (conn.remote_conn, None, Some(data))
            }
        };

        if let Some(chunk) = accepted {
            let can_deliver = net.conns[other].get(&remote_conn).is_some_and(|rconn| {
                !rconn.closed_queued
                    && rconn
                        .streams
                        .get(&stream_id)
                        .is_some_and(|rs| !rs.closed_queued && !rs.closed_emitted)
            });
            if can_deliver {
                net.push_conn_event(
                    other,
                    remote_conn,
                    TransportEvent::StreamData {
                        id: remote_conn,
                        stream_id,
                        data: chunk,
                    },
                );
            }
        }

        if let Some(unsent) = unsent {
            Err(TransportError::Full {
                id,
                stream_id,
                unsent,
            })
        } else {
            Ok(())
        }
    }

    fn close_stream_write(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
    ) -> Result<(), TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;
        let (remote_conn, emit_local_close) = {
            let conn = net.conns[self.peer]
                .get_mut(&id)
                .ok_or(TransportError::ConnectionNotFound { id })?;
            if conn.closed_queued {
                return Err(TransportError::ConnectionClosed {
                    id,
                    reason: "connection closing".into(),
                });
            }
            let stream = conn
                .streams
                .get_mut(&stream_id)
                .ok_or(TransportError::StreamNotFound { id, stream_id })?;
            if stream.closed_queued || stream.closed_emitted {
                return Err(TransportError::StreamNotFound { id, stream_id });
            }
            if stream.local_write_closed {
                return Err(TransportError::StreamCloseWriteFailed {
                    id,
                    stream_id,
                    reason: "write side already closed".into(),
                });
            }
            stream.local_write_closed = true;
            stream.writable_armed = false;
            let emit_close = stream.remote_write_closed_queued && !stream.closed_queued;
            if emit_close {
                stream.closed_queued = true;
            }
            (conn.remote_conn, emit_close)
        };

        net.drop_queued_writable(self.peer, id, stream_id);
        if emit_local_close {
            net.push_conn_event(
                self.peer,
                id,
                TransportEvent::StreamClosed { id, stream_id },
            );
        }

        let (send_fin, send_remote_close) = if let Some(rconn) =
            net.conns[other].get_mut(&remote_conn)
            && !rconn.closed_queued
            && let Some(rstream) = rconn.streams.get_mut(&stream_id)
            && !rstream.closed_queued
            && !rstream.closed_emitted
            && !rstream.remote_write_closed_queued
        {
            rstream.remote_write_closed_queued = true;
            let close_both = rstream.local_write_closed;
            if close_both {
                rstream.closed_queued = true;
            }
            (true, close_both)
        } else {
            (false, false)
        };

        if send_fin {
            net.push_conn_event(
                other,
                remote_conn,
                TransportEvent::StreamRemoteWriteClosed {
                    id: remote_conn,
                    stream_id,
                },
            );
        }
        if send_remote_close {
            net.push_conn_event(
                other,
                remote_conn,
                TransportEvent::StreamClosed {
                    id: remote_conn,
                    stream_id,
                },
            );
        }

        Ok(())
    }

    fn reset_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
    ) -> Result<(), TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;

        if !net.conns[self.peer].contains_key(&id) {
            if net.unsettled[self.peer].abandon(id, stream_id) {
                net.unsettled_counts[self.peer].remove(&(id, stream_id));
                return Ok(());
            }
            return Err(TransportError::ConnectionNotFound { id });
        }

        let (conn_closing, remote_conn, emit_local_close) = {
            let conn = net.conns[self.peer].get_mut(&id).expect("checked");
            let Some(stream) = conn.streams.get_mut(&stream_id) else {
                return if conn.closed_queued {
                    Ok(())
                } else {
                    Err(TransportError::StreamNotFound { id, stream_id })
                };
            };
            stream.unacked = 0;
            stream.settled = true;
            stream.local_write_closed = true;
            stream.writable_armed = false;
            if conn.closed_queued {
                (true, conn.remote_conn, false)
            } else {
                let emit = !stream.closed_queued && !stream.closed_emitted;
                if emit {
                    stream.closed_queued = true;
                }
                (false, conn.remote_conn, emit)
            }
        };

        net.drop_queued_stream_events(self.peer, id, stream_id, true);
        if conn_closing {
            return Ok(());
        }

        if emit_local_close {
            net.push_conn_event(
                self.peer,
                id,
                TransportEvent::StreamClosed { id, stream_id },
            );
        }

        let emit_remote_close = if let Some(rconn) = net.conns[other].get_mut(&remote_conn)
            && !rconn.closed_queued
            && let Some(rstream) = rconn.streams.get_mut(&stream_id)
            && !rstream.closed_queued
            && !rstream.closed_emitted
        {
            rstream.local_write_closed = true;
            rstream.remote_write_closed_queued = true;
            rstream.writable_armed = false;
            rstream.closed_queued = true;
            true
        } else {
            false
        };

        if emit_remote_close {
            net.drop_queued_writable(other, remote_conn, stream_id);
            if let Some(queue) = net.conn_queues[other].get_mut(&remote_conn) {
                queue.retain(|ev| {
                    !matches!(
                        ev,
                        TransportEvent::StreamOpened { stream_id: s, .. } if *s == stream_id
                    )
                });
            }
            net.push_conn_event(
                other,
                remote_conn,
                TransportEvent::StreamClosed {
                    id: remote_conn,
                    stream_id,
                },
            );
        }

        Ok(())
    }

    fn ack_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        bytes: usize,
    ) -> Result<(), TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;

        if let Some(conn) = net.conns[self.peer].get_mut(&id) {
            let remote_conn = conn.remote_conn;
            let Some(stream) = conn.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            if stream.settled {
                return Ok(());
            }
            if bytes > stream.unacked {
                let err = TransportError::AckExceedsDelivered {
                    id,
                    stream_id,
                    acked: bytes,
                    unacked: stream.unacked,
                };
                if net.over_ack_error.is_none() {
                    net.over_ack_error = Some(format!("peer {}: {err}", self.peer));
                }
                return Err(err);
            }
            stream.unacked -= bytes;
            let closed = stream.closed_emitted;
            if closed && stream.unacked == 0 {
                stream.settled = true;
            }
            if bytes > 0 && !closed {
                net.release_sender_credit(other, remote_conn, stream_id, bytes);
            }
            return Ok(());
        }

        match net.unsettled[self.peer].ack(id, stream_id, bytes) {
            Ok(true) => {
                if let Some(entry) = net.unsettled_counts[self.peer].get_mut(&(id, stream_id)) {
                    *entry -= bytes;
                    if *entry == 0 {
                        net.unsettled_counts[self.peer].remove(&(id, stream_id));
                    }
                }
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(err) => {
                if net.over_ack_error.is_none() {
                    net.over_ack_error = Some(format!("peer {} (unsettled): {err}", self.peer));
                }
                Err(err)
            }
        }
    }

    fn set_control_stream(&mut self, id: ConnectionId, stream_id: StreamId, control: bool) {
        let mut net = self.net.lock().expect("sim network lock");
        if let Some(conn) = net.conns[self.peer].get_mut(&id)
            && let Some(stream) = conn.streams.get_mut(&stream_id)
        {
            stream.is_control = control;
        }
    }

    fn close(&mut self, id: ConnectionId) -> Result<(), TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let other = 1 - self.peer;
        let remote_conn = {
            let Some(conn) = net.conns[self.peer].get_mut(&id) else {
                return Err(TransportError::ConnectionNotFound { id });
            };
            conn.closed_queued = true;
            conn.remote_conn
        };

        net.conn_queues[self.peer].remove(&id);
        net.push_conn_event(
            self.peer,
            id,
            TransportEvent::Closed {
                id,
                reason: ConnectionCloseReason::Local,
            },
        );

        let notify_remote = if let Some(rconn) = net.conns[other].get_mut(&remote_conn)
            && !rconn.closed_queued
        {
            rconn.closed_queued = true;
            true
        } else {
            false
        };
        if notify_remote {
            net.push_conn_event(
                other,
                remote_conn,
                TransportEvent::Closed {
                    id: remote_conn,
                    reason: ConnectionCloseReason::Remote { code: 0 },
                },
            );
        }

        Ok(())
    }

    fn poll(&mut self, _now: Now) -> Result<Vec<TransportEvent>, TransportError> {
        let mut net = self.net.lock().expect("sim network lock");
        let events = std::mem::take(&mut net.staged[self.peer]);
        for event in &events {
            net.apply_delivered(self.peer, event);
        }
        Ok(events)
    }

    fn local_addresses(&self) -> Vec<Multiaddr> {
        let net = self.net.lock().expect("sim network lock");
        net.listening[self.peer].clone()
    }

    fn local_addresses_revision(&self) -> Option<u64> {
        let net = self.net.lock().expect("sim network lock");
        Some(net.listening_rev[self.peer])
    }

    fn active_inbound_connection_sources(&self) -> Vec<Multiaddr> {
        let net = self.net.lock().expect("sim network lock");
        net.conns[self.peer]
            .values()
            .filter(|conn| !conn.outbound)
            .map(|conn| conn.remote_addr.clone())
            .collect()
    }
}

#[derive(Default)]
struct StreamTrack {
    ready: bool,
    closed: bool,
    conn_ended: bool,
    abandoned: bool,
    local_write_closed: bool,
    remote_write_closed: bool,
    write_stopped: bool,
    stream_closed_event: bool,
    app_unacked: usize,
    held_tail: Bytes,
    writable_notified: bool,
    next_byte_seq: u8,
}

#[derive(Default)]
struct LogicalStream {
    sent: [Vec<u8>; 2],
    recv: [Vec<u8>; 2],
    remote_fin_seen: [bool; 2],
    tainted: bool,
}

struct PeerNode {
    peer_id: PeerId,
    swarm: SwarmCore<SimTransport, SeqEntropy>,
    pending_dials: VecDeque<ConnectionId>,
    seen_conns: BTreeSet<ConnectionId>,
    streams: BTreeMap<(ConnectionId, StreamId), StreamTrack>,
    admitted_capped: BTreeSet<(ConnectionId, StreamId)>,
}

impl PeerNode {
    fn ready_writable_streams(&self) -> Vec<(ConnectionId, StreamId)> {
        self.streams
            .iter()
            .filter(|(_, s)| {
                s.ready && !s.closed && !s.abandoned && !s.local_write_closed && !s.write_stopped
            })
            .map(|(k, _)| *k)
            .collect()
    }

    fn ready_live_streams(&self) -> Vec<(ConnectionId, StreamId)> {
        self.streams
            .iter()
            .filter(|(_, s)| s.ready && !s.closed && !s.abandoned)
            .map(|(k, _)| *k)
            .collect()
    }

    fn ackable_streams(&self) -> Vec<(ConnectionId, StreamId)> {
        self.streams
            .iter()
            .filter(|(_, s)| s.app_unacked > 0 && !s.abandoned)
            .map(|(k, _)| *k)
            .collect()
    }

    fn abandonable_streams(&self) -> Vec<(ConnectionId, StreamId)> {
        self.streams
            .iter()
            .filter(|(_, s)| !s.abandoned && (!s.closed || (s.conn_ended && s.app_unacked > 0)))
            .map(|(k, _)| *k)
            .collect()
    }

    fn live_user_streams_count(&self) -> usize {
        self.streams
            .values()
            .filter(|s| !s.closed && !s.abandoned)
            .count()
    }

    fn total_app_unacked(&self) -> usize {
        self.streams.values().map(|s| s.app_unacked).sum()
    }
}

pub struct SwarmNet {
    clock: ManualClock,
    net: Arc<Mutex<SimNetwork>>,
    peer_addrs: [PeerAddr; 2],
    peers: [PeerNode; 2],
    logical_streams: BTreeMap<(u64, StreamId), LogicalStream>,
    cap_violation: Option<String>,
    lifecycle_violation: Option<String>,
    bytes_violation: Option<String>,
    livelock_violation: Option<String>,
}

impl SwarmNet {
    pub fn new() -> Self {
        let key0: Keypair = Ed25519Keypair::from_secret_key_bytes([1; 32]).into();
        let key1: Keypair = Ed25519Keypair::from_secret_key_bytes([2; 32]).into();
        let peer_ids = [key0.peer_id(), key1.peer_id()];
        let addr0: Multiaddr = "/ip4/127.0.0.1/tcp/10001".parse().expect("addr0");
        let addr1: Multiaddr = "/ip4/127.0.0.1/tcp/10002".parse().expect("addr1");
        let addrs = [addr0.clone(), addr1.clone()];
        let peer_addrs = [
            PeerAddr::new(addr0, peer_ids[0]).expect("peer_addr0"),
            PeerAddr::new(addr1, peer_ids[1]).expect("peer_addr1"),
        ];

        let net = Arc::new(Mutex::new(SimNetwork::new(peer_ids, addrs.clone())));
        let timeouts = SwarmTimeouts {
            negotiation_ms: 5_000,
            identify_ms: 5_000,
            ping_ms: 2_000,
        };

        let build_peer = |idx: usize, key: &Keypair, entropy_seed: u8| {
            let transport = SimTransport::new(idx, Arc::clone(&net));
            let mut swarm = SwarmBuilder::new(key)
                .protocol_with_inbound_limit(CAPPED_PROTO, NonZeroUsize::new(1).expect("non-zero"))
                .protocol(ECHO_PROTO)
                .timeouts(timeouts)
                .simultaneous_dial_window_ms(2_000)
                .build_core(transport, SeqEntropy(entropy_seed))
                .expect("build swarm core");
            swarm.listen(&addrs[idx]).expect("listen");
            PeerNode {
                peer_id: key.peer_id(),
                swarm,
                pending_dials: VecDeque::new(),
                seen_conns: BTreeSet::new(),
                streams: BTreeMap::new(),
                admitted_capped: BTreeSet::new(),
            }
        };

        let peers = [build_peer(0, &key0, 1), build_peer(1, &key1, 101)];
        let mut sim = Self {
            clock: ManualClock::new(Now::from_millis(0)),
            net,
            peer_addrs,
            peers,
            logical_streams: BTreeMap::new(),
            cap_violation: None,
            lifecycle_violation: None,
            bytes_violation: None,
            livelock_violation: None,
        };
        sim.quiesce();
        sim
    }

    fn now(&mut self) -> Now {
        self.clock.now()
    }

    fn now_ms(&self) -> u64 {
        let mut c = self.clock;
        c.now().monotonic_ms
    }

    fn record_lifecycle(&mut self, msg: String) {
        if self.lifecycle_violation.is_none() {
            self.lifecycle_violation = Some(msg);
        }
    }

    fn record_cap(&mut self, msg: String) {
        if self.cap_violation.is_none() {
            self.cap_violation = Some(msg);
        }
    }

    fn record_bytes(&mut self, msg: String) {
        if self.bytes_violation.is_none() {
            self.bytes_violation = Some(msg);
        }
    }

    fn taint_pair(&mut self, peer: usize, conn_id: ConnectionId) {
        let pair_id = self.net.lock().expect("lock").pair_id(peer, conn_id);
        if let Some(pid) = pair_id {
            for ((p, _), ls) in &mut self.logical_streams {
                if *p == pid {
                    ls.tainted = true;
                }
            }
        }
    }

    fn taint_stream(&mut self, peer: usize, conn_id: ConnectionId, stream_id: StreamId) {
        let pair_id = self.net.lock().expect("lock").pair_id(peer, conn_id);
        if let Some(pid) = pair_id {
            self.logical_streams
                .entry((pid, stream_id))
                .or_default()
                .tainted = true;
        }
    }

    fn drain_buffered(&mut self, peer: usize) {
        let events = self.peers[peer].swarm.take_buffered_events();
        self.process_events(peer, events);
    }

    fn poll_peer(&mut self, peer: usize) {
        let now = self.now();
        let events = self.peers[peer].swarm.poll(now).expect("swarm poll");
        self.process_events(peer, events);

        if self.peers[peer].swarm.next_deadline(now) == Some(Deadline::IMMEDIATE) {
            let events = self.peers[peer].swarm.poll(now).expect("swarm poll retry");
            self.process_events(peer, events);
        }
        let has_pending = self.net.lock().expect("lock").has_pending_events(peer);
        if !has_pending
            && self.peers[peer].swarm.next_deadline(now) == Some(Deadline::IMMEDIATE)
            && self.livelock_violation.is_none()
        {
            self.livelock_violation = Some(format!(
                "peer {peer} stayed at Deadline::IMMEDIATE after polling with no pending events"
            ));
        }
    }

    fn process_events(&mut self, peer: usize, events: Vec<SwarmEvent>) {
        for event in events {
            match event {
                SwarmEvent::ConnectionEstablished { conn_id, .. } => {
                    self.peers[peer].seen_conns.insert(conn_id);
                    self.peers[peer].pending_dials.retain(|c| *c != conn_id);
                }
                SwarmEvent::DialFailed { conn_id, .. } => {
                    self.peers[peer].seen_conns.insert(conn_id);
                    self.peers[peer].pending_dials.retain(|c| *c != conn_id);
                }
                SwarmEvent::ConnectionClosed { conn_id, .. } => {
                    self.peers[peer].seen_conns.insert(conn_id);
                    self.peers[peer].pending_dials.retain(|c| *c != conn_id);
                    self.peers[peer]
                        .admitted_capped
                        .retain(|(c, _)| *c != conn_id);
                    for ((c, _), track) in &mut self.peers[peer].streams {
                        if *c == conn_id {
                            track.closed = true;
                            track.conn_ended = true;
                            track.held_tail = Bytes::new();
                        }
                    }
                    self.taint_pair(peer, conn_id);
                }
                SwarmEvent::ConnectionReplaced { old, new, .. } => {
                    self.peers[peer].seen_conns.insert(old);
                    self.peers[peer].seen_conns.insert(new);
                    self.peers[peer]
                        .pending_dials
                        .retain(|c| *c != old && *c != new);
                    self.peers[peer].admitted_capped.retain(|(c, _)| *c != old);
                    for ((c, _), track) in &mut self.peers[peer].streams {
                        if *c == old {
                            track.closed = true;
                            track.conn_ended = true;
                            track.held_tail = Bytes::new();
                        }
                    }
                    self.taint_pair(peer, old);
                }
                SwarmEvent::StreamReady {
                    conn_id,
                    stream_id,
                    protocol_id,
                    initiated_locally,
                    ..
                } => {
                    let key = (conn_id, stream_id);
                    let mut lifecycle_err = None;
                    {
                        let entry = self.peers[peer].streams.entry(key).or_default();
                        if entry.ready {
                            lifecycle_err = Some(format!(
                                "peer {peer} duplicate StreamReady on {conn_id}/{stream_id}"
                            ));
                        } else if entry.abandoned {
                            lifecycle_err = Some(format!(
                                "peer {peer} StreamReady after abandon on {conn_id}/{stream_id}"
                            ));
                        } else if entry.closed {
                            lifecycle_err = Some(format!(
                                "peer {peer} StreamReady after close on {conn_id}/{stream_id}"
                            ));
                        }
                        entry.ready = true;
                    }
                    if let Some(msg) = lifecycle_err {
                        self.record_lifecycle(msg);
                    }

                    if !initiated_locally && protocol_id == CAPPED_PROTO {
                        self.peers[peer].admitted_capped.insert(key);
                        let active = self.peers[peer].admitted_capped.len();
                        if active > 1 {
                            self.record_cap(format!(
                                "peer {peer} admitted {active} concurrent inbound {CAPPED_PROTO} streams"
                            ));
                        }
                    }
                }
                SwarmEvent::StreamData {
                    conn_id,
                    stream_id,
                    data,
                    ..
                } => {
                    let key = (conn_id, stream_id);
                    let invalid = match self.peers[peer].streams.get_mut(&key) {
                        Some(s) if s.ready && !s.closed && !s.abandoned => {
                            s.app_unacked += data.len();
                            None
                        }
                        Some(s) => Some(format!(
                            "peer {peer} StreamData in invalid state (ready={}, closed={}, abandoned={}) on {conn_id}/{stream_id}",
                            s.ready, s.closed, s.abandoned
                        )),
                        None => Some(format!(
                            "peer {peer} StreamData before StreamReady on {conn_id}/{stream_id}"
                        )),
                    };
                    if let Some(msg) = invalid {
                        self.record_lifecycle(msg);
                    }

                    let pair_id = self.net.lock().expect("lock").pair_id(peer, conn_id);
                    if let Some(pid) = pair_id {
                        let bytes_err = {
                            let ls = self.logical_streams.entry((pid, stream_id)).or_default();
                            ls.recv[peer].extend_from_slice(&data);
                            if !ls.tainted && !ls.sent[1 - peer].starts_with(&ls.recv[peer]) {
                                Some(format!(
                                    "peer {peer} recv mismatch on pair {pid}/{stream_id}: recv={} bytes not prefix of sent={} bytes",
                                    ls.recv[peer].len(),
                                    ls.sent[1 - peer].len()
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(msg) = bytes_err {
                            self.record_bytes(msg);
                        }
                    }
                }
                SwarmEvent::StreamWritable {
                    conn_id, stream_id, ..
                } => {
                    let key = (conn_id, stream_id);
                    let invalid = match self.peers[peer].streams.get_mut(&key) {
                        Some(s)
                            if s.ready
                                && !s.closed
                                && !s.abandoned
                                && !s.local_write_closed
                                && !s.write_stopped =>
                        {
                            s.writable_notified = true;
                            None
                        }
                        Some(s) => Some(format!(
                            "peer {peer} StreamWritable in invalid state (ready={}, closed={}, abandoned={}, local_write_closed={}, write_stopped={}) on {conn_id}/{stream_id}",
                            s.ready, s.closed, s.abandoned, s.local_write_closed, s.write_stopped
                        )),
                        None => Some(format!(
                            "peer {peer} StreamWritable before StreamReady on {conn_id}/{stream_id}"
                        )),
                    };
                    if let Some(msg) = invalid {
                        self.record_lifecycle(msg);
                    }
                }
                SwarmEvent::StreamRemoteWriteClosed {
                    conn_id, stream_id, ..
                } => {
                    let key = (conn_id, stream_id);
                    let invalid = match self.peers[peer].streams.get_mut(&key) {
                        Some(s)
                            if s.ready && !s.closed && !s.abandoned && !s.remote_write_closed =>
                        {
                            s.remote_write_closed = true;
                            None
                        }
                        Some(s) => Some(format!(
                            "peer {peer} StreamRemoteWriteClosed invalid (ready={}, closed={}, abandoned={}, dup={}) on {conn_id}/{stream_id}",
                            s.ready, s.closed, s.abandoned, s.remote_write_closed
                        )),
                        None => Some(format!(
                            "peer {peer} StreamRemoteWriteClosed before StreamReady on {conn_id}/{stream_id}"
                        )),
                    };
                    if let Some(msg) = invalid {
                        self.record_lifecycle(msg);
                    }

                    let pair_id = self.net.lock().expect("lock").pair_id(peer, conn_id);
                    if let Some(pid) = pair_id {
                        let bytes_err = {
                            let ls = self.logical_streams.entry((pid, stream_id)).or_default();
                            ls.remote_fin_seen[peer] = true;
                            if !ls.tainted && ls.recv[peer] != ls.sent[1 - peer] {
                                Some(format!(
                                    "peer {peer} EOF mismatch on pair {pid}/{stream_id}: recv={} bytes != sent={} bytes",
                                    ls.recv[peer].len(),
                                    ls.sent[1 - peer].len()
                                ))
                            } else {
                                None
                            }
                        };
                        if let Some(msg) = bytes_err {
                            self.record_bytes(msg);
                        }
                    }
                }
                SwarmEvent::StreamWriteStopped {
                    conn_id, stream_id, ..
                } => {
                    let key = (conn_id, stream_id);
                    let invalid = match self.peers[peer].streams.get_mut(&key) {
                        Some(s) if s.ready && !s.closed && !s.abandoned && !s.write_stopped => {
                            s.write_stopped = true;
                            s.held_tail = Bytes::new();
                            None
                        }
                        Some(s) => Some(format!(
                            "peer {peer} StreamWriteStopped invalid (ready={}, closed={}, abandoned={}, dup={}) on {conn_id}/{stream_id}",
                            s.ready, s.closed, s.abandoned, s.write_stopped
                        )),
                        None => Some(format!(
                            "peer {peer} StreamWriteStopped before StreamReady on {conn_id}/{stream_id}"
                        )),
                    };
                    if let Some(msg) = invalid {
                        self.record_lifecycle(msg);
                    }
                    self.taint_stream(peer, conn_id, stream_id);
                }
                SwarmEvent::StreamClosed {
                    conn_id, stream_id, ..
                } => {
                    let key = (conn_id, stream_id);
                    let mut clean_fin = false;
                    let invalid = match self.peers[peer].streams.get_mut(&key) {
                        Some(s)
                            if s.ready && !s.closed && !s.abandoned && !s.stream_closed_event =>
                        {
                            clean_fin = s.local_write_closed && s.remote_write_closed;
                            s.stream_closed_event = true;
                            s.closed = true;
                            s.held_tail = Bytes::new();
                            None
                        }
                        Some(s) => Some(format!(
                            "peer {peer} StreamClosed invalid (ready={}, closed={}, abandoned={}, dup={}) on {conn_id}/{stream_id}",
                            s.ready, s.closed, s.abandoned, s.stream_closed_event
                        )),
                        None => Some(format!(
                            "peer {peer} StreamClosed before StreamReady on {conn_id}/{stream_id}"
                        )),
                    };
                    if let Some(msg) = invalid {
                        self.record_lifecycle(msg);
                    }
                    self.peers[peer].admitted_capped.remove(&key);
                    if !clean_fin {
                        self.taint_stream(peer, conn_id, stream_id);
                    }
                }
                SwarmEvent::Error(err) => {
                    if let (Some(conn_id), Some(stream_id)) = (err.conn_id, err.stream_id)
                        && matches!(
                            err.kind,
                            SwarmErrorKind::OpenStreamFailed
                                | SwarmErrorKind::Multistream
                                | SwarmErrorKind::UnsupportedProtocol
                        )
                    {
                        if let Some(track) = self.peers[peer].streams.get_mut(&(conn_id, stream_id))
                            && !track.ready
                        {
                            track.closed = true;
                        }
                        self.taint_stream(peer, conn_id, stream_id);
                    }
                }
                _ => {}
            }
        }
    }

    pub fn apply(&mut self, action: SwarmSimAction) {
        match action {
            SwarmSimAction::Dial { from } => {
                let peer = from % 2;
                let target = self.peer_addrs[1 - peer].clone();
                if let Ok(cid) = self.peers[peer].swarm.dial(&target) {
                    self.peers[peer].seen_conns.insert(cid);
                    self.peers[peer].pending_dials.push_back(cid);
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::AbortDial { peer } => {
                let peer = peer % 2;
                if let Some(cid) = self.peers[peer].pending_dials.pop_front() {
                    let _ = self.peers[peer].swarm.abort_dial(cid);
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::Disconnect { peer } => {
                let peer = peer % 2;
                let other = self.peers[1 - peer].peer_id;
                let now_ms = self.now_ms();
                if let Some(cid) = self.peers[peer].swarm.connection_id(&other) {
                    self.taint_pair(peer, cid);
                }
                let _ = self.peers[peer].swarm.disconnect(&other, now_ms);
                self.drain_buffered(peer);
            }
            SwarmSimAction::OpenStream { peer, capped } => {
                let peer = peer % 2;
                let other = self.peers[1 - peer].peer_id;
                let proto = if capped { CAPPED_PROTO } else { ECHO_PROTO };
                let now_ms = self.now_ms();
                if let Ok((conn_id, stream_id)) =
                    self.peers[peer].swarm.open_stream(&other, proto, now_ms)
                {
                    self.peers[peer]
                        .streams
                        .entry((conn_id, stream_id))
                        .or_default();
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::SendData {
                peer,
                stream_idx,
                len,
            } => {
                let peer = peer % 2;
                let candidates = self.peers[peer].ready_writable_streams();
                if candidates.is_empty() {
                    return;
                }
                let (conn_id, stream_id) = candidates[stream_idx % candidates.len()];
                let other = self.peers[1 - peer].peer_id;
                let now_ms = self.now_ms();

                let payload = {
                    let track = self.peers[peer]
                        .streams
                        .get_mut(&(conn_id, stream_id))
                        .expect("candidate exists");
                    if !track.held_tail.is_empty() {
                        std::mem::take(&mut track.held_tail)
                    } else {
                        let count = len.clamp(1, 64);
                        let mut buf = Vec::with_capacity(count);
                        for _ in 0..count {
                            buf.push(track.next_byte_seq);
                            track.next_byte_seq = track.next_byte_seq.wrapping_add(1);
                        }
                        Bytes::from(buf)
                    }
                };

                let res = self.peers[peer].swarm.send_stream(
                    &other,
                    conn_id,
                    stream_id,
                    payload.clone(),
                    now_ms,
                );
                let pair_id = self.net.lock().expect("lock").pair_id(peer, conn_id);
                match res {
                    Ok(()) => {
                        if let Some(pid) = pair_id {
                            self.logical_streams
                                .entry((pid, stream_id))
                                .or_default()
                                .sent[peer]
                                .extend_from_slice(&payload);
                        }
                    }
                    Err(DriverError::Full { unsent, .. }) => {
                        let accepted_len = payload.len().saturating_sub(unsent.len());
                        if accepted_len > 0
                            && let Some(pid) = pair_id
                        {
                            self.logical_streams
                                .entry((pid, stream_id))
                                .or_default()
                                .sent[peer]
                                .extend_from_slice(&payload[..accepted_len]);
                        }
                        if let Some(track) = self.peers[peer].streams.get_mut(&(conn_id, stream_id))
                        {
                            track.held_tail = unsent;
                            track.writable_notified = false;
                        }
                    }
                    Err(err) => {
                        if err.is_stream_gone()
                            && let Some(track) =
                                self.peers[peer].streams.get_mut(&(conn_id, stream_id))
                        {
                            track.held_tail = Bytes::new();
                        }
                    }
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::AckData {
                peer,
                stream_idx,
                partial,
            } => {
                let peer = peer % 2;
                let candidates = self.peers[peer].ackable_streams();
                if candidates.is_empty() {
                    return;
                }
                let (conn_id, stream_id) = candidates[stream_idx % candidates.len()];
                let unacked = self.peers[peer]
                    .streams
                    .get(&(conn_id, stream_id))
                    .map(|s| s.app_unacked)
                    .unwrap_or(0);
                if unacked == 0 {
                    return;
                }
                let ack_bytes = if partial && unacked > 1 {
                    (unacked / 2).max(1)
                } else {
                    unacked
                };
                if self.peers[peer]
                    .swarm
                    .ack_stream(conn_id, stream_id, ack_bytes)
                    .is_ok()
                    && let Some(track) = self.peers[peer].streams.get_mut(&(conn_id, stream_id))
                {
                    track.app_unacked -= ack_bytes;
                }
            }
            SwarmSimAction::CloseWrite { peer, stream_idx } => {
                let peer = peer % 2;
                let candidates = self.peers[peer].ready_writable_streams();
                if candidates.is_empty() {
                    return;
                }
                let (conn_id, stream_id) = candidates[stream_idx % candidates.len()];
                let other = self.peers[1 - peer].peer_id;
                let now_ms = self.now_ms();
                if self.peers[peer]
                    .swarm
                    .close_stream_write(&other, conn_id, stream_id, now_ms)
                    .is_ok()
                    && let Some(track) = self.peers[peer].streams.get_mut(&(conn_id, stream_id))
                {
                    track.local_write_closed = true;
                    track.held_tail = Bytes::new();
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::ResetStream { peer, stream_idx } => {
                let peer = peer % 2;
                let candidates = self.peers[peer].ready_live_streams();
                if candidates.is_empty() {
                    return;
                }
                let (conn_id, stream_id) = candidates[stream_idx % candidates.len()];
                let other = self.peers[1 - peer].peer_id;
                let now_ms = self.now_ms();
                if self.peers[peer]
                    .swarm
                    .reset_stream(&other, conn_id, stream_id, now_ms)
                    .is_ok()
                {
                    if let Some(track) = self.peers[peer].streams.get_mut(&(conn_id, stream_id)) {
                        track.local_write_closed = true;
                        track.held_tail = Bytes::new();
                        track.app_unacked = 0;
                    }
                    self.taint_stream(peer, conn_id, stream_id);
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::AbandonStream { peer, stream_idx } => {
                let peer = peer % 2;
                let candidates = self.peers[peer].abandonable_streams();
                if candidates.is_empty() {
                    return;
                }
                let (conn_id, stream_id) = candidates[stream_idx % candidates.len()];
                let other = self.peers[1 - peer].peer_id;
                let now_ms = self.now_ms();
                let conn_ended = self.peers[peer]
                    .streams
                    .get(&(conn_id, stream_id))
                    .is_some_and(|s| s.conn_ended);

                let res = if conn_ended {
                    self.peers[peer]
                        .swarm
                        .abandon_ended_stream(conn_id, stream_id, now_ms)
                } else {
                    self.peers[peer]
                        .swarm
                        .abandon_stream(&other, conn_id, stream_id, now_ms)
                };

                if res.is_ok() {
                    if let Some(track) = self.peers[peer].streams.get_mut(&(conn_id, stream_id)) {
                        track.abandoned = true;
                        track.closed = true;
                        track.local_write_closed = true;
                        track.app_unacked = 0;
                        track.held_tail = Bytes::new();
                    }
                    self.peers[peer]
                        .admitted_capped
                        .remove(&(conn_id, stream_id));
                    self.taint_stream(peer, conn_id, stream_id);
                }
                self.drain_buffered(peer);
            }
            SwarmSimAction::Ping { peer } => {
                let peer = peer % 2;
                let other = self.peers[1 - peer].peer_id;
                let now_ms = self.now_ms();
                let _ = self.peers[peer].swarm.ping(&other, now_ms);
                self.drain_buffered(peer);
            }
            SwarmSimAction::StepPeer { peer, split_chunk } => {
                let peer = peer % 2;
                self.net.lock().expect("lock").stage_one(peer, split_chunk);
                self.poll_peer(peer);
            }
            SwarmSimAction::AdvanceClock { delta_ms } => {
                let next = self.now_ms().saturating_add(delta_ms);
                self.clock.set(Now::from_millis(next));
                self.poll_peer(0);
                self.poll_peer(1);
            }
            SwarmSimAction::Quiesce => {
                self.quiesce();
            }
        }
    }

    pub fn quiesce(&mut self) {
        for _ in 0..QUIESCE_LIMIT {
            let mut progressed = false;
            for peer in 0..2 {
                let staged = self.net.lock().expect("lock").stage_one(peer, false);
                if staged {
                    self.poll_peer(peer);
                    progressed = true;
                }
            }
            if !progressed {
                self.poll_peer(0);
                self.poll_peer(1);
                let any_left = {
                    let net = self.net.lock().expect("lock");
                    net.has_pending_events(0) || net.has_pending_events(1)
                };
                if !any_left {
                    break;
                }
            }
        }
    }

    pub fn check_invariants(&self) -> Result<(), Failure> {
        {
            let net = self.net.lock().expect("lock");
            if let Some(err) = &net.over_ack_error {
                return Err(Failure::assert("no-over-ack", err.clone()));
            }
            let total_pending = net.pending_count(0) + net.pending_count(1);
            let live_streams =
                self.peers[0].live_user_streams_count() + self.peers[1].live_user_streams_count();
            let app_unacked = self.peers[0].total_app_unacked() + self.peers[1].total_app_unacked();
            let buffered = self.peers[0].swarm.buffered_events().count()
                + self.peers[1].swarm.buffered_events().count();
            if total_pending == 0 && live_streams == 0 && app_unacked == 0 && buffered == 0 {
                let total_unacked = net.total_unacked();
                if total_unacked != 0 {
                    return Err(Failure::assert(
                        "no-over-ack",
                        format!(
                            "idle/settled peers still have {total_unacked} unacked transport bytes"
                        ),
                    ));
                }
            }
        }

        for peer in 0..2 {
            let other = self.peers[1 - peer].peer_id;
            let swarm = &self.peers[peer].swarm;
            let established: Vec<(ConnectionId, PeerId)> = swarm
                .established_connections()
                .map(|(cid, pid)| (cid, *pid))
                .collect();
            if established.len() > 1 {
                return Err(Failure::assert(
                    "connection-slot-consistency",
                    format!(
                        "peer {peer} has {} established connections",
                        established.len()
                    ),
                ));
            }
            let connected = swarm.is_peer_connected(&other);
            let conn_id = swarm.connection_id(&other);
            if connected != conn_id.is_some() {
                return Err(Failure::assert(
                    "connection-slot-consistency",
                    format!(
                        "peer {peer} is_peer_connected={connected} disagrees with connection_id={conn_id:?}"
                    ),
                ));
            }
            if let Some(cid) = conn_id {
                if swarm.connection_peer(cid) != Some(&other) {
                    return Err(Failure::assert(
                        "connection-slot-consistency",
                        format!("peer {peer} connection_peer({cid}) != Some({other})"),
                    ));
                }
                if established != vec![(cid, other)] {
                    return Err(Failure::assert(
                        "connection-slot-consistency",
                        format!(
                            "peer {peer} established_connections {established:?} != [({cid}, {other})]"
                        ),
                    ));
                }
            } else if !established.is_empty() {
                return Err(Failure::assert(
                    "connection-slot-consistency",
                    format!(
                        "peer {peer} connection_id is None but established_connections={established:?}"
                    ),
                ));
            }
            for &seen in &self.peers[peer].seen_conns {
                if Some(seen) != conn_id && swarm.connection_peer(seen).is_some() {
                    return Err(Failure::assert(
                        "connection-slot-consistency",
                        format!("peer {peer} stale conn {seen} still reports connection_peer"),
                    ));
                }
            }
        }

        if let Some(err) = &self.cap_violation {
            return Err(Failure::assert("inbound-cap-respected", err.clone()));
        }
        for peer in 0..2 {
            let active = self.peers[peer].admitted_capped.len();
            if active > 1 {
                return Err(Failure::assert(
                    "inbound-cap-respected",
                    format!("peer {peer} has {active} active admitted {CAPPED_PROTO} streams"),
                ));
            }
        }

        if let Some(err) = &self.lifecycle_violation {
            return Err(Failure::assert("stream-lifecycle-valid", err.clone()));
        }

        if let Some(err) = &self.bytes_violation {
            return Err(Failure::assert("reliable-bytes", err.clone()));
        }
        for ((pair_id, stream_id), ls) in &self.logical_streams {
            if ls.tainted {
                continue;
            }
            for dst in 0..2 {
                let src = 1 - dst;
                if !ls.sent[src].starts_with(&ls.recv[dst]) {
                    return Err(Failure::assert(
                        "reliable-bytes",
                        format!(
                            "pair {pair_id}/{stream_id} peer {dst} recv ({}) not prefix of sent ({})",
                            ls.recv[dst].len(),
                            ls.sent[src].len()
                        ),
                    ));
                }
                if ls.remote_fin_seen[dst] && ls.recv[dst] != ls.sent[src] {
                    return Err(Failure::assert(
                        "reliable-bytes",
                        format!(
                            "pair {pair_id}/{stream_id} peer {dst} EOF recv ({}) != sent ({})",
                            ls.recv[dst].len(),
                            ls.sent[src].len()
                        ),
                    ));
                }
            }
        }

        if let Some(err) = &self.livelock_violation {
            return Err(Failure::assert("no-immediate-livelock", err.clone()));
        }
        let now = Now::from_millis(self.now_ms());
        let net = self.net.lock().expect("lock");
        for peer in 0..2 {
            if !net.has_pending_events(peer)
                && self.peers[peer].swarm.next_deadline(now) == Some(Deadline::IMMEDIATE)
            {
                return Err(Failure::assert(
                    "no-immediate-livelock",
                    format!(
                        "peer {peer} next_deadline remained IMMEDIATE with no pending transport events"
                    ),
                ));
            }
        }

        Ok(())
    }

    fn snapshot(&self) -> SwarmSnap {
        let net = self.net.lock().expect("lock");
        let peer_snap = |p: usize| {
            let other = self.peers[1 - p].peer_id;
            let swarm = &self.peers[p].swarm;
            PeerSnap {
                connected: swarm.is_peer_connected(&other),
                ready: swarm.is_peer_ready(&other),
                conn_id: swarm.connection_id(&other).map(|c| c.as_u64()),
                pending_dials: self.peers[p].pending_dials.len(),
                live_streams: self.peers[p].live_user_streams_count(),
                admitted_capped: self.peers[p].admitted_capped.len(),
                app_unacked: self.peers[p].total_app_unacked(),
            }
        };
        SwarmSnap {
            now_ms: self.now_ms(),
            peers: [peer_snap(0), peer_snap(1)],
            pending_events: [net.pending_count(0), net.pending_count(1)],
            total_unacked: net.total_unacked(),
        }
    }
}

#[derive(Serialize)]
pub struct PeerSnap {
    connected: bool,
    ready: bool,
    conn_id: Option<u64>,
    pending_dials: usize,
    live_streams: usize,
    admitted_capped: usize,
    app_unacked: usize,
}

#[derive(Serialize)]
pub struct SwarmSnap {
    now_ms: u64,
    peers: [PeerSnap; 2],
    pending_events: [usize; 2],
    total_unacked: usize,
}

pub struct SwarmHost;

impl Host for SwarmHost {
    type App = SwarmNet;
    type Action = SwarmSimAction;
    type Reply = ();
    type Snap = SwarmSnap;

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        Ok(SwarmNet::new())
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        app.apply(action);
        Ok(())
    }

    fn observe(&self, app: &Self::App, _ctx: &HostCtx) -> Option<Self::Snap> {
        Some(app.snapshot())
    }
}

pub struct SwarmTest;

impl Test for SwarmTest {
    type State = ();
    type Action = SwarmSimAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "swarm".to_owned(),
            description: Some(
                "Deterministic Tear model-based test for minip2p-swarm (SwarmCore)".to_owned(),
            ),
            max_steps: Some(35),
            bug: None,
            services: None,
            hosts: vec!["net".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
            cover: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("net", SwarmHost)
    }

    fn state(&self) -> Self::State {}

    fn choices(&self, w: &World<'_, Self::State>) -> Vec<Choice<Self::Action>> {
        let app = w.app::<SwarmNet>("net");
        let (pending0, pending1) = {
            let net = app.net.lock().expect("lock");
            (net.pending_count(0), net.pending_count(1))
        };
        let pending = [pending0, pending1];
        let mut out = Vec::new();

        for (peer, &peer_pending) in pending.iter().enumerate() {
            let other = app.peers[1 - peer].peer_id;
            let connected = app.peers[peer].swarm.is_peer_connected(&other);
            let live_streams = app.peers[peer].live_user_streams_count();

            if app.peers[peer].pending_dials.len() < 2 {
                let weight = if connected { 2 } else { 6 };
                out.push(Choice::exact(SwarmSimAction::Dial { from: peer }).weight(weight));
            }
            if !app.peers[peer].pending_dials.is_empty() {
                out.push(Choice::exact(SwarmSimAction::AbortDial { peer }).weight(2));
            }
            if connected {
                out.push(Choice::exact(SwarmSimAction::Disconnect { peer }).weight(2));
                out.push(Choice::exact(SwarmSimAction::Ping { peer }).weight(3));
                if live_streams < 6 {
                    out.push(
                        Choice::exact(SwarmSimAction::OpenStream { peer, capped: true }).weight(5),
                    );
                    out.push(
                        Choice::exact(SwarmSimAction::OpenStream {
                            peer,
                            capped: false,
                        })
                        .weight(3),
                    );
                }
            }

            let writable = app.peers[peer].ready_writable_streams();
            for idx in 0..writable.len().min(3) {
                out.push(
                    Choice::exact(SwarmSimAction::SendData {
                        peer,
                        stream_idx: idx,
                        len: 8,
                    })
                    .weight(3),
                );
                out.push(
                    Choice::exact(SwarmSimAction::SendData {
                        peer,
                        stream_idx: idx,
                        len: 24,
                    })
                    .weight(4),
                );
                out.push(
                    Choice::exact(SwarmSimAction::CloseWrite {
                        peer,
                        stream_idx: idx,
                    })
                    .weight(3),
                );
            }

            let live = app.peers[peer].ready_live_streams();
            for idx in 0..live.len().min(2) {
                out.push(
                    Choice::exact(SwarmSimAction::ResetStream {
                        peer,
                        stream_idx: idx,
                    })
                    .weight(2),
                );
            }

            let ackable = app.peers[peer].ackable_streams();
            for idx in 0..ackable.len().min(3) {
                out.push(
                    Choice::exact(SwarmSimAction::AckData {
                        peer,
                        stream_idx: idx,
                        partial: true,
                    })
                    .weight(4),
                );
                out.push(
                    Choice::exact(SwarmSimAction::AckData {
                        peer,
                        stream_idx: idx,
                        partial: false,
                    })
                    .weight(5),
                );
            }

            let abandonable = app.peers[peer].abandonable_streams();
            for idx in 0..abandonable.len().min(2) {
                out.push(
                    Choice::exact(SwarmSimAction::AbandonStream {
                        peer,
                        stream_idx: idx,
                    })
                    .weight(2),
                );
            }

            if peer_pending > 0 {
                out.push(
                    Choice::exact(SwarmSimAction::StepPeer {
                        peer,
                        split_chunk: false,
                    })
                    .weight(8),
                );
                out.push(
                    Choice::exact(SwarmSimAction::StepPeer {
                        peer,
                        split_chunk: true,
                    })
                    .weight(5),
                );
            }
        }

        out.push(Choice::exact(SwarmSimAction::AdvanceClock { delta_ms: 500 }).weight(2));
        out.push(Choice::exact(SwarmSimAction::AdvanceClock { delta_ms: 2_000 }).weight(2));
        out.push(Choice::exact(SwarmSimAction::AdvanceClock { delta_ms: 5_500 }).weight(1));

        if pending0 > 0 || pending1 > 0 {
            out.push(Choice::exact(SwarmSimAction::Quiesce).weight(6));
        }

        out
    }

    fn act(&self, w: &mut World<'_, Self::State>, action: Self::Action) -> Result<(), Failure> {
        w.send("net", action);
        Ok(())
    }

    fn reply(
        &self,
        _w: &mut World<'_, Self::State>,
        _sent: &Sent,
        _reply: Value,
    ) -> Result<(), Failure> {
        Ok(())
    }

    fn check(&self, w: &World<'_, Self::State>) -> Result<(), Failure> {
        w.app::<SwarmNet>("net").check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_dial_capped_streams_and_backpressure_settle_cleanly() {
        let mut net = SwarmNet::new();
        net.apply(SwarmSimAction::Dial { from: 0 });
        net.apply(SwarmSimAction::Dial { from: 1 });
        for _ in 0..8 {
            net.apply(SwarmSimAction::StepPeer {
                peer: 0,
                split_chunk: true,
            });
            net.apply(SwarmSimAction::StepPeer {
                peer: 1,
                split_chunk: true,
            });
            net.check_invariants().expect("invariants during race");
        }
        net.apply(SwarmSimAction::Quiesce);
        net.check_invariants().expect("invariants after race");
        assert!(net.peers[0].swarm.is_peer_ready(&net.peers[1].peer_id));
        assert!(net.peers[1].swarm.is_peer_ready(&net.peers[0].peer_id));

        net.apply(SwarmSimAction::OpenStream {
            peer: 0,
            capped: true,
        });
        net.apply(SwarmSimAction::OpenStream {
            peer: 0,
            capped: true,
        });
        net.apply(SwarmSimAction::Quiesce);
        net.check_invariants().expect("cap respected");
        assert_eq!(net.peers[1].admitted_capped.len(), 1);

        net.apply(SwarmSimAction::SendData {
            peer: 0,
            stream_idx: 0,
            len: 24,
        });
        net.apply(SwarmSimAction::Quiesce);
        net.apply(SwarmSimAction::AckData {
            peer: 1,
            stream_idx: 0,
            partial: true,
        });
        net.apply(SwarmSimAction::AckData {
            peer: 1,
            stream_idx: 0,
            partial: false,
        });
        net.apply(SwarmSimAction::Quiesce);
        let first_stream = net.peers[0].ready_writable_streams()[0];
        assert!(
            net.peers[0].streams[&first_stream].writable_notified,
            "StreamWritable must arrive after ACKs before retrying blocked send"
        );
        net.apply(SwarmSimAction::SendData {
            peer: 0,
            stream_idx: 0,
            len: 8,
        });
        net.apply(SwarmSimAction::CloseWrite {
            peer: 0,
            stream_idx: 0,
        });
        net.apply(SwarmSimAction::CloseWrite {
            peer: 1,
            stream_idx: 0,
        });
        net.apply(SwarmSimAction::Quiesce);
        net.apply(SwarmSimAction::AckData {
            peer: 1,
            stream_idx: 0,
            partial: false,
        });
        net.check_invariants().expect("stream 1 promoted cleanly");
        assert_eq!(net.peers[1].admitted_capped.len(), 1);

        net.apply(SwarmSimAction::CloseWrite {
            peer: 0,
            stream_idx: 0,
        });
        net.apply(SwarmSimAction::CloseWrite {
            peer: 1,
            stream_idx: 0,
        });
        net.apply(SwarmSimAction::Quiesce);
        net.check_invariants().expect("settled cleanly");
        assert_eq!(net.net.lock().expect("lock").total_unacked(), 0);
        assert_eq!(net.logical_streams.len(), 2);
        for ls in net.logical_streams.values() {
            assert!(!ls.tainted, "clean close should not taint stream");
            assert_eq!(
                ls.remote_fin_seen,
                [true, true],
                "both peers must receive EOF after CloseWrite"
            );
        }
    }

    #[test]
    fn ended_connection_unacked_settles_via_ack_and_abandon() {
        let mut net = SwarmNet::new();
        net.apply(SwarmSimAction::Dial { from: 0 });
        net.apply(SwarmSimAction::Quiesce);

        net.apply(SwarmSimAction::OpenStream {
            peer: 0,
            capped: false,
        });
        net.apply(SwarmSimAction::Quiesce);
        net.apply(SwarmSimAction::SendData {
            peer: 0,
            stream_idx: 0,
            len: 12,
        });
        net.apply(SwarmSimAction::Quiesce);
        assert_eq!(net.peers[1].total_app_unacked(), 12);

        net.apply(SwarmSimAction::Disconnect { peer: 0 });
        net.apply(SwarmSimAction::Quiesce);
        net.check_invariants().expect("unsettled persists");
        assert_eq!(net.net.lock().expect("lock").total_unacked(), 12);

        net.apply(SwarmSimAction::AckData {
            peer: 1,
            stream_idx: 0,
            partial: true,
        });
        assert_eq!(net.net.lock().expect("lock").total_unacked(), 6);
        net.apply(SwarmSimAction::AbandonStream {
            peer: 1,
            stream_idx: 0,
        });
        net.apply(SwarmSimAction::Quiesce);
        net.check_invariants().expect("fully settled after abandon");
        assert_eq!(net.net.lock().expect("lock").total_unacked(), 0);
    }
}
