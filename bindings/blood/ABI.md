# minip2p Blood C ABI

Owner: the Rust crate `minip2p-blood-cabi` (`crates/blood-cabi`). There is no version check, so relink after rebuilding the library.

Static library: `target/release/libminip2p_blood_cabi.a`, from `cargo build --release -p minip2p-blood-cabi`. On Linux, link it with `-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc`. On macOS it needs only libSystem, which clang links by default.

All functions are `extern "C"`. Handles, connection ids and stream ids are `u64`, sizes are `usize` (64-bit).

| Function | Result |
| --- | --- |
| `mp_open_with(seed, seed_len, listen, listen_len, protocol, protocol_len) -> i64` | handle, or a negative code. `seed`: 32 bytes, an Ed25519 secret key. `listen`: a QUIC multiaddress with an IP. `protocol`: `/` and at most 255 more bytes, no line break |
| `mp_open() -> u64` | handle, 0 on failure. Fresh key, QUIC on 127.0.0.1 UDP port 0, protocol `/echo/1` |
| `mp_open_config(config, config_len, error, error_cap) -> i64` | handle, or a negative code, with the reason in `error`. See [Configured endpoints](#configured-endpoints) |
| `mp_call(h, op: u32, input, input_len, out, cap) -> i64` | byte count of operation `op`'s result. See [Operations](#operations) |
| `mp_fd(h) -> i32` | borrowed epoll (Linux) or kqueue (macOS) fd, level-triggered readable when there is socket work. Do not close or read it |
| `mp_deadline_ms(h) -> i32` | ms until the next drive; -1 infinite, 0 now, -2 error |
| `mp_addr(h, out, cap) -> i32` | byte count of the dialable UTF-8 address (with `/p2p/<id>`, no NUL) |
| `mp_peer_id(h, conn: u64, out, cap) -> i32` | byte count of the connection's verified peer id, as in `mp_addr`, no NUL |
| `mp_connect(h, ptr, len) -> i64` | connect id (at least 1) of the started dial; event kind 8 answers it |
| `mp_open_stream(h, conn: u64) -> i64` | stream id (0 is valid) of the started open; usable from event kind 2 on, which may never come |
| `mp_send(h, conn: u64, stream: u64, ptr, len) -> i32` | accepted bytes, may be short; 0 = backpressure |
| `mp_consumed(h, conn: u64, stream: u64, n) -> i32` | 0; returns receive credit for n bytes that kind-3 records have returned |
| `mp_finish(h, conn: u64, stream: u64) -> i32` | 0; ends this side's writing behind every accepted byte. Once per stream |
| `mp_reset(h, conn: u64, stream: u64) -> i32` | 0; gives the stream up in both directions |
| `mp_disconnect(h, conn: u64) -> i32` | 0; closes the connection |
| `mp_pending(h) -> i32` | 1 while accepted bytes or finishes are on their way, on any connection, else 0 |
| `mp_poll_batch(h, out, cap) -> i32` | bytes written; 0 = drained |
| `mp_close(h) -> i32` | 0; the handle is dead afterwards |

Negative results are errors:

| Code | Meaning |
| --- | --- |
| -1 | unknown or closed handle |
| -2 | internal panic; the handle is good only for `mp_close`. Also every `mp_deadline_ms` failure |
| -3 | invalid argument: null pointer, bad UTF-8, address, seed or protocol |
| -4 | output buffer too small |
| -5 | this one call was refused (stream still opening, more credit than is owed); the endpoint still works. From `mp_open_with`: the address can't be bound, or 64 handles are open |
| -6 | the stream or connection has ended or never existed; nothing else is affected. Its kind-4 event may still be queued. `mp_consumed`, and `mp_send` with `len = 0`, return 0 instead |
| -7 | `mp_poll_batch` only: driving the endpoint failed, which concerns all its connections. Queued events are kept for the next call |
| -8 | a portable endpoint was used on another thread than the one that opened it |

## Event batch

`mp_poll_batch` writes whole records back to back, packed, little endian, no padding:

`kind: u32, payload_len: u32, conn: u64, stream: u64, payload[payload_len]` (24-byte header)

| Kind | Event | `conn` | `stream` | Payload |
| --- | --- | --- | --- | --- |
| 1 | new connection, dialed by either side | id | 0, meaning nothing | empty |
| 2 | stream opened | id | id | one byte: 1 opened by this side, 0 by the peer |
| 3 | data | id | id | the bytes |
| 4 | closed | id | id, or 2^64-1 for the whole connection | empty |
| 5 | error | id, or 0 for no particular one | id, or 2^64-1 for no particular one | UTF-8 message |
| 6 | stream has room again after a short send | id | id | empty |
| 7 | the remote finished its write side; every byte came before this | id | id | empty |
| 8 | dial settled | id, or 0 when the dial failed | **connect id** | empty, or a UTF-8 message when the dial failed |

Skip any unknown kind by its `payload_len`. Connection ids are never 0; stream ids can be.

- **Every successful `mp_connect` gets exactly one kind 8.** Kind 1 is separate: it announces a new connection once, before the kind 8 of the dial that made it. Dialing an already connected peer gives a kind 8 with the existing connection and no kind 1. The connection may have closed again by the time its kind 8 is read; its kind 4 then comes first, and opening a stream on it returns -6.
- **An open can wait without limit, with no event, for its stream to start.** The stream first needs a free slot on this side (unsettled streams hold theirs, see `mp_consumed`) and stream credit from the peer. Only that wait is unlimited, and `mp_deadline_ms` does not account for it. Once the stream has both, it has 30 s to agree on the protocol. The open then ends in one kind 2, or in a kind 5 with its stream id. If its connection closes first, that ends it instead.
- **Set your own deadline for every open**, and give up with `mp_reset`. Without it the open goes on: its kind 2 or kind 5 can still arrive later, including a kind 5 for a negotiation that started after you gave up and then timed out.
- **A kind 4 for a stream or its connection without a kind 7 for the stream means it was cut off:** bytes may be missing. A kind 5 for the stream can come first, saying that the peer stopped reading.
- Both sides may open at once: match kind 2 by the pair (`conn`, `stream`), as stream ids repeat across connections.
- **Kind 5 can be about a connection never announced**, such as an inbound handshake that failed. Ignore ids you don't use, or any stranger can end your session.

## Drive loop

1. Call `mp_poll_batch` and handle every record it wrote.
2. Call `mp_deadline_ms`; 0 means go to 1.
3. If step 1 wrote any records, or a command (`mp_connect`, `mp_send`, `mp_consumed`, `mp_disconnect`, ...) ran since, go to 1. Other endpoints on the same thread can have their turn first.
4. Wait for `mp_fd` to be readable or for the deadline, whichever is first, then go to 1.

**Wait only after `mp_poll_batch` returned 0 with no command since.** A nonzero deadline after a batch only means that another call right away would most likely return 0. It is not permission to wait.

## Rules

- **`mp_poll_batch` needs `cap >= 280`**, else -4. A configured endpoint can also have a larger record: see [Events](#events). Use 64 KiB or more for throughput. It runs at most one drive per call. One data chunk may be split over several kind-3 records.
- **`mp_send` offers at most 256 KiB to the stream per call**, and never keeps your buffer after it returns. Keep calling until everything is accepted or it returns 0. Only then does a kind-6 event follow. On a working handle `len = 0` returns 0 and sends nothing, without looking at the ids: it is 0 for an ended or unknown stream too, so it can't test whether a stream is alive.
- **`mp_consumed` is required.** Kind-3 data is not acknowledged by `mp_poll_batch`; an unacknowledged stream stalls its sender after one receive window. The credit is owed for dropped bytes too, and **after a kind 4**: a closed stream or connection keeps its slot until every delivered byte is returned, and the endpoint refuses new ones once the slots run out. Once an ended stream's bytes are all returned, further calls return 0 and do nothing, as do calls for a stream or connection that never existed: on a working handle `mp_consumed` never returns -6. Only bytes that `mp_poll_batch` has written to your buffer are owed: a chunk's tail still queued for the next batch is not. Returning more than is owed on a stream that is open or has unreturned bytes, queued ones included, is -5 and returns nothing.
- **`mp_peer_id` is about identity, not permission.** The peer proved that it holds the key behind the id, but any key will do: the caller decides whom to trust. The id is known from the connection's kind 1 until the `mp_poll_batch` after the one that returned its kind 4; before and after that the result is -6. Connection ids are never reused, so a peer that reconnects has a new one.
- **Call `mp_finish` once per stream.** A second call can still return 0, but then queues a kind 5 for the stream, saying that its write side is already closed.
- **After `mp_reset` no batch has a record about the stream**, and after `mp_disconnect` the only one about the connection is its kind 4. Until then, a dial that found that connection settles as failed. Records already queued are dropped. Their credit and all that the caller owed is settled, so don't call `mp_consumed` for it; for bytes of the batch being handled it is harmless and returns 0. Both calls return 0 and do nothing for a stream or connection that has ended or never existed.
- **To close without losing bytes, let the side that receives last close.** `mp_finish` the stream. The peer reads up to its kind 7, then answers, with data or only its own `mp_finish`. Close once you have read the answer up to its kind 7. The side that answered does not close: it polls until the connection's kind 4, with a deadline. If its answer matters, the other side has to confirm it first.
- **`mp_pending` = 0 means nothing is left to send, not that it arrived.** A lost connection drops its bytes at once, and its kind 4 can come in a later batch. A close can also cut off bytes that the peer's endpoint has acknowledged but holds back because its program has not returned enough credit (more than one receive window, 1.25 MB): that peer gets a kind 4 for the connection without a kind 7 for the stream. No event reports the change to 0, so ask after `mp_poll_batch` and before waiting. A peer that stops reading can hold it at 1, so set a deadline.
- **`mp_deadline_ms` is relative to the call**, so call it right before waiting.
- **Remove the fd from any outer epoll set or kqueue before `mp_close`.** At most 64 handles are open at once.
- Calls are thread safe, except on a [portable endpoint](#portable-endpoints): one handle's calls run one at a time, different handles run in parallel.
- **`mp_close` does not wait for calls running on other threads.** New calls get -1 at once. Running ones finish normally, and only when the last returns are the endpoint, its socket and its fd freed and its peers told. To be sure of that when `mp_close` returns, join the other threads first.
- **`mp_close` and `mp_disconnect` abort.** Bytes the peer's program has not read yet can be lost: have it answer first, as above. QUIC's close is sent at once, also in the middle of a transfer, and the peer reports kind 4 with `stream = 2^64-1` about 0.1 s after it next runs (it waits out QUIC's closing period). The close is one UDP packet, sent once. If it is lost, or the socket has no room for it at that moment, the peer notices only at its 30 s idle timeout.

## Configured endpoints

`mp_open_config` opens an endpoint with any settings. All the functions above work on it too. Its settings, the inputs and results of `mp_call` and its own events share one encoding: integers are little endian; `str` and bytes are a `u32` length and the bytes; a list is a `u32` count and its items; `bool` is a `u8`, 0 or 1; an optional field is a `bool`, then the value if it is 1. An empty buffer may be null. Buffers of one call must not overlap.

`config` is any number of `key: u16, len: u32, value[len]`. An unknown key or malformed value is -3, so no setting is ever ignored. On failure `error` holds a `str`, cut to fit.

| Key | Value |
| --- | --- |
| `0x0101` | 32 bytes, an Ed25519 secret key; a fresh one without it |
| `0x0102` | UTF-8, a protocol, as for `mp_open_with`. Repeatable; `mp_open_stream` opens the first |
| `0x0201` | UTF-8, a listen address: `/quic-v1`, `/quic-v1/webtransport` or `/tcp`, with an IP. Repeatable |
| `0x0202` | empty: listens for QUIC on every IPv4 and IPv6 interface, on free ports |
| `0x0203` | QUIC limits, each an optional field: `max_connections: u64`, `max_streams_per_connection: u64`, `max_pending_bytes_per_stream: u64`, `max_pending_connection_bytes: u64`, `control_stream_reserve_bytes: u64`, `max_pending_datagrams: u64`, `idle_timeout_ms: u64`, `require_address_validation: bool`, `stream_receive_window: u64`, `connection_receive_window: u64` (2^64-1 is unlimited), `send_window: u64`, `webtransport_handshake_timeout_ms: u64`, `congestion_controller: u8` (0 CUBIC, 1 NewReno, 2 BBR), `packet_threshold: u32`, `time_threshold: u32` (the bits of an `f32`) |
| `0x0204` | TCP limits, each an optional field: `max_connections: u64`, `handshake_timeout_ms: u64`, `max_buffered_send: u64`, `send_stall_timeout_ms: u64` (2^64-1 is no timeout, for both), then Yamux's `receive_window: u32`, `max_frame_len: u32`, `max_streams: u64`, `max_buffered_send: u64`, `max_total_buffered_send: u64`, `control_stream_reserve: u64`, `max_pending_control: u64` |
| `0x0205` | `chain: bytes, key: bytes`, both PEM: the certificate for `/webtransport` addresses |
| `0x0701` | UTF-8, a unicast IP address and prefix length such as `10.0.0.1/24`; at most two. Makes the endpoint [portable](#portable-endpoints). Comes before the other `0x07xx` keys, which are -3 without it |
| `0x0702` | `mtu: u32, packets: u32`: the longest IP packet, 1500 without this key, and how many may wait in each direction, 256 without it. The MTU is 576 (1280 with an IPv6 address) to 65535 |
| `0x0703` | `rx_buffer: u32, tx_buffer: u32, backlog: u32, max_sockets: u32, connect_timeout_ms`: optional `u64`, `first_port: u16, last_port: u16`: the TCP sockets. `SmoltcpConfig` in `transports/tcp` describes them |
| `0x0704` | `rx_payload_bytes: u32, tx_payload_bytes: u32, packet_slots: u32`: mDNS's buffers. -3 unless `0x0603` turns mDNS on |

### Operations

After an error other than -4, operation `0x0101` returns the reason. After -4 nothing has changed: call again with a larger `out`. Input left over is -3.

| Op | Input | Result |
| --- | --- | --- |
| `0x0101` | none | why the handle's last failed `mp_call` failed: UTF-8, no length before it |
| `0x0102` | none | `u64`: the `cap` that `mp_poll_batch` needs for the next queued record, 0 without one |
| `0x0103` | `conn: u64, protocol: str` | `u64`: stream id, as `mp_open_stream` for any registered protocol |
| `0x0201` | none | list of `str`: every dialable address |
| `0x0202` | none | list of `str`: every address the sockets are bound to, without the peer id |
| `0x0203` | `chain: bytes, key: bytes` | none; replaces the certificate of setting `0x0205`. -5 without one, -3 for one that can't be used; both keep the old one |
| `0x0701` | `monotonic_ms: u64`, then `unix_seconds: u64` if known | none; portable only: sets the clock, which can't go back |
| `0x0702` | one IP packet, at most the MTU | none; portable only: hands over a received packet. -5 means that the queue is full |
| `0x0703` | none | portable only: the next IP packet to deliver, or empty. Needs room for that packet, for which the MTU is always enough |
| `0x0704` | UTF-8, a `/tcp` address | portable only: listens on it too, and returns the dialable address, UTF-8, no length before it. Needs `cap >= 512` |

### Events

A configured endpoint has more kinds, and its kind 2 has the protocol's UTF-8 after the first byte. **If the next record is larger than `cap`, `mp_poll_batch` returns -4 and keeps it**: ask `0x0102` for the size. `mp_open` and `mp_open_with` endpoints have only kinds 1 to 8, as above.

| Kind | Event | `conn` | `stream` | Payload |
| --- | --- | --- | --- | --- |
| 16 | the peer has identified itself | id | 2^64-1 | `peer: str`, list of `str`: its protocols |
| 32 | the listen addresses have changed | 0 | 2^64-1 | list of `str`: all of them, as from `0x0201` |
| 33 | a listener can't accept connections; it keeps trying | 0 | 2^64-1 | `address: str, message: str` |
| 34 | that listener accepts connections again | 0 | 2^64-1 | `address: str` |

The high byte of a key or operation names its feature, and so does a kind's block of 16: control `0x01xx` and 16, transport `0x02xx` and 32, NAT and relays `0x03xx` and 48, relay server `0x04xx` and 64, pubsub `0x05xx` and 80, discovery `0x06xx` and 96, portable `0x07xx`.

### NAT traversal and relay client

| Key | Value |
| --- | --- |
| `0x0301` | UTF-8, a relay's address, ending in its peer id. Repeatable, in order of preference |
| `0x0302` | UTF-8, an AutoNAT server's address, ending in its peer id. Repeatable |
| `0x0303`–`0x031f` | one field of `NatConfig`. Each only once |
| `0x0320`–`0x0328` | one limit of every relayed connection. Each only once |

`NatConfig` in `crates/nat` describes the fields and their defaults:

- `bool`: `0x0303` `force_relay`, `0x0304` `dcutr`, `0x0306` `allow_private_punch_targets`.
- `u8`: `0x0305` `reservation_policy` (0 never, 1 when private, 2 always), `0x0307` `confidence_threshold`, `0x0308` `confidence_window`.
- `u64`, times below 2^63: `0x0310` `relay_stagger_ms`, `0x0311` `circuit_handshake_timeout_ms`, `0x0312` `relay_timeout_ms`, `0x0313` `punch_deadline_ms`, `0x0314` `dcutr_start_timeout_ms`, `0x0315` `dcutr_exchange_timeout_ms`, `0x0316` `upgrade_timeout_ms`, `0x0317` `blast_interval_ms`, `0x0318` `blast_payload_len` (at most 65,507), `0x0319` `probe_interval_settled_ms`, `0x031a` `probe_interval_unsettled_ms`, `0x031b` `probe_deadline_ms`, `0x031c` `reservation_default_ttl_secs`, `0x031d` `reservation_retry_backoff_ms`, `0x031e` `reservation_keep_alive_interval_ms`, `0x031f` `max_circuits`.

`CircuitLimits` in `crates/circuit` describes the limits:

- `u32`: `0x0320` `receive_window`, `0x0321` `max_frame_len`.
- `u64`: `0x0322` `max_streams`, `0x0323` `max_buffered_send`, `0x0324` `max_total_buffered_send`, `0x0325` `control_stream_reserve`, `0x0326` `max_pending_control`.
- `u8`: `0x0327` `pq_kex` (0 prefer, 1 require, 2 classical), `0x0328` `pq_auth` (0 prefer, 1 require). Any but 0 has to be the policy of the whole endpoint.

**A `NatConfig` field needs a relay or an AutoNAT server.** With servers alone, giving any field also takes `reservation_policy` 0. A portable endpoint can't punch holes, so with a relay it needs `dcutr` 0 or `force_relay` 1.

A `path` is a `u8`: 0 direct, 1 direct by hole punching, 2 relayed, and then `relay: str`, the relay's peer id, 255 any other. Only the side that dialed has 1; the other has 0.

| Op | Input | Result |
| --- | --- | --- |
| `0x0301` | none | `u8`: whether others can dial this endpoint: 0 unknown, 1 public, 2 private |
| `0x0302` | none | optional reservation held now: `relay: str, expires_unix_secs: optional u64, renew_at_ms: u64` |
| `0x0303` | `conn: u64` | `path`. -6 once the connection has ended or been replaced |
| `0x0304` | `peer: str` | optional `path`: that of the peer's connection, if it has one |
| `0x0305` | none | none; renews the reservation now, for a program back from a pause |
| `0x0306` | `peer: str` | `u64`: connect id, as `mp_connect` for a peer id alone, found through the relays and learned addresses |

`mp_connect` takes no `/p2p-circuit` address: use `0x0306`. `renew_at_ms` is on the endpoint's own clock, which only the caller of a portable endpoint knows.

These events have `stream` 2^64-1, and `conn` 0 except for kind 55. `peer` is a peer id, `id` a connect id. `relay` is a peer id, but in kinds 52 and 53 the relay's address.

| Kind | Event | Payload |
| --- | --- | --- |
| 48 | the verdict on reachability changed | `old: u8, new: u8`, as from `0x0301`; list of `str`: the public addresses, if public |
| 49 | still public, at other addresses | list of `str` |
| 50 | a relay accepted or renewed the reservation | `relay: str, expires_unix_secs: optional u64, renew_at_ms: u64` |
| 51 | the reservation was lost. The endpoint tries again by itself | `relay: str` |
| 52 | a dial is trying a relay | `id: u64, relay: str` |
| 53 | a dial failed at a relay address, and goes on to the next, if any | `id: u64, relay: str`, `error` |
| 54 | a dial has its first usable path | `id: u64, peer: str`, `path` |
| 55 | a peer connected through a relay, as `conn` | `peer: str`, `path` |
| 56 | a better connection replaced the dial's first one | `id: u64, peer: str`, `path` before, `path` now, `old_conn: u64, new_conn: u64` |
| 57 | one round of hole punching failed | `id: u64, round: u32, reason: str` |
| 58 | never sent for now: a dial stays with its relayed connection | `id: u64, peer: str`, `stop` |
| 59 | never sent for now: no relay led to the peer | `id: u64, peer: str`, `error` |
| 60 | a direct connection replaced one that a peer made through a relay | `peer: str, old_conn: u64, new_conn: u64` |
| 61 | this side couldn't send to `target` in one round, which goes on. At most one per round | `peer: str, round: u32, target: str, reason: str` |

What to rely on:

- **Kind 8 stays the one answer to a dial**, `0x0306` included. Kinds 52 to 57 only tell how it goes. Where kind 58 or 59 would come, only kind 8 does: with the relayed connection, or with a message.
- **A better path is a new connection.** The old one gets a kind 4 and the new one a kind 1; streams don't move. Kind 56 comes after the new one's kind 1, and can come after the dial's kind 8 too, if that settled on the relayed connection.
- **Don't wait for kind 60.** It is missing when the relayed connection's end is noticed before the direct one, which is common after hole punching. Then only kinds 4 and 1 tell, and `0x0303` gives 0 for the new connection.
- **A connection in kinds 54 to 56 and 60 may have ended by the time they are read.** Operation `0x0303` then returns -6. `mp_disconnect` drops a queued kind 55 of its connection, but not kinds 54, 56 and 60.
- Dials that discovery started have none of kinds 52 to 57.

An `error` is a `u8`, then:

| Error | Meaning |
| --- | --- |
| 0 | there was nothing to try |
| 1 | a relay took too long. Then `stage: u8`: 0 connecting to it, 1 agreeing on the protocol, 2 its answer, 3 the handshake with the peer behind it, 255 any other; `relay: optional str`, its peer id; `elapsed_ms: u64, budget_ms: u64` |
| 2 | a dial failed. Then `reason: str`, as for the rest |
| 3 | a protocol error |
| 4 | the relay refused |
| 5 | a limit of this endpoint is full |

A `stop` is a `u8`, then:

| Stop | Meaning |
| --- | --- |
| 0 | the peer never started. Then `budget_ms: u64` |
| 1 | the peer can't punch holes |
| 2 | one round's exchange took too long. Then `round: u32, budget_ms: u64` |
| 3 | all of it took too long. Then `budget_ms: u64` |
| 4 | every round failed. Then `rounds: u32` |
| 5 | it could not go on. Then `reason: str` |
| 255 | any other. Then `reason: str` |

### Relay server

| Key | Value |
| --- | --- |
| `0x0401` | empty. Relays for others, with the defaults for every limit not given |
| `0x0402` to `0x0411` | one limit each, as below. Any of them turns the relay on too. Only once each |
| `0x0412` | UTF-8, an address to announce in place of the endpoint's own. Repeatable |
| `0x0413` | `seed: bytes`, optional list of `str`: listen addresses; list of `str`: members. Makes the relay a node of a mesh. Only once |
| `0x0414` | `u64`: most peers to keep track of for one other node, 4096 without it. Only once, and only with `0x0413` |

The limits are, in order from `0x0402`: `max_reservations`, `max_reservations_per_ip`, `reservation_duration_secs`, `max_circuits`, `max_circuits_per_peer`, `max_circuits_per_ip`, `max_circuit_duration_secs`, `max_circuit_bytes`, `max_pending_hop_requests_per_connection`, `max_pending_stop_requests_per_connection`, `control_stream_timeout_ms`, `reservation_rate_limit_per_peer`, `reservation_rate_limit_per_ip`, `circuit_rate_limit_per_peer`, `circuit_rate_limit_per_ip`, `max_rate_limit_entries`. The four rate limits are an optional `capacity: u32, refill_interval_ms: u64`, where absent means no limit. All others are `u64`. `RelayServerConfig` in `crates/relay-server` describes them.

`0x0412` to `0x0414` don't turn the relay on: without it they are -3. So they are on a portable endpoint, which can relay but not announce addresses or join a mesh.

All nodes of a mesh share the endpoint's own key, `0x0101` or another identity setting. The `seed` in `0x0413` is one node's alone: 32 bytes for Ed25519, or 64 for a post-quantum hybrid identity. Without listen addresses the node is on UDP port 19877 of every interface. A member is a QUIC address with its `/p2p` part, from that node's `0x0403`. One side listing the other is enough.

| Op | Input | Result |
| --- | --- | --- |
| `0x0401` | `accepting: bool` | none; pauses or resumes new reservations and circuits. -5 without a relay server |
| `0x0402` | list of `str`: addresses | none; replaces all of `0x0412`, or goes back to the endpoint's own addresses if empty. -3 for a bad address, which changes nothing. -5 without a relay server. Not on a portable endpoint |
| `0x0403` | none | list of `str`: this node's addresses in its mesh, empty without one. Not on a portable endpoint |

These events have `conn` 0 and `stream` 2^64-1. Peers are peer ids. `source` asked for the circuit, and `destination` has the reservation. `via` is an optional `str`: the other mesh node that the circuit goes through. A mesh node goes by the id of its `seed`.

| Kind | Event | Payload |
| --- | --- | --- |
| 64 | a reservation was made or renewed | `peer: str, renewed: bool`, optional `u64`: when it ends, in Unix seconds |
| 65 | a reservation was denied | `peer: str, status: u64, reason: u8` |
| 66 | a reservation ended | `peer: str, reason: u8` |
| 67 | a circuit was denied | `source: str, destination: str, status: u64` |
| 68 | a circuit opened | `source: str, destination: str, via` |
| 69 | a circuit ended | `source: str, destination: str, via, source_to_destination: u64, destination_to_source: u64, reason: u8, detail: u8`. The two `u64` are bytes |
| 70 | new addresses can't be announced, and the previous ones stay | `origin: u8, index: u64, address: str, reason: u8`, and after reason 2 `expected: str, found: str`: peer ids |
| 71 | they can again | `origin: u8` |
| 72 | this node knows all the peers reserved on another | `member: str, entries: u64` |
| 73 | a node joined the mesh | `member: str` |
| 74 | a node left it | `member: str` |
| 75 | a peer was turned away from the mesh | `peer: str, reason: u8` |
| 76 | something else failed | `operation: u8`, optional `str`: the peer; `detail: str` |

`status` is what the peer was told: 0 unused, 100 ok, 200 reservation refused, 201 resource limit exceeded, 202 permission denied, 203 connection failed, 204 no reservation, 400 malformed message, 401 unexpected message. `origin` is 0 for the endpoint's listeners, 1 for addresses that AutoNAT confirmed. The other codes:

| Field | Codes |
| --- | --- |
| `reason` of 65 | 0 paused, 1 asked through a relay, 2 rate limit, 3 reservation limit, 4 the answer would be too large |
| `reason` of 66 | 0 expired, 1 connection closed, 2 internal failure |
| `reason` of 69 | 0 both sides finished, 1 byte limit, 2 duration limit, 3 stream reset, 4 forwarding failed, 5 connection closed, 6 internal failure |
| `detail` of 69 | for reasons 1 and 4 the direction: 0 to the destination, 1 to the source. For 3 and 5 the end: 0 source, 1 destination. Otherwise 0 |
| `reason` of 70 | 0 wildcard host, 1 circuit address, 2 another peer's id, 3 unsupported address, 4 missing `/certhash`, 5 unexpected `/certhash` |
| `reason` of 75 | 0 wrong proof: it has another shared key, 1 malformed proof, 2 malformed answer, 3 second proof, 4 timed out |
| `operation` of 76 | 0 open a stream, 1 send, 2 finish, 3 reset, 4 internal, 5 mesh |

### Gossipsub

| Key | Value |
| --- | --- |
| `0x0501` | empty. Turns Gossipsub on, with the defaults unless `0x0502` is there too |
| `0x0502` | Turns Gossipsub on with settings of its own. Only once |

`0x0502` has 24 optional fields, and one left out has its default. The first 22 are `u64`: `d`, `d_low`, `d_high`, `d_lazy`, `heartbeat_interval_ms`, `mcache_len`, `mcache_gossip`, `max_mcache_messages`, `fanout_ttl_ms`, `prune_backoff_ms`, `unsubscribe_backoff_ms`, `max_backoff_ms`, `max_ihave_length`, `max_ihave_messages_per_heartbeat`, `max_iwant_ids_per_heartbeat`, `max_iwant_serves_per_heartbeat`, `seen_ttl_ms`, `max_seen_messages`, `max_pending_per_peer`, `max_topics_per_peer`, `max_inbound_streams_per_peer`, `send_timeout_ms`. The last two are `bool`: `allow_unsigned`, `require_pq_auth`. `GossipsubConfig` in `crates/pubsub` describes them.

| Op | Input | Result when done |
| --- | --- | --- |
| `0x0501` | `topic: str` | `0: u8`, `bool`: subscribed now, and not before |
| `0x0502` | `topic: str` | `0: u8`, `bool`: unsubscribed now, and subscribed before |
| `0x0503` | `topic: str, data: bytes` | `0: u8`: the message was accepted for sending, which doesn't mean delivered |

**A refusal is a result too, not a negative code:** `code: u8, reason: str`, with a code other than 0. Nothing has changed then.

| Code | Meaning |
| --- | --- |
| 1 | Gossipsub is off |
| 2 | the topic is reserved for peer discovery |
| 3 | the topic is empty |
| 4 | the topic is over 1024 bytes |
| 5 | the message, with its topic, author and signature, is over 64 KiB |
| 6 | too many messages wait for one of the peers: poll, then publish again |
| 7 | signing failed |

These events have `conn` 0 and `stream` 2^64-1. Peers are peer ids.

| Kind | Event | Payload |
| --- | --- | --- |
| 80 | a message on a subscribed topic | `from: str`, its author; list of `str`: its topics; `data: bytes, seqno: bytes, signed: bool` |
| 81 | a peer subscribed | `peer: str, topic: str` |
| 82 | a peer's subscription ended | `peer: str, topic: str` |
| 83 | something for a peer was dropped before it was sent | `peer: str, reason: str` |
| 84 | a peer sent something invalid | `peer: str, reason: str` |

### Discovery and mDNS

| Key | Value |
| --- | --- |
| `0x0601` | Turns signed beacons on, and Gossipsub with them. Only once |
| `0x0602` | What happens with the peers that beacons and mDNS find. Only once; it finds none by itself |
| `0x0603` | Turns mDNS on. Only once |

Every field in them is optional, and one left out has its default. They are `u64` unless given otherwise:

- `0x0601`: `topic: str`, `beacon_interval_ms`, `max_announced_addrs`. `BeaconConfig` in `crates/discovery` describes them.
- `0x0602`: `max_known_peers`, `max_addrs_per_peer`, `auto_dial: bool`, `dial_tie_break: bool`, `redial_backoff_ms`, `beacon_peer_ttl_ms`, `max_observed_ttl_ms`, `mdns_dial_window_ms`, `max_mdns_dials_per_window`, `max_mdns_dials_per_window_global`, `max_pending_violations`. The last three have to be below 2^32. `PeerDiscoveryConfig` in `crates/discovery` describes them.
- `0x0603`: `enable_ipv6: bool`, `ttl_ms`, `query_interval_ms`, `max_packet_bytes`, `max_announced_addrs`, `interface_refresh_ms`. `MdnsConfig` in `crates/mdns` describes them.

| Op | Input | Result |
| --- | --- | --- |
| `0x0601` | none | list of known peers, each `peer: str`; three lists of `str`: all addresses, those from beacons and those from mDNS; `beacon_last_seen_ms`, `mdns_last_seen_ms`: optional `u64`; `connected: bool` |
| `0x0602` | none | optional `u64`: the time now on the clock of those times, absent without beacons and mDNS |
| `0x0603` | none | none; says goodbye and ends mDNS for good. -5 means that a goodbye could not be sent: mDNS has ended all the same |

**Addresses from mDNS are not proven to be the peer's**: anyone on the local network can claim them.

These events have `conn` 0 and `stream` 2^64-1. `source` is a `u8`: 0 for a signed beacon, 1 for mDNS.

| Kind | Event | Payload |
| --- | --- | --- |
| 96 | a peer was found | `source, peer: str`, list of `str`: its addresses |
| 97 | its addresses or their sources changed | as for kind 96 |
| 98 | a peer left the book: unheard for too long, or pushed out | `peer: str` |
| 99 | a dial that discovery started failed; it has no kind 8 | `peer: str, reason: str` |
| 100 | something invalid was received | `source`, optional `str`: the claimed peer; `reason: str, suppressed: u32`: how many more there were |
| 101 | mDNS failed. It tries again by itself, and only a different failure is reported again | `message: str, error: u32`, and more for errors 5 and 7 |
| 102 | mDNS works again | empty |

| Error | Meaning |
| --- | --- |
| 1 | multicast is unsupported here |
| 2 | an interface has no usable address |
| 3 | the interface is gone |
| 4 | the interface has no room for a packet now |
| 5 | the packet can never fit. Then `len: u64, capacity: u64` |
| 6 | out of interface ids |
| 7 | the system refused an operation. Then `operation: u32, kind: str`, the operation being 1 list interfaces, 2 open, 3 configure, 4 bind, 5 join the group, 6 register, 7 send, 8 receive, 9 poll, 0 any other |

### Portable endpoints

A portable endpoint has no sockets: TCP runs over IP packets that the caller moves, on a clock that the caller sets. It belongs to the thread that opened it, and ends with it. `mp_fd` is -5. On any other thread every call is -8.

To drive it, set the clock, hand over what arrived, call `mp_poll_batch` until it returns 0, take every packet, then ask `mp_deadline_ms`, which counts from the clock last set; 0 means start again at once. While the queue of packets to take is full, the endpoint can neither send nor receive. `mp_close` loses the packets not taken, so to tell peers `mp_disconnect` each connection first, then poll and deliver the packets.

Without a `0x0201`, a `/tcp` address of its own, it can only dial: `mp_addr` is empty, and `0x0201` as an operation is -5 until `0x0704` adds one. `mp_addr` keeps returning the first address it was opened with; `0x0201` as an operation returns all of them. TCP limits (`0x0204`) apply, with a default Yamux `receive_window` of 256 KiB, and so do those of relayed connections (`0x0320`–`0x0328`). There is no QUIC, so `0x0202`, `0x0203` and `0x0205` are -3, as are a relay server's announced addresses and mesh.
