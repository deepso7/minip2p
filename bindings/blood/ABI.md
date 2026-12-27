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
- Calls are thread safe: one handle's calls run one at a time, different handles run in parallel.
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
| `0x0701` | UTF-8, an IP address and prefix length such as `10.0.0.1/24`. Repeatable. Makes the endpoint portable |

### Operations

After an error other than -4, operation `0x0101` returns the reason. After -4 nothing has changed: call again with a larger `out`. Input left over is -3.

| Op | Input | Result |
| --- | --- | --- |
| `0x0101` | none | why the handle's last failed `mp_call` failed: UTF-8, no length before it |
| `0x0102` | none | `u64`: the `cap` that `mp_poll_batch` needs for the next queued record, 0 without one |
| `0x0103` | `conn: u64, protocol: str` | `u64`: stream id, as `mp_open_stream` for any registered protocol |
| `0x0201` | none | list of `str`: every dialable address |
| `0x0701` | `monotonic_ms: u64` | none; portable only: sets the clock, which can't go back |
| `0x0702` | one IP packet, at most 1500 bytes | none; portable only: hands over a received packet. -5 means that 256 are waiting |
| `0x0703` | none | portable only: the next IP packet to deliver, or empty. Needs `cap >= 1500` |

### Events

A configured endpoint has more kinds, and its kind 2 has the protocol's UTF-8 after the first byte. **If the next record is larger than `cap`, `mp_poll_batch` returns -4 and keeps it**: ask `0x0102` for the size. `mp_open` and `mp_open_with` endpoints have only kinds 1 to 8, as above.

| Kind | Event | `conn` | `stream` | Payload |
| --- | --- | --- | --- | --- |
| 16 | the peer has identified itself | id | 2^64-1 | `peer: str`, list of `str`: its protocols |

The high byte of a key or operation names its feature, and so does a kind's block of 16: control `0x01xx` and 16, transport `0x02xx` and 32, NAT and relays `0x03xx` and 48, relay server `0x04xx` and 64, pubsub `0x05xx` and 80, discovery `0x06xx` and 96, portable `0x07xx`.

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

A portable endpoint has no sockets: TCP runs over IP packets that the caller moves, on a clock that the caller sets. It belongs to the thread that opened it, and ends with it. `mp_fd` is -5. To drive it, set the clock, hand over what arrived, call `mp_poll_batch` until it returns 0, take every packet, then ask `mp_deadline_ms`, which counts from the clock last set. While 256 packets wait to be taken, the endpoint can't get further.
