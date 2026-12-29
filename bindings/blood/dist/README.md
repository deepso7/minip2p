# minip2p for Blood

[Blood](https://github.com/anomalyco/blood) bindings for [minip2p](https://github.com/deepso7/minip2p), a small libp2p implementation in Rust. The Rust library is included prebuilt, so you don't need Rust.

**Experimental.** The API can change in any release. There are three ways to open an endpoint:

- `Endpoint.open()` is for trying it out on one machine: QUIC on `127.0.0.1`, a fresh key and the protocol `/echo/1`.
- `Endpoint.open_with()` takes your own key, QUIC address and protocol, so it also connects machines.
- `Endpoint.open_config()` takes any number of addresses and protocols, over QUIC, WebTransport and TCP, and turns on [Gossipsub](#gossipsub), [discovery](#finding-peers), [relays and hole punching](#behind-a-nat) and a [relay server](#relaying-for-others).

A [`PortableEndpoint`](#portable-endpoints) has no sockets: your program moves its packets.

## Requirements

- Linux on x86-64 with glibc, or macOS 15 or later on Apple silicon. The Linux library was built on @BUILD_OS@ (glibc @GLIBC@); linking against an older glibc is untested. Releases are tested on Ubuntu 24.04 and macOS 26.
- Blood @BLOOD@, the version this release is tested with.
- What Blood uses to link your program: on Linux, Clang, `ld.lld` and the GCC runtime library (`libgcc_s`); on macOS, Apple's command line tools (`xcode-select --install`).

## Install

```sh
blood pkg add github:deepso7/minip2p-blood@v@VERSION@ --name minip2p --allow-ffi
```

`--allow-ffi` is needed because the package links native code, which runs with your program's privileges.

## Use

This opens an endpoint and prints the address another peer on the same machine can dial:

```blood
namespace app

pub fn main() -> u8 {
    provide { std.sys.Host, minip2p.Native } {
        let addr: Option<str> = try {
            let endpoint = minip2p.Endpoint.open()?
            defer endpoint.close()
            .Some(endpoint.addr()?)
        } catch { _ => .None }
        let .Some(text) = addr else { return 1 }
        std.sys.Stdio.eprintln(text)
        0
    }
}
```

Nothing calls back into Blood. Your program drives each endpoint:

1. `Endpoint.open()`, then `register` it on a `std.sys.Poll` queue.
2. `poll(mut batch)`. If it returns `true`, handle all of `batch.events()` and poll again.
3. When it returns `false`, and you haven't called `send`, `consumed` or another command since, wait with `std.sys.Poll.wait` for at most `timeout_ns()`. Then go to 2.

- `send` may take only part of the data. Send the rest at once, until all is taken or it returns `0`. Only `0` means that the stream is full: then wait for `Writable`. See [Backpressure and memory](#backpressure-and-memory).
- Call `consumed` for every byte of a `Data` event once you've handled or dropped it, or the sender stalls.
- `ConnectSettled` answers each `connect`, and `StreamOpened` tells you a stream is ready.
- `finish` ends your writing and leaves reading open. Call it once per stream.
- `reset` gives up one stream, `disconnect` one connection.
- `Endpoint` is linear, so the compiler makes you `close` it. Deregister it, or close the poller, first.

To connect machines:

```blood
let endpoint = minip2p.Endpoint.open_with(seed, "/ip4/192.0.2.7/udp/4001/quic-v1", "/my-app/1")?
```

- `seed` is 32 secure random bytes. Create it once and keep it private: it decides the endpoint's peer id.
- Anyone who can reach the port can connect. On every `Connected`, compare the whole `peer_id(conn)` with the ids you trust, and `disconnect(conn)` the others.

The [echo example](https://github.com/deepso7/minip2p/tree/v@VERSION@/bindings/blood/echo) is a complete program with two peers. `blood map 'minip2p.*' --docs` lists the API.

## Configured endpoints

`Endpoint.open_config()` takes a `Config`, for everything `open_with` has no parameter for: several addresses and protocols, TCP, WebTransport, limits, and the features below.

```blood
fn open_node(seed: [u8]) -> minip2p.Endpoint needs { minip2p.Native } fails { minip2p.ConfigError } {
    let config = minip2p.Config.new()
        .with_seed(seed)
        .with_listen("/ip4/0.0.0.0/udp/4001/quic-v1")
        .with_listen("/ip4/0.0.0.0/tcp/4001")
        .with_protocol("/my-app/1")
        .with_protocol("/my-app/files/1")
    minip2p.Endpoint.open_config(config)?
}
```

| | `open()` | `open_with()` | `open_config()` |
| --- | --- | --- | --- |
| Key | new each time | your seed | [your key](#keys), or new each time without one |
| Listens on | `127.0.0.1`, QUIC, a free port | one QUIC address | each `with_listen`, QUIC, WebTransport or TCP |
| Protocols | `/echo/1` | one | each `with_protocol`, or none |
| Events | `batch.events()` | `batch.events()` | `batch.all_events()` |
| On failure | `Error.OpenFailed` | a `Reason` | a `Reason`, a message and a cause |

- An endpoint needs a listen address, and can only dial over a transport that it also listens on. Add a TCP address to dial TCP.
- `with_listen_default()` listens for QUIC on every IPv4 and IPv6 interface, each on a free port. Don't combine it with QUIC addresses of your own.
- `listen_addrs()` returns every address with the peer id, and `addr()` the first. Put a real IP in place of a `0.0.0.0` before you give one to a peer.
- `open_stream(conn)` opens a stream for the first protocol, `open_stream_on(conn, protocol)` for any of them.
- Browsers can connect to `/ip4/0.0.0.0/udp/4001/quic-v1/webtransport`. It shares its port with the QUIC address. The endpoint makes its own certificate, whose hash is in the address, and replaces it every 13 days: on `ListenAddressesChanged`, give browsers the new address. `with_webtransport_certificate` uses the certificate of your domain instead.
- Settings are checked only when the endpoint opens. `ConfigError.message` then says which one is wrong. For later calls, see [Errors](#errors).

### Errors

- **Opening:** `ConfigError.cause` is for your program to act on, `message` for people to read. `AddressInUse`, `AddressNotAvailable` and `PermissionDenied` are about your `with_listen` addresses, `InterfaceUnavailable` is about `with_quic_interface`, and `TooManyEndpoints` means that 64 are open. For `Other`, read the message.
- **Later calls:** an `Error.Native` has only a `Reason`. `last_error()` says more in words, and `last_driver_error()` as a value, such as `.Swarm { error: .RemoteDoesNotSupport }`. It is `.None` if no driver error was behind the failure, as for an address that doesn't parse or a connection that is gone.
- **Ask right after the failure**, before you close the endpoint. Both are about the last call on it that failed: the next failure replaces them, but a success doesn't clear them. So they never tell whether a call failed.
- **Trying again:** if `error.is_retryable()`, the stream is full: make the same call again after its `Writable`. Other errors need something else first. For `StreamNotReady`, wait for `StreamOpened`. For `ResourceExhausted`, wait until something has ended, such as a connection. After `RemoteDoesNotSupport`, trying again won't help. A `send` that returns less than you gave it, or 0, hasn't failed.
- **`ListenerFailed`** has a `TransportError` in `error`, such as `.Io { kind }`. Most listeners keep trying by itself and emit `ListenerRecovered` once they recover; permanent deletion of a pinned QUIC interface (`with_quic_interface`) instead emits `IoErrorKind.NotFound` and requires closing and reopening the endpoint.
- **Closing:** each of `report.errors` has an `error`, a `DriverError`, and a `message`. `report.outcome` alone says how the close went: a peer that couldn't be told is among the errors too. Like all event data, the messages last only until the next poll.

### Events

Read a configured endpoint's batches with `all_events()`. It wraps the events of `events()` in `.Core`, has `.StreamReady` with the stream's protocol instead of `StreamOpened`, and groups the rest by feature. `events()` skips those.

```blood
/// Counts what peers send, until something fails.
fn serve(mut endpoint: minip2p.Endpoint, mut received: u64) needs { minip2p.Native, std.sys.Poll } fails { minip2p.Error, std.sys.IoError } {
    let poller = std.sys.Poll.open()?
    defer { let _ = try std.sys.Poll.close(mut poller) }
    endpoint.register(mut poller, std.sys.Token { raw: 1 })?
    let ready: Vec<std.sys.PollEvent> = Vec.with_capacity(8)
    let batch = minip2p.Batch.with_capacity(65_536)
    while true {
        while endpoint.poll(mut batch)? {
            let events = batch.all_events()
            while events.next()? is .Some(event) {
                match event {
                    .Core { event: .Data { key, payload } } => {
                        received += payload.len()
                        endpoint.consumed(key, payload.len())?
                    }
                    .Core { event: .RemoteFinished { key } } => endpoint.finish(key)?,
                    _ => {}
                }
            }
        }
        let _ = std.sys.Poll.wait(mut poller, mut ready, endpoint.timeout_ns()?)?
    }
}
```

Everything in an event borrows the batch, until the next `poll` into it: copy what you keep. Text comes as UTF-8 bytes. End each `match` with `_ => {}`, because later versions add events.

### Dials and connections

Every dial ends in one `ConnectSettled`. Right before it, `.Control { event: .DialSettled { id, outcome, .. } }` says how it went, with each address that failed and why:

```blood
fn describe(outcome: minip2p.DialOutcome) -> str {
    match outcome {
        .Connected { path: .Relayed { .. }, .. } => "connected through a relay",
        .Connected { .. } => "connected",
        .Cancelled => "cancelled",
        .TimedOut { elapsed_ms, .. } => "gave up after $elapsed_ms ms",
        .Failed { candidates, .. } => {
            let left = candidates
            if left.next() is .Some(failure) { std.text.from_utf8_lossy(failure.reason) } else { "failed" }
        }
        _ => "no way to the peer",
    }
}
```

- `connect_any` dials several addresses of one peer at once, and the first to connect wins. `connect_peer` takes only a peer id, and looks for the peer at your [relays](#behind-a-nat) and the addresses it has learned.
- **`cancel_connect(id)` gives up on a dial**, which then settles as `Cancelled`. It does nothing to a dial that has settled: use `disconnect` on its connection. A dial gives up by itself after 30 seconds, or after `with_connect_deadline`.
- `PeerReady` means that a peer has said which protocols it speaks. `Identified` has the rest of what it says about itself, and only its key is proven. `with_agent_version` sets what peers see of you.
- `ping(peer)` is answered by `Pong` with the round-trip time, or by `PingFailed`.
- `conn_info(conn)`, `conn_of(peer)`, `peers()`, `peer_info(peer)` and `stats()` tell how things are now.
- `ConnClosing` comes before `ConnClosed` and says why, unless you called `disconnect`. `FailureCause` does the same for `Failed`. When both sides dial at once, `ConnReplaced` tells that one connection has replaced the other: open new streams on the new one.
- `add_protocol` adds a protocol later, but peers that already identified this endpoint don't learn of it.
- `set_external_addrs` tells peers about addresses the endpoint can't see itself, such as a forwarded port.

### Keys

The identity is one of `with_seed`, `with_hybrid_seed` for a post-quantum one from 64 random bytes, and `with_keypair` for a key that another libp2p program saved.

By default, connections agree on their keys with a post-quantum exchange if the peer can. `with_key_exchange(.RequirePostQuantum)` refuses other peers. With `with_post_quantum_peers_only()` too, peers also need a post-quantum identity, and so does this endpoint. Other libp2p implementations may not be able to connect then.

### Closing

`close()` ends the endpoint at once. `close_within` first sends what is left and tells the peers. It blocks until that is done, for at most the time you give it:

```blood
/// `true` if every connection finished in time.
fn leave(move endpoint: minip2p.Endpoint, mut batch: minip2p.Batch) -> bool needs { minip2p.Native } fails { minip2p.Error } {
    let closing = endpoint.close_within(minip2p.DEFAULT_CLOSE_TIMEOUT_MS)
    defer closing.close()
    let clean = false
    while closing.poll(mut batch)? {
        let events = batch.all_events()
        while events.next()? is .Some(event) {
            if event is .Control { event: .Closed { report } } { clean = report.outcome == .Drained }
        }
    }
    clean
}
```

Deregister the endpoint, or close the poller, first. That everything was sent doesn't mean that the peer's program has read it: see [Known limits](#known-limits). A portable endpoint has [`close_with_report`](#closing-a-portable-endpoint) instead.

### Backpressure and memory

- **Sending:** `send` returns how many bytes it took. Skip those and send the rest at once, until all is taken or it returns 0. **Wait for `Writable` only after a 0.** One call takes at most 256 KiB, whatever the settings, so a smaller number doesn't mean that the stream is full, and `Writable` may then never come. Don't send empty data: that always returns 0, and no `Writable` follows.
- **The send queue** holds what the connection can't take yet: by default 256 KiB per stream, and per connection 1 MiB with QUIC or 4 MiB with TCP, of which 256 KiB are kept for the library's own streams. To change that, set `max_pending_bytes_per_stream` and `max_pending_connection_bytes` in `QuicLimits`, or `max_buffered_send` and `max_total_buffered_send` in `YamuxConfig`.
- **`send_queued`** takes everything or nothing, and holds what the stream has no room for. `WriteAccepted` tells when it is all sent on. It holds at most 8 MiB on all streams, or what `with_write_budget` says, and then answers `OverBudget`.
- **Receiving:** a peer can send one window on each stream, 1.25 MB with QUIC, before it needs `consumed`. Hold that back while you are busy, and the peer waits. For a protocol added by `with_protocol_options` with `.Automatic`, the endpoint does it for you, and a slow program no longer slows the peer down. The same setting limits how many streams peers can open. QUIC has no limit for a whole connection by default, so a peer with many streams can use much more.
- **The batch** grows only when one event doesn't fit, such as a large Gossipsub message, and then keeps its size. Data is split to fit.

An endpoint that strangers can reach should have lower limits. `.None` keeps a default, and the documentation of each field says what that is:

```blood
fn small_limits(move config: minip2p.Config) -> minip2p.Config {
    let quic = minip2p.QuicLimits {
        max_connections: .Some(64),
        max_streams_per_connection: .Some(16),
        stream_receive_window: .Some(262_144),
        connection_receive_window: .Some(.AtMost(1_048_576)),
    }
    let tcp = minip2p.TcpConfig {
        max_connections: .Some(64),
        yamux: minip2p.YamuxConfig { receive_window: .Some(262_144), max_streams: .Some(16) },
    }
    move config.with_quic_limits(quic).with_tcp_config(tcp)
}
```

With a limit for the whole connection, a stream you don't read can hold up the others.

### Gossipsub

`with_gossipsub()` turns it on, and `with_gossipsub_config` also changes its settings. Messages are signed, and each arrives once.

```blood
fn join(mut endpoint: minip2p.Endpoint) needs { minip2p.Native } fails { minip2p.Error, minip2p.GossipsubError } {
    let _ = endpoint.subscribe("news")?
}

/// `false` if too many messages wait for a peer: poll, then try again.
fn announce(mut endpoint: minip2p.Endpoint, text: str) -> bool needs { minip2p.Native } fails { minip2p.Error, minip2p.GossipsubError } {
    try { endpoint.publish("news", text)?; true } catch {
        minip2p.GossipsubError.Backpressure => false,
        _ => ?
    }
}
```

- Messages come as `.Pubsub { event: .Message { from, data, .. } }`. `from` is the author, not necessarily the peer that passed it on. An endpoint doesn't get its own messages.
- `publish` succeeds even if nobody listens. Wait for a `PeerSubscribed` with your topic first.
- Gossipsub makes no connections. Use `connect` or discovery.
- A message can have 64 KiB, with its topic, author and signature.

### Finding peers

```blood
fn local_network() -> minip2p.Config {
    minip2p.Config.new()
        .with_listen("/ip4/0.0.0.0/udp/0/quic-v1")
        .with_protocol("/my-app/1")
        .with_mdns()
        .with_discovery()
}
```

- `with_mdns()` finds peers on the same local network. Everyone there can see the peer id and addresses.
- mDNS works on every network interface, whatever addresses you listen on. On a machine with several networks, name the local addresses of those it may use:

  ```blood
  let mdns = minip2p.MdnsConfig.new()
  mdns.interfaces = .Some(["192.168.1.5"])
  let config = minip2p.Config.new().with_mdns_config(mdns)
  ```

  It is silent everywhere else, also when that address goes away, for example because the router gives out another. `MdnsFailed` then has `SelectedAddressUnavailable`, and mDNS starts there again once the address is back.
- `with_discovery()` tells the peers of a Gossipsub network about each other with signed beacons, and turns Gossipsub on. It needs a first connection, by `connect` or mDNS.
- Both dial the peers they find. The result is a `Connected`, without `ConnectSettled`, or a `.Discovery` event `DialFailed`. To choose yourself, set `auto_dial` to `.Some(false)` in a `PeerDiscoveryConfig`, pass it to `with_peer_discovery_config`, and dial from `PeerDiscovered` or `known_peers()`. Add `/p2p/` and the peer id to an address before you pass it to `connect`.
- **Being found is no reason to trust a peer.** Check `peer_id(conn)` as always. Over mDNS, anyone can claim any address for any peer.
- When mDNS fails, `MdnsFailed` says why, and it tries again by itself. Everything else carries on, mDNS on other interfaces too.

### Behind a NAT

A relay makes an endpoint reachable that can't be dialed directly, such as one behind a home router. The endpoint reserves a place on the relay, and others dial it through there. Then both sides try to replace that connection with a direct one, by hole punching.

Both sides name the same relay. `relay` is its address with the peer id, as `addr()` returns it, and could be [one of yours](#relaying-for-others):

```blood
fn behind_nat(relay: str) -> minip2p.Config {
    minip2p.Config.new()
        .with_listen("/ip4/0.0.0.0/udp/0/quic-v1")
        .with_protocol("/my-app/1")
        .with_relay(relay)
}

/// Dials `peer`, a peer id, through the relay, once that peer has its `RelayReserved`.
fn reach(mut endpoint: minip2p.Endpoint, peer: str) -> minip2p.ConnectId needs { minip2p.Native } fails { minip2p.Error } {
    endpoint.connect_peer(peer)?
}
```

- **Wait for `.Nat { event: .RelayReserved { .. } }`** on the endpoint to be reached. The endpoint renews the reservation by itself, and `active_reservation()` returns it. After the computer has slept, call `resume()` to renew it at once.
- `ConnectSettled` waits for hole punching to succeed or fail, so use the connection it names. `path(conn)` says whether that is `Direct`, `Punched` or `Relayed`.
- **On the side that was dialed**, the first connection can be a relayed one that a direct one soon replaces. Streams don't move, so let the dialer open them, after its `ConnectSettled`.
- Hole punching needs QUIC on both sides, and doesn't work through every NAT. If it fails, the relayed connection stays, within [the relay's limits](#relaying-for-others) on time and bytes.
- When you know a peer's addresses, use `connect` or `connect_any`: they try the relay as well, shortly after the addresses. There are no `/p2p-circuit` addresses to dial.
- `with_nat` changes one setting at a time. `.ForceRelay { on: true }` uses relays only, and `.HolePunching { on: false }` keeps relayed connections. `.Reserve { policy: .Never }` suits an endpoint that only dials. `with_circuit_limit` sets the memory of relayed connections.

To find out whether an endpoint is reachable, add AutoNAT servers that you trust with `with_autonat_server`. `reachability()` and `ReachabilityChanged` tell the verdict. **It takes three servers that agree**, or as many as `.ConfidenceThreshold` says: with fewer it stays `Unknown`. An endpoint found to be public gives up its reservation, unless its policy is `.Always`.

### Relaying for others

A relay on a public address lets peers that can't be reached directly [be reached through it](#behind-a-nat):

```blood
fn open_relay(seed: [u8]) -> minip2p.Endpoint needs { minip2p.Native } fails { minip2p.ConfigError } {
    let config = minip2p.Config.new()
        .with_seed(seed)
        .with_listen("/ip4/0.0.0.0/udp/4001/quic-v1")
        .with_relay_server(minip2p.RelayServerConfig { max_reservations: 256, max_circuits: 64 })
        .with_relay_server_announce("/ip4/192.0.2.7/udp/4001/quic-v1")
    minip2p.Endpoint.open_config(config)?
}
```

- **Announce an address that peers can dial** when you listen on `0.0.0.0` or `::`, which the relay leaves out of what it tells peers.
- By default a relayed connection ends after 2 minutes or 128 KiB in one direction. `max_circuit_duration_secs` and `max_circuit_bytes` change that, and 0 is unlimited.
- `.RelayServer` events report reservations, relayed connections and refusals. `set_relay_server_accepting(false)` takes no new ones and keeps those there are.
- `with_relay_mesh` joins several relays that share a seed, so that each reaches the peers of all. Every node also needs a seed of its own in `RelayMeshConfig`, and their clocks have to agree.

### Portable endpoints

A `PortableEndpoint` has no sockets. Your program moves its IP packets and sets its clock, as in a simulation or over a tunnel. It speaks TCP only.

```blood
fn open_portable() -> minip2p.PortableEndpoint needs { minip2p.PortableNative, minip2p.Native } fails { minip2p.ConfigError } {
    let config = minip2p.Config.new().with_listen("/ip4/10.0.0.1/tcp/4001").with_protocol("/my-app/1")
    minip2p.PortableEndpoint.open("10.0.0.1/24", config)?
}

/// One turn: takes the packets that arrived and returns those to deliver. The next turn is due when a
/// packet arrives, or `timeout_ms()` after `now_ms`.
fn turn(
    mut endpoint: minip2p.PortableEndpoint,
    mut batch: minip2p.Batch,
    now_ms: u64,
    arrived: Vec<std.bytes.Bytes>,
) -> Vec<std.bytes.Bytes> needs { minip2p.PortableNative, minip2p.Native } fails { minip2p.Error } {
    endpoint.set_clock(minip2p.Now.from_millis(now_ms))?
    for packet in arrived {
        // `false` means that the queue is full. Dropping the packet is fine: TCP sends it again.
        let _ = endpoint.put_packet(packet)?
    }
    while endpoint.poll(mut batch)? {
        let events = batch.all_events()
        while events.next()? is .Some(event) {
            if event is .Core { event: .Data { key, payload } } { endpoint.consumed(key, payload.len())? }
        }
    }
    let out: Vec<std.bytes.Bytes> = []
    let packet = std.bytes.Bytes.new()
    while endpoint.take_packet(mut packet)? {
        let copy = std.bytes.Bytes.new()
        copy.push_bytes(packet)
        out.push(move copy)
    }
    out
}
```

- Provide both `minip2p.PortableNative` and `minip2p.Native`.
- **It stays on the thread that opened it**, and ends with that thread. `PortableNative` isn't `shareable`, so the compiler refuses to use it in another task. An `Endpoint` may be used from any thread.
- **Take every packet after each poll.** While 256 wait, the endpoint can neither send nor receive. `with_link` changes that number and the MTU, which is 1500.
- **To only dial, leave `with_listen` out.** `listen_addrs()` then fails until `listen_on` adds an address. An `Endpoint` always needs one.
- The clock never runs by itself and can't go back.
- `endpoint.with({ e => e.publish("news", b"hello")? })?` calls the functions of other features. Gossipsub, discovery, mDNS and the relay server work here, but a portable relay can't announce addresses or join a mesh. QUIC, WebTransport and `register` don't, and [`close_with_report`](#closing-a-portable-endpoint) takes the place of `close_within`. Relays do work, with `.HolePunching { on: false }`.
- `with_socket_limits` sets the size and number of its TCP sockets: 8 KiB each way and 16 by default.

#### Closing a portable endpoint

`close()` frees the endpoint and loses the packets you haven't taken, so peers aren't told. `close_with_report` keeps the last events and the packets that tell them. It doesn't wait, so it takes no time limit:

```blood
/// Adds the last packets to `out`, for you to deliver. `true` if every connection was closed on this side.
fn leave_portable(
    move endpoint: minip2p.PortableEndpoint,
    mut batch: minip2p.Batch,
    mut out: Vec<std.bytes.Bytes>,
) -> bool needs { minip2p.PortableNative, minip2p.Native } fails { minip2p.Error } {
    let closing = endpoint.close_with_report()
    defer closing.close()
    let drained = false
    while closing.poll(mut batch)? {
        let events = batch.all_events()
        while events.next()? is .Some(event) {
            if event is .Control { event: .Closed { report } } { drained = report.outcome == .Drained }
        }
    }
    let packet = std.bytes.Bytes.new()
    while closing.take_packet(mut packet)? {
        let copy = std.bytes.Bytes.new()
        copy.push_bytes(packet)
        out.push(move copy)
    }
    drained
}
```

- **Take the waiting packets before you close**, as `turn` does. Last packets that find no room in the queue are never sent.
- **Deliver the last packets**, even after `closing.close()`. Peers learn of the close only from them, and nothing is sent again if one is lost.
- **`Drained` is about this side only.** It means that every connection was closed here, not that a peer knows or has read everything. To make up for lost packets, `disconnect` each connection first and take turns for up to 10 seconds more: until you close the endpoint, TCP sends them again. Your own `ConnClosed` comes at once and doesn't show that the peer knows.
- What can't close at once, such as a dial under way, is in `report.unfinished`. The outcome is then `DeadlineExpired`.
- Bytes in the last events owe no `consumed`.

## Known limits

- `close`, `close_within`, `close_with_report` and `disconnect` can lose data the other program hasn't read yet. `finish` your stream, and close only after the peer has answered and finished too. The side that answered waits for `ConnClosed` instead of closing. `has_pending()` being `false` only means that nothing is left to send. Data without a `RemoteFinished` after it may be incomplete.
- On QUIC, WebTransport included, a close is sent once, in one UDP packet. If it is lost, the other peer notices only after the QUIC idle timeout, 30 seconds by default. On TCP the system sends a lost close again, but not for a [portable endpoint](#closing-a-portable-endpoint) that has closed. A minip2p peer that hears nothing more over TCP notices after about 40 seconds.
- At most 64 endpoints can be open at once, portable ones included.
- mDNS is tested on a simulated network, and hole punching on loopback: neither between real machines.

## Where this comes from

This repository is generated. Please send issues and changes to [deepso7/minip2p](https://github.com/deepso7/minip2p).

| | |
| --- | --- |
| Source | [`@COMMIT@`](https://github.com/deepso7/minip2p/tree/@COMMIT@) |
| Compiler | `@RUSTC@` |
| `lib/linux-x86_64/libminip2p_blood_cabi.a` SHA-256 | `@SHA256@` |
| `lib/macos-arm64/libminip2p_blood_cabi.a` SHA-256 | `@MACOS_SHA256@` |

`scripts/package-blood.sh` in that repository builds the libraries from `crates/blood-cabi` with the locked dependencies, removes debug information from the Linux one and copies the Blood sources from `bindings/blood/minip2p`.

Licensed under the [MIT License](LICENSE). [NOTICE](NOTICE) has the licenses of the third-party code in the libraries.
