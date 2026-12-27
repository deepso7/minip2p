# minip2p for Blood

[Blood](https://github.com/anomalyco/blood) bindings for [minip2p](https://github.com/deepso7/minip2p), a small libp2p implementation in Rust. The Rust library is included prebuilt, so you don't need Rust.

**Experimental.** The API can change in any release. There are three ways to open an endpoint:

- `Endpoint.open()` is for trying it out on one machine: QUIC on `127.0.0.1`, a fresh key and the protocol `/echo/1`.
- `Endpoint.open_with()` takes your own key, QUIC address and protocol, so it also connects machines.
- `Endpoint.open_config()` takes any number of addresses and protocols, over QUIC, WebTransport and TCP, and turns on [Gossipsub](#gossipsub), [discovery](#finding-peers) and a [relay server](#relaying-for-others).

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

- `send` may take only part of the data. `0` means the stream is full: wait for `Writable`.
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
| Key | new each time | your seed | your seed, or new each time without `with_seed` |
| Listens on | `127.0.0.1`, QUIC, a free port | one QUIC address | each `with_listen`, QUIC, WebTransport or TCP |
| Protocols | `/echo/1` | one | each `with_protocol`, or none |
| Events | `batch.events()` | `batch.events()` | `batch.all_events()` |
| On failure | `Error.OpenFailed` | a `Reason` | a `Reason` and a message |

- An endpoint needs a listen address, and can only dial over a transport that it also listens on. Add a TCP address to dial TCP.
- `with_listen_default()` listens for QUIC on every IPv4 and IPv6 interface, each on a free port. Don't combine it with QUIC addresses of your own.
- `listen_addrs()` returns every address with the peer id, and `addr()` the first. Put a real IP in place of a `0.0.0.0` before you give one to a peer.
- `open_stream(conn)` opens a stream for the first protocol, `open_stream_on(conn, protocol)` for any of them.
- Browsers can connect to `/ip4/0.0.0.0/udp/4001/quic-v1/webtransport`. It shares its port with the QUIC address. The endpoint makes its own certificate, whose hash is in the address, and replaces it every 13 days: on `ListenAddressesChanged`, give browsers the new address. `with_webtransport_certificate` uses the certificate of your domain instead.
- Settings are checked only when the endpoint opens. `ConfigError.message` then says which one is wrong. After a later call fails, `last_error()` can say more.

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

### Backpressure and memory

- **Sending:** the endpoint queues at most 256 KiB per stream that the connection can't take yet, and per connection 1 MiB with QUIC or 4 MiB with TCP. Beyond that, `send` returns less than you gave it, or 0. Keep the rest, and go on after `Writable`.
- **Receiving:** a peer can send one window on each stream, 1.25 MB with QUIC, before it needs `consumed`. Hold that back while you are busy, and the peer waits. QUIC has no limit for a whole connection by default, so a peer with many streams can use much more.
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
- `with_discovery()` tells the peers of a Gossipsub network about each other with signed beacons, and turns Gossipsub on. It needs a first connection, by `connect` or mDNS.
- Both dial the peers they find. The result is a `Connected`, without `ConnectSettled`, or a `.Discovery` event `DialFailed`. To choose yourself, set `auto_dial` to `.Some(false)` in a `PeerDiscoveryConfig`, pass it to `with_peer_discovery_config`, and dial from `PeerDiscovered` or `known_peers()`. Add `/p2p/` and the peer id to an address before you pass it to `connect`.
- **Being found is no reason to trust a peer.** Check `peer_id(conn)` as always. Over mDNS, anyone can claim any address for any peer.
- When mDNS fails, `MdnsFailed` says why, and it tries again by itself. Everything else carries on.

### Relaying for others

A relay on a public address lets peers that can't be reached directly be reached through it:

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
- The clock never runs by itself and can't go back.
- `endpoint.with({ e => e.publish("news", b"hello")? })?` calls the functions of other features. Gossipsub, discovery, mDNS and the relay server work here, but a portable relay can't announce addresses or join a mesh. QUIC, WebTransport and `register` don't.
- `with_socket_limits` sets the size and number of its TCP sockets: 8 KiB each way and 16 by default.

## Known limits

- `close` and `disconnect` can lose data the other program hasn't read yet. `finish` your stream, and close only after the peer has answered and finished too. The side that answered waits for `ConnClosed` instead of closing. `has_pending()` being `false` only means that nothing is left to send. Data without a `RemoteFinished` after it may be incomplete.
- A close is sent once, in one UDP packet. If it is lost, the other peer notices only after the 30-second QUIC idle timeout.
- You can't cancel a single dial.
- At most 64 endpoints can be open at once, portable ones included.
- mDNS is tested on a simulated network, not between real machines.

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
