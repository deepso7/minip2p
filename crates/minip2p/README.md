# minip2p-rs

Application-facing `Endpoint` API for minip2p.

Inbound stream caps require QUIC's `connection_receive_window` to be unlimited (the default); otherwise queued streams could exhaust shared credit and prevent admitted streams from finishing. TCP/Yamux has no connection-level receive window and is unaffected.

`EndpointBuilder::protocol_with_inbound_limit(id, NonZeroUsize)` registers a protocol and limits its concurrently open inbound streams across all peers. Excess negotiated streams wait FIFO: their `StreamReady`, data, and remote write-close are delivered only when an earlier inbound stream fully ends. Outbound streams do not count, and ordinary `protocol` registration remains uncapped. Queued data stays unacknowledged so transport receive budgets backpressure the sender. Streams that end while waiting are silently discarded. Repeating the setter replaces the limit without changing its protocol handle; combine it with `manual_ack_protocol` for manual acknowledgement.

```bash
cargo add minip2p-rs
```

The package is named `minip2p-rs` on crates.io and its library target remains `minip2p`, so application imports stay concise:

This crate provides one `Endpoint`: batteries-included on std, and caller-driven over any transport and clock on the portable platform, with the same methods on both.

```rust
let mut endpoint = minip2p::Endpoint::builder()
    .agent_version("my-app/0.1.0")
    .protocol("/myapp/1.0.0")
    .listen_default()?
    .bind()?;

for address in endpoint.listen_all()? {
    println!("{address}");
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Listening is address-shaped: pass complete multiaddresses to `EndpointBuilder::listen_on` (or `listen_on_multiaddr`), or use `listen_default` for dual-stack QUIC wildcards. The transport is inferred from each address. `bind` starts accepting on every listen address, QUIC and TCP alike; `listen_all` reports them. A `/…/udp/<port>/quic-v1/webtransport` address (no `/certhash`) serves browsers over libp2p WebTransport; next to a `quic-v1` address on the same host and port it shares that UDP socket, and `listen_all` reports it with the node's current certhashes. By default those come from self-signed certificates derived from the identity key, which rotate every 13 days on the host's wall clock; each rotation emits one `EndpointEvent::ListenAddressesChanged { addrs }` carrying the whole new listen set (what `listen_all` now returns) for the app to republish, and Identify advertises the new set from the same poll on. Addresses from the previous period keep dialing. A node with a domain can instead serve a CA-signed certificate with `EndpointBuilder::webtransport_certificate_pem(chain_pem, key_pem)` (certbot's `fullchain.pem` and `privkey.pem`): browsers then check it like any HTTPS page and dial a stable `/dns/<name>/udp/<port>/quic-v1/webtransport/p2p/…` address, the listen addresses carry no certhash and never rotate. After a renewal, `Endpoint::set_webtransport_certificate_pem(chain_pem, key_pem)` swaps the certificate in without a restart: new handshakes get it, live connections keep theirs, and on any error (`SetWebTransportCertificateError`: `NotConfigured`, `Pem`, `Invalid`) the current one stays. Relay-server announce addresses follow the mode: a WebTransport one carries its `/certhash` with derived certificates and none with a CA-signed one. WebTransport is opt-in: `listen_default` does not include it.

The listen setters reject a malformed or unsupported address at once with an `EndpointOptionsError`, and `bind` returns a `BindError` naming what failed: `Options` for inconsistent options (no transport, a second QUIC address for one family, ...), `Quic` or `Listen` for a socket the platform refused (a port in use, say, with its `IoErrorKind`), and `Swarm`, `RelayServer`, `Gossipsub`, `Discovery`, or `Mdns`/`MdnsSocket` for that part's own configuration or setup. `NatConfig` (a `NatConfigError`, the same one the portable builder reports) refuses NAT configuration that cannot run: no relay or AutoNAT server (leave NAT unconfigured and discovery or mDNS turns it on for the peers they find), a reservation policy other than `Never` without a relay, or relays with DCUtR on an endpoint built without QUIC. Capability setters only record what you asked for, in any order, and are all checked at `bind`, before any socket opens. `.autonat_server(..)` alone holds no reservation (`ReservationPolicy::Never`). `Entropy` means the operating system's entropy source failed while seeding a capability. `?` converts an `EndpointOptionsError` into a `BindError`, so a builder chain needs only the one error type. Bind errors happen before any event is polled; nothing later reuses them.

## Connecting and the event loop

`Endpoint::connect` is the one Connection-attempt entry point. It takes a `PeerId`, one complete peer address, or a list of complete addresses naming the same peer, and returns a `ConnectId` immediately. Candidate racing, Name resolution, relay fallback, and direct-path upgrade all belong to that attempt, which ends with exactly one `EndpointEvent::ConnectSettled` (connected, failed, or cancelled). `ConnectOutcome::Connected { conn_id, path }` carries the connection's `Path` as the attempt settled, which stays true after that connection is replaced or closed. A failure is `ConnectFailure::NoUsableRoute` only when no route ever started; once a dial or a relay started, it is `AllRoutesFailed` (or `Timeout`), carrying one `RelayFailure` per relay tried, each naming the relay's address. With a relay leg, a Relayed path settles Connected once the direct upgrade stops: the remote never started DCUtR within `NatConfig::dcutr_start_timeout_ms` (10 s), an exchange or the whole upgrade ran out its budget, or every hole-punch round failed (ADR 0017). `cancel_connect` is the explicit cancellation; giving up a local wait never cancels anything.

`Endpoint::wait` is the one blocking wait over the one Endpoint event stream. The canonical loop dispatches unrelated events while it waits for a correlated one:

```rust,no_run
use std::time::{Duration, Instant};
use minip2p::{ConnectOutcome, Endpoint, EndpointEvent, EndpointWaitOutcome, PeerAddr};

let mut endpoint = Endpoint::builder().listen_default()?.bind()?;
let target: PeerAddr =
    "/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
        .parse()?;
let connect_id = endpoint.connect(target)?;
let deadline = Instant::now() + Duration::from_secs(10);
loop {
    // `wait` still serves events once the deadline has passed: enforce it here.
    if Instant::now() >= deadline {
        endpoint.cancel_connect(connect_id); // explicit: the deadline is only local
        break;
    }
    match endpoint.wait(deadline)? {
        EndpointWaitOutcome::Event(EndpointEvent::ConnectSettled { connect_id: id, outcome, .. })
            if id == connect_id =>
        {
            match outcome {
                ConnectOutcome::Connected { conn_id, path } => {
                    println!("connected: {conn_id:?} over {path:?}")
                }
                other => println!("not connected: {other:?}"),
            }
            break;
        }
        EndpointWaitOutcome::Event(other) => println!("{other:?}"), // dispatch as usual
        EndpointWaitOutcome::Deadline => {} // the clock check above gives up
        _ => {} // a WaitHandle woke us; service commands
    }
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Every dial goes through `connect` and its attempt policy, on the std and the portable endpoint alike.

`set_external_addresses` replaces the externally validated addresses advertised through Identify alongside the bound ones; NAT and relay-server contributions are kept and merged after them.

## Portable endpoint

There is one endpoint type, `Endpoint<P>`, generic over the platform `P` that supplies what differs between hosts: the clock, the transports, Name resolution, and (on std) the blocking wait (ADR 0029). The std `Endpoint` above is `Endpoint<StdPlatform>`, the default. `PortableEndpoint<T, E, C>` is `Endpoint<Portable<T, E, C>>`: it runs over any `Transport` `T` with no sockets or executor, drawing entropy from `E` and time from the host's `Clock` `C`, which every call samples once. Every method both share (`connect`, `poll`, the stream operations, `ping`, pubsub, the state getters, ...) is the same method, so they drive the same batches and emit the same event stream in the same order (see the event loop section below). Disable default features for `no_std + alloc`, then provide identity, entropy, a clock, and a transport explicitly:

```rust,ignore
let mut endpoint = minip2p::PortableEndpointBuilder::new(&identity, entropy, clock)
    .agent_version("my-device/0.1.0")
    .protocol("/myapp/1.0.0")
    .build(transport)?;

let events = endpoint.poll()?;
let deadline = endpoint.next_deadline();
```

A host that takes its own time sample each turn passes a `ManualClock` and sets it with `at`: `endpoint.at(now).poll()?`, `endpoint.at(now).send_stream(stream, data)`.

The portable endpoint supports listening (`listen_on(addr)` and `listen_all()`), Connection attempts, ping, Identify inspection, custom streams (`add_protocol` registers one after build), state statistics, and consuming `close()`, which runs up to two final drives (the second sends the closes the first ran; a failed one stops there) and returns the same `CloseReport` type as std `close_within`: its events, every error, and the connections still tracked when the transport is dropped (mDNS goodbyes are best effort there: one that could not be sent is an `EndpointEvent::MdnsFailed` among the report's events). Build failures are a `PortableBuildError` naming the part that failed (`ListenAddress`, `NatConfig`, `Gossipsub`, `MdnsConfig`, ...). There is no access to the raw swarm: every dial goes through `connect`.

### Capabilities

`PortableEndpointBuilder` configures each capability behind its own Cargo feature, over any transport; none of them needs smoltcp:

| Feature | Builder setters |
| --- | --- |
| `pubsub` | `.gossipsub()`, `.gossipsub_config(..)` |
| `discovery` | signed `.discovery()`, `.discovery_config(..)`, `.peer_discovery_config(..)`; includes `pubsub` |
| `mdns` | `.mdns(io, config)` over any caller-owned `MdnsIo`, `.peer_discovery_config(..)` |
| `autonat` | `.autonat_server(server)`, `.nat_config(..)` |
| `relay` | `.relay(addr)`; includes `autonat` |
| `relay-server` | `.relay_server()`, `.relay_server_config(..)`; `set_relay_server_accepting` on the endpoint |

These are the same feature names as the std `Endpoint`'s. `PortableEndpointBuilder` and `SmoltcpEndpointBuilder` are `EndpointBuilder<K>` over their platform's state, like `Endpoint<P>` (ADR 0029), so the shared setters are literally the same methods on all three; only each platform's own (`mdns`, `listen`, `tcp_config`, ...) differ. Setters only record intent and return the builder; the same Endpoint setup applies the defaults, validates, registers and installs them on both, so a configuration behaves alike on either, and errors surface at build. With `autonat` or `relay` built, `discovery` and `mdns` turn NAT on with no servers, so discovered peers are dialed through the connect race. A capability's protocols are advertised through Identify only when its configuration uses them.

`.mdns(io, config)` takes the carrier by value and stores it as a `Box<dyn MdnsIo>`, so it must be `'static`; keep a handle to whatever it runs on to reconfigure it later. The mDNS seed comes from the builder's entropy. The endpoint polls the transport again after each mDNS tick, since a carrier may share the transport's stack.

Relay paths turn a relay bridge into a connection, which takes circuit operations from the transport. `build(transport)` works over any transport and rejects relay configuration with `PortableBuildError::NatConfig(NatConfigError::RelayWithoutCircuits)`; wrap the transport in a `CircuitTransport` and call `build_with_circuits(transport)` to run relays. AutoNAT alone needs nothing from the transport. Portable endpoints do not run DCUtR, so `.relay(..)` without a `nat_config` uses `dcutr = false`, and an explicit portable relay configuration sets `NatConfig::dcutr = false` (direct candidates still race the relay leg, and the attempt settles on the circuit once none is left) or `force_relay` (relay only); otherwise the build fails with `NatConfigError::RelayWithDcutr`, as it does on a std endpoint built without QUIC.

### smoltcp

For an embedded TCP endpoint, enable `smoltcp` with default features disabled. The host owns the smoltcp device and interface; minip2p owns the TCP, Noise XX, Yamux, Identify, Ping, and application-protocol state above them:

```bash
cargo add minip2p-rs --no-default-features --features smoltcp,discovery
```

`.smoltcp(stack)` turns the builder into a `SmoltcpEndpointBuilder` that installs TCP (and mDNS, when asked) on one shared `SmoltcpStack` and builds an ordinary `PortableEndpoint` over a `SmoltcpTransport`. TCP and mDNS on the stack come with `smoltcp`; `pubsub` adds `.gossipsub()` and `discovery` signed `.discovery()`:

```rust,ignore
let mut endpoint = PortableEndpointBuilder::new(&identity, entropy, clock)
    .smoltcp(stack.clone())
    .listen("/ip4/0.0.0.0/tcp/4001")
    .mdns()
    .discovery()
    .protocol("/myapp/1.0.0")
    .build()?;
```

Use `tcp_config`, `smoltcp_config`, `mdns_config`, `mdns_carrier_config`, `gossipsub_config`, `discovery_config`, and `peer_discovery_config` only when overriding defaults. Keep a cloned `SmoltcpStack` to reconfigure the interface later: a wildcard listener follows the interface's addresses, and Identify advertises a changed address without another `listen`. `poll()` advances every enabled service and `next_deadline()` folds their timelines.

Portable AutoNAT is opt-in, and does not pull circuit transport state into an AutoNAT-only binary. Enable `autonat`, configure trusted servers, and read the latest verdict from the same caller-driven endpoint. A verdict needs a quorum of distinct servers (3 of the last 5 by default), and a public one reports only addresses that quorum confirms, so with fewer than three reachable servers reachability stays Unknown:

```rust,ignore
let mut endpoint = PortableEndpointBuilder::new(&identity, entropy, clock)
    .smoltcp(stack)
    .listen("/ip4/0.0.0.0/tcp/4001")
    .autonat_server(server_a)
    .autonat_server(server_b)
    .autonat_server(server_c)
    .build()?;

for event in endpoint.poll()? {
    // ReachabilityChanged is emitted once enough distinct servers agree.
    // Handle that and ordinary endpoint events here.
}
let reachability = endpoint.reachability();
```

Once at least one TCP listen address exists, the first due `poll()` starts a probe by dialing the configured server. Successful exchanges emit `EndpointEvent::Nat(NatEvent::ReachabilityChanged { .. })` after the configured confidence threshold is met; `reachability()` then returns that same settled verdict. Until a server exchange succeeds, it remains `Unknown`.

With `smoltcp` and `relay`, the smoltcp builder wraps its TCP transport in a `CircuitTransport` itself, so a relay just works. This one connects only through the relay:

```rust,ignore
let mut endpoint = PortableEndpointBuilder::new(&identity, entropy, clock)
    .smoltcp(stack)
    .nat_config(NatConfig {
        force_relay: true,
        reservation_policy: ReservationPolicy::Never,
        ..NatConfig::default()
    })
    .relay(relay_addr)
    .build()?;

let connect = endpoint.connect(&remote_peer)?;
while endpoint.path(&remote_peer).is_none() {
    for event in endpoint.poll()? {
        // Handle EndpointEvent::Nat and ordinary endpoint events.
    }
}
```

`.relay(addr)` means the same on every endpoint: it adds a relay as a path, not a mode. Connects race direct candidates against a leg through the relay (and upgrade with DCUtR on a std endpoint with QUIC), and without `.nat_config(..)` the endpoint holds a reservation on the relay while it is not known to be public (`ReservationPolicy::WhenPrivate`, so also while reachability is `Unknown`, with or without AutoNAT servers), with `dcutr = false` where the endpoint does not run DCUtR. Relay-only connects are `NatConfig::force_relay`, as above. `.nat_config(..)` sets a base that is kept as given, and a second call replaces the first; `.relay(..)` and `.autonat_server(..)` add to its lists in either order (base first, then the setters in call order, without exact repeats). Use `ReservationPolicy::Never` for a device that only dials out, and `ReservationPolicy::Always` for one that must remain reachable through the relay.

## Transports

QUIC comes with the default `std + quic + pq` features. `pq` adds hybrid post-quantum key exchange (`X25519MLKEM768`, RFC 10024) to QUIC and WebTransport TLS, offered first and falling back to X25519 for classical peers; `pq` also enables RFC 10073 `ML-DSA-65 + Ed25519` composite host identities (`Keypair::generate_hybrid`, `minip2p-identity`'s `HybridKeypair`) and their verification in TLS host keys, Noise, Gossipsub (with `GossipsubConfig::require_pq_auth`) and relay-mesh member proofs; a composite identity's QUIC node also serves ML-DSA-65 TLS certificates to peers that accept them (`minip2p-quic`'s `QuicNodeConfig::pq_auth`). Build with `default-features = false, features = ["std", "quic"]` for a classical-only build with no ML-KEM or ML-DSA code (see `minip2p-quic`'s README for the policy and audit notes). With `pq`, TCP connections and relayed circuits also offer the hybrid post-quantum Noise handshake `/minip2p/noise-mlkem768-hfs/1.0.0` (`XXhfs`: X25519 + ML-KEM-768, with transcript-bound identity signatures) before `/noise`; dialing a TCP or circuit peer that only speaks `/noise` (any other libp2p implementation) costs one extra round trip, accepting costs none, and `EndpointBuilder::pq_kex_policy(PqKexPolicy::Classical)` turns it off (leaving `TcpConfig::pq_kex` and `CircuitLimits::pq_kex` at `Prefer` to inherit it). `EndpointBuilder::pq_kex_policy` and `pq_auth_policy` set one post-quantum policy for the whole endpoint (QUIC, TCP, relayed circuits, the relay-mesh backbone and Gossipsub); see [Post-quantum policy](#post-quantum-policy). TCP is opt-in via the `tcp` Cargo feature, so a QUIC-only app does not pull in the TCP stack. Enable it with `cargo add minip2p-rs --features tcp`.

An endpoint brings up whatever you asked it to listen on, then routes by address. Prefer complete multiaddresses:

```rust
let mut endpoint = minip2p::Endpoint::builder()
    .listen_on("/ip4/0.0.0.0/udp/4001/quic-v1")?
    .bind()?;
# Ok::<(), minip2p::BindError>(())
```

With the `tcp` feature, chain a `/tcp` listen address the same way. Connect to a `/udp/<port>/quic-v1` candidate and it is dialed over QUIC; a `/tcp` candidate goes over TCP. The address decides — nothing above the endpoint cares that there are two transports. `listen_default` is dual-stack QUIC. An endpoint with nothing to bind is refused rather than built empty.

The IP family is chosen by the address too: an `/ip4` or `/ip6` candidate is dialed as written, and a `/dns*` candidate is resolved and dialed once per family it answers with (`/dns4` / `/dns6` keep to one). The endpoint owns name resolution and never blocks on it: `connect` returns at once, each distinct name is looked up on a background thread, and the answer joins the attempt's race on a later `wait`/`poll` while `/ip4`/`/ip6` candidates and the relay leg are already running. A failed lookup is a failed candidate whose reason names the host; the attempt deadline covers the lookup, and a late answer is dropped. At most 32 distinct names are looked up at once; past that a candidate fails with a reason saying so. Configured relay and AutoNAT server addresses may name a host too and are resolved the same way. The transports themselves accept only `/ip4` and `/ip6` and reject `/dns*`, so direct transport users resolve names themselves. A finished lookup wakes a blocked `wait` through the swarm's wake-only handle, so it is applied at once and never reported as `Interrupted`.

Dropping a std `Endpoint` (or `Endpoint::close`) disconnects established peers. `close` drains for up to `DEFAULT_CLOSE_TIMEOUT` (500 ms) and `close_within(timeout)` picks the deadline (`Duration::ZERO` tears down at once). Both flush first, within that deadline: bytes and FINs the endpoint accepted are handed to the transport, and FINs on direct QUIC and TCP streams are sent, before the connections close; what is still unsent when it passes is lost. A gracefully closed TCP connection then waits, within the same deadline, for the peer to close its side, since dropping the socket sooner can reset it and lose what the peer had not read yet; so `Duration::ZERO` is best effort over TCP even after a flush. Relayed connections close first: each circuit's last bytes, its Yamux `GoAway` and its bridge stream's FIN go out over the relay connection, and the relay connections close only once the relay has acknowledged them (or the deadline passes, which makes the close `DeadlineExpired`), so a FIN over a relay survives a lost packet too. Bytes on a stream left open are best effort (QUIC may still hold them, and close discards them), so to deliver everything close the write side before closing. `flush(deadline)` does the same without closing: it drives the endpoint until `has_pending_writes()` is false and returns whether it got there. That means every byte and FIN the endpoint accepted has been handed to the transport, and every FIN on a direct QUIC or TCP stream has been sent (over QUIC, acknowledged by the peer). Bytes on a stream left open are best effort (QUIC may still hold them for congestion control), and over a relayed connection the FIN is handed to the relay without waiting for its acknowledgement (only closing proves that: the bridge stream cannot finish while the circuit stays open). To deliver everything, close the write side before flushing; a portable endpoint's `flush()` drives one batch and returns the same, for the host to repeat. The returned `CloseReport` says how the drain ended (`CloseOutcome::Drained`, `DeadlineExpired`, or `Failed`) and lists, in `unfinished`, each connection still tracked (pending dials included) with its peer when known. That does not cover `kill -9` or a hard partition; those still wait for the QUIC idle timeout. Dropping a portable endpoint disconnects too; its consuming `close()` runs up to two final drives (the second sends the closes the first ran; a failed one stops there) and returns the same `CloseReport` type.

With the `relay` feature, an endpoint holding a QUIC relay reservation sends a ping every `NatConfig::reservation_keep_alive_interval_ms` to stop an idle relay connection from reaching that timeout. The default is 15 seconds. Keep the interval below `QuicLimits::idle_timeout_ms`; setting it to `0` disables the automatic pings. TCP reservations do not send them. Each successful automatic ping emits the ordinary `EndpointEvent::PingRttMeasured` event.

`minip2p::Error` is the runtime error of `poll`, `wait`, and every operation on a running endpoint. It preserves transport failures (platform I/O as `TransportError::Io` with an `IoErrorKind`), Sans-I/O state rejections, and driver-invariant failures as separate variants, and never carries a configuration or mDNS error: a capability that fails while running reports a capability failure event instead (`EndpointEvent::MdnsFailed`, `EndpointEvent::ListenerError` for a TCP listener that cannot accept or a pinned QUIC interface brought down or deleted, `RelayServerEvent::AddrsRejected`) and the rest of the endpoint keeps going. Resource limits are configurable through `EndpointBuilder::quic_limits`, `EndpointBuilder::tcp_config` (default `TcpConfig::std_default()`, whose Yamux receive window is 1,664 KiB against the portable `TcpConfig::default()`'s 256 KiB; ADR 0120) and, with the `relay` feature, `EndpointBuilder::circuit_limits` (the relay circuits' Yamux limits); memory is bounded by those counts, windows and queues (ADR 0022), and limits that cannot work fail `bind` with `EndpointOptionsError::InvalidLimit`. The portable smoltcp builder takes `tcp_config` and, with `relay`, `circuit_limits` the same way.

On Linux, `EndpointBuilder::quic_interface(name)` optionally pins every QUIC socket of the endpoint — dials, inbound/stateless replies, DCUtR hole punching, and the relay-mesh backbone when configured — to one OS network interface while respecting OS routing policy (VPN rules, source/port rules, blackholes). It is independent of `MdnsConfig::interfaces`, does not cover TCP, relayed connections over TCP, DNS, or mDNS, and fails closed at `bind` on non-Linux, missing or invalid interface names, or endpoints with no QUIC listener or relay-mesh backbone (`EndpointOptionsError::QuicInterfaceWithoutListener`). Prefer a concrete listen address on that interface over a wildcard. At runtime, taking the interface admin-down emits `EndpointEvent::ListenerError` (`NetworkUnreachable`) followed by `ListenerRecovered` when it returns; deleting the interface emits `ListenerError` (`NotFound`), closes active QUIC connections, and fails closed permanently — close and reopen the endpoint after `NotFound`.

Prefer `Endpoint::wait` for the ordered Endpoint event stream: it returns an event, deadline, or interruption without swallowing interrupts. `EndpointEvent` is `#[non_exhaustive]` and carries enabled capability output — `Nat`, `Gossipsub`, `Discovery`, `RelayServer` — so one `wait` loop sees every event exactly once for every feature combination. `poll()` is the non-blocking drain of the same stream. Both endpoint types work in drive batches: one bounded batch of swarm events, one capability pass, then Connection-attempt terminals. `wait` runs one batch and hands its events out one per call; `poll` returns the whole batch. Within a batch the batch's swarm events come first, then capability events in relay-server, NAT, Gossipsub, Discovery, mDNS order, then Connection-attempt terminals (`ConnectSettled`). A `ConnectSettled` follows the `ConnectionEstablished` it reports, but other lifecycle events from the same batch (`PeerReady`, `ConnectionReplaced`, `ConnectionClosed`) may come before it too. No order is promised between concurrently racing Transport candidates. NAT attempt terminals (`ConnectFailed`, `FellBackToRelay`) never appear: the outcome is `ConnectSettled`. A `PathUpgraded` can still follow its attempt's `ConnectSettled` when the attempt settled on a provisional Relayed path. No `HolePunchFailed` names an attempt after its `ConnectSettled`. `InboundPathEstablished`, `PathUpgraded`, and `InboundDirectUpgrade` carry the connection ids they concern. `ConnectionClosed` carries the connection's `ConnectionCloseReason` (`Local`, `Remote { code }`, `TimedOut`, `Stalled`, or `Error(message)`); a failure that ended the connection is that reason, never also an `EndpointEvent::Error`. A connection that fails before it ever establishes (an inbound handshake, a promoted inbound circuit) has no `ConnectionClosed`, so unless it was our own dial or we closed it, its reason arrives as a transport `EndpointEvent::Error` naming the connection.

```rust,ignore
use std::time::Duration;
use minip2p::{EndpointEvent, EndpointWaitOutcome, GossipsubEvent, NatEvent};

loop {
    match endpoint.wait(Duration::from_millis(250))? {
        EndpointWaitOutcome::Event(EndpointEvent::Gossipsub(GossipsubEvent::Message { data, .. })) => { /* ... */ }
        EndpointWaitOutcome::Event(EndpointEvent::Nat(NatEvent::RelayReserved { relay, .. })) => { /* ... */ }
        EndpointWaitOutcome::Event(EndpointEvent::ConnectSettled { connect_id, outcome, .. }) => { /* ... */ }
        EndpointWaitOutcome::Event(_) => {} // EndpointEvent is non-exhaustive
        _ => {}
    }
}
```

State snapshot getters (`path`, `connection_info`, `connected_peers`, `is_peer_ready`, `peer_readiness`, `peer_info`, `connection_id`, `connection_remote_addr`, `bound_addresses`, `reachability`, `active_reservation`, `known_peers`) expose durable state without driving the endpoint; they are not one cross-getter atomic snapshot and may be ahead of the event stream, never behind their own emitted transition. Prefer `connect` plus `ConnectSettled` for a Connection attempt. `wait` and `poll` use transport readiness when supported. Each call drives only its own endpoint, so blocking on one endpoint can delay others sharing the same thread. Deadlines accept an `Instant` (absolute), a `Duration` (relative), or `minip2p::WaitDeadline::NEVER`. A deadline that has already passed, whether a stale `Instant` or `Duration::ZERO`, makes `wait` return a queued event or drive the endpoint once without sleeping, so a stale timer never stalls it. The deadline bounds blocking, not delivery: with a strict operation timeout, check the clock before each `wait`, as in the loop above.

Background drivers can clone `Endpoint::wait_handle()` — the `WaitHandle` of its readiness poll — and interrupt a blocked `wait` from another thread. The wake is reported as `EndpointWaitOutcome::Interrupted`; interrupts sent before one is reported coalesce into one, and a pending one is reported even by a `wait` whose deadline has passed. Every transport and mDNS socket is registered with the endpoint's one readiness poll, so an idle `wait` sleeps until input or a real timer, with no fixed cadence.

A host with an event loop of its own can drive the endpoint from it instead of blocking in `wait`. On Linux and macOS `Endpoint` implements `AsRawFd`: the descriptor is the readiness poll's epoll set or kqueue, readable while input waits, so it can be nested in another epoll set or kqueue (prefer level-triggered interest). Call `poll()` until it returns no events and `poll_timeout()` is not zero, then sleep until the descriptor is readable or `poll_timeout()` has passed (`None` means only input can bring more work), and `poll()` again. Commands can change the timeout, so read it last. The endpoint owns the descriptor: never read or close it, and unregister it before the endpoint is closed.

`open_stream` is allowed once the peer is connected. Identify (`PeerReady`) supplies advertised protocols and enables early `RemoteDoesNotSupport` rejects; waiting for it before opening a known application protocol is optional policy, not a stack requirement. Every open ends in exactly one terminal: `StreamReady`, or an `Error` event naming the stream (a `SwarmErrorKind`) when negotiation fails, the peer closes the stream first, or the negotiation deadline (see [Deadlines](#deadlines)) passes; a closed or replaced connection ends it with its own event.

Each registered application protocol also has a `ProtocolId`, a `Copy` handle numbered in registration order (ADR 0031): `protocol_id("/chat/1")` looks it up, `add_protocol` returns it, and `protocol_name(id)` turns it back into the string. `StreamReady` carries it as `protocol` beside the string `protocol_id`, so a dispatcher compares handles instead of strings, and `open_stream` takes either (`open_stream(&peer, "/chat/1")` or `open_stream(&peer, chat)`).

The swarm keeps one connection per peer. Two direct connections to one peer that register within `SIMULTANEOUS_DIAL_WINDOW_MS` (5 s; `EndpointBuilder::simultaneous_dial_window` overrides it, and both peers should use the same value) race, and both peers keep the same one whatever order each sees them in: the one the lower peer ID dialed when the peers `connect` to each other at once, and the one with the lower connection token (shared by both ends: QUIC derives it from the connection IDs, TCP from the Noise handshake hash) when both are one peer's candidate dials. A transport without a token falls back to newest-wins for that case, so its peers can still end up on different connections. Past that window the newest connection wins. Within it, a winner arriving second replaces the other (`ConnectionReplaced`, below), while a loser arriving second closes unannounced; a losing dial of our own completes as `DialFailed` (a `connect` the winner already settled absorbs it), and `connect` settles on the connection the swarm kept. Because the peers agree only once each has seen both, a settled `connect` keeps its other candidate dials open until the window ends whenever one of them could still win; a higher-ID peer settled by the lower peer's dial aborts them at once, as they lose on both sides. Over TCP the listener sees both first; if it closes the dialer's only connection before the winning dial lands there, the dialer sees `ConnectionClosed` and then `ConnectionEstablished` on the winner. When a newer connection takes over, the stream carries a single `ConnectionReplaced { peer_id, old, new, old_path, new_path }` instead of a close and a second establishment, and the peer stays connected throughout; its paths tell a planned upgrade off a relay (`Relayed` to `Direct` or `Punched`) from a lost link. Streams and pending opens on `old` end with it without their own terminal events, so release whatever you keyed by `old`. Stream ids are unique only per connection, so `open_stream` returns a `StreamKey` (the connection and the stream id, `Copy` and usable as a map key) that every stream operation takes and every stream event carries as `stream`; one aimed at `old` fails (`Error::is_stream_gone`) rather than reaching a stream on `new` that reuses its id. A connection whose first Identify fails within the Identify deadline (30 s by default; see [Deadlines](#deadlines)) never becomes ready: the stream carries `IdentifyFailed { peer_id, conn_id, cause }`, then the connection's `ConnectionClosed`, whose reason names Identify when the swarm's own close ends the connection (a close the peer or transport got in first keeps its own reason), so a ready wait ends there; redial to retry. Readiness belongs to a connection: `PeerReady { conn_id, .. }` fires again for `new` once it is identified, and a ready wait should check `peer_readiness(peer)` (current connection plus Identify info, one snapshot) and then accept only a `PeerReady` whose `conn_id` is the current connection.

### Post-quantum policy

Two endpoint-wide knobs say what the endpoint demands of post-quantum cryptography:

```rust,no_run
use minip2p::{Endpoint, PqAuthPolicy, PqKexPolicy};

let endpoint = Endpoint::builder()
    .pq_kex_policy(PqKexPolicy::Require)
    .pq_auth_policy(PqAuthPolicy::Require)
    .listen_on("/ip4/0.0.0.0/udp/4001/quic-v1")?
    .bind()?;
# drop(endpoint);
# Ok::<(), Box<dyn std::error::Error>>(())
```

| `pq_kex_policy` | `pq_auth_policy` | Behavior |
| --- | --- | --- |
| `Prefer` (default) | `Prefer` (default) | Hybrid key exchange first (`X25519MLKEM768` on QUIC, `XXhfs` on TCP and circuits), classical fallback; interoperates with every libp2p implementation. |
| `Classical` | `Prefer` | Classical key exchange only. |
| `Require` | `Prefer` | Refuses classical key exchange; classical and hybrid identities both accepted. `/webtransport` listeners still serve browsers that negotiate `X25519MLKEM768`. |
| `Require` | `Require` | Every peer must prove a live post-quantum identity before it connects, on QUIC, TCP and relayed circuits in both directions, and Gossipsub drops messages whose original author is classical, whoever forwarded them. Needs a hybrid identity: without an explicit `identity` the std builder generates one; an explicit Ed25519 one fails the build. |

Everything the transports could not enforce fails the build before any socket binds (on smoltcp, before mDNS opens a socket): `PqAuthPolicy::Require` with any other key-exchange policy, a `Require` without the `pq` feature, an explicit Ed25519 identity, a `/webtransport` listen address or Gossipsub's `allow_unsigned` under `PqAuthPolicy::Require`, and a classical relay-mesh backbone identity under it. The post-quantum fields of a `tcp_config` or `circuit_limits` follow the endpoint field by field: left at `Prefer` they inherit its policy, and any other value must equal it (`InvalidLimit` naming `TcpConfig::pq_kex` and so on), as must `GossipsubConfig::require_pq_auth`. A portable endpoint over a caller-supplied transport refuses `Require` (`PortableBuildError::PqPolicyUnenforceable`), since it cannot prove the transport enforces it; the smoltcp builder accepts it. A hybrid identity changes the peer ID and is understood only by minip2p peers.

## Deadlines

Every deadline in the stack, in one place. The three swarm deadlines are set together with `timeouts(SwarmTimeouts { negotiation_ms, identify_ms, ping_ms })` on `EndpointBuilder`, `PortableEndpointBuilder`, `SmoltcpEndpointBuilder` and `SwarmBuilder` (and the `timeouts` option of the foreign bindings); a zero fails the build with `SwarmError::ZeroTimeout` naming the field. The rest belong to the Endpoint or a transport.

| Deadline | Default | Bounds | Set with |
| --- | --- | --- | --- |
| Connect | 30 s | A Connection attempt, from `connect` to `ConnectSettled`: name resolution, candidate dials and their transport handshakes, the relay leg. A direct connection settles it on `ConnectionEstablished`, before Identify; with `dcutr`, a relayed circuit stays provisional while a direct upgrade is tried, so its Identify runs inside the attempt. | `connect_deadline` |
| Transport handshake | TCP 30 s; WebTransport 10 s; QUIC: none | Authenticating one connection: TCP's Noise + Yamux upgrade, WebTransport's `h3` session through Noise. QUIC has no separate one: quinn's idle timeout closes a handshake that goes quiet (after at least 3 × PTO, see Idle), but does not cap one that keeps making progress. | `TcpConfig::handshake_timeout_ms`, `QuicLimits::webtransport_handshake_timeout_ms` / `idle_timeout_ms` |
| Negotiation | 30 s | One outbound stream's multistream-select negotiation, from the transport's `StreamOpened`. Failure: an `Error` naming the stream. Not ping streams or a connection's first Identify stream: their own deadlines cover their negotiation. Also one inbound stream's, from its arrival: one the peer has not finished is reset, with a `Multistream` `Error` naming it. | `SwarmTimeouts::negotiation_ms` |
| Stream credit wait | none | A QUIC open waiting for the peer's stream credit. For an ordinary stream it is not timed: the open waits as long as the connection lives, and the negotiation deadline starts only once credit arrives. A ping or first-Identify open stays bounded by its own deadline, which includes this wait. | — |
| Identify | 30 s | A connection's first Identify (open, negotiation, reply), from `ConnectionEstablished`. Failure: `IdentifyFailed`, then the connection closes. | `SwarmTimeouts::identify_ms` |
| Ping | 10 s | One ping attempt (open, negotiation, echo), from the `ping` call. Failure: `PingFailed { cause }`; the connection stays. The swarm pings only when asked (and for QUIC relay reservations, every `NatConfig::reservation_keep_alive_interval_ms`). | `SwarmTimeouts::ping_ms` |
| Idle | QUIC 30 s | A QUIC connection with no packets from the peer; closes as `TimedOut`. Not a hard bound: the connection uses the lower of the two peers' advertised values, and quinn waits at least 3 × PTO, so on a high-RTT link a dead connection can outlive the configured value. | `QuicLimits::idle_timeout_ms` |
| Send stall | TCP 30 s | A TCP connection whose socket accepts nothing while bytes wait; closes as `Stalled`. | `TcpConfig::send_stall_timeout_ms` |
| Yamux keepalive | ping after 30 s quiet; 10 s to send, 10 s to answer | A TCP or relayed connection that has heard nothing from its peer (a TCP socket that drains after filling counts as hearing from it); closes as `TimedOut`. | fixed |

How they should relate:

- **Identify and ping cover their own negotiation.** The negotiation deadline does not apply to their streams, so raising `identify_ms` or `ping_ms` alone is enough when their negotiation is the slow part.
- **Connect ≥ transport handshake.** A connect deadline shorter than the handshake gives up on a dial that could still authenticate. Identify starts after a direct connect settles, so a host waiting for `PeerReady` should allow about connect + Identify, as the TypeScript SDK's `waitPeerReady` does by default. A provisional relayed circuit (with `dcutr`) runs Identify inside the connect attempt instead, so there the Identify deadline can end it first: on a slow relayed link, raise both.
- **Ping and reservation keepalives below the idle timeout**, so an idle QUIC connection is kept alive rather than timed out.
- **Slow or loaded links: size deadlines from measured delay.** Under load, queueing delay sets the cost, not the idle RTT: in the v0.18.1 netem retests at 64 kbit/s and 400 ms with a bulk transfer, one TCP connect took 51.6 s. Measure how long each exchange (a connect, an Identify, a ping) actually takes on the loaded link, then add slack for at least one retransmission; no fixed multiple of the RTT is enough on its own. Raise the negotiation, Identify and ping deadlines to fit, and with them the connect deadline and, on TCP, `TcpConfig::handshake_timeout_ms`: it caps the Noise + Yamux upgrade on its own, so a raised connect deadline does not lift it. Relayed connections also need `NatConfig::relay_timeout_ms` raised (12 s per relay, from its first dial to a usable circuit, and per reservation or STOP exchange), or the relay leg gives up first.
- **QUIC recovers slowly from loss on a very slow link.** quinn's probe timeout (PTO) starts at about 3 × the first RTT sample and backs off from there, so a handshake or Identify that loses a packet may not be resent before a deadline sized from the RTT alone runs out. Raising `idle_timeout_ms` does not help.
- **Deadlines can't guarantee service under sustained bulk traffic.** While a bulk transfer keeps the link's queue full, queueing and loss make exchange times unpredictable, so no deadline is reliably large enough. Shape or pause the bulk traffic (rate-limit it below the link, or hold it while connections set up) rather than raising deadlines further. On constrained QUIC links, lowering `QuicLimits::stream_receive_window` (see `minip2p-quic`'s transport parameters) also limits how much payload each bulk stream can contribute to the bottleneck queue.

An example for a slow TCP link, with every value set explicitly rather than leaning on a default. The values are placeholders: replace them with your own measurements plus slack.

```rust,ignore
use std::time::Duration;
use minip2p::{Endpoint, SwarmTimeouts, TcpConfig};

let endpoint = Endpoint::builder()
    .listen_on("/ip4/0.0.0.0/tcp/0")?
    .timeouts(SwarmTimeouts {
        negotiation_ms: 30_000, // the default: an ordinary outbound stream's negotiation
        identify_ms: 60_000,    // the first Identify: open, negotiation and reply
        ping_ms: 30_000,        // one ping: open, negotiation and echo
    })
    .tcp_config(TcpConfig {
        handshake_timeout_ms: Some(60_000), // the Noise + Yamux upgrade
        ..TcpConfig::std_default()
    })
    .connect_deadline(Duration::from_secs(90)) // dials plus their handshake
    .bind()?;
```

This needs the `tcp` feature; the same example is a doctest on `EndpointBuilder::tcp_config`. Native QUIC has no handshake cap to raise: a dialer's connect deadline bounds its handshake, and a lost packet waits on loss recovery (above). A WebTransport listener also caps the time from the QUIC handshake to Noise completion with `QuicLimits::webtransport_handshake_timeout_ms` (10 s); raise it too for slow WebTransport clients.

## Hosting a relay server

The `relay-server` feature is independent of `relay` and runs on both endpoints (`PortableEndpointBuilder::relay_server` for the portable one). The default std hosting path is three lines:

```rust,no_run
let mut endpoint = minip2p::Endpoint::builder()
    .relay_server()
    .listen_on("/ip4/0.0.0.0/udp/4001/quic-v1")?
    .bind()?;
# Ok::<(), minip2p::BindError>(())
```

Use `relay_server_config` for validated capacity, duration, byte, control, and rate limits, including the per-IP caps (8 reservations and 8 circuits per IPv4 address or IPv6 /64 by default). `relay_server_announce_addrs` supplies explicit public TCP/QUIC addresses; it does not enable the service, and invalid shapes fail `bind` with `BindError::RelayServerAnnounce` (an invalid `relay_server_config` is `BindError::RelayServer`). Runtime replacement is atomic, with an empty list returning to AutoNAT-confirmed addresses and then concrete listeners. Raw Identify-observed addresses are never promoted. When a listener or AutoNAT-confirmed address refresh is rejected, the relay keeps advertising that source's previous addresses and reports `RelayServerEvent::AddrsRejected { source, error }`, then `AddrsRestored { source }` once a refresh is accepted again. Wildcard listeners (`0.0.0.0`, `::`) are never advertised. A relay bound only to them, with no announce or AutoNAT-confirmed address, still grants reservations with an empty address list, and clients build circuit addresses from the address they dialed it at. `RelayServerEvent::ReservationDenied` carries a typed `reason` (`Paused`, `RateLimited`, `ReservationLimit`, …) next to the wire `status`.

`set_relay_server_accepting(false)` pauses only new reservations and circuits; HOP stays advertised and existing lifecycles remain active. Typed output arrives as `EndpointEvent::RelayServer` from `wait`. Synchronous controls return `RelayServerControlError`; failed asynchronous open/send/close/reset operations arrive as `RelayServerEvent::Error`.

Relay-only endpoints accept and advertise inbound HOP and can open outbound STOP. NAT-only endpoints open outbound HOP and accept/advertise trusted STOP, without advertising HOP. Combined endpoints install both role sets. The Swarm keeps one live connection per peer; exact connection targeting by the relay driver relies on that invariant.

Reading is backpressured too (ADR 0012): each stream delivers at most one receive window that has not been acknowledged. The Endpoint acknowledges `EndpointEvent::StreamData` when the application pulls it from `poll` or `wait`, so a reader that stops pulling slows its sender. A protocol registered with `manual_ack_protocol` on any of the builders or with `Endpoint::add_manual_ack_protocol` is acknowledged by the application instead, with `Endpoint::stream_consumed`, for readers whose bytes outlive the event. Making a registered protocol manual changes only the streams that become ready afterwards; `Endpoint::undelivered_streams` lists the ones that are ready already but whose `StreamReady` has not been returned yet, for a host that tracks which streams it acknowledges. Over-acknowledging is `TransportError::AckExceedsDelivered`, naming the stream and both counts.

Stream operations (`send_stream`, `try_send_stream`, `try_send_slice`, `close_stream_write`, `reset_stream`, `abandon_stream`, `stream_consumed`) take the `StreamKey` that `open_stream` or `StreamReady` gave; the peer is the connection's. The exact connection is still checked, so a key from a closed or replaced connection fails instead of reaching a same-numbered stream on its replacement. Two calls still work after the connection ended, because its delivered bytes keep the ended connection's transport slot until they settle (ADR 0012): `stream_consumed` releases them, and `abandon_stream` gives them up. A reader that does neither while peers churn eventually has the transport refuse new connections.

Writes are backpressured (ADR 0012): a stream accepts only as much as it can queue. `send_stream` takes anything that converts into `Bytes` and handles that for you (ADR 0030): what the stream cannot take yet waits in the endpoint's bounded write queue, the endpoint resends it when the stream drains, and `close_stream_write` sends its FIN only behind it. Writes behind queued bytes are queued whole, in call order. When a stream's queued bytes have all been accepted the endpoint emits `EndpointEvent::StreamWriteAccepted { stream, .. }`; when the stream or its connection ends first (or it is reset) it emits `StreamWriteAborted { stream, unsent, .. }` instead, right after the event that ended it. Accepted means accepted locally, never delivered. A slow reader slows the writer instead of tearing the connection down; a relay server forwards the same way.

```rust,ignore
endpoint.send_stream(stream, payload)?; // queues what does not fit yet
endpoint.close_stream_write(stream)?;   // the FIN follows every queued byte
```

The queue holds at most the builder's `write_budget` bytes across every stream (`DEFAULT_WRITE_BUDGET`, 8 MiB). A payload is admitted whole or refused whole, unsent, with a `SendError` that hands it back: `OverBudget` while queued bytes use the room (retryable), `TooLarge` past the whole budget, `Closing` after a deferred close. `is_write_pending(stream)` and `queued_write_bytes()` report what is held.

`try_send_stream` is the bare write, for callers that manage their own buffers (or set `write_budget(0)`): it accepts what fits and returns `SendOutcome::Full { unsent }` for the rest, an outcome rather than an error, so `?` never drops the tail. Hold `unsent` and resend it on `EndpointEvent::StreamWritable` for that stream. While `send_stream` holds bytes for a stream, `try_send_stream` accepts nothing and `StreamWriteAccepted` replaces `StreamWritable`, so bytes never reorder.

```rust,ignore
match endpoint.try_send_stream(stream, chunk)? {
    SendOutcome::Accepted => {}
    SendOutcome::Full { unsent } => held = Some(unsent), // resend on StreamWritable
}
```

`try_send_slice(stream, &data)` is the same write for bytes you only borrow. It returns how many were accepted; resend `data[accepted..]` on `StreamWritable`. Over QUIC it copies only those bytes, while other transports copy the whole slice each call. Bytes you already own as `Bytes` are better sent with `try_send_stream`, which shares them.

`SendError::is_retryable()` and `Error::is_retryable()` mark what can succeed later, and `is_stream_gone()` a stream or connection that no longer exists (`SwarmError::StreamNotFound`, `NotConnected`, or the transport's stream or connection not found, or the connection closed or closing). Neither covers a write side that is closing, or a stream still negotiating (`SwarmError::StreamNotReady`, usable once its `StreamReady` arrives).

When an application permanently relinquishes a stream, `Endpoint::abandon_stream` resets it, purges its already-buffered events (matched by connection as well as stream id), and suppresses later stream events. Once the stream's connection has ended it needs no queued event to do so: the Endpoint and swarm drop what they hold and the transport settles the stream outright. Use `Endpoint::reset_stream` when those terminal events should remain visible.

Relay bridges are promoted through end-to-end Noise and Yamux before `NatEvent::PathEstablished` reports `Path::Relayed`, so application protocols use ordinary streams on direct and relayed paths alike. Every established connection has a `Path`, on every feature set: `Relayed { relay }` for a circuit, `Direct` for a direct connection we dialed or accepted, and `Punched` once NAT reports its hole punch produced it (before the event announcing the punch is queued). `Endpoint::path(peer)` returns the peer's current connection's path, `None` only while the peer is not connected, independently of whether any event was delivered. `Endpoint::connection_info(conn_id)` returns a `ConnectionInfo { peer_id, conn_id, remote_addr, path, ready_protocols }` for an established connection (`None` for a pending, replaced, or closed one); `ready_protocols` stays `None` until the connection is identified. A `ConnectionReplaced`'s new connection has its own path; leaving a relay for a direct connection is reported once, as `PathUpgraded` or `InboundDirectUpgrade`.

With the `discovery` feature, `.discovery()` enables signed pubsub presence beacons, a bounded TTL address book, and caller-driven automatic connects, through the NAT connect race when `autonat` or `relay` is built too. It implies the `pubsub` feature. Applications can inspect `known_peers`, handle `EndpointEvent::Discovery` from `wait`, pass a validated `BeaconConfig` to select a room-scoped topic, and use `PeerDiscoveryConfig` for shared book and dial policy. Unsigned discovery beacons are always rejected even if unsigned application pubsub messages are allowed.

With the `mdns` feature, `.mdns()` enables zero-configuration local-link discovery on `_p2p._udp.local` without enabling pubsub. It uses the same bounded peer book and dial state as signed discovery when both are enabled, and exposes per-address provenance through `KnownPeer`. Use `.mdns_config(...)` for mDNS timing and packet policy and to limit mDNS to chosen interfaces (`MdnsConfig::interfaces`, by local IP address; the default is all of them, whatever the endpoint listens on), and `.peer_discovery_config(...)` for the shared book and dial policy. Applications can inspect `known_peers` and handle the same `EndpointEvent::Discovery` events used by signed discovery. Because mDNS claims are unauthenticated, their automatic dials are direct-only and never activate configured relays. An mDNS socket failure is `EndpointEvent::MdnsFailed { error }`, reported when it starts or changes. One interface failing leaves the others working: mDNS retries it (first after `MDNS_FAILURE_RETRY`, 100 ms, then less often) and emits `EndpointEvent::MdnsRecovered` once nothing is failing. Call `Endpoint::shutdown_mdns()` to send TTL-zero goodbyes and stop mDNS while keeping QUIC usable; it returns the first goodbye that could not be sent (also queued as a final `MdnsFailed`). `close`/`close_within` and drop send the same goodbyes best-effort; `close` reports a failed one only as an `MdnsFailed` in its `CloseReport`'s events.

Discovery source timestamps use a driver-private monotonic epoch. Compute their ages from `Endpoint::discovery_now_ms()`; an independently created `Instant` does not share that origin.

With the `pubsub` feature, `.gossipsub()` enables gossipsub and advertises `/meshsub/1.1.0` plus `/meshsub/1.0.0`. Pass a `GossipsubConfig` to `.gossipsub_config(...)` to tune mesh policy; an invalid configuration fails `bind()` with `BindError::Gossipsub` before any socket is allocated.

Built-in protocol ids (`/ipfs/id/1.0.0`, `/ipfs/ping/1.0.0` -- see `minip2p::RESERVED_PROTOCOL_IDS`) belong to the endpoint's own handlers; registering one via `EndpointBuilder::protocol` fails `bind()` with `BindError::Swarm(SwarmError::ReservedProtocol { .. })`, and `Endpoint::add_protocol` rejects it with `SwarmError::ReservedProtocol`.

## Hosting a relay mesh

With QUIC, a std relay can be one node of a relay mesh: several relays that share one identity (and so one relay address, behind geo DNS), each serving peers reserved on any of them by forwarding circuits to the node that holds the reservation ([`minip2p_relay_server::mesh`](../relay-server/README.md)). Give every node the same `identity` and a backbone key of its own, and list the nodes that already run:

```rust,no_run
use minip2p::{Ed25519Keypair, Endpoint, PeerAddr, RelayMeshConfig};

# let (public_key, backbone_key) = (Ed25519Keypair::generate(), Ed25519Keypair::generate());
// The existing nodes' backbone addresses and backbone peer ids; a node skips its own.
let members: Vec<PeerAddr> = vec![
    "/ip4/203.0.113.10/udp/19877/quic-v1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN".parse()?,
];
let endpoint = Endpoint::builder()
    .identity(public_key)
    .relay_server()
    .relay_mesh(RelayMeshConfig::new(backbone_key, members))
    .listen_on("/ip4/0.0.0.0/udp/19876/quic-v1")?
    .bind()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The backbone is a second swarm under the backbone key, on its own QUIC socket (UDP `19877` on every interface by default, `DEFAULT_RELAY_MESH_PORT`), sharing the endpoint's wait; `Endpoint::relay_mesh_addresses` reports where it listens. There is no allowlist: on every backbone connection both nodes prove that the shared identity signed their backbone peer id, and a connection whose proof fails or doesn't come within 5 s is closed. The endpoint dials the listed members at start and, while one has no connection, redials it with backoff (1 s doubling to 30 s), and accepts any member that dials it, so a link forms when either side lists the other: a new node that lists every existing node joins without a change on them. Backbone traffic never reaches the application: `wait` reports members as `EndpointEvent::RelayServer` with `RelayServerEvent::MeshMemberUp`, `MeshMemberDown` and `MeshPeerRejected`, and a circuit that crossed the backbone carries the other node's backbone peer id in `CircuitOpened`/`CircuitClosed`'s `via`. `relay_mesh` without a relay server, a backbone key equal to the endpoint's identity, or a listen or member address that is not `/ip4|ip6/<ip>/udp/<port>/quic-v1` fails `bind` with `BindError::Options`; a backbone socket that cannot be bound is `BindError::RelayMesh`. Nodes need synced clocks (NTP): reservation expiries cross the backbone as UNIX seconds.

## Benchmarks

`benches/endpoint_e2e.rs` times connection setup, ping, echo, and transfer over QUIC and TCP. `benches/endpoint_idle.rs` measures what an idle endpoint with no peers costs: blocking waits on the endpoint's shared poll per second and process CPU milliseconds per second, for QUIC alone, for QUIC + TCP with the relay server, Gossipsub, and mDNS started, and for the same without mDNS. It needs the `bench` feature, which compiles in the wait counters from `minip2p_transport::bench` and is off by default:

```bash
cargo bench -p minip2p-rs --features tcp,relay-server,pubsub,mdns,bench --bench endpoint_idle
```

`benches/endpoint_throughput.rs` measures one-way sustained throughput (256 MiB in 64 KiB writes, up to 32 MiB ahead of the receiver) over TCP, QUIC, and a forced relayed circuit through a third Endpoint, plus allocations per MB in a separate pass. It installs `stats_alloc` as its global allocator, so it counts every allocation made through the Rust allocator, QUIC's rustls TLS included. For the QUIC-carried cases it also reports each Endpoint's UDP datagrams per MB and average datagram size in each direction, from the `diagnostics` counters of `minip2p-quic` that the `bench` feature enables:

```bash
cargo bench -p minip2p-rs --features tcp,relay,relay-server,bench --bench endpoint_throughput
```

`benches/endpoint_rtt.rs` measures the same one-way goodput over an emulated link: a userspace proxy (`benches/support/delay.rs`) caps each direction at 100 Mbit/s and adds a 100 ms round trip, with no loss, so flow-control windows are measured at a real RTT where `tc netem` is unavailable. It reports the median of 3 warm transfers over QUIC and over TCP + Yamux with default limits. The TCP case measures Yamux credit at the RTT, not kernel TCP, because the proxy terminates TCP on both sides. With `MINIP2P_RTT_SWEEP` set it runs one of #361's window sweeps instead; `scripts/rtt-sweep.sh` runs them all in order and records the picks:

```bash
cargo bench -p minip2p-rs --features tcp,relay,relay-server,bench --bench endpoint_rtt
scripts/rtt-sweep.sh                    # every sweep, ~20 minutes
scripts/rtt-sweep.sh quic-stream yamux  # just these
```

`benches/endpoint_ping_load.rs` measures application-observed ping latency (`Instant` around `ping()` until the matching `PingRttMeasured` event, p50 and p99 over 200 samples) from an Endpoint with QUIC and TCP bound to a probe peer over each transport, while that Endpoint is idle, relays an unbounded transfer over a forced circuit, or forwards 500 1 KiB gossipsub messages per second between two peers. Each loaded case asserts the load advanced across the whole sampling window, and a sample slower than 2 s fails the run:

```bash
cargo bench -p minip2p-rs --features tcp,relay,relay-server,pubsub --bench endpoint_ping_load
```

`MINIP2P_BENCH_QUICK=1` shortens the wall-clock benches for PR comparison runs, which set it: `endpoint_e2e` takes 10 Criterion samples over 1 s, `endpoint_idle` a 4 s window, `endpoint_rtt` one timed transfer per case and `endpoint_ping_load` 100 samples. Every row is still a rate, median or percentile, so a quick run compares with another quick run; `endpoint_throughput` is already short and ignores it.
