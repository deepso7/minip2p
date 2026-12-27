# Blood and Rust endpoint parity

What the Blood package offers of the public Rust API in `crates/minip2p`, as of v0.17.1. `bun scripts/check-invariants.ts` checks it in CI against the source, with every Cargo feature counted:

- Every name the Rust crate exports, and every public method and trait impl of `Endpoint` and `EndpointBuilder` on each platform, has exactly one row. Adding one to Rust without a row fails.
- A `covered` or `partial` type also needs its public fields and variants listed, and so does a `covered` or `partial` variant its fields.
- Each Blood name below is public in `minip2p/`, and each public Blood name is below.
- `crates/blood-cabi` uses each `covered` or `partial` method and event.

It doesn't check that signatures or behavior match, nor list the methods of other types, such as `SendError::is_retryable`. When you change a signature or what a method does, look at its row yourself.

| Status     | Meaning                                                |
| ---------- | ------------------------------------------------------ |
| covered    | Blood can do all of it                                 |
| partial    | Blood can do some of it; the note says what is missing |
| equivalent | Blood gets the same result another way                 |
| gap        | Blood can't do it yet                                  |
| n/a        | It makes no sense in Blood; the note says why          |
| blood-only | Blood has it and Rust doesn't need it                  |

In the tables, `A::{b, c}` stands for `A::b` and `A::c`. `Endpoint::x` is on every platform, `Endpoint<Std>::x` on one.

## Opening and closing

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint` | `Endpoint` | partial | See each method's row |
| `EndpointBuilder<Std>::bind` | `Endpoint.{open, open_with, open_config}` | covered |  |
| `EndpointBuilder`, `Endpoint<Std>::builder` | `Config`, `Config.new` | partial | Only identity, listen addresses and protocols can be set |
| `EndpointBuilder<Std>: Default` | `Endpoint.open` | equivalent | Same as `builder()` |
| `EndpointBuilder<Std>::identity` | `Endpoint.open_with`, `Config.with_seed` | partial | Ed25519 seeds only |
| `Ed25519Keypair`, `Keypair` | `SEED_BYTES`, `Endpoint.open_with` | partial | Passed as a seed; no signing or key type of its own |
| `Keypair::Ed25519` | `Endpoint.open_with` | covered |  |
| `Keypair::HybridEd25519MlDsa65`, `HybridKeypair` |  | gap | Post-quantum identities |
| `Endpoint: Drop` | `Endpoint.close` | covered |  |
| `Endpoint::close`, `Endpoint<Std>::close_within`, `CloseReport`, `CloseOutcome`, `DEFAULT_CLOSE_TIMEOUT` |  | gap | `Endpoint.close` drops the endpoint: no wait for teardown, no report |
| `EndpointBuilder::{pq_kex_policy, pq_auth_policy}`, `PqKexPolicy`, `PqAuthPolicy`, `PqPolicyError` |  | gap | Post-quantum policy |
| `EndpointBuilder::{agent_version, timeouts, connect_deadline, simultaneous_dial_window, write_budget}`, `SwarmTimeouts`, `IDENTIFY_TIMEOUT_MS`, `OUTBOUND_NEGOTIATION_TIMEOUT_MS`, `DEFAULT_WRITE_BUDGET`, `InvalidLimit` |  | gap | Tuning |

## Addresses and transports

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder<Std>::listen_on_multiaddr` | `Endpoint.open_with`, `Config.with_listen` | covered | `open_with` takes one QUIC address |
| `EndpointBuilder<Std>::listen_on` | `Endpoint.open_with` | equivalent | Takes the address as text |
| `Endpoint::listen_all` | `Endpoint.listen_addrs` | covered |  |
| `EndpointBuilder<Std>::listen_default`, `Endpoint::bound_addresses` |  | gap |  |
| `Endpoint<Std>::listen`, `Endpoint::peer_id` | `Endpoint.addr` | equivalent | The local peer id is the address's `/p2p` part |
| `Multiaddr`, `PeerAddr`, `PeerId` | `Endpoint.{open_with, addr, connect, peer_id}` | equivalent | Text |
| `MultiaddrError`, `PeerAddrError` | `Reason.InvalidArgument` | equivalent | Text goes in, so parsing fails in the call that takes it |
| `Protocol`, `TransportKind` |  | n/a | Parts of a parsed address; Blood has text |
| `Endpoint::set_external_addresses` |  | gap |  |
| `EndpointEvent::{ListenAddressesChanged, ListenerError, ListenerRecovered}` |  | gap | The native library drops them |
| `EndpointBuilder<Std>::quic_limits`, `QuicLimits`, `CongestionController` |  | gap | QUIC tuning |
| `EndpointBuilder<Std>::tcp_config`, `TcpConfig`, `YamuxConfig` |  | gap | TCP limits; `Config.with_listen` takes TCP addresses |
| `EndpointBuilder<Std>::webtransport_certificate_pem`, `Endpoint<Std>::set_webtransport_certificate_pem`, `SetWebTransportCertificateError` |  | gap | WebTransport certificates |

## Connections

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint::connect`, `ConnectTarget` | `Endpoint.connect` | partial | One address; no list of them and no bare peer id |
| `ConnectTargetError` |  | gap | Comes with address lists |
| `ConnectId`, `EndpointEvent::ConnectSettled.connect_id` | `ConnectId`, `Event.ConnectSettled.id` | covered |  |
| `Endpoint::cancel_connect`, `ConnectOutcome::Cancelled` |  | gap |  |
| `EndpointEvent::ConnectSettled`, `EndpointEvent::ConnectSettled.outcome`, `ConnectOutcome` | `Event.ConnectSettled` | partial | No peer id, path or typed failure |
| `EndpointEvent::ConnectSettled.peer_id` |  | gap | The caller knows whom it dialed |
| `ConnectOutcome::Connected` | `Event.ConnectSettled.conn` | partial | No path |
| `ConnectOutcome::Connected.conn_id` | `Event.ConnectSettled.conn` | covered |  |
| `ConnectOutcome::Failed` | `Event.ConnectSettled.message` | partial | Text only |
| `ConnectFailure`, `CandidateFailure`, `RelayFailure` |  | gap | Only as text in `Event.ConnectSettled.message` |
| `Path`, `Endpoint::path`, `ConnectOutcome::Connected.path`, `ConnectionInfo.path` |  | gap | Always direct until relays are bound |
| `ConnectionId` | `StreamKey.conn` | equivalent | A `u64` |
| `EndpointEvent::ConnectionEstablished`, `EndpointEvent::ConnectionEstablished.{peer_id, conn_id}` | `Event.Connected`, `Event.Connected.conn`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::ConnectionClosed` | `Event.ConnClosed` | partial | No reason |
| `EndpointEvent::ConnectionClosed.{peer_id, conn_id}` | `Event.ConnClosed.conn`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::ConnectionClosed.reason`, `ConnectionCloseReason` |  | gap |  |
| `EndpointEvent::ConnectionReplaced` | `Event.{ConnClosed, Connected}` | partial | Reported as an end and a start; no paths |
| `EndpointEvent::ConnectionReplaced.{peer_id, old, new}` | `Event.ConnClosed.conn`, `Event.Connected.conn`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::ConnectionReplaced.{old_path, new_path}` |  | gap |  |
| `Endpoint::connection_info`, `ConnectionInfo` | `Endpoint.peer_id` | partial | Only whose connection it is |
| `ConnectionInfo.{peer_id, conn_id}` | `Endpoint.peer_id` | covered |  |
| `ConnectionInfo.{remote_addr, ready_protocols}`, `Endpoint::{connection_id, connection_remote_addr, connected_peers, stats}`, `EndpointStats` |  | gap |  |
| `Endpoint::disconnect` | `Endpoint.disconnect` | covered | By connection rather than peer |
| `EndpointEvent::DialFailed` |  | gap | Only relay and AutoNAT dials cause it |
| `Endpoint::resume` |  | gap | Only does something with a relay reservation |

## Identify and ping

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint::{is_peer_ready, peer_readiness, peer_info}`, `EndpointEvent::{IdentifyReceived, IdentifyFailed}`, `IdentifyMessage`, `IdentifyFailure` |  | gap |  |
| `EndpointEvent::PeerReady`, `EndpointEvent::PeerReady.{peer_id, conn_id, protocols}` | `ControlEvent.PeerReady`, `ControlEvent.PeerReady.{peer, conn, protocols}` | covered |  |
| `Endpoint::ping`, `EndpointEvent::{PingRttMeasured, PingFailed}`, `PingFailure` |  | gap |  |

## Protocols and streams

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::manual_ack_protocol` | `Endpoint.open_with`, `Config.with_protocol` | covered |  |
| `EndpointBuilder::{protocol, protocol_with_inbound_limit}`, `Endpoint::{add_protocol, add_manual_ack_protocol, protocol_id, protocol_name}`, `ProtocolId`, `ProtocolRef`, `RESERVED_PROTOCOL_IDS`, `EndpointEvent::StreamReady.protocol` |  | gap | Adding protocols later, inbound limits, automatic acknowledgement, protocol handles |
| `Endpoint::open_stream` | `Endpoint.{open_stream, open_stream_on}` | covered |  |
| `StreamKey` | `StreamKey` | covered |  |
| `StreamId` | `StreamKey.stream` | equivalent | A `u64` |
| `EndpointEvent::StreamReady` | `Event.StreamOpened`, `EndpointEvent.StreamReady` | covered | Only `EndpointEvent` names the protocol |
| `EndpointEvent::StreamReady.protocol_id` | `EndpointEvent.StreamReady.protocol` | covered |  |
| `EndpointEvent::StreamReady.{peer_id, stream, initiated_locally}` | `Event.StreamOpened.{key, initiated_locally}`, `Endpoint.peer_id` | covered |  |
| `Endpoint::try_send_slice` | `Endpoint.send` | covered |  |
| `Endpoint::try_send_stream`, `SendOutcome` | `Endpoint.send` | equivalent | Returns the accepted length |
| `EndpointEvent::StreamWritable`, `EndpointEvent::StreamWritable.{peer_id, stream}` | `Event.Writable`, `Event.Writable.key`, `Endpoint.peer_id` | covered |  |
| `Endpoint::{send_stream, is_write_pending, is_write_closing, queued_write_bytes}`, `SendError`, `EndpointEvent::{StreamWriteAccepted, StreamWriteAborted}` |  | gap | The endpoint's own write queue |
| `Endpoint::has_pending_writes` | `Endpoint.has_pending` | covered |  |
| `EndpointEvent::StreamData`, `EndpointEvent::StreamData.{peer_id, stream, data}` | `Event.Data`, `Event.Data.{key, payload}`, `Endpoint.peer_id` | covered |  |
| `Bytes` | `Event.Data.payload` | equivalent | Borrowed from the batch |
| `Endpoint::stream_consumed` | `Endpoint.consumed` | covered |  |
| `Endpoint::close_stream_write` | `Endpoint.finish` | covered |  |
| `EndpointEvent::StreamRemoteWriteClosed`, `EndpointEvent::StreamRemoteWriteClosed.{peer_id, stream}` | `Event.RemoteFinished`, `Event.RemoteFinished.key`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::StreamWriteStopped` | `Event.Failed` | partial | Looks like any other failure |
| `EndpointEvent::StreamWriteStopped.{peer_id, stream}` | `Event.Failed.{conn, stream}`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::StreamWriteStopped.error_code` | `Event.Failed.message` | partial | Only inside the text |
| `EndpointEvent::StreamClosed`, `EndpointEvent::StreamClosed.{peer_id, stream}` | `Event.StreamClosed`, `Event.StreamClosed.key`, `Endpoint.peer_id` | covered |  |
| `Endpoint::abandon_stream` | `Endpoint.reset` | covered |  |
| `Endpoint::reset_stream` | `Endpoint.reset` | equivalent | Also drops the stream's queued events |

## Driving

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint::poll` | `Endpoint.poll`, `Batch`, `Batch.{with_capacity, events}`, `Events`, `Events.next` | covered |  |
| `EndpointEvent` | `Event` | partial | See each event's row |
| `Endpoint<Std>::poll_timeout` | `Endpoint.timeout_ns` | covered |  |
| `Endpoint<Std>: AsRawFd` | `Endpoint.{register, deregister}` | covered |  |
| `Endpoint<Std>::{wait, wait_handle}`, `EndpointWaitOutcome`, `WaitDeadline`, `WaitHandle` | `Endpoint.{register, poll, timeout_ns}` | equivalent | The caller waits on `std.sys.Poll`, and wakes it with `Poller.waker` |
| `Endpoint<Std>::flush` | `Endpoint.{has_pending, poll}` | equivalent | Poll until nothing is pending |

## Errors

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `BindError` | `Error.OpenFailed`, `Reason.{InvalidArgument, Refused}` | partial | Only its class |
| `BindError::{Options, Swarm}` | `Reason.InvalidArgument` | partial | No detail |
| `BindError::{Entropy, NatConfig, Discovery, RelayServer, RelayServerAnnounce, Gossipsub, Mdns, MdnsSocket, Quic, RelayMesh, Signing, Listen, ReadinessPoll, Invariant}`, `EndpointOptionsError`, `IpFamily`, `QuicBindError` |  | gap | All look like `Reason.Refused`, or `Reason.InvalidArgument` for the options |
| `DriverError` | `Reason.{Refused, Gone, DriveFailed}` | partial | Only its class |
| `DriverError::{Transport, Swarm}` | `Reason.{Refused, Gone, DriveFailed}` | partial | No detail |
| `DriverError::{Full, Invariant, EventBacklogExceeded, Entropy}`, `SwarmError`, `TransportError`, `IoErrorKind` |  | gap | No typed detail |
| `Error` |  | n/a | Another name for `DriverError` |
| `EndpointEvent::Error`, `SwarmRuntimeError` | `Event.Failed` | partial | No kind or peer id |
| `SwarmRuntimeError.{conn_id, stream_id, detail}` | `Event.Failed.{conn, stream, message}` | covered |  |
| `SwarmRuntimeError.{kind, peer_id}`, `SwarmErrorKind` |  | gap |  |
| `SignError` |  | gap | Comes with signing and publishing |

## NAT traversal and relay client

Features `autonat` and `relay`, which `crates/blood-cabi` doesn't enable.

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::{autonat_server, nat_config}`, `Endpoint::reachability`, `EndpointEvent::Nat`, `NatConfig`, `NatConfigError`, `NatError`, `NatEvent`, `ReachabilityState` |  | gap |  |
| `EndpointBuilder::relay`, `EndpointBuilder<Std>::circuit_limits`, `Endpoint::active_reservation`, `CircuitLimits`, `RelayStage`, `ReservationInfo`, `ReservationPolicy`, `UpgradeStop` |  | gap |  |

## Relay server

Feature `relay-server`, which `crates/blood-cabi` doesn't enable.

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::{relay_server, relay_server_config}`, `EndpointBuilder<Std>::relay_server_announce_addrs`, `Endpoint::set_relay_server_accepting`, `Endpoint<Std>::set_relay_server_announce_addrs`, `RelayServerConfig`, `RateLimit`, `RelayServerConfigError`, `RelayServerConfigErrorKind`, `RelayServerControlError`, `RelayServerAnnounceError`, `RelayServerAddressError`, `RelayServerAddressErrorKind` |  | gap |  |
| `EndpointEvent::RelayServer`, `RelayServerEvent`, `RelayServerAddrSource`, `RelayServerRuntimeError`, `RelayServerRuntimeErrorKind`, `CircuitByteCounts`, `CircuitCloseReason`, `CircuitDirection`, `CircuitLeg`, `ReservationCloseReason`, `ReservationDenialReason`, `Status` |  | gap |  |
| `EndpointBuilder<Std>::relay_mesh`, `Endpoint<Std>::relay_mesh_addresses`, `RelayMeshConfig`, `DEFAULT_RELAY_MESH_PORT`, `MeshRejectionReason` |  | gap |  |

## Gossipsub

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::gossipsub` | `Config.with_gossipsub` | covered |  |
| `EndpointBuilder::gossipsub_config` | `Config.with_gossipsub_config` | covered |  |
| `GossipsubConfig`, `GossipsubConfig.{d, d_low, d_high, d_lazy, heartbeat_interval_ms, mcache_len, mcache_gossip, max_mcache_messages, fanout_ttl_ms, prune_backoff_ms, unsubscribe_backoff_ms, max_backoff_ms, max_ihave_length, max_ihave_messages_per_heartbeat, max_iwant_ids_per_heartbeat, max_iwant_serves_per_heartbeat, seen_ttl_ms, max_seen_messages, max_pending_per_peer, max_topics_per_peer, max_inbound_streams_per_peer, send_timeout_ms, allow_unsigned, require_pq_auth}` | `GossipsubConfig`, `GossipsubConfig.new` | covered | A field left at `.None` has Rust's default |
| `GossipsubConfigError` | `Endpoint.open_config` | equivalent | A `ConfigError` whose message names the field |
| `GOSSIPSUB_PROTOCOL_IDS` | `GOSSIPSUB_PROTOCOL_IDS` | covered |  |
| `Endpoint::subscribe` | `Endpoint.subscribe` | covered |  |
| `Endpoint::unsubscribe` | `Endpoint.unsubscribe` | covered |  |
| `Endpoint::publish` | `Endpoint.publish` | covered |  |
| `GossipsubError`, `GossipsubError::{NotEnabled, DiscoveryTopicReserved, Publish, Topic}`, `PublishError`, `PublishError::{Topic, TooLarge, Backpressure, Signing}`, `TopicError`, `TopicError::{Empty, TooLong}` | `GossipsubError`, `GossipsubError.{NotEnabled, DiscoveryTopicReserved, EmptyTopic, TopicTooLong, TooLarge, Backpressure, Signing}` | covered | One flat enum |
| `GossipsubError::Driver` | `Error.Native` | covered |  |
| `EndpointEvent::Gossipsub`, `GossipsubEvent` | `EndpointEvent.Pubsub`, `PubsubEvent` | covered |  |
| `GossipsubEvent::Message`, `GossipsubEvent::Message.{from, topics, data, seqno, signed}` | `PubsubEvent.Message`, `PubsubEvent.Message.{from, topics, data, seqno, signed}` | covered |  |
| `GossipsubEvent::PeerSubscribed`, `GossipsubEvent::PeerSubscribed.{peer, topic}` | `PubsubEvent.PeerSubscribed`, `PubsubEvent.PeerSubscribed.{peer, topic}` | covered |  |
| `GossipsubEvent::PeerUnsubscribed`, `GossipsubEvent::PeerUnsubscribed.{peer, topic}` | `PubsubEvent.PeerUnsubscribed`, `PubsubEvent.PeerUnsubscribed.{peer, topic}` | covered |  |
| `GossipsubEvent::OutboundFailure`, `GossipsubEvent::OutboundFailure.{peer, reason}` | `PubsubEvent.OutboundFailure`, `PubsubEvent.OutboundFailure.{peer, reason}` | covered |  |
| `GossipsubEvent::ProtocolViolation`, `GossipsubEvent::ProtocolViolation.{peer, reason}` | `PubsubEvent.ProtocolViolation`, `PubsubEvent.ProtocolViolation.{peer, reason}` | covered |  |

## Discovery and mDNS

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::discovery` | `Config.with_discovery` | equivalent | `discovery_config` with the defaults |
| `EndpointBuilder::discovery_config` | `Config.with_discovery_config` | covered |  |
| `BeaconConfig`, `BeaconConfig.{topic, beacon_interval_ms, max_announced_addrs}` | `BeaconConfig`, `BeaconConfig.{new, topic, beacon_interval_ms, max_announced_addrs}` | covered |  |
| `DISCOVERY_TOPIC` | `DISCOVERY_TOPIC` | covered |  |
| `EndpointBuilder::peer_discovery_config` | `Config.with_peer_discovery_config` | covered |  |
| `PeerDiscoveryConfig`, `PeerDiscoveryConfig.{max_known_peers, max_addrs_per_peer, auto_dial, dial_tie_break, redial_backoff_ms, beacon_peer_ttl_ms, max_observed_ttl_ms, mdns_dial_window_ms, max_mdns_dials_per_window, max_mdns_dials_per_window_global, max_pending_violations}` | `PeerDiscoveryConfig`, `PeerDiscoveryConfig.{new, max_known_peers, max_addrs_per_peer, auto_dial, dial_tie_break, redial_backoff_ms, beacon_peer_ttl_ms, max_observed_ttl_ms, mdns_dial_window_ms, max_mdns_dials_per_window, max_mdns_dials_per_window_global, max_pending_violations}` | covered |  |
| `DiscoveryConfigError`, `MdnsConfigError` | `ConfigError` | equivalent | `Reason.InvalidArgument` with the same words |
| `Endpoint::known_peers` | `Endpoint.known_peers` | covered |  |
| `KnownPeer`, `KnownPeer.{peer, addrs, beacon_addrs, mdns_addrs, beacon_last_seen_ms, mdns_last_seen_ms, connected}` | `KnownPeer`, `KnownPeer.{peer, addrs, beacon_addrs, mdns_addrs, beacon_last_seen_ms, mdns_last_seen_ms, connected}` | covered |  |
| `Endpoint::discovery_now_ms` | `Endpoint.discovery_now_ms` | covered |  |
| `EndpointEvent::Discovery`, `DiscoveryEvent` | `DiscoveryEvent` | covered |  |
| `DiscoveryEvent::PeerDiscovered`, `DiscoveryEvent::PeerDiscovered.{peer, addrs, source}` | `DiscoveryEvent.PeerDiscovered`, `DiscoveryEvent.PeerDiscovered.{peer, addrs, source}` | covered |  |
| `DiscoveryEvent::PeerUpdated`, `DiscoveryEvent::PeerUpdated.{peer, addrs, source}` | `DiscoveryEvent.PeerUpdated`, `DiscoveryEvent.PeerUpdated.{peer, addrs, source}` | covered |  |
| `DiscoveryEvent::PeerExpired`, `DiscoveryEvent::PeerExpired.peer` | `DiscoveryEvent.PeerExpired`, `DiscoveryEvent.PeerExpired.peer` | covered |  |
| `DiscoveryEvent::DialFailed`, `DiscoveryEvent::DialFailed.{peer, reason}` | `DiscoveryEvent.DialFailed`, `DiscoveryEvent.DialFailed.{peer, reason}` | covered |  |
| `DiscoveryEvent::ProtocolViolation`, `DiscoveryEvent::ProtocolViolation.{peer, source, reason, suppressed}` | `DiscoveryEvent.ProtocolViolation`, `DiscoveryEvent.ProtocolViolation.{peer, source, reason, suppressed}` | covered |  |
| `DiscoverySource`, `DiscoverySource::{SignedBeacon, Mdns}` | `DiscoverySource`, `DiscoverySource.{SignedBeacon, Mdns}` | covered |  |
| `EndpointBuilder<Std>::mdns` | `Config.with_mdns` | equivalent | `mdns_config` with the defaults |
| `EndpointBuilder<Std>::mdns_config` | `Config.with_mdns_config` | covered |  |
| `MdnsConfig`, `MdnsConfig.{enable_ipv6, ttl_ms, query_interval_ms, max_packet_bytes, max_announced_addrs, interface_refresh_ms}` | `MdnsConfig`, `MdnsConfig.{new, enable_ipv6, ttl_ms, query_interval_ms, max_packet_bytes, max_announced_addrs, interface_refresh_ms}` | covered |  |
| `Endpoint::shutdown_mdns` | `Endpoint.shutdown_mdns` | covered | The typed error comes with `DiscoveryEvent.MdnsFailed` |
| `EndpointEvent::MdnsFailed`, `EndpointEvent::MdnsFailed.error` | `DiscoveryEvent.MdnsFailed`, `DiscoveryEvent.MdnsFailed.{error, message}` | covered |  |
| `EndpointEvent::MdnsRecovered` | `DiscoveryEvent.MdnsRecovered` | covered |  |
| `MDNS_FAILURE_RETRY` | `MDNS_FAILURE_RETRY_MS` | covered |  |
| `MdnsError`, `MdnsError::{Unsupported, InterfaceIdsExhausted}` | `MdnsError`, `MdnsError.{Unsupported, InterfaceIdsExhausted, Other, Other.code}` | covered |  |
| `MdnsError::{NoInterfaceAddress, UnknownInterface, Congested, Oversized, Io}` | `MdnsError.{NoInterfaceAddress, UnknownInterface, Congested, Oversized, Io}` | partial | The interface is only in the message |
| `MdnsError::{NoInterfaceAddress.interface, UnknownInterface.interface, Congested.interface, Oversized.interface, Io.interface, Io.detail}` | `DiscoveryEvent.MdnsFailed.message` | equivalent | In words |
| `MdnsError::Oversized.{len, capacity}` | `MdnsError.Oversized.{len, capacity}` | covered |  |
| `MdnsError::Io.{operation, kind}` | `MdnsError.Io.{operation, kind}` | covered | `kind` is text |
| `MdnsIoOperation`, `MdnsIoOperation::{EnumerateInterfaces, OpenSocket, ConfigureSocket, Bind, JoinGroup, Register, Send, Receive, Poll}` | `MdnsIoOperation`, `MdnsIoOperation.{EnumerateInterfaces, OpenSocket, ConfigureSocket, Bind, JoinGroup, Register, Send, Receive, Poll, Other, Other.code}` | covered |  |

## Only for Rust

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint<Portable>::{at, clock_mut, flush, listen_on, next_deadline}`, `EndpointBuilder<Portable>::{new, mdns, build, build_with_circuits, smoltcp}`, `Portable`, `PortableEndpoint`, `PortableEndpointBuilder`, `PortableBuilderState`, `PortableBuildError` |  | n/a | For hosts without an operating system; the native library uses the std endpoint |
| `EndpointBuilder<Smoltcp>::{build, circuit_limits, listen, mdns, mdns_carrier_config, mdns_config, smoltcp_config, tcp_config}`, `SmoltcpEndpoint`, `SmoltcpEndpointBuilder`, `SmoltcpBuilderState`, `SmoltcpConfig`, `SmoltcpMdnsConfig`, `SmoltcpMdnsIo`, `SmoltcpStack`, `SmoltcpTcpProvider`, `SmoltcpTransport`, `smoltcp` |  | n/a | For embedded network stacks |
| `Platform`, `StdPlatform`, `StdBuilderState`, `Clock`, `ManualClock`, `Now`, `Deadline`, `EntropySource`, `SharedEntropy`, `Transport`, `TransportSet`, `TcpProvider`, `TcpTransport`, `CircuitTransport`, `MdnsIo` |  | n/a | Traits and type parameters for building an endpoint from parts |
| `SwarmEvent`, `MdnsEvent` |  | n/a | From the layers below; an application gets `EndpointEvent` |

## Only in Blood

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
|  | `Error`, `Error.{Native, MalformedBatch}`, `Reason`, `Reason.{Panicked, BufferTooSmall, Other}` | blood-only | Failures of the C ABI itself |
|  | `MIN_BATCH_CAPACITY`, `Native` | blood-only | The buffer and functions of the C ABI |
|  | `ConfigError`, `Endpoint.last_error` | blood-only | Why the native library refused something, in words |
|  | `Batch.all_events`, `AllEvents`, `AllEvents.next`, `Texts`, `Texts.{len, next}` | blood-only | Reading a batch in place |
|  | `EndpointEvent`, `ControlEvent`, `TransportEvent`, `NatEvent`, `RelayServerEvent`, `PubsubEvent` | blood-only | Groups of the events above; `TransportEvent` and `NatEvent` are still empty |
|  | `PortableNative` | blood-only | The functions of the C ABI for an endpoint without sockets; nothing uses it yet |
|  | `sooner` | blood-only | One wait over several endpoints |
