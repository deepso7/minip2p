# Blood and Rust endpoint parity

What the Blood package offers of the public Rust API in `crates/minip2p`. `bun scripts/check-invariants.ts` checks it in CI against the source, with every Cargo feature counted:

- Every name the Rust crate exports, and every public method and trait impl of `Endpoint` and `EndpointBuilder` on each platform, has exactly one row. Adding one to Rust without a row fails.
- A `covered` or `partial` type also needs its public fields and variants listed, and so does a `covered` or `partial` variant its fields. A tuple's fields are `0`, `1` and so on, as in `Status::Unknown.0`.
- Each Blood name below is public in `minip2p/`, and each public Blood function, type, constant and event is below.
- `crates/blood-cabi` uses each `covered` or `partial` method and event.
- Each public Blood list of protocol ids equals the Rust one of the same name.

It doesn't check that signatures or behavior match, nor list the methods of other types, such as `SendError::is_retryable`. When you change a signature or what a method does, look at its row yourself.

| Status     | Meaning                                                |
| ---------- | ------------------------------------------------------ |
| covered    | Blood can do all of it                                 |
| partial    | Blood can do some of it; the note says what is missing |
| equivalent | Blood gets the same result another way                 |
| gap        | Blood can't do it yet                                  |
| n/a        | It makes no sense in Blood; the note says why          |
| blood-only | Blood has it and Rust doesn't need it                  |

An error variant or field that Blood has only inside a message is `partial`, not `equivalent`. So is the type or variant around it, except that an error inside another one counts only in its own row.

In the tables, `A::{b, c}` stands for `A::b` and `A::c`. `Endpoint::x` is on every platform, `Endpoint<Std>::x` on one.

## Opening and closing

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint` | `Endpoint` | covered | See each method's row |
| `EndpointBuilder<Std>::bind` | `Endpoint.{open, open_with, open_config}` | covered |  |
| `EndpointBuilder`, `Endpoint<Std>::builder` | `Config`, `Config.new` | covered | See each method's row |
| `EndpointBuilder<Std>: Default` | `Endpoint.open` | equivalent | Same as `builder()` |
| `EndpointBuilder<Std>::identity` | `Endpoint.open_with`, `Config.{with_seed, with_hybrid_seed, with_keypair}` | covered |  |
| `Ed25519Keypair`, `HybridKeypair`, `Keypair` | `SEED_BYTES`, `HYBRID_SEED_BYTES`, `Config.{with_seed, with_hybrid_seed, with_keypair}` | partial | Passed as bytes, and 32 or 64 random ones make a new key. No key type: Blood can't sign, get a key's public key or peer id without an endpoint, or write one as protobuf |
| `Keypair::{Ed25519, HybridEd25519MlDsa65}`, `Keypair::{Ed25519.0, HybridEd25519MlDsa65.0}` | `Config.{with_seed, with_hybrid_seed, with_keypair}` | covered |  |
| `EndpointBuilder::pq_kex_policy`, `PqKexPolicy`, `PqKexPolicy::{Prefer, Require, Classical}` | `Config.with_key_exchange`, `KeyExchange`, `KeyExchange.{PreferPostQuantum, RequirePostQuantum, Classical}` | covered |  |
| `EndpointBuilder::pq_auth_policy`, `PqAuthPolicy`, `PqAuthPolicy::{Prefer, Require}` | `Config.with_post_quantum_peers_only` | covered | `Prefer` without it. As in Rust, `Require` needs a required key exchange and a post-quantum key, which only a portable endpoint has to be given |
| `EndpointBuilder::agent_version` | `Config.with_agent_version` | covered |  |
| `EndpointBuilder::timeouts`, `SwarmTimeouts`, `SwarmTimeouts.{negotiation_ms, identify_ms, ping_ms}` | `Config.with_timeouts`, `Timeouts`, `Timeouts.{negotiation_ms, identify_ms, ping_ms}` | covered |  |
| `IDENTIFY_TIMEOUT_MS`, `OUTBOUND_NEGOTIATION_TIMEOUT_MS` | `DEFAULT_TIMEOUTS` | equivalent | Its fields |
| `EndpointBuilder::connect_deadline` | `Config.with_connect_deadline` | covered |  |
| `EndpointBuilder::simultaneous_dial_window` | `Config.with_simultaneous_dial_window` | covered |  |
| `EndpointBuilder::write_budget`, `DEFAULT_WRITE_BUDGET` | `Config.with_write_budget`, `DEFAULT_WRITE_BUDGET` | covered |  |
| `InvalidLimit`, `PqPolicyError`, `InvalidLimit.{field, requirement}`, `PqPolicyError::{AuthRequiresPqKex, ClassicalLocalIdentity, NotCompiledIn}` | `ConfigError` | partial | Which one is only in words |
| `Endpoint: Drop` | `Endpoint.close` | covered |  |
| `Endpoint<Std>::close_within` | `Endpoint.close_within`, `Closing`, `Closing.{poll, close}` | covered |  |
| `Endpoint::close` | `Endpoint.close_within`, `PortableEndpoint.close_with_report`, `PortableClosing`, `PortableClosing.{poll, take_packet, close}` | equivalent | With `DEFAULT_CLOSE_TIMEOUT_MS`, or on a portable endpoint without waiting. Blood's `Endpoint.close` is Rust's `Drop` |
| `DEFAULT_CLOSE_TIMEOUT` | `DEFAULT_CLOSE_TIMEOUT_MS` | covered |  |
| `CloseReport`, `CloseReport.{outcome, unfinished}` | `ControlEvent.Closed`, `ControlEvent.Closed.report`, `CloseReport`, `CloseReport.{outcome, unfinished}`, `Unfinished`, `Unfinished.{next, len}`, `UnfinishedConn`, `UnfinishedConn.{conn, peer}` | covered |  |
| `CloseReport.events` | `Closing.poll`, `PortableClosing.poll` | equivalent | They come in batches, before the report |
| `CloseReport.errors` | `CloseReport.errors`, `CloseErrors`, `CloseErrors.{next, len}`, `CloseError`, `CloseError.{error, message}` | covered |  |
| `CloseOutcome`, `CloseOutcome::{Drained, DeadlineExpired, Failed}` | `CloseOutcome`, `CloseOutcome.{Drained, DeadlineExpired, Failed}` | covered |  |

## Addresses and transports

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder<Std>::listen_on_multiaddr` | `Endpoint.open_with`, `Config.with_listen` | covered | `open_with` takes one QUIC address |
| `EndpointBuilder<Std>::listen_on` | `Endpoint.open_with` | equivalent | Takes the address as text |
| `Endpoint::listen_all` | `Endpoint.listen_addrs` | covered |  |
| `EndpointBuilder<Std>::listen_default` | `Config.with_listen_default` | covered |  |
| `Endpoint::bound_addresses` | `Endpoint.bound_addrs` | covered |  |
| `Endpoint<Std>::listen`, `Endpoint::peer_id` | `Endpoint.addr` | equivalent | The local peer id is the address's `/p2p` part |
| `Multiaddr`, `PeerAddr`, `PeerId` | `Endpoint.{open_with, addr, connect, peer_id}` | equivalent | Text |
| `MultiaddrError`, `PeerAddrError`, `MultiaddrError::{EmptyProtocol, InvalidBinaryValue, InvalidCerthash, InvalidDnsName, InvalidIp4, InvalidIp6, InvalidPeerId, InvalidPort, MissingLeadingSlash, MissingValue, TruncatedBinaryValue, UnknownProtocol, UnknownProtocolCode, Varint}`, `PeerAddrError::{EmptyTransport, MissingPeerId, Multiaddr, NonTerminalPeerId, TransportContainsPeerId}`, `MultiaddrError::{InvalidBinaryValue.protocol, InvalidBinaryValue.reason, InvalidCerthash.source, InvalidCerthash.value, InvalidDnsName.value, InvalidIp4.value, InvalidIp6.value, InvalidPeerId.source, InvalidPeerId.value, InvalidPort.value, MissingValue.protocol, TruncatedBinaryValue.protocol, UnknownProtocol.protocol, UnknownProtocolCode.code, Varint.0}`, `PeerAddrError::Multiaddr.0` | `Reason.InvalidArgument`, `Endpoint.last_error`, `ConfigError` | partial | Which one is only in words |
| `Protocol`, `TransportKind` |  | n/a | Parts of a parsed address; Blood has text |
| `Endpoint::set_external_addresses` | `Endpoint.set_external_addrs` | covered |  |
| `EndpointEvent::ListenAddressesChanged`, `EndpointEvent::ListenAddressesChanged.addrs` | `TransportEvent.ListenAddressesChanged`, `TransportEvent.ListenAddressesChanged.addrs` | covered |  |
| `EndpointEvent::ListenerError`, `EndpointEvent::ListenerError.{addr, error}` | `TransportEvent.ListenerFailed`, `TransportEvent.ListenerFailed.{addr, error, message}` | covered |  |
| `EndpointEvent::ListenerRecovered`, `EndpointEvent::ListenerRecovered.addr` | `TransportEvent.ListenerRecovered`, `TransportEvent.ListenerRecovered.addr` | covered |  |
| `EndpointBuilder<Std>::quic_limits`, `QuicLimits` | `Config.with_quic_limits`, `QuicLimits` | covered | Unset fields keep their defaults |
| `EndpointBuilder<Std>::quic_interface` | `Config.with_quic_interface` | covered | Linux-only fail-closed QUIC interface pinning |
| `QuicLimits.{max_connections, max_streams_per_connection, max_pending_bytes_per_stream, max_pending_connection_bytes, control_stream_reserve_bytes, max_pending_datagrams, idle_timeout_ms, require_address_validation, stream_receive_window, connection_receive_window, send_window, webtransport_handshake_timeout_ms, congestion_controller, packet_threshold, time_threshold}` | `QuicLimits.{max_connections, max_streams_per_connection, max_pending_bytes_per_stream, max_pending_connection_bytes, control_stream_reserve_bytes, max_pending_datagrams, idle_timeout_ms, require_address_validation, stream_receive_window, connection_receive_window, send_window, webtransport_handshake_timeout_ms, congestion_controller, packet_threshold, time_threshold}`, `Limit`, `Limit.{AtMost, Unlimited}` | covered |  |
| `CongestionController`, `CongestionController::{Cubic, NewReno, Bbr}` | `CongestionController`, `CongestionController.{Cubic, NewReno, Bbr}` | covered |  |
| `EndpointBuilder<Std>::tcp_config`, `TcpConfig` | `Config.with_tcp_config`, `TcpConfig` | covered | Unset fields keep the defaults of `TcpConfig::std_default` |
| `TcpConfig.{max_connections, handshake_timeout_ms, max_buffered_send, send_stall_timeout_ms, yamux}` | `TcpConfig.{max_connections, handshake_timeout_ms, max_buffered_send, send_stall_timeout_ms, yamux}` | covered |  |
| `TcpConfig.namespace` |  | n/a | Only matters to transports built by hand |
| `TcpConfig.{pq_kex, pq_auth}` | `Config.{with_key_exchange, with_post_quantum_peers_only}` | equivalent | They follow the endpoint's own policy, and may not differ from it |
| `YamuxConfig`, `YamuxConfig.{receive_window, max_frame_len, max_streams, max_buffered_send, max_total_buffered_send, control_stream_reserve, max_pending_control}` | `YamuxConfig`, `YamuxConfig.{receive_window, max_frame_len, max_streams, max_buffered_send, max_total_buffered_send, control_stream_reserve, max_pending_control}` | covered |  |
| `EndpointBuilder<Std>::webtransport_certificate_pem` | `Config.with_webtransport_certificate` | covered |  |
| `Endpoint<Std>::set_webtransport_certificate_pem` | `Endpoint.set_webtransport_certificate` | covered |  |
| `SetWebTransportCertificateError::NotConfigured` | `Reason.Refused` | covered |  |
| `SetWebTransportCertificateError`, `SetWebTransportCertificateError::{Invalid, Pem}`, `SetWebTransportCertificateError::{Invalid.reason, Pem.problem}` | `Reason.InvalidArgument`, `Endpoint.last_error` | partial | The other two differ only in words |

## Connections

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint::connect`, `ConnectTarget` | `Endpoint.{connect, connect_any, connect_peer}` | covered | An address, several of one peer, or a bare peer id |
| `ConnectTargetError`, `ConnectTargetError::{Empty, MixedPeers}`, `ConnectTargetError::{MixedPeers.expected, MixedPeers.found}` | `Reason.InvalidArgument`, `Endpoint.last_error` | partial | Which one is only in words |
| `ConnectId` | `ConnectId` | covered |  |
| `Endpoint::cancel_connect` | `Endpoint.cancel_connect` | covered |  |
| `EndpointEvent::ConnectSettled`, `EndpointEvent::ConnectSettled.{connect_id, peer_id, outcome}` | `Event.ConnectSettled`, `Event.ConnectSettled.{id, conn, message}`, `ControlEvent.DialSettled`, `ControlEvent.DialSettled.{id, peer, outcome}` | covered | Only `ControlEvent` has the peer, the path and the typed failure |
| `ConnectOutcome`, `ConnectOutcome::{Connected, Cancelled}`, `ConnectOutcome::Connected.{conn_id, path}` | `DialOutcome`, `DialOutcome.{Connected, Cancelled}`, `DialOutcome.Connected.{conn, path}` | covered |  |
| `ConnectOutcome::Failed`, `ConnectFailure`, `ConnectFailure::{NoUsableRoute, AllRoutesFailed, Timeout}`, `ConnectOutcome::Failed.0` | `DialOutcome.{NoRoute, Failed, TimedOut}` | covered | One flat enum |
| `ConnectFailure::{NoUsableRoute.candidates, NoUsableRoute.relays, AllRoutesFailed.candidates, AllRoutesFailed.relays, Timeout.elapsed_ms, Timeout.candidates, Timeout.relays}` | `DialOutcome.{NoRoute.candidates, NoRoute.relays, Failed.candidates, Failed.relays, TimedOut.elapsed_ms, TimedOut.candidates, TimedOut.relays}` | covered |  |
| `CandidateFailure`, `CandidateFailure.{addr, reason}`, `RelayFailure`, `RelayFailure.{relay, reason}` | `RouteFailures`, `RouteFailures.{next, len}`, `RouteFailure`, `RouteFailure.{addr, reason}` | covered |  |
| `Path`, `Path::{Direct, Punched, Relayed}`, `Path::Relayed.relay` | `Path`, `Path.{Direct, Punched, Relayed, Relayed.relay, Unknown}` | covered |  |
| `Endpoint::path` | `Endpoint.path_to` | covered |  |
| `ConnectionId` | `StreamKey.conn` | equivalent | A `u64` |
| `EndpointEvent::ConnectionEstablished`, `EndpointEvent::ConnectionEstablished.{peer_id, conn_id}` | `Event.Connected`, `Event.Connected.conn`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::ConnectionClosed`, `EndpointEvent::ConnectionClosed.{peer_id, conn_id, reason}` | `Event.ConnClosed`, `Event.ConnClosed.conn`, `Endpoint.peer_id`, `ControlEvent.ConnClosing`, `ControlEvent.ConnClosing.{conn, reason}` | covered | No reason after `Endpoint.disconnect`, where the caller knows it |
| `ConnectionCloseReason`, `ConnectionCloseReason::{Local, Remote, TimedOut, Stalled, Error}`, `ConnectionCloseReason::Remote.code`, `ConnectionCloseReason::Error.0` | `CloseReason`, `CloseReason.{Local, Remote, Remote.code, TimedOut, Stalled, Failed, Failed.message}` | covered |  |
| `EndpointEvent::ConnectionReplaced`, `EndpointEvent::ConnectionReplaced.{peer_id, old, new, old_path, new_path}` | `ControlEvent.ConnReplaced`, `ControlEvent.ConnReplaced.{old, new, old_path, new_path}`, `Endpoint.peer_id` | covered | Followed by the end of the old connection and the start of the new one |
| `Endpoint::connection_info`, `ConnectionInfo`, `ConnectionInfo.{peer_id, conn_id, remote_addr, path, ready_protocols}` | `Endpoint.{conn_info, peer_id, path}`, `ConnInfo`, `ConnInfo.{peer, remote_addr, path, protocols}` | covered | The caller has the connection's id |
| `Endpoint::connection_remote_addr` | `Endpoint.conn_info` | equivalent | `ConnInfo.remote_addr` |
| `Endpoint::connection_id` | `Endpoint.conn_of` | covered |  |
| `Endpoint::connected_peers` | `Endpoint.peers` | covered |  |
| `Endpoint::stats`, `EndpointStats`, `EndpointStats.{connected_peers, ready_peers, bound_addresses}` | `Endpoint.stats`, `Stats`, `Stats.{connected_peers, ready_peers, bound_addrs}` | covered |  |
| `Endpoint::disconnect` | `Endpoint.disconnect` | covered | By connection rather than peer |
| `EndpointEvent::DialFailed`, `EndpointEvent::DialFailed.{conn_id, addr, reason}` | `ControlEvent.OwnDialFailed`, `ControlEvent.OwnDialFailed.{conn, addr, reason}` | covered | Only relay and AutoNAT dials cause it |
| `Endpoint::resume` | `Endpoint.resume` | covered |  |

## Identify and ping

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint::{peer_readiness, peer_info}` | `Endpoint.peer_info`, `PeerInfo`, `PeerInfo.{ready, identity}` | covered |  |
| `Endpoint::is_peer_ready` | `Endpoint.peer_info` | equivalent | Whether `PeerInfo.ready` is there |
| `EndpointEvent::PeerReady`, `EndpointEvent::PeerReady.{peer_id, conn_id, protocols}` | `ControlEvent.PeerReady`, `ControlEvent.PeerReady.{peer, conn, protocols}` | covered |  |
| `EndpointEvent::IdentifyReceived`, `EndpointEvent::IdentifyReceived.{peer_id, conn_id, info}` | `ControlEvent.Identified`, `ControlEvent.Identified.{peer, conn, identity}` | covered |  |
| `IdentifyMessage`, `IdentifyMessage.{protocol_version, agent_version, public_key, observed_addr, listen_addrs, protocols}` | `Identity`, `Identity.{protocol_version, agent_version, public_key, observed_addr, listen_addrs, protocols}` | covered | Addresses as text, without those that don't parse |
| `EndpointEvent::IdentifyFailed`, `EndpointEvent::IdentifyFailed.{peer_id, conn_id, cause}` | `ControlEvent.IdentifyFailed`, `ControlEvent.IdentifyFailed.{peer, conn, cause}` | covered |  |
| `IdentifyFailure`, `IdentifyFailure::{TimedOut, OpenFailed, Rejected, ClosedEarly, Malformed}` | `IdentifyFailure`, `IdentifyFailure.{TimedOut, OpenFailed, Rejected, ClosedEarly, Malformed}` | covered |  |
| `Endpoint::ping` | `Endpoint.ping` | covered |  |
| `EndpointEvent::PingRttMeasured`, `EndpointEvent::PingRttMeasured.{peer_id, conn_id, rtt_ms}` | `ControlEvent.Pong`, `ControlEvent.Pong.{peer, conn, rtt_ms}` | covered |  |
| `EndpointEvent::PingFailed`, `EndpointEvent::PingFailed.{peer_id, conn_id, cause}` | `ControlEvent.PingFailed`, `ControlEvent.PingFailed.{peer, conn, cause}` | covered |  |
| `PingFailure`, `PingFailure::{TimedOut, OpenFailed, Rejected, StreamClosed}` | `PingFailure`, `PingFailure.{TimedOut, OpenFailed, Rejected, StreamClosed}` | covered |  |

## Protocols and streams

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::manual_ack_protocol` | `Endpoint.open_with`, `Config.with_protocol` | covered |  |
| `EndpointBuilder::{protocol, protocol_with_inbound_limit}` | `Config.with_protocol_options`, `Credit`, `Credit.{Automatic, Manual}` | covered |  |
| `Endpoint::{add_protocol, add_manual_ack_protocol}` | `Endpoint.add_protocol` | covered |  |
| `Endpoint::{protocol_id, protocol_name}`, `ProtocolId`, `ProtocolRef`, `EndpointEvent::StreamReady.protocol` |  | n/a | Handles that save comparing text; Blood names protocols |
| `Endpoint::undelivered_streams` |  | n/a | The native library uses it to keep a stream's credit mode when its protocol turns manual |
| `RESERVED_PROTOCOL_IDS` | `RESERVED_PROTOCOL_IDS` | covered |  |
| `Endpoint::open_stream` | `Endpoint.{open_stream, open_stream_on}` | covered |  |
| `StreamKey` | `StreamKey` | covered |  |
| `StreamId` | `StreamKey.stream` | equivalent | A `u64` |
| `EndpointEvent::StreamReady` | `Event.StreamOpened`, `EndpointEvent.StreamReady` | covered | Only `EndpointEvent` names the protocol |
| `EndpointEvent::StreamReady.protocol_id` | `EndpointEvent.StreamReady.protocol` | covered |  |
| `EndpointEvent::StreamReady.{peer_id, stream, initiated_locally}` | `Event.StreamOpened.{key, initiated_locally}`, `Endpoint.peer_id` | covered |  |
| `Endpoint::try_send_slice` | `Endpoint.send` | covered |  |
| `Endpoint::try_send_stream`, `SendOutcome` | `Endpoint.send` | equivalent | Returns the accepted length |
| `EndpointEvent::StreamWritable`, `EndpointEvent::StreamWritable.{peer_id, stream}` | `Event.Writable`, `Event.Writable.key`, `Endpoint.peer_id` | covered |  |
| `Endpoint::send_stream`, `SendError`, `SendError::{OverBudget, TooLarge, Closing}`, `SendError::{OverBudget.available, TooLarge.budget}` | `Endpoint.send_queued`, `Queued`, `Queued.{Taken, OverBudget, OverBudget.available, TooLarge, TooLarge.budget, Finishing}` | covered |  |
| `SendError::{OverBudget.unsent, TooLarge.unsent, Closing.stream, Closing.unsent}` | `Endpoint.send_queued` | equivalent | The caller still has what it passed |
| `SendError::Driver` | `Error.Native`, `Endpoint.last_driver_error` | equivalent | As every other failure |
| `Endpoint::{is_write_pending, is_write_closing}` | `Endpoint.write_state`, `WriteState`, `WriteState.{pending, finishing}` | covered |  |
| `Endpoint::queued_write_bytes` | `Endpoint.queued_bytes` | covered |  |
| `EndpointEvent::StreamWriteAccepted`, `EndpointEvent::StreamWriteAccepted.{peer_id, stream}` | `ControlEvent.WriteAccepted`, `ControlEvent.WriteAccepted.key`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::StreamWriteAborted`, `EndpointEvent::StreamWriteAborted.{peer_id, stream, unsent}` | `ControlEvent.WriteAborted`, `ControlEvent.WriteAborted.{key, unsent}`, `Endpoint.peer_id` | covered |  |
| `Endpoint::has_pending_writes` | `Endpoint.has_pending` | covered |  |
| `EndpointEvent::StreamData`, `EndpointEvent::StreamData.{peer_id, stream, data}` | `Event.Data`, `Event.Data.{key, payload}`, `Endpoint.peer_id` | covered |  |
| `Bytes` | `Event.Data.payload` | equivalent | Borrowed from the batch |
| `Endpoint::stream_consumed` | `Endpoint.consumed` | covered |  |
| `Endpoint::close_stream_write` | `Endpoint.finish` | covered |  |
| `EndpointEvent::StreamRemoteWriteClosed`, `EndpointEvent::StreamRemoteWriteClosed.{peer_id, stream}` | `Event.RemoteFinished`, `Event.RemoteFinished.key`, `Endpoint.peer_id` | covered |  |
| `EndpointEvent::StreamWriteStopped`, `EndpointEvent::StreamWriteStopped.{peer_id, stream, error_code}` | `ControlEvent.WriteStopped`, `ControlEvent.WriteStopped.{key, code}`, `Endpoint.peer_id` | covered | `Event.Failed` with the same in words follows |
| `EndpointEvent::StreamClosed`, `EndpointEvent::StreamClosed.{peer_id, stream}` | `Event.StreamClosed`, `Event.StreamClosed.key`, `Endpoint.peer_id` | covered |  |
| `Endpoint::abandon_stream` | `Endpoint.reset` | covered |  |
| `Endpoint::reset_stream` | `Endpoint.reset` | equivalent | Also drops the stream's queued events |

## Driving

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Endpoint::poll` | `Endpoint.poll`, `Batch`, `Batch.{with_capacity, events}`, `Events`, `Events.next` | covered |  |
| `EndpointEvent` | `EndpointEvent`, `Event` | covered | See each event's row |
| `Endpoint<Std>::poll_timeout` | `Endpoint.timeout_ns` | covered |  |
| `Endpoint<Std>: AsRawFd` | `Endpoint.{register, deregister}` | covered |  |
| `Endpoint<Std>::{wait, wait_handle}`, `EndpointWaitOutcome`, `WaitDeadline`, `WaitHandle` | `Endpoint.{register, poll, timeout_ns}` | equivalent | The caller waits on `std.sys.Poll`, and wakes it with `Poller.waker` |
| `Endpoint<Std>::flush` | `Endpoint.{has_pending, poll}` | equivalent | Poll until nothing is pending |

## Errors

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `BindError` | `Error.OpenFailed`, `ConfigError`, `ConfigError.{reason, message, cause}`, `OpenCause`, `OpenCause.Other` | partial | Its class and words, and a cause for listen addresses, but no variants |
| `BindError::{Options, Swarm, Entropy, NatConfig, Discovery, RelayServer, RelayServerAnnounce, Gossipsub, Mdns, MdnsSocket, RelayMesh, Signing, ReadinessPoll, Invariant}`, `BindError::{ReadinessPoll.operation, ReadinessPoll.kind, ReadinessPoll.detail, Invariant.reason, Discovery.0, Entropy.0, Gossipsub.0, Mdns.0, MdnsSocket.0, NatConfig.0, Options.0, RelayMesh.0, RelayServer.0, RelayServerAnnounce.0, Signing.0, Swarm.0}` | `ConfigError.message` | partial | Only in words |
| `BindError::{Quic, Listen}`, `BindError::{Listen.0, Quic.0}` | `ConfigError.{message, cause}`, `OpenCause.{AddressInUse, AddressNotAvailable, PermissionDenied, InterfaceUnavailable}` | partial | Typed when a listen address is taken, missing or forbidden, or a pinned QUIC interface is unavailable, otherwise in words |
| `EndpointOptionsError`, `IpFamily`, `QuicBindError`, `EndpointOptionsError::{DuplicateQuicFamily, InboundLimitWithFiniteQuicWindow, InvalidLimit, InvalidListenAddress, NoTransport, PqAuthWebTransport, PqPolicy, QuicInterfaceWithoutListener, RelayAnnounceWithoutServer, RelayMeshClassicalIdentity, RelayMeshMember, RelayMeshPublicIdentity, RelayMeshWithoutServer, TcpNamespace, TransportConflict, UnsupportedListenShape, WebTransportCertificatePem, WebTransportCertificateWithoutListener}`, `IpFamily::{Ipv4, Ipv6}`, `QuicBindError::{AddressFamilies, Certificate, Interface, InterfaceNotFound, InterfaceUnsupported, InvalidAddress, InvalidLimit, PqPolicy, Socket, Tls, WebTransportCertificate}`, `EndpointOptionsError::{DuplicateQuicFamily.addr, DuplicateQuicFamily.family, InvalidListenAddress.addr, InvalidListenAddress.error, PqAuthWebTransport.addr, RelayMeshMember.addr, TcpNamespace.namespace, UnsupportedListenShape.addr, UnsupportedListenShape.expected, WebTransportCertificatePem.problem, InvalidLimit.0, PqPolicy.0, TransportConflict.0}`, `QuicBindError::{AddressFamilies.count, Interface.detail, Interface.interface, Interface.kind, Interface.operation, InterfaceNotFound.interface, InterfaceUnsupported.interface, InterfaceUnsupported.reason, InvalidAddress.addr, InvalidAddress.reason, InvalidLimit.field, InvalidLimit.requirement, Socket.addr, Socket.detail, Socket.kind, Socket.operation, Tls.detail, Tls.stage, Certificate.0, PqPolicy.0, WebTransportCertificate.0}` | `ConfigError` | partial | Which one is only in words, but for the `OpenCause` of `QuicBindError::{Socket, Interface, InterfaceNotFound, InterfaceUnsupported}` |
| `DriverError::{Swarm, Transport, Full, Entropy}`, `DriverError::{Swarm.0, Transport.0}` | `Endpoint.last_driver_error`, `DriverError`, `DriverError.{Swarm, Swarm.error, Transport, Transport.error, Full, Entropy, is_retryable}`, `Error.Native`, `Reason.{Refused, Gone, DriveFailed}` | covered | Asked for after the call that failed. Swarm and transport errors have their own rows. `Reason.Gone` is `is_stream_gone` |
| `DriverError::Full.{conn_id, stream_id, unsent}` | `Endpoint.send` | equivalent | The caller's own stream, and what is left after the accepted length |
| `DriverError`, `DriverError::Invariant`, `DriverError::Invariant.reason` | `DriverError.Invariant`, `Endpoint.last_error` | partial | The reason is only in words |
| `DriverError::EventBacklogExceeded` |  | n/a | Only `Swarm::run_until` returns it |
| `SwarmError::{NotConnected, ProtocolNotRegistered, ReservedProtocol, RemoteDoesNotSupport, StreamNotFound, StreamNotReady, WriteClosed, Full}` | `SwarmError.{NotConnected, ProtocolNotRegistered, ReservedProtocol, RemoteDoesNotSupport, StreamNotFound, StreamNotReady, WriteClosed, Full}` | covered |  |
| `SwarmError::{NotConnected.peer_id, ProtocolNotRegistered.protocol_id, ReservedProtocol.protocol_id, RemoteDoesNotSupport.peer_id, RemoteDoesNotSupport.protocol_id, StreamNotFound.peer_id, StreamNotFound.conn_id, StreamNotFound.stream_id, StreamNotReady.conn_id, StreamNotReady.stream_id, WriteClosed.conn_id, WriteClosed.stream_id, Full.conn_id, Full.stream_id, Full.unsent}` | `Error.Native` | equivalent | What the caller passed to the call that failed |
| `SwarmError`, `SwarmError::{ZeroTimeout, PingError}`, `SwarmError::{ZeroTimeout.field, PingError.reason}` | `SwarmError`, `SwarmError.{ZeroTimeout, PingError}`, `Endpoint.last_error`, `ConfigError.message` | partial | These two fields are only in words |
| `TransportError::NotListening` | `TransportError.NotListening` | covered |  |
| `TransportError::{Io.kind, ListenFailed.kind}` | `TransportError.{Io.kind, ListenFailed.kind}` | covered |  |
| `TransportError`, `TransportError::{InvalidAddress, LocalPeerAddr, Entropy, Io, ResourceExhausted, Unsupported, ConnectionNotFound, ConnectionClosed, InvalidState, ListenFailed, DialFailed, StreamNotFound, StreamExists, Full, AckExceedsDelivered, StreamSendFailed, StreamCloseWriteFailed, StreamResetFailed, CloseFailed, PollError}` | `TransportError`, `TransportError.{InvalidAddress, LocalPeerAddr, Entropy, Io, ResourceExhausted, Unsupported, ConnectionNotFound, ConnectionClosed, InvalidState, ListenFailed, DialFailed, StreamNotFound, StreamExists, Full, AckExceedsDelivered, StreamSendFailed, StreamCloseWriteFailed, StreamResetFailed, CloseFailed, PollError}` | partial | Which one is typed; its fields but `kind` are not |
| `TransportError::{InvalidAddress.context, InvalidAddress.reason, Io.operation, Io.detail, ResourceExhausted.resource, Unsupported.operation, ConnectionClosed.reason, ListenFailed.detail, DialFailed.reason, StreamSendFailed.reason, StreamCloseWriteFailed.reason, StreamResetFailed.reason, CloseFailed.reason, PollError.reason, LocalPeerAddr.addr, LocalPeerAddr.error, ConnectionNotFound.id, ConnectionClosed.id, InvalidState.id, InvalidState.state, InvalidState.expected, ListenFailed.addr, DialFailed.id, StreamNotFound.id, StreamNotFound.stream_id, StreamExists.id, StreamExists.stream_id, Full.id, Full.stream_id, Full.unsent, AckExceedsDelivered.id, AckExceedsDelivered.stream_id, AckExceedsDelivered.acked, AckExceedsDelivered.unacked, StreamSendFailed.id, StreamSendFailed.stream_id, StreamCloseWriteFailed.id, StreamCloseWriteFailed.stream_id, StreamResetFailed.id, StreamResetFailed.stream_id, CloseFailed.id, Entropy.0}` | `Endpoint.last_error`, `CloseError.message`, `TransportEvent.ListenerFailed.message` | partial | Only in words, unless the caller passed it to the call that failed |
| `IoErrorKind`, `IoErrorKind::{NotFound, PermissionDenied, AddrInUse, AddrNotAvailable, NetworkUnreachable, HostUnreachable, ConnectionRefused, ConnectionReset, ConnectionAborted, NotConnected, BrokenPipe, WouldBlock, InvalidInput, TimedOut, Interrupted, Unsupported, OutOfMemory, Other}` | `IoErrorKind`, `IoErrorKind.{NotFound, PermissionDenied, AddrInUse, AddrNotAvailable, NetworkUnreachable, HostUnreachable, ConnectionRefused, ConnectionReset, ConnectionAborted, NotConnected, BrokenPipe, WouldBlock, InvalidInput, TimedOut, Interrupted, Unsupported, OutOfMemory, Other}` | covered | `MdnsError.Io.kind` has it as text |
| `Error` |  | n/a | Another name for `DriverError` |
| `EndpointEvent::Error`, `SwarmRuntimeError`, `SwarmRuntimeError.{kind, peer_id, conn_id, stream_id, detail}`, `EndpointEvent::Error.0` | `Event.Failed`, `Event.Failed.{conn, stream, message}`, `ControlEvent.FailureCause`, `ControlEvent.FailureCause.{conn, stream, kind, peer}` | covered | The cause comes right before the message |
| `SwarmErrorKind`, `SwarmErrorKind::{Transport, Multistream, Identify, Ping, IdentifyStreamRejected, OpenStreamFailed, UnsupportedProtocol}` | `FailureKind`, `FailureKind.{Transport, Negotiation, Identify, Ping, IdentifyRejected, OpenStream, UnsupportedProtocol}` | covered |  |
| `SignError`, `SignError::{Failed, UnsupportedKeyType}`, `SignError::UnsupportedKeyType.0` | `GossipsubError.Signing`, `ConfigError` | partial | Which one is only in words |

## NAT traversal and relay client

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::relay`, `NatConfig.relays` | `Config.with_relay` | covered |  |
| `EndpointBuilder::autonat_server`, `NatConfig.autonat_servers` | `Config.with_autonat_server` | covered |  |
| `EndpointBuilder::nat_config`, `NatConfig` | `Config.with_nat`, `NatSetting` | covered | One setting at a time |
| `NatConfig.{relay_stagger_ms, circuit_handshake_timeout_ms, force_relay, dcutr, relay_timeout_ms, punch_deadline_ms, dcutr_start_timeout_ms, dcutr_exchange_timeout_ms, upgrade_timeout_ms, blast_interval_ms, blast_payload_len, confidence_threshold, confidence_window, probe_interval_settled_ms, probe_interval_unsettled_ms, probe_deadline_ms, reservation_default_ttl_secs, reservation_retry_backoff_ms, reservation_keep_alive_interval_ms, reservation_policy, max_circuits, allow_private_punch_targets}` | `NatSetting.{RelayStagger, CircuitHandshakeTimeout, ForceRelay, HolePunching, RelayTimeout, PunchDeadline, PunchStartTimeout, PunchExchangeTimeout, UpgradeTimeout, BlastInterval, BlastPayload, ConfidenceThreshold, ConfidenceWindow, ProbeIntervalSettled, ProbeIntervalUnsettled, ProbeDeadline, ReservationLifetime, ReservationRetryBackoff, ReservationKeepAlive, Reserve, MaxCircuits, AllowPrivatePunchTargets}` | covered | In the same order |
| `ReservationPolicy`, `ReservationPolicy::{Never, WhenPrivate, Always}` | `ReservationPolicy`, `ReservationPolicy.{Never, WhenPrivate, Always}` | covered |  |
| `NatConfigError`, `NatConfigError::{ForceRelayWithoutRelay, NoServers, RelayFeatureMissing, RelayWithDcutr, RelayWithoutCircuits, ReservationWithoutRelay}` | `ConfigError` | partial | Which one is only in words |
| `EndpointBuilder<Std>::circuit_limits`, `CircuitLimits` | `Config.with_circuit_limit`, `CircuitLimit` | covered | One limit at a time |
| `CircuitLimits.yamux` | `CircuitLimit.{ReceiveWindow, MaxFrame, MaxStreams, MaxBufferedSend, MaxTotalBufferedSend, ControlStreamReserve, MaxPendingControl}` | covered |  |
| `CircuitLimits.{pq_kex, pq_auth}` | `CircuitLimit.{KeyExchange, Authentication}`, `CircuitKeyExchange`, `CircuitKeyExchange.{Prefer, Require, Classical}`, `CircuitAuthentication`, `CircuitAuthentication.{Prefer, Require}` | covered | Any but `Prefer` has to match the policy of the whole endpoint |
| `Endpoint::reachability` | `Endpoint.reachability` | covered |  |
| `ReachabilityState`, `ReachabilityState::{Unknown, Public, Private}` | `Reachability`, `Reachability.{Unknown, Public, Private}` | covered |  |
| `Endpoint::active_reservation` | `Endpoint.active_reservation` | covered |  |
| `ReservationInfo`, `ReservationInfo.{relay, expires_unix_secs, renew_at_mono_ms}` | `Reservation`, `Reservation.{relay, expires_unix_secs, renew_at_ms}` | covered |  |
| `EndpointEvent::Nat`, `NatEvent`, `EndpointEvent::Nat.0` | `EndpointEvent.Nat`, `NatEvent`, `PathView`, `PathView.to_path` | covered |  |
| `NatEvent::ReachabilityChanged`, `NatEvent::ReachabilityChanged.{old, new, confirmed_addrs}` | `NatEvent.ReachabilityChanged`, `NatEvent.ReachabilityChanged.{old, new, confirmed}` | covered |  |
| `NatEvent::PublicAddressesChanged`, `NatEvent::PublicAddressesChanged.addrs` | `NatEvent.PublicAddressesChanged`, `NatEvent.PublicAddressesChanged.addrs` | covered |  |
| `NatEvent::RelayReserved`, `NatEvent::RelayReserved.{relay, expires_unix_secs, renew_at_mono_ms}` | `NatEvent.RelayReserved`, `NatEvent.RelayReserved.{relay, expires_unix_secs, renew_at_ms}` | covered |  |
| `NatEvent::RelayReservationLost`, `NatEvent::RelayReservationLost.relay` | `NatEvent.RelayReservationLost`, `NatEvent.RelayReservationLost.relay` | covered |  |
| `NatEvent::RelayStarted`, `NatEvent::RelayStarted.{connect_id, relay}` | `NatEvent.RelayStarted`, `NatEvent.RelayStarted.{id, relay}` | covered |  |
| `NatEvent::RelayFailed`, `NatEvent::RelayFailed.{connect_id, relay, error}` | `NatEvent.RelayFailed`, `NatEvent.RelayFailed.{id, relay, error}` | covered |  |
| `NatEvent::PathEstablished`, `NatEvent::PathEstablished.{connect_id, peer, path}` | `NatEvent.PathEstablished`, `NatEvent.PathEstablished.{id, peer, path}` | covered |  |
| `NatEvent::InboundPathEstablished`, `NatEvent::InboundPathEstablished.{peer, path, conn_id}` | `NatEvent.InboundPathEstablished`, `NatEvent.InboundPathEstablished.{peer, path, conn}` | covered |  |
| `NatEvent::PathUpgraded`, `NatEvent::PathUpgraded.{connect_id, peer, from, to, old_conn_id, new_conn_id}` | `NatEvent.PathUpgraded`, `NatEvent.PathUpgraded.{id, peer, from, to, old_conn, new_conn}` | covered |  |
| `NatEvent::HolePunchFailed`, `NatEvent::HolePunchFailed.{connect_id, attempt, reason}` | `NatEvent.HolePunchFailed`, `NatEvent.HolePunchFailed.{id, round, reason}` | covered |  |
| `NatEvent::FellBackToRelay`, `NatEvent::FellBackToRelay.{connect_id, peer, reason}` | `NatEvent.FellBackToRelay`, `NatEvent.FellBackToRelay.{id, peer, stop}` | covered | Neither endpoint delivers it for now: `Event.ConnectSettled` says so instead |
| `NatEvent::ConnectFailed`, `NatEvent::ConnectFailed.{connect_id, peer, error}` | `NatEvent.ConnectFailed`, `NatEvent.ConnectFailed.{id, peer, error}` | covered | Neither endpoint delivers it for now: `Event.ConnectSettled` says so instead |
| `NatEvent::InboundDirectUpgrade`, `NatEvent::InboundDirectUpgrade.{peer, old_conn_id, new_conn_id}` | `NatEvent.InboundDirectUpgrade`, `NatEvent.InboundDirectUpgrade.{peer, old_conn, new_conn}` | covered | The relayed connection may have been reported closed already |
| `NatEvent::InboundHolePunchSendFailed`, `NatEvent::InboundHolePunchSendFailed.{peer, attempt, target, reason}` | `NatEvent.InboundHolePunchSendFailed`, `NatEvent.InboundHolePunchSendFailed.{peer, round, target, reason}` | covered |  |
| `NatError`, `NatError::{NoPathAvailable, Timeout, DialFailed, Protocol, RelayRefused, ResourceExhausted}` | `NatError`, `NatError.{NoPathAvailable, Timeout, DialFailed, Protocol, RelayRefused, ResourceExhausted, Unknown}` | covered |  |
| `NatError::Timeout.{stage, relay, elapsed_ms, budget_ms}`, `NatError::{DialFailed.0, Protocol.0, RelayRefused.0, ResourceExhausted.resource}` | `NatError.Timeout.{stage, relay, elapsed_ms, budget_ms}`, `NatError.{DialFailed.reason, Protocol.reason, RelayRefused.reason, ResourceExhausted.reason}` | covered |  |
| `RelayStage`, `RelayStage::{RelayDial, HopNegotiation, HopStatus, CircuitHandshake}` | `RelayStage`, `RelayStage.{Dial, Negotiation, Answer, Handshake, Unknown}` | covered |  |
| `UpgradeStop`, `UpgradeStop::{StartTimeout, Unsupported, ExchangeTimeout, UpgradeTimeout, PunchFailed, Aborted}` | `UpgradeStop`, `UpgradeStop.{StartTimeout, Unsupported, ExchangeTimeout, UpgradeTimeout, PunchFailed, Aborted, Other}` | covered | Only in `NatEvent.FellBackToRelay` |
| `UpgradeStop::{StartTimeout.budget_ms, ExchangeTimeout.round, ExchangeTimeout.budget_ms, UpgradeTimeout.budget_ms, PunchFailed.rounds, Aborted.reason}` | `UpgradeStop.{StartTimeout.budget_ms, ExchangeTimeout.round, ExchangeTimeout.budget_ms, UpgradeTimeout.budget_ms, PunchFailed.rounds, Aborted.reason}` | covered |  |

## Relay server

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::relay_server` | `Config.with_relay_server` | equivalent | `relay_server_config` with the defaults |
| `EndpointBuilder::relay_server_config` | `Config.with_relay_server` | covered |  |
| `RelayServerConfig`, `RelayServerConfig.{max_reservations, max_reservations_per_ip, reservation_duration_secs, max_circuits, max_circuits_per_peer, max_circuits_per_ip, max_circuit_duration_secs, max_circuit_bytes, max_pending_hop_requests_per_connection, max_pending_stop_requests_per_connection, control_stream_timeout_ms, reservation_rate_limit_per_peer, reservation_rate_limit_per_ip, circuit_rate_limit_per_peer, circuit_rate_limit_per_ip, max_rate_limit_entries}` | `RelayServerConfig`, `RelayServerConfig.{max_reservations, max_reservations_per_ip, reservation_duration_secs, max_circuits, max_circuits_per_peer, max_circuits_per_ip, max_circuit_duration_secs, max_circuit_bytes, max_pending_hop_requests_per_connection, max_pending_stop_requests_per_connection, control_stream_timeout_ms, reservation_rate_limit_per_peer, reservation_rate_limit_per_ip, circuit_rate_limit_per_peer, circuit_rate_limit_per_ip, max_rate_limit_entries}` | covered |  |
| `RelayServerConfig.mesh` | `RelayMeshConfig`, `RelayMeshConfig.max_directory_entries_per_member` | equivalent | Rust, too, signs the rest itself |
| `RateLimit`, `RateLimit.{capacity, refill_interval_ms}` | `RateLimit`, `RateLimit.{capacity, refill_interval_ms}` | covered |  |
| `EndpointBuilder<Std>::relay_server_announce_addrs` | `Config.with_relay_server_announce` | covered | One address a call |
| `Endpoint<Std>::set_relay_server_announce_addrs` | `Endpoint.set_relay_server_announce` | covered |  |
| `Endpoint::set_relay_server_accepting` | `Endpoint.set_relay_server_accepting` | covered |  |
| `RelayServerConfigError`, `RelayServerConfigErrorKind`, `RelayServerAnnounceError`, `RelayServerAnnounceError::{Address, Config}`, `RelayServerConfigError.{field, reason}`, `RelayServerConfigErrorKind::{ExceedsWireU32, MustBeNonZero, NotOwnIdentity}`, `RelayServerAnnounceError::{Address.0, Config.0}` | `ConfigError` | partial | Which one is only in words |
| `RelayServerControlError`, `RelayServerControlError::{NotConfigured, InvalidAddress}`, `RelayServerControlError::InvalidAddress.0` | `Reason.{Refused, InvalidArgument}` | covered | In that order. The address error has its own row |
| `EndpointEvent::RelayServer`, `RelayServerEvent`, `EndpointEvent::RelayServer.0` | `EndpointEvent.RelayServer`, `RelayServerEvent` | covered |  |
| `RelayServerEvent::ReservationAccepted`, `RelayServerEvent::ReservationAccepted.{peer_id, renewed, expires_unix_secs}` | `RelayServerEvent.ReservationAccepted`, `RelayServerEvent.ReservationAccepted.{peer, renewed, expires_unix_secs}` | covered |  |
| `RelayServerEvent::ReservationDenied`, `RelayServerEvent::ReservationDenied.{peer_id, status, reason}` | `RelayServerEvent.ReservationDenied`, `RelayServerEvent.ReservationDenied.{peer, status, reason}` | covered |  |
| `RelayServerEvent::ReservationClosed`, `RelayServerEvent::ReservationClosed.{peer_id, reason}` | `RelayServerEvent.ReservationClosed`, `RelayServerEvent.ReservationClosed.{peer, reason}` | covered |  |
| `RelayServerEvent::CircuitDenied`, `RelayServerEvent::CircuitDenied.{source_peer_id, destination_peer_id, status}` | `RelayServerEvent.CircuitDenied`, `RelayServerEvent.CircuitDenied.{source, destination, status}` | covered |  |
| `RelayServerEvent::CircuitOpened`, `RelayServerEvent::CircuitOpened.{source_peer_id, destination_peer_id, via}` | `RelayServerEvent.CircuitOpened`, `RelayServerEvent.CircuitOpened.{source, destination, via}` | covered |  |
| `RelayServerEvent::CircuitClosed`, `RelayServerEvent::CircuitClosed.{source_peer_id, destination_peer_id, bytes, reason, via}` | `RelayServerEvent.CircuitClosed`, `RelayServerEvent.CircuitClosed.{source, destination, source_to_destination, destination_to_source, reason, via}` | covered |  |
| `CircuitByteCounts`, `CircuitByteCounts.{source_to_destination, destination_to_source}` | `RelayServerEvent.CircuitClosed.{source_to_destination, destination_to_source}` | covered |  |
| `RelayServerEvent::AddrsRejected`, `RelayServerEvent::AddrsRejected.{source, error}` | `RelayServerEvent.AddrsRejected`, `RelayServerEvent.AddrsRejected.{source, index, address, reason}` | covered |  |
| `RelayServerAddressError`, `RelayServerAddressError.{index, address, reason}` | `RelayServerEvent.AddrsRejected.{index, address, reason}`, `Endpoint.last_error`, `ConfigError` | partial | Typed in the event, only in words from a call or a failed open |
| `RelayServerAddressErrorKind`, `RelayServerAddressErrorKind::{Wildcard, Circuit, ConflictingPeerId, UnsupportedShape, MissingCerthash, UnexpectedCerthash}` | `RelayServerAddressErrorKind`, `RelayServerAddressErrorKind.{Wildcard, Circuit, ConflictingPeerId, UnsupportedShape, MissingCerthash, UnexpectedCerthash}` | covered |  |
| `RelayServerAddressErrorKind::ConflictingPeerId.{expected, found}` | `RelayServerAddressErrorKind.ConflictingPeerId.{expected, found}` | covered |  |
| `RelayServerEvent::AddrsRestored`, `RelayServerEvent::AddrsRestored.source` | `RelayServerEvent.AddrsRestored`, `RelayServerEvent.AddrsRestored.source` | covered |  |
| `RelayServerAddrSource`, `RelayServerAddrSource::{Listener, Confirmed}` | `RelayServerAddrSource`, `RelayServerAddrSource.{Listener, Confirmed}` | covered |  |
| `RelayServerEvent::MeshMemberSynced`, `RelayServerEvent::MeshMemberSynced.{member, entries}` | `RelayServerEvent.MeshMemberSynced`, `RelayServerEvent.MeshMemberSynced.{member, entries}` | covered |  |
| `RelayServerEvent::MeshMemberUp`, `RelayServerEvent::MeshMemberUp.member` | `RelayServerEvent.MeshMemberUp`, `RelayServerEvent.MeshMemberUp.member` | covered |  |
| `RelayServerEvent::MeshMemberDown`, `RelayServerEvent::MeshMemberDown.member` | `RelayServerEvent.MeshMemberDown`, `RelayServerEvent.MeshMemberDown.member` | covered |  |
| `RelayServerEvent::MeshPeerRejected`, `RelayServerEvent::MeshPeerRejected.{peer_id, reason}` | `RelayServerEvent.MeshPeerRejected`, `RelayServerEvent.MeshPeerRejected.{peer, reason}` | covered |  |
| `RelayServerEvent::Error`, `RelayServerRuntimeError`, `RelayServerRuntimeError.{kind, peer_id, detail}`, `RelayServerEvent::Error.0` | `RelayServerEvent.Failed`, `RelayServerEvent.Failed.{kind, peer, detail}` | covered |  |
| `RelayServerRuntimeErrorKind`, `RelayServerRuntimeErrorKind::{OpenStream, SendStream, CloseStream, ResetStream, InternalInvariant, Mesh}` | `RelayServerErrorKind`, `RelayServerErrorKind.{OpenStream, SendStream, CloseStream, ResetStream, InternalInvariant, Mesh}` | covered |  |
| `Status`, `Status::{Unused, Ok, ReservationRefused, ResourceLimitExceeded, PermissionDenied, ConnectionFailed, NoReservation, MalformedMessage, UnexpectedMessage, Unknown}`, `Status::Unknown.0` | `RelayStatus`, `RelayStatus.{Unused, Ok, ReservationRefused, ResourceLimitExceeded, PermissionDenied, ConnectionFailed, NoReservation, MalformedMessage, UnexpectedMessage, Unknown, Unknown.code}` | covered |  |
| `ReservationDenialReason`, `ReservationDenialReason::{Paused, OverCircuit, RateLimited, ReservationLimit, ResponseNotEncodable}` | `ReservationDenialReason`, `ReservationDenialReason.{Paused, OverCircuit, RateLimited, ReservationLimit, ResponseNotEncodable}` | covered |  |
| `ReservationCloseReason`, `ReservationCloseReason::{Expired, ConnectionClosed, InternalFailure}` | `ReservationCloseReason`, `ReservationCloseReason.{Expired, ConnectionClosed, InternalFailure}` | covered |  |
| `CircuitDirection`, `CircuitDirection::{SourceToDestination, DestinationToSource}` | `CircuitDirection`, `CircuitDirection.{SourceToDestination, DestinationToSource}` | covered |  |
| `CircuitLeg`, `CircuitLeg::{Source, Destination}` | `CircuitLeg`, `CircuitLeg.{Source, Destination}` | covered |  |
| `CircuitCloseReason`, `CircuitCloseReason::{Eof, ByteLimit, DurationLimit, StreamReset, ForwardFailed, ConnectionClosed, InternalFailure}` | `CircuitCloseReason`, `CircuitCloseReason.{Eof, ByteLimit, DurationLimit, StreamReset, ForwardFailed, ConnectionClosed, InternalFailure}` | covered |  |
| `CircuitCloseReason::{ByteLimit.direction, StreamReset.leg, ForwardFailed.direction, ConnectionClosed.leg}` | `CircuitCloseReason.{ByteLimit.direction, StreamReset.leg, ForwardFailed.direction, ConnectionClosed.leg}` | covered |  |
| `EndpointBuilder<Std>::relay_mesh` | `Config.with_relay_mesh` | covered |  |
| `RelayMeshConfig`, `RelayMeshConfig.{identity, listen, members}` | `RelayMeshConfig`, `RelayMeshConfig.{seed, listen, members}` | covered | A 32-byte seed is an Ed25519 identity, a 64-byte one a hybrid |
| `MeshConfig`, `MeshConfig.max_directory_entries_per_member` | `RelayMeshConfig.max_directory_entries_per_member` | covered |  |
| `MeshConfig.{public_key, proof}` | `Config.with_relay_mesh` | equivalent | The endpoint fills them in, as in Rust |
| `DEFAULT_RELAY_MESH_PORT` | `DEFAULT_RELAY_MESH_PORT` | covered |  |
| `Endpoint<Std>::relay_mesh_addresses` | `Endpoint.relay_mesh_addresses` | covered |  |
| `MeshRejectionReason`, `MeshRejectionReason::{InvalidProof, MalformedProof, MalformedAccept, DuplicateProof, TimedOut}` | `MeshRejectionReason`, `MeshRejectionReason.{InvalidProof, MalformedProof, MalformedAccept, DuplicateProof, TimedOut}` | covered |  |

## Gossipsub

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder::gossipsub` | `Config.with_gossipsub` | covered |  |
| `EndpointBuilder::gossipsub_config` | `Config.with_gossipsub_config` | covered |  |
| `GossipsubConfig`, `GossipsubConfig.{d, d_low, d_high, d_lazy, heartbeat_interval_ms, mcache_len, mcache_gossip, max_mcache_messages, fanout_ttl_ms, prune_backoff_ms, unsubscribe_backoff_ms, max_backoff_ms, max_ihave_length, max_ihave_messages_per_heartbeat, max_iwant_ids_per_heartbeat, max_iwant_serves_per_heartbeat, seen_ttl_ms, max_seen_messages, max_pending_per_peer, max_topics_per_peer, max_inbound_streams_per_peer, send_timeout_ms, allow_unsigned, require_pq_auth}` | `GossipsubConfig`, `GossipsubConfig.new` | covered | A field left at `.None` has Rust's default |
| `GossipsubConfigError`, `GossipsubConfigError.{field, reason}` | `ConfigError` | partial | The field and reason are only in words |
| `GOSSIPSUB_PROTOCOL_IDS` | `GOSSIPSUB_PROTOCOL_IDS` | covered |  |
| `Endpoint::subscribe` | `Endpoint.subscribe` | covered |  |
| `Endpoint::unsubscribe` | `Endpoint.unsubscribe` | covered |  |
| `Endpoint::publish` | `Endpoint.publish` | covered |  |
| `GossipsubError`, `GossipsubError::{NotEnabled, DiscoveryTopicReserved, Publish, Topic}`, `PublishError`, `PublishError::{Topic, TooLarge, Backpressure, Signing}`, `TopicError`, `TopicError::{Empty, TooLong}`, `GossipsubError::{Publish.0, Topic.0}`, `PublishError::{Signing.0, Topic.0}` | `GossipsubError`, `GossipsubError.{NotEnabled, DiscoveryTopicReserved, EmptyTopic, TopicTooLong, TooLarge, Backpressure, Signing}` | covered | One flat enum |
| `GossipsubError::Driver`, `GossipsubError::Driver.0` | `Error.Native` | covered |  |
| `EndpointEvent::Gossipsub`, `GossipsubEvent`, `EndpointEvent::Gossipsub.0` | `EndpointEvent.Pubsub`, `PubsubEvent` | covered |  |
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
| `DiscoveryConfigError`, `MdnsConfigError`, `DiscoveryConfigError::{EmptyTopic, InvalidMaxAnnouncedAddrs, LocalPublicKeyTooLarge, TopicTooLong, ZeroBeaconInterval, ZeroBeaconPeerTtl, ZeroMaxAddrs, ZeroMaxKnownPeers, ZeroMaxObservedTtl, ZeroMdnsDialLimit, ZeroMdnsDialWindow, ZeroPendingViolations}`, `MdnsConfigError::{InvalidMaxPacketBytes, Ipv6InterfaceWithoutIpv6, NoInterfaces, UnusableInterfaceAddress, ZeroInterfaceRefresh, ZeroMaxAnnouncedAddrs, ZeroQueryInterval, ZeroTtl}`, `MdnsConfigError::{Ipv6InterfaceWithoutIpv6.address, UnusableInterfaceAddress.address}` | `ConfigError` | partial | Which one is only in words |
| `Endpoint::known_peers` | `Endpoint.known_peers` | covered |  |
| `KnownPeer`, `KnownPeer.{peer, addrs, beacon_addrs, mdns_addrs, beacon_last_seen_ms, mdns_last_seen_ms, connected}` | `KnownPeer`, `KnownPeer.{peer, addrs, beacon_addrs, mdns_addrs, beacon_last_seen_ms, mdns_last_seen_ms, connected}` | covered |  |
| `Endpoint::discovery_now_ms` | `Endpoint.discovery_now_ms` | covered |  |
| `EndpointEvent::Discovery`, `DiscoveryEvent`, `EndpointEvent::Discovery.0` | `EndpointEvent.Discovery`, `DiscoveryEvent` | covered |  |
| `DiscoveryEvent::PeerDiscovered`, `DiscoveryEvent::PeerDiscovered.{peer, addrs, source}` | `DiscoveryEvent.PeerDiscovered`, `DiscoveryEvent.PeerDiscovered.{peer, addrs, source}` | covered |  |
| `DiscoveryEvent::PeerUpdated`, `DiscoveryEvent::PeerUpdated.{peer, addrs, source}` | `DiscoveryEvent.PeerUpdated`, `DiscoveryEvent.PeerUpdated.{peer, addrs, source}` | covered |  |
| `DiscoveryEvent::PeerExpired`, `DiscoveryEvent::PeerExpired.peer` | `DiscoveryEvent.PeerExpired`, `DiscoveryEvent.PeerExpired.peer` | covered |  |
| `DiscoveryEvent::DialFailed`, `DiscoveryEvent::DialFailed.{peer, reason}` | `DiscoveryEvent.DialFailed`, `DiscoveryEvent.DialFailed.{peer, reason}` | covered |  |
| `DiscoveryEvent::ProtocolViolation`, `DiscoveryEvent::ProtocolViolation.{peer, source, reason, suppressed}` | `DiscoveryEvent.ProtocolViolation`, `DiscoveryEvent.ProtocolViolation.{peer, source, reason, suppressed}` | covered |  |
| `DiscoverySource`, `DiscoverySource::{SignedBeacon, Mdns}` | `DiscoverySource`, `DiscoverySource.{SignedBeacon, Mdns}` | covered |  |
| `EndpointBuilder<Std>::mdns` | `Config.with_mdns` | equivalent | `mdns_config` with the defaults |
| `EndpointBuilder<Std>::mdns_config` | `Config.with_mdns_config` | covered |  |
| `MdnsConfig`, `MdnsConfig.{enable_ipv6, ttl_ms, query_interval_ms, max_packet_bytes, max_announced_addrs, interface_refresh_ms, interfaces}` | `MdnsConfig`, `MdnsConfig.{new, enable_ipv6, ttl_ms, query_interval_ms, max_packet_bytes, max_announced_addrs, interface_refresh_ms, interfaces}` | covered |  |
| `Endpoint::shutdown_mdns` | `Endpoint.shutdown_mdns` | covered | The typed error comes with `DiscoveryEvent.MdnsFailed` |
| `EndpointEvent::MdnsFailed`, `EndpointEvent::MdnsFailed.error` | `DiscoveryEvent.MdnsFailed`, `DiscoveryEvent.MdnsFailed.{error, message}` | covered |  |
| `EndpointEvent::MdnsRecovered` | `DiscoveryEvent.MdnsRecovered` | covered |  |
| `MDNS_FAILURE_RETRY` | `MDNS_FAILURE_RETRY_MS` | covered |  |
| `MdnsError::{Unsupported, InterfaceIdsExhausted}` | `MdnsError.{Unsupported, InterfaceIdsExhausted}` | covered |  |
| `MdnsError::{NoInterfaceAddress, UnknownInterface, Congested, Oversized}` | `MdnsError.{NoInterfaceAddress, UnknownInterface, Congested, Oversized}` | covered |  |
| `MdnsError::{NoInterfaceAddress.interface, UnknownInterface.interface, Congested.interface, Oversized.interface, Io.interface}` | `MdnsError.{NoInterfaceAddress.interface, UnknownInterface.interface, Congested.interface, Oversized.interface, Io.interface}` | covered | The number of the `InterfaceId` |
| `MdnsError::Oversized.{len, capacity}` | `MdnsError.Oversized.{len, capacity}` | covered |  |
| `MdnsError::SelectedAddressUnavailable`, `MdnsError::SelectedAddressUnavailable.address` | `MdnsError.{SelectedAddressUnavailable, SelectedAddressUnavailable.address}` | covered |  |
| `MdnsError::Io.{operation, detail}` | `MdnsError.Io.{operation, detail}` | covered |  |
| `MdnsError`, `MdnsError::Io`, `MdnsError::Io.kind` | `MdnsError`, `MdnsError.{Io, Io.kind}` | partial | `kind` is only in words |
| `MdnsIoOperation`, `MdnsIoOperation::{EnumerateInterfaces, OpenSocket, ConfigureSocket, Bind, JoinGroup, Register, Send, Receive, Poll}` | `MdnsIoOperation`, `MdnsIoOperation.{EnumerateInterfaces, OpenSocket, ConfigureSocket, Bind, JoinGroup, Register, Send, Receive, Poll, Other, Other.code}` | covered |  |

## Portable endpoints

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `Portable`, `PortableEndpoint`, `SmoltcpEndpoint` | `PortableEndpoint`, `PortableNative` | equivalent | Always TCP over smoltcp. It stays on its thread because `PortableNative` isn't shareable |
| `PortableEndpointBuilder`, `SmoltcpEndpointBuilder`, `EndpointBuilder<Portable>::{new, smoltcp}`, `EndpointBuilder<Smoltcp>::build` | `PortableEndpoint.open` | equivalent | The system's entropy and a clock that starts at 0 |
| `PortableBuildError`, `PortableBuildError::{Discovery, Driver, Entropy, Gossipsub, InvalidLimit, ListenAddress, Mdns, MdnsConfig, NatConfig, PqPolicy, PqPolicyUnenforceable, RelayServer, RelayServerAnnounce, Swarm, Topic}`, `PortableBuildError::{ListenAddress.address, ListenAddress.error, Discovery.0, Driver.0, Entropy.0, Gossipsub.0, InvalidLimit.0, Mdns.0, MdnsConfig.0, NatConfig.0, PqPolicy.0, RelayServer.0, RelayServerAnnounce.0, Swarm.0, Topic.0}` | `ConfigError` | partial | Which one is only in words |
| `EndpointBuilder<Smoltcp>::listen` | `Config.with_listen` | equivalent | Without one, the endpoint can only dial |
| `EndpointBuilder<Smoltcp>::{mdns, mdns_config}` | `Config.{with_mdns, with_mdns_config}` | equivalent | The same settings as for the std endpoint |
| `EndpointBuilder<Smoltcp>::mdns_carrier_config`, `SmoltcpMdnsConfig` | `Config.with_mdns_buffers`, `MdnsBuffers`, `MdnsBuffers.{default, rx_bytes, tx_bytes, datagrams}` | equivalent | `MdnsConfig.enable_ipv6` is for the carrier too |
| `EndpointBuilder<Smoltcp>::smoltcp_config`, `SmoltcpConfig` | `Config.with_socket_limits`, `SocketLimits`, `SocketLimits.{default, rx_buffer, tx_buffer, backlog, max_sockets, connect_timeout_ms, first_port, last_port}` | equivalent | `first_port` and `last_port` are `ephemeral_ports` |
| `SmoltcpStack` | `Config.{with_address, with_link}`, `PortableEndpoint.{put_packet, take_packet}`, `DEFAULT_MTU` | equivalent | The device is two packet queues. Addresses can't change later |
| `Endpoint<Portable>::{at, clock_mut}`, `ManualClock`, `Now` | `PortableEndpoint.set_clock`, `Now`, `Now.{from_millis, monotonic_ms, unix_seconds}` | equivalent | It starts at 0 and can't go back |
| `Endpoint<Portable>::next_deadline`, `Deadline` | `PortableEndpoint.timeout_ms` | equivalent | Milliseconds from the time last set |
| `Endpoint<Portable>::listen_on` | `PortableEndpoint.listen_on` | equivalent | Returns the address with its peer id |
| `Endpoint<Portable>::flush` | `PortableEndpoint.{has_pending, poll}` | equivalent | Poll until nothing is pending |
| `EndpointBuilder<Smoltcp>::tcp_config` | `Config.with_tcp_config` | equivalent | Unset fields keep the defaults of `TcpConfig::default` |
| `EndpointBuilder<Smoltcp>::circuit_limits` | `Config.with_circuit_limit` | equivalent | One limit at a time; the others keep their defaults |
|  | `PortableEndpoint.with` | blood-only | Every other `Endpoint` function, on a portable endpoint |
|  | `PortableEndpoint.{close, connect, consumed, disconnect, finish, last_driver_error, last_error, listen_addrs, open_stream, open_stream_on, peer_id, reset, send}` | blood-only | As on `Endpoint`, which has the rows for them |

## Only for Rust

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
| `EndpointBuilder<Portable>::{mdns, build, build_with_circuits}`, `PortableBuilderState`, `SmoltcpBuilderState`, `SmoltcpMdnsIo`, `SmoltcpTcpProvider`, `SmoltcpTransport`, `smoltcp` |  | n/a | For other transports and devices than the packet queues |
| `Platform`, `StdPlatform`, `StdBuilderState`, `Clock`, `EntropySource`, `SharedEntropy`, `Transport`, `TransportSet`, `TcpProvider`, `TcpTransport`, `CircuitTransport`, `MdnsIo` |  | n/a | Traits and type parameters for building an endpoint from parts |
| `SwarmEvent`, `MdnsEvent` |  | n/a | From the layers below; an application gets `EndpointEvent` |

## Only in Blood

| Rust | Blood | Status | Notes |
| --- | --- | --- | --- |
|  | `Error`, `Error.{Native, MalformedBatch}`, `Reason`, `Reason.{Panicked, BufferTooSmall, Other}` | blood-only | Failures of the C ABI itself |
|  | `MIN_BATCH_CAPACITY`, `Native` | blood-only | The buffer and functions of the C ABI |
|  | `ConfigError`, `Endpoint.last_error` | blood-only | Why the native library refused something, in words |
|  | `Batch.all_events`, `AllEvents`, `AllEvents.next`, `Texts`, `Texts.{len, next}` | blood-only | Reading a batch in place |
|  | `EndpointEvent`, `EndpointEvent.{Core, Control, Transport}`, `ControlEvent`, `TransportEvent`, `NatEvent`, `RelayServerEvent`, `PubsubEvent`, `DiscoveryEvent` | blood-only | Groups of the events above |
|  | `ControlEvent.Unknown`, `TransportEvent.Unknown`, `NatEvent.Unknown`, `RelayServerEvent.Unknown`, `PubsubEvent.Unknown`, `DiscoveryEvent.Unknown`, `DialOutcome.{Disconnected, Other}`, `IdentifyFailure.Other`, `PingFailure.Other`, `FailureKind.Other`, `DriverError.Other`, `SwarmError.Other`, `TransportError.Other`, `MdnsError.{Other, Other.code}` | blood-only | A dial whose connection `Endpoint.disconnect` ended, and what a newer native library may add |
|  | `OpenCause.TooManyEndpoints` | blood-only | The C ABI holds 64 endpoints |
|  | `sooner` | blood-only | One wait over several endpoints |
