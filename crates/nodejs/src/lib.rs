//! Thin napi-rs shell over the binding-agnostic FFI core.

#![warn(missing_docs)]

use std::sync::Arc;

use minip2p_ffi_core::{
    ConfigCapability, CongestionController, ConnectTarget, DiscoveryOptions, EndpointConfig,
    EventDoorbell, FfiError, LimitsOptions, MdnsOptions, P2pEndpoint, P2pEvent, PqAuthPolicy,
    PqKexPolicy, QuicLimitsOptions, TcpLimitsOptions, TimeoutLimit, TimeoutsOptions, WindowLimit,
    YamuxOptions,
};
use napi::bindgen_prelude::{
    BigInt, BufferSlice, Either, JsObjectValue, JsValue, Object, Uint8Array,
};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::{Env, Error, Result, Status, Unknown};
use napi_derive::napi;

type DoorbellFunction = ThreadsafeFunction<(), (), (), Status, false>;

struct NodeDoorbell(Arc<DoorbellFunction>);

impl EventDoorbell for NodeDoorbell {
    fn on_events_ready(&self) {
        self.0.call((), ThreadsafeFunctionCallMode::NonBlocking);
    }
}

/// Signed-discovery configuration accepted from Node.js.
#[napi(object)]
pub struct NodeDiscoveryOptions {
    /// Pubsub topic carrying signed beacons.
    pub topic: String,
    /// Beacon interval in milliseconds.
    pub beacon_interval_ms: BigInt,
    /// Peer expiry interval in milliseconds.
    pub peer_ttl_ms: BigInt,
    /// Whether observations may trigger dials.
    pub auto_dial: bool,
}

/// mDNS configuration accepted from Node.js.
#[napi(object)]
pub struct NodeMdnsOptions {
    /// Whether IPv6 multicast is enabled.
    pub enable_ipv6: bool,
    /// Advertised record lifetime in milliseconds.
    pub ttl_ms: BigInt,
    /// Query interval in milliseconds.
    pub query_interval_ms: BigInt,
    /// Maximum encoded packet size.
    pub max_packet_bytes: u32,
    /// Maximum addresses per response.
    pub max_announced_addrs: u32,
    /// Interface refresh interval in milliseconds.
    pub interface_refresh_ms: BigInt,
    /// Whether observations may trigger dials.
    pub auto_dial: bool,
}

/// Transport limit overrides accepted from Node.js; see `LimitsOptions`.
#[napi(object)]
pub struct NodeLimitsOptions {
    /// QUIC limits.
    pub quic: Option<NodeQuicLimitsOptions>,
    /// TCP limits.
    pub tcp: Option<NodeTcpLimitsOptions>,
    /// Relay circuits' Yamux limits.
    pub circuit: Option<NodeYamuxOptions>,
    /// Most relayed circuits held at once.
    pub max_circuits: Option<BigInt>,
}

/// QUIC limit overrides accepted from Node.js; see `QuicLimitsOptions`.
#[napi(object)]
pub struct NodeQuicLimitsOptions {
    /// Simultaneous connections.
    pub max_connections: Option<BigInt>,
    /// Locally initiated streams per connection.
    pub max_streams_per_connection: Option<BigInt>,
    /// Bytes queued per stream.
    pub max_pending_bytes_per_stream: Option<BigInt>,
    /// Bytes queued per connection.
    pub max_pending_connection_bytes: Option<BigInt>,
    /// Connection queue reserved for control streams.
    pub control_stream_reserve_bytes: Option<BigInt>,
    /// Datagrams retained while the socket would block.
    pub max_pending_datagrams: Option<BigInt>,
    /// Idle timeout in milliseconds.
    pub idle_timeout_ms: Option<BigInt>,
    /// Whether inbound connections need a Retry first.
    pub require_address_validation: Option<bool>,
    /// Per-stream receive window.
    pub stream_receive_window: Option<BigInt>,
    /// Per-connection receive window, or `"unlimited"`.
    pub connection_receive_window: Option<Either<BigInt, String>>,
    /// Per-connection send window.
    pub send_window: Option<BigInt>,
    /// WebTransport handshake timeout in milliseconds.
    pub webtransport_handshake_timeout_ms: Option<BigInt>,
    /// `"cubic"`, `"newReno"` or `"bbr"`.
    pub congestion_controller: Option<String>,
    /// Packet reordering threshold.
    pub packet_threshold: Option<u32>,
    /// Time reordering threshold, as a multiple of the RTT.
    pub time_threshold: Option<f64>,
}

/// TCP limit overrides accepted from Node.js; see `TcpLimitsOptions`.
#[napi(object)]
pub struct NodeTcpLimitsOptions {
    /// Connections held at once.
    pub max_connections: Option<BigInt>,
    /// Authentication timeout in milliseconds, or `"never"`.
    pub handshake_timeout_ms: Option<Either<BigInt, String>>,
    /// Encrypted bytes held per connection.
    pub max_buffered_send: Option<BigInt>,
    /// Send-stall timeout in milliseconds, or `"never"`.
    pub send_stall_timeout_ms: Option<Either<BigInt, String>>,
    /// Each connection's Yamux limits.
    pub yamux: Option<NodeYamuxOptions>,
}

/// Yamux limit overrides accepted from Node.js; see `YamuxOptions`.
#[napi(object)]
pub struct NodeYamuxOptions {
    /// Per-stream receive window.
    pub receive_window: Option<u32>,
    /// Largest data-frame payload sent.
    pub max_frame_len: Option<u32>,
    /// Streams tracked at once.
    pub max_streams: Option<BigInt>,
    /// Per-stream send cap.
    pub max_buffered_send: Option<BigInt>,
    /// Session-wide send cap.
    pub max_total_buffered_send: Option<BigInt>,
    /// Session-wide send cap reserved for control streams.
    pub control_stream_reserve: Option<BigInt>,
    /// Control frames that may wait to be pulled.
    pub max_pending_control: Option<BigInt>,
}

/// Protocol deadline overrides accepted from Node.js; see `TimeoutsOptions`.
#[napi(object)]
pub struct NodeTimeoutsOptions {
    /// How long an outbound stream may negotiate its protocol, in ms.
    pub negotiation_ms: Option<BigInt>,
    /// How long a connection's first Identify may take, in ms.
    pub identify_ms: Option<BigInt>,
    /// How long a ping may take (open, negotiation and echo), in ms.
    pub ping_ms: Option<BigInt>,
}

/// Endpoint configuration accepted from Node.js.
#[napi(object)]
pub struct NodeEndpointConfig {
    /// Identify agent version.
    pub agent_version: Option<String>,
    /// Relay peer addresses.
    pub relays: Vec<String>,
    /// AutoNAT server peer addresses.
    pub autonat_servers: Vec<String>,
    /// Listen multiaddresses, or the QUIC dual-stack defaults when absent.
    pub listen: Option<Vec<String>>,
    /// Whether all outbound paths must remain relayed.
    pub force_relay: bool,
    /// Whether unsigned pubsub messages are accepted.
    pub allow_unsigned: bool,
    /// Application protocol identifiers.
    pub protocols: Vec<String>,
    /// Positive inbound concurrency caps; each entry also registers its protocol.
    pub inbound_stream_limits: Option<std::collections::HashMap<String, u32>>,
    /// Signed discovery configuration.
    pub discovery: Option<NodeDiscoveryOptions>,
    /// mDNS configuration.
    pub mdns: Option<NodeMdnsOptions>,
    /// Transport limit overrides.
    pub limits: Option<NodeLimitsOptions>,
    /// Protocol deadline overrides.
    pub timeouts: Option<NodeTimeoutsOptions>,
    /// Post-quantum key-exchange policy: `"prefer"` (the default),
    /// `"require"` or `"classical"`.
    pub pq_kex_policy: Option<String>,
    /// Post-quantum authentication policy: `"prefer"` (the default) or
    /// `"require"`.
    pub pq_auth_policy: Option<String>,
}

impl TryFrom<NodeEndpointConfig> for EndpointConfig {
    type Error = Error;

    fn try_from(config: NodeEndpointConfig) -> Result<Self> {
        Ok(Self {
            agent_version: config.agent_version,
            relays: config.relays,
            autonat_servers: config.autonat_servers,
            listen: config.listen,
            force_relay: config.force_relay,
            allow_unsigned: config.allow_unsigned,
            protocols: config.protocols,
            inbound_stream_limits: config.inbound_stream_limits.unwrap_or_default(),
            discovery: config.discovery.map(convert_discovery).transpose()?,
            mdns: config.mdns.map(convert_mdns).transpose()?,
            limits: None,
            timeouts: config.timeouts.map(convert_timeouts).transpose()?,
            pq_kex_policy: None,
            pq_auth_policy: None,
        })
    }
}

fn convert_timeouts(options: NodeTimeoutsOptions) -> Result<TimeoutsOptions> {
    let ms = |value: Option<BigInt>, name| value.map(|value| bigint_u64(value, name)).transpose();
    Ok(TimeoutsOptions {
        negotiation_ms: ms(options.negotiation_ms, "timeouts.negotiationMs")?,
        identify_ms: ms(options.identify_ms, "timeouts.identifyMs")?,
        ping_ms: ms(options.ping_ms, "timeouts.pingMs")?,
    })
}

fn convert_discovery(options: NodeDiscoveryOptions) -> Result<DiscoveryOptions> {
    Ok(DiscoveryOptions {
        topic: options.topic,
        beacon_interval_ms: bigint_u64(options.beacon_interval_ms, "beaconIntervalMs")?,
        peer_ttl_ms: bigint_u64(options.peer_ttl_ms, "peerTtlMs")?,
        auto_dial: options.auto_dial,
    })
}

fn convert_mdns(options: NodeMdnsOptions) -> Result<MdnsOptions> {
    Ok(MdnsOptions {
        enable_ipv6: options.enable_ipv6,
        ttl_ms: bigint_u64(options.ttl_ms, "ttlMs")?,
        query_interval_ms: bigint_u64(options.query_interval_ms, "queryIntervalMs")?,
        max_packet_bytes: options.max_packet_bytes,
        max_announced_addrs: options.max_announced_addrs,
        interface_refresh_ms: bigint_u64(options.interface_refresh_ms, "interfaceRefreshMs")?,
        auto_dial: options.auto_dial,
    })
}

fn convert_limits(options: NodeLimitsOptions) -> core::result::Result<LimitsOptions, FfiError> {
    Ok(LimitsOptions {
        quic: options.quic.map(convert_quic_limits).transpose()?,
        tcp: options.tcp.map(convert_tcp_limits).transpose()?,
        circuit: options
            .circuit
            .map(|circuit| convert_yamux(circuit, "limits.circuit"))
            .transpose()?,
        max_circuits: limit_u64(options.max_circuits, "limits.maxCircuits")?,
    })
}

fn convert_quic_limits(
    options: NodeQuicLimitsOptions,
) -> core::result::Result<QuicLimitsOptions, FfiError> {
    Ok(QuicLimitsOptions {
        max_connections: limit_u64(options.max_connections, "limits.quic.maxConnections")?,
        max_streams_per_connection: limit_u64(
            options.max_streams_per_connection,
            "limits.quic.maxStreamsPerConnection",
        )?,
        max_pending_bytes_per_stream: limit_u64(
            options.max_pending_bytes_per_stream,
            "limits.quic.maxPendingBytesPerStream",
        )?,
        max_pending_connection_bytes: limit_u64(
            options.max_pending_connection_bytes,
            "limits.quic.maxPendingConnectionBytes",
        )?,
        control_stream_reserve_bytes: limit_u64(
            options.control_stream_reserve_bytes,
            "limits.quic.controlStreamReserveBytes",
        )?,
        max_pending_datagrams: limit_u64(
            options.max_pending_datagrams,
            "limits.quic.maxPendingDatagrams",
        )?,
        idle_timeout_ms: limit_u64(options.idle_timeout_ms, "limits.quic.idleTimeoutMs")?,
        require_address_validation: options.require_address_validation,
        stream_receive_window: limit_u64(
            options.stream_receive_window,
            "limits.quic.streamReceiveWindow",
        )?,
        connection_receive_window: options
            .connection_receive_window
            .map(|window| convert_window(window, "limits.quic.connectionReceiveWindow"))
            .transpose()?,
        send_window: limit_u64(options.send_window, "limits.quic.sendWindow")?,
        webtransport_handshake_timeout_ms: limit_u64(
            options.webtransport_handshake_timeout_ms,
            "limits.quic.webtransportHandshakeTimeoutMs",
        )?,
        congestion_controller: options
            .congestion_controller
            .map(|name| convert_congestion_controller(&name))
            .transpose()?,
        packet_threshold: options.packet_threshold,
        time_threshold: options.time_threshold.map(|threshold| threshold as f32),
    })
}

/// A post-quantum key-exchange policy from its JavaScript name.
fn convert_pq_kex_policy(name: &str) -> core::result::Result<PqKexPolicy, FfiError> {
    match name {
        "prefer" => Ok(PqKexPolicy::Prefer),
        "require" => Ok(PqKexPolicy::Require),
        "classical" => Ok(PqKexPolicy::Classical),
        _ => Err(invalid_option(
            r#"pqKexPolicy must be "prefer", "require" or "classical""#,
        )),
    }
}

/// A post-quantum authentication policy from its JavaScript name.
fn convert_pq_auth_policy(name: &str) -> core::result::Result<PqAuthPolicy, FfiError> {
    match name {
        "prefer" => Ok(PqAuthPolicy::Prefer),
        "require" => Ok(PqAuthPolicy::Require),
        _ => Err(invalid_option(
            r#"pqAuthPolicy must be "prefer" or "require""#,
        )),
    }
}

fn invalid_option(detail: &str) -> FfiError {
    FfiError::InvalidConfig {
        capability: ConfigCapability::Options,
        detail: detail.to_owned(),
    }
}

/// A congestion controller from its JavaScript name.
fn convert_congestion_controller(
    name: &str,
) -> core::result::Result<CongestionController, FfiError> {
    match name {
        "cubic" => Ok(CongestionController::Cubic),
        "newReno" => Ok(CongestionController::NewReno),
        "bbr" => Ok(CongestionController::Bbr),
        _ => Err(invalid_limit(
            r#"limits.quic.congestionController must be "cubic", "newReno" or "bbr""#.to_owned(),
        )),
    }
}

fn convert_tcp_limits(
    options: NodeTcpLimitsOptions,
) -> core::result::Result<TcpLimitsOptions, FfiError> {
    Ok(TcpLimitsOptions {
        max_connections: limit_u64(options.max_connections, "limits.tcp.maxConnections")?,
        handshake_timeout_ms: options
            .handshake_timeout_ms
            .map(|timeout| convert_timeout(timeout, "limits.tcp.handshakeTimeoutMs"))
            .transpose()?,
        max_buffered_send: limit_u64(options.max_buffered_send, "limits.tcp.maxBufferedSend")?,
        send_stall_timeout_ms: options
            .send_stall_timeout_ms
            .map(|timeout| convert_timeout(timeout, "limits.tcp.sendStallTimeoutMs"))
            .transpose()?,
        yamux: options
            .yamux
            .map(|yamux| convert_yamux(yamux, "limits.tcp.yamux"))
            .transpose()?,
    })
}

/// Converts Yamux options; `path` prefixes the field an error names.
fn convert_yamux(
    options: NodeYamuxOptions,
    path: &str,
) -> core::result::Result<YamuxOptions, FfiError> {
    let name = |field: &str| format!("{path}.{field}");
    Ok(YamuxOptions {
        receive_window: options.receive_window,
        max_frame_len: options.max_frame_len,
        max_streams: limit_u64(options.max_streams, &name("maxStreams"))?,
        max_buffered_send: limit_u64(options.max_buffered_send, &name("maxBufferedSend"))?,
        max_total_buffered_send: limit_u64(
            options.max_total_buffered_send,
            &name("maxTotalBufferedSend"),
        )?,
        control_stream_reserve: limit_u64(
            options.control_stream_reserve,
            &name("controlStreamReserve"),
        )?,
        max_pending_control: limit_u64(options.max_pending_control, &name("maxPendingControl"))?,
    })
}

/// A window in bytes, or the literal `"unlimited"`.
fn convert_window(
    window: Either<BigInt, String>,
    name: &str,
) -> core::result::Result<WindowLimit, FfiError> {
    Ok(match u64_or_literal(window, "unlimited", name)? {
        Some(bytes) => WindowLimit::Bounded { bytes },
        None => WindowLimit::Unlimited,
    })
}

/// A timeout in milliseconds, or the literal `"never"`.
fn convert_timeout(
    timeout: Either<BigInt, String>,
    name: &str,
) -> core::result::Result<TimeoutLimit, FfiError> {
    Ok(match u64_or_literal(timeout, "never", name)? {
        Some(ms) => TimeoutLimit::AfterMs { ms },
        None => TimeoutLimit::Never,
    })
}

/// A `u64`, or `None` for `literal`; any other string is an error.
fn u64_or_literal(
    value: Either<BigInt, String>,
    literal: &str,
    name: &str,
) -> core::result::Result<Option<u64>, FfiError> {
    match value {
        Either::A(value) => limit_bigint(value, name).map(Some),
        Either::B(word) if word == literal => Ok(None),
        Either::B(_) => Err(invalid_limit(format!(
            "{name} must be an unsigned 64-bit integer or \"{literal}\""
        ))),
    }
}

/// A limit's `u64`, or a Transport `InvalidConfig` naming it.
fn limit_bigint(value: BigInt, name: &str) -> core::result::Result<u64, FfiError> {
    bigint_u64(value, name).map_err(|error| invalid_limit(error.reason))
}

fn limit_u64(value: Option<BigInt>, name: &str) -> core::result::Result<Option<u64>, FfiError> {
    value.map(|value| limit_bigint(value, name)).transpose()
}

/// A limit the shell cannot convert: a Transport configuration mistake.
fn invalid_limit(detail: String) -> FfiError {
    FfiError::InvalidConfig {
        capability: ConfigCapability::Transport,
        detail,
    }
}

/// A native minip2p endpoint owned by Node.js.
#[napi]
pub struct NodeEndpoint(Arc<P2pEndpoint>);

#[napi]
impl NodeEndpoint {
    /// Binds a native endpoint without starting its driver.
    #[napi(constructor)]
    pub fn new(env: Env, secret_key: Uint8Array, mut config: NodeEndpointConfig) -> Result<Self> {
        if config.agent_version.is_none() {
            config.agent_version = Some(format!("minip2p-node/{}", env!("CARGO_PKG_VERSION")));
        }
        let limits = config.limits.take().map(convert_limits).transpose();
        let pq_kex = config.pq_kex_policy.take();
        let pq_auth = config.pq_auth_policy.take();
        let mut core = EndpointConfig::try_from(config)?;
        core.limits = limits.map_err(|error| native_error(&env, error))?;
        core.pq_kex_policy = pq_kex
            .as_deref()
            .map(convert_pq_kex_policy)
            .transpose()
            .map_err(|error| native_error(&env, error))?;
        core.pq_auth_policy = pq_auth
            .as_deref()
            .map(convert_pq_auth_policy)
            .transpose()
            .map_err(|error| native_error(&env, error))?;
        P2pEndpoint::new(secret_key.to_vec(), core)
            .map(Self)
            .map_err(|error| native_error(&env, error))
    }

    /// Starts the detached driver with a strong event-loop doorbell.
    #[napi(ts_args_type = "doorbell: () => void")]
    pub fn start(&self, env: Env, doorbell: Arc<DoorbellFunction>) -> Result<()> {
        self.0
            .start(Arc::new(NodeDoorbell(doorbell)))
            .map_err(|error| native_error(&env, error))
    }

    /// Requests shutdown without waiting for the driver thread, which drains
    /// for up to `timeoutMs` and then delivers `EndpointClosed` as its last
    /// event.
    #[napi]
    pub fn close(&self, timeout_ms: u32) {
        self.0.stop(timeout_ms.into());
    }

    /// Returns the local peer ID.
    #[napi]
    pub fn peer_id(&self) -> String {
        self.0.peer_id()
    }

    /// Returns bound peer addresses.
    #[napi]
    pub fn listen_addrs(&self) -> Vec<String> {
        self.0.listen_addrs()
    }

    /// Returns whether the driver accepts commands.
    #[napi]
    pub fn is_running(&self) -> bool {
        self.0.is_running()
    }

    /// Pulls a bounded batch of native events.
    #[napi(ts_return_type = "Array<NativeEvent>")]
    pub fn drain_events(&self, env: Env, limit: u32) -> Result<Vec<Unknown<'static>>> {
        self.0
            .drain_events(limit)
            .into_iter()
            .map(|event| event_value(&env, event))
            .collect()
    }

    /// Returns connected peer IDs.
    #[napi]
    pub fn connected_peers(&self, env: Env) -> Result<Vec<String>> {
        self.0
            .connected_peers()
            .map_err(|error| native_error(&env, error))
    }

    /// Returns whether Identify completed for a peer.
    #[napi]
    pub fn is_peer_ready(&self, env: Env, peer_id: String) -> Result<bool> {
        self.0
            .is_peer_ready(peer_id)
            .map_err(|error| native_error(&env, error))
    }

    /// Returns the latest Identify snapshot.
    #[napi(ts_return_type = "NativeIdentifyInfo | null")]
    pub fn peer_info(&self, env: Env, peer_id: String) -> Result<Unknown<'static>> {
        js_value(&env, self.0.peer_info(peer_id))
    }

    /// Tells the endpoint its host is back from a pause, so a relay reservation recovers at once.
    #[napi]
    pub fn resume(&self) {
        self.0.resume();
    }

    /// Subscribes to a pubsub topic.
    #[napi]
    pub fn subscribe(&self, env: Env, topic: String) -> Result<bool> {
        self.0
            .subscribe(topic)
            .map_err(|error| native_error(&env, error))
    }

    /// Unsubscribes from a pubsub topic.
    #[napi]
    pub fn unsubscribe(&self, env: Env, topic: String) -> Result<bool> {
        self.0
            .unsubscribe(topic)
            .map_err(|error| native_error(&env, error))
    }

    /// Publishes one pubsub payload.
    #[napi]
    pub fn publish(&self, env: Env, topic: String, data: Uint8Array) -> Result<()> {
        self.0
            .publish(topic, data.to_vec())
            .map_err(|error| native_error(&env, error))
    }

    /// Starts one ping operation.
    #[napi]
    pub fn ping(&self, env: Env, peer_id: String) -> Result<()> {
        self.0
            .ping(peer_id)
            .map_err(|error| native_error(&env, error))
    }

    /// Registers an application protocol.
    #[napi]
    pub fn add_protocol(&self, env: Env, protocol_id: String) -> Result<()> {
        self.0
            .add_protocol(protocol_id)
            .map_err(|error| native_error(&env, error))
    }

    /// Starts opening an application stream.
    #[napi(ts_return_type = "NativeOpenStream")]
    pub fn open_stream(
        &self,
        env: Env,
        peer_id: String,
        protocol_id: String,
    ) -> Result<Unknown<'static>> {
        js_value(&env, self.0.open_stream(peer_id, protocol_id))
    }

    /// Sends bytes on an application stream, named by its connection and
    /// stream ids. Returns `true` once every byte is accepted, or `false`
    /// when the rest is held: `StreamWriteAccepted` follows once it is
    /// accepted, unless the write side ends first (`StreamWriteStopped`,
    /// `StreamClosed`, a reset, or the connection closing or being replaced),
    /// which drops the tail.
    #[napi]
    pub fn send_stream(
        &self,
        env: Env,
        conn_id: BigInt,
        stream_id: BigInt,
        data: Uint8Array,
    ) -> Result<bool> {
        self.0
            .send_stream(
                bigint_u64(conn_id, "connId")?,
                bigint_u64(stream_id, "streamId")?,
                data.to_vec(),
            )
            .map_err(|error| native_error(&env, error))
    }

    /// Half-closes the local stream write side.
    #[napi]
    pub fn close_stream_write(&self, env: Env, conn_id: BigInt, stream_id: BigInt) -> Result<()> {
        self.0
            .close_stream_write(
                bigint_u64(conn_id, "connId")?,
                bigint_u64(stream_id, "streamId")?,
            )
            .map_err(|error| native_error(&env, error))
    }

    /// Resets an application stream.
    #[napi]
    pub fn reset_stream(&self, env: Env, conn_id: BigInt, stream_id: BigInt) -> Result<()> {
        self.0
            .reset_stream(
                bigint_u64(conn_id, "connId")?,
                bigint_u64(stream_id, "streamId")?,
            )
            .map_err(|error| native_error(&env, error))
    }

    /// Resets and relinquishes an application stream.
    #[napi]
    pub fn abandon_stream(&self, env: Env, conn_id: BigInt, stream_id: BigInt) -> Result<()> {
        self.0
            .abandon_stream(
                bigint_u64(conn_id, "connId")?,
                bigint_u64(stream_id, "streamId")?,
            )
            .map_err(|error| native_error(&env, error))
    }

    /// Acknowledges `bytes` of a stream's received data as consumed,
    /// letting its sender continue. Every registered protocol needs this,
    /// also after the stream's connection closed: unacknowledged bytes keep
    /// the ended connection's slot until they are acknowledged or abandoned.
    #[napi]
    pub fn stream_consumed(
        &self,
        env: Env,
        conn_id: BigInt,
        stream_id: BigInt,
        bytes: u32,
    ) -> Result<()> {
        self.0
            .stream_consumed(
                bigint_u64(conn_id, "connId")?,
                bigint_u64(stream_id, "streamId")?,
                u64::from(bytes),
            )
            .map_err(|error| native_error(&env, error))
    }

    /// Starts one Connection attempt: a peer ID string, or an array of
    /// complete peer addresses naming one peer. Returns the Connect ID.
    #[napi]
    pub fn connect(&self, env: Env, target: Either<String, Vec<String>>) -> Result<BigInt> {
        let target = match target {
            Either::A(peer_id) => ConnectTarget::Peer { peer_id },
            Either::B(addresses) => ConnectTarget::Addresses { addresses },
        };
        self.0
            .connect(target)
            .map(BigInt::from)
            .map_err(|error| native_error(&env, error))
    }

    /// Cancels a connection attempt.
    #[napi]
    pub fn cancel_connect(&self, env: Env, id: BigInt) -> Result<()> {
        self.0
            .cancel_connect(bigint_u64(id, "connectId")?)
            .map_err(|error| native_error(&env, error))
    }

    /// Disconnects one peer.
    #[napi]
    pub fn disconnect(&self, env: Env, peer_id: String) -> Result<()> {
        self.0
            .disconnect(peer_id)
            .map_err(|error| native_error(&env, error))
    }

    /// Returns the path of a peer's established connection; `null` only
    /// while the peer is not connected.
    #[napi(ts_return_type = "NativePathKind | null")]
    pub fn path(&self, env: Env, peer_id: String) -> Result<Unknown<'static>> {
        js_value(&env, self.0.path(peer_id))
    }

    /// Returns a snapshot of a peer's established connection.
    #[napi(ts_return_type = "NativeConnectionInfo | null")]
    pub fn connection_info(&self, env: Env, peer_id: String) -> Result<Unknown<'static>> {
        js_value(&env, self.0.connection_info(peer_id))
    }

    /// Returns the discovery address book.
    #[napi(ts_return_type = "Array<NativeKnownPeerInfo>")]
    pub fn known_peers(&self, env: Env) -> Result<Unknown<'static>> {
        js_value(&env, self.0.known_peers())
    }

    /// Returns the discovery clock.
    #[napi]
    pub fn discovery_now_ms(&self, env: Env) -> Result<Option<BigInt>> {
        self.0
            .discovery_now_ms()
            .map(|value| value.map(BigInt::from))
            .map_err(|error| native_error(&env, error))
    }

    /// Returns the current reachability verdict.
    #[napi(ts_return_type = "Reachability")]
    pub fn reachability(&self, env: Env) -> Result<Unknown<'static>> {
        js_value(&env, self.0.reachability())
    }

    /// Returns the active relay reservation.
    #[napi(ts_return_type = "NativeRelayReservationInfo | null")]
    pub fn active_reservation(&self, env: Env) -> Result<Unknown<'static>> {
        js_value(&env, self.0.active_reservation())
    }
}

impl Drop for NodeEndpoint {
    fn drop(&mut self) {
        self.0.stop(minip2p_ffi_core::DEFAULT_STOP_TIMEOUT_MS);
    }
}

/// Generates an Ed25519 secret key, encoded as a canonical libp2p
/// `PrivateKey` protobuf (68 bytes).
#[napi]
pub fn generate_secret_key() -> Uint8Array {
    minip2p_ffi_core::generate_secret_key().into()
}

/// Generates a hybrid (ML-DSA-65 + Ed25519) secret key, encoded as a
/// canonical libp2p `PrivateKey` protobuf (70 bytes).
#[napi]
pub fn generate_hybrid_secret_key(env: Env) -> Result<Uint8Array> {
    minip2p_ffi_core::generate_hybrid_secret_key()
        .map(Into::into)
        .map_err(|error| native_error(&env, error))
}

/// Derives a peer ID from a secret key: a canonical libp2p `PrivateKey`
/// protobuf.
#[napi]
pub fn peer_id_from_secret_key(env: Env, secret_key: Uint8Array) -> Result<String> {
    minip2p_ffi_core::peer_id_from_secret_key(secret_key.to_vec())
        .map_err(|error| native_error(&env, error))
}

/// Builds a circuit address through a direct relay address.
#[napi]
pub fn circuit_address(env: Env, relay_address: String, peer_id: String) -> Result<String> {
    minip2p_ffi_core::circuit_address(relay_address, peer_id)
        .map_err(|error| native_error(&env, error))
}

/// Converts an `FfiError` into a JS `Error` that keeps the formatted message
/// and adds a stable `code` (the variant name) plus the variant's `detail`,
/// when it has one, and an `InvalidConfig`'s `capability`. The TypeScript
/// adapter maps `code` to typed SDK errors.
fn native_error(env: &Env, error: FfiError) -> Error {
    let tagged = || -> Result<Error> {
        let mut js_error = env.create_error(Error::from_reason(error.to_string()))?;
        js_error.set_named_property("code", error.code())?;
        if let Some(detail) = error.detail() {
            js_error.set_named_property("detail", detail)?;
        }
        if let Some(capability) = error.capability() {
            js_error.set_named_property("capability", capability.as_str())?;
        }
        Ok(Error::from(js_error.to_unknown()))
    };
    tagged().unwrap_or_else(|_| Error::from_reason(error.to_string()))
}

/// Converts a core result into its JS value through the serde shape that
/// `minip2p-ffi-core` defines behind its `serde` feature; `None` becomes `null`.
fn js_value<T: serde::Serialize>(
    env: &Env,
    value: core::result::Result<T, FfiError>,
) -> Result<Unknown<'static>> {
    value
        .map_err(|error| native_error(env, error))
        .and_then(|value| env.to_js_value(&value))
}

/// Converts a drained event to its serde JS shape (see `js_shape` in
/// `minip2p-ffi-core`). `StreamData` is built by hand so its owned bytes
/// become the `Buffer`'s backing store instead of being copied.
///
/// Calls `shrink_to_fit` before handing the `Vec` to napi so coalesced
/// chunks do not pin spare capacity until GC (shrinking may reallocate and
/// copy when spare capacity is present).
fn event_value(env: &Env, event: P2pEvent) -> Result<Unknown<'static>> {
    let P2pEvent::StreamData {
        peer_id,
        conn_id,
        stream_id,
        mut data,
    } = event
    else {
        return env.to_js_value(&event);
    };
    data.shrink_to_fit();
    let mut inner = Object::new(env)?;
    inner.set_named_property("peerId", peer_id.as_str())?;
    inner.set_named_property("connId", js_u64(conn_id))?;
    inner.set_named_property("streamId", js_u64(stream_id))?;
    inner.set_named_property("data", &BufferSlice::from_data(env, data)?)?;
    let mut outer = Object::new(env)?;
    outer.set_named_property("tag", "StreamData")?;
    outer.set_named_property("inner", inner)?;
    Ok(outer.to_unknown())
}

/// Mirrors napi-rs's serde `u64`: a `number` up to `u32::MAX`, a `bigint`
/// above it.
fn js_u64(value: u64) -> Either<u32, u64> {
    u32::try_from(value).map_or(Either::B(value), Either::A)
}

fn bigint_u64(value: BigInt, name: &str) -> Result<u64> {
    let (_, value, lossless) = value.get_u64();
    if lossless {
        Ok(value)
    } else {
        Err(Error::from_reason(format!(
            "{name} must be an unsigned 64-bit integer"
        )))
    }
}

#[cfg(test)]
mod tests {
    use napi::bindgen_prelude::Either;

    use super::js_u64;

    #[test]
    fn u64_fields_switch_to_bigint_above_u32_max() {
        let max = u64::from(u32::MAX);
        assert!(matches!(js_u64(0), Either::A(0)));
        assert!(matches!(js_u64(max), Either::A(u32::MAX)));
        assert!(matches!(js_u64(max + 1), Either::B(value) if value == max + 1));
        assert!(matches!(
            js_u64((1 << 53) - 1),
            Either::B(value) if value == (1 << 53) - 1
        ));
        assert!(matches!(js_u64(u64::MAX), Either::B(u64::MAX)));
    }
}
