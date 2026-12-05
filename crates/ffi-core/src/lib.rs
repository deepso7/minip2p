//! Binding-agnostic endpoint lifecycle and event delivery for foreign runtimes.
//!
//! The crate has two layers. The thread-free host core is always built: the
//! bounded [`EventCarry`], the [`P2pEvent`] model and its conversion from
//! [`minip2p::EndpointEvent`] ([`convert_endpoint_event`]), the config, error
//! and [`ConnectTarget`] types, the stream-write helpers, and the key
//! helpers. It needs no threads, clock or sockets, so a single-threaded host
//! (the wasm shell) drives a `PortableEndpoint` with it. The default
//! `driver` feature adds the std host: [`P2pEndpoint`], its detached driver
//! and doorbell threads, and Name resolution.
//!
//! Connection attempts follow one contract: [`P2pEndpoint::connect`]
//! admits an attempt under a single Connect ID and the event stream carries
//! exactly one terminal for it — [`P2pEvent::PathEstablished`],
//! [`P2pEvent::ConnectFailed`], or [`P2pEvent::ConnectCancelled`] after
//! [`P2pEndpoint::cancel_connect`]. If the bounded carry drops a terminal,
//! `P2pEvent::EventsDropped::terminal_connect_ids` names its Connect ID, so
//! exactly the affected foreign wait settles with a delivery-loss error and recovers through
//! the State getters (`connected_peers`, `connection_info`, `path`,
//! `known_peers`, `listen_addrs`). The detached driver owns the Endpoint
//! wait outcomes — event, deadline, interrupted — and releases ownership on
//! interruption so commands never deadlock.

#![warn(missing_docs)]

mod carry;
mod config;
mod connect;
#[cfg(feature = "driver")]
mod driver;
#[cfg(feature = "driver")]
mod endpoint;
mod error;
mod events;
#[cfg(feature = "serde")]
mod js_shape;
#[cfg(feature = "driver")]
mod limits;
mod writes;

pub use carry::{DriverStats, EventCarry, PUMP_DRAIN_LIMIT};
pub use config::{
    CongestionController, DiscoveryOptions, EndpointConfig, KnownPeerInfo, LimitsOptions,
    MdnsOptions, PqAuthPolicy, PqKexPolicy, QuicLimitsOptions, RelayReservationInfo,
    TcpLimitsOptions, TimeoutLimit, TimeoutsOptions, WindowLimit, YamuxOptions,
};
pub use connect::{ConnectTarget, parse_connect_target};
#[cfg(feature = "driver")]
pub use endpoint::{DEFAULT_STOP_TIMEOUT_MS, P2pEndpoint};
pub use error::{ConfigCapability, FfiError, driver_failure_kind, map_driver_error};
#[cfg(feature = "pubsub")]
pub use error::{map_gossipsub_error, map_topic_error};
#[cfg(any(feature = "driver", feature = "relay"))]
pub use events::convert_reachability;
pub use events::{
    CloseOutcome, ConnectionCloseReason, ConnectionInfo, DROPPED_ENDPOINT_EVENTS, DiscoverySource,
    DriverFailureKind, EndpointErrorKind, EventDoorbell, IdentifyFailure, IdentifyInfo,
    MdnsFailureKind, NatErrorKind, OpenStreamResult, P2pEvent, PathKind, PingFailure, Reachability,
    UnfinishedConnection, convert_endpoint_event, convert_identify, convert_path,
};
pub use writes::{BINDING_WRITE_BUDGET, map_send_error, send_whole};
/// Wipes secret key material on drop; re-exported for binding shells.
pub use zeroize::Zeroizing;

use std::str::FromStr;

use minip2p::{ConnectionId, Keypair, Multiaddr, PeerAddr, PeerId, Protocol, StreamId, StreamKey};

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

/// Generates an Ed25519 secret key from the operating system's entropy,
/// encoded as a canonical libp2p `PrivateKey` protobuf (68 bytes), the form
/// [`keypair_from_bytes`] reads.
#[cfg(feature = "driver")]
pub fn generate_secret_key() -> Vec<u8> {
    Keypair::generate_ed25519().to_protobuf_bytes().to_vec()
}

/// Generates a hybrid (RFC 10073 ML-DSA-65 + Ed25519) secret key from the
/// operating system's entropy, encoded as a canonical libp2p `PrivateKey`
/// protobuf (70 bytes). A hybrid identity is needed for
/// [`PqAuthPolicy::Require`]; its peer id is understood only by minip2p
/// peers. Fails with `InvalidKey` without the `pq` feature.
#[cfg(feature = "driver")]
pub fn generate_hybrid_secret_key() -> Result<Vec<u8>, FfiError> {
    #[cfg(feature = "pq")]
    return Ok(Keypair::generate_hybrid().to_protobuf_bytes().to_vec());
    #[cfg(not(feature = "pq"))]
    Err(hybrid_unsupported())
}

/// Encodes a hybrid secret key from its 64-byte seed
/// (`ml_dsa_65_seed || ed25519_seed`) as a canonical libp2p `PrivateKey`
/// protobuf, for hosts that draw the seed from their own entropy source.
/// Fails with `InvalidKey` without the `pq` feature.
pub fn hybrid_secret_key_from_seed(seed: [u8; 64]) -> Result<Vec<u8>, FfiError> {
    #[cfg(feature = "pq")]
    return Ok(Keypair::from(minip2p::HybridKeypair::from_seed_bytes(seed))
        .to_protobuf_bytes()
        .to_vec());
    #[cfg(not(feature = "pq"))]
    {
        let _ = seed;
        Err(hybrid_unsupported())
    }
}

/// Encodes an Ed25519 secret key from its 32-byte seed as a canonical
/// libp2p `PrivateKey` protobuf, for hosts that draw the seed from their own
/// entropy source.
pub fn secret_key_from_seed(seed: [u8; 32]) -> Vec<u8> {
    Keypair::from(minip2p::Ed25519Keypair::from_secret_key_bytes(seed))
        .to_protobuf_bytes()
        .to_vec()
}

#[cfg(not(feature = "pq"))]
fn hybrid_unsupported() -> FfiError {
    FfiError::InvalidKey {
        detail: "hybrid secret keys need the `pq` feature".into(),
    }
}

/// Derives a base58 peer ID from a secret key: a canonical libp2p
/// `PrivateKey` protobuf (see [`keypair_from_bytes`]).
pub fn peer_id_from_secret_key(secret_key: Vec<u8>) -> Result<String, FfiError> {
    Ok(keypair_from_bytes(secret_key)?.peer_id().to_base58())
}

/// Builds a circuit multiaddress for `peer_id` through `relay_addr`.
pub fn circuit_address(relay_addr: String, peer_id: String) -> Result<String, FfiError> {
    let relay = parse_direct_peer_addr(&relay_addr)?;
    let target = parse_peer_id(&peer_id)?;
    let mut protocols = relay.transport().protocols().to_vec();
    protocols.push(Protocol::P2p(*relay.peer_id()));
    protocols.push(Protocol::P2pCircuit);
    protocols.push(Protocol::P2p(target));
    Ok(Multiaddr::from_protocols(protocols).to_string())
}

/// Names a stream from the two numeric ids a binding carries: the
/// bindings flatten a [`StreamKey`] into `conn_id` and `stream_id`.
pub fn stream_key(conn_id: u64, stream_id: u64) -> StreamKey {
    StreamKey::new(ConnectionId::new(conn_id), StreamId::new(stream_id))
}

/// Parses a base58 peer ID supplied by a binding.
pub fn parse_peer_id(peer_id: &str) -> Result<PeerId, FfiError> {
    PeerId::from_str(peer_id).map_err(|error| FfiError::InvalidPeerId {
        detail: error.to_string(),
    })
}

/// Parses a relay or AutoNAT server address supplied by a binding: a
/// complete direct peer address with a concrete host.
pub fn parse_direct_peer_addr(address: &str) -> Result<PeerAddr, FfiError> {
    let peer_addr = PeerAddr::from_str(address).map_err(|error| FfiError::InvalidAddress {
        detail: error.to_string(),
    })?;
    if peer_addr.transport().transport_kind().is_none() || peer_addr.transport().is_wildcard_host()
    {
        return Err(FfiError::InvalidAddress {
            detail:
                "address must be a complete direct /quic-v1, /webtransport or /tcp peer address"
                    .into(),
        });
    }
    Ok(peer_addr)
}

/// Builds the host identity from a secret key supplied by a binding: a
/// canonical libp2p `PrivateKey` protobuf, as `generate_secret_key` (Ed25519,
/// 68 bytes) and `generate_hybrid_secret_key` (hybrid, 70 bytes) produce
/// and other libp2p implementations export. A bare 32-byte Ed25519 seed is
/// refused; wrap it with [`secret_key_from_seed`].
pub fn keypair_from_bytes(secret_key: Vec<u8>) -> Result<Keypair, FfiError> {
    let secret_key = zeroize::Zeroizing::new(secret_key);
    #[expect(
        clippy::map_err_ignore,
        reason = "raw decode errors can echo bytes from a caller's bare secret seed"
    )]
    Keypair::from_protobuf_bytes(&secret_key).map_err(|_| FfiError::InvalidKey {
        detail: "expected a valid libp2p PrivateKey protobuf (68-byte Ed25519 or 70-byte hybrid)"
            .into(),
    })
}
