//! UniFFI bindings for embedding minip2p in mobile applications.

#![warn(missing_docs)]

mod endpoint;

pub use endpoint::P2pEndpoint;
pub use minip2p_ffi_core::{
    ConnectTarget, ConnectionCloseReason, ConnectionInfo, DiscoveryOptions, DiscoverySource,
    DriverFailureKind, EndpointConfig, EndpointErrorKind, FfiError, IdentifyInfo, KnownPeerInfo,
    LimitsOptions, MdnsOptions, NatErrorKind, OpenStreamResult, P2pEvent, PathKind, PingFailure,
    PqAuthPolicy, PqKexPolicy, QuicLimitsOptions, Reachability, RelayReservationInfo,
    TcpLimitsOptions, TimeoutLimit, WindowLimit, YamuxOptions,
};

/// Doorbell implemented by the embedding runtime.
#[uniffi::export(with_foreign)]
pub trait P2pEventDoorbell: Send + Sync {
    /// Reports that synchronous event draining can make progress.
    fn on_events_ready(&self);
}

/// Generates an Ed25519 secret key, encoded as a canonical libp2p
/// `PrivateKey` protobuf (68 bytes).
#[uniffi::export]
pub fn generate_secret_key() -> Vec<u8> {
    minip2p_ffi_core::generate_secret_key()
}

/// Generates a hybrid (ML-DSA-65 + Ed25519) secret key, encoded as a
/// canonical libp2p `PrivateKey` protobuf (70 bytes). Needed for
/// `PqAuthPolicy::Require`; its peer id is understood only by minip2p
/// peers.
#[uniffi::export]
pub fn generate_hybrid_secret_key() -> Result<Vec<u8>, FfiError> {
    minip2p_ffi_core::generate_hybrid_secret_key()
}

/// Derives a base58 peer ID from a secret key: a canonical libp2p
/// `PrivateKey` protobuf.
#[uniffi::export]
pub fn peer_id_from_secret_key(secret_key: Vec<u8>) -> Result<String, FfiError> {
    minip2p_ffi_core::peer_id_from_secret_key(secret_key)
}

/// Builds a circuit multiaddress for `peer_id` through `relay_addr`.
#[uniffi::export]
pub fn circuit_address(relay_addr: String, peer_id: String) -> Result<String, FfiError> {
    minip2p_ffi_core::circuit_address(relay_addr, peer_id)
}

uniffi::setup_scaffolding!();
