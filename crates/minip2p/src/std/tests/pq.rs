//! The endpoint-wide post-quantum policy: every refusal happens at bind,
//! before a socket is bound (the listen addresses are unbindable, so a
//! refusal proves validation ran first), and per-transport fields left at
//! `Prefer` inherit the endpoint's policy.

use super::*;
#[cfg(feature = "pubsub")]
use crate::GossipsubConfig;
use crate::{PqAuthPolicy, PqKexPolicy, PqPolicyError};

/// A WebTransport listen address in TEST-NET-1, so binding it fails.
#[cfg(feature = "quic")]
const UNBINDABLE_WEBTRANSPORT: &str = "/ip4/192.0.2.1/udp/0/quic-v1/webtransport";

/// Binds `builder` on an unbindable QUIC address and returns why it was
/// refused, which must come before any bind.
fn refused(builder: EndpointBuilder) -> BindError {
    builder
        .listen_on(UNBINDABLE_QUIC)
        .expect("quic listen address")
        .bind()
        .err()
        .expect("the configuration is refused")
}

/// The `InvalidLimit` field a bind was refused on, if it was refused on one.
#[cfg(any(feature = "tcp", feature = "relay"))]
fn limit_field(error: &BindError) -> Option<&'static str> {
    match error {
        BindError::Options(EndpointOptionsError::InvalidLimit(limit)) => Some(limit.field),
        _ => None,
    }
}

/// The policy error a bind was refused on, if it was refused on one.
fn policy_error(error: &BindError) -> Option<PqPolicyError> {
    match error {
        BindError::Options(EndpointOptionsError::PqPolicy(error)) => Some(*error),
        _ => None,
    }
}

#[test]
fn strict_authentication_without_strict_key_exchange_is_refused() {
    for kex in [PqKexPolicy::Prefer, PqKexPolicy::Classical] {
        let error = refused(
            Endpoint::builder()
                .pq_kex_policy(kex)
                .pq_auth_policy(PqAuthPolicy::Require),
        );
        assert_eq!(
            policy_error(&error),
            Some(PqPolicyError::AuthRequiresPqKex),
            "{kex:?}: got {error}"
        );
    }
}

#[cfg(not(feature = "pq"))]
#[test]
fn a_require_policy_without_the_pq_feature_is_refused() {
    let error = refused(Endpoint::builder().pq_kex_policy(PqKexPolicy::Require));
    assert_eq!(
        policy_error(&error),
        Some(PqPolicyError::NotCompiledIn),
        "got {error}"
    );
}

#[cfg(feature = "pq")]
#[test]
fn strict_authentication_refuses_an_explicit_ed25519_identity() {
    let error = refused(
        Endpoint::builder()
            .identity(Keypair::generate_ed25519())
            .pq_kex_policy(PqKexPolicy::Require)
            .pq_auth_policy(PqAuthPolicy::Require),
    );
    assert_eq!(
        policy_error(&error),
        Some(PqPolicyError::ClassicalLocalIdentity),
        "got {error}"
    );
}

#[cfg(feature = "pq")]
#[test]
fn strict_authentication_generates_a_hybrid_identity_and_prefer_an_ed25519_one() {
    let strict = Endpoint::builder()
        .pq_kex_policy(PqKexPolicy::Require)
        .pq_auth_policy(PqAuthPolicy::Require)
        .listen_on("/ip4/127.0.0.1/udp/0/quic-v1")
        .expect("quic listen address")
        .bind()
        .expect("a strict endpoint binds");
    assert!(
        !strict.peer_id().is_inline_public_key(),
        "a hybrid peer id hashes its public key"
    );
    let default = quic_endpoint();
    assert!(default.peer_id().is_inline_public_key(), "Ed25519");
}

#[cfg(feature = "quic")]
#[test]
fn strict_authentication_refuses_webtransport_listeners() {
    let error = Endpoint::builder()
        .pq_kex_policy(PqKexPolicy::Require)
        .pq_auth_policy(PqAuthPolicy::Require)
        .listen_on(UNBINDABLE_WEBTRANSPORT)
        .expect("webtransport listen address")
        .bind()
        .err()
        .expect("refused");
    assert!(
        matches!(
            &error,
            BindError::Options(EndpointOptionsError::PqAuthWebTransport { addr })
                if addr.to_string() == UNBINDABLE_WEBTRANSPORT
        ) || policy_error(&error) == Some(PqPolicyError::NotCompiledIn),
        "got {error}"
    );
}

#[cfg(all(feature = "quic", feature = "pq"))]
#[test]
fn strict_key_exchange_alone_still_serves_webtransport() {
    Endpoint::builder()
        .pq_kex_policy(PqKexPolicy::Require)
        .listen_on("/ip4/127.0.0.1/udp/0/quic-v1/webtransport")
        .expect("webtransport listen address")
        .bind()
        .expect("browsers negotiating X25519MLKEM768 can still connect");
}

#[cfg(feature = "tcp")]
#[test]
fn a_tcp_policy_field_that_differs_from_the_endpoints_is_refused() {
    let tcp = |pq_kex, pq_auth| TcpConfig {
        pq_kex,
        pq_auth,
        ..TcpConfig::std_default()
    };
    for (kex, auth, field) in [
        (
            PqKexPolicy::Require,
            PqAuthPolicy::Prefer,
            "TcpConfig::pq_kex",
        ),
        (
            PqKexPolicy::Classical,
            PqAuthPolicy::Prefer,
            "TcpConfig::pq_kex",
        ),
        (
            PqKexPolicy::Prefer,
            PqAuthPolicy::Require,
            "TcpConfig::pq_auth",
        ),
    ] {
        let error = refused(Endpoint::builder().tcp_config(tcp(kex, auth)));
        assert_eq!(
            limit_field(&error),
            Some(field),
            "{kex:?} {auth:?}: {error}"
        );
    }
    #[cfg(feature = "pq")]
    {
        let error = refused(
            Endpoint::builder()
                .pq_kex_policy(PqKexPolicy::Require)
                .tcp_config(tcp(PqKexPolicy::Classical, PqAuthPolicy::Prefer)),
        );
        assert_eq!(limit_field(&error), Some("TcpConfig::pq_kex"), "{error}");
        Endpoint::builder()
            .pq_kex_policy(PqKexPolicy::Require)
            .tcp_config(tcp(PqKexPolicy::Require, PqAuthPolicy::Prefer))
            .listen_on("/ip4/127.0.0.1/tcp/0")
            .expect("tcp listen address")
            .bind()
            .expect("an explicit field equal to the endpoint's policy is fine");
    }
}

#[cfg(feature = "relay")]
#[test]
fn a_circuit_policy_field_that_differs_from_the_endpoints_is_refused() {
    let limits = |pq_kex, pq_auth| CircuitLimits {
        pq_kex,
        pq_auth,
        ..CircuitLimits::default()
    };
    for (kex, auth, field) in [
        (
            PqKexPolicy::Require,
            PqAuthPolicy::Prefer,
            "CircuitLimits::pq_kex",
        ),
        (
            PqKexPolicy::Classical,
            PqAuthPolicy::Prefer,
            "CircuitLimits::pq_kex",
        ),
        (
            PqKexPolicy::Prefer,
            PqAuthPolicy::Require,
            "CircuitLimits::pq_auth",
        ),
    ] {
        let error = refused(Endpoint::builder().circuit_limits(limits(kex, auth)));
        assert_eq!(
            limit_field(&error),
            Some(field),
            "{kex:?} {auth:?}: {error}"
        );
    }
    #[cfg(feature = "pq")]
    {
        let error = refused(
            Endpoint::builder()
                .pq_kex_policy(PqKexPolicy::Require)
                .circuit_limits(limits(PqKexPolicy::Classical, PqAuthPolicy::Prefer)),
        );
        assert_eq!(
            limit_field(&error),
            Some("CircuitLimits::pq_kex"),
            "{error}"
        );
        Endpoint::builder()
            .pq_kex_policy(PqKexPolicy::Require)
            .pq_auth_policy(PqAuthPolicy::Require)
            .circuit_limits(CircuitLimits::default())
            .listen_on("/ip4/127.0.0.1/udp/0/quic-v1")
            .expect("quic listen address")
            .bind()
            .expect("limits left at Prefer inherit the strict policy");
    }
}

#[cfg(feature = "pubsub")]
#[test]
fn gossipsub_fields_follow_the_endpoints_authentication_policy() {
    let gossipsub_field = |error: &BindError| match error {
        BindError::Gossipsub(error) => Some(error.field),
        _ => None,
    };
    let error = refused(Endpoint::builder().gossipsub_config(GossipsubConfig {
        require_pq_auth: true,
        ..GossipsubConfig::default()
    }));
    assert_eq!(gossipsub_field(&error), Some("require_pq_auth"), "{error}");
    #[cfg(feature = "pq")]
    {
        let error = refused(
            Endpoint::builder()
                .pq_kex_policy(PqKexPolicy::Require)
                .pq_auth_policy(PqAuthPolicy::Require)
                .gossipsub_config(GossipsubConfig {
                    allow_unsigned: true,
                    ..GossipsubConfig::default()
                }),
        );
        assert_eq!(gossipsub_field(&error), Some("allow_unsigned"), "{error}");
        Endpoint::builder()
            .pq_kex_policy(PqKexPolicy::Require)
            .pq_auth_policy(PqAuthPolicy::Require)
            .gossipsub()
            .listen_on("/ip4/127.0.0.1/udp/0/quic-v1")
            .expect("quic listen address")
            .bind()
            .expect("a strict endpoint runs Gossipsub");
    }
}

#[cfg(all(feature = "relay-server", feature = "quic", feature = "pq"))]
#[test]
fn strict_authentication_refuses_a_classical_relay_mesh_backbone() {
    let mesh = |identity: Keypair| RelayMeshConfig {
        identity,
        listen: vec!["/ip4/192.0.2.1/udp/0/quic-v1".parse().expect("address")],
        members: Vec::new(),
    };
    let strict = || {
        Endpoint::builder()
            .pq_kex_policy(PqKexPolicy::Require)
            .pq_auth_policy(PqAuthPolicy::Require)
            .relay_server()
    };
    let error = refused(strict().relay_mesh(mesh(Keypair::generate_ed25519())));
    assert!(
        matches!(
            error,
            BindError::Options(EndpointOptionsError::RelayMeshClassicalIdentity)
        ),
        "got {error}"
    );
    let error = refused(strict().relay_mesh(mesh(Keypair::generate_hybrid())));
    assert!(
        matches!(error, BindError::Quic(_)),
        "a hybrid backbone passes validation and reaches the bind: {error}"
    );
}
