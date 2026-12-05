//! Shared post-quantum policy types and validation matrix.
//!
//! Two independent knobs describe what a node demands of post-quantum
//! cryptography:
//!
//! - [`PqKexPolicy`] governs **key exchange** (confidentiality against
//!   "harvest now, decrypt later"): whether hybrid ML-KEM key agreement is
//!   offered, required, or switched off.
//! - [`PqAuthPolicy`] governs **peer authentication**: whether peers must
//!   prove a post-quantum identity before they count as connected.
//!
//! [`validate_pq_policy`] is the shared policy matrix checked before binding
//! a socket or emitting a handshake byte, so an unprovable combination fails
//! at construction rather than silently downgrading on the wire.
//! `minip2p-quic` enforces both: [`PqKexPolicy`] for QUIC and WebTransport
//! TLS handshakes, and [`PqAuthPolicy`] for libp2p (ALPN `libp2p`) TLS
//! handshakes, through ML-DSA-65 certificates for composite identities.
//! `minip2p-secure-mux` enforces both on the Noise handshakes of TCP
//! connections and relayed circuits, through the hybrid `XXhfs` handshake
//! and its transcript-bound identity signatures. WebTransport's
//! `?type=noise` handshake stays classical.
//!
//! See the crate docs for the pure-Rust implementation and audit policy.

/// Key-exchange (confidentiality) policy for QUIC and WebTransport TLS and
/// for the Noise handshakes of TCP connections and relayed circuits.
///
/// The default, [`Prefer`](Self::Prefer), offers hybrid `X25519MLKEM768`
/// (RFC 10024) first and falls back to classical X25519 when the peer does
/// not support it; on Noise it proposes the hybrid `XXhfs` handshake
/// (`/minip2p/noise-mlkem768-hfs/1.0.0`) before `/noise`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PqKexPolicy {
    /// Offers hybrid post-quantum key exchange first when the enforcing crate
    /// is compiled with its `pq` feature, and behaves as
    /// [`Classical`](Self::Classical) without it. Falls back to classical
    /// peers (X25519 on QUIC/TLS; `/noise` on TCP and circuits, at the cost
    /// of one extra round trip for the dialer).
    ///
    /// Protects against passive harvesters recording traffic today whenever
    /// the handshake negotiates hybrid key exchange, while allowing an
    /// authenticated classical peer to select a classical group (sessions that
    /// fall back to classical KEX remain vulnerable to future quantum
    /// decryption; on TLS 1.3 the handshake transcript is authenticated, though
    /// classical peer auth does not stop a quantum-capable active attacker, and
    /// unauthenticated pre-selection in Noise can be downgraded).
    #[default]
    Prefer,
    /// Fail-closed: refuses any classical key exchange (QUIC/TLS accepts
    /// only `X25519MLKEM768`; Noise only `XXhfs`, refusing `/noise`).
    /// Construction fails when the enforcing crate is compiled without its
    /// `pq` feature.
    Require,
    /// Classical key exchange only, for interop testing and diagnostics.
    Classical,
}

/// Post-quantum peer-authentication policy.
///
/// [`Require`](Self::Require) needs a local post-quantum (RFC 10073
/// composite) identity. `minip2p-quic` enforces it on libp2p TLS handshakes,
/// and `minip2p-secure-mux` on the `XXhfs` Noise handshakes of TCP
/// connections and relayed circuits.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PqAuthPolicy {
    /// Accepts classical and post-quantum peer identities alike.
    #[default]
    Prefer,
    /// Fail-closed: every remote peer must prove a live post-quantum
    /// identity before it is connected. Requires
    /// [`PqKexPolicy::Require`], a local post-quantum identity, and the
    /// enforcing crate's `pq` feature.
    Require,
}

/// Why a `(PqKexPolicy, PqAuthPolicy)` combination cannot be enforced.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PqPolicyError {
    /// [`PqAuthPolicy::Require`] was combined with a key-exchange policy
    /// other than [`PqKexPolicy::Require`]: strict post-quantum
    /// authentication over a classical key exchange is refused.
    #[error("PqAuthPolicy::Require needs PqKexPolicy::Require")]
    AuthRequiresPqKex,
    /// A `Require` policy was requested, but the enforcing crate was compiled
    /// without its `pq` feature.
    #[error("a Require post-quantum policy needs the `pq` feature on the enforcing crate")]
    NotCompiledIn,
    /// [`PqAuthPolicy::Require`] was requested with a classical local
    /// identity.
    #[error("PqAuthPolicy::Require needs a post-quantum local identity")]
    ClassicalLocalIdentity,
}

/// Checks that a policy pair can be enforced.
///
/// `local_is_pq` says whether the local identity is post-quantum;
/// `pq_compiled_in` says whether the crate enforcing the policy (a
/// transport or endpoint builder, not some other crate in the build) was
/// compiled with its `pq` feature, normally `cfg!(feature = "pq")`.
///
/// | `kex` | `auth` | `pq_compiled_in` | `local_is_pq` | Result |
/// |---|---|---|---|---|
/// | `Prefer` or `Classical` | `Prefer` | any | any | `Ok` |
/// | `Require` | `Prefer` | `true` | any | `Ok` |
/// | `Require` | `Require` | `true` | `true` | `Ok` |
/// | `Prefer` or `Classical` | `Require` | any | any | [`AuthRequiresPqKex`](PqPolicyError::AuthRequiresPqKex) |
/// | `Require` | any | `false` | any | [`NotCompiledIn`](PqPolicyError::NotCompiledIn) |
/// | `Require` | `Require` | `true` | `false` | [`ClassicalLocalIdentity`](PqPolicyError::ClassicalLocalIdentity) |
///
/// ```
/// use minip2p_core::{PqAuthPolicy, PqKexPolicy, PqPolicyError, validate_pq_policy};
///
/// assert_eq!(
///     validate_pq_policy(PqKexPolicy::Prefer, PqAuthPolicy::Prefer, false, false),
///     Ok(())
/// );
/// assert_eq!(
///     validate_pq_policy(PqKexPolicy::Require, PqAuthPolicy::Prefer, false, false),
///     Err(PqPolicyError::NotCompiledIn)
/// );
/// ```
pub fn validate_pq_policy(
    kex: PqKexPolicy,
    auth: PqAuthPolicy,
    local_is_pq: bool,
    pq_compiled_in: bool,
) -> Result<(), PqPolicyError> {
    if auth == PqAuthPolicy::Require && kex != PqKexPolicy::Require {
        return Err(PqPolicyError::AuthRequiresPqKex);
    }
    if kex == PqKexPolicy::Require && !pq_compiled_in {
        return Err(PqPolicyError::NotCompiledIn);
    }
    if auth == PqAuthPolicy::Require && !local_is_pq {
        return Err(PqPolicyError::ClassicalLocalIdentity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEX: [PqKexPolicy; 3] = [
        PqKexPolicy::Prefer,
        PqKexPolicy::Require,
        PqKexPolicy::Classical,
    ];
    const AUTH: [PqAuthPolicy; 2] = [PqAuthPolicy::Prefer, PqAuthPolicy::Require];

    fn expected(
        kex: PqKexPolicy,
        auth: PqAuthPolicy,
        local_is_pq: bool,
        compiled: bool,
    ) -> Result<(), PqPolicyError> {
        match (kex, auth) {
            (PqKexPolicy::Prefer | PqKexPolicy::Classical, PqAuthPolicy::Prefer) => Ok(()),
            (PqKexPolicy::Prefer | PqKexPolicy::Classical, PqAuthPolicy::Require) => {
                Err(PqPolicyError::AuthRequiresPqKex)
            }
            (PqKexPolicy::Require, _) if !compiled => Err(PqPolicyError::NotCompiledIn),
            (PqKexPolicy::Require, PqAuthPolicy::Prefer) => Ok(()),
            (PqKexPolicy::Require, PqAuthPolicy::Require) if local_is_pq => Ok(()),
            (PqKexPolicy::Require, PqAuthPolicy::Require) => {
                Err(PqPolicyError::ClassicalLocalIdentity)
            }
        }
    }

    #[test]
    fn the_matrix_matches_every_row() {
        for kex in KEX {
            for auth in AUTH {
                for local_is_pq in [false, true] {
                    for compiled in [false, true] {
                        assert_eq!(
                            validate_pq_policy(kex, auth, local_is_pq, compiled),
                            expected(kex, auth, local_is_pq, compiled),
                            "{kex:?} {auth:?} local_is_pq={local_is_pq} compiled={compiled}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn defaults_are_prefer_and_always_valid() {
        assert_eq!(PqKexPolicy::default(), PqKexPolicy::Prefer);
        assert_eq!(PqAuthPolicy::default(), PqAuthPolicy::Prefer);
        assert_eq!(
            validate_pq_policy(
                PqKexPolicy::default(),
                PqAuthPolicy::default(),
                false,
                false
            ),
            Ok(())
        );
    }

    #[test]
    fn errors_display_and_implement_error() {
        fn as_error(error: &PqPolicyError) -> &dyn core::error::Error {
            error
        }
        let error = PqPolicyError::NotCompiledIn;
        assert!(alloc::format!("{}", as_error(&error)).contains("`pq` feature"));
    }
}
