//! Post-quantum policy at the session layer: which Noise handshake two
//! `SecureMuxSession`s negotiate under each `PqKexPolicy`, the `na`
//! fallback a `Prefer` dialer pays against a classical listener, strict
//! refusals, and the absence of any fallback once `XXhfs` is selected.

use minip2p_core::PqPolicyError;
use minip2p_identity::Keypair;
use minip2p_secure_mux::{
    PqAuthPolicy, PqKexPolicy, SecureMuxSession, SessionConfig, SessionConfigError, SessionOutput,
    SessionRole, YamuxConfig, Zeroizing,
};

const HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
const NOISE: &[u8] = b"\x07/noise\n";
#[cfg(feature = "pq")]
const NOISE_PQ: &[u8] = b"\x22/minip2p/noise-mlkem768-hfs/1.0.0\n";
#[cfg(feature = "pq")]
const NA: &[u8] = b"\x03na\n";

fn config(
    role: SessionRole,
    identity: Keypair,
    pq_kex: PqKexPolicy,
    pq_auth: PqAuthPolicy,
) -> SessionConfig {
    let seed = match role {
        SessionRole::Initiator => 1u8,
        SessionRole::Responder => 2,
    };
    SessionConfig {
        role,
        identity,
        static_secret: [seed; 32],
        ephemeral_secret: [seed.wrapping_add(0x10); 32],
        kem_seed: Zeroizing::new([seed.wrapping_add(0x20); 64]),
        pq_kex,
        pq_auth,
        expected_peer: None,
        yamux: YamuxConfig::default(),
    }
}

fn session(role: SessionRole, identity: Keypair, pq_kex: PqKexPolicy) -> SecureMuxSession {
    started(config(role, identity, pq_kex, PqAuthPolicy::Prefer))
}

fn started(config: SessionConfig) -> SecureMuxSession {
    let mut session = SecureMuxSession::new(config).expect("valid config");
    session.start().expect("start");
    session
}

/// Everything one side wrote and observed while two sessions exchanged
/// bytes until neither moved, and the first error either side hit.
#[derive(Default)]
struct Run {
    dialer_wrote: Vec<Vec<u8>>,
    dialer_events: Vec<SessionOutput>,
    listener_events: Vec<SessionOutput>,
    dialer_error: Option<String>,
    listener_error: Option<String>,
}

fn exchange(dialer: &mut SecureMuxSession, listener: &mut SecureMuxSession) -> Run {
    let mut run = Run::default();
    for _ in 0..64 {
        let mut moved = false;
        while run.dialer_error.is_none() && run.listener_error.is_none() {
            let Some(bytes) = dialer.poll_write().expect("dialer write") else {
                break;
            };
            moved = true;
            run.dialer_wrote.push(bytes.clone());
            if let Err(error) = listener.handle_input(bytes) {
                run.listener_error = Some(error.to_string());
            }
        }
        run.dialer_events
            .extend(core::iter::from_fn(|| dialer.poll_output()));
        while run.dialer_error.is_none() && run.listener_error.is_none() {
            let Some(bytes) = listener.poll_write().expect("listener write") else {
                break;
            };
            moved = true;
            if let Err(error) = dialer.handle_input(bytes) {
                run.dialer_error = Some(error.to_string());
            }
        }
        run.listener_events
            .extend(core::iter::from_fn(|| listener.poll_output()));
        run.dialer_events
            .extend(core::iter::from_fn(|| dialer.poll_output()));
        if !moved || run.dialer_error.is_some() || run.listener_error.is_some() {
            break;
        }
    }
    run.dialer_events
        .extend(core::iter::from_fn(|| dialer.poll_output()));
    run.listener_events
        .extend(core::iter::from_fn(|| listener.poll_output()));
    run
}

fn established(events: &[SessionOutput]) -> bool {
    events
        .iter()
        .any(|event| matches!(event, SessionOutput::Established { .. }))
}

/// Length of the first Noise frame the dialer wrote after negotiation:
/// 32 for XX's message 1, 1,216 for `XXhfs`. A Noise write is one frame
/// whose two-byte prefix is the rest of its length, which no multistream
/// message is.
fn first_noise_message_len(run: &Run) -> usize {
    run.dialer_wrote
        .iter()
        .find_map(|write| {
            let (prefix, frame) = write.split_first_chunk::<2>()?;
            let len = usize::from(u16::from_be_bytes(*prefix));
            (len == frame.len()).then_some(len)
        })
        .expect("a Noise message")
}

#[cfg(feature = "pq")]
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[test]
fn classical_sessions_negotiate_plain_noise() {
    let mut dialer = session(
        SessionRole::Initiator,
        Keypair::generate_ed25519(),
        PqKexPolicy::Classical,
    );
    let mut listener = session(
        SessionRole::Responder,
        Keypair::generate_ed25519(),
        PqKexPolicy::Classical,
    );
    let run = exchange(&mut dialer, &mut listener);
    assert!(established(&run.dialer_events) && established(&run.listener_events));
    assert!(run.dialer_wrote[0].starts_with(&[HEADER, NOISE].concat()));
    assert_eq!(first_noise_message_len(&run), 32);
}

#[test]
fn constructor_rejects_strict_authentication_without_strict_key_exchange() {
    for pq_kex in [PqKexPolicy::Prefer, PqKexPolicy::Classical] {
        let rejected = SecureMuxSession::new(config(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            pq_kex,
            PqAuthPolicy::Require,
        ));
        assert!(matches!(
            rejected,
            Err(SessionConfigError::PqPolicy(
                PqPolicyError::AuthRequiresPqKex
            ))
        ));
    }
}

#[cfg(not(feature = "pq"))]
#[test]
fn constructor_rejects_require_without_the_pq_feature() {
    let rejected = SecureMuxSession::new(config(
        SessionRole::Responder,
        Keypair::generate_ed25519(),
        PqKexPolicy::Require,
        PqAuthPolicy::Prefer,
    ));
    assert!(matches!(
        rejected,
        Err(SessionConfigError::PqPolicy(PqPolicyError::NotCompiledIn))
    ));
}

#[cfg(feature = "pq")]
mod pq {
    use minip2p_identity::HybridKeypair;
    use minip2p_secure_mux::SessionError;

    use super::*;

    fn hybrid(seed: u8) -> Keypair {
        Keypair::from(HybridKeypair::from_seed_bytes([seed; 64]))
    }

    #[test]
    fn constructor_rejects_strict_authentication_with_a_classical_identity() {
        let rejected = SecureMuxSession::new(config(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Require,
            PqAuthPolicy::Require,
        ));
        assert!(matches!(
            rejected,
            Err(SessionConfigError::PqPolicy(
                PqPolicyError::ClassicalLocalIdentity
            ))
        ));
    }

    #[test]
    fn default_sessions_negotiate_xxhfs_in_one_proposal() {
        let mut dialer = session(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Prefer,
        );
        let mut listener = session(
            SessionRole::Responder,
            Keypair::generate_ed25519(),
            PqKexPolicy::Prefer,
        );
        let run = exchange(&mut dialer, &mut listener);
        assert!(established(&run.dialer_events) && established(&run.listener_events));
        assert_eq!(run.dialer_wrote[0], [HEADER, NOISE_PQ].concat());
        assert_eq!(first_noise_message_len(&run), 1_216);
    }

    #[test]
    fn prefer_dialer_falls_back_to_noise_after_na() {
        let mut dialer = session(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Prefer,
        );
        let mut listener = session(
            SessionRole::Responder,
            Keypair::generate_ed25519(),
            PqKexPolicy::Classical,
        );
        let run = exchange(&mut dialer, &mut listener);
        assert!(established(&run.dialer_events) && established(&run.listener_events));
        assert_eq!(run.dialer_wrote[0], [HEADER, NOISE_PQ].concat());
        assert_eq!(
            run.dialer_wrote[1], NOISE,
            "the fallback proposal is the one extra round trip"
        );
        assert_eq!(first_noise_message_len(&run), 32);
    }

    #[test]
    fn prefer_listener_accepts_a_classical_dialer_at_no_extra_cost() {
        let mut dialer = session(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Classical,
        );
        let mut listener = session(
            SessionRole::Responder,
            Keypair::generate_ed25519(),
            PqKexPolicy::Prefer,
        );
        let run = exchange(&mut dialer, &mut listener);
        assert!(established(&run.dialer_events) && established(&run.listener_events));
        assert_eq!(run.dialer_wrote[0], [HEADER, NOISE].concat());
        assert_eq!(first_noise_message_len(&run), 32);
    }

    #[test]
    fn require_dialer_refuses_a_classical_listener_immediately() {
        let mut dialer = session(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Require,
        );
        let mut listener = session(
            SessionRole::Responder,
            Keypair::generate_ed25519(),
            PqKexPolicy::Classical,
        );
        let run = exchange(&mut dialer, &mut listener);
        let error = run.dialer_error.expect("the dialer fails");
        assert!(error.contains("did not negotiate Noise"), "{error}");
        assert!(!established(&run.dialer_events));
        let mut all_dialer_writes = run.dialer_wrote.concat();
        while let Ok(Some(bytes)) = dialer.poll_write() {
            all_dialer_writes.extend_from_slice(&bytes);
        }
        assert!(
            find(&all_dialer_writes, NOISE).is_none(),
            "no `/noise` proposal under Require: {all_dialer_writes:?}"
        );
    }

    #[test]
    fn require_listener_refuses_plain_noise() {
        let mut listener = session(
            SessionRole::Responder,
            Keypair::generate_ed25519(),
            PqKexPolicy::Require,
        );
        while listener.poll_write().expect("write").is_some() {}
        listener
            .handle_input([HEADER, NOISE].concat())
            .expect("an unsupported proposal is answered, not fatal");
        let reply = core::iter::from_fn(|| listener.poll_write().expect("write"))
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(reply, NA);
        assert!(!listener.is_established());
    }

    #[test]
    fn a_failed_xxhfs_handshake_never_falls_back_to_noise() {
        let mut dialer = session(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Prefer,
        );
        let first = dialer.poll_write().expect("write").expect("proposal");
        assert_eq!(first, [HEADER, NOISE_PQ].concat());

        let mut reply = [HEADER, NOISE_PQ].concat();
        reply.extend_from_slice(&[0x00, 0x20]);
        reply.extend_from_slice(&[0xaa; 32]);
        let failed = dialer.handle_input(reply);
        assert!(
            matches!(
                failed,
                Err(SessionError::Protocol(ref reason))
                    if reason.contains("Noise message 2 is too short")
            ),
            "{failed:?}"
        );

        let after = core::iter::from_fn(|| dialer.poll_write().expect("write")).collect::<Vec<_>>();
        assert!(
            after.iter().any(|write| {
                write
                    .split_first_chunk::<2>()
                    .is_some_and(|(prefix, frame)| {
                        usize::from(u16::from_be_bytes(*prefix)) == 1216 && frame.len() == 1216
                    })
            }),
            "expected queued XXhfs message 1 before the short message 2 failed: {after:?}"
        );
        let flattened = after.concat();
        assert!(
            find(&flattened, NOISE).is_none(),
            "nothing proposes `/noise` after XXhfs was selected: {flattened:?}"
        );
        assert!(
            dialer.handle_input(NA.to_vec()).is_err(),
            "the session stays failed"
        );
    }

    #[test]
    fn strict_sessions_with_hybrid_identities_establish() {
        let strict = |role, identity| {
            started(config(
                role,
                identity,
                PqKexPolicy::Require,
                PqAuthPolicy::Require,
            ))
        };
        let mut dialer = strict(SessionRole::Initiator, hybrid(1));
        let mut listener = strict(SessionRole::Responder, hybrid(2));
        let run = exchange(&mut dialer, &mut listener);
        assert!(established(&run.dialer_events) && established(&run.listener_events));
    }

    #[test]
    fn strict_authentication_refuses_a_classical_peer_before_established() {
        let mut dialer = started(config(
            SessionRole::Initiator,
            hybrid(1),
            PqKexPolicy::Require,
            PqAuthPolicy::Require,
        ));
        let mut listener = session(
            SessionRole::Responder,
            Keypair::generate_ed25519(),
            PqKexPolicy::Require,
        );
        let run = exchange(&mut dialer, &mut listener);
        let error = run.dialer_error.expect("the dialer fails");
        assert!(error.contains("classical identity"), "{error}");
        assert!(!established(&run.dialer_events));

        let mut dialer = session(
            SessionRole::Initiator,
            Keypair::generate_ed25519(),
            PqKexPolicy::Require,
        );
        let mut listener = started(config(
            SessionRole::Responder,
            hybrid(2),
            PqKexPolicy::Require,
            PqAuthPolicy::Require,
        ));
        let run = exchange(&mut dialer, &mut listener);
        let error = run.listener_error.expect("the listener fails");
        assert!(error.contains("classical identity"), "{error}");
        assert!(!established(&run.listener_events));
    }
}
