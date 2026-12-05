//! `QuicNodeConfig::pq_auth` end to end: bind-time validation, and real QUIC
//! handshakes carrying ML-DSA-65 certificates through a loopback UDP relay
//! that can drop or reorder each side's first large flight.

use std::net::UdpSocket;

use minip2p_core::Multiaddr;
use minip2p_identity::Keypair;
use minip2p_quic::{
    PqAuthPolicy, PqKexPolicy, PqPolicyError, QuicBindError, QuicNodeConfig, QuicTransport,
};

#[expect(dead_code, reason = "the pair helpers serve the other suites")]
mod common;

/// A 64-byte composite seed as a canonical libp2p `PrivateKey` protobuf
/// (`KeyType` `0x5051`), which decodes only when `minip2p-identity` has its
/// `pq` feature, whatever `minip2p-quic` has.
fn hybrid_protobuf() -> Vec<u8> {
    let mut bytes = vec![0x08, 0xd1, 0xa0, 0x01, 0x12, 0x40];
    bytes.extend_from_slice(&[0x42; 64]);
    bytes
}

/// The keypairs this build can make: Ed25519, and the hybrid one when
/// `minip2p-identity/pq` is enabled (by this crate's `pq` or by feature
/// unification).
fn keypairs() -> Vec<Keypair> {
    let mut keypairs = vec![Keypair::generate_ed25519()];
    if let Ok(hybrid) = Keypair::from_protobuf_bytes(&hybrid_protobuf()) {
        assert!(hybrid.is_pq());
        keypairs.push(hybrid);
    }
    keypairs
}

/// A loopback address whose port another socket already holds, so a bind
/// that got as far as opening a socket would fail with a socket error.
fn occupied(suffix: &str) -> (UdpSocket, Multiaddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("occupy a port");
    let port = socket.local_addr().expect("addr").port();
    let addr = format!("/ip4/127.0.0.1/udp/{port}/quic-v1{suffix}")
        .parse()
        .expect("multiaddr");
    (socket, addr)
}

fn config(keypair: Keypair, kex: PqKexPolicy, auth: PqAuthPolicy) -> QuicNodeConfig {
    let mut config = QuicNodeConfig::new(keypair);
    config.pq_kex = kex;
    config.pq_auth = auth;
    config
}

/// Binds `config` on an occupied port and returns the error, which must come
/// from validation, before any socket.
fn bind_error(config: QuicNodeConfig, suffix: &str) -> QuicBindError {
    let (_socket, addr) = occupied(suffix);
    QuicTransport::bind(config, &[addr])
        .err()
        .expect("bind must fail")
}

#[test]
fn auth_require_without_kex_require_is_refused_before_binding() {
    for keypair in keypairs() {
        for kex in [PqKexPolicy::Prefer, PqKexPolicy::Classical] {
            let error = bind_error(config(keypair.clone(), kex, PqAuthPolicy::Require), "");
            assert!(
                matches!(
                    error,
                    QuicBindError::PqPolicy(PqPolicyError::AuthRequiresPqKex)
                ),
                "{keypair:?} {kex:?}: {error:?}"
            );
        }
    }
}

#[cfg(not(feature = "pq"))]
#[test]
fn require_without_this_crates_pq_feature_is_refused_for_every_identity() {
    for keypair in keypairs() {
        for auth in [PqAuthPolicy::Prefer, PqAuthPolicy::Require] {
            let error = bind_error(config(keypair.clone(), PqKexPolicy::Require, auth), "");
            assert!(
                matches!(error, QuicBindError::PqPolicy(PqPolicyError::NotCompiledIn)),
                "{keypair:?} {auth:?}: {error:?}"
            );
        }
    }
}

#[cfg(feature = "pq")]
mod pq {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use minip2p_core::PeerAddr;
    use minip2p_quic::{CongestionController, QuicLimits};
    use minip2p_transport::{Transport, TransportEvent};

    use super::common::{now, peer_addr};
    use super::*;

    fn hybrid() -> Keypair {
        Keypair::generate_hybrid()
    }

    fn strict(keypair: Keypair) -> QuicNodeConfig {
        config(keypair, PqKexPolicy::Require, PqAuthPolicy::Require)
    }

    #[test]
    fn auth_require_with_an_ed25519_identity_is_refused_before_binding() {
        let error = bind_error(strict(Keypair::generate_ed25519()), "");
        assert!(
            matches!(
                error,
                QuicBindError::PqPolicy(PqPolicyError::ClassicalLocalIdentity)
            ),
            "{error:?}"
        );
    }

    #[test]
    fn auth_require_with_webtransport_is_refused_before_binding() {
        let error = bind_error(strict(hybrid()), "/webtransport");
        assert!(
            matches!(&error, QuicBindError::InvalidAddress { reason, .. }
                if reason.contains("WebTransport")),
            "{error:?}"
        );
        let (_socket, quic) = occupied("");
        let webtransport = format!("{quic}/webtransport").parse().expect("addr");
        let error = QuicTransport::bind(strict(hybrid()), &[quic, webtransport])
            .err()
            .expect("refused");
        assert!(
            matches!(error, QuicBindError::InvalidAddress { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn auth_require_with_a_hybrid_identity_binds() {
        let addr = "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("addr");
        QuicTransport::bind(strict(hybrid()), &[addr]).expect("binds");
    }

    /// What a relay does to each direction's first large flight (four or
    /// more datagrams the sender emitted before pausing).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Flight {
        Forward,
        Reverse,
        DropFirst,
        DropSecond,
    }

    /// Which way a datagram travels.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Direction {
        /// Dialer to listener.
        Up,
        /// Listener to dialer.
        Down,
    }

    /// One direction's traffic: what it carried, and its first large flight.
    #[derive(Clone, Copy, Debug, Default)]
    struct Traffic {
        datagrams: usize,
        bytes: usize,
        largest_flight: usize,
        applied: bool,
    }

    /// One direction of a relay: its traffic and the flight it is holding.
    #[derive(Default)]
    struct Lane {
        traffic: Traffic,
        held: Vec<Vec<u8>>,
    }

    /// A loopback UDP relay between one dialer and one listener.
    struct Relay {
        socket: UdpSocket,
        listener: SocketAddr,
        dialer: Option<SocketAddr>,
        policy: Flight,
        up: Lane,
        down: Lane,
    }

    impl Relay {
        fn new(listener: SocketAddr, policy: Flight) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind relay");
            socket.set_nonblocking(true).expect("nonblocking");
            Self {
                socket,
                listener,
                dialer: None,
                policy,
                up: Lane::default(),
                down: Lane::default(),
            }
        }

        fn addr(&self) -> SocketAddr {
            self.socket.local_addr().expect("relay addr")
        }

        fn lane(&mut self, direction: Direction) -> &mut Lane {
            match direction {
                Direction::Up => &mut self.up,
                Direction::Down => &mut self.down,
            }
        }

        fn send(&self, direction: Direction, datagram: &[u8]) {
            let to = match direction {
                Direction::Up => Some(self.listener),
                Direction::Down => self.dialer,
            };
            if let Some(to) = to {
                self.socket.send_to(datagram, to).expect("forward");
            }
        }

        /// Moves every queued datagram on: held per direction until its
        /// sender pauses, then forwarded as the policy says.
        fn pump(&mut self) {
            let mut buf = vec![0u8; 65_535];
            let (mut sent_up, mut sent_down) = (false, false);
            while let Ok((len, from)) = self.socket.recv_from(&mut buf) {
                let datagram = buf.get(..len).expect("received length").to_vec();
                let direction = if from == self.listener {
                    sent_down = true;
                    Direction::Down
                } else {
                    self.dialer = Some(from);
                    sent_up = true;
                    Direction::Up
                };
                let lane = self.lane(direction);
                lane.traffic.datagrams += 1;
                lane.traffic.bytes += len;
                lane.held.push(datagram);
            }
            if !sent_up {
                self.release(Direction::Up);
            }
            if !sent_down {
                self.release(Direction::Down);
            }
        }

        fn release(&mut self, direction: Direction) {
            let policy = self.policy;
            let lane = self.lane(direction);
            let mut flight = std::mem::take(&mut lane.held);
            lane.traffic.largest_flight = lane.traffic.largest_flight.max(flight.len());
            if flight.len() >= 4 && !lane.traffic.applied {
                lane.traffic.applied = true;
                match policy {
                    Flight::Forward => {}
                    Flight::Reverse => flight.reverse(),
                    Flight::DropFirst => {
                        flight.remove(0);
                    }
                    Flight::DropSecond => {
                        flight.remove(1);
                    }
                }
            }
            for datagram in flight {
                self.send(direction, &datagram);
            }
        }
    }

    /// What one dial through a relay came to.
    #[derive(Debug)]
    struct Outcome {
        connected: bool,
        up: Traffic,
        down: Traffic,
        dialer_events: Vec<TransportEvent>,
        listener_events: Vec<TransportEvent>,
    }

    fn limits(validation: bool, controller: CongestionController) -> QuicLimits {
        QuicLimits {
            require_address_validation: validation,
            congestion_controller: controller,
            ..QuicLimits::default()
        }
    }

    fn node(config: QuicNodeConfig, limits: &QuicLimits, listen: bool) -> QuicTransport {
        let mut transport = common::loopback(config.with_limits(limits.clone()));
        if listen {
            transport.listen_on_bound_addrs().expect("listen");
        }
        transport
    }

    /// Dials `listener` through a relay and drives all three until both
    /// ends connect or the dial closes.
    fn dial(
        dialer: QuicNodeConfig,
        listener: QuicNodeConfig,
        limits: &QuicLimits,
        policy: Flight,
    ) -> Outcome {
        let mut listener = node(listener, limits, true);
        let mut dialer = node(dialer, limits, false);
        let target = peer_addr(&listener);
        let port = target
            .transport()
            .protocols()
            .get(1)
            .and_then(|protocol| match protocol {
                minip2p_core::Protocol::Udp(port) => Some(*port),
                _ => None,
            })
            .expect("udp port");
        let mut relay = Relay::new(SocketAddr::from(([127, 0, 0, 1], port)), policy);
        let via: PeerAddr = format!(
            "/ip4/127.0.0.1/udp/{}/quic-v1/p2p/{}",
            relay.addr().port(),
            listener.local_peer_id()
        )
        .parse()
        .expect("relay peer addr");
        let start = Instant::now();
        let id = dialer.dial(&via).expect("dial");
        let mut dialer_events = Vec::new();
        let mut listener_events = Vec::new();
        loop {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "timed out: {dialer_events:?} {listener_events:?} up {:?} down {:?}",
                relay.up.traffic,
                relay.down.traffic
            );
            dialer_events.extend(dialer.poll(now()).expect("dialer poll"));
            relay.pump();
            listener_events.extend(listener.poll(now()).expect("listener poll"));
            relay.pump();
            let listener_connected = listener_events
                .iter()
                .any(|event| matches!(event, TransportEvent::Connected { .. }));
            let connected = dialer_events.iter().any(|event| {
                matches!(event, TransportEvent::Connected { id: c, endpoint }
                    if *c == id && endpoint.peer_id() == Some(&listener.local_peer_id()))
            });
            let closed = dialer_events
                .iter()
                .any(|event| matches!(event, TransportEvent::Closed { id: c, .. } if *c == id));
            if (connected && listener_connected) || closed {
                return Outcome {
                    connected: connected && !closed,
                    up: relay.up.traffic,
                    down: relay.down.traffic,
                    dialer_events,
                    listener_events,
                };
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    fn prefer(keypair: Keypair) -> QuicNodeConfig {
        config(keypair, PqKexPolicy::Prefer, PqAuthPolicy::Prefer)
    }

    #[test]
    fn strict_hybrid_nodes_connect_with_ml_dsa_65_flights() {
        for validation in [true, false] {
            let outcome = dial(
                strict(hybrid()),
                strict(hybrid()),
                &limits(validation, CongestionController::Cubic),
                Flight::Forward,
            );
            assert!(outcome.connected, "{validation}: {outcome:?}");
            assert!(
                outcome.down.bytes > 14_000,
                "the listener's flight carries an ML-DSA-65 certificate and signature: {outcome:?}"
            );
            assert!(outcome.up.bytes > 14_000, "{outcome:?}");
            assert!(
                outcome.down.largest_flight >= 4,
                "the listener's flight spans several datagrams: {outcome:?}"
            );
        }
    }

    #[test]
    fn an_ed25519_node_serves_its_small_p256_flight_to_a_hybrid_dialer() {
        let outcome = dial(
            prefer(hybrid()),
            prefer(Keypair::generate_ed25519()),
            &limits(true, CongestionController::Cubic),
            Flight::Forward,
        );
        assert!(outcome.connected, "{outcome:?}");
        assert!(
            outcome.down.bytes < 6_000,
            "an Ed25519 listener sends a P-256 certificate: {outcome:?}"
        );
    }

    #[test]
    fn hybrid_and_ed25519_prefer_nodes_connect_both_ways() {
        for (dialer, listener) in [
            (hybrid(), Keypair::generate_ed25519()),
            (Keypair::generate_ed25519(), hybrid()),
            (hybrid(), hybrid()),
        ] {
            let outcome = dial(
                prefer(dialer),
                prefer(listener),
                &limits(true, CongestionController::Cubic),
                Flight::Forward,
            );
            assert!(outcome.connected, "{outcome:?}");
        }
    }

    #[test]
    fn strict_nodes_refuse_classical_peers_before_connecting() {
        let ed25519_require_kex = || {
            config(
                Keypair::generate_ed25519(),
                PqKexPolicy::Require,
                PqAuthPolicy::Prefer,
            )
        };
        for (dialer_is_strict, dialer, listener) in [
            (false, ed25519_require_kex(), strict(hybrid())),
            (true, strict(hybrid()), ed25519_require_kex()),
        ] {
            let outcome = dial(
                dialer,
                listener,
                &limits(true, CongestionController::Cubic),
                Flight::Forward,
            );
            assert!(!outcome.connected, "{outcome:?}");
            assert!(
                !outcome
                    .listener_events
                    .iter()
                    .any(|event| matches!(event, TransportEvent::Connected { .. })),
                "listener must not emit Connected: {outcome:?}"
            );
            if dialer_is_strict {
                assert!(
                    !outcome
                        .dialer_events
                        .iter()
                        .any(|event| matches!(event, TransportEvent::Connected { .. })),
                    "strict dialer must not emit Connected: {outcome:?}"
                );
            }
            assert!(
                outcome
                    .dialer_events
                    .iter()
                    .any(|event| matches!(event, TransportEvent::Closed { .. })),
                "{outcome:?}"
            );
        }
    }

    /// A lost or reordered head of the listener's ML-DSA-65 flight (and of
    /// the dialer's), under every congestion controller. Losing the first
    /// datagram, which carries the start of the two-packet hybrid
    /// ServerHello, used to stall until the idle timeout; see
    /// `ML_DSA_INITIAL_WINDOW`.
    #[test]
    fn lost_and_reordered_ml_dsa_flights_still_connect() {
        let ed25519_dialer = || {
            config(
                Keypair::generate_ed25519(),
                PqKexPolicy::Require,
                PqAuthPolicy::Prefer,
            )
        };
        let hybrid_listener = || config(hybrid(), PqKexPolicy::Require, PqAuthPolicy::Prefer);
        for controller in [
            CongestionController::Cubic,
            CongestionController::NewReno,
            CongestionController::Bbr,
        ] {
            for validation in [true, false] {
                for policy in [Flight::Reverse, Flight::DropFirst, Flight::DropSecond] {
                    for (dialer_is_hybrid, dialer, listener) in [
                        (true, strict(hybrid()), strict(hybrid())),
                        (false, ed25519_dialer(), hybrid_listener()),
                    ] {
                        let outcome =
                            dial(dialer, listener, &limits(validation, controller), policy);
                        let case = format!("{controller:?} {validation} {policy:?}");
                        assert!(outcome.connected, "{case}: {outcome:?}");
                        assert!(
                            outcome.down.applied,
                            "{case}: the listener's ML-DSA flight was not altered: {outcome:?}"
                        );
                        if dialer_is_hybrid {
                            assert!(
                                outcome.up.applied,
                                "{case}: the dialer's ML-DSA flight was not altered: {outcome:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
