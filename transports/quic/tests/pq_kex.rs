//! `QuicNodeConfig::pq_kex` end to end: bind-time validation, and real QUIC
//! handshakes between two `QuicTransport`s through a loopback UDP relay that
//! can count, reorder and drop the dialer's first flight.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use minip2p_core::PeerAddr;
use minip2p_quic::{PqKexPolicy, QuicBindError, QuicLimits, QuicNodeConfig, QuicTransport};
use minip2p_transport::{Transport, TransportEvent};

#[expect(dead_code, reason = "the pair helpers serve the other suites")]
mod common;
use common::{loopback, now, peer_addr};

/// How a relay treats the dialer's first flight: every datagram the dialer
/// sends before the listener has said anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(feature = "pq"),
    expect(dead_code, reason = "only the hybrid first flight is split")
)]
enum FirstFlight {
    /// Forwarded as sent.
    Forward,
    /// Forwarded in reverse order.
    Reverse,
    /// The first datagram is lost; the rest are forwarded.
    DropFirst,
}

/// A loopback UDP relay between one dialer and one listener.
struct Relay {
    socket: UdpSocket,
    listener: SocketAddr,
    dialer: Option<SocketAddr>,
    first_flight: Option<Vec<Vec<u8>>>,
    policy: FirstFlight,
    first_flight_len: usize,
}

impl Relay {
    fn new(listener: SocketAddr, policy: FirstFlight) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind relay");
        socket.set_nonblocking(true).expect("nonblocking");
        Self {
            socket,
            listener,
            dialer: None,
            first_flight: Some(Vec::new()),
            policy,
            first_flight_len: 0,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().expect("relay addr")
    }

    /// Moves every queued datagram on, holding the dialer's first flight
    /// until the dialer has sent all of it.
    fn pump(&mut self) {
        let mut buf = vec![0u8; 65_535];
        let mut dialer_sent = false;
        while let Ok((len, from)) = self.socket.recv_from(&mut buf) {
            let datagram = buf.get(..len).expect("received length").to_vec();
            if from == self.listener {
                if let Some(dialer) = self.dialer {
                    self.socket.send_to(&datagram, dialer).expect("to dialer");
                }
                continue;
            }
            self.dialer = Some(from);
            dialer_sent = true;
            match &mut self.first_flight {
                Some(held) => held.push(datagram),
                None => {
                    self.socket
                        .send_to(&datagram, self.listener)
                        .expect("to listener");
                }
            }
        }
        if !dialer_sent {
            self.release();
        }
    }

    /// Sends the held first flight on, as the policy says.
    fn release(&mut self) {
        let Some(mut held) = self.first_flight.take_if(|held| !held.is_empty()) else {
            return;
        };
        self.first_flight_len = held.len();
        match self.policy {
            FirstFlight::Forward => {}
            FirstFlight::Reverse => held.reverse(),
            FirstFlight::DropFirst => {
                held.remove(0);
            }
        }
        for datagram in held {
            self.socket
                .send_to(&datagram, self.listener)
                .expect("to listener");
        }
    }
}

/// A listener on loopback with `pq_kex` and `limits`.
fn listener(pq_kex: PqKexPolicy, limits: QuicLimits) -> QuicTransport {
    let mut config = QuicNodeConfig::generate().with_limits(limits);
    config.pq_kex = pq_kex;
    let mut listener = loopback(config);
    listener.listen_on_bound_addrs().expect("listen");
    listener
}

/// A dialer on loopback with `pq_kex`.
fn dialer(pq_kex: PqKexPolicy) -> QuicTransport {
    let mut config = QuicNodeConfig::generate();
    config.pq_kex = pq_kex;
    loopback(config)
}

/// What one dial through a relay came to.
struct Outcome {
    connected: bool,
    dialer_events: Vec<TransportEvent>,
    first_flight_len: usize,
}

/// Dials `listener` through a relay applying `policy`, and drives all three
/// until the dialer connects or its connection closes.
fn dial_through_relay(
    dialer: &mut QuicTransport,
    listener: &mut QuicTransport,
    policy: FirstFlight,
) -> Outcome {
    let target = peer_addr(listener);
    let listener_addr = SocketAddr::new(
        "127.0.0.1".parse().expect("ip"),
        target
            .transport()
            .protocols()
            .get(1)
            .and_then(|protocol| match protocol {
                minip2p_core::Protocol::Udp(port) => Some(*port),
                _ => None,
            })
            .expect("udp port"),
    );
    let mut relay = Relay::new(listener_addr, policy);
    let via: PeerAddr = format!(
        "/ip4/127.0.0.1/udp/{}/quic-v1/p2p/{}",
        relay.addr().port(),
        listener.local_peer_id()
    )
    .parse()
    .expect("relay peer addr");
    let id = dialer.dial(&via).expect("dial");
    let mut dialer_events = Vec::new();
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out: {dialer_events:?}"
        );
        dialer_events.extend(dialer.poll(now()).expect("dialer poll"));
        relay.pump();
        listener.poll(now()).expect("listener poll");
        relay.pump();
        let connected = dialer_events
            .iter()
            .any(|event| matches!(event, TransportEvent::Connected { id: c, .. } if *c == id));
        let closed = dialer_events
            .iter()
            .any(|event| matches!(event, TransportEvent::Closed { id: c, .. } if *c == id));
        if connected || closed {
            return Outcome {
                connected,
                dialer_events,
                first_flight_len: relay.first_flight_len,
            };
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn limits(require_address_validation: bool) -> QuicLimits {
    QuicLimits {
        require_address_validation,
        ..QuicLimits::default()
    }
}

#[cfg(not(feature = "pq"))]
#[test]
fn require_without_the_pq_feature_is_refused_before_binding() {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("reserve a port");
    let port = socket.local_addr().expect("addr").port();
    drop(socket);
    let mut config = QuicNodeConfig::generate();
    config.pq_kex = PqKexPolicy::Require;
    let addr = format!("/ip4/127.0.0.1/udp/{port}/quic-v1")
        .parse()
        .expect("multiaddr");
    let result = QuicTransport::bind(config, &[addr]);
    assert!(
        matches!(
            result,
            Err(QuicBindError::PqPolicy(
                minip2p_quic::PqPolicyError::NotCompiledIn
            ))
        ),
        "{:?}",
        result.err()
    );
    UdpSocket::bind(("127.0.0.1", port)).expect("the port was never bound");
}

#[test]
fn the_policy_is_checked_before_the_addresses() {
    let mut config = QuicNodeConfig::generate();
    config.pq_kex = PqKexPolicy::Require;
    let result = QuicTransport::bind(config, &[]);
    if cfg!(feature = "pq") {
        assert!(
            matches!(result, Err(QuicBindError::AddressFamilies { count: 0 })),
            "{:?}",
            result.err()
        );
    } else {
        assert!(
            matches!(result, Err(QuicBindError::PqPolicy(_))),
            "{:?}",
            result.err()
        );
    }
}

#[test]
fn classical_policies_connect() {
    for validation in [true, false] {
        let mut listener = listener(PqKexPolicy::Classical, limits(validation));
        let mut dialer = dialer(PqKexPolicy::Classical);
        let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::Forward);
        assert!(outcome.connected, "{:?}", outcome.dialer_events);
        assert_eq!(
            outcome.first_flight_len, 1,
            "a classical ClientHello fits one datagram"
        );
    }
}

#[cfg(feature = "pq")]
mod pq {
    use super::*;
    use minip2p_transport::ConnectionCloseReason;

    #[test]
    fn prefer_and_prefer_connect_with_a_split_initial() {
        for validation in [true, false] {
            let mut listener = listener(PqKexPolicy::Prefer, limits(validation));
            let mut dialer = dialer(PqKexPolicy::Prefer);
            let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::Forward);
            assert!(
                outcome.connected,
                "{validation}: {:?}",
                outcome.dialer_events
            );
            assert_eq!(
                outcome.first_flight_len, 2,
                "the hybrid ClientHello spans two Initial datagrams"
            );
        }
    }

    #[test]
    fn a_reordered_split_initial_still_connects() {
        for validation in [true, false] {
            let mut listener = listener(PqKexPolicy::Require, limits(validation));
            let mut dialer = dialer(PqKexPolicy::Require);
            let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::Reverse);
            assert!(
                outcome.connected,
                "{validation}: {:?}",
                outcome.dialer_events
            );
            assert_eq!(outcome.first_flight_len, 2);
        }
    }

    #[test]
    fn a_lost_initial_datagram_is_retransmitted() {
        for validation in [true, false] {
            let mut listener = listener(PqKexPolicy::Require, limits(validation));
            let mut dialer = dialer(PqKexPolicy::Require);
            let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::DropFirst);
            assert!(
                outcome.connected,
                "{validation}: {:?}",
                outcome.dialer_events
            );
            assert_eq!(outcome.first_flight_len, 2);
        }
    }

    #[test]
    fn prefer_and_classical_connect_both_ways() {
        for (dialing, listening) in [
            (PqKexPolicy::Prefer, PqKexPolicy::Classical),
            (PqKexPolicy::Classical, PqKexPolicy::Prefer),
        ] {
            let mut listener = listener(listening, limits(true));
            let mut dialer = dialer(dialing);
            let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::Forward);
            assert!(
                outcome.connected,
                "{dialing:?} -> {listening:?}: {:?}",
                outcome.dialer_events
            );
        }
    }

    #[test]
    fn require_and_prefer_connect_both_ways() {
        for (dialing, listening) in [
            (PqKexPolicy::Require, PqKexPolicy::Prefer),
            (PqKexPolicy::Prefer, PqKexPolicy::Require),
        ] {
            let mut listener = listener(listening, limits(true));
            let mut dialer = dialer(dialing);
            let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::Forward);
            assert!(
                outcome.connected,
                "{dialing:?} -> {listening:?}: {:?}",
                outcome.dialer_events
            );
        }
    }

    #[test]
    fn require_and_classical_never_connect() {
        for (dialing, listening) in [
            (PqKexPolicy::Require, PqKexPolicy::Classical),
            (PqKexPolicy::Classical, PqKexPolicy::Require),
        ] {
            let mut listener = listener(listening, limits(true));
            let mut dialer = dialer(dialing);
            let outcome = dial_through_relay(&mut dialer, &mut listener, FirstFlight::Forward);
            assert!(
                !outcome.connected,
                "{dialing:?} -> {listening:?}: {:?}",
                outcome.dialer_events
            );
            assert!(
                outcome.dialer_events.iter().any(|event| matches!(
                    event,
                    TransportEvent::Closed {
                        reason: ConnectionCloseReason::Error(_)
                            | ConnectionCloseReason::Remote { .. },
                        ..
                    }
                )),
                "{dialing:?} -> {listening:?}: {:?}",
                outcome.dialer_events
            );
        }
    }
}
