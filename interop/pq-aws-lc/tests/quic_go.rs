//! `X25519MLKEM768` between `QuicTransport` and quic-go (Go's
//! `crypto/tls`), in both directions, through the `go/` program.
//!
//! Ignored by default: they need Go 1.26+ and fetch the quic-go module on
//! first run. Run with `cargo test -- --ignored`.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use minip2p_core::platform::{Clock, StdClock};
use minip2p_identity::Ed25519Keypair;
use minip2p_quic::{PqKexPolicy, QuicNodeConfig, QuicTransport};
use minip2p_transport::{Transport, TransportEvent};

/// Starts the Go peer with `args`; its stdout lines arrive on the receiver.
fn go_peer(args: &[&str]) -> (Child, Receiver<String>, JoinHandle<()>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("go");
    let mut child = Command::new("go")
        .arg("run")
        .arg(".")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn `go run` (is Go 1.26+ installed?)");
    let stdout = child.stdout.take().expect("stdout");
    let (lines, received) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    (child, received, reader)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Polls `transport` until the Go peer exits, returning its output.
fn drive_until_exit(
    transport: &mut QuicTransport,
    child: &mut Child,
    lines: &Receiver<String>,
    reader: JoinHandle<()>,
) -> (Vec<TransportEvent>, Vec<String>) {
    let mut clock = StdClock::new();
    let mut events = Vec::new();
    let mut output = Vec::new();
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(180),
            "timed out: {events:?} {output:?}"
        );
        events.extend(transport.poll(clock.now()).expect("poll"));
        output.extend(lines.try_iter());
        if let Some(status) = child.try_wait().expect("wait") {
            let _ = reader.join();
            output.extend(lines.try_iter());
            assert!(status.success(), "go peer failed: {output:?} {events:?}");
            return (events, output);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn require_config() -> QuicNodeConfig {
    let mut config = QuicNodeConfig::generate();
    config.pq_kex = PqKexPolicy::Require;
    config
}

#[test]
#[ignore = "needs Go 1.26+ and the quic-go module"]
fn quic_go_dials_a_require_webtransport_listener() {
    let addr = "/ip4/127.0.0.1/udp/0/quic-v1/webtransport"
        .parse()
        .expect("multiaddr");
    let mut listener = QuicTransport::bind(require_config(), &[addr]).expect("bind");
    let bound = listener.listen_on_bound_addrs().expect("listen");
    let port = bound
        .first()
        .and_then(|addr| match addr.protocols().get(1) {
            Some(minip2p_core::Protocol::Udp(port)) => Some(*port),
            _ => None,
        })
        .expect("udp port");
    let (mut child, lines, reader) = go_peer(&["dial", &format!("127.0.0.1:{port}")]);
    let (_, output) = drive_until_exit(&mut listener, &mut child, &lines, reader);
    assert!(
        output.iter().any(|line| line == "group X25519MLKEM768"),
        "{output:?}"
    );
}

#[test]
#[ignore = "needs Go 1.26+ and the quic-go module"]
fn a_require_dialer_reaches_a_quic_go_listener() {
    let keypair = Ed25519Keypair::generate();
    let (cert, key) = minip2p_tls::generate_certificate(&keypair).expect("certificate");
    let (mut child, lines, reader) = go_peer(&["listen", &hex(&cert), &hex(&key)]);
    let port = loop {
        let line = lines
            .recv_timeout(Duration::from_secs(180))
            .expect("the go peer to listen");
        if let Some(port) = line.strip_prefix("listening ") {
            break port.parse::<u16>().expect("port");
        }
    };
    let addr = "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("multiaddr");
    let mut dialer = QuicTransport::bind(require_config(), &[addr]).expect("bind");
    let target = format!(
        "/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{}",
        keypair.peer_id()
    )
    .parse()
    .expect("peer addr");
    let id = dialer.dial(&target).expect("dial");
    let (events, output) = drive_until_exit(&mut dialer, &mut child, &lines, reader);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TransportEvent::Connected { id: c, .. } if *c == id)),
        "{events:?}"
    );
    assert!(
        output.iter().any(|line| line == "group X25519MLKEM768"),
        "{output:?}"
    );
}
