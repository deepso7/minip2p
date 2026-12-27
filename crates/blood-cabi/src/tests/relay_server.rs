//! A relay behind the ABI serving real clients, the relays of a mesh finding
//! each other, and the settings and events of both.

use minip2p::{
    BindError, CircuitByteCounts, CircuitCloseReason, CircuitDirection, CircuitLeg, ConnectOutcome,
    Ed25519Keypair, Endpoint, EndpointEvent, EndpointOptionsError, HybridKeypair,
    MeshRejectionReason, NatConfig, NatEvent, PeerAddr, PeerId, PqAuthPolicy, PqKexPolicy,
    RateLimit, RelayServerAddrSource, RelayServerAddressError, RelayServerAddressErrorKind,
    RelayServerConfig, RelayServerEvent, RelayServerRuntimeError, RelayServerRuntimeErrorKind,
    ReservationCloseReason, ReservationDenialReason, ReservationPolicy, Status as RelayStatus,
};

use super::configured::Config;
use super::*;
use crate::batch::{Kind, Queue, Writer};
use crate::control::{PROTOCOL as PROTOCOL_KEY, SEED};
use crate::lane::Settings;
use crate::portable::{ADDRESS, MTU, PUT_PACKET, SET_CLOCK, TAKE_PACKET};
use crate::relay_server::*;
use crate::transport::LISTEN;
use crate::wire::{Encoder, Reader};

const HOP: &str = "/libp2p/circuit/relay/0.2.0/hop";
/// A HOP message asking for a reservation, with its length before it.
const RESERVE: &[u8] = &[2, 0x08, 0];

fn quic() -> Config {
    Config::default().with(LISTEN, LOOPBACK)
}

fn relay() -> Config {
    quic().with(ENABLE, "")
}

fn code(status: Status) -> i64 {
    status.code().into()
}

fn identity(seed: u8) -> PeerId {
    Ed25519Keypair::from_secret_key_bytes([seed; 32]).peer_id()
}

fn texts(items: &[&str]) -> Vec<u8> {
    let mut out = Encoder::default();
    out.list(items, |out, item| {
        out.str(item);
    });
    out.into_vec()
}

fn mesh(seed: u8, members: &[&str]) -> Vec<u8> {
    mesh_of(&[seed; 32], members)
}

fn mesh_of(seed: &[u8], members: &[&str]) -> Vec<u8> {
    let mut out = Encoder::default();
    out.bytes(seed).option(Some([LOOPBACK]), |out, listen| {
        out.raw(&texts(&listen));
    });
    out.raw(&texts(members));
    out.into_vec()
}

fn mesh_address(node: &Node) -> String {
    let list = node.call(MESH_ADDRESSES, &[], 1024).expect("addresses");
    let mut list = Reader::new(&list);
    let mut addresses = list
        .list(|item| item.str().map(str::to_owned))
        .expect("a list");
    list.end().expect("nothing more");
    assert_eq!(addresses.len(), 1);
    addresses.remove(0)
}

fn is(event: &Event, kind: Kind) -> bool {
    event.kind == kind.0
}

/// The peer id an event starts with.
fn first_peer(event: &Event) -> String {
    let mut fields = Reader::new(&event.payload);
    fields.str().expect("a peer id").to_owned()
}

/// Drives `nodes` until `on` returns true for some event of the node with the
/// index it is given.
fn drive(nodes: &[&Node], mut on: impl FnMut(usize, &Event) -> bool) {
    let mut outer = Outer::over(nodes);
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < GIVE_UP, "never happened");
        let mut done = false;
        for (index, node) in nodes.iter().enumerate() {
            for event in node.drain(64 * 1024) {
                done |= on(index, &event);
            }
        }
        if done {
            return;
        }
        if nodes.iter().all(|node| node.idle()) {
            outer.wait(nodes);
        }
    }
}

#[test]
fn every_limit_reaches_the_relay_and_the_rest_keep_their_defaults() {
    let read = |fields: &[(u16, Vec<u8>)]| {
        let mut config = Encoder::default();
        for (key, value) in fields {
            config.raw(&key.to_le_bytes()).bytes(value);
        }
        Settings::read(config.as_slice()).map(|settings| settings.relay_server.config)
    };
    let default = RelayServerConfig::default;
    assert_eq!(read(&[]).expect("nothing"), None);
    assert_eq!(read(&[(ENABLE, vec![])]).expect("on"), Some(default()));

    let number = |key: u16| (key, u64::from(key).to_le_bytes().to_vec());
    let limit = |key: u16| {
        let mut out = Encoder::default();
        out.bool(true).u32(key.into()).u64(7);
        (key, out.into_vec())
    };
    let bucket = |key: u16| {
        Some(RateLimit {
            capacity: key.into(),
            refill_interval_ms: 7,
        })
    };
    let mut fields: Vec<_> = (MAX_RESERVATIONS..=CONTROL_STREAM_TIMEOUT_MS)
        .map(number)
        .collect();
    fields.extend((RESERVATION_RATE_LIMIT_PER_PEER..=CIRCUIT_RATE_LIMIT_PER_IP).map(limit));
    fields.push(number(MAX_RATE_LIMIT_ENTRIES));
    let expected = RelayServerConfig {
        max_reservations: MAX_RESERVATIONS.into(),
        max_reservations_per_ip: MAX_RESERVATIONS_PER_IP.into(),
        reservation_duration_secs: RESERVATION_DURATION_SECS.into(),
        max_circuits: MAX_CIRCUITS.into(),
        max_circuits_per_peer: MAX_CIRCUITS_PER_PEER.into(),
        max_circuits_per_ip: MAX_CIRCUITS_PER_IP.into(),
        max_circuit_duration_secs: MAX_CIRCUIT_DURATION_SECS.into(),
        max_circuit_bytes: MAX_CIRCUIT_BYTES.into(),
        max_pending_hop_requests_per_connection: MAX_PENDING_HOP_REQUESTS_PER_CONNECTION.into(),
        max_pending_stop_requests_per_connection: MAX_PENDING_STOP_REQUESTS_PER_CONNECTION.into(),
        control_stream_timeout_ms: CONTROL_STREAM_TIMEOUT_MS.into(),
        reservation_rate_limit_per_peer: bucket(RESERVATION_RATE_LIMIT_PER_PEER),
        reservation_rate_limit_per_ip: bucket(RESERVATION_RATE_LIMIT_PER_IP),
        circuit_rate_limit_per_peer: bucket(CIRCUIT_RATE_LIMIT_PER_PEER),
        circuit_rate_limit_per_ip: bucket(CIRCUIT_RATE_LIMIT_PER_IP),
        max_rate_limit_entries: MAX_RATE_LIMIT_ENTRIES.into(),
        mesh: None,
    };
    assert_eq!(read(&fields).expect("all"), Some(expected));

    let one = read(&[(CIRCUIT_RATE_LIMIT_PER_IP, vec![0]), (ENABLE, vec![])]);
    let expected = RelayServerConfig {
        circuit_rate_limit_per_ip: None,
        ..default()
    };
    assert_eq!(one.expect("one"), Some(expected), "a limit enables too");

    let twice = read(&[number(MAX_CIRCUITS), number(MAX_CIRCUITS)]);
    let failure = twice.expect_err("refused");
    assert_eq!(failure.detail, "setting 0x0405: given twice");
    for (key, value) in fields {
        for cut in 0..value.len() {
            let failure = read(&[(key, value[..cut].to_vec())]).expect_err("cut off");
            assert_eq!(failure.status, Status::InvalidArgument);
        }
    }
}

#[test]
fn relay_settings_that_cannot_work_say_why() {
    let refused = |config: Config, text: &str| {
        let (status, message) = config.open().map(|_node| ()).expect_err("refused");
        assert_eq!(status, code(Status::InvalidArgument), "{message}");
        assert!(message.contains(text), "{message:?} has no {text:?}");
    };
    let zero = 0u64.to_le_bytes();
    refused(
        quic().with(RESERVATION_DURATION_SECS, zero),
        "reservation_duration_secs",
    );
    refused(relay().with(ENABLE, [1]), "0x0401");
    refused(relay().with(0x0415, ""), "0x0415");
    refused(relay().with(ANNOUNCE, "nonsense"), "0x0412");
    refused(relay().with(ANNOUNCE, "/ip4/0.0.0.0/tcp/1"), "wildcard");
    let concrete = "/ip4/192.0.2.1/tcp/1";
    refused(quic().with(ANNOUNCE, concrete), "relay server is not");
    refused(quic().with(MESH, mesh(9, &[])), "relay server is not");
    let mut short = Encoder::default();
    short.bytes(&[9; 31]).bool(false).raw(&texts(&[]));
    refused(relay().with(MESH, short.as_slice()), "32 or 64 bytes");
    let limit = |config: Config| config.with(MAX_DIRECTORY_ENTRIES_PER_MEMBER, zero);
    refused(limit(relay()), "needs the mesh setting");
    refused(limit(limit(relay().with(MESH, mesh(9, &[])))), "twice");
    refused(
        limit(quic().with(MESH, mesh(9, &[]))),
        "relay server is not",
    );
    refused(relay().with(MESH, mesh(9, &["nonsense"])), "0x0413");
    let twice = relay().with(MESH, mesh(9, &[])).with(MESH, mesh(9, &[]));
    refused(twice, "twice");
    let own = relay().with(SEED, [9; 32]).with(MESH, mesh(9, &[]));
    refused(own, "must differ");

    let on = |listen: &[&str]| {
        let mut mesh = Encoder::default();
        mesh.bytes(&[9; 32]).bool(true).raw(&texts(listen));
        relay().with(MESH, mesh.raw(&texts(&[])).as_slice())
    };
    refused(on(&[LOOPBACK, "/ip4/127.0.0.2/udp/0/quic-v1"]), "one /ip4");
    refused(on(&[]), "one /ip4");
    let first = relay().open().expect("open");
    let address = String::from_utf8(first.address()).expect("utf-8");
    let (taken, _) = address.split_once("/p2p/").expect("peer id");
    let (status, message, cause) = on(&[taken]).refusal();
    assert_eq!((status, cause), (code(Status::Refused), 0), "{message}");
}

/// A client of the relay at `relay`, over circuits alone.
fn client(relay: &PeerAddr, reservation_policy: ReservationPolicy) -> Endpoint {
    Endpoint::builder()
        .relay(relay.clone())
        .nat_config(NatConfig {
            force_relay: true,
            dcutr: false,
            reservation_policy,
            ..NatConfig::default()
        })
        .listen_on(LOOPBACK)
        .expect("address")
        .bind()
        .expect("client")
}

/// Drives the relay and its clients until `on` returns true.
fn serve(
    relay: &Node,
    clients: &mut [&mut Endpoint],
    mut on: impl FnMut(Option<Event>, Option<EndpointEvent>) -> bool,
) {
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < GIVE_UP, "never happened");
        let mut done = false;
        for event in relay.drain(64 * 1024) {
            done |= on(Some(event), None);
        }
        for client in clients.iter_mut() {
            for event in client.poll().expect("poll") {
                done |= on(None, Some(event));
            }
        }
        if done {
            return;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_client_reserves_and_another_reaches_it_through_the_relay() {
    let relay = relay().open().expect("open");
    let address = String::from_utf8(relay.address()).expect("utf-8");
    let address: PeerAddr = address.parse().expect("an address");

    let mut target = client(&address, ReservationPolicy::Always);
    let target_id = *target.peer_id();
    let (mut accepted, mut held) = (None, None);
    serve(&relay, &mut [&mut target], |ours, theirs| {
        accepted = accepted
            .take()
            .or(ours.filter(|event| is(event, RESERVATION_ACCEPTED)));
        if let Some(EndpointEvent::Nat(NatEvent::RelayReserved {
            expires_unix_secs, ..
        })) = theirs
        {
            held = expires_unix_secs;
        }
        accepted.is_some() && held.is_some()
    });
    let accepted = accepted.expect("accepted");
    assert_eq!((accepted.conn, accepted.stream), (0, NO_STREAM));
    let mut fields = Reader::new(&accepted.payload);
    assert_eq!(fields.str(), Ok(target_id.to_string().as_str()));
    assert_eq!(fields.bool(), Ok(false), "not a renewal");
    assert_eq!(fields.bool(), Ok(true), "the host has a wall clock");
    assert_eq!(fields.u64().ok(), held, "the expiry the client was told");
    fields.end().expect("nothing more");

    let mut dialer = client(&address, ReservationPolicy::Never);
    let dialer_id = *dialer.peer_id();
    dialer.connect(target_id).expect("connect");
    let (mut opened, mut settled) = (None, false);
    serve(&relay, &mut [&mut target, &mut dialer], |ours, theirs| {
        opened = opened
            .take()
            .or(ours.filter(|event| is(event, CIRCUIT_OPENED)));
        if let Some(EndpointEvent::ConnectSettled { outcome, .. }) = theirs {
            assert!(
                matches!(outcome, ConnectOutcome::Connected { .. }),
                "{outcome:?}"
            );
            settled = true;
        }
        opened.is_some() && settled
    });
    let mut ends = Encoder::default();
    ends.str(&dialer_id.to_string())
        .str(&target_id.to_string())
        .bool(false);
    assert_eq!(opened.expect("opened").payload, ends.as_slice());

    drop(dialer);
    let mut closed = None;
    serve(&relay, &mut [&mut target], |ours, _| {
        closed = closed
            .take()
            .or(ours.filter(|event| is(event, CIRCUIT_CLOSED)));
        closed.is_some()
    });
    let closed = closed.expect("closed").payload;
    let counts = closed.strip_prefix(ends.as_slice()).expect("the same ends");
    assert!(u64_at(counts, 0) > 0 && u64_at(counts, 8) > 0);
    assert_eq!(counts.len(), 18);

    drop(target);
    let mut ended = None;
    serve(&relay, &mut [], |ours, _| {
        ended = ended
            .take()
            .or(ours.filter(|event| is(event, RESERVATION_CLOSED)));
        ended.is_some()
    });
    let mut expected = Encoder::default();
    expected.str(&target_id.to_string()).u8(1);
    assert_eq!(ended.expect("ended").payload, expected.as_slice());
}

/// Asks `relay` for a reservation by hand. Returns the event it causes there,
/// and the message the relay answers with.
fn reserve(relay: &Node) -> (Event, Vec<u8>) {
    let client = quic().with(PROTOCOL_KEY, HOP).open().expect("open");
    client.dial(&relay.address());
    let (mut decision, mut answer) = (None, Vec::new());
    drive(&[relay, &client], |index, event| {
        match (index, event.kind) {
            (0, 64 | 65) => decision = Some((event.kind, event.payload.clone())),
            (1, 8) => {
                assert_ne!(event.conn, 0, "{:?}", event.payload);
                client.open_stream(event.conn);
            }
            (1, 2) => {
                let sent = host::send(client.handle, event.conn, event.stream, RESERVE);
                assert_eq!(sent, 3);
            }
            (1, 3) => answer.extend(&event.payload),
            _ => {}
        }
        decision.is_some() && !answer.is_empty()
    });
    let (kind, payload) = decision.expect("decided");
    let event = Event {
        kind,
        conn: 0,
        stream: NO_STREAM,
        payload,
    };
    assert_eq!(first_peer(&event), client.own_id());
    (event, answer)
}

/// Whether a relay's answer has this IPv4 address in it, in its binary form.
fn offers(answer: &[u8], ip: [u8; 4]) -> bool {
    let address = [&[4], ip.as_slice()].concat();
    answer
        .windows(address.len())
        .any(|window| window == address)
}

#[test]
fn a_paused_relay_denies_until_it_resumes_and_bad_calls_change_nothing() {
    let relay = relay()
        .with(ANNOUNCE, "/ip4/192.0.2.9/udp/1/quic-v1")
        .open()
        .expect("open");
    relay.call(SET_ACCEPTING, &[0], 0).expect("pause");
    let bad = Err(code(Status::InvalidArgument));
    assert_eq!(relay.call(SET_ACCEPTING, &[1, 0], 0), bad, "trailing");
    assert_eq!(relay.call(SET_ACCEPTING, &[2], 0), bad);
    let (denied, _) = reserve(&relay);
    assert!(is(&denied, RESERVATION_DENIED));
    let (_, answer) = denied.payload.split_at(denied.payload.len() - 9);
    assert_eq!((u64_at(answer, 0), answer[8]), (200, 0), "refused, paused");
    relay.call(SET_ACCEPTING, &[1], 0).expect("resume");
    let (accepted, answer) = reserve(&relay);
    assert!(is(&accepted, RESERVATION_ACCEPTED));
    assert!(offers(&answer, [192, 0, 2, 9]) && !offers(&answer, [127, 0, 0, 1]));

    let set = |items: &[&str]| relay.call(SET_ANNOUNCE, &texts(items), 0);
    let good = "/ip4/192.0.2.1/tcp/1";
    set(&[good, "/ip4/192.0.2.2/udp/1/quic-v1"]).expect("announce");
    assert_eq!(set(&[good, "/ip4/0.0.0.0/tcp/1"]), bad);
    let error = relay.last_error();
    assert!(error.contains("index 1"), "{error}");
    assert_eq!(set(&["nonsense"]), bad);
    let trailing = [texts(&[good]), vec![0]].concat();
    assert_eq!(relay.call(SET_ANNOUNCE, &trailing, 0), bad);
    let (_, answer) = reserve(&relay);
    let kept = [[192, 0, 2, 1], [192, 0, 2, 2]].map(|ip| offers(&answer, ip));
    assert_eq!(kept, [true; 2], "refused calls keep the last good list");
    assert!(!offers(&answer, [192, 0, 2, 9]));
    set(&[]).expect("its own addresses again");
    let (_, answer) = reserve(&relay);
    assert!(offers(&answer, [127, 0, 0, 1]) && !offers(&answer, [192, 0, 2, 1]));
    assert_eq!(relay.call(0x04ff, &[], 0), bad);
    assert_eq!(relay.last_error(), "unknown operation 0x04ff");

    let plain = quic().open().expect("open");
    let refused = Err(code(Status::Refused));
    assert_eq!(plain.call(SET_ACCEPTING, &[1], 0), refused);
    assert_eq!(plain.last_error(), "relay server is not configured");
    assert_eq!(plain.call(SET_ANNOUNCE, &texts(&[good]), 0), refused);
    assert_eq!(plain.call(MESH_ADDRESSES, &[], 4), Ok(vec![0; 4]));
}

#[test]
fn relays_that_share_an_identity_form_a_mesh_and_others_are_rejected() {
    let node = |public: u8, own: u8, members: &[&str]| {
        relay()
            .with(SEED, [public; 32])
            .with(MESH, mesh(own, members))
            .open()
            .expect("open")
    };
    let first = node(1, 11, &[]);
    let address = mesh_address(&first);
    assert!(address.ends_with(&format!("/p2p/{}", identity(11))));
    let short = first.call(MESH_ADDRESSES, &[], 8);
    assert_eq!(short, Err(code(Status::BufferTooSmall)));
    let bad = Err(code(Status::InvalidArgument));
    assert_eq!(first.call(MESH_ADDRESSES, &[0], 1024), bad);

    let second = node(1, 12, &[&address]);
    let ids = [identity(12).to_string(), identity(11).to_string()];
    let (mut up, mut synced) = ([false; 2], [false; 2]);
    drive(&[&first, &second], |index, event| {
        if is(event, MESH_MEMBER_UP) {
            assert_eq!(event.payload, texts(&[&ids[index]])[4..]);
            up[index] = true;
        }
        if is(event, MESH_MEMBER_SYNCED) {
            assert_eq!(first_peer(event), ids[index]);
            assert_eq!(u64_at(&event.payload, event.payload.len() - 8), 0);
            synced[index] = true;
        }
        up == [true; 2] && synced == [true; 2]
    });

    drop(second);
    drive(&[&first], |_, event| {
        is(event, MESH_MEMBER_DOWN) && first_peer(event) == ids[0]
    });

    let stranger = node(2, 13, &[&address]);
    drive(&[&first, &stranger], |index, event| {
        assert!(!is(event, MESH_MEMBER_UP), "a stranger is no member");
        if index == 0 && is(event, MESH_PEER_REJECTED) {
            assert_eq!(first_peer(event), identity(13).to_string());
            assert_eq!(event.payload.last(), Some(&0), "its proof is wrong");
            return true;
        }
        false
    });
}

#[test]
fn a_member_with_more_peers_than_the_directory_limit_is_reset() {
    let node = |own: u8, limit: u64, members: &[&str]| {
        relay()
            .with(SEED, [1; 32])
            .with(MAX_DIRECTORY_ENTRIES_PER_MEMBER, limit.to_le_bytes())
            .with(MESH, mesh(own, members))
            .open()
            .expect("open")
    };
    let first = node(11, 0, &[]);
    let second = node(12, 1, &[&mesh_address(&first)]);
    let mut synced = [false; 2];
    drive(&[&first, &second], |index, event| {
        synced[index] |= is(event, MESH_MEMBER_SYNCED);
        synced == [true; 2]
    });
    let (accepted, _) = reserve(&second);
    assert!(is(&accepted, RESERVATION_ACCEPTED));
    drive(&[&first, &second], |index, event| {
        if !is(event, RUNTIME_ERROR) {
            return false;
        }
        assert_eq!(index, 0, "only the first has no room");
        let mut fields = Reader::new(&event.payload);
        assert_eq!((fields.u8(), fields.bool()), (Ok(5), Ok(true)));
        assert_eq!(fields.str(), Ok(identity(12).to_string().as_str()));
        let detail = fields.str().expect("why");
        assert!(detail.contains("directory"), "{detail}");
        true
    });
}

#[test]
fn a_hybrid_backbone_identity_joins_a_mesh_and_satisfies_a_post_quantum_policy() {
    let hybrid = [7; 64];
    let hybrid_id = HybridKeypair::from_seed_bytes(hybrid).peer_id().to_string();
    let node = |mesh: Vec<u8>| {
        let config = relay().with(SEED, [1; 32]).with(MESH, mesh);
        config.open().expect("open")
    };
    let first = node(mesh_of(&hybrid, &[]));
    let address = mesh_address(&first);
    assert!(address.ends_with(&format!("/p2p/{hybrid_id}")));
    let second = node(mesh(12, &[&address]));
    let ids = [identity(12).to_string(), hybrid_id];
    let mut up = [false; 2];
    drive(&[&first, &second], |index, event| {
        up[index] |= is(event, MESH_MEMBER_UP) && first_peer(event) == ids[index];
        up == [true; 2]
    });

    let strict = |mesh: Vec<u8>| {
        let mut config = Encoder::default();
        for (key, value) in [(LISTEN, LOOPBACK.as_bytes()), (ENABLE, &[]), (MESH, &mesh)] {
            config.raw(&key.to_le_bytes()).bytes(value);
        }
        let mut settings = Settings::read(config.as_slice()).expect("settings");
        let builder = Endpoint::builder()
            .identity(HybridKeypair::from_seed_bytes([8; 64]))
            .pq_kex_policy(PqKexPolicy::Require)
            .pq_auth_policy(PqAuthPolicy::Require);
        let builder = settings.apply(builder).expect("apply");
        let builder = settings.apply_std(builder).expect("apply");
        builder.bind().map(|_endpoint| ())
    };
    strict(mesh_of(&hybrid, &[])).expect("a hybrid backbone");
    let refused = strict(mesh(12, &[])).expect_err("a classical backbone");
    let expected = EndpointOptionsError::RelayMeshClassicalIdentity;
    assert!(matches!(refused, BindError::Options(error) if error == expected));
}

#[test]
fn a_portable_endpoint_relays_too() {
    let node = |address: &str| {
        Config::default()
            .with(ADDRESS, format!("{address}/24"))
            .with(LISTEN, format!("/ip4/{address}/tcp/4001"))
    };
    for (key, value) in [
        (ANNOUNCE, b"/ip4/10.0.0.1/tcp/1".to_vec()),
        (MESH, mesh(9, &[])),
    ] {
        let refused = node("10.0.0.1").with(ENABLE, "").with(key, value).open();
        let (_, message) = refused.map(|_node| ()).expect_err("refused");
        assert!(message.contains("portable"), "{message}");
    }
    let relay = node("10.0.0.1").with(MAX_CIRCUITS, [0; 8]).open();
    let client = node("10.0.0.2").with(PROTOCOL_KEY, HOP).open();
    let (relay, client) = (relay.expect("open"), client.expect("open"));
    for op in [SET_ANNOUNCE, MESH_ADDRESSES] {
        let refused = relay.call(op, &texts(&[]), 1024);
        assert_eq!(refused, Err(code(Status::InvalidArgument)));
        assert!(relay.last_error().contains("sockets"));
    }
    client.dial(&relay.address());
    let deliver = |from: &Node, to: &Node| loop {
        let packet = from.call(TAKE_PACKET, &[], MTU).expect("take");
        if packet.is_empty() {
            return;
        }
        to.call(PUT_PACKET, &packet, 0).expect("put");
    };
    let mut accepted = None;
    for now in 0..10_000u64 {
        for node in [&relay, &client] {
            node.call(SET_CLOCK, &now.to_le_bytes(), 0).expect("clock");
        }
        for event in client.drain(4096) {
            match event.kind {
                8 => {
                    client.open_stream(event.conn);
                }
                2 => {
                    let sent = host::send(client.handle, event.conn, event.stream, RESERVE);
                    assert_eq!(sent, 3);
                }
                _ => {}
            }
        }
        let events = relay.drain(4096);
        accepted = events
            .into_iter()
            .find(|event| is(event, RESERVATION_ACCEPTED));
        if accepted.is_some() {
            break;
        }
        deliver(&client, &relay);
        deliver(&relay, &client);
    }
    let mut expected = Encoder::default();
    expected.str(&client.own_id()).bool(false).bool(false);
    let accepted = accepted.expect("a reservation, without a wall clock");
    assert_eq!(accepted.payload, expected.as_slice());
}

#[test]
fn every_event_is_written_as_documented() {
    let (a, b, c) = (identity(1), identity(2), identity(3));
    let [ta, tb, tc] = [a, b, c].map(|id| {
        let mut text = Encoder::default();
        text.str(&id.to_string());
        text.into_vec()
    });
    let check = |event: RelayServerEvent, kind: u32, fields: &[&[u8]]| {
        let mut queue = Queue::new();
        push_event(event, &mut queue);
        assert_eq!(queue.len(), 1);
        let mut out = vec![0u8; queue[0].size()];
        assert!(Writer::new(&mut out).record(&mut queue[0]));
        let event = decode(&out).remove(0);
        assert_eq!((event.kind, event.conn, event.stream), (kind, 0, NO_STREAM));
        assert_eq!(event.payload, fields.concat(), "kind {kind}");
    };
    let long = |value: u64| value.to_le_bytes();
    check(
        RelayServerEvent::ReservationAccepted {
            peer_id: a,
            renewed: true,
            expires_unix_secs: Some(9),
        },
        64,
        &[&ta, &[1, 1], &long(9)],
    );
    for (reason, status, tag) in [
        (ReservationDenialReason::Paused, 200, 0),
        (ReservationDenialReason::OverCircuit, 202, 1),
        (ReservationDenialReason::RateLimited, 201, 2),
        (ReservationDenialReason::ReservationLimit, 201, 3),
        (ReservationDenialReason::ResponseNotEncodable, 200, 4),
    ] {
        let event = RelayServerEvent::ReservationDenied {
            peer_id: a,
            status: reason.status(),
            reason,
        };
        check(event, 65, &[&ta, &long(status), &[tag]]);
    }
    for (reason, tag) in [
        (ReservationCloseReason::Expired, 0),
        (ReservationCloseReason::ConnectionClosed, 1),
        (ReservationCloseReason::InternalFailure, 2),
    ] {
        let event = RelayServerEvent::ReservationClosed { peer_id: a, reason };
        check(event, 66, &[&ta, &[tag]]);
    }
    check(
        RelayServerEvent::CircuitDenied {
            source_peer_id: a,
            destination_peer_id: b,
            status: RelayStatus::NoReservation,
        },
        67,
        &[&ta, &tb, &long(204)],
    );
    check(
        RelayServerEvent::CircuitOpened {
            source_peer_id: a,
            destination_peer_id: b,
            via: Some(Box::new(c)),
        },
        68,
        &[&ta, &tb, &[1], &tc],
    );
    let (forth, back) = (
        CircuitDirection::SourceToDestination,
        CircuitDirection::DestinationToSource,
    );
    let (source, destination) = (CircuitLeg::Source, CircuitLeg::Destination);
    for (reason, tags) in [
        (CircuitCloseReason::Eof, [0, 0]),
        (CircuitCloseReason::ByteLimit { direction: back }, [1, 1]),
        (CircuitCloseReason::DurationLimit, [2, 0]),
        (CircuitCloseReason::StreamReset { leg: destination }, [3, 1]),
        (
            CircuitCloseReason::ForwardFailed { direction: forth },
            [4, 0],
        ),
        (CircuitCloseReason::ConnectionClosed { leg: source }, [5, 0]),
        (CircuitCloseReason::InternalFailure, [6, 0]),
    ] {
        let event = RelayServerEvent::CircuitClosed {
            source_peer_id: a,
            destination_peer_id: b,
            bytes: CircuitByteCounts {
                source_to_destination: 5,
                destination_to_source: 6,
            },
            reason,
            via: None,
        };
        check(event, 69, &[&ta, &tb, &[0], &long(5), &long(6), &tags]);
    }
    let conflict = [&[2], ta.as_slice(), &tb].concat();
    for (reason, fields) in [
        (RelayServerAddressErrorKind::Wildcard, vec![0]),
        (RelayServerAddressErrorKind::Circuit, vec![1]),
        (
            RelayServerAddressErrorKind::ConflictingPeerId {
                expected: a,
                found: b,
            },
            conflict,
        ),
        (RelayServerAddressErrorKind::UnsupportedShape, vec![3]),
        (RelayServerAddressErrorKind::MissingCerthash, vec![4]),
        (RelayServerAddressErrorKind::UnexpectedCerthash, vec![5]),
    ] {
        let error = RelayServerAddressError {
            index: 7,
            address: "/ip4/0.0.0.0/tcp/1".parse().expect("an address"),
            reason,
        };
        let source = RelayServerAddrSource::Confirmed;
        let address = [&18u32.to_le_bytes(), b"/ip4/0.0.0.0/tcp/1".as_slice()].concat();
        check(
            RelayServerEvent::AddrsRejected { source, error },
            70,
            &[&[1], &long(7), &address, &fields],
        );
    }
    let source = RelayServerAddrSource::Listener;
    check(RelayServerEvent::AddrsRestored { source }, 71, &[&[0]]);
    check(
        RelayServerEvent::MeshMemberSynced {
            member: a,
            entries: 3,
        },
        72,
        &[&ta, &long(3)],
    );
    check(RelayServerEvent::MeshMemberUp { member: a }, 73, &[&ta]);
    check(RelayServerEvent::MeshMemberDown { member: a }, 74, &[&ta]);
    for (reason, tag) in [
        (MeshRejectionReason::InvalidProof, 0),
        (MeshRejectionReason::MalformedProof, 1),
        (MeshRejectionReason::MalformedAccept, 2),
        (MeshRejectionReason::DuplicateProof, 3),
        (MeshRejectionReason::TimedOut, 4),
    ] {
        let event = RelayServerEvent::MeshPeerRejected { peer_id: a, reason };
        check(event, 75, &[&ta, &[tag]]);
    }
    for (kind, tag) in [
        (RelayServerRuntimeErrorKind::OpenStream, 0),
        (RelayServerRuntimeErrorKind::SendStream, 1),
        (RelayServerRuntimeErrorKind::CloseStream, 2),
        (RelayServerRuntimeErrorKind::ResetStream, 3),
        (RelayServerRuntimeErrorKind::InternalInvariant, 4),
        (RelayServerRuntimeErrorKind::Mesh, 5),
    ] {
        let event = RelayServerEvent::Error(RelayServerRuntimeError {
            kind,
            peer_id: Some(a),
            detail: "no".to_owned(),
        });
        check(event, 76, &[&[tag, 1], &ta, &[2, 0, 0, 0], b"no"]);
    }
}
