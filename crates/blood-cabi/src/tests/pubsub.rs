//! Gossipsub settings, operations and events.

use minip2p::{Ed25519Keypair, GossipsubError, GossipsubEvent};

use super::configured::Config;
use super::*;
use crate::batch::{Queue, Writer};
use crate::control::{NEXT_RECORD, SEED};
use crate::portable::{ADDRESS, MTU, PUT_PACKET, SET_CLOCK, TAKE_PACKET};
use crate::pubsub::{
    CONFIG, DONE, ENABLE, MESSAGE, OUTBOUND_FAILURE, PEER_SUBSCRIBED, PEER_UNSUBSCRIBED,
    PROTOCOL_VIOLATION, PUBLISH, SUBSCRIBE, UNSUBSCRIBE, answer, push_event,
};
use crate::transport::LISTEN;
use crate::wire::{Encoder, Reader};

const TOPIC: &str = "news";
const FIELDS: usize = 24;
const FLAGS: [usize; 2] = [22, 23];

/// The value of [`CONFIG`] with these fields, by position, and no others.
fn fields(given: &[(usize, u64)]) -> Vec<u8> {
    let mut out = Encoder::default();
    for index in 0..FIELDS {
        let value = given.iter().find(|(at, _)| *at == index);
        out.option(value, |out, (_, value)| {
            if FLAGS.contains(&index) {
                out.bool(*value == 1);
            } else {
                out.u64(*value);
            }
        });
    }
    out.into_vec()
}

fn quic() -> Config {
    Config::default().with(LISTEN, LOOPBACK)
}

fn topic(name: &str) -> Vec<u8> {
    let mut input = Encoder::default();
    input.str(name);
    input.into_vec()
}

fn message(name: &str, data: &[u8]) -> Vec<u8> {
    let mut input = Encoder::default();
    input.str(name).bytes(data);
    input.into_vec()
}

/// The code and text of a refusal.
fn refusal(node: &Node, op: u32, input: &[u8]) -> (u8, String) {
    let result = node.call(op, input, 256).expect("a typed refusal");
    let mut result = Reader::new(&result);
    let refusal = (
        result.u8().expect("code"),
        result.str().expect("text").to_owned(),
    );
    result.end().expect("nothing more");
    refusal
}

fn code(status: Status) -> i64 {
    status.code().into()
}

/// The fields of a [`MESSAGE`]: author, topics, data, sequence number, signed.
fn read_message(event: &Event) -> (String, Vec<String>, Vec<u8>, Vec<u8>, bool) {
    assert_eq!((event.conn, event.stream), (0, NO_STREAM));
    let mut fields = Reader::new(&event.payload);
    let read = (
        fields.str().expect("from").to_owned(),
        fields
            .list(|item| item.str().map(str::to_owned))
            .expect("topics"),
        fields.bytes().expect("data").to_vec(),
        fields.bytes().expect("seqno").to_vec(),
        fields.bool().expect("signed"),
    );
    fields.end().expect("nothing more");
    read
}

fn names(event: &Event, peer: &str, text: &str) -> bool {
    let mut fields = Reader::new(&event.payload);
    let same = fields.str() == Ok(peer) && fields.str() == Ok(text);
    same && fields.is_empty()
}

/// Drives two connected QUIC nodes until `on` returns true for an event of
/// the `true` (first) or `false` (second) one.
fn drive(nodes: [&Node; 2], mut on: impl FnMut(bool, &Event) -> bool) {
    let mut outer = Outer::over(&nodes);
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < GIVE_UP, "never happened");
        let mut done = false;
        for (index, node) in nodes.iter().enumerate() {
            for event in node.drain(256 * 1024) {
                done |= on(index == 0, &event);
            }
        }
        if done {
            return;
        }
        if nodes.iter().all(|node| node.idle()) {
            outer.wait(&nodes);
        }
    }
}

#[test]
fn a_message_larger_than_the_batch_arrives_whole_and_subscriptions_end() {
    let publisher = quic().with(ENABLE, "").open().expect("open");
    let subscriber = quic().with(CONFIG, fields(&[])).open().expect("open");
    let nodes = [&publisher, &subscriber];
    let subscribe = topic(TOPIC);
    assert_eq!(
        subscriber.call(SUBSCRIBE, &subscribe, 1),
        Err(code(Status::BufferTooSmall))
    );
    let newly = subscriber.call(SUBSCRIBE, &subscribe, 2);
    assert_eq!(newly, Ok(vec![DONE, 1]), "the short call changed nothing");
    let again = subscriber.call(SUBSCRIBE, &subscribe, 2);
    assert_eq!(again, Ok(vec![DONE, 0]));

    publisher.dial(&subscriber.address());
    let id = subscriber.own_id();
    drive(nodes, |first, event| {
        first && event.kind == PEER_SUBSCRIBED.0 && names(event, &id, TOPIC)
    });

    let data: Vec<u8> = (0..60_000u32).map(|n| (n % 251) as u8).collect();
    let publish = message(TOPIC, &data);
    assert_eq!(
        publisher.call(PUBLISH, &publish, 0),
        Err(code(Status::BufferTooSmall))
    );
    assert_eq!(publisher.call(PUBLISH, &publish, 1), Ok(vec![DONE]));

    let mut outer = Outer::over(&nodes);
    let started = Instant::now();
    let mut small = [0; MIN_BATCH];
    let batch = loop {
        assert!(started.elapsed() < GIVE_UP, "never arrived");
        publisher.drain(4096);
        let len = host::poll_batch(subscriber.handle, &mut small[..]);
        if len == Status::BufferTooSmall.code() {
            let size = subscriber.call(NEXT_RECORD, &[], 8).expect("its size");
            let size = usize::try_from(u64_at(&size, 0)).expect("a small size");
            assert!(size > data.len());
            break read_out(size, |out| host::poll_batch(subscriber.handle, out)).expect("fits");
        }
        assert!(len >= 0);
        if len == 0 && publisher.idle() && subscriber.idle() {
            outer.wait(&nodes);
        }
    };
    let events = decode(&batch);
    assert_eq!((events.len(), events[0].kind), (1, MESSAGE.0));
    let (from, topics, received, seqno, signed) = read_message(&events[0]);
    assert_eq!((from, signed), (publisher.own_id(), true));
    assert_eq!(topics, [TOPIC]);
    assert!(received == data, "the data differs");
    assert_eq!(seqno.len(), 8);

    let publish = message(TOPIC, b"");
    assert_eq!(publisher.call(PUBLISH, &publish, 1), Ok(vec![DONE]));
    drive(nodes, |first, event| {
        if first || event.kind != MESSAGE.0 {
            return false;
        }
        assert!(read_message(event).2.is_empty(), "sent twice");
        true
    });

    let gone = subscriber.call(UNSUBSCRIBE, &subscribe, 2);
    assert_eq!(gone, Ok(vec![DONE, 1]));
    let again = subscriber.call(UNSUBSCRIBE, &subscribe, 2);
    assert_eq!(again, Ok(vec![DONE, 0]));
    drive(nodes, |first, event| {
        first && event.kind == PEER_UNSUBSCRIBED.0 && names(event, &id, TOPIC)
    });
}

#[test]
fn a_portable_endpoint_publishes_on_the_callers_clock() {
    let node = |address: &str| {
        Config::default()
            .with(ADDRESS, format!("{address}/24"))
            .with(LISTEN, format!("/ip4/{address}/tcp/4001"))
            .with(ENABLE, "")
            .open()
            .expect("open")
    };
    let nodes = [node("10.0.0.1"), node("10.0.0.2")];
    let [publisher, subscriber] = &nodes;
    let subscribed = subscriber.call(SUBSCRIBE, &topic(TOPIC), 2);
    assert_eq!(subscribed, Ok(vec![DONE, 1]));
    publisher.dial(&subscriber.address());
    let data = vec![7; 20_000];
    let mut received = None;
    for now in 0..30_000u64 {
        for node in &nodes {
            node.call(SET_CLOCK, &now.to_le_bytes(), 0).expect("clock");
        }
        for event in publisher.drain(64 * 1024) {
            if event.kind == PEER_SUBSCRIBED.0 {
                let sent = publisher.call(PUBLISH, &message(TOPIC, &data), 1);
                assert_eq!(sent, Ok(vec![DONE]));
            }
        }
        for event in subscriber.drain(64 * 1024) {
            if event.kind == MESSAGE.0 {
                received = Some(read_message(&event));
            }
        }
        for (from, to) in [(publisher, subscriber), (subscriber, publisher)] {
            loop {
                let packet = from.call(TAKE_PACKET, &[], MTU).expect("take");
                if packet.is_empty() {
                    break;
                }
                to.call(PUT_PACKET, &packet, 0).expect("put");
            }
        }
        if received.is_some() {
            break;
        }
    }
    let (from, _, got, _, _) = received.expect("never arrived");
    assert_eq!(from, publisher.own_id());
    assert!(got == data, "the data differs");
}

#[test]
fn every_refusal_has_its_own_code_and_text() {
    let without = quic().open().expect("open");
    for (op, input) in [
        (SUBSCRIBE, topic(TOPIC)),
        (UNSUBSCRIBE, topic(TOPIC)),
        (PUBLISH, message(TOPIC, b"")),
    ] {
        let (code, text) = refusal(&without, op, &input);
        assert_eq!(code, 1);
        assert!(text.contains("not enabled"), "{text}");
    }

    let node = quic().with(ENABLE, "").open().expect("open");
    let long = "x".repeat(1025);
    assert_eq!(refusal(&node, SUBSCRIBE, &topic("")).0, 3);
    assert_eq!(refusal(&node, SUBSCRIBE, &topic(&long)).0, 4);
    assert_eq!(refusal(&node, PUBLISH, &message("", b"")).0, 3);
    assert_eq!(refusal(&node, PUBLISH, &message(&long, b"")).0, 4);
    let large = message(TOPIC, &[0; 65_536]);
    let (too_large, text) = refusal(&node, PUBLISH, &large);
    assert_eq!(too_large, 5);
    assert_eq!(text, "message exceeds the maximum RPC size");
    assert_eq!(
        node.call(PUBLISH, &large, 4),
        Err(code(Status::BufferTooSmall))
    );

    let mut reserved = Encoder::default();
    let result = answer::<()>(Err(GossipsubError::DiscoveryTopicReserved), &mut reserved);
    assert_eq!(result, Ok(None));
    assert_eq!(reserved.as_slice().first(), Some(&2));

    let malformed = Err(code(Status::InvalidArgument));
    let trailing = [topic(TOPIC), vec![0]].concat();
    assert_eq!(node.call(SUBSCRIBE, &trailing, 2), malformed);
    let fresh = node.call(SUBSCRIBE, &topic(TOPIC), 2);
    assert_eq!(fresh, Ok(vec![DONE, 1]), "the malformed call changed none");
    assert_eq!(node.call(PUBLISH, &topic(TOPIC), 1), malformed);
    assert_eq!(node.call(SUBSCRIBE, &[1, 0, 0, 0, 0xff], 2), malformed);
    assert_eq!(node.call(0x05ff, &[], 2), malformed);
    assert_eq!(node.last_error(), "unknown operation 0x05ff");
}

#[test]
fn an_undriven_endpoint_refuses_to_queue_without_limit() {
    let publisher = quic().with(CONFIG, fields(&[(18, 1)])).open();
    let publisher = publisher.expect("open");
    let subscriber = quic().with(ENABLE, "").open().expect("open");
    subscriber
        .call(SUBSCRIBE, &topic(TOPIC), 2)
        .expect("subscribe");
    publisher.dial(&subscriber.address());
    drive([&publisher, &subscriber], |first, event| {
        first && event.kind == PEER_SUBSCRIBED.0
    });
    let publish = message(TOPIC, &[1; 60_000]);
    let refused = (0..1000)
        .map(|_| publisher.call(PUBLISH, &publish, 256).expect("publish"))
        .find(|result| result != &[DONE]);
    assert_eq!(refused.expect("never full").first(), Some(&6));
    drive([&publisher, &subscriber], |_, _| {
        publisher.call(PUBLISH, &publish, 256) == Ok(vec![DONE])
    });
}

/// A refused value names its field, which shows that each is where it belongs.
#[test]
fn every_config_field_reaches_the_endpoint_under_its_own_name() {
    let refused = |given: &[(usize, u64)]| {
        let opened = quic().with(CONFIG, fields(given)).open().map(|_node| ());
        let (status, text) = opened.expect_err("refused");
        assert_eq!(status, code(Status::InvalidArgument), "{text}");
        text
    };
    for (given, field) in [
        (&[(0, 3)][..], "d_low"),
        (&[(1, 0)], "d_low"),
        (&[(2, 5)], "d_high"),
        (&[(4, 0)], "heartbeat_interval_ms"),
        (&[(5, 2)], "mcache_gossip"),
        (&[(6, 0)], "mcache_gossip"),
        (&[(7, 0)], "max_mcache_messages"),
        (&[(9, 0)], "prune_backoff_ms"),
        (&[(10, 3_600_001)], "max_backoff_ms"),
        (&[(11, 59_999)], "max_backoff_ms"),
        (&[(12, 0)], "max_ihave_length"),
        (&[(13, 0)], "max_ihave_messages_per_heartbeat"),
        (&[(14, 0)], "max_iwant_ids_per_heartbeat"),
        (&[(15, 0)], "max_iwant_serves_per_heartbeat"),
        (&[(16, 0)], "seen_ttl_ms"),
        (&[(17, 0)], "max_seen_messages"),
        (&[(18, 0)], "max_pending_per_peer"),
        (&[(19, 0)], "max_topics_per_peer"),
        (&[(20, 0)], "max_inbound_streams_per_peer"),
        (&[(21, 0)], "send_timeout_ms"),
        (&[(23, 1)], "require_pq_auth"),
    ] {
        let text = refused(given);
        assert!(text.contains(&format!("`{field}`")), "{given:?}: {text}");
    }
    for given in [[(3, 0)], [(8, 0)], [(22, 1)]] {
        let opened = quic().with(CONFIG, fields(&given)).open().map(|_node| ());
        assert_eq!(opened, Ok(()), "{given:?}");
    }

    let whole = fields(&[]);
    for value in [&whole[1..], &[whole.as_slice(), &[0]].concat()] {
        let opened = quic().with(CONFIG, value).open().map(|_node| ());
        let (_, text) = opened.expect_err("malformed");
        assert_eq!(text, "setting 0x0502: malformed input");
    }
    let twice = quic().with(CONFIG, &whole).with(CONFIG, &whole);
    let (_, text) = twice.open().map(|_node| ()).expect_err("twice");
    assert_eq!(text, "setting 0x0502: given twice");
    let both = quic().with(CONFIG, fields(&[(0, 3)])).with(ENABLE, "");
    let (_, text) = both.open().map(|_node| ()).expect_err("the config counts");
    assert!(text.contains("`d_low`"), "{text}");
}

#[test]
fn failures_and_violations_name_the_peer_and_the_reason() {
    let node = quic().with(SEED, [9; 32]).open().expect("open");
    let peer = Ed25519Keypair::from_secret_key_bytes([9; 32]).peer_id();
    let reason = "because".to_owned();
    let mut queue = Queue::new();
    push_event(
        GossipsubEvent::OutboundFailure {
            peer,
            reason: reason.clone(),
        },
        &mut queue,
    );
    push_event(
        GossipsubEvent::ProtocolViolation { peer, reason },
        &mut queue,
    );
    let mut out = [0u8; 512];
    let mut writer = Writer::new(&mut out);
    for record in &mut queue {
        assert!(writer.record(record));
    }
    let len = writer.written();
    let events = decode(&out[..len]);
    let kinds: Vec<u32> = events.iter().map(|event| event.kind).collect();
    assert_eq!(kinds, [OUTBOUND_FAILURE.0, PROTOCOL_VIOLATION.0]);
    for event in &events {
        assert!(names(event, &node.own_id(), "because"));
    }
}
