//! Gossipsub: keys and operations `0x05xx`, event kinds 80 to 95.

use minip2p::{
    EndpointBuilder, GossipsubConfig, GossipsubError, GossipsubEvent, PublishError, TopicError,
};

use crate::batch::{Kind, Queue, Record};
use crate::host::{Host, HostPlatform};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Reader};

/// Turns Gossipsub on, with the defaults unless [`CONFIG`] is there too. No
/// value.
pub(crate) const ENABLE: u16 = 0x0501;
/// Turns Gossipsub on with every field of [`GossipsubConfig`], in the order
/// [`read_config`] reads them. Each is optional; one left out has its default.
pub(crate) const CONFIG: u16 = 0x0502;

/// `topic: str`. Returns an [`answer`] and, after [`DONE`], a `bool`: whether
/// the topic was not subscribed before.
pub(crate) const SUBSCRIBE: u32 = 0x0501;
/// `topic: str`. Returns an [`answer`] and, after [`DONE`], a `bool`: whether
/// the topic was subscribed before.
pub(crate) const UNSUBSCRIBE: u32 = 0x0502;
/// `topic: str, data: bytes`. Returns an [`answer`].
pub(crate) const PUBLISH: u32 = 0x0503;

/// The first byte of an operation's result when it did what it was asked.
pub(crate) const DONE: u8 = 0;

/// `from: str, topics: [str], data: bytes, seqno: bytes, signed: bool`.
pub(crate) const MESSAGE: Kind = Kind(80);
/// `peer: str, topic: str`.
pub(crate) const PEER_SUBSCRIBED: Kind = Kind(81);
/// `peer: str, topic: str`.
pub(crate) const PEER_UNSUBSCRIBED: Kind = Kind(82);
/// `peer: str, reason: str`.
pub(crate) const OUTBOUND_FAILURE: Kind = Kind(83);
/// `peer: str, reason: str`.
pub(crate) const PROTOCOL_VIOLATION: Kind = Kind(84);

#[derive(Default)]
pub(crate) struct Pubsub {
    enabled: bool,
    config: Option<GossipsubConfig>,
}

impl Lane for Pubsub {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            ENABLE => {
                self.enabled = true;
                Ok(())
            }
            CONFIG if self.config.is_some() => Err(Failure::invalid("given twice")),
            CONFIG => {
                self.config = Some(read_config(value)?);
                Ok(())
            }
            _ => Err(Failure::invalid("unknown setting")),
        }
    }

    fn apply<K>(&mut self, builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        Ok(match self.config.take() {
            Some(config) => builder.gossipsub_config(config),
            None if self.enabled => builder.gossipsub(),
            None => builder,
        })
    }

    fn call<P: HostPlatform>(
        host: &mut Host<P>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            SUBSCRIBE | UNSUBSCRIBE => {
                let topic = input.str()?;
                input.end()?;
                out.reserve(2)?;
                let changed = if op == SUBSCRIBE {
                    host.endpoint.subscribe(topic)
                } else {
                    host.endpoint.unsubscribe(topic)
                };
                if let Some(changed) = answer(changed, &mut out.fields)? {
                    out.fields.bool(changed);
                }
            }
            PUBLISH => {
                let (topic, data) = (input.str()?, input.bytes()?);
                input.end()?;
                out.reserve(1)?;
                answer(host.endpoint.publish(topic, data), &mut out.fields)?;
            }
            _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
        Ok(())
    }
}

/// Reads the fields in the order Rust declares them.
fn read_config(value: &mut Reader<'_>) -> Result<GossipsubConfig, Failure> {
    let mut config = GossipsubConfig::default();
    size(value, &mut config.d)?;
    size(value, &mut config.d_low)?;
    size(value, &mut config.d_high)?;
    size(value, &mut config.d_lazy)?;
    millis(value, &mut config.heartbeat_interval_ms)?;
    size(value, &mut config.mcache_len)?;
    size(value, &mut config.mcache_gossip)?;
    size(value, &mut config.max_mcache_messages)?;
    millis(value, &mut config.fanout_ttl_ms)?;
    millis(value, &mut config.prune_backoff_ms)?;
    millis(value, &mut config.unsubscribe_backoff_ms)?;
    millis(value, &mut config.max_backoff_ms)?;
    size(value, &mut config.max_ihave_length)?;
    size(value, &mut config.max_ihave_messages_per_heartbeat)?;
    size(value, &mut config.max_iwant_ids_per_heartbeat)?;
    size(value, &mut config.max_iwant_serves_per_heartbeat)?;
    millis(value, &mut config.seen_ttl_ms)?;
    size(value, &mut config.max_seen_messages)?;
    size(value, &mut config.max_pending_per_peer)?;
    size(value, &mut config.max_topics_per_peer)?;
    size(value, &mut config.max_inbound_streams_per_peer)?;
    millis(value, &mut config.send_timeout_ms)?;
    flag(value, &mut config.allow_unsigned)?;
    flag(value, &mut config.require_pq_auth)?;
    Ok(config)
}

fn size(value: &mut Reader<'_>, field: &mut usize) -> Result<(), Failure> {
    if value.bool()? {
        *field = usize::try_from(value.u64()?).map_err(Failure::invalid)?;
    }
    Ok(())
}

fn millis(value: &mut Reader<'_>, field: &mut u64) -> Result<(), Failure> {
    if value.bool()? {
        *field = value.u64()?;
    }
    Ok(())
}

fn flag(value: &mut Reader<'_>, field: &mut bool) -> Result<(), Failure> {
    if value.bool()? {
        *field = value.bool()?;
    }
    Ok(())
}

/// Starts an operation's result: [`DONE`], or why Gossipsub refused, as a
/// code and a `str`. A refused operation has changed nothing, so asking again
/// with more room for the text is safe.
pub(crate) fn answer<T>(
    result: Result<T, GossipsubError>,
    fields: &mut Encoder,
) -> Result<Option<T>, Failure> {
    let error = match result {
        Ok(value) => {
            fields.u8(DONE);
            return Ok(Some(value));
        }
        Err(GossipsubError::Driver(error)) => return Err(error.into()),
        Err(error) => error,
    };
    let code = match &error {
        GossipsubError::NotEnabled => 1,
        GossipsubError::DiscoveryTopicReserved => 2,
        GossipsubError::Topic(topic) | GossipsubError::Publish(PublishError::Topic(topic)) => {
            match topic {
                TopicError::Empty => 3,
                TopicError::TooLong => 4,
            }
        }
        GossipsubError::Publish(PublishError::TooLarge) => 5,
        GossipsubError::Publish(PublishError::Backpressure) => 6,
        GossipsubError::Publish(PublishError::Signing(_)) => 7,
        GossipsubError::Driver(_) => return Err(Failure::refused(error)),
    };
    fields.u8(code).str(&error.to_string());
    Ok(None)
}

/// Queues what the ABI reports for `event`. None is about a connection: a
/// message comes from its author, and the rest outlive theirs.
pub(crate) fn push_event(event: GossipsubEvent, queue: &mut Queue) {
    let mut fields = Encoder::default();
    let kind = match event {
        GossipsubEvent::Message {
            from,
            topics,
            data,
            seqno,
            signed,
        } => {
            fields
                .str(&from.to_string())
                .list(&topics, |out, topic| {
                    out.str(topic);
                })
                .bytes(&data)
                .bytes(&seqno)
                .bool(signed);
            MESSAGE
        }
        GossipsubEvent::PeerSubscribed { peer, topic } => {
            fields.str(&peer.to_string()).str(&topic);
            PEER_SUBSCRIBED
        }
        GossipsubEvent::PeerUnsubscribed { peer, topic } => {
            fields.str(&peer.to_string()).str(&topic);
            PEER_UNSUBSCRIBED
        }
        GossipsubEvent::OutboundFailure { peer, reason } => {
            fields.str(&peer.to_string()).str(&reason);
            OUTBOUND_FAILURE
        }
        GossipsubEvent::ProtocolViolation { peer, reason } => {
            fields.str(&peer.to_string()).str(&reason);
            PROTOCOL_VIOLATION
        }
    };
    queue.push_back(Record::of_event(kind, None, fields));
}
