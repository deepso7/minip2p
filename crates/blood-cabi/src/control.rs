//! Identity, protocols, connections and streams: keys and operations
//! `0x01xx`, event kinds 16 to 31.

use minip2p::{ConnectionId, Ed25519Keypair, EndpointBuilder, PeerId};

use crate::batch::{Kind, Queue, Record};
use crate::host::{Host, HostPlatform, check_protocol};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Reader};

/// A 32-byte Ed25519 secret key. Without it the endpoint gets a fresh one.
pub(crate) const SEED: u16 = 0x0101;
/// An application protocol, as raw UTF-8; repeat the key for more. The first
/// is the one `mp_open_stream` opens.
pub(crate) const PROTOCOL: u16 = 0x0102;

/// Returns the text of the last failed `mp_call` on the handle, unframed.
pub(crate) const LAST_ERROR: u32 = 0x0101;
/// Returns the size of the next queued record as a `u64`, 0 without one.
pub(crate) const NEXT_RECORD: u32 = 0x0102;
/// `conn: u64, protocol: str`: opens a stream and returns its id as a `u64`.
pub(crate) const OPEN_STREAM: u32 = 0x0103;

/// `peer: str, protocols: [str]`, on its connection: Identify is done.
pub(crate) const PEER_READY: Kind = Kind(16);

#[derive(Default)]
pub(crate) struct Control {
    pub(crate) identity: Option<Ed25519Keypair>,
    pub(crate) protocols: Vec<String>,
}

impl Lane for Control {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            SEED if self.identity.is_some() => Err(Failure::invalid("given twice")),
            SEED => {
                let seed = value.rest().try_into().map_err(Failure::invalid)?;
                self.identity = Some(Ed25519Keypair::from_secret_key_bytes(seed));
                Ok(())
            }
            PROTOCOL => {
                let protocol = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                check_protocol(protocol)?;
                self.protocols.push(protocol.to_owned());
                Ok(())
            }
            _ => Err(Failure::invalid("unknown setting")),
        }
    }

    fn apply<K>(&mut self, mut builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        for protocol in &self.protocols {
            builder = builder.manual_ack_protocol(protocol);
        }
        Ok(builder)
    }

    fn apply_std(&mut self, builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        Ok(match self.identity.take() {
            Some(identity) => builder.identity(identity),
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
            LAST_ERROR => {
                input.end()?;
                out.fields.raw(host.last_error.as_bytes());
            }
            NEXT_RECORD => {
                input.end()?;
                let size = host.queue.front().map_or(0, Record::size);
                out.fields.u64(size as u64);
            }
            OPEN_STREAM => {
                let (conn, protocol) = (input.u64()?, input.str()?);
                input.end()?;
                out.reserve(size_of::<u64>())?;
                let stream = host.open_stream(conn, protocol)?;
                out.fields.u64(stream);
            }
            _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
        Ok(())
    }
}

pub(crate) fn push_peer_ready(
    peer: PeerId,
    conn: ConnectionId,
    protocols: &[String],
    queue: &mut Queue,
) {
    let mut fields = Encoder::default();
    fields.str(&peer.to_string()).list(protocols, |out, name| {
        out.str(name);
    });
    queue.push_back(Record::of_event(PEER_READY, Some(conn), fields));
}
