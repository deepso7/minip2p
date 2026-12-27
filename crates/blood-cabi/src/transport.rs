//! Listen addresses and transport limits: keys and operations `0x02xx`,
//! event kinds 32 to 47.

use minip2p::{EndpointBuilder, Multiaddr};

use crate::host::{Host, HostPlatform};
use crate::lane::{Failure, Lane, Out};
use crate::wire::Reader;

/// A listen address, as raw UTF-8; repeat the key for more.
pub(crate) const LISTEN: u16 = 0x0201;

/// Returns every listen address, as a list of strings.
pub(crate) const LISTEN_ADDRS: u32 = 0x0201;

#[derive(Default)]
pub(crate) struct Transport {
    pub(crate) listen: Vec<Multiaddr>,
}

impl Lane for Transport {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            LISTEN => {
                let text = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                self.listen.push(text.parse().map_err(Failure::invalid)?);
                Ok(())
            }
            _ => Err(Failure::invalid("unknown setting")),
        }
    }

    fn apply_std(&mut self, mut builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        for address in &self.listen {
            builder = builder
                .listen_on_multiaddr(address)
                .map_err(Failure::invalid)?;
        }
        Ok(builder)
    }

    fn call<P: HostPlatform>(
        host: &mut Host<P>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            LISTEN_ADDRS => {
                input.end()?;
                let addresses = host.endpoint.listen_all()?;
                out.fields.list(addresses, |out, address| {
                    out.str(&address.to_string());
                });
                Ok(())
            }
            _ => Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
    }
}
