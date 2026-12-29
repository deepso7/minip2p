//! Listen addresses, transport limits and certificates: keys and operations
//! `0x02xx`, event kinds 32 to 47.

use minip2p::{
    CongestionController, EndpointBuilder, Multiaddr, PeerAddr, QuicLimits,
    SetWebTransportCertificateError, StdPlatform, TcpConfig, TransportError, YamuxConfig,
};

use crate::batch::{Kind, Queue, Record};
use crate::driver_error::transport_code;
use crate::host::{Host, HostPlatform};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Malformed, Reader};

/// A listen address, as raw UTF-8; repeat the key for more.
pub(crate) const LISTEN: u16 = 0x0201;
/// No value: listens for QUIC on every IPv4 and IPv6 interface.
pub(crate) const LISTEN_DEFAULT: u16 = 0x0202;
/// The fields of [`QuicLimits`] in order, each optional.
pub(crate) const QUIC_LIMITS: u16 = 0x0203;
/// Optional `max_connections`, `handshake_timeout_ms`, `max_buffered_send`
/// and `send_stall_timeout_ms`, each a `u64`, then [`read_yamux`]'s fields.
pub(crate) const TCP_CONFIG: u16 = 0x0204;
/// `chain: bytes, key: bytes`, both PEM.
pub(crate) const WEBTRANSPORT_CERTIFICATE: u16 = 0x0205;
/// A network interface name, as raw UTF-8; pins all QUIC traffic to it.
pub(crate) const QUIC_INTERFACE: u16 = 0x0206;

/// Returns every listen address, as a list of strings.
pub(crate) const LISTEN_ADDRS: u32 = 0x0201;
/// Returns the addresses the sockets are bound to, as a list of strings.
pub(crate) const BOUND_ADDRS: u32 = 0x0202;
/// `chain: bytes, key: bytes`, both PEM: replaces the certificate that
/// [`WEBTRANSPORT_CERTIFICATE`] set.
pub(crate) const SET_WEBTRANSPORT_CERTIFICATE: u32 = 0x0203;

/// `addresses: [str]`: what [`LISTEN_ADDRS`] returns has changed.
pub(crate) const LISTEN_ADDRS_CHANGED: Kind = Kind(32);
/// `address: str, message: str`: a listener can't accept connections.
pub(crate) const LISTENER_FAILED: Kind = Kind(33);
/// `address: str`: that listener accepts connections again.
pub(crate) const LISTENER_RECOVERED: Kind = Kind(34);

/// A timeout or QUIC connection window without a limit.
pub(crate) const UNLIMITED: u64 = u64::MAX;

#[derive(Default)]
pub(crate) struct Transport {
    pub(crate) listen: Vec<Multiaddr>,
    pub(crate) listen_default: bool,
    pub(crate) quic: Option<QuicLimits>,
    /// Encoded, because the defaults it overrides depend on the platform.
    tcp: Option<Vec<u8>>,
    pub(crate) certificate: Option<Certificate>,
    pub(crate) quic_interface: Option<String>,
}

/// A PEM certificate chain and its private key.
pub(crate) struct Certificate {
    chain: Vec<u8>,
    key: Vec<u8>,
}

impl Transport {
    /// `defaults` with what the settings override, or `None` without any.
    pub(crate) fn tcp_config(&self, mut defaults: TcpConfig) -> Result<Option<TcpConfig>, Failure> {
        let Some(fields) = &self.tcp else {
            return Ok(None);
        };
        read_tcp(&mut defaults, &mut Reader::new(fields))?;
        Ok(Some(defaults))
    }
}

/// Reads an optional field into `slot`, which keeps its value without one.
fn field<'a, T>(
    slot: &mut T,
    value: &mut Reader<'a>,
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, Malformed>,
) -> Result<(), Malformed> {
    if value.bool()? {
        *slot = read(value)?;
    }
    Ok(())
}

fn size(value: &mut Reader<'_>) -> Result<usize, Malformed> {
    usize::try_from(value.u64()?).map_err(|_too_large| Malformed)
}

fn timeout(value: &mut Reader<'_>) -> Result<Option<u64>, Malformed> {
    Ok(Some(value.u64()?).filter(|ms| *ms != UNLIMITED))
}

fn congestion_controller(value: &mut Reader<'_>) -> Result<CongestionController, Malformed> {
    match value.u8()? {
        0 => Ok(CongestionController::Cubic),
        1 => Ok(CongestionController::NewReno),
        2 => Ok(CongestionController::Bbr),
        _ => Err(Malformed),
    }
}

fn read_quic(limits: &mut QuicLimits, value: &mut Reader<'_>) -> Result<(), Malformed> {
    field(&mut limits.max_connections, value, size)?;
    field(&mut limits.max_streams_per_connection, value, Reader::u64)?;
    field(&mut limits.max_pending_bytes_per_stream, value, size)?;
    field(&mut limits.max_pending_connection_bytes, value, size)?;
    field(&mut limits.control_stream_reserve_bytes, value, size)?;
    field(&mut limits.max_pending_datagrams, value, size)?;
    field(&mut limits.idle_timeout_ms, value, Reader::u64)?;
    field(&mut limits.require_address_validation, value, Reader::bool)?;
    field(&mut limits.stream_receive_window, value, size)?;
    field(&mut limits.connection_receive_window, value, size)?;
    field(&mut limits.send_window, value, size)?;
    field(
        &mut limits.webtransport_handshake_timeout_ms,
        value,
        Reader::u64,
    )?;
    field(
        &mut limits.congestion_controller,
        value,
        congestion_controller,
    )?;
    field(&mut limits.packet_threshold, value, Reader::u32)?;
    field(&mut limits.time_threshold, value, |value| {
        value.u32().map(f32::from_bits)
    })
}

fn read_tcp(config: &mut TcpConfig, value: &mut Reader<'_>) -> Result<(), Malformed> {
    field(&mut config.max_connections, value, size)?;
    field(&mut config.handshake_timeout_ms, value, timeout)?;
    field(&mut config.max_buffered_send, value, size)?;
    field(&mut config.send_stall_timeout_ms, value, timeout)?;
    read_yamux(&mut config.yamux, value)
}

/// Overrides the fields of `config` that `value` has: all of them in order,
/// each optional, the first two `u32` and the rest `u64`.
pub(crate) fn read_yamux(
    config: &mut YamuxConfig,
    value: &mut Reader<'_>,
) -> Result<(), Malformed> {
    field(&mut config.receive_window, value, Reader::u32)?;
    field(&mut config.max_frame_len, value, Reader::u32)?;
    field(&mut config.max_streams, value, size)?;
    field(&mut config.max_buffered_send, value, size)?;
    field(&mut config.max_total_buffered_send, value, size)?;
    field(&mut config.control_stream_reserve, value, size)?;
    field(&mut config.max_pending_control, value, size)
}

/// Keeps a setting that can be given only once.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Failure> {
    if slot.replace(value).is_some() {
        return Err(Failure::invalid("given twice"));
    }
    Ok(())
}

impl Lane for Transport {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            LISTEN => {
                let text = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                self.listen.push(text.parse().map_err(Failure::invalid)?);
                Ok(())
            }
            LISTEN_DEFAULT if self.listen_default => Err(Failure::invalid("given twice")),
            LISTEN_DEFAULT => {
                self.listen_default = true;
                Ok(())
            }
            QUIC_LIMITS => {
                let mut limits = QuicLimits::default();
                read_quic(&mut limits, value)?;
                once(&mut self.quic, limits)
            }
            TCP_CONFIG => {
                let fields = value.rest();
                let mut reader = Reader::new(fields);
                read_tcp(&mut TcpConfig::default(), &mut reader)?;
                reader.end()?;
                once(&mut self.tcp, fields.to_vec())
            }
            WEBTRANSPORT_CERTIFICATE => {
                let (chain, key) = (value.bytes()?.to_vec(), value.bytes()?.to_vec());
                once(&mut self.certificate, Certificate { chain, key })
            }
            QUIC_INTERFACE => {
                let name = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                once(&mut self.quic_interface, name.to_owned())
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
        if self.listen_default {
            builder = builder.listen_default().map_err(Failure::invalid)?;
        }
        if let Some(limits) = self.quic.take() {
            builder = builder.quic_limits(limits);
        }
        if let Some(config) = self.tcp_config(TcpConfig::std_default())? {
            builder = builder.tcp_config(config);
        }
        if let Some(Certificate { chain, key }) = self.certificate.take() {
            builder = builder
                .webtransport_certificate_pem(chain, key)
                .map_err(Failure::invalid)?;
        }
        if let Some(interface) = self.quic_interface.take() {
            builder = builder.quic_interface(interface);
        }
        Ok(builder)
    }

    fn check_portable(&self) -> Result<(), Failure> {
        if self.listen_default
            || self.quic.is_some()
            || self.certificate.is_some()
            || self.quic_interface.is_some()
        {
            return Err(Failure::invalid("a portable endpoint has no QUIC"));
        }
        Ok(())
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
                put_addresses(&mut out.fields, &host.endpoint.listen_all()?);
            }
            BOUND_ADDRS => {
                input.end()?;
                put_addresses(&mut out.fields, &host.endpoint.bound_addresses());
            }
            _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
        Ok(())
    }

    fn call_std(
        host: &mut Host<StdPlatform>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            SET_WEBTRANSPORT_CERTIFICATE => {
                let (chain, key) = (input.bytes()?, input.bytes()?);
                input.end()?;
                host.endpoint
                    .set_webtransport_certificate_pem(chain, key)
                    .map_err(|error| match error {
                        SetWebTransportCertificateError::NotConfigured => Failure::refused(error),
                        _ => Failure::invalid(error),
                    })
            }
            _ => Self::call(host, op, input, out),
        }
    }
}

fn put_addresses(fields: &mut Encoder, addresses: &[impl ToString]) {
    fields.list(addresses, |out, address| {
        out.str(&address.to_string());
    });
}

pub(crate) fn push_listen_addrs_changed(addresses: &[PeerAddr], queue: &mut Queue) {
    let mut fields = Encoder::default();
    put_addresses(&mut fields, addresses);
    queue.push_back(Record::of_event(LISTEN_ADDRS_CHANGED, None, fields));
}

pub(crate) fn push_listener_failed(address: &Multiaddr, error: &TransportError, queue: &mut Queue) {
    let mut fields = Encoder::default();
    fields
        .str(&address.to_string())
        .str(&error.to_string())
        .raw(&transport_code(error));
    queue.push_back(Record::of_event(LISTENER_FAILED, None, fields));
}

pub(crate) fn push_listener_recovered(address: &Multiaddr, queue: &mut Queue) {
    let mut fields = Encoder::default();
    fields.str(&address.to_string());
    queue.push_back(Record::of_event(LISTENER_RECOVERED, None, fields));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some_u32(out: &mut Encoder, value: u32) {
        out.bool(true).u32(value);
    }

    fn some_u64(out: &mut Encoder, value: u64) {
        out.bool(true).u64(value);
    }

    #[test]
    fn every_quic_limit_lands_in_its_own_field() {
        let mut out = Encoder::default();
        for value in 1..=7 {
            some_u64(&mut out, value);
        }
        out.bool(true).bool(false);
        for value in [9, UNLIMITED, 11, 12] {
            some_u64(&mut out, value);
        }
        out.bool(true).u8(2);
        some_u32(&mut out, 14);
        some_u32(&mut out, 1.5f32.to_bits());
        let mut transport = Transport::default();
        let mut value = Reader::new(out.as_slice());
        assert_eq!(transport.set(QUIC_LIMITS, &mut value), Ok(()));
        assert_eq!(value.end(), Ok(()));
        let expected = QuicLimits {
            max_connections: 1,
            max_streams_per_connection: 2,
            max_pending_bytes_per_stream: 3,
            max_pending_connection_bytes: 4,
            control_stream_reserve_bytes: 5,
            max_pending_datagrams: 6,
            idle_timeout_ms: 7,
            require_address_validation: false,
            stream_receive_window: 9,
            connection_receive_window: usize::MAX,
            send_window: 11,
            webtransport_handshake_timeout_ms: 12,
            congestion_controller: CongestionController::Bbr,
            packet_threshold: 14,
            time_threshold: 1.5,
        };
        let limits = transport.quic.expect("set");
        assert_eq!(format!("{limits:?}"), format!("{expected:?}"));
    }

    #[test]
    fn tcp_settings_override_the_platforms_defaults_and_nothing_else() {
        let mut out = Encoder::default();
        some_u64(&mut out, 1);
        some_u64(&mut out, UNLIMITED);
        some_u64(&mut out, 3);
        some_u64(&mut out, 4);
        out.bool(false);
        some_u32(&mut out, 6);
        for value in 7..=11 {
            some_u64(&mut out, value);
        }
        let mut transport = Transport::default();
        let mut value = Reader::new(out.as_slice());
        assert_eq!(transport.set(TCP_CONFIG, &mut value), Ok(()));
        for defaults in [TcpConfig::default(), TcpConfig::std_default()] {
            let expected = TcpConfig {
                max_connections: 1,
                handshake_timeout_ms: None,
                max_buffered_send: 3,
                send_stall_timeout_ms: Some(4),
                yamux: YamuxConfig {
                    receive_window: defaults.yamux.receive_window,
                    max_frame_len: 6,
                    max_streams: 7,
                    max_buffered_send: 8,
                    max_total_buffered_send: 9,
                    control_stream_reserve: 10,
                    max_pending_control: 11,
                },
                ..defaults.clone()
            };
            assert_eq!(transport.tcp_config(defaults), Ok(Some(expected)));
        }
        let fields = out.as_slice();
        for cut in 0..fields.len() {
            let mut value = Reader::new(&fields[..cut]);
            assert!(Transport::default().set(TCP_CONFIG, &mut value).is_err());
        }
    }
}
