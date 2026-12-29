//! What a feature module plugs into: configuration keys, `mp_call`
//! operations and event kinds, each in the module's own number range.
//!
//! The high byte of a key or operation picks the module: 1 [`Control`],
//! 2 [`Transport`], 3 [`Nat`], 4 [`RelayServer`], 5 [`Pubsub`],
//! 6 [`Discovery`], 7 [`Portable`]. Their event kinds start at 16, 32, 48,
//! 64, 80 and 96; portable has none.

use minip2p::{DriverError, EndpointBuilder, StdPlatform};
use minip2p_core::platform::IoErrorKind;

use crate::control::Control;
use crate::discovery::Discovery;
use crate::driver_error::DriverCode;
use crate::host::{Host, HostPlatform, Status};
use crate::nat::Nat;
use crate::portable::{Portable, PortablePlatform};
use crate::pubsub::Pubsub;
use crate::relay_server::RelayServer;
use crate::transport::Transport;
use crate::wire::{Encoder, Malformed, Reader};

/// What an app can act on about an endpoint that did not open: the `u8` that
/// `mp_open_config` writes behind its text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum OpenCause {
    #[default]
    Other = 0,
    AddressInUse = 1,
    AddressNotAvailable = 2,
    PermissionDenied = 3,
    TooManyEndpoints = 4,
    InterfaceUnavailable = 5,
}

impl From<IoErrorKind> for OpenCause {
    fn from(kind: IoErrorKind) -> Self {
        match kind {
            IoErrorKind::AddrInUse => Self::AddressInUse,
            IoErrorKind::AddrNotAvailable => Self::AddressNotAvailable,
            IoErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Other,
        }
    }
}

/// A failed call: the status it returns, and the text `mp_open_config` writes
/// or `LAST_ERROR` returns afterwards.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Failure {
    pub(crate) status: Status,
    pub(crate) detail: String,
    pub(crate) cause: OpenCause,
    /// The driver error behind it, if there is one.
    pub(crate) driver: DriverCode,
}

impl Failure {
    fn new(status: Status, detail: impl ToString) -> Self {
        Self {
            status,
            detail: detail.to_string(),
            cause: OpenCause::default(),
            driver: DriverCode::default(),
        }
    }

    pub(crate) fn invalid(detail: impl ToString) -> Self {
        Self::new(Status::InvalidArgument, detail)
    }

    pub(crate) fn refused(detail: impl ToString) -> Self {
        Self::new(Status::Refused, detail)
    }

    pub(crate) fn gone(detail: impl ToString) -> Self {
        Self::new(Status::Gone, detail)
    }

    /// A failed drive of the whole endpoint, whatever the error is about.
    pub(crate) fn drive(error: &DriverError) -> Self {
        Self {
            driver: error.into(),
            ..Self::new(Status::DriveFailed, error)
        }
    }
}

impl From<Status> for Failure {
    fn from(status: Status) -> Self {
        Self::new(status, format_args!("{status:?}"))
    }
}

impl From<Malformed> for Failure {
    fn from(_: Malformed) -> Self {
        Self::invalid("malformed input")
    }
}

impl From<DriverError> for Failure {
    fn from(error: DriverError) -> Self {
        let status = if error.is_stream_gone() {
            Status::Gone
        } else {
            Status::Refused
        };
        Self {
            driver: (&error).into(),
            ..Self::new(status, error)
        }
    }
}

/// The result of an operation, with the room the caller gave it.
#[derive(Debug)]
pub(crate) struct Out {
    pub(crate) fields: Encoder,
    room: usize,
}

impl Out {
    pub(crate) fn new(room: usize) -> Self {
        Self {
            fields: Encoder::default(),
            room,
        }
    }

    /// Fails unless `len` bytes fit.
    ///
    /// An operation that changes anything calls this first: a caller answers
    /// [`Status::BufferTooSmall`] by calling again with more room. A plain
    /// query need not, since its result is checked before it is returned.
    pub(crate) fn reserve(&self, len: usize) -> Result<(), Failure> {
        if len > self.room {
            return Err(Status::BufferTooSmall.into());
        }
        Ok(())
    }
}

/// One feature module. The value itself holds the settings read from a
/// configuration until they are applied, all at once, to a builder.
pub(crate) trait Lane: Default {
    /// Takes one setting; a repeated key adds to a list or is refused.
    fn set(&mut self, key: u16, _value: &mut Reader<'_>) -> Result<(), Failure> {
        Err(Failure::invalid(format!("unknown setting {key:#06x}")))
    }

    /// Applies the settings every platform has.
    fn apply<K>(&mut self, builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        Ok(builder)
    }

    /// Applies the settings only an endpoint with OS sockets has, after
    /// [`apply`](Self::apply).
    fn apply_std(&mut self, builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        Ok(builder)
    }

    /// Refuses the settings a portable endpoint can't have, before
    /// [`apply`](Self::apply).
    fn check_portable(&self) -> Result<(), Failure> {
        Ok(())
    }

    /// Runs an operation every platform has.
    fn call<P: HostPlatform>(
        _host: &mut Host<P>,
        op: u32,
        _input: &mut Reader<'_>,
        _out: &mut Out,
    ) -> Result<(), Failure> {
        Err(Failure::invalid(format!("unknown operation {op:#06x}")))
    }

    /// Runs an operation of an endpoint with OS sockets, passing on what
    /// every platform has.
    fn call_std(
        host: &mut Host<StdPlatform>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        Self::call(host, op, input, out)
    }
}

/// Every module's settings, as read by `mp_open_config`.
#[derive(Default)]
pub(crate) struct Settings {
    pub(crate) control: Control,
    pub(crate) transport: Transport,
    pub(crate) nat: Nat,
    pub(crate) relay_server: RelayServer,
    pub(crate) pubsub: Pubsub,
    pub(crate) discovery: Discovery,
    pub(crate) portable: Portable,
}

impl Settings {
    /// Reads `key: u16, len: u32, value` entries. An unknown key is an error,
    /// so that no setting is ever ignored.
    pub(crate) fn read(config: &[u8]) -> Result<Self, Failure> {
        let mut settings = Self::default();
        let mut config = Reader::new(config);
        while !config.is_empty() {
            let key = config.u16()?;
            let mut value = Reader::new(config.bytes()?);
            let taken = match key >> 8 {
                2 => settings.transport.set(key, &mut value),
                3 => settings.nat.set(key, &mut value),
                4 => settings.relay_server.set(key, &mut value),
                5 => settings.pubsub.set(key, &mut value),
                6 => settings.discovery.set(key, &mut value),
                7 => settings.portable.set(key, &mut value),
                _ => settings.control.set(key, &mut value),
            };
            taken
                .and_then(|()| Ok(value.end()?))
                .map_err(|failure| Failure {
                    detail: format!("setting {key:#06x}: {}", failure.detail),
                    ..failure
                })?;
        }
        Ok(settings)
    }

    pub(crate) fn apply<K>(
        &mut self,
        builder: EndpointBuilder<K>,
    ) -> Result<EndpointBuilder<K>, Failure> {
        let builder = self.control.apply(builder)?;
        let builder = self.transport.apply(builder)?;
        let builder = self.nat.apply(builder)?;
        let builder = self.relay_server.apply(builder)?;
        let builder = self.pubsub.apply(builder)?;
        self.discovery.apply(builder)
    }

    pub(crate) fn check_portable(&self) -> Result<(), Failure> {
        self.control.check_portable()?;
        self.transport.check_portable()?;
        self.nat.check_portable()?;
        self.relay_server.check_portable()?;
        self.pubsub.check_portable()?;
        self.discovery.check_portable()
    }

    pub(crate) fn apply_std(
        &mut self,
        builder: EndpointBuilder,
    ) -> Result<EndpointBuilder, Failure> {
        let builder = self.control.apply_std(builder)?;
        let builder = self.transport.apply_std(builder)?;
        let builder = self.nat.apply_std(builder)?;
        let builder = self.relay_server.apply_std(builder)?;
        let builder = self.pubsub.apply_std(builder)?;
        self.discovery.apply_std(builder)
    }
}

pub(crate) fn call_std(
    host: &mut Host<StdPlatform>,
    op: u32,
    input: &mut Reader<'_>,
    out: &mut Out,
) -> Result<(), Failure> {
    match op >> 8 {
        2 => Transport::call_std(host, op, input, out),
        3 => Nat::call_std(host, op, input, out),
        4 => RelayServer::call_std(host, op, input, out),
        5 => Pubsub::call_std(host, op, input, out),
        6 => Discovery::call_std(host, op, input, out),
        _ => Control::call_std(host, op, input, out),
    }
}

pub(crate) fn call_portable(
    host: &mut Host<PortablePlatform>,
    op: u32,
    input: &mut Reader<'_>,
    out: &mut Out,
) -> Result<(), Failure> {
    match op >> 8 {
        2 => Transport::call(host, op, input, out),
        3 => Nat::call(host, op, input, out),
        4 => RelayServer::call(host, op, input, out),
        5 => Pubsub::call(host, op, input, out),
        6 => Discovery::call(host, op, input, out),
        7 => Portable::call_portable(host, op, input, out),
        _ => Control::call(host, op, input, out),
    }
}
