//! mDNS wire, schedule, and adapter configuration.

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::IpNet;

/// Caller-controlled mDNS behavior.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MdnsConfig {
    /// Whether IPv6 interfaces and advertisements are enabled.
    ///
    /// On Linux the socket adapter still leaves IPv6 off the loopback
    /// interface, which has no multicast route by default.
    pub enable_ipv6: bool,
    /// Positive record lifetime advertised on the wire, in milliseconds.
    pub ttl_ms: u64,
    /// Steady-state query interval after startup probing.
    ///
    /// Probing sends at least four queries, spaced by 1, 2 and 4 s or by this
    /// interval if it is shorter. It then keeps doubling the delay, up to this
    /// interval, until a peer answers. A peer whose answers were all lost by
    /// then is asked again one interval later.
    pub query_interval_ms: u64,
    /// Maximum DNS/UDP payload emitted by the encoder, from 512 through 4096 bytes.
    pub max_packet_bytes: usize,
    /// Maximum local addresses announced in one response burst.
    pub max_announced_addrs: usize,
    /// Interface re-enumeration interval used by the `std` adapter.
    pub interface_refresh_ms: u64,
    /// The local addresses whose interfaces mDNS may use, or `None`, the
    /// default, for every interface.
    ///
    /// An interface takes part, separately for IPv4 and IPv6, only while it
    /// holds one of these addresses. Everywhere else mDNS neither sends nor
    /// listens: no queries, answers or goodbyes, also on interfaces that
    /// appear later. An address that no interface holds is reported as
    /// [`MdnsError::SelectedAddressUnavailable`](crate::MdnsError::SelectedAddressUnavailable)
    /// and never replaced by another interface; mDNS starts on it once a
    /// refresh finds it. So if DHCP gives an interface a different address,
    /// mDNS stays silent there until the selected one returns.
    ///
    /// Address changes count from the next refresh: until then an interface that
    /// has just lost its selected address is still in use, but no other is.
    ///
    /// Of an interface's addresses only the selected ones count: a wildcard
    /// listen address is announced as those, and peers are heard from their
    /// subnets and, over IPv6, from link-local addresses. `MdnsSockets` also
    /// sends IPv4 from one of them, except on Apple systems, which pick the
    /// interface's address themselves. If several interfaces hold a selected
    /// address, all of them are used. Any other listen address is still
    /// announced on every interface in use, whichever interface holds it.
    ///
    /// `127.0.0.1` selects loopback. `::1` does so too, except on Linux, where
    /// mDNS never runs on it and it is reported as unavailable. To select an
    /// IPv6 interface, turn on [`enable_ipv6`](Self::enable_ipv6) and name an
    /// address that isn't link-local.
    pub interfaces: Option<Vec<IpAddr>>,
}

impl Default for MdnsConfig {
    fn default() -> Self {
        Self {
            enable_ipv6: false,
            ttl_ms: 120_000,
            query_interval_ms: 300_000,
            max_packet_bytes: 1_400,
            max_announced_addrs: 16,
            interface_refresh_ms: 10_000,
            interfaces: None,
        }
    }
}

impl MdnsConfig {
    /// Validates limits required by the encoder and caller-driven timers, and
    /// that every selected interface address could belong to an interface.
    pub fn validate(&self) -> Result<(), MdnsConfigError> {
        if self.ttl_ms == 0 {
            return Err(MdnsConfigError::ZeroTtl);
        }
        if self.query_interval_ms == 0 {
            return Err(MdnsConfigError::ZeroQueryInterval);
        }
        if !(512..=4_096).contains(&self.max_packet_bytes) {
            return Err(MdnsConfigError::InvalidMaxPacketBytes);
        }
        if self.max_announced_addrs == 0 {
            return Err(MdnsConfigError::ZeroMaxAnnouncedAddrs);
        }
        if self.interface_refresh_ms == 0 {
            return Err(MdnsConfigError::ZeroInterfaceRefresh);
        }
        let Some(selected) = &self.interfaces else {
            return Ok(());
        };
        if selected.is_empty() {
            return Err(MdnsConfigError::NoInterfaces);
        }
        for &address in selected {
            let unusable = address.is_unspecified()
                || address.is_multicast()
                || match address {
                    IpAddr::V4(ip) => ip.is_broadcast(),
                    IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
                };
            if unusable {
                return Err(MdnsConfigError::UnusableInterfaceAddress { address });
            }
            if address.is_ipv6() && !self.enable_ipv6 {
                return Err(MdnsConfigError::Ipv6InterfaceWithoutIpv6 { address });
            }
        }
        Ok(())
    }

    /// Narrows an interface's addresses to the selected ones, returning whether
    /// mDNS may use the interface.
    pub(crate) fn select(&self, addrs: &mut Vec<IpNet>) -> bool {
        let Some(selected) = &self.interfaces else {
            return true;
        };
        addrs.retain(|net| selected.contains(&net.ip()));
        !addrs.is_empty()
    }
}

/// Why an mDNS component cannot be constructed from its configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MdnsConfigError {
    /// Positive records need a non-zero lifetime.
    #[error("mDNS TTL must be non-zero")]
    ZeroTtl,
    /// A zero query interval would livelock the caller's driver loop.
    #[error("mDNS query interval must be non-zero")]
    ZeroQueryInterval,
    /// Interoperable DNS payloads must be between 512 and 4096 bytes.
    #[error("mDNS maximum packet size must be between 512 and 4096 bytes")]
    InvalidMaxPacketBytes,
    /// At least one local address must be eligible for announcement.
    #[error("mDNS maximum announced addresses must be non-zero")]
    ZeroMaxAnnouncedAddrs,
    /// Interface polling must use a non-zero interval.
    #[error("mDNS interface refresh interval must be non-zero")]
    ZeroInterfaceRefresh,
    /// An empty selection would leave mDNS nowhere to run.
    #[error("mDNS interfaces must name at least one address")]
    NoInterfaces,
    /// No interface can be told by this address: it is unspecified, multicast,
    /// broadcast, IPv4-mapped, or IPv6 link-local, which several interfaces
    /// may hold.
    #[error("mDNS interfaces can't be selected by the address {address}")]
    UnusableInterfaceAddress {
        /// The refused address.
        address: IpAddr,
    },
    /// An IPv6 address was selected while IPv6 is off.
    #[error("mDNS interface address {address} needs enable_ipv6")]
    Ipv6InterfaceWithoutIpv6 {
        /// The refused address.
        address: IpAddr,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_limit_covers_one_worst_case_uncompressed_claim() {
        let mut config = MdnsConfig {
            max_packet_bytes: 511,
            ..MdnsConfig::default()
        };
        assert_eq!(
            config.validate(),
            Err(MdnsConfigError::InvalidMaxPacketBytes)
        );

        config.max_packet_bytes = 512;
        assert_eq!(config.validate(), Ok(()));
    }

    #[test]
    fn a_selection_that_names_no_interface_is_an_error() {
        let check = |enable_ipv6, addresses: &[&str]| {
            let parse = |text: &&str| text.parse().expect("an address");
            MdnsConfig {
                enable_ipv6,
                interfaces: Some(addresses.iter().map(parse).collect()),
                ..MdnsConfig::default()
            }
            .validate()
        };
        assert_eq!(check(true, &[]), Err(MdnsConfigError::NoInterfaces));
        for text in [
            "0.0.0.0",
            "224.0.0.251",
            "255.255.255.255",
            "::",
            "ff02::fb",
            "fe80::1",
            "::ffff:192.0.2.1",
        ] {
            let address = text.parse().expect("an address");
            assert_eq!(
                check(true, &["192.0.2.1", text]),
                Err(MdnsConfigError::UnusableInterfaceAddress { address })
            );
        }
        let address = "fd00::1".parse().expect("an address");
        assert_eq!(
            check(false, &["fd00::1"]),
            Err(MdnsConfigError::Ipv6InterfaceWithoutIpv6 { address })
        );
        let usable = ["192.0.2.1", "127.0.0.1", "169.254.1.1", "fd00::1", "::1"];
        assert_eq!(check(true, &usable), Ok(()));
    }
}
