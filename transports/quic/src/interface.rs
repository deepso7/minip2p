//! Interface-pinning guard for [`QuicTransport`](crate::QuicTransport).
//!
//! On Linux, enforces a two-layer guard:
//!
//! 1. Kernel socket binding (`SO_BINDTOIFINDEX` before `bind(2)`), guaranteeing
//!    the kernel never transmits a datagram out of another interface.
//! 2. Per-transmit normal-policy `RTM_GETROUTE` lookups via `NETLINK_ROUTE`,
//!    refusing any transmit whose OS routing policy (VPN rules, source/port
//!    rules, blackholes) does not select `RTN_UNICAST` or `RTN_LOCAL` on the
//!    pinned interface index.
//! 3. A non-blocking `RTMGRP_LINK` watch tracking admin up/down and permanent
//!    interface deletion.
//!
//! On all non-Linux targets, interface pinning fails closed before opening any
//! UDP socket.

use minip2p_core::platform::IoErrorKind;

use crate::error::QuicBindError;

/// Observed operational state of the pinned interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkState {
    Up,
    Down,
    Deleted,
}

/// Validates an interface name before touching the platform.
fn validate_name(interface: &str) -> Result<(), QuicBindError> {
    if interface.is_empty() {
        return Err(QuicBindError::Interface {
            interface: interface.to_owned(),
            operation: "validate",
            kind: IoErrorKind::InvalidInput,
            detail: "interface name must not be empty".into(),
        });
    }
    if interface.contains('\0') {
        return Err(QuicBindError::Interface {
            interface: interface.to_owned(),
            operation: "validate",
            kind: IoErrorKind::InvalidInput,
            detail: "interface name must not contain NUL bytes".into(),
        });
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
mod netlink {
    use std::io;
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::num::NonZeroU32;

    use super::LinkState;

    pub(crate) const AF_UNSPEC: u8 = 0;
    pub(crate) const AF_INET: u8 = 2;
    pub(crate) const AF_INET6: u8 = 10;

    pub(crate) const NLMSG_HDR_LEN: usize = 16;
    pub(crate) const NLMSG_ERROR: u16 = 2;
    pub(crate) const NLM_F_REQUEST: u16 = 0x0001;

    pub(crate) const RTM_NEWLINK: u16 = 16;
    pub(crate) const RTM_DELLINK: u16 = 17;
    pub(crate) const RTM_GETLINK: u16 = 18;
    pub(crate) const RTM_NEWROUTE: u16 = 24;
    pub(crate) const RTM_GETROUTE: u16 = 26;

    pub(crate) const RTMSG_LEN: usize = 12;
    pub(crate) const IFINFOMSG_LEN: usize = 16;
    pub(crate) const RTATTR_HDR_LEN: usize = 4;

    pub(crate) const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
    pub(crate) const RTMGRP_LINK: u32 = 1;

    pub(crate) const RTN_UNICAST: u8 = 1;
    pub(crate) const RTN_LOCAL: u8 = 2;

    pub(crate) const IFLA_IFNAME: u16 = 3;
    pub(crate) const IFNAMSIZ: usize = 16;

    pub(crate) const RTA_DST: u16 = 1;
    pub(crate) const RTA_SRC: u16 = 2;
    pub(crate) const RTA_OIF: u16 = 4;
    pub(crate) const RTA_PREFSRC: u16 = 7;
    pub(crate) const RTA_UID: u16 = 25;
    pub(crate) const RTA_IP_PROTO: u16 = 27;
    pub(crate) const RTA_SPORT: u16 = 28;
    pub(crate) const RTA_DPORT: u16 = 29;

    pub(crate) const IPPROTO_UDP: u8 = 17;
    pub(crate) const IFF_UP: u32 = 1;
    pub(crate) const ENODEV: i32 = 19;
    pub(crate) const ENOPROTOOPT: i32 = 92;

    /// Stack-allocated buffer for encoding a single netlink request without
    /// heap allocation. The largest `RTM_GETROUTE` message is 100 bytes.
    pub(crate) struct RequestBuf {
        buf: [u8; 128],
        len: usize,
    }

    impl RequestBuf {
        fn new() -> Self {
            Self {
                buf: [0u8; 128],
                len: 0,
            }
        }

        fn push_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
            let end = self
                .len
                .checked_add(bytes.len())
                .ok_or_else(|| io::Error::other("netlink message overflow"))?;
            let slot = self
                .buf
                .get_mut(self.len..end)
                .ok_or_else(|| io::Error::other("netlink request buffer too small"))?;
            slot.copy_from_slice(bytes);
            self.len = end;
            Ok(())
        }

        fn push_rta(&mut self, rta_type: u16, value: &[u8]) -> io::Result<()> {
            let attr_len = RTATTR_HDR_LEN
                .checked_add(value.len())
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| io::Error::other("netlink attribute overflow"))?;
            let aligned = align4(usize::from(attr_len));
            let start = self.len;
            let end = start
                .checked_add(aligned)
                .ok_or_else(|| io::Error::other("netlink message overflow"))?;
            if self.buf.get_mut(start..end).is_none() {
                return Err(io::Error::other("netlink request buffer too small"));
            }
            self.push_bytes(&attr_len.to_ne_bytes())?;
            self.push_bytes(&rta_type.to_ne_bytes())?;
            self.push_bytes(value)?;
            self.len = end;
            Ok(())
        }

        fn finish(&mut self) -> io::Result<()> {
            let total = u32::try_from(self.len)
                .map_err(|_overflow| io::Error::other("netlink message length overflow"))?;
            let slot = self
                .buf
                .get_mut(..4)
                .ok_or_else(|| io::Error::other("netlink header missing"))?;
            slot.copy_from_slice(&total.to_ne_bytes());
            Ok(())
        }

        pub(crate) fn as_slice(&self) -> &[u8] {
            self.buf.get(..self.len).unwrap_or(&[])
        }
    }

    pub(crate) fn align4(len: usize) -> usize {
        (len + 3) & !3
    }

    pub(crate) fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
        let [first, ..] = ip.segments();
        (first & 0xffc0) == 0xfe80
    }

    /// Ensures `WouldBlock` never escapes a route check so `Socket::send` never
    /// retains and retries a refused packet.
    pub(crate) fn sanitize_route_error(error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::other(format!("route check failed: {error}"))
        } else {
            error
        }
    }

    pub(crate) fn encode_getlink_by_name_request(name: &str, seq: u32) -> io::Result<RequestBuf> {
        let mut req = RequestBuf::new();
        req.push_bytes(&0u32.to_ne_bytes())?;
        req.push_bytes(&RTM_GETLINK.to_ne_bytes())?;
        req.push_bytes(&NLM_F_REQUEST.to_ne_bytes())?;
        req.push_bytes(&seq.to_ne_bytes())?;
        req.push_bytes(&0u32.to_ne_bytes())?;
        req.push_bytes(&[0u8; IFINFOMSG_LEN])?;
        let mut nul_name = [0u8; IFNAMSIZ];
        let name_bytes = name.as_bytes();
        let slot = nul_name
            .get_mut(..name_bytes.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "interface name too long"))?;
        slot.copy_from_slice(name_bytes);
        let with_nul = nul_name
            .get(..name_bytes.len() + 1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "interface name too long"))?;
        req.push_rta(IFLA_IFNAME, with_nul)?;
        req.finish()?;
        Ok(req)
    }

    /// Encodes a normal-policy `RTM_GETROUTE` lookup for a UDP packet.
    ///
    /// Includes `RTA_UID` so `uidrange` policy rules evaluate against the UDP
    /// socket owner's UID even after the process drops privileges, and
    /// includes `RTA_OIF` **only** for IPv6 link-local (`fe80::/10`)
    /// destinations, rejecting any mismatched non-zero `scope_id`.
    pub(crate) fn encode_getroute_request(
        seq: u32,
        ifindex: NonZeroU32,
        uid: u32,
        src: Option<IpAddr>,
        local_port: u16,
        dst: SocketAddr,
    ) -> io::Result<(RequestBuf, u8)> {
        let mut req = RequestBuf::new();
        req.push_bytes(&0u32.to_ne_bytes())?;
        req.push_bytes(&RTM_GETROUTE.to_ne_bytes())?;
        req.push_bytes(&NLM_F_REQUEST.to_ne_bytes())?;
        req.push_bytes(&seq.to_ne_bytes())?;
        req.push_bytes(&0u32.to_ne_bytes())?;

        match dst {
            SocketAddr::V4(v4) => {
                let matching_src = match src {
                    Some(IpAddr::V4(ip)) if !ip.is_unspecified() => Some(ip.octets()),
                    _ => None,
                };
                let src_len = if matching_src.is_some() { 32u8 } else { 0u8 };
                req.push_bytes(&[AF_INET, 32, src_len, 0, 0, 0, 0, 0])?;
                req.push_bytes(&RTM_F_LOOKUP_TABLE.to_ne_bytes())?;
                req.push_rta(RTA_DST, &v4.ip().octets())?;
                if let Some(src_bytes) = matching_src {
                    req.push_rta(RTA_SRC, &src_bytes)?;
                }
                req.push_rta(RTA_UID, &uid.to_ne_bytes())?;
                req.push_rta(RTA_IP_PROTO, &[IPPROTO_UDP])?;
                if local_port != 0 {
                    req.push_rta(RTA_SPORT, &local_port.to_be_bytes())?;
                }
                req.push_rta(RTA_DPORT, &v4.port().to_be_bytes())?;
                req.finish()?;
                Ok((req, AF_INET))
            }
            SocketAddr::V6(v6) => {
                let link_local = is_ipv6_link_local(*v6.ip());
                if link_local && v6.scope_id() != 0 && v6.scope_id() != ifindex.get() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "IPv6 link-local destination scope_id {} does not match pinned interface index {}",
                            v6.scope_id(),
                            ifindex
                        ),
                    ));
                }
                let matching_src = match src {
                    Some(IpAddr::V6(ip)) if !ip.is_unspecified() => Some(ip.octets()),
                    _ => None,
                };
                let src_len = if matching_src.is_some() { 128u8 } else { 0u8 };
                req.push_bytes(&[AF_INET6, 128, src_len, 0, 0, 0, 0, 0])?;
                req.push_bytes(&RTM_F_LOOKUP_TABLE.to_ne_bytes())?;
                req.push_rta(RTA_DST, &v6.ip().octets())?;
                if let Some(src_bytes) = matching_src {
                    req.push_rta(RTA_SRC, &src_bytes)?;
                }
                req.push_rta(RTA_UID, &uid.to_ne_bytes())?;
                req.push_rta(RTA_IP_PROTO, &[IPPROTO_UDP])?;
                if local_port != 0 {
                    req.push_rta(RTA_SPORT, &local_port.to_be_bytes())?;
                }
                req.push_rta(RTA_DPORT, &v6.port().to_be_bytes())?;
                if link_local {
                    req.push_rta(RTA_OIF, &ifindex.get().to_ne_bytes())?;
                }
                req.finish()?;
                Ok((req, AF_INET6))
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) enum RouteReply {
        IgnoreSeq,
        Allowed { prefsrc: Option<IpAddr> },
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) enum GetLinkByNameReply {
        IgnoreSeq,
        Found {
            ifindex: NonZeroU32,
            ifindex_i32: i32,
            state: LinkState,
        },
        NotFound,
    }

    fn read_u16_ne(buf: &[u8], offset: usize) -> Option<u16> {
        let bytes: [u8; 2] = buf.get(offset..offset + 2)?.try_into().ok()?;
        Some(u16::from_ne_bytes(bytes))
    }

    fn read_u32_ne(buf: &[u8], offset: usize) -> Option<u32> {
        let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(bytes))
    }

    fn read_i32_ne(buf: &[u8], offset: usize) -> Option<i32> {
        let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
        Some(i32::from_ne_bytes(bytes))
    }

    pub(crate) fn parse_route_reply(
        msg: &[u8],
        expected_seq: u32,
        expected_family: u8,
        expected_ifindex: NonZeroU32,
    ) -> io::Result<RouteReply> {
        let nlmsg_len = read_u32_ne(msg, 0)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| io::Error::other("truncated netlink route header"))?;
        if nlmsg_len < NLMSG_HDR_LEN || nlmsg_len > msg.len() {
            return Err(io::Error::other("malformed netlink route message length"));
        }
        let nlmsg_type =
            read_u16_ne(msg, 4).ok_or_else(|| io::Error::other("truncated netlink route type"))?;
        let nlmsg_seq =
            read_u32_ne(msg, 8).ok_or_else(|| io::Error::other("truncated netlink route seq"))?;
        if nlmsg_seq != expected_seq {
            return Ok(RouteReply::IgnoreSeq);
        }

        let body = msg
            .get(..nlmsg_len)
            .ok_or_else(|| io::Error::other("malformed netlink route slice"))?;

        match nlmsg_type {
            NLMSG_ERROR => {
                let code = read_i32_ne(body, NLMSG_HDR_LEN)
                    .ok_or_else(|| io::Error::other("truncated netlink error payload"))?;
                if code < 0 {
                    let errno = code
                        .checked_neg()
                        .ok_or_else(|| io::Error::other("invalid netlink error code"))?;
                    Err(sanitize_route_error(io::Error::from_raw_os_error(errno)))
                } else {
                    Err(io::Error::other(
                        "unexpected netlink ACK for route query without route payload",
                    ))
                }
            }
            RTM_NEWROUTE => {
                let rtmsg = body
                    .get(NLMSG_HDR_LEN..NLMSG_HDR_LEN + RTMSG_LEN)
                    .ok_or_else(|| io::Error::other("truncated rtmsg in route reply"))?;
                let rtm_family = rtmsg.first().copied().unwrap_or(u8::MAX);
                let rtm_type = rtmsg.get(7).copied().unwrap_or(0);
                if rtm_family != expected_family {
                    return Err(io::Error::other(format!(
                        "unexpected route reply address family {rtm_family}"
                    )));
                }
                if rtm_type != RTN_UNICAST && rtm_type != RTN_LOCAL {
                    return Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        format!("route type {rtm_type} is not unicast or local"),
                    ));
                }

                let mut found_oif = None;
                let mut prefsrc = None;
                let mut offset = NLMSG_HDR_LEN + RTMSG_LEN;
                while offset < nlmsg_len {
                    let rta_len = read_u16_ne(body, offset)
                        .map(usize::from)
                        .ok_or_else(|| io::Error::other("truncated rtattr header"))?;
                    let rta_type = read_u16_ne(body, offset + 2)
                        .ok_or_else(|| io::Error::other("truncated rtattr type"))?;
                    if rta_len < RTATTR_HDR_LEN || offset.saturating_add(rta_len) > nlmsg_len {
                        return Err(io::Error::other("malformed rtattr length in route reply"));
                    }
                    if rta_type == RTA_OIF {
                        if rta_len != RTATTR_HDR_LEN + 4 {
                            return Err(io::Error::other("malformed RTA_OIF attribute length"));
                        }
                        let oif = read_u32_ne(body, offset + RTATTR_HDR_LEN)
                            .ok_or_else(|| io::Error::other("truncated RTA_OIF value"))?;
                        found_oif = Some(oif);
                    } else if rta_type == RTA_PREFSRC {
                        let val_start = offset + RTATTR_HDR_LEN;
                        match expected_family {
                            AF_INET if rta_len == RTATTR_HDR_LEN + 4 => {
                                let bytes: [u8; 4] = body
                                    .get(val_start..val_start + 4)
                                    .and_then(|s| s.try_into().ok())
                                    .ok_or_else(|| {
                                        io::Error::other("truncated IPv4 RTA_PREFSRC")
                                    })?;
                                let ip = IpAddr::from(bytes);
                                if !ip.is_unspecified() {
                                    prefsrc = Some(ip);
                                }
                            }
                            AF_INET6 if rta_len == RTATTR_HDR_LEN + 16 => {
                                let bytes: [u8; 16] = body
                                    .get(val_start..val_start + 16)
                                    .and_then(|s| s.try_into().ok())
                                    .ok_or_else(|| {
                                        io::Error::other("truncated IPv6 RTA_PREFSRC")
                                    })?;
                                let ip = IpAddr::from(bytes);
                                if !ip.is_unspecified() {
                                    prefsrc = Some(ip);
                                }
                            }
                            _ => {
                                return Err(io::Error::other(
                                    "malformed RTA_PREFSRC attribute length",
                                ));
                            }
                        }
                    }
                    let step = align4(rta_len);
                    offset = offset.saturating_add(step);
                }

                if found_oif == Some(expected_ifindex.get()) {
                    Ok(RouteReply::Allowed { prefsrc })
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        format!(
                            "route selects output interface {found_oif:?}, expected {}",
                            expected_ifindex
                        ),
                    ))
                }
            }
            other => Err(io::Error::other(format!(
                "unexpected netlink message type {other} in route reply"
            ))),
        }
    }

    pub(crate) fn parse_getlink_by_name_reply(
        msg: &[u8],
        expected_seq: u32,
    ) -> io::Result<GetLinkByNameReply> {
        let nlmsg_len = read_u32_ne(msg, 0)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| io::Error::other("truncated netlink link header"))?;
        if nlmsg_len < NLMSG_HDR_LEN {
            return Err(io::Error::other("malformed netlink link message length"));
        }
        let nlmsg_type =
            read_u16_ne(msg, 4).ok_or_else(|| io::Error::other("truncated netlink link type"))?;
        let nlmsg_seq =
            read_u32_ne(msg, 8).ok_or_else(|| io::Error::other("truncated netlink link seq"))?;
        if nlmsg_seq != expected_seq {
            return Ok(GetLinkByNameReply::IgnoreSeq);
        }

        match nlmsg_type {
            NLMSG_ERROR => {
                if nlmsg_len < NLMSG_HDR_LEN + 4 || msg.len() < NLMSG_HDR_LEN + 4 {
                    return Err(io::Error::other("truncated netlink error payload"));
                }
                let code = read_i32_ne(msg, NLMSG_HDR_LEN)
                    .ok_or_else(|| io::Error::other("truncated netlink error code"))?;
                if code == -ENODEV {
                    return Ok(GetLinkByNameReply::NotFound);
                }
                if code < 0 {
                    let errno = code
                        .checked_neg()
                        .ok_or_else(|| io::Error::other("invalid netlink error code"))?;
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    Err(io::Error::other("unexpected netlink ACK for link query"))
                }
            }
            RTM_NEWLINK => {
                let min_len = NLMSG_HDR_LEN + IFINFOMSG_LEN;
                if nlmsg_len < min_len || msg.len() < min_len {
                    return Err(io::Error::other("truncated ifinfomsg in link reply"));
                }
                let info = msg
                    .get(NLMSG_HDR_LEN..min_len)
                    .ok_or_else(|| io::Error::other("missing ifinfomsg"))?;
                let ifi_family = info.first().copied().unwrap_or(u8::MAX);
                let ifi_index =
                    read_i32_ne(info, 4).ok_or_else(|| io::Error::other("missing ifi_index"))?;
                let ifi_flags =
                    read_u32_ne(info, 8).ok_or_else(|| io::Error::other("missing ifi_flags"))?;
                if ifi_family != AF_UNSPEC {
                    return Err(io::Error::other(format!(
                        "unexpected link reply family={ifi_family}"
                    )));
                }
                let Some(ifindex) = u32::try_from(ifi_index).ok().and_then(NonZeroU32::new) else {
                    return Ok(GetLinkByNameReply::NotFound);
                };
                let state = if (ifi_flags & IFF_UP) != 0 {
                    LinkState::Up
                } else {
                    LinkState::Down
                };
                Ok(GetLinkByNameReply::Found {
                    ifindex,
                    ifindex_i32: ifi_index,
                    state,
                })
            }
            other => Err(io::Error::other(format!(
                "unexpected netlink message type {other} in link reply"
            ))),
        }
    }

    /// Applies every netlink message in a `RTMGRP_LINK` datagram to `state`,
    /// recording each ordered state transition into `transitions`.
    ///
    /// Only `AF_UNSPEC` link notifications for `target_ifindex` are acted on
    /// (ignoring `AF_BRIDGE` bridge-port notifications), and `Deleted` is
    /// permanent.
    pub(crate) fn apply_watch_datagram(
        datagram: &[u8],
        target_ifindex: i32,
        state: &mut LinkState,
        transitions: &mut Vec<LinkState>,
    ) {
        let mut offset = 0usize;
        while offset.saturating_add(NLMSG_HDR_LEN) <= datagram.len() {
            let Some(nlmsg_len) =
                read_u32_ne(datagram, offset).and_then(|n| usize::try_from(n).ok())
            else {
                break;
            };
            if nlmsg_len < NLMSG_HDR_LEN || offset.saturating_add(nlmsg_len) > datagram.len() {
                break;
            }
            let Some(nlmsg_type) = read_u16_ne(datagram, offset + 4) else {
                break;
            };
            if matches!(nlmsg_type, RTM_NEWLINK | RTM_DELLINK)
                && nlmsg_len >= NLMSG_HDR_LEN + IFINFOMSG_LEN
                && let Some(info) =
                    datagram.get(offset + NLMSG_HDR_LEN..offset + NLMSG_HDR_LEN + IFINFOMSG_LEN)
            {
                let ifi_family = info.first().copied().unwrap_or(u8::MAX);
                let ifi_index = read_i32_ne(info, 4).unwrap_or(-1);
                let ifi_flags = read_u32_ne(info, 8).unwrap_or(0);
                if ifi_family == AF_UNSPEC && ifi_index == target_ifindex {
                    let next = match nlmsg_type {
                        RTM_DELLINK => Some(LinkState::Deleted),
                        RTM_NEWLINK if *state != LinkState::Deleted => {
                            Some(if (ifi_flags & IFF_UP) != 0 {
                                LinkState::Up
                            } else {
                                LinkState::Down
                            })
                        }
                        _ => None,
                    };
                    if let Some(next) = next
                        && next != *state
                    {
                        *state = next;
                        transitions.push(next);
                    }
                }
            }
            let step = align4(nlmsg_len);
            if step == 0 {
                break;
            }
            offset = offset.saturating_add(step);
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::num::NonZeroU32;

    use minip2p_transport::mio;
    use rustix::fd::{AsRawFd, OwnedFd};
    use rustix::io::{Errno, retry_on_intr};
    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recvfrom, sendto,
        socket_with,
    };
    use rustix::process::geteuid;
    use socket2::Socket as RawSocket;

    use super::netlink::{
        ENOPROTOOPT, GetLinkByNameReply, IFNAMSIZ, RTMGRP_LINK, RouteReply, apply_watch_datagram,
        encode_getlink_by_name_request, encode_getroute_request, parse_getlink_by_name_reply,
        parse_route_reply, sanitize_route_error,
    };
    use super::{LinkState, validate_name};
    use crate::error::QuicBindError;

    const MAX_QUERY_RECVS: usize = 16;

    fn errno_to_io(errno: Errno) -> io::Error {
        io::Error::from_raw_os_error(errno.raw_os_error())
    }

    /// Two-layer Linux interface guard: `SO_BINDTOIFINDEX` socket binding,
    /// per-transmit `RTM_GETROUTE` policy verification, and `RTMGRP_LINK` watch.
    pub(crate) struct InterfaceGuard {
        name: String,
        ifindex: NonZeroU32,
        ifindex_i32: i32,
        socket_uid: u32,
        query: OwnedFd,
        watch: OwnedFd,
        seq: u32,
        link_state: LinkState,
        initial_down_pending: bool,
    }

    impl InterfaceGuard {
        pub(crate) fn open(name: String) -> Result<Self, QuicBindError> {
            validate_name(&name)?;
            if name.len() >= IFNAMSIZ {
                return Err(QuicBindError::InterfaceNotFound { interface: name });
            }

            let query = socket_with(
                AddressFamily::NETLINK,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|e| {
                QuicBindError::interface(name.clone(), "open route netlink socket", &errno_to_io(e))
            })?;
            bind(&query, &SocketAddrNetlink::new(0, 0)).map_err(|e| {
                QuicBindError::interface(name.clone(), "bind route netlink socket", &errno_to_io(e))
            })?;

            let watch = socket_with(
                AddressFamily::NETLINK,
                SocketType::DGRAM,
                SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|e| {
                QuicBindError::interface(name.clone(), "open link watch socket", &errno_to_io(e))
            })?;
            bind(&watch, &SocketAddrNetlink::new(0, RTMGRP_LINK)).map_err(|e| {
                QuicBindError::interface(name.clone(), "bind link watch socket", &errno_to_io(e))
            })?;

            let seq = 1u32;
            let (ifindex, ifindex_i32, link_state) = query_link_by_name(&query, &name, seq)
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::NotFound {
                        QuicBindError::InterfaceNotFound {
                            interface: name.clone(),
                        }
                    } else {
                        QuicBindError::interface(name.clone(), "resolve interface", &error)
                    }
                })?;

            let socket_uid = geteuid().as_raw();
            Ok(Self {
                name,
                ifindex,
                ifindex_i32,
                socket_uid,
                query,
                watch,
                seq,
                link_state,
                initial_down_pending: link_state == LinkState::Down,
            })
        }

        pub(crate) fn name(&self) -> &str {
            &self.name
        }

        pub(crate) fn is_deleted(&self) -> bool {
            self.link_state == LinkState::Deleted
        }

        pub(crate) fn bind_socket(
            &self,
            socket: &RawSocket,
            ipv6: bool,
        ) -> Result<(), QuicBindError> {
            let result = if ipv6 {
                socket.bind_device_by_index_v6(Some(self.ifindex))
            } else {
                socket.bind_device_by_index_v4(Some(self.ifindex))
            };
            result.map_err(|error| {
                if error.raw_os_error() == Some(ENOPROTOOPT) {
                    QuicBindError::InterfaceUnsupported {
                        interface: self.name.clone(),
                        reason: "kernel does not support SO_BINDTOIFINDEX",
                    }
                } else {
                    QuicBindError::interface(self.name.clone(), "bind socket to interface", &error)
                }
            })
        }

        pub(crate) fn register_watch(
            &self,
            registry: &mio::Registry,
            token: mio::Token,
        ) -> io::Result<()> {
            let raw_fd = self.watch.as_raw_fd();
            let mut source = mio::unix::SourceFd(&raw_fd);
            registry.register(&mut source, token, mio::Interest::READABLE)
        }

        /// Queries normal OS routing policy for a UDP send to `dst`.
        ///
        /// When `src` is `None` (a wildcard socket with no explicit source),
        /// resolves the route's preferred source address (`RTA_PREFSRC`),
        /// re-checks routing policy with that concrete source so source-based
        /// rules and blackholes apply, and returns `Ok(Some(resolved_src))` so
        /// the caller pins that exact source address on the outgoing datagram.
        /// Refuses the send if the source cannot be determined.
        ///
        /// Never returns `io::ErrorKind::WouldBlock`.
        pub(crate) fn check_route(
            &mut self,
            src: Option<IpAddr>,
            local_port: u16,
            dst: SocketAddr,
        ) -> io::Result<Option<IpAddr>> {
            match self.link_state {
                LinkState::Deleted => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("QUIC interface `{}` was deleted", self.name),
                    ));
                }
                LinkState::Down => {
                    return Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        format!("QUIC interface `{}` is down", self.name),
                    ));
                }
                LinkState::Up => {}
            }

            let explicit_src = src.filter(|ip| !ip.is_unspecified());
            if explicit_src.is_some() {
                self.query_route_once(explicit_src, local_port, dst)?;
                return Ok(None);
            }

            let Some(resolved_src) = self.query_route_once(None, local_port, dst)? else {
                return Err(io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    format!(
                        "could not determine source address on QUIC interface `{}` for {dst}",
                        self.name
                    ),
                ));
            };
            self.query_route_once(Some(resolved_src), local_port, dst)?;
            Ok(Some(resolved_src))
        }

        fn query_route_once(
            &mut self,
            src: Option<IpAddr>,
            local_port: u16,
            dst: SocketAddr,
        ) -> io::Result<Option<IpAddr>> {
            let seq = self.next_seq();
            let (req, expected_family) =
                encode_getroute_request(seq, self.ifindex, self.socket_uid, src, local_port, dst)?;
            let kernel = SocketAddrNetlink::new(0, 0);
            retry_on_intr(|| sendto(&self.query, req.as_slice(), SendFlags::empty(), &kernel))
                .map_err(|e| sanitize_route_error(errno_to_io(e)))?;

            let mut reply_buf = [0u8; 4096];
            for _ in 0..MAX_QUERY_RECVS {
                let (init_len, real_len, from) =
                    retry_on_intr(|| recvfrom(&self.query, &mut reply_buf[..], RecvFlags::TRUNC))
                        .map_err(|e| sanitize_route_error(errno_to_io(e)))?;
                if !is_from_kernel(from) {
                    continue;
                }
                if real_len > reply_buf.len() {
                    return Err(io::Error::other("netlink route reply truncated"));
                }
                let slice = reply_buf
                    .get(..init_len)
                    .ok_or_else(|| io::Error::other("invalid netlink route reply length"))?;
                match parse_route_reply(slice, seq, expected_family, self.ifindex)? {
                    RouteReply::IgnoreSeq => continue,
                    RouteReply::Allowed { prefsrc } => return Ok(prefsrc),
                }
            }
            Err(io::Error::other("no matching netlink route reply received"))
        }

        /// Drains pending link notifications until `WouldBlock` and returns the
        /// ordered sequence of [`LinkState`] transitions observed since the
        /// last sync.
        ///
        /// Preserves transient `Down` -> `Up` flaps between polls as well as
        /// an initial `Down` observed at bind time. Any watch gap (`ENOBUFS`,
        /// truncated notification, or socket error) retires the guard
        /// permanently as [`LinkState::Deleted`] because `RTM_DELLINK` followed
        /// by an ifindex reuse cannot be ruled out.
        pub(crate) fn sync_links(&mut self) -> Vec<LinkState> {
            let mut transitions = Vec::new();
            if std::mem::take(&mut self.initial_down_pending) {
                transitions.push(LinkState::Down);
            }

            let mut lost_continuity = false;
            let mut buf = [0u8; 8192];

            loop {
                match retry_on_intr(|| recvfrom(&self.watch, &mut buf[..], RecvFlags::TRUNC)) {
                    Ok((init_len, real_len, from)) => {
                        if !is_from_kernel(from) {
                            continue;
                        }
                        if real_len > buf.len() {
                            lost_continuity = true;
                            continue;
                        }
                        if let Some(datagram) = buf.get(..init_len) {
                            apply_watch_datagram(
                                datagram,
                                self.ifindex_i32,
                                &mut self.link_state,
                                &mut transitions,
                            );
                        }
                    }
                    Err(Errno::AGAIN) => break,
                    Err(Errno::NOBUFS) => {
                        lost_continuity = true;
                    }
                    Err(_) => {
                        lost_continuity = true;
                        break;
                    }
                }
            }

            if lost_continuity && self.link_state != LinkState::Deleted {
                self.link_state = LinkState::Deleted;
                transitions.push(LinkState::Deleted);
            }

            transitions
        }

        fn next_seq(&mut self) -> u32 {
            self.seq = self.seq.wrapping_add(1);
            if self.seq == 0 {
                self.seq = 1;
            }
            self.seq
        }
    }

    /// Resolves an exact interface name and its initial [`LinkState`] via
    /// `RTM_GETLINK` with `IFLA_IFNAME`, avoiding `SIOCGIFINDEX`'s `:alias`
    /// truncation.
    fn query_link_by_name(
        query: &OwnedFd,
        name: &str,
        seq: u32,
    ) -> io::Result<(NonZeroU32, i32, LinkState)> {
        let req = encode_getlink_by_name_request(name, seq)?;
        let kernel = SocketAddrNetlink::new(0, 0);
        retry_on_intr(|| sendto(query, req.as_slice(), SendFlags::empty(), &kernel))
            .map_err(errno_to_io)?;

        let mut reply_buf = [0u8; 8192];
        for _ in 0..MAX_QUERY_RECVS {
            let (init_len, _real_len, from) =
                retry_on_intr(|| recvfrom(query, &mut reply_buf[..], RecvFlags::TRUNC))
                    .map_err(errno_to_io)?;
            if !is_from_kernel(from) {
                continue;
            }
            let slice = reply_buf
                .get(..init_len)
                .ok_or_else(|| io::Error::other("invalid netlink link reply length"))?;
            match parse_getlink_by_name_reply(slice, seq)? {
                GetLinkByNameReply::IgnoreSeq => continue,
                GetLinkByNameReply::Found {
                    ifindex,
                    ifindex_i32,
                    state,
                } => return Ok((ifindex, ifindex_i32, state)),
                GetLinkByNameReply::NotFound => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("interface `{name}` not found"),
                    ));
                }
            }
        }
        Err(io::Error::other("no matching netlink link reply received"))
    }

    fn is_from_kernel(from: Option<rustix::net::SocketAddrAny>) -> bool {
        match from {
            Some(addr) => SocketAddrNetlink::try_from(addr).is_ok_and(|nl| nl.pid() == 0),
            None => false,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::io;
    use std::net::{IpAddr, SocketAddr};

    use minip2p_transport::mio;
    use socket2::Socket as RawSocket;

    use super::{LinkState, validate_name};
    use crate::error::QuicBindError;

    pub(crate) struct InterfaceGuard {
        name: String,
    }

    impl InterfaceGuard {
        pub(crate) fn open(name: String) -> Result<Self, QuicBindError> {
            validate_name(&name)?;
            Err(QuicBindError::InterfaceUnsupported {
                interface: name,
                reason: "supported on Linux only",
            })
        }

        pub(crate) fn name(&self) -> &str {
            &self.name
        }

        pub(crate) fn is_deleted(&self) -> bool {
            false
        }

        pub(crate) fn bind_socket(
            &self,
            _socket: &RawSocket,
            _ipv6: bool,
        ) -> Result<(), QuicBindError> {
            Err(QuicBindError::InterfaceUnsupported {
                interface: self.name.clone(),
                reason: "supported on Linux only",
            })
        }

        pub(crate) fn register_watch(
            &self,
            _registry: &mio::Registry,
            _token: mio::Token,
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interface pinning is supported on Linux only",
            ))
        }

        pub(crate) fn check_route(
            &mut self,
            _src: Option<IpAddr>,
            _local_port: u16,
            _dst: SocketAddr,
        ) -> io::Result<Option<IpAddr>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interface pinning is supported on Linux only",
            ))
        }

        pub(crate) fn sync_links(&mut self) -> Vec<LinkState> {
            Vec::new()
        }
    }
}

pub(crate) use platform::InterfaceGuard;

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    use std::num::NonZeroU32;

    use super::netlink::{
        AF_INET, AF_INET6, AF_UNSPEC, GetLinkByNameReply, IFF_UP, IFINFOMSG_LEN, IFLA_IFNAME,
        IPPROTO_UDP, NLM_F_REQUEST, NLMSG_ERROR, NLMSG_HDR_LEN, RTA_DPORT, RTA_DST, RTA_IP_PROTO,
        RTA_OIF, RTA_PREFSRC, RTA_SPORT, RTA_SRC, RTA_UID, RTATTR_HDR_LEN, RTM_DELLINK,
        RTM_F_LOOKUP_TABLE, RTM_GETLINK, RTM_GETROUTE, RTM_NEWLINK, RTM_NEWROUTE, RTMSG_LEN,
        RTN_LOCAL, RTN_UNICAST, RouteReply, align4, apply_watch_datagram,
        encode_getlink_by_name_request, encode_getroute_request, is_ipv6_link_local,
        parse_getlink_by_name_reply, parse_route_reply, sanitize_route_error,
    };
    use super::{LinkState, validate_name};
    use crate::error::QuicBindError;
    use minip2p_core::platform::IoErrorKind;

    const AF_BRIDGE: u8 = 7;
    const RTN_BLACKHOLE: u8 = 6;

    fn build_nlmsg(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(NLMSG_HDR_LEN + payload.len()).expect("len fits u32");
        let mut out = Vec::with_capacity(NLMSG_HDR_LEN + payload.len());
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&msg_type.to_ne_bytes());
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn push_attr(buf: &mut Vec<u8>, rta_type: u16, value: &[u8]) {
        let len = u16::try_from(RTATTR_HDR_LEN + value.len()).expect("attr fits u16");
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(value);
        let pad = align4(usize::from(len)) - usize::from(len);
        buf.resize(buf.len() + pad, 0);
    }

    fn build_route_reply(seq: u32, family: u8, rtm_type: u8, oif: Option<u32>) -> Vec<u8> {
        let mut payload = vec![family, 32, 0, 0, 0, 0, 0, rtm_type];
        payload.extend_from_slice(&0u32.to_ne_bytes());
        if let Some(oif) = oif {
            push_attr(&mut payload, RTA_OIF, &oif.to_ne_bytes());
        }
        build_nlmsg(RTM_NEWROUTE, 0, seq, &payload)
    }

    fn build_link_msg(msg_type: u16, seq: u32, family: u8, ifindex: i32, flags: u32) -> Vec<u8> {
        let mut payload = vec![0u8; IFINFOMSG_LEN];
        if let Some(slot) = payload.first_mut() {
            *slot = family;
        }
        if let Some(slot) = payload.get_mut(4..8) {
            slot.copy_from_slice(&ifindex.to_ne_bytes());
        }
        if let Some(slot) = payload.get_mut(8..12) {
            slot.copy_from_slice(&flags.to_ne_bytes());
        }
        build_nlmsg(msg_type, 0, seq, &payload)
    }

    fn decode_attrs(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut attrs = Vec::new();
        let mut offset = 0;
        while offset + RTATTR_HDR_LEN <= bytes.len() {
            let len = usize::from(u16::from_ne_bytes(
                bytes
                    .get(offset..offset + 2)
                    .expect("len slice")
                    .try_into()
                    .expect("len"),
            ));
            let kind = u16::from_ne_bytes(
                bytes
                    .get(offset + 2..offset + 4)
                    .expect("kind slice")
                    .try_into()
                    .expect("kind"),
            );
            attrs.push((
                kind,
                bytes
                    .get(offset + 4..offset + len)
                    .expect("attr value")
                    .to_vec(),
            ));
            offset += align4(len);
        }
        attrs
    }

    #[test]
    fn validate_name_rejects_empty_and_nul() {
        assert!(matches!(
            validate_name(""),
            Err(QuicBindError::Interface {
                operation: "validate",
                kind: IoErrorKind::InvalidInput,
                ..
            })
        ));
        assert!(matches!(
            validate_name("eth0\0extra"),
            Err(QuicBindError::Interface {
                operation: "validate",
                kind: IoErrorKind::InvalidInput,
                ..
            })
        ));
        validate_name("eth0").expect("valid interface name");
    }

    #[test]
    fn encode_getroute_ipv4_includes_src_proto_ports_and_omits_oif() {
        let ifindex = NonZeroU32::new(7).expect("nonzero");
        let dst = SocketAddr::from((Ipv4Addr::new(192, 168, 5, 20), 4001));
        let src = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 10)));
        let (req, family) =
            encode_getroute_request(42, ifindex, 1000, src, 5555, dst).expect("encode");
        assert_eq!(family, AF_INET);
        let bytes = req.as_slice();
        assert_eq!(
            u32::from_ne_bytes(bytes.get(0..4).expect("len").try_into().expect("len")) as usize,
            bytes.len()
        );
        assert_eq!(
            u16::from_ne_bytes(bytes.get(4..6).expect("type").try_into().expect("type")),
            RTM_GETROUTE
        );
        assert_eq!(
            u16::from_ne_bytes(bytes.get(6..8).expect("flags").try_into().expect("flags")),
            NLM_F_REQUEST
        );
        assert_eq!(
            u32::from_ne_bytes(bytes.get(8..12).expect("seq").try_into().expect("seq")),
            42
        );
        assert_eq!(bytes.get(16), Some(&AF_INET));
        assert_eq!(bytes.get(17), Some(&32));
        assert_eq!(bytes.get(18), Some(&32));
        assert_eq!(
            u32::from_ne_bytes(
                bytes
                    .get(24..28)
                    .expect("rtm_flags")
                    .try_into()
                    .expect("rtm_flags")
            ),
            RTM_F_LOOKUP_TABLE
        );
        let attrs = decode_attrs(bytes.get(NLMSG_HDR_LEN + RTMSG_LEN..).expect("attrs"));
        assert_eq!(
            attrs,
            vec![
                (RTA_DST, vec![192, 168, 5, 20]),
                (RTA_SRC, vec![192, 168, 5, 10]),
                (RTA_UID, 1000u32.to_ne_bytes().to_vec()),
                (RTA_IP_PROTO, vec![IPPROTO_UDP]),
                (RTA_SPORT, 5555u16.to_be_bytes().to_vec()),
                (RTA_DPORT, 4001u16.to_be_bytes().to_vec()),
            ]
        );
    }

    #[test]
    fn encode_getroute_ipv6_link_local_sets_oif_and_checks_scope_id() {
        let ifindex = NonZeroU32::new(9).expect("nonzero");
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        assert!(is_ipv6_link_local(ll));
        assert!(!is_ipv6_link_local(Ipv6Addr::new(
            0xfd77, 0, 0, 0, 0, 0, 0, 2
        )));

        let bad = SocketAddr::V6(SocketAddrV6::new(ll, 4001, 0, 3));
        let err = encode_getroute_request(1, ifindex, 1000, None, 0, bad)
            .err()
            .expect("mismatched scope_id must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        for scope in [0, 9] {
            let dst = SocketAddr::V6(SocketAddrV6::new(ll, 4001, 0, scope));
            let (req, family) =
                encode_getroute_request(5, ifindex, 1000, None, 0, dst).expect("encode");
            assert_eq!(family, AF_INET6);
            let attrs = decode_attrs(
                req.as_slice()
                    .get(NLMSG_HDR_LEN + RTMSG_LEN..)
                    .expect("attrs"),
            );
            assert_eq!(
                attrs,
                vec![
                    (RTA_DST, ll.octets().to_vec()),
                    (RTA_UID, 1000u32.to_ne_bytes().to_vec()),
                    (RTA_IP_PROTO, vec![IPPROTO_UDP]),
                    (RTA_DPORT, 4001u16.to_be_bytes().to_vec()),
                    (RTA_OIF, 9u32.to_ne_bytes().to_vec()),
                ]
            );
        }

        let ula = Ipv6Addr::new(0xfd77, 0, 0, 0, 0, 0, 0, 2);
        let dst = SocketAddr::V6(SocketAddrV6::new(ula, 4001, 0, 0));
        let (req, _) = encode_getroute_request(6, ifindex, 1000, None, 0, dst).expect("encode");
        let attrs = decode_attrs(
            req.as_slice()
                .get(NLMSG_HDR_LEN + RTMSG_LEN..)
                .expect("attrs"),
        );
        assert!(!attrs.iter().any(|(kind, _)| *kind == RTA_OIF));
    }

    #[test]
    fn parse_route_reply_accepts_unicast_and_local_on_expected_oif_and_rejects_rest() {
        let ifindex = NonZeroU32::new(4).expect("nonzero");

        for rtm_type in [RTN_UNICAST, RTN_LOCAL] {
            let msg = build_route_reply(10, AF_INET, rtm_type, Some(4));
            assert_eq!(
                parse_route_reply(&msg, 10, AF_INET, ifindex).expect("allowed"),
                RouteReply::Allowed { prefsrc: None }
            );
        }

        let mut with_prefsrc = vec![AF_INET, 32, 0, 0, 0, 0, 0, RTN_UNICAST];
        with_prefsrc.extend_from_slice(&0u32.to_ne_bytes());
        push_attr(&mut with_prefsrc, RTA_OIF, &4u32.to_ne_bytes());
        push_attr(&mut with_prefsrc, RTA_PREFSRC, &[192, 168, 5, 10]);
        let prefsrc_msg = build_nlmsg(RTM_NEWROUTE, 0, 10, &with_prefsrc);
        assert_eq!(
            parse_route_reply(&prefsrc_msg, 10, AF_INET, ifindex).expect("allowed"),
            RouteReply::Allowed {
                prefsrc: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 10)))
            }
        );

        let wrong_seq = build_route_reply(99, AF_INET, RTN_UNICAST, Some(4));
        assert_eq!(
            parse_route_reply(&wrong_seq, 10, AF_INET, ifindex).expect("ignore"),
            RouteReply::IgnoreSeq
        );

        let wrong_oif = build_route_reply(10, AF_INET, RTN_UNICAST, Some(5));
        assert_eq!(
            parse_route_reply(&wrong_oif, 10, AF_INET, ifindex)
                .expect_err("wrong oif")
                .kind(),
            io::ErrorKind::NetworkUnreachable
        );

        let no_oif = build_route_reply(10, AF_INET, RTN_UNICAST, None);
        assert_eq!(
            parse_route_reply(&no_oif, 10, AF_INET, ifindex)
                .expect_err("missing oif")
                .kind(),
            io::ErrorKind::NetworkUnreachable
        );

        let blackhole = build_route_reply(10, AF_INET, RTN_BLACKHOLE, Some(4));
        assert_eq!(
            parse_route_reply(&blackhole, 10, AF_INET, ifindex)
                .expect_err("blackhole")
                .kind(),
            io::ErrorKind::NetworkUnreachable
        );

        let einval = build_nlmsg(NLMSG_ERROR, 0, 10, &(-22i32).to_ne_bytes());
        assert_eq!(
            parse_route_reply(&einval, 10, AF_INET, ifindex)
                .expect_err("einval")
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let eagain = build_nlmsg(NLMSG_ERROR, 0, 10, &(-11i32).to_ne_bytes());
        let err = parse_route_reply(&eagain, 10, AF_INET, ifindex).expect_err("eagain");
        assert_ne!(err.kind(), io::ErrorKind::WouldBlock);

        parse_route_reply(&[0u8; 4], 10, AF_INET, ifindex).expect_err("truncated must fail");
        let mut bad_attr = build_route_reply(10, AF_INET, RTN_UNICAST, None);
        bad_attr.extend_from_slice(&[0, 0, 4, 0]);
        let new_len = u32::try_from(bad_attr.len()).expect("len");
        bad_attr
            .get_mut(0..4)
            .expect("header")
            .copy_from_slice(&new_len.to_ne_bytes());
        parse_route_reply(&bad_attr, 10, AF_INET, ifindex).expect_err("bad attr must fail");
    }

    #[test]
    fn sanitize_route_error_never_returns_would_block() {
        let wb = io::Error::from(io::ErrorKind::WouldBlock);
        assert_eq!(sanitize_route_error(wb).kind(), io::ErrorKind::Other);
        let unreach = io::Error::from(io::ErrorKind::NetworkUnreachable);
        assert_eq!(
            sanitize_route_error(unreach).kind(),
            io::ErrorKind::NetworkUnreachable
        );
    }

    #[test]
    fn watch_ignores_af_bridge_tracks_iff_up_and_makes_deleted_permanent() {
        let mut state = LinkState::Up;
        let mut transitions = Vec::new();

        let bridge_del = build_link_msg(RTM_DELLINK, 0, AF_BRIDGE, 5, 0);
        apply_watch_datagram(&bridge_del, 5, &mut state, &mut transitions);
        assert_eq!(state, LinkState::Up);
        assert!(transitions.is_empty());

        let other_del = build_link_msg(RTM_DELLINK, 0, AF_UNSPEC, 6, 0);
        apply_watch_datagram(&other_del, 5, &mut state, &mut transitions);
        assert_eq!(state, LinkState::Up);
        assert!(transitions.is_empty());

        let mut flap = build_link_msg(RTM_NEWLINK, 0, AF_UNSPEC, 5, 0);
        flap.extend_from_slice(&build_link_msg(RTM_NEWLINK, 0, AF_UNSPEC, 5, IFF_UP));
        apply_watch_datagram(&flap, 5, &mut state, &mut transitions);
        assert_eq!(state, LinkState::Up);
        assert_eq!(transitions, vec![LinkState::Down, LinkState::Up]);
        transitions.clear();

        let mut coalesced = build_link_msg(RTM_DELLINK, 0, AF_UNSPEC, 5, 0);
        coalesced.extend_from_slice(&build_link_msg(RTM_NEWLINK, 0, AF_UNSPEC, 5, IFF_UP));
        apply_watch_datagram(&coalesced, 5, &mut state, &mut transitions);
        assert_eq!(state, LinkState::Deleted);
        assert_eq!(transitions, vec![LinkState::Deleted]);
    }

    #[test]
    fn getlink_by_name_encode_and_decode_handles_up_down_and_enodev() {
        let req = encode_getlink_by_name_request("lan0", 12).expect("encode");
        let bytes = req.as_slice();
        assert_eq!(
            u16::from_ne_bytes(bytes.get(4..6).expect("type").try_into().expect("type")),
            RTM_GETLINK
        );
        assert_eq!(
            u32::from_ne_bytes(bytes.get(8..12).expect("seq").try_into().expect("seq")),
            12
        );
        let attrs = decode_attrs(bytes.get(NLMSG_HDR_LEN + IFINFOMSG_LEN..).expect("attrs"));
        assert_eq!(attrs, vec![(IFLA_IFNAME, b"lan0\0".to_vec())]);

        let up = build_link_msg(RTM_NEWLINK, 12, AF_UNSPEC, 7, IFF_UP);
        assert_eq!(
            parse_getlink_by_name_reply(&up, 12).expect("up"),
            GetLinkByNameReply::Found {
                ifindex: NonZeroU32::new(7).expect("nonzero"),
                ifindex_i32: 7,
                state: LinkState::Up,
            }
        );
        let down = build_link_msg(RTM_NEWLINK, 12, AF_UNSPEC, 7, 0);
        assert_eq!(
            parse_getlink_by_name_reply(&down, 12).expect("down"),
            GetLinkByNameReply::Found {
                ifindex: NonZeroU32::new(7).expect("nonzero"),
                ifindex_i32: 7,
                state: LinkState::Down,
            }
        );
        let enodev = build_nlmsg(NLMSG_ERROR, 0, 12, &(-19i32).to_ne_bytes());
        assert_eq!(
            parse_getlink_by_name_reply(&enodev, 12).expect("enodev"),
            GetLinkByNameReply::NotFound
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn colon_alias_typo_does_not_match_loopback() {
        let err = super::InterfaceGuard::open("lo:typo".to_owned())
            .err()
            .expect("lo:typo must not resolve to lo");
        assert_eq!(
            err,
            QuicBindError::InterfaceNotFound {
                interface: "lo:typo".to_owned()
            }
        );
    }
}
