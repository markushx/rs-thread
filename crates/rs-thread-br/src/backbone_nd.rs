//! Backbone Router ND proxy for Domain Unicast Addresses (ADR 0004, step 2).
//!
//! A Primary Backbone Router makes the Domain Unicast Addresses (DUAs) of its
//! Thread devices reachable from the Ethernet / Wi-Fi backbone.  Backbone hosts
//! resolve a DUA with IPv6 Neighbor Discovery (RFC 4861): they multicast a
//! Neighbor Solicitation (NS) to the DUA's solicited-node group, and whoever
//! owns the address answers with a Neighbor Advertisement (NA).  The Thread
//! device is not on the backbone, so the Primary BBR answers **on its behalf**
//! (ND proxying): for every registered DUA it joins the solicited-node group
//! and replies to an NS with a proxy NA carrying the BR's own backbone MAC and
//! the Override flag, so the host caches `DUA → BR MAC` and forwards the packet
//! to the BR, which routes it into the Thread mesh.
//!
//! This module splits cleanly (ADR 0004): the packet layer below
//! ([`solicited_node_multicast`], [`parse_neighbor_solicitation`],
//! [`build_neighbor_advertisement`], [`build_neighbor_solicitation`]) is pure
//! and unit-tested; [`NdProxySocket`] is the thin raw-ICMPv6 I/O driver,
//! modelled on [`crate::routing`].
//!
//! The ICMPv6 checksum is computed in software (reusing the `routing`
//! module's `icmpv6_checksum_write`); the kernel recomputes it on send for
//! `IPPROTO_ICMPV6` sockets, and verifies it on receive, so received packets
//! here are already checksum-valid.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::routing::{get_if_index, get_link_local_addr, icmpv6_checksum_write};

/// ICMPv6 Neighbor Solicitation message type (RFC 4861 §4.3).
const NS_TYPE: u8 = 135;
/// ICMPv6 Neighbor Advertisement message type (RFC 4861 §4.4).
const NA_TYPE: u8 = 136;
/// Source Link-Layer Address option (RFC 4861 §4.6.1).
const OPT_SRC_LLADDR: u8 = 1;
/// Target Link-Layer Address option (RFC 4861 §4.6.1).
const OPT_TGT_LLADDR: u8 = 2;

/// NA Solicited flag (byte 4, bit 6).
const NA_FLAG_SOLICITED: u8 = 0x40;
/// NA Override flag (byte 4, bit 5).
const NA_FLAG_OVERRIDE: u8 = 0x20;

/// All-nodes link-local multicast (ff02::1), the NA destination when the NS
/// came from the unspecified address (DAD).
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// Hop limit of every NDP packet (RFC 4861 §6.1.2 / §7.1.1: MUST be 255).
const ND_HOP_LIMIT: u32 = 255;

// NS = 4 (header) + 4 (reserved) + 16 (target) = 24, before options.
const NS_MIN_LEN: usize = 24;
// NA = 24 + 8 (Target Link-Layer Address option) = 32.
const NA_LEN: usize = 32;

/// The solicited-node multicast address of `addr`:
/// `ff02::1:ffXX:XXXX`, where `XXXXXX` is the low 24 bits of `addr`
/// (RFC 4291 §2.7.1).
pub fn solicited_node_multicast(addr: Ipv6Addr) -> Ipv6Addr {
    let o = addr.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(o[13]),
        u16::from_be_bytes([o[14], o[15]]),
    )
}

/// What a parsed Neighbor Solicitation tells us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborSolicitation {
    /// The address being resolved.
    pub target: Ipv6Addr,
    /// The Source Link-Layer Address option, if present (absent for DAD).
    pub source_lladdr: Option<[u8; 6]>,
}

/// Parses an ICMPv6 Neighbor Solicitation (the ICMPv6 message, without the
/// IPv6 header — an `IPPROTO_ICMPV6` raw socket delivers exactly this).
/// Returns `None` if `pkt` is not a well-formed NS.
pub fn parse_neighbor_solicitation(pkt: &[u8]) -> Option<NeighborSolicitation> {
    if pkt.len() < NS_MIN_LEN || pkt[0] != NS_TYPE || pkt[1] != 0 {
        return None;
    }
    let mut t = [0u8; 16];
    t.copy_from_slice(&pkt[8..24]);
    let target = Ipv6Addr::from(t);

    // Options follow the fixed part; each is type, length-in-8-byte-units, data.
    let mut source_lladdr = None;
    let mut i = NS_MIN_LEN;
    while i + 2 <= pkt.len() {
        let otype = pkt[i];
        let olen = usize::from(pkt[i + 1]) * 8;
        if olen == 0 || i + olen > pkt.len() {
            break;
        }
        if otype == OPT_SRC_LLADDR && olen >= 8 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&pkt[i + 2..i + 8]);
            source_lladdr = Some(m);
        }
        i += olen;
    }
    Some(NeighborSolicitation {
        target,
        source_lladdr,
    })
}

/// Builds a proxy Neighbor Advertisement for `target`, carrying `target_mac`
/// in a Target Link-Layer Address option, with the Override flag always set
/// (RFC 4861 §7.2.4) and Solicited set when it answers a unicast resolution.
/// `src`/`dst` are only used for the checksum pseudo-header.
pub fn build_neighbor_advertisement(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    target: Ipv6Addr,
    target_mac: [u8; 6],
    solicited: bool,
) -> [u8; NA_LEN] {
    let mut pkt = [0u8; NA_LEN];
    pkt[0] = NA_TYPE;
    // byte 4: R=0 (we are not a router for this address), S, O.
    pkt[4] = NA_FLAG_OVERRIDE | if solicited { NA_FLAG_SOLICITED } else { 0 };
    pkt[8..24].copy_from_slice(&target.octets());
    // Target Link-Layer Address option: type 2, length 1 (×8 = 8 bytes).
    pkt[24] = OPT_TGT_LLADDR;
    pkt[25] = 1;
    pkt[26..32].copy_from_slice(&target_mac);
    icmpv6_checksum_write(src, dst, &mut pkt);
    pkt
}

/// Builds a Neighbor Solicitation for `target` (for Duplicate Address
/// Detection of a newly registered DUA).  With `src_mac` a Source Link-Layer
/// Address option is appended; DAD solicitations use the unspecified source
/// (`::`) and omit it (RFC 4862 §5.4.2).  The destination used for the
/// checksum is `target`'s solicited-node group.
pub fn build_neighbor_solicitation(
    src: Ipv6Addr,
    target: Ipv6Addr,
    src_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let len = if src_mac.is_some() { 32 } else { NS_MIN_LEN };
    let mut pkt = vec![0u8; len];
    pkt[0] = NS_TYPE;
    pkt[8..24].copy_from_slice(&target.octets());
    if let Some(m) = src_mac {
        pkt[24] = OPT_SRC_LLADDR;
        pkt[25] = 1;
        pkt[26..32].copy_from_slice(&m);
    }
    icmpv6_checksum_write(src, solicited_node_multicast(target), &mut pkt);
    pkt
}

// ---------------------------------------------------------------------------
// Raw-ICMPv6 I/O driver
// ---------------------------------------------------------------------------

/// Largest ND packet we read (plenty for an NS with options).
const RX_BUF: usize = 1500;

/// A raw ICMPv6 socket on the backbone interface that answers Neighbor
/// Solicitations for a set of proxied DUAs with proxy Neighbor Advertisements.
///
/// Requires `CAP_NET_RAW` on Linux (or running as root).
#[derive(Debug)]
pub struct NdProxySocket {
    sock: AsyncFd<Socket>,
    if_index: u32,
    /// Our link-local address on the backbone interface (NA source).
    src: Ipv6Addr,
    /// Our backbone link-layer address (the NA Target Link-Layer Address).
    mac: [u8; 6],
}

impl NdProxySocket {
    /// Opens the raw ICMPv6 socket on `ifname` and resolves its index, MAC and
    /// link-local address.
    pub fn open(ifname: &str) -> std::io::Result<Self> {
        let if_index = get_if_index(ifname)?;
        let src = get_link_local_addr(ifname)?;
        let mac = get_mac_addr(ifname)?;

        let sock = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
        sock.set_nonblocking(true)?;
        sock.set_multicast_hops_v6(ND_HOP_LIMIT)?;
        sock.set_unicast_hops_v6(ND_HOP_LIMIT)?;
        sock.set_multicast_if_v6(if_index)?;

        #[allow(deprecated)]
        let sock = AsyncFd::new(sock)?;
        Ok(Self {
            sock,
            if_index,
            src,
            mac,
        })
    }

    /// The backbone MAC used in proxy advertisements.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Joins the solicited-node multicast group of `dua`, so the kernel
    /// delivers Neighbor Solicitations for it to this socket.
    pub fn join_dua(&self, dua: Ipv6Addr) -> std::io::Result<()> {
        self.sock
            .get_ref()
            .join_multicast_v6(&solicited_node_multicast(dua), self.if_index)
    }

    /// Leaves the solicited-node multicast group of `dua`.
    pub fn leave_dua(&self, dua: Ipv6Addr) -> std::io::Result<()> {
        self.sock
            .get_ref()
            .leave_multicast_v6(&solicited_node_multicast(dua), self.if_index)
    }

    /// Awaits one ICMPv6 packet and returns the parsed Neighbor Solicitation
    /// (with the soliciting host's address) if that is what it was, else
    /// `None`.  Kept separate from [`send_proxy_na`](Self::send_proxy_na) so a
    /// caller can `select!` the receive against other events while mutating its
    /// defended-address set between calls.
    pub async fn recv_ns(&self) -> std::io::Result<Option<(NeighborSolicitation, Ipv6Addr)>> {
        let (pkt, from) = self.recv().await?;
        Ok(parse_neighbor_solicitation(&pkt).map(|ns| (ns, from)))
    }

    /// Sends a proxy Neighbor Advertisement for `target`, carrying this BR's
    /// backbone MAC with the Override flag.  Unicasts it to `soliciting_host`;
    /// if that is the unspecified address (a DAD solicitation), answers to
    /// all-nodes (RFC 4861 §7.2.4).
    pub async fn send_proxy_na(
        &self,
        target: Ipv6Addr,
        soliciting_host: Ipv6Addr,
    ) -> std::io::Result<()> {
        let solicited = !soliciting_host.is_unspecified();
        let dst = if solicited {
            soliciting_host
        } else {
            ALL_NODES
        };
        let na = build_neighbor_advertisement(self.src, dst, target, self.mac, solicited);
        let to = SocketAddr::V6(SocketAddrV6::new(dst, 0, 0, self.if_index));
        self.send(&na, &to.into()).await?;
        log::debug!("backbone ND: proxied NA for {target} -> {:x?}", self.mac);
        Ok(())
    }

    async fn recv(&self) -> std::io::Result<(Vec<u8>, Ipv6Addr)> {
        use std::os::fd::AsRawFd;
        let fd = self.sock.get_ref().as_raw_fd();
        loop {
            let mut guard = self.sock.readable().await?;
            let mut buf = [0u8; RX_BUF];
            // `nix::recvfrom` is a safe wrapper over a plain `&mut [u8]`; an
            // `IPPROTO_ICMPV6` socket on IPv6 always reports an IPv6 source.
            let io = guard.try_io(|_| {
                nix::sys::socket::recvfrom::<nix::sys::socket::SockaddrIn6>(fd, &mut buf)
                    .map_err(std::io::Error::from)
            });
            match io {
                Ok(Ok((n, from))) => {
                    let ip = from.map(|s| s.ip()).unwrap_or(Ipv6Addr::UNSPECIFIED);
                    return Ok((buf[..n].to_vec(), ip));
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    async fn send(&self, pkt: &[u8], to: &socket2::SockAddr) -> std::io::Result<()> {
        loop {
            let mut guard = self.sock.writable().await?;
            match guard.try_io(|inner| inner.get_ref().send_to(pkt, to).map(|_| ())) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

/// Returns the link-layer (MAC) address of `ifname`.
fn get_mac_addr(ifname: &str) -> std::io::Result<[u8; 6]> {
    for entry in nix::ifaddrs::getifaddrs().map_err(std::io::Error::from)? {
        if entry.interface_name != ifname {
            continue;
        }
        let Some(sa) = entry.address else { continue };
        if let Some(link) = sa.as_link_addr()
            && let Some(mac) = link.addr()
        {
            return Ok(mac);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("no link-layer address on {ifname}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0x1122, 0x3344, 0x5566, 0x7788);
    const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    #[test]
    fn solicited_node_of_known_address() {
        // Low 24 bits of DUA are 66:77:88.
        assert_eq!(
            solicited_node_multicast(DUA),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff66, 0x7788)
        );
    }

    #[test]
    fn parse_ns_with_source_lladdr() {
        let ns =
            build_neighbor_solicitation(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), DUA, Some(MAC));
        let parsed = parse_neighbor_solicitation(&ns).expect("valid NS");
        assert_eq!(parsed.target, DUA);
        assert_eq!(parsed.source_lladdr, Some(MAC));
    }

    #[test]
    fn parse_dad_ns_has_no_source_lladdr() {
        let ns = build_neighbor_solicitation(Ipv6Addr::UNSPECIFIED, DUA, None);
        let parsed = parse_neighbor_solicitation(&ns).expect("valid NS");
        assert_eq!(parsed.target, DUA);
        assert_eq!(parsed.source_lladdr, None);
    }

    #[test]
    fn rejects_non_ns() {
        // A Neighbor Advertisement, not a Solicitation.
        let na =
            build_neighbor_advertisement(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, DUA, MAC, true);
        assert!(parse_neighbor_solicitation(&na).is_none());
        assert!(parse_neighbor_solicitation(&[]).is_none());
        assert!(parse_neighbor_solicitation(&[NS_TYPE, 0, 0]).is_none());
    }

    #[test]
    fn na_has_override_and_target_lladdr() {
        let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        let na = build_neighbor_advertisement(src, dst, DUA, MAC, true);
        assert_eq!(na[0], NA_TYPE);
        assert_eq!(na[4] & NA_FLAG_OVERRIDE, NA_FLAG_OVERRIDE);
        assert_eq!(na[4] & NA_FLAG_SOLICITED, NA_FLAG_SOLICITED);
        assert_eq!(&na[8..24], &DUA.octets());
        assert_eq!(na[24], OPT_TGT_LLADDR);
        assert_eq!(na[25], 1);
        assert_eq!(&na[26..32], &MAC);
        // Checksum field was written (non-zero for this input).
        assert_ne!(&na[2..4], &[0, 0]);
    }

    #[test]
    fn unsolicited_na_clears_solicited_flag() {
        let na = build_neighbor_advertisement(Ipv6Addr::LOCALHOST, ALL_NODES, DUA, MAC, false);
        assert_eq!(na[4] & NA_FLAG_SOLICITED, 0);
        assert_eq!(na[4] & NA_FLAG_OVERRIDE, NA_FLAG_OVERRIDE);
    }

    #[test]
    fn ns_checksum_is_nonzero() {
        let ns = build_neighbor_solicitation(Ipv6Addr::UNSPECIFIED, DUA, None);
        assert_eq!(ns.len(), NS_MIN_LEN);
        assert_ne!(&ns[2..4], &[0, 0]);
    }
}
