//! Border routing: OMR prefix selection and RA/RIO advertisement.
//!
//! # What this does
//!
//! 1. **OMR prefix selection** — picks a stable ULA /64 (or generates a fresh
//!    one) and publishes it into the Thread Network Data.
//!
//! 2. **RA/RIO transmission** — sends periodic ICMPv6 Router Advertisements on
//!    the backbone link that contain a Route Information Option (RIO) for the
//!    OMR prefix, so that backbone hosts route Thread-bound traffic through this
//!    border router.
//!
//! 3. **Backbone RA ingestion** — [`parse_ra`] reads the Prefix Information
//!    (RFC 4861) and Route Information (RFC 4191) options out of a Router
//!    Advertisement received from another backbone router (ADR 0004 step 5).
//!    [`RoutingManager::run_with`] receives RAs on the backbone socket and
//!    hands each Route Information Option to its callback: a non-zero lifetime
//!    publishes the route into Thread Network Data, a zero lifetime withdraws
//!    it (RFC 4191 §3.1).
//!
//! # Sending RAs
//!
//! Router Advertisements use a raw `AF_INET6 SOCK_RAW IPPROTO_ICMPV6` socket.
//! RFC 4861 §6.1.2 requires hop limit 255 for all NDP packets; this is enforced
//! via `set_multicast_hops_v6(255)`.  The ICMPv6 checksum is computed in
//! software over the pseudo-header (RFC 2460 §8.1) so no unsafe `setsockopt`
//! is needed.
//!
//! The initial sequence is three RAs at 2-second intervals (RFC 4861 §6.2.4
//! recommends at least `MIN_DELAY_BETWEEN_RAS` = 3 s, but we use 2 s for fast
//! convergence on boot).  After that, one RA every `RA_INTERVAL_SECS`.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::time::{Duration, sleep};

/// Destination for Router Advertisements: all-nodes multicast (ff02::1).
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// Hop limit used for all NDP packets (RFC 4861 §6.1.2).
const ND_HOP_LIMIT: u32 = 255;

/// Periodic RA interval (seconds) after the initial burst.
const RA_INTERVAL_SECS: u64 = 200;

/// Route lifetime carried in the RIO option (seconds).
const ROUTE_LIFETIME_SECS: u32 = 1800;

// RA header (16 bytes) + RIO option for a /64 (16 bytes).
const RA_LEN: usize = 32;

/// An Off-Mesh-Routable (OMR) prefix: a /64 published into the Thread Network
/// Data and advertised via RA/RIO on the backbone link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmrPrefix {
    /// The /64 ULA prefix address (the low 64 bits are always 0).
    pub prefix: Ipv6Addr,
    /// Prefix length (always 64 for an OMR prefix).
    pub prefix_len: u8,
}

impl OmrPrefix {
    /// Generates a fresh random ULA /64 using time + PID as entropy.
    ///
    /// Not cryptographically strong; ULA prefixes are not secret and the
    /// result only needs to be unique across border routers in the same
    /// network.
    pub fn random() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_nanos() as u64;
        let pid = std::process::id() as u64;
        // splitmix64 to mix time and PID into a 40-bit global ID.
        let mut h = now ^ pid.wrapping_mul(0x9e3779b97f4a7c15);
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58476d1ce4e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d049bb133111eb);
        h ^= h >> 31;
        let mut addr = [0u8; 16];
        addr[0] = 0xfd; // ULA prefix
        addr[1..6].copy_from_slice(&h.to_le_bytes()[..5]);
        Self {
            prefix: Ipv6Addr::from(addr),
            prefix_len: 64,
        }
    }
}

/// Routing manager: owns the OMR prefix and drives the RA/RIO loop.
#[derive(Debug)]
pub struct RoutingManager {
    backbone_ifname: String,
    omr_prefix: Option<OmrPrefix>,
}

impl RoutingManager {
    /// Creates a new routing manager bound to `backbone_ifname` (e.g. `"eth0"`).
    pub fn new(backbone_ifname: impl Into<String>) -> Self {
        Self {
            backbone_ifname: backbone_ifname.into(),
            omr_prefix: None,
        }
    }

    /// The currently active OMR prefix, if one has been selected.
    pub fn omr_prefix(&self) -> Option<OmrPrefix> {
        self.omr_prefix
    }

    /// Sets the OMR prefix to advertise.  Calling this before [`run`](Self::run)
    /// prevents the manager from generating a random one.
    pub fn set_omr_prefix(&mut self, prefix: OmrPrefix) {
        self.omr_prefix = Some(prefix);
    }

    /// Selects (or generates) an OMR prefix and starts the RA/RIO advertisement
    /// loop on the backbone link, discarding any ingested routes.
    ///
    /// This function does not return unless cancelled by dropping the future.
    ///
    /// Requires `CAP_NET_RAW` on Linux (or running as root).
    pub async fn run(&mut self) -> std::io::Result<()> {
        self.run_with(|_| {}).await
    }

    /// Like [`run`](Self::run), but also **ingests** Router Advertisements
    /// received on the backbone link (ADR 0004 step 5): each one is parsed
    /// with [`parse_ra`], and `on_route` is called once per Route Information
    /// Option (the backbone routes a Border Router pushes into, or withdraws
    /// from, Thread Network Data). A non-zero [`DiscoveredPrefix::lifetime`]
    /// advertises the route; a zero lifetime withdraws it (RFC 4191 §3.1), so
    /// the caller removes the matching external route. On-link Prefix
    /// Information options are logged but not forwarded; our own
    /// advertisements are ignored (multicast loopback is disabled).
    pub async fn run_with(
        &mut self,
        mut on_route: impl FnMut(DiscoveredPrefix),
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        if self.omr_prefix.is_none() {
            self.omr_prefix = Some(OmrPrefix::random());
        }
        let omr = self.omr_prefix.unwrap();

        let if_index = get_if_index(&self.backbone_ifname)?;
        let src = get_link_local_addr(&self.backbone_ifname)?;

        log::info!(
            "RoutingManager: OMR {}/{} on {} (src {})",
            omr.prefix,
            omr.prefix_len,
            self.backbone_ifname,
            src
        );

        // Raw ICMPv6 socket.
        let socket = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
        socket.set_nonblocking(true)?;
        // NDP packets must have hop limit 255 (RFC 4861 §6.1.2).
        socket.set_multicast_hops_v6(ND_HOP_LIMIT)?;
        // Multicast traffic leaves on (and is received from) the backbone.
        socket.set_multicast_if_v6(if_index)?;
        // Do not receive our own advertisements back.
        socket.set_multicast_loop_v6(false)?;

        // AsyncFd::new is deprecated in favor of AsyncFd::register (unsafe),
        // but socket2::Socket is I/O-safe (it owns its fd).
        #[allow(deprecated)]
        let async_socket = AsyncFd::new(socket)?;
        let fd = async_socket.get_ref().as_raw_fd();
        let dst = SocketAddr::V6(SocketAddrV6::new(ALL_NODES, 0, 0, if_index));
        let dst_addr = socket2::SockAddr::from(dst);

        // Three initial RAs at 2-second intervals (fast convergence on boot).
        for i in 0..3u32 {
            let pkt = build_ra_rio(src, omr);
            send_ra(&async_socket, &pkt, &dst_addr).await?;
            if i < 2 {
                sleep(Duration::from_secs(2)).await;
            }
        }

        let mut timer = tokio::time::interval(Duration::from_secs(RA_INTERVAL_SECS));
        timer.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                _ = timer.tick() => {
                    let pkt = build_ra_rio(src, omr);
                    send_ra(&async_socket, &pkt, &dst_addr).await?;
                }
                received = recv_icmp6(&async_socket, fd) => {
                    let (pkt, from) = received?;
                    if from == src {
                        continue; // our own advertisement
                    }
                    let Some(ra) = parse_ra(&pkt) else { continue };
                    for p in ra.prefixes {
                        match p.kind {
                            PrefixKind::Route if p.lifetime > 0 => {
                                log::info!(
                                    "RoutingManager: learned route {}/{} (lifetime {}s) from {from}",
                                    p.prefix, p.prefix_len, p.lifetime
                                );
                                on_route(p);
                            }
                            PrefixKind::Route => {
                                log::info!(
                                    "RoutingManager: route {}/{} withdrawn by {from}",
                                    p.prefix, p.prefix_len
                                );
                                on_route(p);
                            }
                            PrefixKind::OnLink => log::debug!(
                                "RoutingManager: on-link prefix {}/{} advertised by {from}",
                                p.prefix, p.prefix_len
                            ),
                        }
                    }
                }
            }
        }
    }
}

/// Receives one ICMPv6 message, returning its bytes and source address.
async fn recv_icmp6(
    socket: &AsyncFd<Socket>,
    fd: std::os::fd::RawFd,
) -> std::io::Result<(Vec<u8>, Ipv6Addr)> {
    loop {
        let mut guard = socket.readable().await?;
        let mut buf = [0u8; 1500];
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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns the interface index for `name`.
pub(crate) fn get_if_index(name: &str) -> std::io::Result<u32> {
    nix::net::if_::if_nametoindex(name).map_err(std::io::Error::from)
}

/// Returns the link-local IPv6 address assigned to `ifname`.
pub(crate) fn get_link_local_addr(ifname: &str) -> std::io::Result<Ipv6Addr> {
    for entry in nix::ifaddrs::getifaddrs().map_err(std::io::Error::from)? {
        if entry.interface_name != ifname {
            continue;
        }
        let Some(sa) = entry.address else { continue };
        let Some(sin6) = sa.as_sockaddr_in6() else {
            continue;
        };
        let ip = sin6.ip();
        let octs = ip.octets();
        // Link-local range: fe80::/10.
        if octs[0] == 0xfe && (octs[1] & 0xc0) == 0x80 {
            return Ok(ip);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("no link-local IPv6 address on {ifname}"),
    ))
}

/// Builds a 32-byte ICMPv6 Router Advertisement with one Route Information
/// Option for `omr`, sourced from `src`, destined for ff02::1.
fn build_ra_rio(src: Ipv6Addr, omr: OmrPrefix) -> [u8; RA_LEN] {
    let mut pkt = [0u8; RA_LEN];

    // ICMPv6 Router Advertisement header (type 134, code 0).
    pkt[0] = 134; // type: RA
    // pkt[1] = 0  code
    // pkt[2..4] = checksum (computed below)
    // pkt[4] = 0  cur hop limit (unspecified = host default)
    // pkt[5] = 0  M=0 O=0
    // pkt[6..8] = 0  router lifetime = 0 (not a default router; we only carry a RIO)
    // pkt[8..12] = 0  reachable time
    // pkt[12..16] = 0  retrans timer

    // Route Information Option (RFC 4191 type 24), /64 → 16 bytes → length field = 2.
    pkt[16] = 24; // type
    pkt[17] = 2; // length in 8-byte units (2 × 8 = 16 bytes)
    pkt[18] = omr.prefix_len; // prefix length (64)
    // pkt[19] = 0  prf = medium (bits 4:3 = 0), reserved = 0
    pkt[20..24].copy_from_slice(&ROUTE_LIFETIME_SECS.to_be_bytes());
    // For a /64, only the first 8 bytes of the prefix are significant.
    pkt[24..32].copy_from_slice(&omr.prefix.octets()[..8]);

    icmpv6_checksum_write(src, ALL_NODES, &mut pkt);
    pkt
}

/// Computes the ICMPv6 checksum over the pseudo-header and writes it at
/// bytes 2–3 of `msg` (the checksum field must be zeroed before calling).
pub(crate) fn icmpv6_checksum_write(src: Ipv6Addr, dst: Ipv6Addr, msg: &mut [u8]) {
    // Zero the checksum field first.
    msg[2] = 0;
    msg[3] = 0;

    let len = msg.len() as u32;
    let mut acc: u32 = 0;

    let mut add = |bytes: &[u8]| {
        let (chunks, remainder) = bytes.as_chunks::<2>();
        for chunk in chunks {
            acc = acc.wrapping_add(u16::from_be_bytes([chunk[0], chunk[1]]) as u32);
        }
        if let [b] = remainder {
            acc = acc.wrapping_add((*b as u32) << 8);
        }
    };

    // IPv6 pseudo-header: src, dst, upper-layer length, zeros, next header 58.
    add(&src.octets());
    add(&dst.octets());
    add(&len.to_be_bytes());
    add(&[0u8, 0, 0, 58]); // 3 reserved zeros + ICMPv6 next-header = 58

    add(msg);

    // Fold carry bits.
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let cksum = !(acc as u16);
    msg[2..4].copy_from_slice(&cksum.to_be_bytes());
}

/// Sends `pkt` to `dst` on `socket`, waiting for writability via tokio.
async fn send_ra(
    socket: &AsyncFd<Socket>,
    pkt: &[u8],
    dst: &socket2::SockAddr,
) -> std::io::Result<()> {
    loop {
        let mut guard = socket.writable().await?;
        match guard.try_io(|inner| inner.get_ref().send_to(pkt, dst).map(|_| ())) {
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

// ── Backbone RA ingestion (ADR 0004 step 5) ─────────────────────────────────

/// What kind of destination a Router Advertisement option describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixKind {
    /// An on-link prefix (Prefix Information Option, RFC 4861 §4.6.2).
    OnLink,
    /// A more-specific route (Route Information Option, RFC 4191 §2.3).
    Route,
}

/// A prefix or route learned from a received Router Advertisement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredPrefix {
    /// The advertised prefix (bits beyond `prefix_len` are zero).
    pub prefix: Ipv6Addr,
    /// Prefix length, in bits.
    pub prefix_len: u8,
    /// Lifetime in seconds (0 withdraws the prefix / route).
    pub lifetime: u32,
    /// Whether it came from a PIO (on-link) or a RIO (route).
    pub kind: PrefixKind,
}

/// A parsed Router Advertisement: the information a Backbone Router ingests
/// from the backbone link (ADR 0004 step 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaInfo {
    /// Default-router lifetime, in seconds (0 means not a default router).
    pub router_lifetime: u16,
    /// The Prefix Information and Route Information options, in order.
    pub prefixes: Vec<DiscoveredPrefix>,
}

/// Parses an ICMPv6 Router Advertisement (the ICMPv6 message without the IPv6
/// header, as an `IPPROTO_ICMPV6` raw socket delivers it), extracting its
/// Prefix Information (RFC 4861) and Route Information (RFC 4191) options.
/// Unknown options and options with an implausible length are skipped.
/// Returns `None` if `pkt` is not a well-formed Router Advertisement.
pub fn parse_ra(pkt: &[u8]) -> Option<RaInfo> {
    // RA header: type (134), code (0), checksum, cur-hop-limit, flags,
    // router lifetime (bytes 6..8), reachable time, retrans timer = 16 bytes.
    if pkt.len() < 16 || pkt[0] != 134 || pkt[1] != 0 {
        return None;
    }
    let router_lifetime = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut prefixes = Vec::new();
    let mut i = 16;
    while i + 2 <= pkt.len() {
        let olen = usize::from(pkt[i + 1]) * 8;
        if olen == 0 || i + olen > pkt.len() {
            break;
        }
        let opt = &pkt[i..i + olen];
        match opt[0] {
            // Prefix Information Option (type 3, 32 bytes).
            3 if olen >= 32 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&opt[16..32]);
                prefixes.push(DiscoveredPrefix {
                    prefix: Ipv6Addr::from(a),
                    prefix_len: opt[2],
                    lifetime: u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]),
                    kind: PrefixKind::OnLink,
                });
            }
            // Route Information Option (type 24): the prefix is 0, 8 or 16
            // bytes, so the option is 8, 16 or 24 bytes.
            24 if olen >= 8 => {
                let prefix_len = opt[2];
                let n = usize::from(prefix_len).div_ceil(8).min(olen - 8).min(16);
                let mut a = [0u8; 16];
                a[..n].copy_from_slice(&opt[8..8 + n]);
                prefixes.push(DiscoveredPrefix {
                    prefix: Ipv6Addr::from(a),
                    prefix_len,
                    lifetime: u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]),
                    kind: PrefixKind::Route,
                });
            }
            _ => {}
        }
        i += olen;
    }
    Some(RaInfo {
        router_lifetime,
        prefixes,
    })
}

#[cfg(test)]
mod ra_tests {
    use super::*;

    #[test]
    fn reads_a_route_information_option() {
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let omr = OmrPrefix {
            prefix: "fd11:2233:4455:6677::".parse().unwrap(),
            prefix_len: 64,
        };
        let pkt = build_ra_rio(src, omr);
        let ra = parse_ra(&pkt).expect("valid RA");
        assert_eq!(ra.router_lifetime, 0);
        assert_eq!(ra.prefixes.len(), 1);
        let p = ra.prefixes[0];
        assert_eq!(p.kind, PrefixKind::Route);
        assert_eq!(p.prefix, omr.prefix);
        assert_eq!(p.prefix_len, 64);
        assert_eq!(p.lifetime, ROUTE_LIFETIME_SECS);
    }

    #[test]
    fn reads_a_prefix_information_option() {
        let mut pkt = [0u8; 48];
        pkt[0] = 134;
        pkt[6..8].copy_from_slice(&1800u16.to_be_bytes()); // router lifetime
        pkt[16] = 3; // PIO
        pkt[17] = 4; // length (32 bytes)
        pkt[18] = 64; // /64
        pkt[19] = 0x80; // L (on-link) flag
        pkt[20..24].copy_from_slice(&3600u32.to_be_bytes()); // valid lifetime
        let prefix: Ipv6Addr = "2001:db8:abcd:1::".parse().unwrap();
        pkt[32..48].copy_from_slice(&prefix.octets());
        let ra = parse_ra(&pkt).unwrap();
        assert_eq!(ra.router_lifetime, 1800);
        assert_eq!(ra.prefixes.len(), 1);
        let p = ra.prefixes[0];
        assert_eq!(p.kind, PrefixKind::OnLink);
        assert_eq!(p.prefix, prefix);
        assert_eq!(p.prefix_len, 64);
        assert_eq!(p.lifetime, 3600);
    }

    #[test]
    fn skips_unknown_options_and_keeps_order() {
        let mut pkt = vec![0u8; 16];
        pkt[0] = 134;
        pkt.extend_from_slice(&[99, 1, 0, 0, 0, 0, 0, 0]); // unknown 8-byte option
        let prefix: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let mut rio = [0u8; 16];
        rio[0] = 24; // RIO
        rio[1] = 2; // 16 bytes
        rio[2] = 64; // /64
        rio[4..8].copy_from_slice(&900u32.to_be_bytes());
        rio[8..16].copy_from_slice(&prefix.octets()[..8]);
        pkt.extend_from_slice(&rio);
        let ra = parse_ra(&pkt).unwrap();
        assert_eq!(ra.prefixes.len(), 1);
        assert_eq!(ra.prefixes[0].kind, PrefixKind::Route);
        assert_eq!(ra.prefixes[0].prefix, prefix);
        assert_eq!(ra.prefixes[0].lifetime, 900);
    }

    #[test]
    fn zero_lifetime_rio_parses_as_withdrawal() {
        // A Route Information Option with lifetime 0 withdraws the route
        // (RFC 4191 §3.1); run_with forwards it so the caller removes the
        // matching external route (ADR 0004 step 5).
        let mut pkt = [0u8; 32];
        pkt[0] = 134; // RA
        pkt[16] = 24; // RIO
        pkt[17] = 2; // 16 bytes
        pkt[18] = 64; // /64
        // bytes 20..24 (lifetime) left at 0
        let prefix: Ipv6Addr = "fd00:dead:beef::".parse().unwrap();
        pkt[24..32].copy_from_slice(&prefix.octets()[..8]);
        let ra = parse_ra(&pkt).unwrap();
        assert_eq!(ra.prefixes.len(), 1);
        let p = ra.prefixes[0];
        assert_eq!(p.kind, PrefixKind::Route);
        assert_eq!(p.prefix, prefix);
        assert_eq!(p.lifetime, 0);
    }

    #[test]
    fn rejects_non_router_advertisement() {
        assert!(parse_ra(&[]).is_none());
        // A Neighbor Solicitation (type 135), not an RA.
        assert!(parse_ra(&[135, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }
}
