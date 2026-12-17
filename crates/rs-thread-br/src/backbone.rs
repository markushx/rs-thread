//! Cross-Backbone-Router CoAP framing (Thread 1.4.1 §9.4; ADR 0004 step 3).
//!
//! Primary Backbone Routers locate and defend Domain Unicast Addresses on the
//! backbone link by exchanging two TMF messages: a **Backbone Query** (`b/bq`)
//! and a **Backbone Answer** (`b/ba`). Both are non-confirmable CoAP `POST`
//! requests whose payload is a Thread TLV set.
//!
//! The module has two layers:
//!
//! - **Framing** (payload-agnostic, unit-tested): [`BackboneCoap::query`] /
//!   [`BackboneCoap::answer`] wrap a TLV payload in a CoAP datagram, and
//!   [`parse`] classifies a received datagram back into its TMF payload. The
//!   TLV layer lives in `rs_thread_mesh::backbone`.
//! - **Transport** ([`BackboneSocket`]): a UDP socket on the backbone
//!   interface bound to [`BACKBONE_UDP_PORT`] and joined to the
//!   [`all_network_backbone_routers`] multicast group, modelled on
//!   [`crate::backbone_nd`] / [`crate::routing`].
//!
//! The handlers live in `rs_thread_mesh::bbr_server::BbrServer`, reached on the
//! host through `Instance::bbr_server()`, so the daemon glues the layers:
//!
//! ```text
//! BackboneSocket::recv ─ parse ─▶ Query(payload) ─▶ inst.bbr_server()
//!                                     .handle_backbone_query(payload, name)
//!                             │ Some(answer) ─▶ BackboneSocket::send_answer
//!                          ─▶ Answer(payload) ─▶ inst.bbr_server()
//!                                     .handle_backbone_answer(payload)
//! ```
//!
//! The daemon drives it both ways: on a new DUA registration it multicasts a
//! Backbone Query (duplicate detection) and a proactive Backbone Answer with
//! [`BackboneSocket::send_query`] / [`BackboneSocket::send_answer`], and it
//! answers / processes peers' messages on [`BackboneSocket::recv`].
//!
//! # Still open
//!
//! The `/a/aq` → `/b/bq` extension on the Leader/PBBR side (extending an
//! unresolved mesh Address Query into a Backbone Query) is not wired yet
//! (ADR 0004 step 3): a device's Address Query is handled inside the Thread
//! stack, so it needs a mesh-to-host seam rather than host I/O alone.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

use socket2::{Domain, Protocol, Socket, Type as SockType};
use tokio::io::unix::AsyncFd;

use rs_thread_coap::message::{Code, Message, MessageBuilder, Type};
use rs_thread_coap::uri::Uri;
use rs_thread_core::Result;

use crate::routing::get_if_index;

/// A received backbone datagram, classified by its Uri-Path.
///
/// The borrowed slice is the CoAP payload: the TMF TLV set that
/// `rs_thread_mesh::backbone` (or `BbrServer`) parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incoming<'a> {
    /// A Backbone Query (`b/bq`): the payload carries the queried Target EID.
    Query(&'a [u8]),
    /// A Backbone Answer (`b/ba`): the payload carries the answer TLVs.
    Answer(&'a [u8]),
    /// Not a recognised backbone message (wrong code or Uri-Path); ignore it.
    Other,
}

/// Classifies a received backbone-link CoAP datagram.
///
/// Returns [`Incoming::Query`] / [`Incoming::Answer`] with the CoAP payload for
/// a `POST` to `b/bq` / `b/ba`, and [`Incoming::Other`] for anything else
/// (including a malformed datagram).
#[must_use]
pub fn parse(datagram: &[u8]) -> Incoming<'_> {
    let Ok(msg) = Message::parse(datagram) else {
        return Incoming::Other;
    };
    if msg.code() != Code::POST {
        return Incoming::Other;
    }
    if msg.uri_path_is(Uri::BackboneQuery.path()) {
        Incoming::Query(msg.payload())
    } else if msg.uri_path_is(Uri::BackboneAnswer.path()) {
        Incoming::Answer(msg.payload())
    } else {
        Incoming::Other
    }
}

/// Builds the non-confirmable CoAP `POST` datagrams a Backbone Router sends on
/// the backbone link, keeping a monotonic Message ID across messages.
///
/// The Message ID counter is interior-mutable so encoding takes `&self`: the
/// [`BackboneSocket`] sends from a `tokio::select!` loop whose other branch
/// receives, and both borrow the socket shared.
#[derive(Debug, Clone)]
pub struct BackboneCoap {
    next_mid: core::cell::Cell<u16>,
}

impl BackboneCoap {
    /// Creates a new encoder with a fresh Message ID sequence.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_mid: core::cell::Cell::new(1),
        }
    }

    /// Encodes a Backbone Query (`b/bq`) carrying `payload` (a Target EID TLV,
    /// e.g. from `rs_thread_mesh::backbone::build_backbone_query`) into `out`,
    /// returning the datagram length.
    pub fn query(&self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        self.post(Uri::BackboneQuery, payload, out)
    }

    /// Encodes a Backbone Answer (`b/ba`) carrying `payload` (the answer TLVs,
    /// e.g. from `BbrServer::handle_backbone_query`) into `out`, returning the
    /// datagram length.
    pub fn answer(&self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        self.post(Uri::BackboneAnswer, payload, out)
    }

    fn post(&self, uri: Uri, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        let mid = self.next_mid.get();
        self.next_mid.set(mid.wrapping_add(1));
        // A non-confirmable multicast request needs no response matching, so a
        // short Message-ID-derived token is sufficient and unique per message.
        let token = mid.to_be_bytes();
        let mut b = MessageBuilder::new(out, Type::Non, Code::POST, mid, &token)?;
        b.uri_path(uri.path())?;
        b.finish_with_payload(payload)
    }
}

impl Default for BackboneCoap {
    fn default() -> Self {
        Self::new()
    }
}

// ── Host backbone UDP transport ──────────────────────────────────────────────

/// The backbone TMF UDP port (OpenThread `BackboneRouter::kBackboneUdpPort`).
pub const BACKBONE_UDP_PORT: u16 = 61631;

/// The All-Network-Backbone-Routers multicast address for a network with the
/// given Mesh-Local Prefix: `ff32:40:<mlp>::3`.
///
/// It is an RFC 3306 network-prefix multicast address — flags 3, link-local
/// scope (2), prefix length `0x40`, the Mesh-Local Prefix in bytes 4–11, and
/// group ID 3 — matching OpenThread's `Local::mAllNetworkBackboneRouters`.
/// Backbone Routers join it on the backbone interface to exchange `b/bq` and
/// `b/ba`.
#[must_use]
pub fn all_network_backbone_routers(mesh_local_prefix: [u8; 8]) -> Ipv6Addr {
    let mut a = [0u8; 16];
    a[0] = 0xff;
    a[1] = 0x32; // flags = 3, scope = 2 (link-local)
    a[3] = 0x40; // prefix length (bits)
    a[4..12].copy_from_slice(&mesh_local_prefix);
    a[15] = 0x03; // group ID
    Ipv6Addr::from(a)
}

/// Largest backbone datagram read in one call (a Backbone Query / Answer is
/// well under this).
const RX_BUF: usize = 1500;

/// A UDP socket on the backbone interface for the cross-Backbone-Router `b/bq`
/// / `b/ba` exchange: bound to [`BACKBONE_UDP_PORT`] and joined to the
/// [`all_network_backbone_routers`] multicast group, so backbone peers' queries
/// and answers are delivered here and this Backbone Router's replies reach the
/// group.
#[derive(Debug)]
pub struct BackboneSocket {
    sock: AsyncFd<Socket>,
    if_index: u32,
    group: Ipv6Addr,
    coap: BackboneCoap,
}

impl BackboneSocket {
    /// Opens the socket on `ifname`, joining the All-Network-BBRs group derived
    /// from `mesh_local_prefix`.
    pub fn open(ifname: &str, mesh_local_prefix: [u8; 8]) -> std::io::Result<Self> {
        let if_index = get_if_index(ifname)?;
        let group = all_network_backbone_routers(mesh_local_prefix);

        let sock = Socket::new(Domain::IPV6, SockType::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        sock.set_reuse_address(true)?;
        sock.set_only_v6(true)?;
        let bind = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, BACKBONE_UDP_PORT, 0, 0);
        sock.bind(&SocketAddr::V6(bind).into())?;
        sock.set_multicast_if_v6(if_index)?;
        sock.join_multicast_v6(&group, if_index)?;

        // AsyncFd::new is deprecated in favour of the unsafe AsyncFd::register,
        // but socket2::Socket is I/O-safe (it owns its fd).
        #[allow(deprecated)]
        let sock = AsyncFd::new(sock)?;
        Ok(Self {
            sock,
            if_index,
            group,
            coap: BackboneCoap::new(),
        })
    }

    /// The All-Network-BBRs group this socket is joined to.
    #[must_use]
    pub fn group(&self) -> Ipv6Addr {
        self.group
    }

    /// Multicasts a Backbone Query (`b/bq`) carrying `query_payload` (a Target
    /// EID TLV) to the All-Network-BBRs group.
    pub async fn send_query(&self, query_payload: &[u8]) -> std::io::Result<()> {
        let mut buf = [0u8; 256];
        let n = self
            .coap
            .query(query_payload, &mut buf)
            .map_err(encode_err)?;
        self.send(&buf[..n]).await
    }

    /// Multicasts a Backbone Answer (`b/ba`) carrying `answer_payload`.
    pub async fn send_answer(&self, answer_payload: &[u8]) -> std::io::Result<()> {
        let mut buf = [0u8; 256];
        let n = self
            .coap
            .answer(answer_payload, &mut buf)
            .map_err(encode_err)?;
        self.send(&buf[..n]).await
    }

    async fn send(&self, datagram: &[u8]) -> std::io::Result<()> {
        let to = SocketAddr::V6(SocketAddrV6::new(
            self.group,
            BACKBONE_UDP_PORT,
            0,
            self.if_index,
        ));
        let to = socket2::SockAddr::from(to);
        loop {
            let mut guard = self.sock.writable().await?;
            match guard.try_io(|inner| inner.get_ref().send_to(datagram, &to).map(|_| ())) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Awaits one datagram, returning its bytes and source address. Classify it
    /// with [`parse`].
    pub async fn recv(&self) -> std::io::Result<(Vec<u8>, Ipv6Addr)> {
        use std::os::fd::AsRawFd;
        let fd = self.sock.get_ref().as_raw_fd();
        loop {
            let mut guard = self.sock.readable().await?;
            let mut buf = [0u8; RX_BUF];
            // `nix::recvfrom` is a safe wrapper over a plain `&mut [u8]`; an
            // IPv6 UDP socket always reports an IPv6 source.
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
}

fn encode_err(e: rs_thread_core::Error) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("backbone CoAP encode: {e:?}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // A Target EID TLV (type 0, length 16) — a representative b/bq payload.
    const TARGET_TLV: &[u8] = &[
        0x00, 0x10, 0xfd, 0x00, 0xab, 0xcd, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];

    #[test]
    fn query_roundtrips_through_parse() {
        let coap = BackboneCoap::new();
        let mut buf = [0u8; 128];
        let n = coap.query(TARGET_TLV, &mut buf).unwrap();
        match parse(&buf[..n]) {
            Incoming::Query(p) => assert_eq!(p, TARGET_TLV),
            other => panic!("expected Query, got {other:?}"),
        }
    }

    #[test]
    fn answer_roundtrips_through_parse() {
        let coap = BackboneCoap::new();
        let mut buf = [0u8; 128];
        // The answer payload is opaque here; any TLV set round-trips.
        let payload: &[u8] = &[0x00, 0x02, 0xaa, 0xbb];
        let n = coap.answer(payload, &mut buf).unwrap();
        match parse(&buf[..n]) {
            Incoming::Answer(p) => assert_eq!(p, payload),
            other => panic!("expected Answer, got {other:?}"),
        }
    }

    #[test]
    fn built_messages_are_non_confirmable_posts() {
        let coap = BackboneCoap::new();
        let mut buf = [0u8; 128];
        let n = coap.query(TARGET_TLV, &mut buf).unwrap();
        let msg = Message::parse(&buf[..n]).unwrap();
        assert_eq!(msg.ty(), Type::Non);
        assert_eq!(msg.code(), Code::POST);
        assert!(msg.uri_path_is("b/bq"));
    }

    #[test]
    fn message_id_advances_per_message() {
        let coap = BackboneCoap::new();
        let mut a = [0u8; 128];
        let mut b = [0u8; 128];
        let na = coap.query(TARGET_TLV, &mut a).unwrap();
        let nb = coap.query(TARGET_TLV, &mut b).unwrap();
        let ida = Message::parse(&a[..na]).unwrap().message_id();
        let idb = Message::parse(&b[..nb]).unwrap().message_id();
        assert_ne!(ida, idb);
    }

    fn build(ty: Type, code: Code, mid: u16, path: &str, payload: &[u8], out: &mut [u8]) -> usize {
        let mut b = MessageBuilder::new(out, ty, code, mid, &[]).unwrap();
        b.uri_path(path).unwrap();
        b.finish_with_payload(payload).unwrap()
    }

    #[test]
    fn all_network_bbr_group_matches_openthread() {
        // ff32:40:<mesh-local prefix>::3 (OpenThread Local::mAllNetworkBackboneRouters).
        let mlp = [0xfd, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let g = all_network_backbone_routers(mlp);
        let o = g.octets();
        assert_eq!(o[0], 0xff);
        assert_eq!(o[1], 0x32); // flags 3, scope 2 (link-local)
        assert_eq!(o[2], 0x00);
        assert_eq!(o[3], 0x40); // prefix length
        assert_eq!(&o[4..12], &mlp); // mesh-local prefix
        assert_eq!(&o[12..15], &[0, 0, 0]);
        assert_eq!(o[15], 0x03); // group ID
        assert_eq!(
            g,
            "ff32:40:fd00:1234:5678:9abc::3"
                .parse::<Ipv6Addr>()
                .unwrap()
        );
        assert!(g.is_multicast());
    }

    #[test]
    fn parse_rejects_other_traffic() {
        let mut buf = [0u8; 64];
        // A GET to b/bq is not a backbone POST.
        let n = build(Type::Non, Code::GET, 7, "b/bq", &[], &mut buf);
        assert_eq!(parse(&buf[..n]), Incoming::Other);
        // A POST to an unrelated URI.
        let n = build(Type::Non, Code::POST, 8, "a/aq", &[1, 2, 3], &mut buf);
        assert_eq!(parse(&buf[..n]), Incoming::Other);
        // Garbage.
        assert_eq!(parse(&[0xff, 0xff]), Incoming::Other);
    }
}
