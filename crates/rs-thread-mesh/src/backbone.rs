//! Cross-Backbone-Router messaging (Thread 1.4.1 §9.4; ADR 0004 step 3):
//! the **Backbone Query** (`b/bq`) and **Backbone Answer** (`b/ba`) TMF
//! messages that Primary Backbone Routers exchange on the backbone link to
//! locate a Domain Unicast Address (DUA) and detect duplicates.
//!
//! A PBBR multicasts a Backbone Query (Target EID) to the
//! All-Network-Backbone-Routers group when it needs to find or verify a DUA —
//! on DUA registration (duplicate-address detection) or as the backbone
//! extension of a mesh Address Query (`a/aq`) that went unanswered. A PBBR
//! that serves the queried DUA replies with a Backbone Answer carrying the
//! owner's RLOC16, Mesh-Local EID, Time Since Last Transaction and the
//! Network Name. A Backbone Answer is also sent **proactively** on a fresh
//! registration so peer BBRs refresh or drop stale entries.
//!
//! This module is the sans-IO payload layer (build / parse); the
//! [`BbrServer`](crate::bbr_server::BbrServer) carries the handlers. Sending
//! these to the backbone group (a host CoAP/UDP transport) and the
//! `a/aq` → `b/bq` router-side extension live in `rs-thread-br` and are not
//! wired yet.

use core::net::Ipv6Addr;

use heapless::{String, Vec};
use rs_thread_core::bytes::Writer;
use rs_thread_core::types::{Iid, Rloc16};
use rs_thread_core::{Error, Result};

use crate::tlv::{ThreadTlv, ThreadTlvs};

/// Maximum Thread Network Name length, in bytes (Thread 1.4.1 §8.10.3.3).
pub const NET_NAME_MAX: usize = 16;

/// An upper bound on an encoded Backbone Answer payload: Target (18) +
/// RLOC16 (4) + ML-EID (10) + Last Transaction Time (6) + Network Name
/// (2 + 16), rounded up.
pub const BACKBONE_ANSWER_MAX: usize = 64;

/// The contents of a Backbone Answer (`b/ba`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackboneAnswer {
    /// The Domain Unicast Address the answer is about.
    pub target: Ipv6Addr,
    /// RLOC16 of the device (or its Backbone Router) that owns the DUA.
    pub rloc16: Rloc16,
    /// Mesh-Local EID interface identifier of the owning device.
    pub ml_eid: Iid,
    /// Seconds since the owner was last heard from (0 when unknown).
    pub last_transaction_time: u32,
    /// The owning Backbone Router's Thread Network Name (empty when absent).
    pub network_name: String<NET_NAME_MAX>,
}

/// Encodes a Backbone Query payload: a single Target EID TLV.
pub fn build_backbone_query(target: &Ipv6Addr, out: &mut [u8]) -> Result<usize> {
    let mut w = Writer::new(out);
    ThreadTlv::Target(*target).write(&mut w)?;
    Ok(w.len())
}

/// Parses a Backbone Query payload, returning the queried Target EID.
pub fn parse_backbone_query(payload: &[u8]) -> Result<Ipv6Addr> {
    ThreadTlvs::new(payload).target().map_err(|_| Error::Parse)
}

/// Encodes a Backbone Answer payload (Target, RLOC16, ML-EID, Time Since Last
/// Transaction, and — when non-empty — Network Name), in OT's TLV order.
pub fn build_backbone_answer(ans: &BackboneAnswer, out: &mut [u8]) -> Result<usize> {
    let mut w = Writer::new(out);
    ThreadTlv::Target(ans.target).write(&mut w)?;
    ThreadTlv::Rloc16(ans.rloc16).write(&mut w)?;
    ThreadTlv::MeshLocalEid(ans.ml_eid).write(&mut w)?;
    ThreadTlv::LastTransactionTime(ans.last_transaction_time).write(&mut w)?;
    if !ans.network_name.is_empty() {
        ThreadTlv::NetworkName(ans.network_name.as_str()).write(&mut w)?;
    }
    Ok(w.len())
}

/// Parses a Backbone Answer payload. The Network Name TLV is optional; a
/// malformed Time Since Last Transaction TLV invalidates the message, while
/// an absent one reads as 0 (OT `Tlv::Find` semantics).
pub fn parse_backbone_answer(payload: &[u8]) -> Result<BackboneAnswer> {
    let t = ThreadTlvs::new(payload);
    let target = t.target().map_err(|_| Error::Parse)?;
    let rloc16 = t.rloc16().map_err(|_| Error::Parse)?;
    let ml_eid = t.ml_eid().map_err(|_| Error::Parse)?;
    let last_transaction_time = match t.last_transaction_time() {
        Ok(v) => v,
        Err(Error::NotFound) => 0,
        Err(_) => return Err(Error::Parse),
    };
    let mut network_name = String::new();
    for tlv in ThreadTlv::iter(payload) {
        if let Ok(ThreadTlv::NetworkName(n)) = tlv {
            for c in n.chars() {
                if network_name.push(c).is_err() {
                    break;
                }
            }
            break;
        }
    }
    Ok(BackboneAnswer {
        target,
        rloc16,
        ml_eid,
        last_transaction_time,
        network_name,
    })
}

/// Builds a [`String`] network name from `name`, truncated to [`NET_NAME_MAX`].
pub fn net_name(name: &str) -> String<NET_NAME_MAX> {
    let mut s = String::new();
    for c in name.chars() {
        if s.push(c).is_err() {
            break;
        }
    }
    s
}

/// A convenience wrapper that encodes a [`BackboneAnswer`] into an owned
/// heapless [`Vec`], returning `None` if it does not fit.
pub fn backbone_answer_bytes(ans: &BackboneAnswer) -> Option<Vec<u8, BACKBONE_ANSWER_MAX>> {
    let mut buf = [0u8; BACKBONE_ANSWER_MAX];
    let n = build_backbone_answer(ans, &mut buf).ok()?;
    let mut v = Vec::new();
    v.extend_from_slice(&buf[..n]).ok()?;
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUA: &str = "fd00:abcd::1122:3344:5566:7788";

    #[test]
    fn query_roundtrip() {
        let target: Ipv6Addr = DUA.parse().unwrap();
        let mut buf = [0u8; 32];
        let n = build_backbone_query(&target, &mut buf).unwrap();
        assert_eq!(parse_backbone_query(&buf[..n]).unwrap(), target);
    }

    #[test]
    fn answer_roundtrip_with_name() {
        let ans = BackboneAnswer {
            target: DUA.parse().unwrap(),
            rloc16: Rloc16(0x4401),
            ml_eid: Iid([1, 2, 3, 4, 5, 6, 7, 8]),
            last_transaction_time: 42,
            network_name: net_name("OpenTrust"),
        };
        let bytes = backbone_answer_bytes(&ans).unwrap();
        assert_eq!(parse_backbone_answer(&bytes).unwrap(), ans);
    }

    #[test]
    fn answer_roundtrip_without_name_defaults_ltt() {
        // No Network Name, no Last Transaction Time TLV.
        let target: Ipv6Addr = DUA.parse().unwrap();
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        ThreadTlv::Target(target).write(&mut w).unwrap();
        ThreadTlv::Rloc16(Rloc16(0x0800)).write(&mut w).unwrap();
        ThreadTlv::MeshLocalEid(Iid([9; 8])).write(&mut w).unwrap();
        let n = w.len();
        let ans = parse_backbone_answer(&buf[..n]).unwrap();
        assert_eq!(ans.target, target);
        assert_eq!(ans.rloc16, Rloc16(0x0800));
        assert_eq!(ans.last_transaction_time, 0);
        assert!(ans.network_name.is_empty());
    }

    #[test]
    fn net_name_truncates() {
        let s = net_name("this-name-is-way-too-long-for-thread");
        assert_eq!(s.len(), NET_NAME_MAX);
    }

    #[test]
    fn parse_rejects_missing_mandatory_tlv() {
        // Only a Target: no RLOC16 / ML-EID.
        let target: Ipv6Addr = DUA.parse().unwrap();
        let mut buf = [0u8; 32];
        let n = build_backbone_query(&target, &mut buf).unwrap();
        assert!(parse_backbone_answer(&buf[..n]).is_err());
        assert!(parse_backbone_query(&[]).is_err());
    }
}
