//! Backbone Router service: the state machine and the registrations.

use core::net::Ipv6Addr;
use std::vec::Vec as StdVec;

use rs_thread_core::Error;
use rs_thread_core::time::Instant;
use rs_thread_core::types::{Iid, Rloc16};

use crate::backbone::*;
use crate::bbr_server::*;
use crate::mlr::{build_mlr_request, parse_mlr_response};
use crate::netdata::backbone::BackboneRouterLeader;
use crate::sim::XRng;
use crate::tlv::mlr_status;

fn ctx(leader: &BackboneRouterLeader) -> BbrContext<'_> {
    BbrContext {
        attached: true,
        is_leader: true,
        rloc16: 0x0400,
        leader,
    }
}

fn primary() -> BbrServer {
    let leader = BackboneRouterLeader::new();
    let mut s = BbrServer::new();
    let _ = s.set_enabled(true, &ctx(&leader));
    s.force_state(LocalState::Primary);
    s
}

#[test]
fn enable_adds_service_and_disable_removes_it() {
    let leader = BackboneRouterLeader::new();
    let mut s = BbrServer::new();
    s.seed(&mut XRng(5));
    assert_eq!(s.state(), LocalState::Disabled);
    let a = s.set_enabled(true, &ctx(&leader));
    assert!(matches!(a, ServiceAction::Add(c) if c.sequence_number < 127));
    assert_eq!(s.state(), LocalState::Secondary);
    assert_eq!(s.set_enabled(false, &ctx(&leader)), ServiceAction::Remove);
    assert_eq!(s.state(), LocalState::Disabled);
}

#[test]
fn config_rules() {
    let leader = BackboneRouterLeader::new();
    let mut s = BbrServer::new();
    assert!(s.set_config(None, Some(0), None, &ctx(&leader)).is_err());
    assert!(
        s.set_config(None, Some(10), Some(20), &ctx(&leader))
            .is_err()
    );
    assert!(
        s.set_config(Some(7), Some(10), Some(21), &ctx(&leader))
            .is_ok()
    );
    assert_eq!(s.config().sequence_number, 7);
}

#[test]
fn mlr_needs_primary_and_validates_scope() {
    let leader = BackboneRouterLeader::new();
    let mut s = BbrServer::new();
    let now = Instant::from_secs(10);
    let mut req = [0u8; 64];
    let a: Ipv6Addr = "ff04::1234".parse().unwrap();
    let n = build_mlr_request(&[a], &mut req).unwrap();
    let Reply::Payload(p) = s.handle_mlr_request(&req[..n], now, None, &ctx(&leader)) else {
        panic!()
    };
    assert_eq!(
        parse_mlr_response(&p).unwrap().status,
        mlr_status::BBR_NOT_PRIMARY
    );
    let mut s = primary();
    let Reply::Payload(p) = s.handle_mlr_request(&req[..n], now, None, &ctx(&leader)) else {
        panic!()
    };
    assert_eq!(parse_mlr_response(&p).unwrap().status, mlr_status::SUCCESS);
    assert_eq!(s.listeners.iter().count(), 1);
    let bad: Ipv6Addr = "ff03::1".parse().unwrap();
    let n = build_mlr_request(&[bad], &mut req).unwrap();
    let Reply::Payload(p) = s.handle_mlr_request(&req[..n], now, None, &ctx(&leader)) else {
        panic!()
    };
    let r = parse_mlr_response(&p).unwrap();
    assert_eq!(r.status, mlr_status::INVALID);
    assert_eq!(r.failed.iter().copied().collect::<StdVec<_>>(), [bad]);
}

#[test]
fn nd_proxy_detects_duplicates() {
    let mut t = NdProxyTable::new();
    assert!(t.register(Iid([1; 8]), Iid([2; 8]), 0x400).is_ok());
    assert!(t.register(Iid([1; 8]), Iid([2; 8]), 0x800).is_ok());
    assert_eq!(
        t.register(Iid([1; 8]), Iid([3; 8]), 0x400),
        Err(Error::Already)
    );
    // A new DUA of the same device replaces the old one.
    assert!(t.register(Iid([4; 8]), Iid([2; 8]), 0x400).is_ok());
    assert!(!t.is_registered(&Iid([1; 8])));
}

// ── Backbone Query / Answer (ADR 0004 step 3) ───────────────────────────────

const DUA_STR: &str = "fd00:abcd::1122:3344:5566:7788";
const DUA_IID: Iid = Iid([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

#[test]
fn backbone_query_answered_for_proxied_dua() {
    let mut s = primary();
    let target: Ipv6Addr = DUA_STR.parse().unwrap();
    let ml = Iid([1, 2, 3, 4, 5, 6, 7, 8]);
    s.proxies.register(DUA_IID, ml, 0x4401).unwrap();

    let mut buf = [0u8; 32];
    let n = build_backbone_query(&target, &mut buf).unwrap();
    let answer = s
        .handle_backbone_query(&buf[..n], "OpenTrust")
        .expect("a proxied DUA is answered");
    let ans = parse_backbone_answer(&answer).unwrap();
    assert_eq!(ans.target, target);
    assert_eq!(ans.rloc16, Rloc16(0x4401));
    assert_eq!(ans.ml_eid, ml);
    assert_eq!(ans.network_name.as_str(), "OpenTrust");
}

#[test]
fn backbone_query_unknown_dua_is_silent() {
    let mut s = primary();
    s.proxies.register(DUA_IID, Iid([1; 8]), 0x4401).unwrap();
    let other: Ipv6Addr = "fd00:abcd::dead:beef:0:1".parse().unwrap();
    let mut buf = [0u8; 32];
    let n = build_backbone_query(&other, &mut buf).unwrap();
    assert!(s.handle_backbone_query(&buf[..n], "x").is_none());
}

#[test]
fn backbone_query_ignored_when_not_primary() {
    let leader = BackboneRouterLeader::new();
    let mut s = BbrServer::new();
    let _ = s.set_enabled(true, &ctx(&leader)); // Secondary, not Primary
    s.proxies.register(DUA_IID, Iid([1; 8]), 0x4401).unwrap();
    let target: Ipv6Addr = DUA_STR.parse().unwrap();
    let mut buf = [0u8; 32];
    let n = build_backbone_query(&target, &mut buf).unwrap();
    assert!(s.handle_backbone_query(&buf[..n], "x").is_none());
}

#[test]
fn backbone_answer_for_other_device_is_a_duplicate() {
    let mut s = primary();
    let target: Ipv6Addr = DUA_STR.parse().unwrap();
    s.proxies.register(DUA_IID, Iid([1; 8]), 0x4401).unwrap();

    let ans = BackboneAnswer {
        target,
        rloc16: Rloc16(0x0800),
        ml_eid: Iid([9; 8]), // a different device owns it elsewhere
        last_transaction_time: 5,
        network_name: net_name("Peer"),
    };
    let bytes = backbone_answer_bytes(&ans).unwrap();
    assert_eq!(
        s.handle_backbone_answer(&bytes),
        BackboneConflict::Duplicate(DUA_IID)
    );
    assert!(!s.proxies.is_registered(&DUA_IID)); // the loser's entry is dropped
}

#[test]
fn backbone_answer_for_same_device_is_kept() {
    let mut s = primary();
    let target: Ipv6Addr = DUA_STR.parse().unwrap();
    s.proxies.register(DUA_IID, Iid([1; 8]), 0x4401).unwrap();

    let ans = BackboneAnswer {
        target,
        rloc16: Rloc16(0x0800),
        ml_eid: Iid([1; 8]), // same device: a confirmation, not a conflict
        last_transaction_time: 5,
        network_name: net_name(""),
    };
    let bytes = backbone_answer_bytes(&ans).unwrap();
    assert_eq!(s.handle_backbone_answer(&bytes), BackboneConflict::None);
    assert!(s.proxies.is_registered(&DUA_IID));
}

#[test]
fn backbone_answer_for_unproxied_dua_is_noop() {
    let mut s = primary();
    let target: Ipv6Addr = DUA_STR.parse().unwrap();
    let ans = BackboneAnswer {
        target,
        rloc16: Rloc16(0x0800),
        ml_eid: Iid([9; 8]),
        last_transaction_time: 0,
        network_name: net_name(""),
    };
    let bytes = backbone_answer_bytes(&ans).unwrap();
    assert_eq!(s.handle_backbone_answer(&bytes), BackboneConflict::None);
}

#[test]
fn backbone_multicast_groups_lists_registered_listeners() {
    let mut s = primary();
    let exp = Instant::from_secs(3600);
    let g1: Ipv6Addr = "ff05::1".parse().unwrap(); // site-local (scope 5)
    let g2: Ipv6Addr = "ff04::abcd".parse().unwrap(); // admin-local (scope 4)
    s.listeners.add(g1, exp).unwrap();
    s.listeners.add(g2, exp).unwrap();

    let mut got: StdVec<Ipv6Addr> = s.backbone_multicast_groups().collect();
    got.sort();
    let mut want = [g1, g2];
    want.sort();
    assert_eq!(got, want);
}
