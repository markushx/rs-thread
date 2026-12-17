//! Cross-Backbone-Router CoAP framing (Thread 1.4.1 §9.4; ADR 0004 step 3).
//!
//! Primary Backbone Routers locate and defend Domain Unicast Addresses on the
//! backbone link by exchanging two TMF messages: a **Backbone Query** (`b/bq`)
//! and a **Backbone Answer** (`b/ba`). Both are non-confirmable CoAP `POST`
//! requests whose payload is a Thread TLV set.
//!
//! This module is the **host transport framing**: it wraps a TLV payload in a
//! CoAP datagram ([`BackboneCoap::query`] / [`BackboneCoap::answer`]) and
//! classifies a received datagram back into its TMF payload ([`parse`]). It is
//! deliberately payload-agnostic — the TLV layer lives in
//! `rs_thread_mesh::backbone` and the handlers in
//! `rs_thread_mesh::bbr_server::BbrServer` (reached on the host through
//! `Instance::bbr_server()`), so the daemon glues the two together:
//!
//! ```text
//! recv datagram ─ parse ─▶ Query(payload) ─▶ inst.bbr_server()
//!                                              .handle_backbone_query(payload, name)
//!                             │ Some(answer) ─▶ BackboneCoap::answer ─▶ send b/ba
//!                          ─▶ Answer(payload) ─▶ inst.bbr_server()
//!                                              .handle_backbone_answer(payload)
//! ```
//!
//! # Not wired yet
//!
//! Binding the UDP socket to the backbone interface and joining the
//! All-Network-Backbone-Routers multicast group (and the backbone CoAP port)
//! are the remaining step-3 pieces; those interop-critical constants are not
//! yet defined in the tree (see ADR 0004). The framing here is independent of
//! them and is exercised by unit tests.

use rs_thread_coap::message::{Code, Message, MessageBuilder, Type};
use rs_thread_coap::uri::Uri;
use rs_thread_core::Result;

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
#[derive(Debug, Clone)]
pub struct BackboneCoap {
    next_mid: u16,
}

impl BackboneCoap {
    /// Creates a new encoder with a fresh Message ID sequence.
    #[must_use]
    pub fn new() -> Self {
        Self { next_mid: 1 }
    }

    /// Encodes a Backbone Query (`b/bq`) carrying `payload` (a Target EID TLV,
    /// e.g. from `rs_thread_mesh::backbone::build_backbone_query`) into `out`,
    /// returning the datagram length.
    pub fn query(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        self.post(Uri::BackboneQuery, payload, out)
    }

    /// Encodes a Backbone Answer (`b/ba`) carrying `payload` (the answer TLVs,
    /// e.g. from `BbrServer::handle_backbone_query`) into `out`, returning the
    /// datagram length.
    pub fn answer(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        self.post(Uri::BackboneAnswer, payload, out)
    }

    fn post(&mut self, uri: Uri, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        let mid = self.next_mid;
        self.next_mid = self.next_mid.wrapping_add(1);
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
        let mut coap = BackboneCoap::new();
        let mut buf = [0u8; 128];
        let n = coap.query(TARGET_TLV, &mut buf).unwrap();
        match parse(&buf[..n]) {
            Incoming::Query(p) => assert_eq!(p, TARGET_TLV),
            other => panic!("expected Query, got {other:?}"),
        }
    }

    #[test]
    fn answer_roundtrips_through_parse() {
        let mut coap = BackboneCoap::new();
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
        let mut coap = BackboneCoap::new();
        let mut buf = [0u8; 128];
        let n = coap.query(TARGET_TLV, &mut buf).unwrap();
        let msg = Message::parse(&buf[..n]).unwrap();
        assert_eq!(msg.ty(), Type::Non);
        assert_eq!(msg.code(), Code::POST);
        assert!(msg.uri_path_is("b/bq"));
    }

    #[test]
    fn message_id_advances_per_message() {
        let mut coap = BackboneCoap::new();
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
