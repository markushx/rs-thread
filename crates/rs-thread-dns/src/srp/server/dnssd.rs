//! DNS-SD answers from the SRP registrations (OT `Dns::ServiceDiscovery::Server`
//! with `ResolveBySrp`): PTR (browse, subtypes), SRV, TXT, AAAA and KEY
//! queries for names below `default.service.arpa.`, plus SOA / NS for the
//! domain (OT `Response::ResolveSoaOrNsQuery`).
//!
//! Not implemented: the server-name AAAA sub-case of SOA/NS resolution (the
//! sans-IO server holds no address list), upstream forwarding and the
//! discovery proxy (see `RSTHREAD-OPENTHREAD-DIFFERENCES.md`).

use rs_thread_core::Error;
use rs_thread_core::time::Instant;

use super::{Service, SrpServer, WireName};
use crate::wire::{Header, Parser, Writer, class, opcode, rcode, rtype};

/// The only domain the DNS-SD server answers for (OT `kDefaultDomainName`).
const DOMAIN: &str = "default.service.arpa";

/// SOA and NS record TTL (OT `kSoaTtl` / `kNsTtl`).
const SOA_NS_TTL: u32 = 7200;
/// SOA RDATA timers, recommended by RFC 8766 §6.1 (OT `kSoa*`): serial,
/// refresh, retry, expire, minimum.
const SOA_SERIAL: u32 = 0;
const SOA_REFRESH: u32 = 7200;
const SOA_RETRY: u32 = 3600;
const SOA_EXPIRE: u32 = 86400;
const SOA_MINIMUM: u32 = 10;

struct Qs {
    t1: u16,
    t2: u16,
}

impl Qs {
    fn is_for(&self, t: u16) -> bool {
        self.t1 == t || self.t2 == t
    }
}

struct Answer<'a, 'b> {
    w: &'a mut Writer<'b>,
    qname: &'a WireName,
    qs: Qs,
    an: u16,
    ar: u16,
    /// Records go to the answer section.
    answer: bool,
    now: Instant,
    /// Output length after the last fully written (and counted) record, so an
    /// overflow mid-record can roll back to a complete-record boundary.
    last_good: usize,
}

type W = rs_thread_core::Result<()>;

fn ttl_of(expire: Instant, now: Instant) -> u32 {
    u32::try_from(expire.saturating_duration_since(now).as_secs()).unwrap_or(u32::MAX)
}

impl Answer<'_, '_> {
    fn count(&mut self) {
        if self.answer {
            self.an += 1;
        } else {
            self.ar += 1;
        }
        self.last_good = self.w.len();
    }

    fn name(&mut self, n: &WireName) -> W {
        // For ANY queries all records are for the query name.
        if self.qs.is_for(rtype::ANY) {
            return self.w.write_wire_name(self.qname.as_bytes(), true);
        }
        self.w.write_wire_name(n.as_bytes(), true)
    }

    fn ptr(&mut self, s: &Service, now: Instant) -> W {
        self.w.write_wire_name(self.qname.as_bytes(), true)?;
        let m = self
            .w
            .begin_record(rtype::PTR, class::IN, ttl_of(s.expire_time(), now))?;
        self.w.write_wire_name(s.instance.as_bytes(), true)?;
        self.w.end_record(m)?;
        self.count();
        Ok(())
    }

    fn srv(&mut self, s: &Service, host: &WireName) -> W {
        self.name(&s.instance)?;
        let m = self
            .w
            .begin_record(rtype::SRV, class::IN, ttl_of(s.expire_time(), self.now))?;
        self.w.put_u16(s.priority)?;
        self.w.put_u16(s.weight)?;
        self.w.put_u16(s.port)?;
        self.w.write_wire_name(host.as_bytes(), true)?;
        self.w.end_record(m)?;
        self.count();
        Ok(())
    }

    fn txt(&mut self, s: &Service) -> W {
        self.name(&s.instance)?;
        let m = self
            .w
            .begin_record(rtype::TXT, class::IN, ttl_of(s.expire_time(), self.now))?;
        if s.txt.is_empty() {
            self.w.put(&[0])?;
        } else {
            self.w.put(&s.txt)?;
        }
        self.w.end_record(m)?;
        self.count();
        Ok(())
    }

    fn addresses(&mut self, h: &super::Host) -> W {
        let ttl = ttl_of(h.expire_time(), self.now);
        for a in &h.addresses {
            self.name(&h.name)?;
            self.w.write_aaaa(ttl, a)?;
            self.count();
        }
        Ok(())
    }

    fn key(&mut self, h: &super::Host) -> W {
        self.w.write_wire_name(self.qname.as_bytes(), true)?;
        self.w
            .write_key(ttl_of(h.expire_time(), self.now), &h.key)?;
        self.count();
        Ok(())
    }

    /// SRV and TXT in the section their question asks for, then the other
    /// in the additional section, then the host addresses.
    fn service_records(&mut self, s: &Service, h: &super::Host) -> W {
        for answer in [true, false] {
            self.answer = answer;
            if !answer && self.qs.is_for(rtype::ANY) {
                return Ok(());
            }
            let wanted_here = |qs: &Qs, t: u16| (qs.is_for(t) || qs.is_for(rtype::ANY)) == answer;
            if wanted_here(&self.qs, rtype::SRV) {
                self.srv(s, &h.name)?;
            }
            if wanted_here(&self.qs, rtype::TXT) {
                self.txt(s)?;
            }
        }
        self.addresses(h)
    }
}

impl<const H: usize, const S: usize, const U: usize> SrpServer<H, S, U> {
    /// Answer the DNS query in `msg` from the registrations. `None`: drop
    /// (not a query).
    pub fn handle_query(&self, now: Instant, msg: &[u8], out: &mut [u8]) -> Option<usize> {
        let (mut p, h) = Parser::new(msg).ok()?;
        if h.response {
            return None;
        }
        let mut hdr = Header {
            id: h.id,
            response: true,
            opcode: h.opcode,
            rd: h.rd,
            ..Header::default()
        };
        let mut w = Writer::new(out).ok()?;
        let fail = |w: &mut Writer<'_>, hdr: &mut Header, rc: u8| {
            w.truncate(crate::wire::HEADER_LEN);
            hdr.rcode = rc;
            hdr.qd = 0;
            hdr.an = 0;
            hdr.ar = 0;
            w.set_header(hdr);
            Some(w.len())
        };
        if h.opcode != opcode::QUERY {
            return fail(&mut w, &mut hdr, rcode::NOT_IMPLEMENTED);
        }
        if h.tc || h.qd == 0 || h.qd > 2 {
            return fail(&mut w, &mut hdr, rcode::FORMAT_ERROR);
        }
        let Ok(q1) = p.question() else {
            return fail(&mut w, &mut hdr, rcode::FORMAT_ERROR);
        };
        let mut qs = Qs {
            t1: q1.qtype,
            t2: 0,
        };
        let Ok(qname) = WireName::from_msg(&q1.name) else {
            return fail(&mut w, &mut hdr, rcode::FORMAT_ERROR);
        };
        let mut second = None;
        if h.qd == 2 {
            let Ok(q2) = p.question() else {
                return fail(&mut w, &mut hdr, rcode::FORMAT_ERROR);
            };
            qs.t2 = q2.qtype;
            if !(q2.name.eq_name(&q1.name) && qs.is_for(rtype::SRV) && qs.is_for(rtype::TXT)) {
                return fail(&mut w, &mut hdr, rcode::FORMAT_ERROR);
            }
            second = Some((q2.qtype, q2.qclass));
        }
        // Questions.
        let ok = (|| {
            w.write_wire_name(qname.as_bytes(), true).ok()?;
            w.put_u16(q1.qtype).ok()?;
            w.put_u16(q1.qclass).ok()?;
            if let Some((t, c)) = second {
                w.write_wire_name(qname.as_bytes(), true).ok()?;
                w.put_u16(t).ok()?;
                w.put_u16(c).ok()?;
            }
            Some(())
        })();
        if ok.is_none() {
            return fail(&mut w, &mut hdr, rcode::SERVER_FAILURE);
        }
        hdr.qd = h.qd;
        let domain = WireName::from_dotted(DOMAIN)?;
        if !qname.is_subdomain_of(&domain) {
            hdr.rcode = rcode::NAME_ERROR;
            w.set_header(&hdr);
            return Some(w.len());
        }

        // SOA / NS (OT `Response::ResolveSoaOrNsQuery`), tried before the SRP
        // resolver; a non-empty result ends the query.
        match self.resolve_soa_ns(&mut w, &qname, &domain, &qs) {
            Ok(Some((an, ns))) => {
                hdr.an = an;
                hdr.ns = ns;
                w.set_header(&hdr);
                return Some(w.len());
            }
            Ok(None) => {}
            Err(_) => return fail(&mut w, &mut hdr, rcode::SERVER_FAILURE),
        }

        let q_end = w.len();
        let mut a = Answer {
            w: &mut w,
            qname: &qname,
            qs,
            an: 0,
            ar: 0,
            answer: true,
            now,
            last_good: q_end,
        };
        let r = self.resolve(&mut a, &domain);
        let (an, ar, last_good) = (a.an, a.ar, a.last_good);
        match r {
            Ok(true) => {}
            Ok(false) => hdr.rcode = rcode::NAME_ERROR,
            Err(Error::NoBufs) => {
                // The answer did not fit: drop back to the last complete
                // record and set TC, so the client retries over TCP
                // (RFC 1035 §4.1.1 / RFC 7766). `an`/`ar` already count only
                // the records kept.
                w.truncate(last_good);
                hdr.tc = true;
            }
            Err(_) => return fail(&mut w, &mut hdr, rcode::SERVER_FAILURE),
        }
        hdr.an = an;
        hdr.ar = ar;
        w.set_header(&hdr);
        Some(w.len())
    }

    /// `Ok(false)`: nothing matches the name.
    fn resolve(&self, a: &mut Answer<'_, '_>, _domain: &WireName) -> rs_thread_core::Result<bool> {
        let now = a.now;
        let mut matched: Option<(&Service, &super::Host)> = None;
        for h in self.hosts() {
            if h.is_deleted() {
                continue;
            }
            if h.name.eq_name(a.qname) {
                if a.qs.is_for(rtype::AAAA) || a.qs.is_for(1) || a.qs.is_for(rtype::ANY) {
                    a.answer = a.qs.is_for(rtype::AAAA) || a.qs.is_for(rtype::ANY);
                    a.addresses(h)?;
                }
                if a.qs.is_for(rtype::KEY) || a.qs.is_for(rtype::ANY) {
                    a.answer = true;
                    a.key(h)?;
                }
                return Ok(true);
            }
            for s in self.services_of(h) {
                if s.deleted {
                    continue;
                }
                if s.instance.eq_name(a.qname) {
                    if a.qs.is_for(rtype::KEY) || a.qs.is_for(rtype::ANY) {
                        a.answer = true;
                        a.key(h)?;
                    }
                    if a.qs.is_for(rtype::SRV) || a.qs.is_for(rtype::TXT) || a.qs.is_for(rtype::ANY)
                    {
                        a.service_records(s, h)?;
                    }
                    return Ok(true);
                }
                if (a.qs.is_for(rtype::PTR) || a.qs.is_for(rtype::ANY))
                    && (s.service_name.eq_name(a.qname)
                        || s.sub_types.iter().any(|t| t.eq_name(a.qname)))
                {
                    a.answer = true;
                    a.ptr(s, now)?;
                    matched = Some((s, h));
                }
            }
        }
        let Some((s, h)) = matched else {
            return Ok(false);
        };
        // With a single match the SRV / TXT / AAAA records come along.
        if a.qs.is_for(rtype::PTR) && a.an == 1 {
            a.service_records(s, h)?;
        }
        Ok(true)
    }

    /// OT `Response::ResolveSoaOrNsQuery`: answer SOA / NS for the domain,
    /// tried before the SRP resolver. `Ok(None)` means nothing applied (fall
    /// through); `Ok(Some((answers, authorities)))` carries the record counts.
    ///
    /// The server-name AAAA sub-case (OT appends the server's own addresses
    /// for an AAAA/ANY query on `otDNS…`) is not implemented: the sans-IO
    /// server has no address list.
    fn resolve_soa_ns(
        &self,
        w: &mut Writer<'_>,
        qname: &WireName,
        domain: &WireName,
        qs: &Qs,
    ) -> rs_thread_core::Result<Option<(u16, u16)>> {
        let server = self.soa_server_name(domain);
        let rname =
            WireName::from_label_and(b"postmaster", domain).unwrap_or_else(|| domain.clone());
        let (mut an, mut ns) = (0u16, 0u16);
        if qname.eq_name(domain) {
            // Apex: SOA and/or NS go to the answer section.
            if qs.is_for(rtype::SOA) || qs.is_for(rtype::ANY) {
                write_soa(w, domain, &server, &rname)?;
                an += 1;
            }
            if qs.is_for(rtype::NS) || qs.is_for(rtype::ANY) {
                write_ns(w, domain, &server)?;
                an += 1;
            }
        } else if qs.is_for(rtype::SOA) || qs.is_for(rtype::NS) {
            // A sub-name SOA/NS question: NODATA with the zone SOA in the
            // authority section (RFC 2308 negative caching).
            write_soa(w, domain, &server, &rname)?;
            ns += 1;
        }
        Ok((an != 0 || ns != 0).then_some((an, ns)))
    }

    /// The DNS-SD server name `otDNS<ext-addr>.<domain>` (OT
    /// `Server::ConstructSoaServerName`), used as the SOA MNAME and NS target.
    fn soa_server_name(&self, domain: &WireName) -> WireName {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut label = [0u8; 21];
        label[..5].copy_from_slice(b"otDNS");
        for (i, b) in self.server_eui64.iter().enumerate() {
            label[5 + i * 2] = HEX[usize::from(b >> 4)];
            label[6 + i * 2] = HEX[usize::from(b & 0x0f)];
        }
        WireName::from_label_and(&label, domain).unwrap_or_else(|| domain.clone())
    }
}

/// An SOA record owned by `owner`, with MNAME `mname` and RNAME `rname`.
fn write_soa(w: &mut Writer<'_>, owner: &WireName, mname: &WireName, rname: &WireName) -> W {
    w.write_wire_name(owner.as_bytes(), true)?;
    let m = w.begin_record(rtype::SOA, class::IN, SOA_NS_TTL)?;
    w.write_wire_name(mname.as_bytes(), true)?;
    w.write_wire_name(rname.as_bytes(), true)?;
    w.put_u32(SOA_SERIAL)?;
    w.put_u32(SOA_REFRESH)?;
    w.put_u32(SOA_RETRY)?;
    w.put_u32(SOA_EXPIRE)?;
    w.put_u32(SOA_MINIMUM)?;
    w.end_record(m)
}

/// An NS record owned by `owner`, pointing at `nsdname`.
fn write_ns(w: &mut Writer<'_>, owner: &WireName, nsdname: &WireName) -> W {
    w.write_wire_name(owner.as_bytes(), true)?;
    let m = w.begin_record(rtype::NS, class::IN, SOA_NS_TTL)?;
    w.write_wire_name(nsdname.as_bytes(), true)?;
    w.end_record(m)
}
