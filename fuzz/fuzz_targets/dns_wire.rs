//! DNS wire parsing (header, names, questions, records and rdata
//! decoders) and the DNS client's response parser.
#![no_main]

use core::net::SocketAddrV6;

use libfuzzer_sys::fuzz_target;
use rs_thread_core::time::Instant;
use rs_thread_dns::client::{DnsClient, DnsContext, DnsResult, QueryId};
use rs_thread_dns::wire::{Header, Parser, Record};
use rs_thread_fuzz::FixedRng;

fn rdata(r: &Record<'_>) {
    let _ = r.aaaa();
    let _ = r.ptr().map(|n| n.to_dotted::<255>());
    let _ = r.srv().map(|s| s.target.to_dotted::<255>());
    for t in r.txt() {
        let _ = t;
    }
    let _ = r.key();
    let _ = r.sig();
    let _ = r.update_lease();
    for o in r.opt_options() {
        let _ = o;
    }
    let _ = (r.opt_udp_payload(), r.opt_extended_rcode());
    let _ = r.name.to_dotted::<255>();
    let _ = r.name.labels().count();
}

fn walk(msg: &[u8]) {
    let Ok((mut p, h)) = Parser::new(msg) else {
        return;
    };
    for _ in 0..h.qd.min(32) {
        let Ok(q) = p.question() else {
            return;
        };
        let _ = q.name.to_dotted::<255>();
    }
    for _ in 0..(u32::from(h.an) + u32::from(h.ns) + u32::from(h.ar)).min(128) {
        let Ok(r) = p.record() else {
            return;
        };
        rdata(&r);
    }
}

#[derive(Default)]
struct Ctx {
    sent: Vec<Vec<u8>>,
}

impl DnsContext for Ctx {
    fn send(&mut self, _server: SocketAddrV6, payload: &[u8]) -> rs_thread_core::Result<()> {
        self.sent.push(payload.to_vec());
        Ok(())
    }
    fn result(&mut self, _id: QueryId, result: DnsResult<'_>) {
        match result {
            DnsResult::Browse(b) => {
                for n in b.instances() {
                    let _ = b.service_info(&n);
                }
            }
            DnsResult::Records(r) => {
                for x in r.records() {
                    let _ = x;
                }
            }
            _ => {}
        }
    }
}

fn server() -> SocketAddrV6 {
    SocketAddrV6::new("fd00::53".parse().unwrap(), 53, 0, 0)
}

fuzz_target!(|data: &[u8]| {
    let _ = Header::decode(data);
    walk(data);

    // Client: start each kind of query, then answer it with the fuzz input
    // as the body of a matching response (same ID and question).
    let Some((&sel, body)) = data.split_first() else {
        return;
    };
    for kind in 0..4u8 {
        let mut c = DnsClient::<4>::new();
        c.set_default_server(Some(server()));
        let mut ctx = Ctx::default();
        let mut rng = FixedRng(0x5eed ^ u64::from(sel));
        let now = Instant::from_secs(10);
        let started = match kind {
            0 => c.browse(
                now,
                &mut rng,
                &mut ctx,
                "_matter._tcp.default.service.arpa",
                None,
            ),
            1 => c.resolve_service(
                now,
                &mut rng,
                &mut ctx,
                "inst",
                "_matter._tcp.default.service.arpa",
                None,
            ),
            2 => c.resolve_address(now, &mut rng, &mut ctx, "host.default.service.arpa", None),
            _ => c.query_record(
                now,
                &mut rng,
                &mut ctx,
                u16::from(sel),
                "a",
                "default.service.arpa",
                None,
            ),
        };
        if started.is_err() {
            continue;
        }
        let Some(query) = ctx.sent.first().cloned() else {
            continue;
        };
        let Ok((mut qp, qh)) = Parser::new(&query) else {
            continue;
        };
        if qp.question().is_err() {
            continue;
        }
        let qend = qp.offset();
        // Header from the fuzz input (first 10 bytes after the ID/flags),
        // the question echoed, then the fuzz body as the record sections.
        let mut resp = Vec::new();
        resp.extend_from_slice(&qh.id.to_be_bytes());
        let f0 = body.first().copied().unwrap_or(0);
        let f1 = body.get(1).copied().unwrap_or(0);
        resp.push(0x80 | (f0 & 0x07)); // QR=1, opcode QUERY, AA/TC/RD bits
        resp.push(f1);
        resp.extend_from_slice(&[0, 1]); // QDCOUNT
        let counts = body.get(2..8).unwrap_or(&[0; 6]);
        resp.extend_from_slice(counts);
        resp.extend_from_slice(&query[12..qend]);
        resp.extend_from_slice(body.get(8..).unwrap_or(&[]));
        walk(&resp);
        c.handle_datagram(server(), &resp, &mut ctx);
        // Let timeouts and retransmissions run.
        let mut t = 10;
        for _ in 0..8 {
            t += 20;
            c.poll(Instant::from_secs(t), &mut rng, &mut ctx);
        }
    }
});
