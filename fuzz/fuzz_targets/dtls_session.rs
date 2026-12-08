//! DTLS 1.2 / EC-JPAKE session state machine.
//!
//! Mode 0: the input is a sequence of datagrams fed to a fresh server (and
//! separately to a fresh client after its ClientHello). Mode 1: a real
//! client/server handshake whose datagrams are mutated according to the
//! input (so the parsers see almost valid messages deep into the
//! handshake), followed by application data.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::crypto::ecjpake::SoftP256;
use rs_thread_core::time::{Duration, Instant};
use rs_thread_dtls::{Config, Session};
use rs_thread_fuzz::{FixedRng, mutate};

type Dtls = Session<SoftCrypto, SoftP256>;

const PSKD: &[u8] = b"J01NME";
const CLIENT_ID: &[u8] = &[
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x4d, 0x4c,
];

fn drain(s: &mut Dtls) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut buf = [0u8; 1500];
    while let Some(n) = s.poll_transmit(&mut buf) {
        v.push(buf[..n].to_vec());
        if v.len() > 32 {
            break;
        }
    }
    v
}

fn feed(s: &mut Dtls, now: Instant, rng: &mut FixedRng, d: &[u8]) {
    let mut app = [0u8; 1024];
    let mut rest = d;
    for _ in 0..16 {
        let Ok(r) = s.handle_datagram(now, rng, rest, &mut app) else {
            return;
        };
        rest = &rest[r.consumed..];
        if rest.is_empty() || r.app_data.is_none() {
            return;
        }
    }
}

fn datagrams(data: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    let mut rest = data;
    while let Some((&n, tail)) = rest.split_first() {
        let n = usize::from(n).min(tail.len());
        let (d, tail) = tail.split_at(n);
        v.push(d);
        rest = tail;
        if v.len() > 32 {
            break;
        }
    }
    v
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let cfg = Config::default();
    let mut rng = FixedRng(0x1234_5678_9abc_def1);
    let mut now = Instant::from_secs(1000);
    if mode & 1 == 0 {
        let mut server =
            Dtls::server(SoftCrypto, SoftP256, PSKD, cfg, CLIENT_ID, &mut rng).unwrap();
        let mut client = Dtls::client(SoftCrypto, SoftP256, PSKD, cfg, now, &mut rng).unwrap();
        let _ = drain(&mut client);
        for d in datagrams(data) {
            feed(&mut server, now, &mut rng, d);
            feed(&mut client, now, &mut rng, d);
            let _ = drain(&mut server);
            let _ = drain(&mut client);
        }
        return;
    }
    let mut c = Dtls::client(SoftCrypto, SoftP256, PSKD, cfg, now, &mut rng).unwrap();
    let mut s = Dtls::server(SoftCrypto, SoftP256, PSKD, cfg, CLIENT_ID, &mut rng).unwrap();
    let mut muts = data.chunks(3).peekable();
    let mut idx = 0u32;
    for _ in 0..12 {
        let mut any = false;
        for to_server in [true, false] {
            let flight = drain(if to_server { &mut c } else { &mut s });
            for mut d in flight {
                any = true;
                // Mutate some datagrams: the next 3-byte group picks the
                // datagram index and the byte to change.
                if let Some(g) = muts.peek() {
                    if u32::from(g[0]) % 12 == idx % 12 && g.len() == 3 {
                        mutate(&mut d, g);
                        muts.next();
                    }
                }
                idx += 1;
                if to_server {
                    feed(&mut s, now, &mut rng, &d);
                } else {
                    feed(&mut c, now, &mut rng, &d);
                }
            }
        }
        if !any {
            break;
        }
    }
    if c.is_connected() && s.is_connected() {
        let mut out = [0u8; 1500];
        if let Ok(n) = c.send(b"hello", &mut out) {
            feed(&mut s, now, &mut rng, &out[..n]);
        }
    }
    // Run the retransmission timers to the end.
    for _ in 0..8 {
        now = now + Duration::from_secs(70);
        c.handle_timeout(now);
        s.handle_timeout(now);
        let _ = drain(&mut c);
        let _ = drain(&mut s);
    }
});
