//! SRP server: parsing and validation of DNS UPDATE messages
//! (`SrpServer::handle_message`), also several in sequence against the same
//! server state.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::time::Instant;
use rs_thread_dns::srp::server::SrpServer;

fuzz_target!(|data: &[u8]| {
    let mut s = SrpServer::<4, 8, 4>::new();
    let mut out = [0u8; 1232];
    let mut now = 1u64;
    // The input is a sequence of length-prefixed messages.
    let mut rest = data;
    let mut n = 0;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len).min(tail.len());
        let (msg, tail) = tail.split_at(len);
        rest = tail;
        now += 1000;
        let _ = s.handle_message(Instant::from_secs(now), msg, &SoftCrypto, &mut out);
        n += 1;
        if n > 16 {
            break;
        }
    }
    // The whole input as one message.
    let _ = s.handle_message(Instant::from_secs(now + 1), data, &SoftCrypto, &mut out);
});
