//! DTLS record layer and handshake message parsing: record header,
//! replay window, record decryption, handshake fragment header and
//! reassembly, Hello / HelloVerifyRequest parsers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::crypto::backend::CryptoBackend;
use rs_thread_dtls::handshake::{
    self as hs, Reader, Reassembly, parse_client_hello, parse_fragment, parse_hello_verify_request,
    parse_server_hello,
};
use rs_thread_dtls::record::{self, RecordCipher, ReplayWindow};

fuzz_target!(|data: &[u8]| {
    // Records: walk the datagram.
    let mut rest = data;
    let mut win = ReplayWindow::default();
    let aes = SoftCrypto.aes128(&[0x42; 16]);
    let cipher = RecordCipher::new(aes, [1, 2, 3, 4]);
    let mut plain = [0u8; 2048];
    while let Some((h, frag, tail)) = record::parse(rest) {
        rest = tail;
        let _ = h.seq_num();
        if win.check(h.seq) {
            let _ = cipher.open(&h, frag, &mut plain);
            win.update(h.seq);
        }
        let _ = hs::parse_fragment(frag);
    }

    // Handshake fragments and reassembly (the input is a sequence of
    // length-prefixed fragments).
    let mut ra = Reassembly::new();
    let mut rest = data;
    while let Some((&n, tail)) = rest.split_first() {
        let n = usize::from(n).min(tail.len());
        let (frag, tail) = tail.split_at(n);
        rest = tail;
        if let Ok((fh, f, _)) = parse_fragment(frag) {
            if let Ok(Some(msg)) = ra.add(&fh, f) {
                let _ = parse_client_hello(msg);
                let _ = parse_server_hello(msg);
                let _ = parse_hello_verify_request(msg);
            }
        }
    }

    // Bodies parsed directly.
    let _ = parse_client_hello(data);
    let _ = parse_server_hello(data);
    let _ = parse_hello_verify_request(data);
    let mut r = Reader(data);
    let _ = r.u8();
    let _ = r.vec8();
    let _ = r.vec16();
});
