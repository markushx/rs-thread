//! CoAP message parsing (header, token, options, payload) and
//! parse -> encode -> parse round trip.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_coap::message::Message;

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Message::parse(data) else {
        return;
    };
    for o in m.options() {
        let _ = o;
    }
    let _ = (m.ty(), m.code(), m.message_id(), m.token(), m.payload());
    let _ = (
        m.is_empty(),
        m.is_confirmable(),
        m.is_request(),
        m.is_response(),
    );
    let _ = (m.content_format(), m.option_uint(12));
    let _ = (m.block(23), m.block(27), m.option(11));
    let mut path = [0u8; 64];
    let _ = m.uri_path(&mut path);
    let _ = m.uri_path_is("a/as");

    let mut out = vec![0u8; data.len() + 16];
    let n = m.encode(&mut out).expect("a parsed message re-encodes");
    let m2 = Message::parse(&out[..n]).expect("re-encoded message parses");
    assert_eq!(m, m2);
});
