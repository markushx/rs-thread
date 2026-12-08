//! IEEE 802.15.4 frame parsing and MAC frame security (unsecure with a
//! fixed network key).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::types::{ExtAddress, NetworkKey};
use rs_thread_mac::frame::{Beacon, Frame, FrameMut, ThreadBeaconPayload};
use rs_thread_mac::frame_security::FrameSecurity;
use rs_thread_mac::security::KeyManager;

fn exercise(f: &Frame<'_>) {
    let _ = (f.header(), f.payload(), f.mic());
    for ie in f.header_ies() {
        let _ = ie;
    }
    let _ = (
        f.csl_ie(),
        f.rendezvous_time_ie(),
        f.connection_ie(),
        f.time_ie(),
        f.command_id(),
        f.command(),
        f.is_data_request(),
        f.is_wakeup_frame(),
    );
    let _ = f.find_header_ie(0x1a);
    let _ = f.find_thread_ie(0);
    let _ = f.find_thread_ie(1);
}

fuzz_target!(|data: &[u8]| {
    if let Ok(f) = Frame::parse(data) {
        exercise(&f);
        if let Ok(b) = Beacon::parse(f.payload()) {
            let _ = ThreadBeaconPayload::parse(b.payload);
        }
    }
    if let Ok(f) = Frame::parse_with_fcs(data) {
        exercise(&f);
    }
    let _ = ThreadBeaconPayload::parse(data);

    // Frame security: unsecure in place with a fixed key and sender.
    let mut km = KeyManager::new(SoftCrypto, NetworkKey([0x11; 16]));
    let mut buf = data.to_vec();
    let src = ExtAddress([1, 2, 3, 4, 5, 6, 7, 8]);
    let _ = km.unsecure_rx(&mut buf, &src);
    let mut buf = data.to_vec();
    if let Ok(mut fm) = FrameMut::new(&mut buf) {
        let _ = fm.parts_mut();
    }
});
