//! MLE messages and TLVs: the typed TLV getters, Route64 / Address
//! Registration / Connectivity decoders, and `security::unsecure` (suite 255
//! and secured messages) with a fixed key.
#![no_main]

use core::net::Ipv6Addr;

use libfuzzer_sys::fuzz_target;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::types::NetworkKey;
use rs_thread_mac::security::KeyManager;
use rs_thread_mle::security::unsecure;
use rs_thread_mle::tlv::{AddressRegistration, ChannelValue, Route64, Tlvs};

fn typed(t: &Tlvs<'_>) {
    let _ = t.validate();
    for x in t.iter() {
        let _ = x;
    }
    let _ = (
        t.source_address(),
        t.address16(),
        t.mode(),
        t.challenge(),
        t.response(),
        t.leader_data(),
        t.network_data(),
        t.tlv_request(),
        t.connectivity(),
        t.channel(),
        t.csl_channel(),
        t.wakeup_channel(),
        t.pan_id(),
        t.active_timestamp(),
        t.pending_timestamp(),
        t.active_dataset(),
        t.pending_dataset(),
        t.discovery(),
        t.csl_clock_accuracy(),
        t.link_probe(),
        t.time_parameter(),
    );
    if let Ok(r) = t.route64() {
        let _ = (r.router_count(), r.is_singleton());
        for e in r.entries() {
            let _ = e;
        }
        for i in 0..r.router_count() {
            let _ = r.entry(i);
        }
        let _ = r.entry_for_router(3);
    }
    if let Ok(a) = t.address_registration() {
        for e in a {
            let _ = e;
        }
    }
    for q in [
        t.link_metrics_query(),
        t.link_metrics_management(),
        t.link_metrics_report(),
    ]
    .into_iter()
    .flatten()
    {
        let _ = q.validate();
        for x in q.iter() {
            let _ = x;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    typed(&Tlvs::new(data));
    let _ = Route64::from_bytes(data);
    let _ = ChannelValue::from_bytes(data);
    let _ = AddressRegistration::new(data).count();

    let keys = KeyManager::new(SoftCrypto, NetworkKey([0x22; 16]));
    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let mut buf = data.to_vec();
    if let Ok(m) = unsecure(&keys, &mut buf, &src, &dst) {
        typed(&m.tlvs);
    }
    // Force the secured-suite path (suite 0) on every input.
    let mut buf = data.to_vec();
    if let Some(b) = buf.first_mut() {
        *b = 0;
    }
    let _ = unsecure(&keys, &mut buf, &src, &dst);
});
