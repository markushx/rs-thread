//! MeshCoP TLVs and the Operational Dataset (`Dataset::from_tlvs`), plus
//! the re-parse round trip of accepted datasets.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_meshcop::dataset::Dataset;
use rs_thread_meshcop::tlv::Tlvs;

fn typed(t: &Tlvs<'_>) {
    let _ = t.validate();
    for x in t.iter() {
        let _ = x;
    }
    let _ = (
        t.channel(),
        t.wakeup_channel(),
        t.pan_id(),
        t.ext_pan_id(),
        t.network_name(),
        t.pskc(),
        t.network_key(),
        t.network_key_sequence(),
        t.mesh_local_prefix(),
        t.steering_data(),
        t.border_agent_locator(),
        t.commissioner_id(),
        t.commissioner_session_id(),
        t.security_policy(),
        t.get_list(),
        t.active_timestamp(),
        t.pending_timestamp(),
        t.delay_timer(),
        t.channel_mask(),
        t.state(),
        t.commissioner_udp_port(),
        t.joiner_udp_port(),
        t.count(),
        t.period(),
        t.scan_duration(),
        t.energy_list(),
        t.thread_domain_name(),
    );
}

fuzz_target!(|data: &[u8]| {
    typed(&Tlvs(data));
    if let Ok(d) = Dataset::from_tlvs_unchecked(data) {
        let _ = d.validate();
        let _ = d.is_commissioned();
        let _ = d.is_subset_of(&Dataset::new());
        let mut out = [0u8; 256];
        let _ = d.copy_without(0, &mut out);
    }
    if let Ok(d) = Dataset::from_tlvs(data) {
        typed(&d.tlvs());
        let d2 = Dataset::from_tlvs(d.as_bytes()).expect("accepted dataset re-parses");
        assert_eq!(d.as_bytes(), d2.as_bytes());
    }
});
