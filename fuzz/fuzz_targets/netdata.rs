//! Network Data TLVs: raw TLV iteration, the typed views (prefix, border
//! router, has-route, context, service, server) and `NetworkData`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_mesh::netdata::NetworkData;
use rs_thread_mesh::netdata::tlv::{
    BorderRouterEntry, ContextTlv, HasRouteEntry, PrefixTlv, RawIter, RawTlv, ServerTlv,
    ServiceTlv, is_well_formed,
};

fn views(buf: &[u8]) {
    let v = rs_thread_mesh::netdata::NetworkDataView(buf);
    let _ = v.tlvs().count();
    let _ = v.prefixes().count();
    let _ = v.service_tlvs().count();
    let _ = v.on_mesh_prefixes().count();
    let _ = v.external_routes().count();
    let _ = v.contexts().count();
    let _ = v.services().count();
    let _ = v.context_by_id(1);
    let _ = v.context_for_address(&"fd00::1".parse().unwrap());
    let _ = v.commissioning_data();
    let _ = v.is_on_mesh(&"fd00::1".parse().unwrap());
    let _ = v.contains_rloc16(0x1c00);
    let mut out = [0u8; 512];
    let _ = v.copy_stable(&mut out);
}

fuzz_target!(|data: &[u8]| {
    let _ = RawTlv::parse(data);
    let _ = is_well_formed(data);
    let _ = HasRouteEntry::parse(data);
    let _ = BorderRouterEntry::parse(data);
    for t in RawIter::new(data) {
        let _ = PrefixTlv::parse(&t).map(|p| {
            for s in p.sub_tlvs() {
                let _ = HasRouteEntry::parse(s.value);
                let _ = BorderRouterEntry::parse(s.value);
                let _ = ContextTlv::parse(&s);
            }
        });
        let _ = ContextTlv::parse(&t);
        let _ = ServerTlv::parse(&t);
        let _ = ServiceTlv::parse(&t).map(|s| s.servers().count());
    }
    views(data);
    if let Ok(nd) = NetworkData::<512>::from_slice(data) {
        views(nd.as_bytes());
        let mut out = [0u8; 512];
        let _ = nd.copy_stable(&mut out);
    }
});
