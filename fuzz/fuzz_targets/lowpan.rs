//! 6LoWPAN: dispatch / mesh / fragment headers, IPHC decompression
//! (stateless and with contexts) and fragment reassembly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_core::time::Instant;
use rs_thread_core::types::{ExtAddress, ShortAddress};
use rs_thread_lowpan::forward::{parse_frame, parse_inner};
use rs_thread_lowpan::iphc::{Context, ContextProvider, NoContexts, decompress_datagram};
use rs_thread_lowpan::reassembly::Reassembler;
use rs_thread_mac::frame::Address;

struct Ctxs;
impl ContextProvider for Ctxs {
    fn by_id(&self, id: u8) -> Option<Context> {
        (id % 3 != 2).then(|| Context::new64(id, [0xfd, 0, 0, 0, 0, 0, 0, id], true))
    }
    fn for_address(&self, _addr: &core::net::Ipv6Addr) -> Option<Context> {
        None
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_frame(data);
    let _ = parse_inner(data);
    let Some((&sel, frame)) = data.split_first() else {
        return;
    };
    let srcs = [
        Address::Short(ShortAddress(0x1c00)),
        Address::Extended(ExtAddress([2, 0, 0, 0, 0, 0, 0, 1])),
        Address::None,
    ];
    let src = srcs[usize::from(sel) % 3];
    let dst = srcs[usize::from(sel >> 2) % 3];
    let mut out = [0u8; 1280];
    let len = (sel & 0x10 != 0).then_some(u16::from(sel) * 8);
    let _ = decompress_datagram(&NoContexts, &src, &dst, frame, len, &mut out);
    let _ = decompress_datagram(&Ctxs, &src, &dst, frame, len, &mut out);

    // Reassembly: the input is a sequence of length-prefixed fragments.
    let mut ra = Reassembler::<4, 1280>::new();
    ra.set_sleepy(sel & 0x20 != 0);
    let mut now = 0u64;
    let mut rest = frame;
    while let Some((&n, tail)) = rest.split_first() {
        let n = usize::from(n).min(tail.len());
        let (frag, tail) = tail.split_at(n);
        rest = tail;
        now += 1;
        let _ = ra.handle_fragment(Instant::from_secs(now), &Ctxs, &src, &dst, false, frag);
        let _ = ra.handle_fragment(Instant::from_secs(now), &NoContexts, &dst, &src, true, frag);
    }
    let _ = ra.next_deadline();
});
