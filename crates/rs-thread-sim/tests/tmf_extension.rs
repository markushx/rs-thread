//! The TMF resource table holds only the URIs of `set_tmf_extension`:
//! registering more than its capacity is an error and leaves nothing behind.

mod common;

use rs_thread_core::Error;
use rs_thread_instance::{CoapCode, TmfUri};
use rs_thread_sim::{Kind, Network};

fn handler(_: TmfUri, _: &[u8]) -> Option<(CoapCode, heapless::Vec<u8, 64>)> {
    None
}

#[test]
fn extension_beyond_capacity_is_an_error() {
    let mut net = Network::new(&[Kind::Router], 1);
    let n = net.node(0);
    let four = [
        TmfUri::BackboneAnswer,
        TmfUri::BackboneMlr,
        TmfUri::BackboneQuery,
        TmfUri::ProxyRx,
    ];
    // One more than the table holds: error, nothing registered.
    let five = [four[0], four[1], four[2], four[3], TmfUri::ProxyTx];
    assert_eq!(n.set_tmf_extension(&five, handler), Err(Error::NoBufs));
    // The four fit; a repeated URI needs no new slot.
    assert_eq!(n.set_tmf_extension(&four, handler), Ok(()));
    assert_eq!(n.set_tmf_extension(&four[..2], handler), Ok(()));
    // The table is full now.
    assert_eq!(
        n.set_tmf_extension(&[TmfUri::ProxyTx], handler),
        Err(Error::NoBufs)
    );
    // The node's own URIs need no slot.
    assert_eq!(n.set_tmf_extension(&[TmfUri::ActiveGet], handler), Ok(()));
}
