//! EC-JPAKE round-one / round-two readers (ZKP and point validation).
//!
//! Mode 0: raw input as the peer's message. Mode 1: a valid message from a
//! real peer, mutated according to the input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::crypto::ecjpake::{
    EcJpake, ROUND_ONE_MAX_LEN, ROUND_TWO_MAX_LEN, Role, SoftP256,
};
use rs_thread_fuzz::{FixedRng, mutate};

const PW: &[u8] = b"J01NME";

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let role = if mode & 2 == 0 {
        Role::Client
    } else {
        Role::Server
    };
    let crypto = SoftCrypto;
    let mut rng = FixedRng(0xfeed_beef ^ u64::from(mode));
    let mut me = EcJpake::new(SoftP256, role, PW).unwrap();
    let mut peer = EcJpake::new(SoftP256, role.peer(), PW).unwrap();

    let mut m1 = [0u8; ROUND_ONE_MAX_LEN];
    let mut p1 = [0u8; ROUND_ONE_MAX_LEN];
    let n1 = me.write_round_one(&crypto, &mut rng, &mut m1).unwrap();
    let pn1 = peer.write_round_one(&crypto, &mut rng, &mut p1).unwrap();

    if mode & 1 == 0 {
        // Raw bytes: the reader must reject without panicking, at either
        // round and in either order of calls.
        let (a, b) = data.split_at(data.len() / 2);
        let _ = me.read_round_one(&crypto, a);
        let _ = me.read_round_two(&crypto, b);
        let _ = me.read_round_one(&crypto, data);
        let _ = me.read_round_two(&crypto, data);
        let _ = me.derive_secret(&crypto);
        return;
    }
    // Valid peer round one with mutations.
    let mut msg = p1[..pn1].to_vec();
    mutate(&mut msg, data);
    if me.read_round_one(&crypto, &msg).is_err() {
        // Retry with the unmodified message so that round two is reached.
        let _ = me.read_round_one(&crypto, &p1[..pn1]);
    }
    // Round two: the peer needs our (valid) round one.
    let _ = peer.read_round_one(&crypto, &m1[..n1]);
    let mut p2 = [0u8; ROUND_TWO_MAX_LEN];
    let mut m2 = [0u8; ROUND_TWO_MAX_LEN];
    let _ = me.write_round_two(&crypto, &mut rng, &mut m2);
    if let Ok(pn2) = peer.write_round_two(&crypto, &mut rng, &mut p2) {
        let mut msg = p2[..pn2].to_vec();
        mutate(&mut msg, data);
        let _ = me.read_round_two(&crypto, &msg);
        let _ = me.derive_secret(&crypto);
        let _ = me.shared_key();
    }
});
