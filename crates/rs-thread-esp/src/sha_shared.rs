//! SHA-256 on a peripheral that several users share.
//!
//! The ESP32-C6 has one SHA accelerator. The Thread stack and rs-matter run in
//! different tasks, so a hash that is half done in one of them must survive a
//! complete hash in the other. [`SharedSha256`] keeps everything that belongs
//! to one hash in the hasher itself (a software block buffer plus an opaque
//! engine context holding the saved digest state) and lends the peripheral to
//! it only for the duration of one [`ShaEngine`] call. Each call restores the
//! context, processes a bounded amount of data and saves the context again,
//! all inside one critical section of the engine, so nothing of another hash
//! is ever needed or disturbed.
//!
//! This module is independent of the hardware: the logic (buffering into
//! blocks, bounded work per critical section, `Clone`, reset after the digest)
//! is unit-tested on the host with a software engine that models the shared
//! peripheral. The hardware engine is `crypto::HwShaEngine`.

use core::fmt;

use rs_thread_core::crypto::{Sha256, backend::SHA256_LEN};
use zeroize::Zeroize;

/// SHA-256 block length in bytes.
pub const BLOCK_LEN: usize = 64;

/// Most data handed to the engine in one call (one critical section): four
/// blocks, so interrupts are delayed by at most about four block times.
pub const MAX_ABSORB_LEN: usize = 4 * BLOCK_LEN;

/// A shared SHA-256 engine. Every call must be self-contained: it restores the
/// context into the peripheral, works, and saves what it needs back into the
/// context before it returns (the peripheral may be used by someone else
/// afterwards).
pub trait ShaEngine {
    /// Saved state of one hash between engine calls.
    type Context: Clone;

    /// A context for an empty message.
    fn new_context() -> Self::Context;

    /// Absorb whole blocks: `blocks.len()` is a non-zero multiple of
    /// [`BLOCK_LEN`] and at most [`MAX_ABSORB_LEN`].
    fn absorb_blocks(ctx: &mut Self::Context, blocks: &[u8]);

    /// Absorb the final `tail` (fewer than [`BLOCK_LEN`] bytes), pad and
    /// return the digest of the whole message. The context is spent
    /// afterwards.
    fn finish(ctx: &mut Self::Context, tail: &[u8]) -> [u8; SHA256_LEN];
}

/// Incremental SHA-256 over a [`ShaEngine`].
pub struct SharedSha256<E: ShaEngine> {
    ctx: E::Context,
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
}

impl<E: ShaEngine> SharedSha256<E> {
    /// Start a hash of the empty message.
    pub fn new() -> Self {
        Self {
            ctx: E::new_context(),
            buf: [0; BLOCK_LEN],
            buf_len: 0,
        }
    }
}

impl<E: ShaEngine> Default for SharedSha256<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: ShaEngine> Clone for SharedSha256<E> {
    fn clone(&self) -> Self {
        Self {
            ctx: self.ctx.clone(),
            buf: self.buf,
            buf_len: self.buf_len,
        }
    }
}

impl<E: ShaEngine> Drop for SharedSha256<E> {
    fn drop(&mut self) {
        // The buffered input may be key material (HMAC pads).
        self.buf.zeroize();
    }
}

impl<E: ShaEngine> fmt::Debug for SharedSha256<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSha256(<redacted>)")
    }
}

impl<E: ShaEngine> Sha256 for SharedSha256<E> {
    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len > 0 || data.len() < BLOCK_LEN {
                // Fill the block buffer; flush it when full.
                let n = (BLOCK_LEN - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + n].copy_from_slice(&data[..n]);
                self.buf_len += n;
                data = &data[n..];
                if self.buf_len == BLOCK_LEN {
                    E::absorb_blocks(&mut self.ctx, &self.buf);
                    self.buf_len = 0;
                }
            } else {
                // Whole blocks straight from the caller's slice, a bounded
                // number per engine call.
                let n = (data.len() / BLOCK_LEN * BLOCK_LEN).min(MAX_ABSORB_LEN);
                E::absorb_blocks(&mut self.ctx, &data[..n]);
                data = &data[n..];
            }
        }
    }

    fn finalize_reset(&mut self) -> [u8; SHA256_LEN] {
        let digest = E::finish(&mut self.ctx, &self.buf[..self.buf_len]);
        self.ctx = E::new_context();
        self.buf.zeroize();
        self.buf_len = 0;
        digest
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::RefCell;

    use rs_thread_core::crypto::soft::SoftSha256;

    use super::*;

    std::thread_local! {
        /// The one "peripheral": whoever uses it last leaves its state in it.
        static PERIPHERAL: RefCell<SoftSha256> = RefCell::new(SoftSha256::default());
        /// Largest slice any engine call received.
        static MAX_CALL: RefCell<usize> = const { RefCell::new(0) };
    }

    /// Software model of the hardware engine: restore, work, save, and then
    /// scribble over the peripheral as another user would.
    struct MockEngine;

    fn scribble() {
        PERIPHERAL.with(|p| {
            let mut s = SoftSha256::default();
            s.update(b"another user of the peripheral");
            *p.borrow_mut() = s;
        });
    }

    impl ShaEngine for MockEngine {
        type Context = SoftSha256;

        fn new_context() -> SoftSha256 {
            SoftSha256::default()
        }

        fn absorb_blocks(ctx: &mut SoftSha256, blocks: &[u8]) {
            assert!(!blocks.is_empty() && blocks.len().is_multiple_of(BLOCK_LEN));
            assert!(blocks.len() <= MAX_ABSORB_LEN);
            MAX_CALL.with(|m| {
                let mut m = m.borrow_mut();
                *m = (*m).max(blocks.len());
            });
            PERIPHERAL.with(|p| {
                *p.borrow_mut() = ctx.clone(); // restore
                p.borrow_mut().update(blocks);
                *ctx = p.borrow().clone(); // save
            });
            scribble();
        }

        fn finish(ctx: &mut SoftSha256, tail: &[u8]) -> [u8; SHA256_LEN] {
            assert!(tail.len() < BLOCK_LEN);
            let digest = PERIPHERAL.with(|p| {
                *p.borrow_mut() = ctx.clone();
                p.borrow_mut().update(tail);
                p.borrow_mut().finalize_reset()
            });
            scribble();
            digest
        }
    }

    type H = SharedSha256<MockEngine>;

    fn reference(data: &[u8]) -> [u8; 32] {
        let mut s = SoftSha256::default();
        s.update(data);
        s.finalize_reset()
    }

    fn pattern(len: usize) -> std::vec::Vec<u8> {
        (0..len).map(|i| (i * 7 + 3) as u8).collect()
    }

    #[test]
    fn one_shot_all_lengths() {
        for len in 0..300 {
            let d = pattern(len);
            let mut h = H::new();
            h.update(&d);
            assert_eq!(h.finalize_reset(), reference(&d), "len {len}");
        }
    }

    #[test]
    fn split_updates() {
        let d = pattern(700);
        for step in [1usize, 3, 31, 63, 64, 65, 100, 255, 256, 257, 700] {
            let mut h = H::new();
            for c in d.chunks(step) {
                h.update(c);
            }
            assert_eq!(h.finalize_reset(), reference(&d), "step {step}");
        }
    }

    #[test]
    fn work_per_engine_call_is_bounded() {
        MAX_CALL.with(|m| *m.borrow_mut() = 0);
        let d = pattern(5000);
        let mut h = H::new();
        h.update(&d);
        assert_eq!(h.finalize_reset(), reference(&d));
        MAX_CALL.with(|m| assert_eq!(*m.borrow(), MAX_ABSORB_LEN));
    }

    #[test]
    fn reset_after_digest() {
        let mut h = H::new();
        h.update(b"first message");
        let _ = h.finalize_reset();
        h.update(b"abc");
        assert_eq!(h.finalize_reset(), reference(b"abc"));
        assert_eq!(h.finalize_reset(), reference(b""));
    }

    #[test]
    fn interleaved_hashes_do_not_disturb_each_other() {
        let a = pattern(1000);
        let b = pattern(777).into_iter().rev().collect::<std::vec::Vec<_>>();
        let mut ha = H::new();
        let mut hb = H::new();
        let (mut ia, mut ib) = (0, 0);
        // Alternate odd-sized pieces so block boundaries fall in both hashes
        // at different moments.
        while ia < a.len() || ib < b.len() {
            let na = (ia + 37).min(a.len());
            ha.update(&a[ia..na]);
            ia = na;
            let nb = (ib + 101).min(b.len());
            hb.update(&b[ib..nb]);
            ib = nb;
        }
        // Finish in the opposite order of starting.
        assert_eq!(hb.finalize_reset(), reference(&b));
        assert_eq!(ha.finalize_reset(), reference(&a));
    }

    #[test]
    fn clone_forks_the_state() {
        let d = pattern(150);
        let mut h = H::new();
        h.update(&d);
        let mut fork = h.clone();
        h.update(b"tail one");
        fork.update(b"tail two");
        let mut m1 = d.clone();
        m1.extend_from_slice(b"tail one");
        let mut m2 = d;
        m2.extend_from_slice(b"tail two");
        assert_eq!(h.finalize_reset(), reference(&m1));
        assert_eq!(fork.finalize_reset(), reference(&m2));
    }

    #[test]
    fn hmac_over_the_shared_engine() {
        use rs_thread_core::crypto::{
            CryptoBackend, HmacSha256, generic::GenericHmac, soft::SoftCrypto,
        };

        let key = [0x0b; 20];
        let mut mine = GenericHmac::new(H::new(), &key);
        mine.update(b"Hi There");
        let mut theirs = SoftCrypto.hmac_sha256(&key);
        theirs.update(b"Hi There");
        assert_eq!(mine.finalize_reset(), theirs.finalize_reset());
        // A long key is hashed first.
        let long = pattern(131);
        let mut mine = GenericHmac::new(H::new(), &long);
        mine.update(&pattern(200));
        let mut theirs = SoftCrypto.hmac_sha256(&long);
        theirs.update(&pattern(200));
        assert_eq!(mine.finalize_reset(), theirs.finalize_reset());
    }
}
