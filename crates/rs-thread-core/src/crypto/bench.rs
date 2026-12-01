//! Timing harness for crypto backends (feature `bench`).
//!
//! Measures the operations that dominate Thread and Matter commissioning
//! and secured traffic on a device, with a clock the caller supplies
//! ([`BenchClock`]: a cycle counter, a hardware timer, ...). `no_std`, no
//! allocator, no panics.
//!
//! - [`run_backend`]: AES-128 block, CCM* of a 127-byte frame (M = 4, the
//!   MAC case), SHA-256 / HMAC-SHA256 / AES-CMAC of 1 KiB, ECDSA sign and
//!   verify (a [`CryptoBackend`] that is also an [`EcdsaP256`]).
//! - [`run_curve`] (feature `ecjpake`): P-256 `mul_base` and `mul`, one
//!   EC-JPAKE round one and one round two (both sides of the round).
//!
//! Iteration counts ([`Iterations`]) default to values that keep each case
//! around 0.1 to 1 s on a 64 to 160 MHz Cortex-M4 / RISC-V class core with
//! the software backend; a hardware-accelerated backend finishes sooner.
//! Results are `(name, iterations, total_ticks)` triples;
//! [`micros_per_op`] converts them.

use core::hint::black_box;

use super::backend::{Aes128 as _, AesCmac as _, CryptoBackend, HmacSha256 as _, Sha256 as _};
use super::ccm::{self, SecurityLevel};
use super::ecdsa::{EcdsaP256, SecretKey};

/// A monotonic tick counter.
pub trait BenchClock {
    /// Ticks since an arbitrary start; must not wrap within one case (a
    /// 32-bit hardware counter has to be extended to 64 bits by the
    /// implementation).
    fn now_ticks(&mut self) -> u64;
    /// Ticks per second.
    fn ticks_per_sec(&self) -> u64;
}

/// One measured case: name, iterations, total ticks over all iterations.
pub type Sample = (&'static str, u32, u64);

/// Capacity of [`Results`].
pub const MAX_SAMPLES: usize = 12;

/// The measured cases, in the order they ran.
#[derive(Debug, Clone)]
pub struct Results {
    samples: [Sample; MAX_SAMPLES],
    len: usize,
}

impl Default for Results {
    fn default() -> Self {
        Self::new()
    }
}

impl Results {
    /// No samples yet.
    pub const fn new() -> Self {
        Self {
            samples: [("", 0, 0); MAX_SAMPLES],
            len: 0,
        }
    }

    /// The measured samples.
    pub fn samples(&self) -> &[Sample] {
        &self.samples[..self.len]
    }

    fn push(&mut self, name: &'static str, iterations: u32, ticks: u64) {
        if let Some(slot) = self.samples.get_mut(self.len) {
            *slot = (name, iterations, ticks);
            self.len += 1;
        }
    }
}

/// Microseconds per operation of `sample`, rounded to nearest (0 if there
/// were no iterations or `ticks_per_sec` is 0).
pub fn micros_per_op(sample: &Sample, ticks_per_sec: u64) -> u64 {
    let denom = u128::from(sample.1) * u128::from(ticks_per_sec);
    if denom == 0 {
        return 0;
    }
    ((u128::from(sample.2) * 1_000_000 + denom / 2) / denom) as u64
}

/// Iterations per case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iterations {
    /// AES-128 block encryptions.
    pub aes_block: u32,
    /// CCM* seals of a 127-byte frame.
    pub ccm_frame: u32,
    /// SHA-256 of 1 KiB.
    pub sha256_1k: u32,
    /// HMAC-SHA256 of 1 KiB.
    pub hmac_1k: u32,
    /// AES-CMAC of 1 KiB.
    pub cmac_1k: u32,
    /// ECDSA signatures.
    pub ecdsa_sign: u32,
    /// ECDSA verifications.
    pub ecdsa_verify: u32,
    /// P-256 base point multiplications.
    pub mul_base: u32,
    /// P-256 general point multiplications.
    pub mul: u32,
    /// EC-JPAKE round one (write + read) and round two (write + read).
    pub jpake_round: u32,
}

impl Default for Iterations {
    /// Counts for a 64 to 160 MHz core with software crypto.
    fn default() -> Self {
        Self {
            aes_block: 5000,
            ccm_frame: 100,
            sha256_1k: 100,
            hmac_1k: 100,
            cmac_1k: 50,
            ecdsa_sign: 2,
            ecdsa_verify: 2,
            mul_base: 3,
            mul: 3,
            jpake_round: 1,
        }
    }
}

impl Iterations {
    /// Every count multiplied by `factor` (e.g. for a hardware backend or a
    /// host), at least 1.
    pub fn scaled(self, factor: u32) -> Self {
        let s = |v: u32| v.saturating_mul(factor).max(1);
        Self {
            aes_block: s(self.aes_block),
            ccm_frame: s(self.ccm_frame),
            sha256_1k: s(self.sha256_1k),
            hmac_1k: s(self.hmac_1k),
            cmac_1k: s(self.cmac_1k),
            ecdsa_sign: s(self.ecdsa_sign),
            ecdsa_verify: s(self.ecdsa_verify),
            mul_base: s(self.mul_base),
            mul: s(self.mul),
            jpake_round: s(self.jpake_round),
        }
    }
}

fn time<K: BenchClock>(clock: &mut K, iterations: u32, mut f: impl FnMut()) -> u64 {
    let start = clock.now_ticks();
    for _ in 0..iterations {
        f();
    }
    clock.now_ticks().saturating_sub(start)
}

/// Symmetric primitives and ECDSA through the backend.
pub fn run_backend<C, K>(c: &C, clock: &mut K, iters: &Iterations, out: &mut Results)
where
    C: CryptoBackend + EcdsaP256,
    K: BenchClock,
{
    let key = [0x2bu8; 16];
    let aes = c.aes128(&key);
    let mut block = [0x11u8; 16];
    let ticks = time(clock, iters.aes_block, || {
        aes.encrypt_block(black_box(&mut block));
    });
    out.push("aes128-block", iters.aes_block, ticks);

    // 127-byte frame: 23 bytes header, 100 bytes payload, 4-byte MIC.
    let nonce = [0x5au8; 13];
    let hdr = [0xa5u8; 23];
    let mut payload = [0x33u8; 100];
    let mut mic = [0u8; 4];
    let ticks = time(clock, iters.ccm_frame, || {
        let _ = ccm::seal_frame(
            &aes,
            black_box(&nonce),
            SecurityLevel::EncMic32,
            black_box(&hdr),
            black_box(&mut payload),
            black_box(&mut mic),
        );
    });
    out.push("ccm-127b-m4", iters.ccm_frame, ticks);

    let data = [0xc3u8; 1024];
    let ticks = time(clock, iters.sha256_1k, || {
        let mut h = c.sha256();
        h.update(black_box(&data));
        black_box(h.finalize());
    });
    out.push("sha256-1k", iters.sha256_1k, ticks);

    let ticks = time(clock, iters.hmac_1k, || {
        let mut h = c.hmac_sha256(black_box(&key));
        h.update(black_box(&data));
        black_box(h.finalize());
    });
    out.push("hmac-sha256-1k", iters.hmac_1k, ticks);

    let ticks = time(clock, iters.cmac_1k, || {
        let mut h = c.aes_cmac(black_box(&key));
        h.update(black_box(&data));
        black_box(h.finalize());
    });
    out.push("aes-cmac-1k", iters.cmac_1k, ticks);

    let sk = SecretKey([0x42; 32]);
    let digest = [0x5au8; 32];
    let pk = c.public_key(&sk).unwrap_or([0; 64]);
    let mut sig = [0u8; 64];
    let ticks = time(clock, iters.ecdsa_sign, || {
        if let Ok(s) = c.sign_digest(black_box(&sk), black_box(&digest)) {
            sig = s;
        }
        black_box(&sig);
    });
    out.push("ecdsa-sign", iters.ecdsa_sign, ticks);
    let ticks = time(clock, iters.ecdsa_verify, || {
        let _ = black_box(c.verify_digest(black_box(&pk), black_box(&digest), black_box(&sig)));
    });
    out.push("ecdsa-verify", iters.ecdsa_verify, ticks);
}

/// A small deterministic generator for the benchmark: NOT secure.
#[cfg(feature = "ecjpake")]
struct BenchRng(u64);

#[cfg(feature = "ecjpake")]
impl rand_core::TryRng for BenchRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        Ok(self.0.wrapping_mul(0x2545_f491_4f6c_dd1d))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in out.chunks_mut(8) {
            let v = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        Ok(())
    }
}

#[cfg(feature = "ecjpake")]
impl rand_core::TryCryptoRng for BenchRng {}

/// P-256 point multiplications and the EC-JPAKE rounds. `crypto` provides
/// the SHA-256 of EC-JPAKE.
#[cfg(feature = "ecjpake")]
pub fn run_curve<P, C, K>(p: &P, crypto: &C, clock: &mut K, iters: &Iterations, out: &mut Results)
where
    P: super::ecjpake::P256,
    C: CryptoBackend,
    K: BenchClock,
{
    use super::ecjpake::{EcJpake, ROUND_ONE_MAX_LEN, ROUND_TWO_MAX_LEN, Role};

    let k1 = p.scalar_reduce(&[0x5a; 32]);
    let k2 = p.scalar_reduce(&[0x3c; 32]);
    let base = p.mul_base(&k2);
    let ticks = time(clock, iters.mul_base, || {
        black_box(p.mul_base(black_box(&k1)));
    });
    out.push("p256-mul-base", iters.mul_base, ticks);
    let ticks = time(clock, iters.mul, || {
        black_box(p.mul(black_box(&base), black_box(&k1)));
    });
    out.push("p256-mul", iters.mul, ticks);

    let password = b"threadjpaketest";
    let mut rng = BenchRng(0x9e37_79b9_7f4a_7c15);
    let mut buf = [0u8; ROUND_ONE_MAX_LEN];
    let mut ticks_one = 0u64;
    let mut ticks_two = 0u64;
    for _ in 0..iters.jpake_round {
        let (Ok(mut cli), Ok(mut srv)) = (
            EcJpake::new(p, Role::Client, password),
            EcJpake::new(p, Role::Server, password),
        ) else {
            return;
        };
        // Round one: the client writes, the server reads and verifies.
        let t0 = clock.now_ticks();
        let n = cli.write_round_one(crypto, &mut rng, &mut buf).unwrap_or(0);
        let ok = srv.read_round_one(crypto, &buf[..n]).is_ok();
        ticks_one += clock.now_ticks().saturating_sub(t0);
        black_box(ok);
        // Untimed: the other direction of round one.
        let n = srv.write_round_one(crypto, &mut rng, &mut buf).unwrap_or(0);
        let _ = cli.read_round_one(crypto, &buf[..n]);
        // Round two: the server writes, the client reads and verifies.
        let mut two = [0u8; ROUND_TWO_MAX_LEN];
        let t0 = clock.now_ticks();
        let n = srv.write_round_two(crypto, &mut rng, &mut two).unwrap_or(0);
        let ok = cli.read_round_two(crypto, &two[..n]).is_ok();
        ticks_two += clock.now_ticks().saturating_sub(t0);
        black_box(ok);
    }
    out.push("ecjpake-round1", iters.jpake_round, ticks_one);
    out.push("ecjpake-round2", iters.jpake_round, ticks_two);
}

#[cfg(all(test, feature = "soft-crypto", feature = "ecdsa", feature = "ecjpake"))]
mod tests {
    extern crate std;

    use super::*;
    use crate::crypto::SoftCrypto;
    use crate::crypto::ecjpake::SoftP256;

    struct StepClock(u64);

    impl BenchClock for StepClock {
        fn now_ticks(&mut self) -> u64 {
            self.0 += 1000;
            self.0
        }
        fn ticks_per_sec(&self) -> u64 {
            1_000_000
        }
    }

    #[test]
    fn runs_every_case() {
        let mut clock = StepClock(0);
        let iters = Iterations {
            aes_block: 2,
            ccm_frame: 2,
            sha256_1k: 2,
            hmac_1k: 2,
            cmac_1k: 2,
            ecdsa_sign: 1,
            ecdsa_verify: 1,
            mul_base: 1,
            mul: 1,
            jpake_round: 1,
        };
        let mut out = Results::new();
        run_backend(&SoftCrypto, &mut clock, &iters, &mut out);
        run_curve(&SoftP256, &SoftCrypto, &mut clock, &iters, &mut out);
        let names: std::vec::Vec<_> = out.samples().iter().map(|s| s.0).collect();
        assert_eq!(
            names,
            [
                "aes128-block",
                "ccm-127b-m4",
                "sha256-1k",
                "hmac-sha256-1k",
                "aes-cmac-1k",
                "ecdsa-sign",
                "ecdsa-verify",
                "p256-mul-base",
                "p256-mul",
                "ecjpake-round1",
                "ecjpake-round2",
            ]
        );
        assert!(out.samples().iter().all(|s| s.1 >= 1 && s.2 > 0));
    }

    #[test]
    fn micros() {
        // 3 ops in 1500 ticks at 1 MHz = 500 us each.
        assert_eq!(micros_per_op(&("x", 3, 1500), 1_000_000), 500);
        assert_eq!(micros_per_op(&("x", 0, 1500), 1_000_000), 0);
        assert_eq!(micros_per_op(&("x", 1, 64), 64_000_000), 1);
    }
}
