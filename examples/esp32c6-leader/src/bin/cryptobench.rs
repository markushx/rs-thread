//! ESP32-C6: crypto backend conformance suite and benchmark, logged over
//! RTT (or the USB-Serial-JTAG serial port with the `log-serial` feature).
//!
//! Runs twice: on the software backend (`SoftCrypto` / `SoftP256`) and on
//! `rs_thread_esp::EspCrypto` / `EspP256` (hardware AES and SHA-256, HMAC on
//! the hardware SHA; ECDSA verification with its two point multiplications on
//! the ECC block; signing, EC-JPAKE and the other P-256 arithmetic in
//! software). The clock is `esp_hal::time::Instant` (1 us resolution), so the
//! AES block case runs many iterations.
//!
//! After the hardware run: the shared-SHA interleave check, the ECC
//! differential check (hardware vs. software multiplication, curve check and
//! ECDSA verification of random and corrupted signatures), the ECDSA
//! conformance section on the ECC path, and the `EspMatterCrypto` check
//! (incl. ECDSA verification and ECDH through its key types). The log ends
//! with the ECC counters; `faults` must be 0.
//!
//! Build with the `cryptobench` feature (it enables `conformance`, `bench`
//! and the ECDSA / EC-JPAKE support of `rs-thread-esp`):
//!
//! ```text
//! cargo build --release --bin cryptobench --features cryptobench
//! ```

#![no_std]
#![no_main]

use defmt::info;
#[cfg(not(feature = "log-serial"))]
use defmt_rtt as _;
use esp_backtrace as _;
#[cfg(feature = "log-serial")]
use esp_println as _;

esp_bootloader_esp_idf::esp_app_desc!();

use esp_hal::aes::Aes;
use esp_hal::clock::CpuClock;
use esp_hal::sha::Sha;
use rs_thread_core::crypto::CryptoBackend;
use rs_thread_core::crypto::bench::{self, BenchClock, Iterations, Results};
use rs_thread_core::crypto::conformance::{self, Report};
use rs_thread_core::crypto::ecdsa::EcdsaP256;
use rs_thread_core::crypto::ecjpake::{P256, SoftP256};
use rs_thread_core::crypto::soft::SoftCrypto;
use rs_thread_esp::{EspCrypto, EspP256};

defmt::timestamp!(
    "{=u64:us}",
    esp_hal::time::Instant::now()
        .duration_since_epoch()
        .as_micros()
);

/// `esp_hal::time::Instant`: microseconds since boot.
struct UsClock;

impl BenchClock for UsClock {
    fn now_ticks(&mut self) -> u64 {
        esp_hal::time::Instant::now()
            .duration_since_epoch()
            .as_micros()
    }

    fn ticks_per_sec(&self) -> u64 {
        1_000_000
    }
}

fn log_report(name: &str, r: &Report) {
    info!(
        "conformance {}: {} passed, {} failed",
        name, r.passed, r.failed
    );
    for f in r.failures() {
        info!("  FAILED {}", f);
    }
}

fn log_results(name: &str, r: &Results, ticks_per_sec: u64) {
    for s in r.samples() {
        info!(
            "bench {} {}: {} us/op ({} iterations, {} us total)",
            name,
            s.0,
            bench::micros_per_op(s, ticks_per_sec),
            s.1,
            s.2
        );
    }
}

/// Interleaved and cloned hashes on the shared SHA accelerator: a hash that
/// is half done must survive complete hashes (and HMACs) in between, as when
/// the Thread task and the rs-matter task both hash. `true` if all agree with
/// the software SHA-256.
fn sha_interleave_check() -> bool {
    use rs_thread_core::crypto::{HmacSha256, Sha256};

    let mut data = [0u8; 700];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    let soft = |d: &[u8]| {
        let mut h = SoftCrypto.sha256();
        h.update(d);
        h.finalize_reset()
    };
    let mut ok = true;

    let mut a = EspCrypto.sha256();
    let mut b = EspCrypto.sha256();
    a.update(&data[..150]);
    b.update(&data[300..333]);
    // A full third hash and an HMAC while a and b are mid-message.
    let mut c = EspCrypto.sha256();
    c.update(&data);
    ok &= c.finalize_reset() == soft(&data);
    let mut m = EspCrypto.hmac_sha256(&data[..20]);
    m.update(&data[..200]);
    let mut sm = SoftCrypto.hmac_sha256(&data[..20]);
    sm.update(&data[..200]);
    ok &= m.finalize_reset() == sm.finalize_reset();
    // Fork a and continue both with different data.
    let mut a2 = a.clone();
    a.update(&data[150..400]);
    a2.update(&data[150..170]);
    b.update(&data[333..700]);
    ok &= a.finalize_reset() == soft(&data[..400]);
    ok &= a2.finalize_reset() == soft(&data[..170]);
    let mut expect_b = [0u8; 400];
    expect_b[..33].copy_from_slice(&data[300..333]);
    expect_b[33..400].copy_from_slice(&data[333..700]);
    ok &= b.finalize_reset() == soft(&expect_b);
    info!(
        "sha interleave/clone check: {}",
        if ok { "OK" } else { "FAILED" }
    );
    ok
}

/// P-256 group order `n` (big-endian).
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `a - b` of 32-byte big-endian integers (`a >= b`).
fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = (d < 0) as i16;
        out[i] = d.rem_euclid(256) as u8;
    }
    out
}

fn random_bytes<const L: usize>(rng: &esp_hal::rng::Rng) -> [u8; L] {
    let mut out = [0u8; L];
    for c in out.chunks_mut(4) {
        c.copy_from_slice(&rng.random().to_le_bytes()[..c.len()]);
    }
    out
}

/// Public key, digest, signature and the expected verification result.
type VerifyCase<'a> = (&'a [u8; 64], &'a [u8; 32], [u8; 64], bool);

/// Number of random keys of the ECC differential check.
const ECC_KEYS: usize = 8;

/// The ECC accelerator (public operands only) against software:
///
/// - `ecc::affine_mul_public` vs. the software multiplier for random
///   scalars on `G` and on random public keys (must be computed in hardware
///   and agree);
/// - `ecc::point_on_curve` on valid and off-curve points;
/// - `EspCrypto::verify_digest` (hardware path) vs. `SoftCrypto` on random
///   keys / digests / signatures, the other valid `s` (`n - s`), corrupted
///   digest / `r` / `s` / key, wrong key, `r = 0`, `s = n`, `s = n - 1`, and a
///   digest of zero (`u1 = 0`);
/// - the ECC counters: hardware used, no fault.
///
/// `true` if everything agrees.
fn ecc_check() -> bool {
    use rs_thread_core::crypto::ecdsa::SecretKey;
    use rs_thread_esp::ecc;
    use rs_thread_esp::ecdsa_verify::{PublicPointMul, SoftPublicMul};

    let rng = esp_hal::rng::Rng::new();
    let before = ecc::stats();
    let mut ok = ecc::available();
    let mut mul_ok = 0u32;
    let mut verify_ok = 0u32;
    let mut verify_total = 0u32;

    // Generator (big-endian X || Y), from the software multiplier.
    let mut one = [0u8; 32];
    one[31] = 1;
    let g = SoftCrypto.public_key(&SecretKey(one)).expect("generator");

    for i in 0..ECC_KEYS {
        let key = SecretKey(random_bytes(&rng));
        let Ok(pk) = SoftCrypto.public_key(&key) else {
            continue;
        };

        // Point multiplication, hardware vs. software.
        for p in [&g, &pk] {
            let mut k: [u8; 32] = random_bytes(&rng);
            k[0] &= 0x7f; // below n
            let hw = ecc::affine_mul_public(p, &k);
            let sw = SoftPublicMul.mul_public(p, &k);
            let agree = hw.is_some() && hw == sw;
            mul_ok += agree as u32;
            ok &= agree;
        }
        // Scalars at the ends of the range.
        for k in [one, sub_be(&N, &one)] {
            let hw = ecc::affine_mul_public(&pk, &k);
            let sw = SoftPublicMul.mul_public(&pk, &k);
            if hw != sw {
                info!(
                    "ecc check: edge scalar mul disagrees (k[31] = {}, hw {})",
                    k[31],
                    hw.is_some()
                );
                ok = false;
            }
        }
        // Out of range: refused before the hardware.
        if ecc::affine_mul_public(&pk, &[0; 32]).is_some()
            || ecc::affine_mul_public(&pk, &N).is_some()
        {
            info!("ecc check: scalar 0 or n not refused");
            ok = false;
        }

        // Curve check.
        let mut off = pk;
        off[63] ^= 1;
        let on = ecc::point_on_curve(&pk);
        let on_off = ecc::point_on_curve(&off);
        if on != Some(true) || on_off != Some(false) {
            info!(
                "ecc check: on-curve check: valid point {}, off-curve point {}",
                on, on_off
            );
            ok = false;
        }

        // Verification, hardware path vs. software, with the expected result.
        let digest: [u8; 32] = random_bytes(&rng);
        let sig = SoftCrypto.sign_digest(&key, &digest).expect("sign");
        let with = |r: &[u8], s: &[u8]| {
            let mut out = [0u8; 64];
            out[..32].copy_from_slice(r);
            out[32..].copy_from_slice(s);
            out
        };
        let s: [u8; 32] = sig[32..].try_into().unwrap_or([0; 32]);
        let mut bad_digest = digest;
        bad_digest[i % 32] ^= 1;
        let mut bad_r = sig;
        bad_r[(i * 3) % 32] ^= 0x10;
        let mut bad_s = sig;
        bad_s[32 + (i * 5) % 32] ^= 0x01;
        let other = SoftCrypto
            .public_key(&SecretKey(random_bytes(&rng)))
            .unwrap_or(g);
        let zero_digest = [0u8; 32];
        let zero_sig = SoftCrypto.sign_digest(&key, &zero_digest).expect("sign");
        // A valid signature with s = r, so u2 = r·s⁻¹ = 1 (the block returns
        // 2·P for k = 1): k random, r = x(kG) mod n, e = r·(k - d) mod n.
        let curve = SoftP256;
        let kk = curve.scalar_reduce(&random_bytes(&rng));
        let d = curve.scalar_reduce(&key.0);
        let rx = curve.encode(&curve.mul_base(&kk)).expect("kG");
        let r_bytes: [u8; 32] = rx[1..33].try_into().expect("x");
        let r = curve.scalar_reduce(&r_bytes);
        let u2_one_digest = curve.scalar_to_be(&curve.scalar_mul(&r, &curve.scalar_sub(&kk, &d)));
        let r_be = curve.scalar_to_be(&r);
        let cases: [VerifyCase<'_>; 12] = [
            (&pk, &u2_one_digest, with(&r_be, &r_be), true),
            (&pk, &digest, sig, true),
            (&pk, &digest, with(&sig[..32], &sub_be(&N, &s)), true),
            (&pk, &zero_digest, zero_sig, true),
            (&pk, &bad_digest, sig, false),
            (&pk, &digest, bad_r, false),
            (&pk, &digest, bad_s, false),
            (&other, &digest, sig, false),
            (&off, &digest, sig, false),
            (&pk, &digest, with(&[0; 32], &s), false),
            (&pk, &digest, with(&sig[..32], &N), false),
            (&pk, &digest, with(&sig[..32], &sub_be(&N, &one)), false),
        ];
        for (key, d, sig, expect) in cases {
            let hw = EspCrypto.verify_digest(key, d, &sig).is_ok();
            let sw = SoftCrypto.verify_digest(key, d, &sig).is_ok();
            verify_total += 1;
            if hw == sw && hw == expect {
                verify_ok += 1;
            } else {
                ok = false;
            }
        }
    }

    let after = ecc::stats();
    // Two hardware multiplications per verification that gets that far,
    // plus the direct ones: at least the direct ones must have used it.
    let hw_used = after.hw_ops - before.hw_ops;
    ok &= hw_used >= 2 * ECC_KEYS as u32;
    ok &= after.faults == 0;
    info!(
        "ecc check: mul {}/{} agree, verify {}/{} agree, hw ops {}, soft fallbacks {}, faults {}: {}",
        mul_ok,
        2 * ECC_KEYS,
        verify_ok,
        verify_total,
        hw_used,
        after.soft_fallbacks - before.soft_fallbacks,
        after.faults,
        if ok { "OK" } else { "FAILED" }
    );
    ok
}

/// The conformance suite's ECDSA section on `EspCrypto` once more, checking
/// that its verifications ran on the ECC accelerator.
fn ecdsa_section_check() -> bool {
    let before = rs_thread_esp::ecc::stats().hw_ops;
    let mut r = Report::new();
    conformance::section_ecdsa(&EspCrypto, &mut r);
    log_report("ecdsa (ECC accelerator)", &r);
    let used = rs_thread_esp::ecc::stats().hw_ops - before;
    info!("ecdsa section: {} hardware ECC operations", used);
    r.is_ok() && used > 0
}

/// `EspMatterCrypto` (rs-matter) against the software `RustCrypto` backend:
/// SHA-256 (also a known answer), HMAC-SHA256 incl. `finish_current`,
/// AES-CCM encrypt / decrypt with a tampered tag. `true` if all agree.
fn matter_check() -> bool {
    use rs_matter::crypto::backend::rustcrypto::RustCrypto;
    use rs_matter::crypto::{
        Aead, CanonPkcSecretKeyRef, Crypto, CryptoSensitive, CryptoSensitiveRef, Digest,
    };
    use rs_thread_esp::matter::EspMatterCrypto;

    // Dummy attestation key (never used here).
    let dummy = [1u8; 32];
    let hw = EspMatterCrypto::new(
        rs_thread_esp::EspRng::new(esp_hal::rng::Rng::new()),
        CanonPkcSecretKeyRef::new(&dummy),
    );
    let sw = RustCrypto::new(
        rs_thread_esp::EspRng::new(esp_hal::rng::Rng::new()),
        CanonPkcSecretKeyRef::new(&dummy),
    );
    let mut ok = true;

    let msg: [u8; 150] = core::array::from_fn(|i| (i * 5 + 1) as u8);
    // SHA-256
    let mut a = CryptoSensitive::<32>::default();
    let mut b = CryptoSensitive::<32>::default();
    let mut h = hw.hash().unwrap();
    h.update(&msg).unwrap();
    h.finish(&mut a).unwrap();
    let mut h = sw.hash().unwrap();
    h.update(&msg).unwrap();
    h.finish(&mut b).unwrap();
    ok &= a.access() == b.access();
    let mut h = hw.hash().unwrap();
    h.update(b"abc").unwrap();
    h.finish(&mut a).unwrap();
    ok &= a.access()[..4] == [0xba, 0x78, 0x16, 0xbf];
    // HMAC with a 32-byte key; finish_current then more data.
    let key = [0x0bu8; 32];
    let mut h = hw.hmac(CryptoSensitiveRef::<32>::new(&key)).unwrap();
    let mut s = sw.hmac(CryptoSensitiveRef::<32>::new(&key)).unwrap();
    h.update(&msg[..70]).unwrap();
    s.update(&msg[..70]).unwrap();
    h.finish_current(&mut a).unwrap();
    s.finish_current(&mut b).unwrap();
    ok &= a.access() == b.access();
    h.update(&msg[70..]).unwrap();
    s.update(&msg[70..]).unwrap();
    h.finish(&mut a).unwrap();
    s.finish(&mut b).unwrap();
    ok &= a.access() == b.access();
    // AES-CCM, several lengths.
    let ckey = [0x42u8; 16];
    let nonce = [0x24u8; 13];
    for len in [0usize, 1, 15, 16, 17, 100] {
        let mut x = [0u8; 128];
        let mut y = [0u8; 128];
        x[..len].copy_from_slice(&msg[..len]);
        y[..len].copy_from_slice(&msg[..len]);
        let aad = &msg[..11];
        let ex = hw
            .aead()
            .unwrap()
            .encrypt_in_place(
                CryptoSensitiveRef::new(&ckey),
                CryptoSensitiveRef::new(&nonce),
                aad,
                &mut x,
                len,
            )
            .map(|r| r.len());
        let ey = sw
            .aead()
            .unwrap()
            .encrypt_in_place(
                CryptoSensitiveRef::new(&ckey),
                CryptoSensitiveRef::new(&nonce),
                aad,
                &mut y,
                len,
            )
            .map(|r| r.len());
        ok &= matches!((&ex, &ey), (Ok(a), Ok(b)) if a == b) && x == y;
        let total = len + 16;
        let dec = hw.aead().unwrap().decrypt_in_place(
            CryptoSensitiveRef::new(&ckey),
            CryptoSensitiveRef::new(&nonce),
            aad,
            &mut x[..total],
        );
        ok &= matches!(dec, Ok(p) if p == &msg[..len]);
        // Tampered tag must fail.
        y[total - 1] ^= 1;
        let bad = hw.aead().unwrap().decrypt_in_place(
            CryptoSensitiveRef::new(&ckey),
            CryptoSensitiveRef::new(&nonce),
            aad,
            &mut y[..total],
        );
        ok &= bad.is_err();
    }

    // ECDSA: a RustCrypto signature verified by `EspMatterPublicKey`
    // (hardware path), corrupted signature / data rejected, `r = 0` an
    // error as in RustCrypto; a key of the hardware backend signs (software)
    // and its public key verifies on both; ECDH agrees.
    {
        use rs_matter::crypto::{
            CanonPkcPublicKey, CanonPkcSharedSecret, CanonPkcSignature, PublicKey, SecretKey,
            SigningSecretKey,
        };
        let before = rs_thread_esp::ecc::stats().hw_ops;
        let data = &msg[..77];
        let sk = sw.generate_secret_key().unwrap();
        let mut sig = CanonPkcSignature::default();
        sk.sign(data, &mut sig).unwrap();
        let mut canon = CanonPkcPublicKey::default();
        PublicKey::write_canon(&sk.pub_key().unwrap(), &mut canon).unwrap();
        let hw_pk = hw.pub_key(canon.reference()).unwrap();
        ok &= hw_pk.verify(data, sig.reference()).unwrap_or(false);
        let mut bad = sig.clone();
        bad.access_mut()[50] ^= 4;
        ok &= matches!(hw_pk.verify(data, bad.reference()), Ok(false));
        ok &= matches!(hw_pk.verify(&msg[..76], sig.reference()), Ok(false));
        let mut zero_r = sig.clone();
        zero_r.access_mut()[..32].fill(0);
        let sw_pk = sw.pub_key(canon.reference()).unwrap();
        ok &= hw_pk.verify(data, zero_r.reference()).is_err()
            && sw_pk.verify(data, zero_r.reference()).is_err();
        ok &= sw_pk.verify(data, sig.reference()).unwrap_or(false);
        // Hardware backend key: sign in software, verify everywhere.
        let hsk = hw.generate_secret_key().unwrap();
        hsk.sign(data, &mut sig).unwrap();
        PublicKey::write_canon(&hsk.pub_key().unwrap(), &mut canon).unwrap();
        ok &= hw
            .pub_key(canon.reference())
            .and_then(|k| k.verify(data, sig.reference()))
            .unwrap_or(false);
        ok &= sw
            .pub_key(canon.reference())
            .and_then(|k| k.verify(data, sig.reference()))
            .unwrap_or(false);
        // ECDH between a hardware-backend key and a software one.
        let mut s1 = CanonPkcSharedSecret::default();
        let mut s2 = CanonPkcSharedSecret::default();
        let mut sk_canon = CanonPkcPublicKey::default();
        PublicKey::write_canon(&sk.pub_key().unwrap(), &mut sk_canon).unwrap();
        hsk.derive_shared_secret(&hw.pub_key(sk_canon.reference()).unwrap(), &mut s1)
            .unwrap();
        sk.derive_shared_secret(&sw.pub_key(canon.reference()).unwrap(), &mut s2)
            .unwrap();
        ok &= s1.access() == s2.access();
        // Two verifications above went through the hardware.
        ok &= rs_thread_esp::ecc::stats().hw_ops > before;
    }
    info!(
        "EspMatterCrypto check: {}",
        if ok { "OK" } else { "FAILED" }
    );
    ok
}

/// Conformance and benchmark of one backend; `true` if every check passed.
fn run<C, P>(name: &str, c: &C, p: &P, iters: &Iterations) -> bool
where
    C: CryptoBackend + EcdsaP256,
    P: P256,
{
    info!("cryptobench: {}", name);
    let mut backend = Report::new();
    conformance::run_backend(c, &mut backend);
    log_report("backend", &backend);
    let mut curve = Report::new();
    conformance::run_curve(p, c, &mut curve);
    log_report("curve", &curve);

    let mut clock = UsClock;
    let mut results = Results::new();
    bench::run_backend(c, &mut clock, iters, &mut results);
    bench::run_curve(p, c, &mut clock, iters, &mut results);
    log_results(name, &results, clock.ticks_per_sec());
    backend.is_ok() && curve.is_ok()
}

#[esp_hal::main]
fn main() -> ! {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    EspCrypto::init(
        Aes::new(p.AES),
        Sha::new(p.SHA),
        esp_hal::ecc::Ecc::new(p.ECC, Default::default()),
    );
    info!(
        "cryptobench: CPU clock {} MHz",
        esp_hal::clock::cpu_clock().as_mhz()
    );

    // 160 MHz RISC-V core without a hardware multiplier-accelerated P-256:
    // the default counts keep the slow cases near a second each.
    let soft = Iterations::default();
    let ok_soft = run("soft", &SoftCrypto, &SoftP256, &soft);

    // The hardware AES block is much faster than the clock resolution
    // allows to measure with few iterations.
    let hw = Iterations {
        aes_block: 50_000,
        ccm_frame: 1000,
        cmac_1k: 500,
        ..soft
    };
    let ok_hw = run("esp-hw", &EspCrypto, &EspP256::default(), &hw)
        & sha_interleave_check()
        & ecc_check()
        & ecdsa_section_check()
        & matter_check();
    let stats = rs_thread_esp::ecc::stats();
    info!(
        "ecc totals: hw ops {}, soft fallbacks {}, faults {}",
        stats.hw_ops, stats.soft_fallbacks, stats.faults
    );

    info!(
        "cryptobench done: soft {}, esp-hw {}",
        if ok_soft { "OK" } else { "FAILED" },
        if ok_hw { "OK" } else { "FAILED" }
    );
    loop {
        core::hint::spin_loop();
    }
}
