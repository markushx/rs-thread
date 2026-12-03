//! ESP32-C6: crypto backend conformance suite and benchmark, logged over
//! RTT (or the USB-Serial-JTAG serial port with the `log-serial` feature).
//!
//! Runs twice: on the software backend (`SoftCrypto` / `SoftP256`) and on
//! `rs_thread_esp::EspCrypto` / `EspP256` (hardware AES and SHA-256, HMAC on
//! the hardware SHA; P-256 and ECDSA still delegate to software). The clock is `esp_hal::time::Instant` (1 us
//! resolution), so the AES block case runs many iterations.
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
    EspCrypto::init(Aes::new(p.AES), Sha::new(p.SHA));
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
    let ok_hw = run("esp-hw", &EspCrypto, &EspP256::default(), &hw) & sha_interleave_check();

    info!(
        "cryptobench done: soft {}, esp-hw {}",
        if ok_soft { "OK" } else { "FAILED" },
        if ok_hw { "OK" } else { "FAILED" }
    );
    loop {
        core::hint::spin_loop();
    }
}
