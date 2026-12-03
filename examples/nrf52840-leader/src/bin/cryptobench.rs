//! nRF52840 DK: crypto backend conformance suite and benchmark of the
//! software backend (`SoftCrypto` / `SoftP256`) and, with feature
//! `hw-crypto` (default), of `rs_thread_nrf::NrfCrypto` (AES-128 on the ECB
//! peripheral through MPSL), logged over RTT.
//!
//! The clock is the Cortex-M4 DWT cycle counter (64 MHz). The radio is not
//! started; only the board bring-up of the other binaries runs (clocks, MPSL
//! with `radio-nrf802154`), so MPSL's housekeeping interrupts may add a
//! little to the longest cases.
//!
//! Build with the `cryptobench` feature (it enables `conformance`, `bench`
//! and `ecjpake` of `rs-thread-core`; the other binaries do not pay for
//! them). Software P-256 takes about a second per multiplication on this
//! core, so the whole run takes a minute or two.

#![no_std]
#![no_main]

use cortex_m::peripheral::DWT;
use defmt::info;
use defmt_rtt as _;
use embassy_executor::Spawner;
use panic_probe as _;
use rs_thread_core::crypto::backend::CryptoBackend;
use rs_thread_core::crypto::bench::{self, BenchClock, Iterations, Results};
use rs_thread_core::crypto::conformance::{self, Report};
use rs_thread_core::crypto::ecdsa::EcdsaP256;
use rs_thread_core::crypto::ecjpake::{P256, SoftP256};
use rs_thread_core::crypto::soft::SoftCrypto;

defmt::timestamp!("{=u64:us}", embassy_time::Instant::now().as_micros());

/// Core clock of the nRF52840.
const CPU_HZ: u64 = 64_000_000;

/// DWT cycle counter extended from 32 to 64 bits (it wraps every 67 s; the
/// bench reads the clock at least once per case).
struct DwtClock {
    last: u32,
    high: u64,
}

impl DwtClock {
    fn new() -> Self {
        // SAFETY: only the DCB / DWT registers are used, and nothing else in
        // this firmware owns them. `take` is preferred; the fallback covers a
        // board bring-up that already took the core peripherals.
        let mut cp = cortex_m::Peripherals::take()
            .unwrap_or_else(|| unsafe { cortex_m::Peripherals::steal() });
        cp.DCB.enable_trace();
        cp.DWT.enable_cycle_counter();
        Self {
            last: DWT::cycle_count(),
            high: 0,
        }
    }
}

impl BenchClock for DwtClock {
    fn now_ticks(&mut self) -> u64 {
        let now = DWT::cycle_count();
        if now < self.last {
            self.high += 1 << 32;
        }
        self.last = now;
        self.high | u64::from(now)
    }

    fn ticks_per_sec(&self) -> u64 {
        CPU_HZ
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
            "bench {} {}: {} us/op ({} iterations, {} ticks)",
            name,
            s.0,
            bench::micros_per_op(s, ticks_per_sec),
            s.1,
            s.2
        );
    }
}

/// Conformance and benchmark of one backend; `true` if every check passed.
fn run<C, P>(name: &str, c: &C, p: &P, clock: &mut DwtClock, iters: &Iterations) -> bool
where
    C: CryptoBackend + EcdsaP256,
    P: P256,
{
    info!("cryptobench: {}, {} MHz", name, CPU_HZ / 1_000_000);
    let mut backend = Report::new();
    conformance::run_backend(c, &mut backend);
    log_report("backend", &backend);
    let mut curve = Report::new();
    conformance::run_curve(p, c, &mut curve);
    log_report("curve", &curve);

    let mut results = Results::new();
    bench::run_backend(c, clock, iters, &mut results);
    bench::run_curve(p, c, clock, iters, &mut results);
    log_results(name, &results, clock.ticks_per_sec());
    backend.is_ok() && curve.is_ok()
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let _board = nrf52840_leader::init(&spawner);
    let mut clock = DwtClock::new();

    let soft = Iterations::default();
    let ok_soft = run("soft", &SoftCrypto, &SoftP256, &mut clock, &soft);

    // The ECB block takes a few microseconds, so the fast cases need more
    // iterations than the software run to be timed well.
    #[cfg(feature = "hw-crypto")]
    let ok_hw = {
        let hw = Iterations {
            aes_block: 50_000,
            ccm_frame: 1000,
            cmac_1k: 500,
            ..soft
        };
        run(
            "nrf-ecb",
            &rs_thread_nrf::NrfCrypto,
            &SoftP256,
            &mut clock,
            &hw,
        )
    };
    #[cfg(not(feature = "hw-crypto"))]
    let ok_hw = true;

    info!(
        "cryptobench done: soft {}, nrf-ecb {}",
        if ok_soft { "OK" } else { "FAILED" },
        if !cfg!(feature = "hw-crypto") {
            "not built"
        } else if ok_hw {
            "OK"
        } else {
            "FAILED"
        }
    );
    loop {
        embassy_time::Timer::after_secs(60).await;
    }
}
