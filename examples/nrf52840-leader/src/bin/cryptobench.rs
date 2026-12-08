//! nRF52840 DK: crypto backend conformance suite and benchmark of the
//! software backend (`SoftCrypto` / `SoftP256`), logged over RTT.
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
use rs_thread_core::crypto::bench::{self, BenchClock, Iterations, Results};
use rs_thread_core::crypto::conformance::{self, Report};
use rs_thread_core::crypto::ecjpake::SoftP256;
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

fn log_results(r: &Results, ticks_per_sec: u64) {
    for s in r.samples() {
        info!(
            "bench {}: {} us/op ({} iterations, {} ticks)",
            s.0,
            bench::micros_per_op(s, ticks_per_sec),
            s.1,
            s.2
        );
    }
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let _board = nrf52840_leader::init(&spawner);
    let mut clock = DwtClock::new();

    info!("cryptobench: software backend, {} MHz", CPU_HZ / 1_000_000);

    let mut report = Report::new();
    conformance::run_backend(&SoftCrypto, &mut report);
    log_report("backend", &report);
    let mut curve = Report::new();
    conformance::run_curve(&SoftP256, &SoftCrypto, &mut curve);
    log_report("curve", &curve);
    let ok = report.is_ok() && curve.is_ok();

    let iters = Iterations::default();
    let mut results = Results::new();
    bench::run_backend(&SoftCrypto, &mut clock, &iters, &mut results);
    bench::run_curve(&SoftP256, &SoftCrypto, &mut clock, &iters, &mut results);
    log_results(&results, clock.ticks_per_sec());

    info!(
        "cryptobench done: conformance {}",
        if ok { "OK" } else { "FAILED" }
    );
    loop {
        embassy_time::Timer::after_secs(60).await;
    }
}
