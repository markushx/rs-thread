//! ESP32-C6/H2 platform drivers for rs-thread.
//!
//! - `EspRadio`: an [`rs_thread_platform::Radio`] over the ESP32-C6/H2
//!   IEEE 802.15.4 radio peripheral, via the 802.15.4 driver of `esp-radio`
//!   (`esp_radio::ieee802154`, the successor of the `esp-ieee802154` crate).
//! - `EmbassyClock` / `EmbassyAlarm`: [`rs_thread_platform::Clock`] and
//!   [`rs_thread_platform::Alarm`] over `embassy-time`.
//! - `EspRng`: the ESP32-C6 `Rng` peripheral as a `rand_core` 0.10
//!   `CryptoRng` entropy source.
//! - `EspFlash` / `Flash`: async `NorFlash` windows onto the flash shared
//!   through `esp-storage`, for the `rs-thread-flash` settings log.
//! - `EspCrypto` / `EspP256` (feature `ecdsa`), `matter::EspMatterCrypto`
//!   (feature `matter`): crypto backends for the Thread stack and rs-matter on
//!   the AES, SHA and ECC accelerators.
//!
//! # Hardware crypto
//!
//! `EspCrypto` (Thread stack, `rs_thread_instance::InstanceCrypto` with the
//! `instance` feature) and `matter::EspMatterCrypto` (rs-matter) put the
//! ESP32-C6 accelerators under the stacks:
//!
//! | Peripheral | Used for | Where |
//! |------------|----------|-------|
//! | AES | AES-128 blocks, hence CCM\* (802.15.4 security), AES-CMAC (key derivation) and rs-matter's AES-CCM | `EspAes128` |
//! | SHA | SHA-256 and HMAC-SHA256 (key derivation, PSKc, rs-matter hashes) | `EspSha256`, `EspHmacSha256`, `sha_shared` |
//! | ECC | the two point multiplications of an ECDSA **verification**, and an extra on-curve check of received points | `ecc`, `ecdsa_verify` |
//!
//! Stays in software (RustCrypto `p256` / `SoftCrypto`): ECDSA signing and
//! public-key derivation, EC-JPAKE, ECDH and the PASE / CASE secrets (SPAKE2+
//! and the ephemeral keys), the point addition and scalar arithmetic around
//! the hardware multiplications, HKDF / PBKDF2.
//!
//! ## Why the ECC block only sees public operands
//!
//! The C6 ECC block has no constant-time ("enhanced security") mode
//! (`ecc.supports_enhanced_security` is false in esp-hal), so how long a
//! multiplication takes and how much power it draws may depend on the scalar.
//! Verification scalars (`u1 = e / s`, `u2 = r / s`) and public keys are
//! public, so they may use it; a secret scalar must not. Whether to accept
//! that risk for EC-JPAKE / signing / PASE / CASE is an open decision, kept in
//! PLAN Phase 18 (deferred); today nothing secret reaches the block.
//!
//! ## The k = 1 bug
//!
//! The block returns 2·P instead of P for the scalar 1 (every other scalar
//! tested agrees with software). It showed up as valid ECDSA signatures with
//! `s = r` (so `u2 = 1`) being rejected. `ecc::affine_mul_public` answers
//! k = 1 in software (the product is the validated input point), and
//! `cryptobench` carries a valid `s = r` signature as a regression check.
//!
//! ## Sharing between the Thread and rs-matter tasks
//!
//! Each peripheral exists once and is stored in a critical-section slot by
//! `EspCrypto::init`. AES: one block per critical section. SHA: a hash keeps
//! its state in the hasher (software block buffer plus the saved digest
//! context) and takes the peripheral for at most four blocks per critical
//! section, restoring and saving the context around the work, so hashes of
//! two tasks interleave safely and a hasher can be cloned. ECC: the driver is
//! leased out of its slot; the multiplication (milliseconds) runs with
//! interrupts enabled, and a caller that finds it leased computes in software.
//! Nothing returns plaintext, "valid", or a product the hardware did not
//! compute.
//!
//! ## Requirements
//!
//! - Call `EspCrypto::init` (`Aes::new(p.AES)`, `Sha::new(p.SHA)`,
//!   `Ecc::new(p.ECC, Default::default())`) once at boot, **before** the
//!   `Instance` or rs-matter creates any cipher or hasher. Handles created
//!   earlier are software for their whole life: slower, still correct.
//! - Run the CPU at 160 MHz (`esp_hal::Config::default().with_cpu_clock(
//!   CpuClock::max())`, as `esp32c6-leader` and `esp32c6-light` do). esp-hal's
//!   default is 80 MHz, which halves every software case.
//!
//! ## Measured
//!
//! At 160 MHz (`cryptobench`, 2026-12-08): CCM\* of a 127-byte frame 321 µs
//! (594 µs in software), SHA-256 of 1 KiB 181 µs (486 µs), ECDSA verification
//! 21 ms (88 ms); signing (167 ms) and EC-JPAKE stay as in software. In a BLE
//! commissioning the gain is the certificate-chain verification after CASE
//! Sigma3, about 0.4 s of 9 to 11 s. Tables, the 80 MHz baseline and the
//! commissioning runs: `docs/memory-budget.md` ("Crypto timing", "Commissioning
//! time, hardware vs software crypto"); how to run it: `docs/esp32c6-hardware.md`.
//! `ecdsa_verify` and `sha_shared` are plain Rust and tested on the host.
//!
//! # Target
//!
//! The hardware drivers are only compiled for `target_arch = "riscv32"` (the
//! ESP32-C6 and ESP32-H2 targets). On the host (x86-64, aarch64) this crate
//! is empty so the workspace builds and tests there.
//!
//! # Radio capabilities
//!
//! The hardware filters addresses, ACKs received frames and waits for the
//! ACKs of transmitted ones (`RX_ACK`, `TX_ACK`, `FILTER_*`, `ACK_TIMEOUT`);
//! the rs-thread soft-MAC does CSMA-CA backoff, retransmissions and transmit
//! security. No source-match table (`SRC_MATCH`), see `radio.rs`.
//!
//! Energy scan is not exposed by the driver's public API; the trait's default
//! implementation returns `RSSI_INVALID` and energy scans report no results
//! rather than fake readings.
//!
//! # BLE next to 802.15.4
//!
//! The 802.15.4 driver is brought up on first use only, so BLE commissioning
//! has the RF front end to itself until Thread starts. esp-radio does not count
//! the 802.15.4 driver as a radio user: a firmware with BLE must not drop its
//! last `BleConnector` while Thread runs (the Matter light keeps it for good).
//!
//! # Firmware requirements
//!
//! The firmware crate must:
//! - Start `esp-rtos` (`esp_rtos::start`, with its `embassy` feature for the
//!   executor and the `embassy-time` driver) and provide an `esp-alloc` heap
//!   for esp-radio.
//! - Enable `esp-hal/unstable` and `esp-radio/unstable`.
//! - Embed the ESP-IDF app descriptor (`esp_bootloader_esp_idf::esp_app_desc!()`)
//!   and be flashed with espflash 4 or probe-rs: the bootloader of espflash 3
//!   does not start esp-hal 1.x images.
//! - Hand the `FLASH` peripheral to `EspFlash::init` before using `EspFlash`.
//!
//! # Build commands
//!
//! ```text
//! cd examples/esp32c6-leader
//! cargo build --release
//! cargo clippy --release -- -D warnings
//! ```
//!
//! `cargo run --release` flashes and runs through `probe-rs` (or `espflash`,
//! configured in the firmware's `.cargo/config.toml`).

#![no_std]

#[cfg(target_arch = "riscv32")]
mod clock;
#[cfg(all(target_arch = "riscv32", feature = "ecdsa"))]
pub mod crypto;
#[cfg(all(target_arch = "riscv32", feature = "ecdsa"))]
pub mod ecc;
#[cfg(feature = "ecdsa")]
pub mod ecdsa_verify;
#[cfg(target_arch = "riscv32")]
mod flash;
#[cfg(all(target_arch = "riscv32", feature = "matter"))]
pub mod matter;
#[cfg(target_arch = "riscv32")]
mod radio;
pub mod sha_shared;

#[cfg(target_arch = "riscv32")]
pub use clock::{EmbassyAlarm, EmbassyClock};
#[cfg(all(target_arch = "riscv32", feature = "ecdsa"))]
pub use crypto::EspP256;
#[cfg(all(target_arch = "riscv32", feature = "ecdsa"))]
pub use crypto::{EspAes128, EspCrypto, EspHmacSha256, EspSha256};
#[cfg(target_arch = "riscv32")]
pub use flash::{EspFlash, Flash};
#[cfg(target_arch = "riscv32")]
pub use radio::{EspRadio, EspRadioError};

/// The ESP32-C6 RNG peripheral as a `rand_core` 0.10 `CryptoRng` entropy source.
///
/// esp-hal's `Rng` is only a `TryRng`; this newtype adds the `TryCryptoRng`
/// marker that `rs-thread-instance` requires (see the safety note below).
///
/// Create with:
/// ```ignore
/// let rng = EspRng::new(esp_hal::rng::Rng::new());
/// ```
#[cfg(target_arch = "riscv32")]
#[derive(Clone, Copy)]
pub struct EspRng(esp_hal::rng::Rng);

#[cfg(target_arch = "riscv32")]
impl core::fmt::Debug for EspRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EspRng")
    }
}

#[cfg(target_arch = "riscv32")]
impl EspRng {
    /// Wrap the esp-hal hardware RNG.
    pub fn new(rng: esp_hal::rng::Rng) -> Self {
        Self(rng)
    }
}

#[cfg(target_arch = "riscv32")]
impl rand_core::TryRng for EspRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.random())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let lo = self.0.random() as u64;
        let hi = self.0.random() as u64;
        Ok((hi << 32) | lo)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(4) {
            let word = self.0.random().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

// SAFETY: the ESP32-C6 TRNG draws entropy from multiple analog sources and
// radio noise; output is cryptographically unpredictable when the radio is
// active (the standard requirement for embedded platforms).
#[cfg(target_arch = "riscv32")]
impl rand_core::TryCryptoRng for EspRng {}
