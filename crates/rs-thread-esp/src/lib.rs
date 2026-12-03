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
//! AES-128 (and CCM* / CMAC / AES-CCM on top) and SHA-256 (and HMAC) run on
//! the accelerators, shared between the Thread and rs-matter tasks. The ECC
//! accelerator has no constant-time mode on the ESP32-C6, so it only gets
//! public operands: the two point multiplications of an ECDSA
//! **verification** (`ecdsa_verify`, `ecc`) and an extra on-curve check of
//! received EC-JPAKE points. Everything with a secret scalar (ECDSA signing,
//! key derivation, EC-JPAKE, ECDH, PASE / CASE ephemeral keys) stays on
//! constant-time software (RustCrypto `p256`). `ecdsa_verify` is plain Rust
//! with an injectable multiplier and is tested on the host.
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
