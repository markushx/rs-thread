//! nRF52840 platform drivers for rs-thread.
//!
//! - `NrfRadio`: an [`rs_thread_platform::Radio`] over the 802.15.4 mode of
//!   the nRF52840 RADIO peripheral, wrapping `embassy-nrf`'s
//!   `radio::ieee802154` driver.
//! - `EmbassyClock` / `EmbassyAlarm`: [`rs_thread_platform::Clock`] and
//!   [`rs_thread_platform::Alarm`] over `embassy-time`.
//! - `NrfRng`: the RNG peripheral as a `rand_core` 0.10 `CryptoRng`
//!   (re-exported from `embassy-nrf`, which implements the trait).
//!
//! # Backends
//!
//! The radio is selected by cargo feature (exactly one; both is a compile
//! error); either exports the same `NrfRadio` name. The clock/alarm and RNG
//! glue is backend-independent.
//!
//! | Feature | Radio code | Build needs |
//! |---|---|---|
//! | `radio-embassy` (default) | pure Rust (`embassy-nrf` `radio::ieee802154`) | Rust only |
//! | `radio-nrf802154` | Nordic 802.15.4 driver (C) + MPSL (prebuilt), via the sysgrok `nrf-802154` crate | `clang`, `cmake`, Rust 1.93 |
//!
//! The hardware drivers only exist when compiling for an ARM target; on the
//! host this crate is empty so that the workspace builds and tests there.
//!
//! Build commands (the firmware has its own workspace and target directory;
//! `unset CARGO_TARGET_DIR` first):
//!
//! ```text
//! cd examples/nrf52840-leader
//! cargo build --release                                              # radio-nrf802154 (default)
//! cargo build --release --no-default-features --features radio-embassy
//! cargo build --release --bin scan                                   # likewise for the scan binary
//! cargo clippy --release -- -D warnings                              # both backends are checked this way
//! ```
//!
//! `cargo run --release` flashes and runs through `probe-rs` (see the
//! firmware's `.cargo/config.toml`).
//!
//! On macOS the `radio-nrf802154` build needs `ar` / `ranlib` / `clang` shims
//! (llvm-ar instead of Apple's `ar`): `examples/nrf52840-leader/tools/mkshims.sh`
//! creates them under `target/fw/shims` and prints the directory, so
//! `export PATH="$(examples/nrf52840-leader/tools/mkshims.sh):$PATH"`.
//!
//! `examples/nrf52840-light` (own workspace, same build commands) runs the
//! `rs-thread-matter` on-off light on the DK; it uses the leader firmware's
//! board bring-up.
//!
//! # Radio capabilities
//!
//! ## `radio-embassy`
//!
//! The `embassy-nrf` driver has no MAC offload, so `NrfRadio` reports no MAC
//! capabilities: the rs-thread MAC does address filtering, software ACK, ACK
//! matching, ACK timeout, retries, CSMA backoff and transmit security itself.
//! The radio does CCA before a transmission (`transmit` fails with `TxFailed`
//! when the channel is busy), and supports energy scan (RSSI sampling).
//!
//! ## `radio-nrf802154`
//!
//! Nordic's driver implements the MAC functions below the `Radio` trait, so
//! the backend reports all `MacCapabilities` (hardware ACK in both directions,
//! address filtering, source-match table for Frame Pending) and the PHY
//! capabilities `ACK_TIMEOUT`, `CSMA_BACKOFF`, `AUTO_SLEEP`,
//! `TRANSMIT_FRAME_POWER`, `RECEIVE_TIMING`, `TRANSMIT_TIMING`,
//! `TRANSMIT_SEC` (frame counter, CSL IE and AES-CCM\* at transmit time,
//! secured enhanced ACKs) and `ENERGY_SCAN`. The driver does not retransmit
//! (`TRANSMIT_RETRIES` is not reported), so the MAC keeps the retry loop and
//! `SoftMacNeeds` is `RETRANSMIT` only. The mapping is ported from
//! `nrf_802154::Radio`, without the esp-rs `openthread` crate.
//!
//! MPSL (clocks, timeslots, BLE coexistence) must be initialised before the
//! radio: `init_mpsl` with the 32.768 kHz crystal as LF clock source (the
//! nRF52840 DK has one), then `MultiprotocolServiceLayer::run` on an
//! executor. MPSL requires its own critical-section implementation (enabled
//! by the feature, so the application must not enable
//! `cortex-m/critical-section-single-core`) and owns these peripherals:
//! `RTC0`, `TIMER0`, `TEMP`, `PPI_CH19`, `PPI_CH30`, `PPI_CH31`; the driver
//! uses `RADIO`, `EGU0`, `TIMER2`, `RTC2`. `RTC1` (the embassy time driver)
//! and `RNG` stay with the application: neither MPSL nor the driver uses the
//! RNG peripheral.
//!
//! # ECB sharing and `hw-aes`
//!
//! Feature `hw-aes` adds `NrfCrypto` / `NrfAes128`: AES-128 on the ECB
//! peripheral (a CCM\* of a 127-byte frame takes about 1.9 ms in software on
//! the nRF52840), SHA-256, HMAC, ECDSA and P-256 stay in software (details
//! below).
//! `NrfCrypto` implements `rs_thread_instance::InstanceCrypto`, which is why
//! the feature pulls in `rs-thread-instance`. The ECB peripheral is one set of
//! registers with several users, so the access path matters:
//!
//! - **Users.** With `radio-nrf802154`: Nordic's 802.15.4 driver (transmit
//!   security, `nrf_802154_aes_ccm_acc_ecb.c`, started from the radio ISR by
//!   the TX-started hook), and in `nrf52840-light` the SoftDevice Controller
//!   (BLE; `sdc_soc.h`: "while the SoftDevice Controller is enabled, the
//!   application should only use the provided APIs to access `NRF_ECB`;
//!   not doing so will lead to undefined behavior"). The leader firmware has
//!   MPSL and the driver, and the SoftDevice Controller only when built
//!   with its `ble` feature (off by default).
//! - **The driver already goes through MPSL.** `nrf-802154-sys` compiles the
//!   driver with `-DCONFIG_MPSL`, and in that configuration
//!   `ecb_block_encrypt` is `mpsl_ecb_block_encrypt`; its own register code
//!   (with the `ERRORECB` restart loop and the sleep-while-waiting logic) is
//!   in the `#else` branch and is not built. So the driver's ECB accesses and
//!   `mpsl_ecb_block_encrypt_extended` enter the same MPSL function, which
//!   Nordic provides as the shared access to ECB for the driver, the
//!   SoftDevice Controller and applications (`mpsl_ecb.h`: returns only once
//!   the ciphertext is generated, so it blocks for the few microseconds of one
//!   block; the SoftDevice Controller changelog records a fix for a race of
//!   its (former) `sdc_soc_ecb_block_encrypt` when called from an ISR, i.e.
//!   ISR and thread-mode callers are an intended use). The header states no
//!   interrupt-priority restriction; the implementation is part of the
//!   closed-source `libmpsl.a` and was not read, so the claim "safe from
//!   thread mode while the driver encrypts in the radio ISR" rests on this
//!   documented role and on a hardware run (secured traffic plus crypto
//!   load, with and without BLE).
//! - **Chosen path, `radio-nrf802154`** (both firmwares): `NrfAes128` calls
//!   `nrf_mpsl::raw::mpsl_ecb_block_encrypt_extended` directly (flags 0:
//!   big-endian, cleartext copied to RAM first). `nrf-mpsl` also wraps it as
//!   `MultiprotocolServiceLayer::ecb_block_encrypt`, but that needs the MPSL
//!   handle, which a zero-size backend token does not have; `nrf_mpsl::raw`
//!   (the already linked `nrf-mpsl-sys`) is re-exported, so there is no new
//!   dependency. MPSL must be initialised first (`init_mpsl`); the function
//!   has no error return, MPSL deals with `ERRORECB` itself, so encryption is
//!   never skipped.
//! - **Chosen path, `radio-embassy`:** no MPSL and no SoftDevice Controller
//!   (`ble` needs `radio-nrf802154`), and `embassy-nrf` 0.11 has no ECB
//!   driver and does not touch the peripheral, so `NrfAes128` drives the
//!   registers through the PAC inside a critical section, restarts a block
//!   after `ERRORECB` up to 8 times and panics after that.
//! - **Not safe:** driving the ECB registers directly in a build that links
//!   MPSL (a thread-mode block would race with the driver and the
//!   SoftDevice Controller in the radio ISR), so `hw-aes` never does.
//!
//! - **`ERRORECB`.** The peripheral raises it when a block is aborted (another
//!   user started a job). On the MPSL path MPSL restarts the block itself and
//!   the call has no error return. On the PAC path `NrfAes128` stops and
//!   restarts the block up to 8 times and then panics: a block is never
//!   skipped, and an unencrypted frame is never returned.
//!
//! What stays in software: SHA-256, HMAC, AES-CMAC key schedule driver, ECDSA
//! and P-256 (EC-JPAKE, PASE / CASE). The nRF52840 CryptoCell CC310 is not
//! used: it has no public register documentation and no Rust driver, and
//! Nordic's `nrf_cc310_mbedcrypto` is closed source under the Nordic licence;
//! whether to add it for P-256 (about 300 ms per multiplication in software)
//! is an open decision, kept in PLAN Phase 18.
//!
//! Key handling: the ECB peripheral has no key register, it reads the key from
//! a RAM job structure. The PAC path zeroizes that structure and the stack
//! copy of the key after each block; the MPSL path zeroizes the output and the
//! caller's key copy (MPSL's own copy is closed source and was not
//! inspected). `NrfAes128` keeps its key for the life of the handle and
//! zeroizes it on drop.
//!
//! Hardware result (nRF52840 DK, 2026-12-08, `radio-nrf802154`, MPSL path):
//! BLE commissioning of `nrf52840-light` (8 runs, `hw-crypto` and software
//! alternating) with the SoftDevice Controller, the 802.15.4 driver and
//! `NrfAes128` sharing the ECB: every run commissioned and toggled, no errors.
//! The `node` leader firmware ran 30 min against an OpenThread border router
//! (357 / 357 pings, 869 frames received, 0 security errors, 0 retries) and
//! 8 min against the ESP32-C6 leader (`EspCrypto`, 0 security errors).
//! `cryptobench` (AES block 19 µs against 93 µs in software, CCM\* of a
//! 127-byte frame 551 µs against 1.89 ms) and the commissioning times are in
//! `docs/memory-budget.md`; hardware AES does not change the commissioning time
//! because P-256 dominates it. To run the benchmark see
//! `docs/esp32c6-hardware.md` ("Running `cryptobench`").
//!
//! # Licensing
//!
//! The project's goal is pure Rust; `radio-nrf802154` is the exception and
//! stays behind its feature (nothing below is linked with `radio-embassy`).
//! Checked against the crate sources (`nrf-802154` 0.2.0,
//! `nrf-802154-sys` 0.2.0, `nrf-mpsl-sys` 0.3.0):
//!
//! - The Rust crates `nrf-802154`, `nrf-802154-sys`, `nrf-mpsl` and
//!   `nrf-mpsl-sys`'s Rust part: MIT OR Apache-2.0.
//! - Nordic's `nrf_802154` driver and common code are **C source**, compiled
//!   by `nrf-802154-sys` with `clang` and `cmake`; the files carry
//!   `SPDX-License-Identifier: BSD-3-Clause`.
//! - `libnrf-802154-sl.a` (Nordic's 802.15.4 service layer, about 54 kB for
//!   the nRF52840) is a **prebuilt binary**, and so is `libmpsl.a` (MPSL,
//!   about 88 kB, shipped in `nrf-mpsl-sys`). Both are covered by
//!   `LicenseRef-Nordic-5-Clause`: a BSD-style licence that additionally
//!   requires the software to be used only with a Nordic Semiconductor
//!   integrated circuit, and forbids reverse engineering, decompiling,
//!   modifying or disassembling the binaries. `nrf-mpsl-sys` declares exactly
//!   this licence as its `license-file`. MPSL also uses a few functions covered by
//!   ARM Ltd's BSD-3-Clause (its attribution file).
//! - The nrfx register headers (BSD-3-Clause) and ARM CMSIS headers
//!   (Apache-2.0) are compile-time inputs only.
//!
//! So firmware with this backend contains closed-source Nordic binaries
//! under a Nordic-only licence: it cannot be used on non-Nordic silicon and
//! its redistribution must follow Nordic's terms. The source of MPSL is not
//! available, so this part cannot be made pure Rust.
//!
//! # Build requirements of `radio-nrf802154`
//!
//! `clang` (target `thumbv7em-none-eabihf`), `cmake` and Rust 1.93 or newer.
//! `nrf-802154-sys` 0.2.0 vendors its sources (~39 MB: Nordic `nrf_802154` +
//! nrfx + the 802.15.4 service-layer libs, ARM CMSIS), so there is no large
//! git fetch; the nrf52840 build links only `libnrf-802154-sl.a` (~53 KB).
//! On macOS, Apple's
//! `ar` silently drops ELF objects and the driver archive comes out empty (the
//! link then fails with undefined `nrf_802154_*` symbols): put `llvm-ar`
//! (`rustup component add llvm-tools`) as `ar`, a no-op as `ranlib` and a
//! symlink to `/usr/bin/clang` into one directory, and put that first in
//! `PATH` (CMake takes `ar` from the compiler's directory). The C driver is
//! built once per target directory.

#![no_std]

#[cfg(all(feature = "radio-embassy", feature = "radio-nrf802154"))]
compile_error!("features `radio-embassy` and `radio-nrf802154` are mutually exclusive");

#[cfg(target_arch = "arm")]
mod clock;
#[cfg(all(target_arch = "arm", feature = "hw-aes"))]
mod crypto;
#[cfg(target_arch = "arm")]
mod flash;
#[cfg(all(target_arch = "arm", feature = "radio-embassy"))]
mod radio_embassy;
#[cfg(all(target_arch = "arm", feature = "radio-nrf802154"))]
mod radio_nrf802154;

#[cfg(target_arch = "arm")]
pub use clock::{EmbassyAlarm, EmbassyClock};
/// AES-128 on the ECB peripheral (feature `hw-aes`).
#[cfg(all(target_arch = "arm", feature = "hw-aes"))]
pub use crypto::{NrfAes128, NrfCrypto};
#[cfg(target_arch = "arm")]
pub use flash::{Flash, NvmcAsync, take_flash};
/// MPSL's high-frequency-clock request guard (feature `radio-nrf802154`): keeps
/// the HF crystal (HFXO) running while held (see
/// [`MultiprotocolServiceLayer::request_hfclk`](nrf_mpsl::MultiprotocolServiceLayer::request_hfclk)).
/// A peripheral that needs the crystal (e.g. USBD) holds one for its lifetime.
#[cfg(all(target_arch = "arm", feature = "radio-nrf802154"))]
pub use nrf_mpsl::Hfclk;
/// The radio of the selected backend (feature `radio-embassy`).
#[cfg(all(target_arch = "arm", feature = "radio-embassy"))]
pub use radio_embassy::NrfRadio;
/// The radio of the selected backend (feature `radio-nrf802154`), with the
/// MPSL setup it needs.
#[cfg(all(target_arch = "arm", feature = "radio-nrf802154"))]
pub use radio_nrf802154::{
    Irqs, Mpsl, NrfRadio, TxErrorStats, frame_counts, init_mpsl, last_other_tx_error,
    tx_error_stats,
};

/// The nRF52840 RNG peripheral, usable as the stack's entropy source
/// (`rs_thread_platform::Entropy`).
#[cfg(target_arch = "arm")]
pub type NrfRng<'d> = embassy_nrf::rng::Rng<'d, embassy_nrf::mode::Blocking>;

#[cfg(target_arch = "arm")]
const _: () = {
    const fn assert_entropy<T: rs_thread_platform::Entropy>() {}
    assert_entropy::<NrfRng<'static>>();
};
