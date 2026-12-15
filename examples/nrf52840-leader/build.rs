//! Emits the linker `memory.x` into `OUT_DIR` (picked up by cortex-m-rt's
//! `link.x` via the added search path) so one build script owns the flash
//! layout instead of committing rival `memory.x` files.
//!
//! Default (nRF52840 DK, flashed bare-metal by probe-rs/J-Link): the whole
//! 1 MiB of flash, with the top 24 KiB reserved for persistent settings
//! (see the `nrf52840_leader::flash` module). The last six 4 KiB pages are
//! not part of the program image: probe-rs erases only the image's pages on
//! reflash, so the settings survive.
//!   0x000FA000  Thread settings, two banks of one page
//!   0x000FC000  key-value store of the Matter light, two banks of two pages
//!
//! Feature `dongle` (nRF52840 Dongle / PCA10059, flashed through Nordic's USB
//! Open Bootloader): the application sits behind the MBR at 0x1000 and ends
//! before the Open Bootloader at 0xE0000, so FLASH is 0x1000..0xE0000. The
//! RCP firmware (the only `dongle` build) is stateless and does not use the
//! `flash` settings region.

use std::env;
use std::fs;
use std::path::PathBuf;

const DK_MEMORY_X: &str = "\
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 1000K
  RAM   : ORIGIN = 0x20000000, LENGTH = 256K
}

__nvm_start = ORIGIN(FLASH) + LENGTH(FLASH);
";

// nRF52840 Dongle Open Bootloader layout: MBR 0x0..0x1000, application
// 0x1000..0xE0000, Open Bootloader 0xE0000, MBR params 0xFE000, bootloader
// settings 0xFF000. `__nvm_start` lands at the bootloader (0xE0000); the RCP
// never touches the `flash` region, so it is unused here.
const DONGLE_MEMORY_X: &str = "\
MEMORY
{
  FLASH : ORIGIN = 0x00001000, LENGTH = 0xDF000
  RAM   : ORIGIN = 0x20000000, LENGTH = 256K
}

__nvm_start = ORIGIN(FLASH) + LENGTH(FLASH);
";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // Feature `jlink` forces the bare-metal (0x0) layout even for a `dongle`
    // build, so the image can be flashed and booted directly over SWD by
    // probe-rs for debugging — bypassing the Open Bootloader, which only starts
    // an app its settings page validates (a J-Link flash does not update it).
    let dongle = env::var_os("CARGO_FEATURE_DONGLE").is_some();
    let jlink = env::var_os("CARGO_FEATURE_JLINK").is_some();
    let memory_x = if dongle && !jlink {
        DONGLE_MEMORY_X
    } else {
        DK_MEMORY_X
    };
    fs::write(out.join("memory.x"), memory_x).unwrap();
    // Let cortex-m-rt's `link.x` find the generated `memory.x`.
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_DONGLE");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_JLINK");
    println!("cargo:rerun-if-changed=build.rs");
}
