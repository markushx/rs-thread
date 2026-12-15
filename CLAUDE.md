# rs-thread

## Objective

Create a pure Rust implementation of the Thread 1.4.1 protocol for embedded devices.

The existing code in this directory is old possibly outdated code.

Target embedded devices (esp32, nrf52, nrf54, ...) and simulation/emulation

Re-use existing test framework from OpenThread within Rust tool landscape (cargo test).
Re-use existing OpenThread Rust bindings.

## Documents

Thread 1.4.1 specification: spec/Threadv1.4.1SpecificationFinal_5345_1.pdf

## Before creating a PR

Run all three CI checks locally and fix any failures before pushing:

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --exclude openthread-sys
```

## Building the nRF52840 firmware (Nordic C 802.15.4 driver)

The `radio-nrf802154` backend of `rs-thread-nrf` (the default of the
`examples/nrf52840-*` firmwares) links Nordic's 802.15.4 driver, which
`nrf-802154-sys` compiles from C with `clang` and `cmake`. Requirements:

- the `thumbv7em-none-eabihf` target, `clang`, `cmake`, Rust 1.93+, and
  `probe-rs` to flash (the examples' `cargo run` runner);
- on **Linux** (e.g. CI), `libclang-dev` for bindgen, and
  `BINDGEN_EXTRA_CLANG_ARGS=-I$(clang -print-resource-dir)/include` so
  bindgen's clang finds its freestanding `stdint.h` when it parses the
  Nordic/CMSIS headers for the bare-metal target — without it the build fails
  with `unknown type name 'uint32_t'` in `cmsis_gcc.h` (macOS gets these
  headers from the SDK);
- `flip-link` (`cargo install flip-link`) for `nrf52840-light`: its
  `.cargo/config.toml` uses it as the linker so a stack overflow faults
  cleanly instead of corrupting memory. It is a safety net, not a fix: the
  light commissions over BLE without it too (stack peak 26 kB of 71 kB room;
  the crash that led to it did not reproduce, see
  `docs/flash-ram-analysis.md`). Under flip-link the firmware's painted stack
  high-water reads 0; build without it to measure the stack;
- on **macOS**, an `llvm-ar` shim. Apple's `/usr/bin/ar` silently drops the
  ELF objects the cross-compiled driver produces, so the archive links empty
  and the final link fails with undefined `nrf_802154_*` symbols. CMake takes
  `ar`/`ranlib` from the C compiler's directory, so put all three in one dir
  and prepend it to `PATH`:

```sh
rustup component add llvm-tools              # provides llvm-ar
LLVMAR="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/host: //p')/bin/llvm-ar"
SHIM="$(mktemp -d)"
ln -s "$LLVMAR" "$SHIM/ar"                    # llvm-ar keeps ELF objects
ln -s /usr/bin/clang "$SHIM/clang"           # CMake finds ar next to clang
printf '#!/bin/sh\nexit 0\n' > "$SHIM/ranlib"; chmod +x "$SHIM/ranlib"

cd examples/nrf52840-leader
PATH="$SHIM:$PATH" cargo run --release       # build, flash, stream defmt/RTT
```

The C driver is built once per target directory. `nrf-802154-sys` 0.2.0
vendors its sources (~39 MB: Nordic `nrf_802154` + nrfx + the 802.15.4
service-layer libs, ARM CMSIS), so there is no large git fetch — the nrf52840
build links only `libnrf-802154-sl.a` (~53 KB) plus the nrf52840 MDK/CMSIS
headers. See `crates/rs-thread-nrf/src/lib.rs` for the full backend notes.

## Building the ESP32-C6 firmware

`examples/esp32c6-leader` and `examples/esp32c6-light` use esp-hal ~1.2,
esp-rtos 0.4 and esp-radio 1.0.0-beta.1 (802.15.4 and BLE); target
`riscv32imac-unknown-none-elf`.

- Flash with **espflash 4.x** (`cargo install espflash --locked`): espflash 3.x
  writes a bootloader that does not start esp-hal 1.x images (no output at
  all). probe-rs works for the leader but times out writing the light's image.
- After espflash the USB-JTAG debug module may stop answering
  (`Timeout during DMI access`) until the board is power-cycled, so RTT is
  unavailable. The light can log defmt over the USB serial port instead:

```sh
cd examples/esp32c6-light
cargo build --release --no-default-features --features ble,ble-non-concurrent,hw-crypto,log-serial
espflash flash --chip esp32c6 --port /dev/cu.usbmodem<ESP> --non-interactive \
  --monitor --log-format defmt <target-dir>/riscv32imac-unknown-none-elf/release/esp32c6-light
```

- `espflash erase-flash` before re-commissioning (the light keeps its fabric
  and Thread settings in flash); commission with chip-tool over BLE
  (`pairing code-thread <node> hex:<dataset> 34970112332`).

## Links

OpenThread: <https://github.com/openthread/openthread>
Thread Rust bindings: <https://github.com/esp-rs/openthread>
rs-matter: <https://github.com/project-chip/rs-matter>
