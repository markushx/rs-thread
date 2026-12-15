# rs-thread

A pure Rust implementation of the [Thread](https://www.threadgroup.org/) 1.4.1
protocol for embedded devices (nRF52, nRF54, ESP32-C6/H2) and simulation.
Designed to serve as the Thread transport for
[rs-matter](https://github.com/project-chip/rs-matter).

- `no_std`, no heap allocation by default
- I/O-free protocol core plus an executor-agnostic async API (`embassy-sync`)
- Tested against [OpenThread](https://github.com/openthread/openthread), the
  reference implementation, using OpenThread's test vectors and certification scripts

**Status:** early development. See [PLAN.md](PLAN.md) for the roadmap.

## Layout

| Path | Purpose |
|------|---------|
| `crates/rs-thread-core` | Core types, buffers, timers, crypto/settings traits, logging |
| `crates/rs-thread-platform` | Platform traits: radio, clock/alarm, entropy, settings |
| `crates/rs-thread-mac` | IEEE 802.15.4 MAC |
| `crates/rs-thread-lowpan` | 6LoWPAN adaptation |
| `crates/rs-thread-net` | IPv6/UDP/ICMPv6, MPL, address resolution, SRP/DNS-SD |
| `crates/rs-thread-coap` | CoAP, TMF, CoAPS |
| `crates/rs-thread-dtls` | Sans-IO DTLS 1.2 with EC-JPAKE (`TLS_ECJPAKE_WITH_AES_128_CCM_8`) for commissioning / CoAPS |
| `crates/rs-thread-mle` | Mesh Link Establishment |
| `crates/rs-thread-mesh` | Routing, router IDs, Network Data |
| `crates/rs-thread-meshcop` | Commissioning, datasets |
| `crates/rs-thread-instance` | `Instance`: one Thread node wiring all layers (sans-IO), public API ([ADR 0003](docs/decisions/0003-instance.md)) |
| `crates/rs-thread-embassy` | Async API |
| `crates/rs-thread-matter` | rs-matter integration |
| `crates/rs-thread-cli` | OpenThread-compatible CLI |
| `crates/rs-thread-ncp` | Spinel NCP/RCP |
| `crates/rs-thread-sim` | Simulated 802.15.4 medium and multi-node `Network` harness (std, for tests) |
| `tools/openthread-sys` | FFI bindings to OpenThread (`thread-reference-20250612`), used as test oracle; not built by default |
| `docs/` | Spec map, research notes |

## Building

```sh
cargo test                  # host tests
cargo check-nrf52           # thumbv7em-none-eabihf
cargo check-nrf54           # thumbv8m.main-none-eabihf
cargo check-esp32c6         # riscv32imac-unknown-none-elf
```

## Quick start

An `Instance` is a Thread node without a radio, clock or executor: the host
feeds it frames and time and executes the radio actions it asks for. The
simulator in `rs-thread-sim` does exactly that for N nodes
(`crates/rs-thread-sim/tests/` has more):

```rust
use rs_thread_core::time::Duration;
use rs_thread_instance::Role;
use rs_thread_sim::Network;

let mut net = Network::routers(2, /* seed */ 1);
net.medium.connect(0, 1, -60);
let dataset = net.node(0).create_dataset(15)?;
for i in 0..2 {
    net.with(i, |n, now| {
        n.set_active_dataset(&dataset, now)?;
        n.ip6_set_enabled(true);
        n.thread_start(now)
    })?;
}
net.run_until(Duration::from_secs(300), |n| n.node(1).role() == Role::Router);
```

On a device the same calls drive a real radio: loop over
`instance.handle_radio_rx(..)`, `instance.poll(now)`,
`instance.poll_radio_action(now)` / `handle_radio_tx_done(..)` and sleep until
`instance.next_deadline()`.

Logging: enable either the `defmt` or the `log` feature (not both).

Crypto: `rs-thread-core` ships a RustCrypto software backend behind the
default feature `soft-crypto`; disable default features to use only a
hardware backend (`rs_thread_core::crypto::CryptoBackend`).

The OpenThread submodule is only needed for `tools/openthread-sys`:
`git submodule update --init`.

## Examples: firmware and border router

`examples/` holds runnable device firmware and a host border-router daemon:

| Path | What it is |
|------|------------|
| `examples/nrf52840-leader` | nRF52840 firmware: a `node`/`cli` Thread node and an `rcp` radio co-processor (DK VCOM UART or Dongle USB) |
| `examples/nrf52840-light`  | nRF52840 Matter light (Thread + BLE commissioning) |
| `examples/esp32c6-leader`  | ESP32-C6 firmware: a `cli` Thread node and an `rcp` radio co-processor (UART0 Spinel) |
| `examples/esp32c6-light`   | ESP32-C6 Matter light |
| `examples/rsthread-br-posix` | Host Thread Border Router daemon — a drop-in `otbr-agent` replacement that drives an RCP over Spinel |

Toolchains and board-specific prerequisites (cross targets, the macOS
`llvm-ar` shim for the nRF 802.15.4 C driver, `probe-rs`, `espflash`) are
documented in [CLAUDE.md](CLAUDE.md).

### Build the RCP firmware

An RCP ("radio co-processor") turns a board into a bare IEEE 802.15.4 radio
that a host border router drives over a serial [Spinel](https://github.com/openthread/openthread/blob/main/src/lib/spinel/README.md)
link:

```sh
# nRF52840 DK — UART Spinel on the J-Link VCOM port (460800 8N1); flash with probe-rs
cd examples/nrf52840-leader
cargo run --release --bin rcp --features rcp            # build + flash + stream RTT logs

# nRF52840 Dongle (PCA10059) — USB CDC-ACM Spinel, flashed via the USB Open Bootloader.
# Build, objcopy to .hex, wrap in a DFU .zip and flash with nrfutil (see CLAUDE.md).
cargo build --release --bin rcp --features rcp,dongle   # experimental: USB enumeration is WIP

# ESP32-C6 — UART0 Spinel (TX GPIO16, RX GPIO17, 460800 8N1); flash with espflash 4.x
cd examples/esp32c6-leader
cargo build --release --bin rcp --features rcp
espflash flash --chip esp32c6 \
  <target-dir>/riscv32imac-unknown-none-elf/release/rcp
```

### Build the border router daemon

`rsthread-br-posix` is pure Rust (no C/OpenThread dependencies) and builds for
Linux and macOS:

```sh
cargo build --release -p rsthread-br-posix --bin rsthread-br-posix
```

### Run a border router against an RCP

```text
RCP firmware (MCU)  ⇄ serial ⇄  border router (host)  ⇄  IPv6 network
```

Pick the Spinel URL for your board. The host device node varies —
`/dev/ttyACM*` or `/dev/ttyUSB*` on Linux, `/dev/cu.usbmodem*` /
`/dev/cu.usbserial*` on macOS:

| Board / RCP | Spinel URL |
|-------------|------------|
| nRF52840 DK (VCOM UART)   | `spinel+hdlc+uart:///dev/ttyACM0?uart-baudrate=460800` |
| nRF52840 Dongle (USB CDC) | `spinel+hdlc+uart:///dev/ttyACM0` (baud irrelevant over USB; macOS: `/dev/cu.usbmodemrsthread_rcp1`) |
| ESP32-C6 (UART0 bridge)   | `spinel+hdlc+uart:///dev/ttyUSB0?uart-baudrate=460800` |

The same RCP firmware works under either host below.

**Option A — `rsthread-br-posix` (this repo, pure Rust).** It mirrors the
`otbr-agent` command line and needs `CAP_NET_ADMIN`/root to open its TUN
interface (on macOS the TUN device is `utunN`, so pass `-I utun9`):

```sh
# join an existing network (auto-attach is the default)
sudo rsthread-br-posix -I wpan0 -B eth0 \
  'spinel+hdlc+uart:///dev/ttyUSB0?uart-baudrate=460800'

# or form a new network immediately as leader on channel 15
sudo rsthread-br-posix --become-leader --channel 15 \
  'spinel+hdlc+uart:///dev/ttyUSB0?uart-baudrate=460800'

# or inject an existing dataset (hex TLVs, e.g. ot-cli's `dataset convert`)
sudo rsthread-br-posix --dataset <HEX> \
  'spinel+hdlc+uart:///dev/ttyUSB0?uart-baudrate=460800'
```

On macOS driving the nRF52840 Dongle RCP, the serial port is named after the
firmware's USB serial (`rsthread-rcp`) and the TUN device is a `utunN`:

```sh
sudo rsthread-br-posix -v -I utun9 --become-leader --channel 15 \
  'spinel+hdlc+uart:///dev/cu.usbmodemrsthread_rcp1'
```

`-v` streams logs; the REST API comes up on `:8081` and the DNS server on
`[::1]:5300` (see `rsthread-br-posix --help` for all flags).

**Option B — OpenThread `otbr-agent` (ot-br-posix).** Build/install
[ot-br-posix](https://github.com/openthread/ot-br-posix), then point it at the
same RCP and drive it with `ot-ctl`:

```sh
otbr-agent -I wpan0 -B eth0 \
  'spinel+hdlc+uart:///dev/ttyUSB0?uart-baudrate=460800'

# in another shell:
ot-ctl dataset init new
ot-ctl dataset commit active
ot-ctl ifconfig up
ot-ctl thread start
```

### Prebuilt binaries

Every tagged release publishes signed artifacts to
[GitHub Releases](https://github.com/markushx/rs-thread/releases):

- **`rsthread-br-posix`** — the POSIX border-router binary, for Linux
  (x86_64 / arm64, glibc and musl) and macOS (arm64 / x86_64).
- **nRF52840 DK RCP firmware** — `nrf52840-rcp.hex` / `nrf52840-rcp.elf`.
- **nRF52840 Dongle RCP firmware** — `nrf52840-dongle-rcp.hex` /
  `nrf52840-dongle-rcp.elf`, plus a Nordic DFU `nrf52840-dongle-rcp.zip` to
  flash over the USB Open Bootloader with `nrfutil device program` / nRF
  Connect Programmer.
- **ESP32-C6 RCP firmware** — a merged flashable image.

Each artifact ships a cosign keyless-Sigstore `*.sigstore.json` bundle and a
`*.sha256`; verify a download with `cosign verify-blob`.

## License

Apache-2.0, see [LICENSE](LICENSE). The vendored OpenThread sources are BSD-3-Clause.
