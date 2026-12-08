# ESP32-C6 on hardware

Results of the ESP32-C6-DevKitC-1 runs (2026-11-30) and the radio quirks found
on the way. Firmware: `examples/esp32c6-leader` (FTD) and
`examples/esp32c6-light` (Matter on-off light); platform crate
`crates/rs-thread-esp`. Build and flash notes: `CLAUDE.md`.

## Software stack

| Crate | Version |
|---|---|
| esp-hal | ~1.2 (1.2.3) |
| esp-rtos (executor, embassy-time driver) | 0.4 |
| esp-radio (802.15.4, BLE) | 1.0.0-beta.1 |
| esp-storage | 0.10 (`bytewise-read`) |
| esp-alloc / esp-backtrace / esp-println | 0.11 / 0.20 / 0.18 |
| trouble-host / bt-hci (light, BLE) | 0.8 / 0.10 |

Flash with espflash 4.x (espflash 3.x writes a bootloader that does not start
esp-hal 1.x images). probe-rs works for the leader but times out writing the
light's image.

## Interop results

All on channel 24 with the interop dataset (PAN 0x5b69), RCP: nRF52840 Dongle.

| Test | Border router | Result |
|---|---|---|
| Leader attaches as child | ot-br-posix | child on the first Parent Request, one Parent / Child ID Response each (hardware ACK), stays attached |
| Leader attaches as child | `rsthread-br-posix` (Leader) | child `0x2001` of the BR (`0x2000`) on the first attempt |
| Light: BLE commissioning | ot-br-posix | `chip-tool pairing code-thread` → PASE over BLE, attestation, NOC, Thread attach while BLE is connected, CASE over Thread via SRP/mDNS, `CommissioningComplete` |
| Light: operation | ot-br-posix | `onoff toggle` / `read on-off` over Thread |
| Light: reboot | ot-br-posix | fabric and network restored from flash, rejoins as child, toggles |

Observed, open:

- The leader's first attach sometimes gets no Parent Response; it forms its
  own partition and merges into the BR's a few seconds later (twice in about
  six runs; the light attached on its first Parent Request every time).
- A third node on the same dataset can pull a freshly started
  `rsthread-br-posix` into its partition as a REED (seen with a barely
  reachable nRF DK); the BR then cannot take children until it detaches after
  its child timeout. That matches OpenThread's behaviour.

## Radio quirks (`EspRadio`)

- **FCS.** The MAC hands `transmit` the PSDU with its two FCS bytes and
  expects `receive` to return it with them. `transmit_raw` writes the PHR
  itself and the hardware overwrites the last two bytes; received frames carry
  RSSI and LQI where the FCS was. The first backend prefixed a length byte on
  transmit and reported the length without the FCS on receive: every frame on
  air started with a stray byte (OT parents never answered) and received
  payloads lost two bytes (MLE Advertisements failed the UDP checksum).
- **ACKs in hardware.** A software ACK cannot meet the ~864 µs turnaround: the
  OTBR retransmitted every unicast up to 11 times. The radio now filters
  addresses, ACKs received frames and waits for the ACK of transmitted ones
  (`RX_ACK`, `TX_ACK`, `FILTER_*`, `ACK_TIMEOUT`). The driver reports a failed
  transmission without its cause (no ACK or busy channel).
- **No source-match table.** esp-radio has no API for it, so hardware ACKs
  carry Frame Pending = 0: a sleepy child of an ESP32 parent does not stay
  awake for queued frames.
- **No energy scan, no timed RX / TX, no CSL** in the driver's public API.

## BLE next to 802.15.4

- The ESP32-C6 has one RF front end. With the 802.15.4 driver up from boot
  the BLE controller never got an advertisement on the air. `EspRadio` brings
  the driver up on the first receive / transmit, and the instance keeps the
  receiver off while the IPv6 interface is down (as OpenThread's
  `MeshForwarder`), so an unprovisioned light leaves the radio to BLE.
- Thread runs while the BLE connection is still open (`ConnectNetwork`, then
  the answer over BLE); that works without esp-radio's `coex` feature, which
  is Wi-Fi coexistence and cannot be combined with `ieee802154`.
- esp-radio 1.0.0-beta.1 counts BLE and Wi-Fi as radio users but not its
  802.15.4 driver: dropping the last `BleConnector` gates the BT / front-end /
  coex clocks and powers the modem domain down under Thread. The light went
  deaf right after `CommissioningComplete`, when rs-matter closes the BLE
  window. The light keeps its `BleConnector` for good (to be reported
  upstream).

## Debugging

- RTT (probe-rs) works with the leader flashed by probe-rs. After flashing
  with espflash the USB-JTAG debug module often stops answering
  (`Timeout during DMI access`) until the board is power-cycled.
- The light can log defmt over the USB-Serial-JTAG port instead:
  `--no-default-features --features ble,log-serial`, read with
  `espflash monitor --log-format defmt`. The leader prints status lines with
  `esp_println` on the same port.

## Hardware crypto

`rs_thread_esp::EspCrypto` (Thread stack) and
`rs_thread_esp::matter::EspMatterCrypto` (rs-matter, `esp32c6-light`) use three
accelerators; the crate documentation of `crates/rs-thread-esp` ("Hardware
crypto") has the design.

| Peripheral | Used for | Not used for |
|---|---|---|
| AES | AES-128 blocks: CCM\* of 802.15.4 frames, AES-CMAC, rs-matter AES-CCM | DMA mode (slower than software for the 1 to 8 blocks of a frame) |
| SHA | SHA-256, HMAC-SHA256, shared by the Thread and rs-matter tasks | SHA-1 |
| ECC | ECDSA verification (`u1·G`, `u2·Q`), on-curve check of received points | everything with a secret scalar: signing, EC-JPAKE, ECDH, PASE / CASE keys (the block has no constant-time mode; open decision in PLAN Phase 18) |

- Clock: all ESP firmwares run at 160 MHz (`CpuClock::max()`). esp-hal's default
  is 80 MHz; the 2026-12-02 baseline in `docs/memory-budget.md` is at 80 MHz.
- Peripherals are handed over once, before the stack starts (in
  `esp32c6_leader::init` and in the light's `main`):
  `EspCrypto::init(Aes::new(p.AES), Sha::new(p.SHA), Ecc::new(p.ECC, Default::default()))`.
- The ECC block returns 2·P for the scalar 1; the wrapper answers k = 1 in
  software. A valid ECDSA signature with s = r exposed it.
- Features: `hw-crypto` (default) in `esp32c6-leader` and `esp32c6-light`;
  `--no-default-features` (plus `ble,log-rtt` for the light) builds the
  `SoftCrypto` variant.

Results (2026-12-08, 160 MHz; full tables in `docs/memory-budget.md`):

| Case | Software | Hardware |
|---|---:|---:|
| CCM\*, 127-byte frame | 594 µs | 321 µs |
| SHA-256, 1 KiB | 486 µs | 181 µs |
| ECDSA verify | 88 ms | 21 ms |
| ECDSA sign, EC-JPAKE | unchanged (software) | |

BLE commissioning (10 runs, alternating variants): PASE 1.29 s in both (secret
scalars, software); Sigma3 to done 0.69 s with hardware against 1.09 s; total
9.1 s against 10.7 s when no Sigma1 is lost. Leader (`EspCrypto`) against the
nRF52840 `node` (`NrfCrypto`): 95 / 95 pings in 8 min, no security errors.

### Running `cryptobench`

The `cryptobench` bin runs the conformance suite and the benchmark on the
software backend and on the hardware backend, then checks the shared SHA, the
ECC block (hardware against software, counters; `faults` must be 0) and
`EspMatterCrypto`. It prints with defmt and ends with
`cryptobench done: soft <ok>, esp-hw <ok>`.

ESP32-C6 (RTT through probe-rs):

```sh
cd examples/esp32c6-leader
cargo run --release --bin cryptobench --features cryptobench
```

If the USB-JTAG module does not answer (it often stops after espflash), log
over the serial port instead:

```sh
cargo build --release --bin cryptobench --features cryptobench,log-serial
espflash flash --chip esp32c6 --port /dev/cu.usbmodem<ESP> --non-interactive \
  --monitor --log-format defmt <target-dir>/riscv32imac-unknown-none-elf/release/cryptobench
```

nRF52840 DK (RTT, DWT cycle counter at 64 MHz). Software P-256 takes about
300 ms per multiplication, so the run takes a minute or two. It needs the
toolchain of `CLAUDE.md` (MPSL is linked), including the macOS `llvm-ar` shim:

```sh
cd examples/nrf52840-leader
PATH="$SHIM:$PATH" cargo run --release --bin cryptobench --features cryptobench
```

Its results (`NrfCrypto`, AES on the ECB through MPSL) are in
`docs/memory-budget.md`; the backend notes are in the `rs-thread-nrf` crate
documentation ("ECB sharing and `hw-aes`"). Without the default feature
`hw-crypto` only the software backend runs.

## Flash / RAM

See `docs/memory-budget.md`, section "ESP32-C6 firmware".
