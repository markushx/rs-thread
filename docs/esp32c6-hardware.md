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

## Flash / RAM

See `docs/memory-budget.md`, section "ESP32-C6 firmware".
