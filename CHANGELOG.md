# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
All crates of the workspace share one version.

The entries are generated with [git-cliff](https://git-cliff.org) from the
commit messages (`cliff.toml`).

## 0.1.4 - 2026-12-16

### Fixed

- **ci**: Add -ffreestanding for the nRF RCP firmware bindgen build

## 0.1.3 - 2026-12-15

### Added

- **nrf**: NRF52840 Dongle RCP firmware (USB CDC-ACM Spinel) + DFU zip

### Fixed

- **ci**: Give bindgen clang's freestanding headers for the nRF RCP build
- **nrf**: Drive USB power-up from real hardware state on the Dongle RCP
- **nrf**: Make the Dongle USB RCP enumerate and talk Spinel

## 0.1.2 - 2026-12-12

### Fixed

- **ci**: Build the nRF52840 rcp binary with its required feature

## 0.1.1 - 2026-12-12

### Added

- **esp**: ESP32-C6 RCP firmware (UART0 Spinel) + merged flashable image
- **br**: Run the Backbone Router role in rsthread-br-posix (BBR step 1)
- **br**: Backbone ND proxy for Domain Unicast Addresses (BBR step 2)
- **bbr**: Backbone Query / Answer handlers (BBR step 3, sans-IO)
- **bbr**: Multicast-to-backbone sans-IO pieces (BBR step 4)
- **br**: Backbone RA ingestion parser + backbone-peer sim test (BBR step 5)
- **br**: Ingest backbone RAs into Thread Network Data (BBR step 5 wiring)

### Fixed

- **br**: Provide critical-section std impl for the host binary

## 0.1.0 - 2026-12-08

First release on crates.io: a pure Rust implementation of Thread 1.4.1 for
embedded devices and simulation. Minimum supported Rust version 1.95.

### Added

- `rs-thread-core`, `rs-thread-platform`, `rs-thread-flash`: core types,
  buffers, timers and logging (`defmt` or `log`); crypto backend traits with a
  RustCrypto software backend (`soft-crypto`) and EC-JPAKE; platform traits
  for radio, clock / alarm, entropy and settings; power-fail-safe settings
  storage in NOR flash.
- `rs-thread-mac`, `rs-thread-lowpan`: IEEE 802.15.4 MAC (frame security,
  enhanced ACKs, CSL, link metrics) and 6LoWPAN compression / fragmentation.
- `rs-thread-net`, `rs-thread-coap`, `rs-thread-dtls`, `rs-thread-dns`:
  IPv6 / UDP / ICMPv6, MPL, address resolution; CoAP, TMF and CoAPS; sans-IO
  DTLS 1.2 with EC-JPAKE; SRP and DNS-SD clients.
- `rs-thread-mle`, `rs-thread-mesh`, `rs-thread-meshcop`: Mesh Link
  Establishment (attach, child / router roles, leader), routing, router IDs,
  Network Data, Backbone Router client, TREL; commissioning (Joiner,
  Commissioner, Border Agent) and operational datasets.
- `rs-thread-instance`: one Thread node wiring all layers, sans-IO, with an
  OpenThread-like public API; `rs-thread-embassy`: async API on
  `embassy-sync`.
- `rs-thread-ncp`, `rs-thread-cli`: Spinel NCP / RCP and an
  OpenThread-compatible CLI.
- `rs-thread-br`, `rsthread-br-posix`: border router (routing, SRP and DNS
  proxy) and a POSIX border router binary against an RCP, with a REST API.
- `rs-thread-matter`: Thread transport for
  [rs-matter](https://github.com/project-chip/rs-matter), with BLE
  commissioning (concurrent and non-concurrent).
- `rs-thread-nrf`, `rs-thread-esp`: platform drivers for the nRF52840
  (Nordic 802.15.4 driver or embassy radio, hardware AES) and the ESP32-C6 /
  ESP32-H2 (esp-radio, hardware AES and SHA, ECC for ECDSA verification).
- `rs-thread-sim`: simulated 802.15.4 medium and multi-node test harness.
