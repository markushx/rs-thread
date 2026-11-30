# Flash and RAM analysis of the nRF52840 firmware

Where the flash and static RAM of `examples/nrf52840-light` (Matter on-off
light, BLE commissioning, FTD) and `examples/nrf52840-leader` go, whether
generic code is monomorphized more often than it should be, and what was
changed. Measured 2026-11-30 (rustc 1.95, `opt-level = "s"`, fat LTO,
`codegen-units = 1`, `panic = "abort"`, rs-matter 0.5.1, nrf-802154 0.2.0).

## Summary

| Firmware | Flash before | Flash after | Static RAM before | Static RAM after |
|---|---|---|---|---|
| light (`FLASH` region 1000 KiB) | 961452 (96%) | 905568 (88%) | 206400 | 190192 |
| leader (`main` binary) | 375988 | 328556 | 78952 | 70704 |

"After" is the `joiner` feature of `rs-thread-instance` and the
`dns-client` feature of `rs-thread-matter`, both off in the firmware (see
[Changes](#changes)). Flash is vector table + `.text` + `.rodata` + `.data`;
static RAM is `.data` + `.bss` (the `.uninit` 1024 bytes of the defmt RTT
buffer are not counted).

- Monomorphization is not where the flash goes. The big generic types are
  instantiated once per firmware; the duplicates that exist are a few kB.
- The light's flash is real code: rs-thread about 300 kB, rs-matter about
  260 kB, the Nordic C libraries about 118 kB, async state machines (futures
  inlined into the task bodies) about 90 kB.
- Two statics are 93% of the light's RAM: the `MatterStack` (84 kB, of which
  36 kB rs-matter bump) and the rs-thread `Resources` (79 kB, the
  `Instance`).
- `opt-level = "z"` saves another 87 kB of flash in the light; it is not
  applied yet (needs a hardware check of the stack and the PASE / CASE
  timing, see [Measured levers](#measured-levers-not-applied)).

## Method

The scripts are in `tools/size-analysis/`.

- `bloat.py`: `llvm-nm --print-size --size-sort --demangle` of the release
  ELF (rustup component `llvm-tools`), names decoded from legacy Rust
  mangling, summed per crate for `.text`, `.rodata` and RAM. Legacy
  mangling leaves the generic arguments out of the name, so one path with
  several hashes is several instances (or distinct closures with the same
  path).
- `irlines.py`: the binary crate compiled with LTO off and
  `--emit=llvm-ir`; generic code is instantiated in the crate that uses it,
  so its IR holds every instance before LTO merges or inlines them. Counts
  IR lines and copies per function path.
- `dwarf.py`: member sizes of `Resources`, `Instance`, `MatterStack` from the
  DWARF of the release ELF (`dwarfdump --debug-info`, Apple's reads ELF), so
  the sizes are the 32-bit ones, not the host `size_of` of
  `docs/memory-budget.md`.
- Size experiments: release builds in a scratch target dir with
  `CARGO_PROFILE_RELEASE_DEBUG=0` (debug info does not change the loaded
  sections) and one change at a time; the baseline matched the shipped ELF
  to the byte.

## Monomorphization

Pre-LTO IR of the light, the heaviest generic items:

| Item | Copies |
|---|---|
| `Instance<S, C, R>` methods (`deliver`, `service_netdata`, `service_mac`, ...) | 1 |
| `RsThread<M, K, S, C, R>::run` | 1 |
| `rs_thread_coap::tmf::Agent<..>::handle_dispatch` | 1 |
| `Mle<_>` handlers | 1 |
| `rs_matter_im::InteractionModel::handle` | 1 |
| `ChainedHandler::read` (rs-matter data model) | 2 |
| `embassy_futures::select::Select::poll` | 3 (different futures, not duplicates) |

The repeats that are duplicate logic:

| Item | Copies | Bytes (final) | Note |
|---|---|---|---|
| `rs_thread_instance::put` | 24 | 5198 | the in-place constructor per component (intentional, keeps the construction stack small) |
| `rs_matter_tlv::TLVWrite::raw_value` | 11 | 5804 | rs-matter |
| `ThreadDiagHandler::counter` closure | 34 | 1232 | rs-matter, one per Thread diagnostics counter |
| `BufPool<N, SIZE>::{alloc, read, free}` | 3 | ~1000 | one per pool size |
| `coap::Endpoint<..>::{cache_response, send_empty}` | 2 to 4 | ~1400 | one per endpoint capacity set |

The leader has 22 repeated paths with about 10 kB over one copy each, most of
it `put` and iterator closures. The symbol view of the light shows 94
repeated paths, but most are closures and futures that share a path
(`defmt::export::fmt` per formatted type, vtable shims, `Select::poll`).

Not done, small: the const-generic cores of `BufPool` and `Endpoint` could
work on slices so one copy serves every capacity; a single shared pool (see
PLAN.md, Maintenance) removes most of the `BufPool` copies anyway.

## Flash of the light (before the changes)

| Part | Bytes |
|---|---|
| Nordic C libraries: SoftDevice Controller (BLE) ~48 kB, 802.15.4 driver and service layer ~32 kB, MPSL, rest | ~118 kB |
| `rs_thread_instance` | 85212 |
| `rs_matter_dm` (clusters: Thread diagnostics 15624, NOC 12094, Network Commissioning 11288, Time Sync 4394, ...) | 61414 |
| `rs_matter_im` | 51280 |
| `rs_thread_mle` | 50278 |
| main task, `Select` / `Select3`, `RsThread::run` (async state machines with inlined callees) | ~90 kB |
| `trouble_host` | 29920 |
| `rs_matter_transport`, `_sc`, `_tlv`, `_dm_core`, `_stack` | ~100 kB |
| `rs_thread_mesh`, `_meshcop`, `_dns`, `_mac`, `_coap`, `_dtls`, `_net`, `_lowpan`, `_core` | ~120 kB |
| crypto (`p256`, `sha2`, `aes`, `crypto_bigint`, `primeorder`, `ecdsa`) | ~30 kB |

There is one version of each crypto crate (`p256 0.14`, `sha2 0.11`,
`aes 0.9`): rs-thread's soft crypto and rs-matter's RustCrypto backend share
the code. `core::fmt` is small (no float formatting); the panic path is a
few hundred bytes.

## Static RAM of the light (before the changes)

32-bit sizes from the DWARF.

| Object | Bytes |
|---|---|
| `STACK`: `MatterStack<36864, ..>` | 84344 |
| - bump (rs-matter futures; 34012 used with BLE) | 36868 |
| - `Matter`: fabrics 10168, sessions 7456, packet rx / tx 3040, KV buffer 4100 | 26408 |
| - `MatterBuffers<9, 2>` (9 x 1583) | 14320 |
| - IM state (15 subscriptions x 256) | 6128 |
| `RES`: rs-thread `Resources` | 78608 |
| - `Instance` | 76040 |
| -- `core` (IPv6 with MPL 5376, MAC 4888, MAC tx queue 4372, MLE outbox 1372, events 1036, ...) | 21528 |
| -- `dnssrp` (SRP client 6080, DNS result queue 4548, DNS client 3224, datagram queue 1636) | 15688 |
| -- `cm` (Joiner 6760 of which its DTLS session 4288, Joiner actions 1036, Joiner Router 1000) | 8912 |
| -- `mle` (router table 3584, child table 3128) | 8416 |
| -- `fwd` (reassembly 2640, indirect queue 2236, held datagrams 1550) | 7784 |
| -- TMF agent, UDP sockets, outbox (each with its own `BufPool<16, 128>`, 2066) | 9656 |
| `__embassy_main::POOL` (main task future) | 9680 |
| KV image 4180, heap 4096, trouble-host packet pool 4036, SDC memory 3096, 802.15.4 driver state 3016, ... | ~30 kB |

The heap (4096 bytes, `embedded-alloc` for the RustCrypto backend of
rs-matter) was 0 bytes used while idle; its peak during commissioning is not
measured.

## Changes

1. **`joiner` feature** (`rs-thread-meshcop`, `rs-thread-instance`,
   `rs-thread-embassy`; on by default, off in the firmware). The Thread
   Joiner (PSKd commissioning: DTLS client, EC-JPAKE, JOIN_FIN, Joiner
   Entrust), its action queue and the Discovery Response buffer for it. A
   device that gets its dataset another way (Matter commissioning over BLE,
   a preset dataset) never runs it. The Joiner Router of an FTD stays: it
   has its own Joiner UDP port and KEK handling. `rs-thread-cli` group
   `joiner` and the `rs-thread-sim` harness turn it on.
2. **`dns-client` feature of `rs-thread-matter`** (on by default, off in the
   light). The DNS-SD client answers rs-matter's operational / commissionable
   resolve and browse requests; a device that only answers sessions (rs-matter
   `case-responder-only`, no controller role) makes none. Without it,
   `SrpMdns` only registers with SRP; unanswered requests time out in
   rs-matter.
3. `nrf52840-leader` feature `ping` (default) for the `node` binary, which
   pings its peer; the binary did not build because no feature enabled
   `rs-thread-instance/ping`. The light now takes the leader crate without
   its default features, so it does not get `ping`.
4. Fixed on the way: the `#[cfg(feature = "joiner")]` of `rs-thread-cli`'s
   `joiner` module sat on `factorydiag`; the non-CSL `handle_poll` of the
   instance lacked `cfg(feature = "ftd")`; the size test and a CSL test used
   fields / helpers of disabled features.

Result: light flash -55.9 kB and RAM -16.2 kB, leader flash -47.4 kB and RAM
-8.2 kB (table above). More than estimated: with the Joiner gone nothing in
the firmware uses the DTLS client, EC-JPAKE or the DTLS / CoAP glue of
MeshCoP, so LTO drops them too.

## Measured levers (not applied)

Light firmware, each against the baseline:

| Change | Flash saved | Notes |
|---|---|---|
| `opt-level = "z"` | 86604 | Crypto slower (PASE / CASE timing, MRP); stack depth changes. Keeping the crypto crates at `opt-level = 3` through `profile.release.package` saves nothing and changes nothing measurable in size: fat LTO optimizes the merged module at the profile level. Needs a hardware check: commissioning time, stack high-water. |
| `DEFMT_LOG = "warn"` | 7396 | Release builds lose the info logs. |
| `--cfg sha2_backend_soft="compact"` | 6676 | Same SHA-256, a loop instead of the unrolled rounds (7120 -> ~440 bytes). |

Proposed in PLAN.md (Maintenance) with the rest of the open items.

## flip-link

`examples/nrf52840-light` links with `flip-link` since the BLE
commissioning crash (stack overflow into trouble-host's packet pool). The
changes give the stack 16 kB more RAM: with cortex-m-rt's default layout the
stack grows down from the top of RAM towards `.bss`, and `.data` + `.bss`
shrank from 206400 to 190192 bytes, so the free RAM between them (256 KiB less
`.data`, `.bss` and `.uninit`) grew from 54720 to 70928 bytes. That is margin, not a guarantee: without flip-link an
overflow still corrupts statics silently instead of faulting, so flip-link
stays. Hardware results are below.

### Hardware test

nRF52840 DK, 2026-11-30, firmware of this change (`joiner` and
`dns-client` off), OTBR (`ot-br-posix`, OpenThread RCP) on channel 24 with
the interop dataset.

- `nrf52840-leader` (`radio-nrf802154`): Leader after 0.42 s, MAC data
  frames sent, no CCA / abort errors, stack high-water 18088 bytes.
- `node` (`--features leader`, one DK): Leader, pings `ff03::2` every 5 s,
  the replies arrive (`ping` feature of the leader crate).
- `nrf52840-light` with flip-link, flash erased (`nrfjprog --recover`):
  boots unprovisioned, PASE window open, BLE advertising.
  `chip-tool pairing code-thread 1 hex:<interop dataset> 34970112332`:
  BLE PASE, attestation, AddNOC, ThreadNetworkEnable (ConnectNetwork
  `networkingStatus = 0`), SRP registration (chip-tool resolves
  `_matter._tcp` through the OTBR's advertising proxy), CASE over Thread
  (the first Sigma1 went unanswered for 13 s, the retry succeeded),
  "Device commissioning completed with success". `onoff toggle` SUCCESS,
  `onoff read` `true`. No fault, no "no memory for packets"; radio counters
  climbing, no aborts.
- With flip-link the stack has `_stack_start` = 0x20011510: 70928 bytes
  below `.data` (was 54720).

### Without flip-link

Built with `CARGO_TARGET_THUMBV7EM_NONE_EABIHF_LINKER=rust-lld` (default
cortex-m-rt layout: stack from the top of RAM down towards `.uninit`), flash
erased, commissioned with a node ID the OTBR had not seen, one toggle. The
firmware's painted stack high-water works in this layout (it reads 0 under
flip-link), sampled every 2 s over the whole flow:

| Build | Room for the stack | Stack peak, BLE commissioning + CASE + toggle | Margin | Result |
|---|---|---|---|---|
| before (`worktree-matter-pin-and-compat`, 3fff155) | 54720 | 32964 | 21756 | commissioned, toggled, no fault |
| after (this change) | 70928 | 26312 | 44616 | commissioned, toggled, no fault |

The peak dropped by 6.7 kB with the change: `DnsClient::finish` (a 7.7 kB
frame) is gone with the `dns-client` feature. The heap read 0 bytes used at
every sample (the samples can miss a short peak).

So the light does not need flip-link for this flow, before or after the
change: the BLE commissioning crash that led to flip-link did not reproduce
on the old build either, and its stack peak (33 kB) is well below the room
it had (55 kB). The cause of that crash is therefore not established as a
plain stack overflow. flip-link stays: it costs nothing at run time, and
with it any future overflow faults at once instead of corrupting
trouble-host's packet pool (the "no memory for packets" symptom).

### SRP: a conflicting service blocks the whole registration

Seen while recommissioning after a flash erase with the node ID of the
previous run: the OTBR still held `<fabric>-0000000000000001._matter._tcp`
for the previous device's key, the SRP update was refused with a name
conflict, and `SrpMdns::handle_failure` took it for a host name conflict and
renamed the host, over and over (variant -84 and counting); as all services
go in one update, nothing was registered and CASE could not resolve the
node. A fresh node ID worked. In the field the same happens after a factory
reset when a controller reuses the node ID within the SRP key lease (days).
Open item in PLAN.md (Maintenance).
