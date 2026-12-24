# ADR 0004: Backbone Router backbone-link side (DUA / multicast bridging)

- Status: **paused (2026-12-17)** — Thread 1.2 DUA / ND-proxying removed
  upstream; not developed further toward 1.4.1 (see the Update below). Was
  "proposed (2026-12-12)".
- Date: 2026-12-12 (updated 2026-12-17)
- Scope: Phase 9 (Thread 1.2 Backbone Router), Phase 16 (`rs-thread-br` / `rsthread-br-posix`)

## Update (2026-12-17): upstream removed DUA; work paused

Upstream OpenThread and ot-br-posix have **removed the Domain Unicast Address
(DUA) feature entirely** — the whole mechanism this ADR's DUA half was built
around:

- **ot-br-posix** PR [#3360](https://github.com/openthread/ot-br-posix/pull/3360)
  "[dua] remove DUA routing feature" (merged 2026-05-23) deleted `nd_proxy.*`,
  `dua_routing_manager.*` and `constants.hpp`, dropped the `OTBR_DUA_ROUTING`
  option and set `OT_BACKBONE_ROUTER_DUA_NDPROXYING=OFF`. `src/backbone_router/`
  now holds only `backbone_agent.{cpp,hpp}`, which just tracks Primary/Secondary
  state and logs.
- **OpenThread core** PRs #13136 (2026-05-23, "[bbr] remove Backbone Router DUA
  ND Proxying feature"), #13165 (2026-06-01, remove `OPENTHREAD_CONFIG_DUA_ENABLE`)
  and #13191 (2026-06-03, "completely remove DUA features and configurations"),
  plus the test-removal PRs. `dua_manager.cpp` no longer exists anywhere in
  OpenThread, and `src/core/backbone_router/` has no ND-proxy table.

What survives of the Backbone Router upstream: Primary/Secondary election, MLR
(`/n/mr`) + the multicast-listeners table, and BMLR (`/b/bmr`) to peer BBRs.
Note the `/b/bq` / `/b/ba` (Backbone Query / Answer) CoAP messages were **never**
in OpenThread even before this removal — they are a Thread-spec (`PRO_BB.qry` /
`PRO_BB.ans`) construct that rs-thread implemented; OT did backbone DUA duplicate
detection via IPv6 ND, which it has now also dropped. There is likewise **no**
`/a/aq` → backbone extension in OpenThread (its Address Query handler returns
silently on a miss).

**Decision (2026-12-17):** do **not** develop the backbone-link / DUA feature
further toward Thread 1.4.1. Wait for a Thread specification update that
clarifies the future of DUA / backbone bridging before investing more. The
already-landed, self-contained increments stay in the tree as a spec-faithful
(Thread 1.4.1 §5.23–§5.24, §9.4) but **upstream-deprecated** mechanism that
does **not** interoperate with current ot-br-posix:

- `rs_thread_mesh::bbr_server` / `backbone` (DUA / MLR handlers, `b/bq` / `b/ba`
  build-parse), `rs-thread-instance::bbr`.
- `rs_thread_br::backbone` (host CoAP transport, `BackboneSocket`, the
  All-Network-BBRs group) and `rs_thread_br::backbone_nd` (ND proxy).
- `rsthread-br-posix --backbone-router` (responder + proactive query/answer on
  DUA registration).

Explicitly **dropped** (not implemented): the `/a/aq` → `/b/bq` extension
(step 3 remainder) — it has no upstream counterpart and is unnecessary for DUA
reachability. The surviving-upstream parts (MLR / BMLR / multicast routing,
step 4) are also **not** pursued further under this pause, but would be the
re-entry point if BBR work resumes.

The remainder of this ADR below is retained as the original 2026-12-12 plan and
historical record.

## Context

A Thread 1.2+ Backbone Router (BBR) has two halves:

1. **Mesh side** — Primary BBR selection, the BBR service in Network Data,
   `/n/dr` Domain Unicast Address (DUA) registration and `/n/mr` Multicast
   Listener Registration (MLR) answers, the PBBR ALOC, and proxy registration
   for Thread 1.1 children. This is **done**: `rs_thread_mesh::bbr_server`
   (feature `bbr-server`) + `rs-thread-instance::bbr` (`DuaManager`,
   `MlrManager`, `BackboneRouterLeader`), with the sim test
   `rs-thread-sim/tests/bbr.rs` driving a fake backbone router through
   `Instance::set_tmf_extension`.

2. **Backbone-link side** — bridging DUAs and Thread multicast onto the
   Ethernet / Wi-Fi backbone. This is **not done**, and is inherently a host
   (`std`/Linux) feature: it needs a second IP interface, raw ICMPv6 sockets
   and MLD / multicast routing, none of which exist on an embedded Thread
   device. Today `rs-thread-br` provides OMR + RA/RIO (`routing.rs`), the SRP
   advertising proxy (`srp_proxy.rs`), a DNS proxy and a TUN device, but it
   does **not** run a BBR.

What the backbone-link side owes (Thread 1.4.1 §5.23–§5.24 and §9):

- **DUA reachability from the backbone** — the PBBR answers Neighbor
  Solicitations for its devices' DUAs on the backbone with proxy Neighbor
  Advertisements (ND proxying), and runs Duplicate Address Detection for a
  newly registered DUA.
- **Cross-BBR DAD / locating** — `/b/bq` (`PRO_BB.qry` / Backbone Query) and
  `/b/ba` (`PRO_BB.ans` / Backbone Answer) over the backbone between BBRs,
  plus the `/a/aq` (Address Query) → Backbone Query extension on the mesh
  side (PLAN Phase 4).
- **Multicast** — `/b/bmr` (Backbone MLR) and IPv6 multicast routing: the
  PBBR joins (MLD) the backbone multicast groups its Thread listeners
  registered and forwards multicast both ways, stripping the MPL option on
  egress (`RemoveMplOption`, PLAN Phase 4) under a host-origin multicast
  policy.

The TMF URIs `/b/bq`, `/b/ba`, `/b/bmr` already exist in
`rs_thread_coap::uri` (and `rs-thread-sim/tests/tmf_extension.rs` exercises
Backbone Query / Answer against the extension seam).

## Decision (proposed)

Implement the backbone-link side in `rs-thread-br` (host, `std`), wiring the
existing `bbr_server` role to a real backbone interface. Keep the sans-IO
split that the rest of the stack uses: the `/b/*` message handlers live in
`rs_thread_mesh`, and the socket / multicast / ND I/O lives in `rs-thread-br`
behind traits, like the existing RA and mDNS seams in `routing.rs` /
`srp_proxy.rs`. Sequence the work in five steps (mirrored in PLAN Phase 9); steps 1-2 are
implemented:

1. **Run the BBR role in `rsthread-br-posix`** — instantiate `BbrServer`,
   become Primary, publish the PBBR ALOC, join the All-Network-BBRs group.
   *(Done: `--backbone-router`.)*
2. **DUA on the backbone** — ND proxy: proxy NA for registered DUAs on the
   `-B` backbone interface; multicast-NS DAD on a raw `AF_INET6` ICMPv6 socket
   (reuse the hop-limit-255 raw-socket pattern already in `routing.rs`).
   *(Done: `backbone_nd.rs` — packet layer unit-tested, socket path not yet
   hardware-tested; the BR advertises a Domain Prefix and defends the DUAs
   from `Instance::bbr_proxied_duas()`. Sending DAD before defending a new DUA
   is deferred to step 3.)*
3. **`/b/bq` + `/b/ba`** between BBRs for DUA duplicate detection / location,
   and the `/a/aq` → Backbone Query extension on the router side.
   *(Partly done: the sans-IO layer — `rs_thread_mesh::backbone` message
   build/parse and `BbrServer::handle_backbone_query` /
   `handle_backbone_answer`, unit-tested. The host backbone CoAP/UDP transport
   to the All-Network-BBRs group and the `a/aq` → `b/bq` extension remain.)*
4. **`/b/bmr` + multicast routing** — forward Thread MLR groups onto the
   backbone (MLD join) and route multicast both ways; `RemoveMplOption` on
   egress plus a host-origin multicast policy.
   *(Partly done: the sans-IO pieces — `BbrServer::backbone_multicast_groups`
   (the MLD join set) and `rs_thread_net::header::remove_mpl_option`
   (OT `RemoveMplOption` on egress), unit-tested. The host MLD membership and
   the two-way forwarding between the Thread and backbone netifs remain.)*
5. **Backbone RA ingestion** (the existing `routing.rs` TODO) and **tests** —
   extend `rs-thread-sim/tests/bbr.rs` with a backbone peer, and interop
   against `ot-br-posix` acting as a second BBR.
   *(Mostly done: `rs_thread_br::routing::parse_ra` reads PIO / RIO prefixes
   from a received RA, unit-tested; `RoutingManager::run_with` receives RAs on
   the backbone socket and publishes each advertised route into Thread Network
   Data (wired in `rsthread-br-posix`); and `rs-thread-sim/tests/bbr.rs` gains
   a backbone-peer test for the `b/bq` / `b/ba` handlers. Route withdrawal on a
   zero-lifetime RIO and live `ot-br-posix` interop remain.)*

## Scope / non-goals

- **Not embedded** — no second IP interface on a Thread device; this stays in
  the host border router.
- **Not required for today's working use cases** — Matter commissioning,
  unicast reachability, SRP registration and the DK/Dongle RCP +
  `rsthread-br-posix` path all function without a BBR.
- **Needed for** — Thread multicast across the backbone, DUA reachability from
  backbone hosts, multi-BBR domains, and Thread 1.2 BBR certification.

## Consequences

- `rs-thread-br` gains raw-socket ND and MLD / multicast-routing code, with
  Linux/macOS differences (macOS lacks some multicast-routing facilities, so
  this may be Linux-first).
- Estimated ~2–4 weeks of focused host-side work; mostly `rs-thread-br`, plus
  the `/b/*` TMF handlers in `rs-thread-mesh`.
- Best sequenced after the current RCP PR stack lands; no change to the
  embedded footprint (the feature is `std`-only).
