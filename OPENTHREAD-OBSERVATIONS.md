# OpenThread observations

Behaviour of OpenThread that rs-thread follows for interoperability or
certification, but that is questionable against the Thread specification or
from a security point of view. Each entry is a candidate for a later review
(and possibly a report upstream). Differences in rs-thread itself are listed in
`RSTHREAD-OPENTHREAD-DIFFERENCES.md`.

## Joiner receives the Network Key after a rejected JOIN_FIN

- **Status:** rs-thread follows OpenThread (decision 2026-11-16: keep for now).
- **Spec (Thread 1.4.1, 8.9.2.2 JOIN_FIN.rsp):** "When JOIN_FIN.rsp is
  encapsulated as DTLS Application Data in a RLY_TX.ntf message, the
  Commissioner MUST include the KEK TLV in this RLY_TX.ntf message." There is no
  exception for a `Reject`. For the Joiner the same section says: "Wrong
  Commissioner ('Reject' received in State field): Joiner Session closes." The
  State TLV is `Reject` when the Provisioning URL of the JOIN_FIN.req does not
  match a URL the Commissioner application can handle.
- **OpenThread:** the Commissioner always relays the KEK with JOIN_FIN.rsp, so
  the Joiner Router sends the Joiner Entrust (JOIN_ENT.ntf, with the Network
  Key) after `DELAY_JOIN_ENT`. The Joiner (`Joiner::HandleJoinerFinalizeResponse`,
  `src/core/meshcop/joiner.cpp`) moves to `kStateEntrust` for any State value
  and accepts the Joiner Entrust, so a rejected Joiner still gets the Network
  Key and attaches.
- **Assessment:** the Commissioner side matches the spec text. The Joiner side
  is not required by the spec: after a `Reject` the spec says the Joiner Session
  closes; it does not say the Joiner should accept the credentials. The Joiner
  has proven the PSKd, so the Commissioner admitted it cryptographically; the
  `Reject` only concerns the vendor provisioning application. Still, a device
  told "wrong Commissioner" ends up with the Network Key.
- **rs-thread before the change:** relayed the KEK only for `Accept`, and the
  Joiner failed with a security error on `Reject`. OpenThread certification
  cases Cert_8_1_06 and Cert_8_2_05 fail with that behaviour.
- **Code:** `crates/rs-thread-meshcop/src/commissioner.rs` (KEK with every
  JOIN_FIN.rsp), `crates/rs-thread-meshcop/src/joiner.rs` (Entrust state after
  any State value).
- **Options for later:** a build/runtime option for the strict behaviour (no KEK
  on `Reject`, Joiner stops on `Reject`); ask the Thread Group whether the
  Joiner should discard JOIN_ENT after `Reject`.

## Energy Scan and PAN ID Query servers stall when the MAC is busy

- **OpenThread:** `EnergyScanServer::HandleTimer` and `PanIdQueryServer::HandleTimer`
  call `Mac::EnergyScan` / `Mac::ActiveScan` and ignore the error. If another
  scan runs (for example `scan` on the CLI), no result callback ever arrives, the
  timer is not restarted and the request is never answered; the Commissioner
  waits for a report that does not come.
- **rs-thread:** the server tries again after 500 ms
  (`EnergyScanServer::scan_failed`, `PanIdQueryServer::scan_failed`).
- **Options for later:** answer the request with an empty list after a number of
  retries.

## DHCPv6 server lists the prefixes in reverse Network Data order

- **OpenThread:** `Dhcp6::Server::AddPrefixAgent` walks the agent slots without
  stopping at the first free one, so a new prefix agent lands in the last free
  slot. `AppendIaAddressOptions` then walks the slots in ascending order. For
  prefixes 2001::/64, 2002::/64, 2003::/64 (added in this order) the Reply carries
  the addresses 2003, 2002, 2001, and the client's `ipaddr` lists them as
  2001, 2002, 2003 (newest first).
- **Assessment:** harmless but accidental; the order is not specified. The
  certification case Cert_5_3_08 verifies its pings in the order of the `ipaddr`
  listing, so the order is observable.
- **rs-thread:** copies the order (`crates/rs-thread-instance/src/dhcp6.rs`,
  Reply): the prefixes this node serves in reverse Network Data order. A server
  that removed and re-added prefixes may order differently from OpenThread (the
  slot positions are not modelled).

## Enhanced keep-alive and an application poll period

- **OpenThread:** `DataPollSender::ResetKeepAliveTimer` (called after an acknowledged secured data frame to a Thread 1.2 parent) only restarts the poll timer when `mPollPeriod == GetDefaultPollPeriod()`, the period derived from the child timeout. A device with `pollperiod 2000` therefore keeps polling on its own schedule, but a device whose application period is longer than the default (the default wins as the minimum) has its poll postponed by every data frame.
- **Why it matters:** LowPower 7.1.2 pings with a timeout equal to the poll period; a postponing implementation misses it.
- **rs-thread:** copies the condition (`PollSender::mle_period`).

## Link metrics of a radio without LQI

- **OpenThread:** the simulation radio reports `OT_RADIO_LQI_NONE` (0) for every received frame; `Neighbor::AggregateLinkMetrics` still counts the frame, with LQI 0.
- **rs-thread:** counts such frames with LQI 0 as well.

## Simulated radio acknowledges frames for short address 0x0000 on every node

In the OpenThread simulation platform (examples/platforms/simulation/radio.c) a
node whose RLOC16 is not 0x0000 still sends an enhanced ACK for a frame
addressed to the short address 0x0000 (observed: the leader acks the frames a
child sends to its router with Router ID 0). The sender gets two ACKs for one
frame; the first one comes from a node that cannot have the right key and
the radio reports it as the ACK of the transmission, so every transmission to
the router fails its 15 retries. The alternate short address of the simulated
radio is probably never initialised to invalid. About 1 run in 62 gives the
router Router ID 0; the thread-cert and mtd tests flaked at that rate.
The rs-thread virtual-time simulator drops an ACK from a node whose
known short address differs from a 0x0000 destination.

## SRP server: a duplicate "delete all RRsets" record ends the service description pass silently

- **OpenThread:** in `Server::ProcessServiceDescriptionInstructions` a second
  "Delete All RRsets from a name" record for the same service instance executes
  `VerifyOrExit(!service->mParsedDeleteAllRrset)` without assigning an error, so
  the function returns success without the final checks and without advancing
  `aMetadata.mOffset`. `ProcessAdditionalSection` then reads the OPT and SIG
  records from the start of the update section. Still present in `v2026.12.0`
  (`src/core/net/srp_server.cpp:1299`).
- **Assessment:** accidental and not a vulnerability. The first update record's
  name must lie in the SRP domain (checked by
  `ProcessServiceDiscoveryInstructions` before), so it does not fit the 2-byte
  root-name buffer of the OPT parse: the update always fails with
  `kErrorNoBufs`, answered SERVFAIL, and no state changes. RFC 9665 requires
  Refused: a Service Description has exactly one "Delete All RRsets From A
  Name" (3.3.1.2), anything else is not an SRP Update (3.3.2). Thread 1.4.1
  defines no other code (14.3.1.1.2 refers to RFC 9665). Fix:
  `VerifyOrExit(!service->mParsedDeleteAllRrset, error = kErrorFailed)`, which
  maps to Refused like the checks after the loop. Neither the OpenThread nor
  the rs-thread SRP client can send such an update (one record per service,
  duplicate services are refused when added; instance names differing only in
  case fail earlier at the second PTR record, Refused).
- **rs-thread:** rejects the message with Refused
  (`crates/rs-thread-dns/src/srp/server.rs`, `service_description`).

## SRP server: the signer name of the SIG(0) record is not checked

- **OpenThread:** `VerifySignature` hashes the signer name of the SIG record but
  never compares it with the host name; only the key of the host description
  matters (the key binds the names).
- **Assessment:** consistent with RFC 9665 (the signature proves possession of
  the key registered for the names).
- **rs-thread:** copies it (`additional_section`).

## SRP server: a KEY record of any name sets the host key

- **OpenThread:** the host description pass takes the first KEY record of the
  update section for the host regardless of its owner name.
- **rs-thread:** copies it (`host_description`).

## `RCP_MAC_KEY` carries the shifted key ID mode

`NcpBase::HandlePropertySet<SPINEL_PROP_RCP_MAC_KEY>` accepts only the key ID
mode `Mac::Frame::kKeyIdMode1`, which is the security control bits of the
802.15.4 auxiliary header (`1 << 3` = 8), not the mode number 1. The Spinel
field is documented as "key ID mode", a host that sends 1 gets `InvalidArgs`.
rs-thread accepts 8 like OpenThread (`rs-thread-ncp`).

## Transmit done with a frame when no ACK was requested

`NcpBase::LinkRawTransmitDone` packs a radio frame after the status when the
transmission succeeded, also when no ACK was requested or received: a zero
length frame with RSSI 0, noise floor -128, channel 0 and LQI 255. The host
(`RadioSpinel::ParseRadioFrame`) reads it as "no ACK frame" only because the
length is zero. rs-thread sends the same bytes.

## Posix host requires `tx-security` and `tx-timing` from every RCP

A Thread 1.2+ posix host stops with `RadioSpinelIncompatible` for an RCP
without the transmit security and transmit timing radio capabilities, also
when CSL is not used. A software-only RCP therefore has to implement the
transmit security (frame counter, key index, CCM*) itself.

## Stale settings break a fresh run on the same node ID

The posix host and the simulation nodes persist the MAC frame counter (and
the dataset) in `tmp/<offset>_<id>.data` / `.flash`. A new run in the same
directory restores the counter, while the peers have no state: with the
counter below what the peer stored for the neighbor, the secured frames fail
the replay check (`RxErrSec` in `counters mac`) and the network does not
work. Observed while testing against an RCP; run every test in a fresh
working directory.
