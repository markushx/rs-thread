# Fuzzing

`cargo-fuzz` (libFuzzer) harness for the wire-format parsers of rs-thread.
The crate is standalone (excluded from the workspace), needs a nightly
toolchain, and is not built by normal `cargo build` / CI.

```sh
cargo install cargo-fuzz --locked
rustup toolchain install nightly --profile minimal

cd <repo>
cargo +nightly fuzz list
cargo +nightly fuzz run mac_frame -- -max_total_time=60 -timeout=10
```

The corpus (`fuzz/corpus/`) and crashes (`fuzz/artifacts/`) are not checked
in. To replay a crash: `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/crash-...`;
to minimise it: `cargo +nightly fuzz tmin <target> <file>`. A found bug gets a
regression unit test in the crate that owns the parser.

## Targets

| Target | Entry points |
|---|---|
| `mac_frame` | `rs_thread_mac::frame::Frame::{parse, parse_with_fcs}` and accessors / IE iteration, `Beacon::parse`, `ThreadBeaconPayload::parse`, `FrameMut`, `FrameSecurity::unsecure_rx` of `KeyManager` with a fixed key |
| `lowpan` | `forward::{parse_frame, parse_inner}` (mesh / fragment headers), `iphc::decompress_datagram` (with and without contexts), `Reassembler::handle_fragment` (fragment sequences) |
| `mle_tlv` | `rs_thread_mle::tlv::Tlvs` typed getters, `Route64`, `AddressRegistration`, `ChannelValue`, `security::unsecure` (suite 255 and secured, fixed key) |
| `coap_message` | `rs_thread_coap::message::Message::parse` + accessors; round trip parse, encode, parse |
| `meshcop_dataset` | `rs_thread_meshcop::tlv::Tlvs` getters, `Dataset::{from_tlvs, from_tlvs_unchecked}`; re-parse round trip |
| `netdata` | `rs_thread_mesh::netdata::tlv` (`RawIter`, `PrefixTlv`, `ServiceTlv`, ...), `NetworkDataView`, `NetworkData::from_slice` |
| `dns_wire` | `rs_thread_dns::wire::Parser` + rdata decoders (TXT, KEY, SIG, OPT, SRV, ...), `DnsClient::handle_datagram` with a matching response ID and question |
| `srp_server` | `SrpServer::handle_message` (DNS UPDATE parsing / validation, message sequences) |
| `dtls_record` | `rs_thread_dtls::record::parse`, `ReplayWindow`, `RecordCipher::open`, `handshake::{parse_fragment, Reassembly, parse_client_hello, parse_server_hello, parse_hello_verify_request}` |
| `dtls_session` | `Session::handle_datagram` of a server and a client fed raw datagrams (mode 0), and a real handshake with mutated datagrams (mode 1) |
| `ecjpake_reader` | `EcJpake::{read_round_one, read_round_two}` with raw input (mode 0) and mutated valid peer messages (mode 1) |

The fuzz crate uses only public APIs, so the parsers need no fuzzing
feature.
