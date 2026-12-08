#!/usr/bin/env bash
# Per-crate feature-subset checks.
#
# Unified workspace builds (`cargo check --workspace`) enable the union of all
# features and hide crates that only compile with a sibling's features on.
# This script checks every workspace crate on its own, as a dependent would
# build it: default features, `--no-default-features`, each documented feature
# alone on top of `--no-default-features`, and `--tests` where the crate has
# tests.
#
# Usage:
#   tools/check-features.sh                    host crates only (what CI runs)
#   tools/check-features.sh -p rs-thread-mac   only the named crate(s)
#   tools/check-features.sh --embedded         also the firmware CLI bins of
#                                              examples/nrf52840-leader and
#                                              examples/esp32c6-leader
#
# The embedded checks need the `thumbv7em-none-eabihf` and
# `riscv32imac-unknown-none-elf` targets, clang and cmake (the nRF 802.15.4
# driver is C). On macOS put the llvm-ar shim of CLAUDE.md first on PATH.
#
# Uses plain `cargo check` loops (not `cargo hack`) so that the matrix below
# stays curated: a combination only needs to be listed where it can break.
set -u
cd "$(dirname "$0")/.."

EMBEDDED=0
ONLY=()
while [ $# -gt 0 ]; do
    case "$1" in
        --embedded) EMBEDDED=1 ;;
        -p) shift; ONLY+=("$1") ;;
        *) echo "usage: $0 [--embedded] [-p crate]..." >&2; exit 2 ;;
    esac
    shift
done

FAILED=()
COUNT=0

# run <label> <cargo args...>: fails on a nonzero exit or any warning.
run() {
    local label="$1"; shift
    COUNT=$((COUNT + 1))
    local out rc
    out=$(cargo check "$@" 2>&1)
    rc=$?
    if [ $rc -ne 0 ] || grep -q '^warning' <<<"$out"; then
        echo "FAIL  $label"
        grep -E '^(error|warning)' -A4 <<<"$out" | head -30 | sed 's/^/      /'
        FAILED+=("$label")
    else
        echo "ok    $label"
    fi
}

wanted() {
    [ ${#ONLY[@]} -eq 0 ] && return 0
    local c
    for c in "${ONLY[@]}"; do [ "$c" = "$1" ] && return 0; done
    return 1
}

# crate <name> <tests:yes|default|no> [feature...]: every listed feature is
# checked alone with `--no-default-features --features <f>`; `--tests` runs with
# the default features (`default`) and also without them (`yes`).
crate() {
    local name="$1" tests="$2"
    shift 2
    wanted "$name" || return 0
    run "$name (default)" -p "$name"
    run "$name (--no-default-features)" -p "$name" --no-default-features
    local f
    for f in "$@"; do
        run "$name (--no-default-features --features $f)" -p "$name" --no-default-features --features "$f"
    done
    if [ "$tests" != no ]; then
        run "$name (default, --tests)" -p "$name" --tests
    fi
    if [ "$tests" = yes ]; then
        run "$name (--no-default-features, --tests)" -p "$name" --no-default-features --tests
    fi
}

crate rs-thread-core yes soft-crypto ecjpake ecdsa defmt log
crate rs-thread-platform yes testing defmt log
crate rs-thread-mac yes link-metrics csl defmt log
crate rs-thread-lowpan yes defmt log
crate rs-thread-net yes ip6-fragmentation defmt log
crate rs-thread-coap yes defmt log
crate rs-thread-dtls yes soft-crypto dtls-server defmt log
crate rs-thread-dns yes srp-client dns-client srp-server defmt log
crate rs-thread-spinel yes defmt
crate rs-thread-flash yes defmt
crate rs-thread-mle yes ftd link-metrics csl test-support defmt log
crate rs-thread-mesh yes ftd bbr border-router link-metrics csl trel defmt log
crate rs-thread-meshcop yes joiner ftd commissioner border-agent tcat cert-log defmt log
crate rs-thread-instance yes ftd bbr bbr-server joiner commissioner border-agent tcat \
    scan-servers link-metrics ping csl link-metrics-manager history-tracker \
    ip6-fragmentation srp-client dns-client border-router srp-server trel \
    host-interface defmt log
crate rs-thread-embassy no ftd bbr border-router joiner commissioner border-agent \
    srp-client dns-client ping csl link-metrics edge-nal defmt log
crate rs-thread-embassy-tests default
crate rs-thread-sim default ftd srp-client dns-client csl ping testing
crate rs-thread-cli default ftd dataset scan ping tables netdata srp srp-server dns csl udp \
    diag border-router bbr bbr-server linkmetrics commissioning joiner scan-servers \
    history factory-diag ip6-fragmentation cert-log defmt log
crate rs-thread-ncp yes radio-spinel std defmt log
crate rs-thread-matter yes ftd dns-client defmt log
crate rs-thread-br no
crate rs-thread-rcp-sim yes
# Combinations that are not a single feature but have broken before.
if wanted rs-thread-instance; then
    run "rs-thread-instance (ftd csl)" -p rs-thread-instance --no-default-features --features ftd,csl
    run "rs-thread-instance (ftd link-metrics)" -p rs-thread-instance --no-default-features --features ftd,link-metrics
fi
# rs-thread-esp and rs-thread-nrf are chip HALs: checked through the firmware
# examples (--embedded). rs-thread-difftest needs the OpenThread oracle (`ot`).

# The CLI command groups the firmware examples offer (`cli-<group>`).
cli_groups=(dataset scan ping tables netdata srp dns udp commissioning)

embedded() {
    local installed
    installed=$(rustup target list --installed 2>/dev/null)
    if ! grep -q thumbv7em-none-eabihf <<<"$installed" \
        || ! grep -q riscv32imac-unknown-none-elf <<<"$installed"; then
        echo "FAIL  embedded targets missing (rustup target add thumbv7em-none-eabihf riscv32imac-unknown-none-elf)"
        FAILED+=("embedded targets")
        return
    fi
    local ex g
    for ex in examples/nrf52840-leader examples/esp32c6-leader; do
        # Standalone workspaces: their .cargo/config.toml (target, linker)
        # is found from the working directory.
        pushd "$ex" >/dev/null || continue
        run "$ex cli (--features cli)" --release --bin cli --features cli
        for g in "${cli_groups[@]}"; do
            run "$ex cli (--features cli-$g)" --release --bin cli --features "cli-$g"
        done
        run "$ex cli (--features cli-all)" --release --bin cli --features cli-all
        popd >/dev/null || true
    done
}

if [ $EMBEDDED -eq 1 ] && [ ${#ONLY[@]} -eq 0 ]; then
    embedded
fi

echo
echo "$COUNT checks, ${#FAILED[@]} failed"
if [ ${#FAILED[@]} -ne 0 ]; then
    printf '  %s\n' "${FAILED[@]}"
    exit 1
fi
