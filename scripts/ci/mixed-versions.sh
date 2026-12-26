#!/usr/bin/env bash
# Build the data plane and the config server of the last release with config
# schema 4.0.0, plus the v0.8.0 (schema 5.0.0, Phase-1 TLS policy) data plane,
# then run the mixed-version tests of minkgw-dataplane against them
# (MIP-0004 §4.2, MIP-0002 Phase 2). The sources come from Git history; a
# shallow clone fetches those commits.
set -euo pipefail
cd "$(dirname "$0")/../.."

readonly previous=6f2ac56bb7d5afa2074065e158c806c90cdff866
readonly v080=b15b5f1b6d04f02f351d77529dd47301145791f9
readonly dir="$PWD/target/mixed-versions"

mkdir -p "$dir/bin"

git cat-file -e "$previous^{commit}" 2>/dev/null || git fetch --depth=1 origin "$previous"
if [ ! -f "$dir/src/Cargo.lock" ]; then
  mkdir -p "$dir/src"
  git archive "$previous" | tar -x -C "$dir/src"
fi
mkdir -p "$dir/src/crates/minkgw-controller/examples"
cp scripts/ci/previous-controller.rs \
  "$dir/src/crates/minkgw-controller/examples/previous_controller.rs"

(
  cd "$dir/src"
  CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$dir/target" \
    cargo build --locked -p minkgw-dataplane -p minkgw-controller \
    --bin minkgw-dataplane --example previous_controller
)
cp "$dir/target/debug/minkgw-dataplane" "$dir/bin/minkgw-dataplane-schema4"
cp "$dir/target/debug/examples/previous_controller" "$dir/bin/previous_controller-schema4"

git cat-file -e "$v080^{commit}" 2>/dev/null || git fetch --depth=1 origin "$v080"
if [ ! -f "$dir/src-v080/Cargo.lock" ]; then
  mkdir -p "$dir/src-v080"
  git archive "$v080" | tar -x -C "$dir/src-v080"
fi
(
  cd "$dir/src-v080"
  CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$dir/target" \
    cargo build --locked -p minkgw-dataplane --bin minkgw-dataplane
)
cp "$dir/target/debug/minkgw-dataplane" "$dir/bin/minkgw-dataplane-v080"

MINKGW_PREVIOUS_DATAPLANE="$dir/bin/minkgw-dataplane-schema4" \
  MINKGW_PREVIOUS_CONTROLLER="$dir/bin/previous_controller-schema4" \
  MINKGW_V080_DATAPLANE="$dir/bin/minkgw-dataplane-v080" \
  cargo test --locked -p minkgw-dataplane --bin minkgw-dataplane -- \
  mixed_version_tests:: --ignored --test-threads=1 "$@"
