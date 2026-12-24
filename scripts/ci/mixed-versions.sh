#!/usr/bin/env bash
# Build the data plane and the config server of the last release with config
# schema 4.0.0, then run the mixed-version tests of minkgw-dataplane against
# them (MIP-0004 §4.2). The sources come from Git history; a shallow clone
# fetches that one commit.
set -euo pipefail
cd "$(dirname "$0")/../.."

readonly previous=6f2ac56bb7d5afa2074065e158c806c90cdff866
readonly dir="$PWD/target/mixed-versions"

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

MINKGW_PREVIOUS_DATAPLANE="$dir/target/debug/minkgw-dataplane" \
  MINKGW_PREVIOUS_CONTROLLER="$dir/target/debug/examples/previous_controller" \
  cargo test --locked -p minkgw-dataplane --bin minkgw-dataplane -- \
  mixed_version_tests:: --ignored --test-threads=1 "$@"
