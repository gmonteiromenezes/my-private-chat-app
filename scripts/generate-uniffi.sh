#!/usr/bin/env bash
# Generate UniFFI Swift/Kotlin sources (not native binaries) from the mpc-olm crate.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/native/mpc-olm"
PLUGIN="$ROOT/plugins/mpc-olm"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cd "$CRATE"
cargo build --locked --quiet

LIB=""
for candidate in \
  "$CRATE/target/debug/libmpc_olm.so" \
  "$CRATE/target/debug/libmpc_olm.dylib" \
  "$CRATE/target/debug/libmpc_olm.dll"; do
  if [[ -f "$candidate" ]]; then
    LIB="$candidate"
    break
  fi
done
if [[ -z "$LIB" ]]; then
  echo "libmpc_olm was not produced by cargo build" >&2
  exit 1
fi

cargo run --locked --quiet --features bindgen --bin uniffi-bindgen -- generate \
  --library "$LIB" \
  --language kotlin \
  --language swift \
  --no-format \
  --out-dir "$TMP"

mkdir -p \
  "$PLUGIN/ios/Sources/MpcOlmPlugin" \
  "$PLUGIN/uniffi-include" \
  "$PLUGIN/android/src/main/java/uniffi/mpc_olm"

cp "$TMP/mpc_olm.swift" "$PLUGIN/ios/Sources/MpcOlmPlugin/mpc_olm.swift"
cp "$TMP/mpc_olmFFI.h" "$PLUGIN/uniffi-include/mpc_olmFFI.h"
cp "$TMP/mpc_olmFFI.modulemap" "$PLUGIN/uniffi-include/mpc_olmFFI.modulemap"
cp "$TMP/uniffi/mpc_olm/mpc_olm.kt" "$PLUGIN/android/src/main/java/uniffi/mpc_olm/mpc_olm.kt"

echo "UniFFI sources written under plugins/mpc-olm (Swift, Kotlin, C header)."
