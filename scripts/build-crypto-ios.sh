#!/usr/bin/env bash
# Build libmpc_olm.a for device + simulator and pack MpcOlmFFI.xcframework.
# Must run on macOS with Xcode. Does not commit the xcframework.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Este script só roda no macOS (precisa do Xcode e dos alvos Apple)." >&2
  exit 1
fi

# OpenSSL 3/4 vendored (sqlcipher) precisa de perl e make (Xcode CLT).
if ! command -v perl >/dev/null 2>&1; then
  echo "Instale perl (vem com as Command Line Tools do Xcode) para compilar o OpenSSL vendored." >&2
  exit 1
fi
if ! command -v make >/dev/null 2>&1; then
  echo "Instale make (Xcode CLT) para compilar o OpenSSL vendored." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/native/mpc-olm"
PLUGIN="$ROOT/plugins/mpc-olm"
OUT="$PLUGIN/MpcOlmFFI.xcframework"

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

"$ROOT/scripts/generate-uniffi.sh"

cargo build --locked --manifest-path "$CRATE/Cargo.toml" --release --target aarch64-apple-ios
cargo build --locked --manifest-path "$CRATE/Cargo.toml" --release --target aarch64-apple-ios-sim
cargo build --locked --manifest-path "$CRATE/Cargo.toml" --release --target x86_64-apple-ios

SIM_DIR="$(mktemp -d)"
trap 'rm -rf "$SIM_DIR"' EXIT
lipo -create \
  "$CRATE/target/aarch64-apple-ios-sim/release/libmpc_olm.a" \
  "$CRATE/target/x86_64-apple-ios/release/libmpc_olm.a" \
  -output "$SIM_DIR/libmpc_olm.a"

HEADERS="$(mktemp -d)"
cp "$PLUGIN/uniffi-include/mpc_olmFFI.h" "$HEADERS/mpc_olmFFI.h"
cp "$PLUGIN/uniffi-include/mpc_olmFFI.modulemap" "$HEADERS/module.modulemap"

rm -rf "$OUT"
xcodebuild -create-xcframework \
  -library "$CRATE/target/aarch64-apple-ios/release/libmpc_olm.a" -headers "$HEADERS" \
  -library "$SIM_DIR/libmpc_olm.a" -headers "$HEADERS" \
  -output "$OUT"

echo "xcframework pronto em $OUT"
echo "Depois: npm run build:dev && npx cap sync ios && npx cap open ios"
