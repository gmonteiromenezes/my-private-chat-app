#!/usr/bin/env bash
# Build libmpc_olm.so for Android ABIs with cargo-ndk. Does not commit the .so files.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/native/mpc-olm"
JNI="$ROOT/plugins/mpc-olm/android/src/main/jniLibs"
API_LEVEL="${ANDROID_API_LEVEL:-26}"

# OpenSSL vendored (sqlcipher) precisa de perl e make.
if ! command -v perl >/dev/null 2>&1; then
  echo "Instale perl para compilar o OpenSSL vendored do SQLCipher." >&2
  exit 1
fi
if ! command -v make >/dev/null 2>&1; then
  echo "Instale make para compilar o OpenSSL vendored do SQLCipher." >&2
  exit 1
fi

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "Instale cargo-ndk: cargo install cargo-ndk --locked" >&2
  exit 1
fi

if [[ -z "${ANDROID_NDK_HOME:-${NDK_HOME:-}}" ]]; then
  if [[ -n "${ANDROID_HOME:-}" && -d "$ANDROID_HOME/ndk" ]]; then
    # Prefer the newest installed NDK side-by-side package.
    ANDROID_NDK_HOME="$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
    export ANDROID_NDK_HOME
  fi
fi
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  echo "Defina ANDROID_NDK_HOME (ou ANDROID_HOME com um NDK instalado)." >&2
  exit 1
fi

rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android

"$ROOT/scripts/generate-uniffi.sh"

rm -rf "$JNI"
mkdir -p "$JNI"

# cargo-ndk 4: -p is cargo --package; API level is --platform / -P.
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -t x86 \
  --platform "$API_LEVEL" \
  -o "$JNI" \
  --manifest-path "$CRATE/Cargo.toml" \
  build --release --locked

echo "jniLibs prontos em $JNI"
echo "Depois: npm run build:dev && npx cap sync android && npx cap open android"
