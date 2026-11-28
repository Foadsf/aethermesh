#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNI_OUT="$ROOT_DIR/app/android/app/src/main/jniLibs"
DIST_DIR="$ROOT_DIR/dist"
mkdir -p "$JNI_OUT" "$DIST_DIR"

# 1. Ensure Dart <-> Rust FFI bindings and Android runner boilerplate exist
"$ROOT_DIR/scripts/codegen.sh"
"$ROOT_DIR/scripts/bootstrap-flutter-platforms.sh" android

# 2. Cross-compile Rust core + FFI shared libraries for all Android ABIs
cd "$ROOT_DIR"
# 64-bit ABIs: full stack (BLE + P2P Wi-Fi + LAN + Tor v3 + I2P)
cargo ndk \
  -t arm64-v8a \
  -t x86_64 \
  -o "$JNI_OUT" \
  build -p mesh-ffi --release
# 32-bit legacy armeabi-v7a: full local + Tor v3 (emissary-util 0.4 requires 64-bit usize)
cargo ndk \
  -t armeabi-v7a \
  -o "$JNI_OUT" \
  build -p mesh-ffi --release --no-default-features --features tor

# 3. Build both universal and per-ABI release APKs
cd "$ROOT_DIR/app"
flutter pub get
flutter build apk --release
flutter build apk --release --split-per-abi

cp build/app/outputs/flutter-apk/app-release.apk "$DIST_DIR/aethermesh-android-universal.apk"
cp build/app/outputs/flutter-apk/app-arm64-v8a-release.apk "$DIST_DIR/aethermesh-android-arm64-v8a.apk"
cp build/app/outputs/flutter-apk/app-armeabi-v7a-release.apk "$DIST_DIR/aethermesh-android-armeabi-v7a.apk"
cp build/app/outputs/flutter-apk/app-x86_64-release.apk "$DIST_DIR/aethermesh-android-x86_64.apk"

echo "Built APKs in $DIST_DIR:"
ls -lh "$DIST_DIR"/*.apk
