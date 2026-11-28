#!/usr/bin/env bash
set -euo pipefail

# Generates Flutter-version-matched platform runner boilerplate (Gradle, CMake, Xcode)
# while preserving all canonical AetherMesh native radio bridges, manifests, and entitlements.

PLATFORM="${1:-linux}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/app"
BACKUP_DIR="$(mktemp -d)"
trap 'rm -rf "$BACKUP_DIR"' EXIT

preserve_file() {
  local rel="$1"
  if [[ -f "$APP_DIR/$rel" ]]; then
    mkdir -p "$BACKUP_DIR/$(dirname "$rel")"
    cp -p "$APP_DIR/$rel" "$BACKUP_DIR/$rel"
  fi
}

restore_all() {
  if [[ -d "$BACKUP_DIR" ]]; then
    (cd "$BACKUP_DIR" && find . -type f -print0) | while IFS= read -r -d '' f; do
      local rel="${f#./}"
      mkdir -p "$APP_DIR/$(dirname "$rel")"
      cp -p "$BACKUP_DIR/$rel" "$APP_DIR/$rel"
    done
  fi
}

# Preserve custom AetherMesh files
preserve_file "lib/main.dart"
preserve_file "test/widget_test.dart"
preserve_file "pubspec.yaml"
preserve_file "analysis_options.yaml"
preserve_file "android/app/src/main/AndroidManifest.xml"
preserve_file "android/app/src/main/kotlin/dev/aethermesh/MainActivity.kt"
preserve_file "android/app/src/main/kotlin/dev/aethermesh/RadioBridge.kt"
preserve_file "android/app/src/main/kotlin/dev/aethermesh/MeshRelayService.kt"
preserve_file "ios/Runner/AppDelegate.swift"
preserve_file "ios/Runner/RadioBridge.swift"
preserve_file "ios/Runner/Info.plist"
preserve_file "ios/Runner/Runner.entitlements"
preserve_file "macos/Runner/Info.plist"

cd "$APP_DIR"
flutter create \
  --platforms="$PLATFORM" \
  --org dev.aethermesh \
  --project-name aethermesh \
  --no-overwrite \
  .

# Ensure all preserved canonical files win
restore_all

# Remove duplicate Flutter-generated MainActivity if package path differs
if [[ -f "$APP_DIR/android/app/src/main/kotlin/dev/aethermesh/aethermesh/MainActivity.kt" ]]; then
  rm -f "$APP_DIR/android/app/src/main/kotlin/dev/aethermesh/aethermesh/MainActivity.kt"
fi

# Align Android applicationId & namespace to dev.aethermesh
for gradle_file in "$APP_DIR/android/app/build.gradle.kts" "$APP_DIR/android/app/build.gradle"; do
  if [[ -f "$gradle_file" ]]; then
    sed -i.bak 's/dev\.aethermesh\.aethermesh/dev.aethermesh/g' "$gradle_file"
    rm -f "${gradle_file}.bak"
  fi
done

# Ensure Linux and Windows CMakeLists set BINARY_NAME to "aethermesh"
for cmake_file in "$APP_DIR/linux/CMakeLists.txt" "$APP_DIR/windows/CMakeLists.txt"; do
  if [[ -f "$cmake_file" ]]; then
    sed -i.bak 's/set(BINARY_NAME "[^"]*")/set(BINARY_NAME "aethermesh")/g' "$cmake_file"
    rm -f "${cmake_file}.bak"
  fi
done

echo "Bootstrapped Flutter platform(s): $PLATFORM"
