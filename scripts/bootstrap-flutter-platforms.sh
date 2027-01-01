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

# Flutter's template asks for an 8 GB Gradle heap, which pushes a 16 GB laptop into swap.
if [[ -f "$APP_DIR/android/gradle.properties" ]]; then
  sed -i.bak -e 's/-Xmx8G/-Xmx3G/' -e 's/MaxMetaspaceSize=4G/MaxMetaspaceSize=1G/' "$APP_DIR/android/gradle.properties"
  rm -f "$APP_DIR/android/gradle.properties.bak"
fi

# Align Android applicationId & namespace to dev.aethermesh and inject FLOSS ZXing QR dependency
for gradle_file in "$APP_DIR/android/app/build.gradle.kts" "$APP_DIR/android/app/build.gradle"; do
  if [[ -f "$gradle_file" ]]; then
    sed -i.bak 's/dev\.aethermesh\.aethermesh/dev.aethermesh/g' "$gradle_file"
    rm -f "${gradle_file}.bak"
    if ! grep -q "zxing-android-embedded" "$gradle_file"; then
      if [[ "$gradle_file" == *.kts ]]; then
        cat >> "$gradle_file" <<'EOF'

dependencies {
    // Pure FLOSS Apache-2.0 QR scanner (zero Google Play Services / MLKit)
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
EOF
      else
        cat >> "$gradle_file" <<'EOF'

dependencies {
    // Pure FLOSS Apache-2.0 QR scanner (zero Google Play Services / MLKit)
    implementation 'com.journeyapps:zxing-android-embedded:4.3.0'
}
EOF
      fi
    fi
  fi
done

# Ensure Linux and Windows CMakeLists set BINARY_NAME to "aethermesh"
for cmake_file in "$APP_DIR/linux/CMakeLists.txt" "$APP_DIR/windows/CMakeLists.txt"; do
  if [[ -f "$cmake_file" ]]; then
    sed -i.bak 's/set(BINARY_NAME "[^"]*")/set(BINARY_NAME "aethermesh")/g' "$cmake_file"
    rm -f "${cmake_file}.bak"
  fi
done

# Register RadioBridge.swift inside generated iOS Runner.xcodeproj if present
PBXPROJ="$APP_DIR/ios/Runner.xcodeproj/project.pbxproj"
if [[ -f "$PBXPROJ" ]] && ! grep -q "RadioBridge.swift" "$PBXPROJ"; then
  python3 - "$PBXPROJ" <<'PY'
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text()
build_id = "A7E400011234567890ABCDEF"
file_id  = "A7E400021234567890ABCDEF"

txt = txt.replace(
    "/* Begin PBXBuildFile section */\n",
    f"/* Begin PBXBuildFile section */\n\t\t{build_id} /* RadioBridge.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* RadioBridge.swift */; }};\n",
    1,
)
txt = txt.replace(
    "/* Begin PBXFileReference section */\n",
    f"/* Begin PBXFileReference section */\n\t\t{file_id} /* RadioBridge.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = RadioBridge.swift; sourceTree = \"<group>\"; }};\n",
    1,
)
txt = re.sub(
    r"([A-F0-9]{24} /\* AppDelegate\.swift \*/,)",
    rf"\1\n\t\t\t\t{file_id} /* RadioBridge.swift */,",
    txt,
    count=1,
)
txt = re.sub(
    r"([A-F0-9]{24} /\* AppDelegate\.swift in Sources \*/,)",
    rf"\1\n\t\t\t\t{build_id} /* RadioBridge.swift in Sources */,",
    txt,
    count=1,
)
p.write_text(txt)
PY
fi

echo "Bootstrapped Flutter platform(s): $PLATFORM"
