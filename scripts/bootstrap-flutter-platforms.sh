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

# Register RadioBridge.swift inside generated iOS Runner.xcodeproj if present
PBXPROJ="$APP_DIR/ios/Runner.xcodeproj/project.pbxproj"
if [[ -f "$PBXPROJ" ]] && ! grep -q "RadioBridge.swift" "$PBXPROJ"; then
  python3 - "$PBXPROJ" <<'PY'
import pathlib, re, secrets, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text()

def random_object_id():
    """AP-24: a random 24-hex-char Xcode object ID that does not already
    occur in the project (the old code used two fixed constants that could
    collide with an ID in a regenerated project)."""
    while True:
        candidate = secrets.token_hex(12).upper()
        if candidate not in txt:
            return candidate

build_id = random_object_id()
file_id = random_object_id()

def must_replace(old, new, what):
    """AP-24: every pbxproj edit must actually change the text. The old code
    wrote the file unconditionally, so a Flutter format change could leave a
    half-edited project behind with no diagnostic."""
    global txt
    if old not in txt:
        print(f"error: pbxproj edit failed: {what}: pattern not found in {p}", file=sys.stderr)
        sys.exit(1)
    txt = txt.replace(old, new, 1)

must_replace(
    "/* Begin PBXBuildFile section */\n",
    f"/* Begin PBXBuildFile section */\n\t\t{build_id} /* RadioBridge.swift in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* RadioBridge.swift */; }};\n",
    "PBXBuildFile entry for RadioBridge.swift",
)
must_replace(
    "/* Begin PBXFileReference section */\n",
    f"/* Begin PBXFileReference section */\n\t\t{file_id} /* RadioBridge.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = RadioBridge.swift; sourceTree = \"<group>\"; }};\n",
    "PBXFileReference entry for RadioBridge.swift",
)

def must_resub(pattern, repl, what):
    global txt
    new_txt, n = re.subn(pattern, repl, txt, count=1)
    if n == 0:
        print(f"error: pbxproj edit failed: {what}: pattern not found in {p}", file=sys.stderr)
        sys.exit(1)
    txt = new_txt

must_resub(
    r"([A-F0-9]{24} /\* AppDelegate\.swift \*/,)",
    rf"\1\n\t\t\t\t{file_id} /* RadioBridge.swift */,",
    "Runner group child for RadioBridge.swift",
)
must_resub(
    r"([A-F0-9]{24} /\* AppDelegate\.swift in Sources \*/,)",
    rf"\1\n\t\t\t\t{build_id} /* RadioBridge.swift in Sources */,",
    "Sources build phase entry for RadioBridge.swift",
)
p.write_text(txt)
print("Registered RadioBridge.swift in project.pbxproj (build id "
      f"{build_id}, file id {file_id})")
PY
fi

echo "Bootstrapped Flutter platform(s): $PLATFORM"
