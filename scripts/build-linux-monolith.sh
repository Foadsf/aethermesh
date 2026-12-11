#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
WORK_DIR="$ROOT_DIR/build/linux-monolith"
APPDIR="$WORK_DIR/AetherMesh.AppDir"
ARCH="$(uname -m)"
FLUTTER_ARCH="x64"
RUNTIME_NAME="runtime-x86_64"
if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
  ARCH="aarch64"
  FLUTTER_ARCH="arm64"
  RUNTIME_NAME="runtime-aarch64"
fi
OUT_BIN="$DIST_DIR/aethermesh-linux-${ARCH}.AppImage"
APPIMAGE_RUNTIME_TAG="${APPIMAGE_RUNTIME_TAG:-20251108}"
# AP-25: pinned SHA-256 of the AppImage type2-runtime for APPIMAGE_RUNTIME_TAG.
# Computed from the release artifacts at
# https://github.com/AppImage/type2-runtime/releases/download/20251108/.
# If APPIMAGE_RUNTIME_TAG is overridden, these pins must be updated to match
# (the script refuses to run with a mismatched tag — see the check below).
APPIMAGE_RUNTIME_SHA256_X86_64="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"
APPIMAGE_RUNTIME_SHA256_AARCH64="00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444"
if [[ "$APPIMAGE_RUNTIME_TAG" != "20251108" ]]; then
  echo "error: APPIMAGE_RUNTIME_TAG=$APPIMAGE_RUNTIME_TAG has no pinned SHA-256 in this script; update APPIMAGE_RUNTIME_SHA256_X86_64/AARCH64 first." >&2
  exit 1
fi
if [[ "$RUNTIME_NAME" == "runtime-aarch64" ]]; then
  APPIMAGE_RUNTIME_SHA256="$APPIMAGE_RUNTIME_SHA256_AARCH64"
else
  APPIMAGE_RUNTIME_SHA256="$APPIMAGE_RUNTIME_SHA256_X86_64"
fi

rm -rf "$WORK_DIR"
mkdir -p "$APPDIR/usr/bin" "$DIST_DIR"

# 1. Ensure FFI bindings and Linux Flutter runner exist
"$ROOT_DIR/scripts/codegen.sh"
"$ROOT_DIR/scripts/bootstrap-flutter-platforms.sh" linux

# 2. Build native Rust shared library (BlueZ + wpa_supplicant + QUIC + Tor + I2P core)
cd "$ROOT_DIR"
cargo build -p mesh-ffi --release

# 3. Build Flutter Linux release bundle
cd "$ROOT_DIR/app"
flutter config --enable-linux-desktop
flutter pub get
flutter build linux --release

# 4. Assemble AppDir from Flutter release bundle + Rust FFI library
cp -r "$ROOT_DIR/app/build/linux/${FLUTTER_ARCH}/release/bundle/"* "$APPDIR/usr/bin/"
mkdir -p "$APPDIR/usr/bin/lib"
cp "$ROOT_DIR/target/release/libmesh_ffi.so" "$APPDIR/usr/bin/lib/"

# 5. Write Cinnamon/Freedesktop desktop entry & minimal SVG icon
cat > "$APPDIR/aethermesh.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=AetherMesh
Comment=Cross-Platform P2P BLE, Wi-Fi, LAN, Tor & I2P Mesh
Exec=aethermesh
Icon=aethermesh
Categories=Network;InstantMessaging;
Terminal=false
StartupWMClass=aethermesh
EOF

cat > "$APPDIR/aethermesh.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <rect width="128" height="128" rx="28" fill="#0B0F14"/>
  <circle cx="64" cy="64" r="42" fill="none" stroke="#2DD4BF" stroke-width="4" opacity="0.35"/>
  <circle cx="64" cy="64" r="26" fill="none" stroke="#2DD4BF" stroke-width="5" opacity="0.7"/>
  <circle cx="64" cy="64" r="10" fill="#2DD4BF"/>
</svg>
EOF
ln -sf aethermesh.svg "$APPDIR/.DirIcon"

# 6. Write AppRun launcher (prefers Wayland, falls back smoothly to X11 on Linux Mint Cinnamon)
cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
set -e
HERE="$(dirname "$(readlink -f "$0")")"
export LD_LIBRARY_PATH="$HERE/usr/bin/lib:${LD_LIBRARY_PATH:-}"
export GDK_BACKEND="${GDK_BACKEND:-wayland,x11}"
exec "$HERE/usr/bin/aethermesh" "$@"
EOF
chmod +x "$APPDIR/AppRun"

# 7. Fetch static FUSE3-compatible AppImage type2-runtime (zero libfuse2 required)
# AP-25: the runtime is verified against its pinned SHA-256 before use, and a
# cached copy is re-verified (not trusted forever) — a stale or tampered
# cached runtime is re-downloaded instead of being baked into the AppImage.
RUNTIME="$ROOT_DIR/build/${RUNTIME_NAME}"
verify_runtime() {
  printf '%s  %s\n' "$APPIMAGE_RUNTIME_SHA256" "$RUNTIME" | sha256sum -c - >/dev/null 2>&1
}
if [[ -f "$RUNTIME" ]] && verify_runtime; then
  echo "Using cached AppImage runtime (SHA-256 verified): $RUNTIME"
else
  if [[ -f "$RUNTIME" ]]; then
    echo "Cached AppImage runtime failed SHA-256 verification; re-downloading: $RUNTIME" >&2
  fi
  curl -fsSL \
    "https://github.com/AppImage/type2-runtime/releases/download/${APPIMAGE_RUNTIME_TAG}/${RUNTIME_NAME}" \
    -o "$RUNTIME"
  if ! verify_runtime; then
    echo "error: downloaded AppImage runtime failed SHA-256 verification (expected $APPIMAGE_RUNTIME_SHA256)" >&2
    rm -f "$RUNTIME"
    exit 1
  fi
fi

# 8. Compress payload with zstd (required by static type2-runtime) and fuse into 1 monolithic binary
mksquashfs "$APPDIR" "$WORK_DIR/payload.squashfs" \
  -root-owned -noappend -comp zstd -Xcompression-level 12 -b 1M

cat "$RUNTIME" "$WORK_DIR/payload.squashfs" > "$OUT_BIN"
chmod +x "$OUT_BIN"

echo "Built monolithic Linux executable:"
ls -lh "$OUT_BIN"
