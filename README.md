# AetherMesh

**Cross-platform, hardware- and vendor-agnostic peer-to-peer mesh network** bridging Bluetooth Low Energy (BLE), routerless P2P Wi-Fi, local infrastructure Wi-Fi/LAN, Tor v3 Onion Services, and I2P Garlic routing into a single end-to-end encrypted mesh.

Zero servers. Zero accounts. Zero mandatory routers. Single portable binaries for every major OS and architecture.

---

## Unified 6-Tier Transport Stack

| Priority | Transport | Infrastructure | Backing Stack | Role in the Mesh |
|---|---|---|---|---|
| **1. Local LAN / Router** | Dual-stack QUIC (IPv4/IPv6) | Router, modem, AP, extender, switch | `quinn` + `mdns-sd` + UDP multicast/broadcast + PEX | Full-speed local links without dropping internet |
| **2. Routerless P2P Wi-Fi** | QUIC over NAN / Direct / SoftAP | None | Native OS APIs + `quinn` | High-speed offline bulk links & DTN bridge hopping |
| **3. BLE GATT Mesh** | Dual-role Central + Peripheral | None | Native OS BLE (`RadioBridge.kt` / `.swift` / `bluer`) | Always-on control plane, offline messaging, Wi-Fi handoff |
| **4. Direct WAN P2P** *(opt-in)* | Hole-punched QUIC | Internet | `iroh` (`--features wan-direct`, off in Private mode) | Low-latency direct internet P2P |
| **5. Tor v3 Overlay** | Bidirectional Onion Streams | Internet | Embedded `arti-client` + `tor-hsservice` | NAT-free, censorship-resistant global mesh |
| **6. I2P Garlic Overlay** | SAMv3 Streaming over NTCP2/SSU2 | Internet | Embedded `emissary-core` + `yosemite` | Fully decentralized NetDB, resilient against Tor blocks |

### Privacy & Security Guarantees

- **Serverless identity:** Ed25519 keypair + X25519 Noise static key generated locally on first launch (`identity.bin`, `0600`). Peers are never identified by hardware MAC addresses.
- **End-to-end encryption:** Direct messages use forward-secret `Noise_XX_25519_ChaChaPoly_BLAKE2s` sessions; every envelope is Ed25519-signed over canonical fields (excluding per-hop mutable TTL). Intermediate relay nodes cannot read direct traffic.
- **Sanitized anonymous egress:** Beacons sent over Tor v3 or I2P strip `lan_addrs`, `known_lan_peers`, and clearnet `iroh_id`. Local beacons are never relayed onto anonymous overlays.
- **Content-addressed file transfers:** Files are chunked and verified end-to-end with BLAKE3.

---

## Architecture

```text
aethermesh/
├── Cargo.toml                     # Rust workspace root (optimized release profile)
├── flutter_rust_bridge.yaml       # FRB v2 codegen configuration
├── crates/
│   ├── mesh-core/                 # Layer 1: wire, Ed25519+Noise XX, DTN engine, QUIC, LAN, Tor, I2P
│   ├── mesh-transports/           # Layer 2 (Desktop): Linux BlueZ/wpa_supplicant + Windows WinRT
│   ├── mesh-ffi/                  # Layer 3: flutter_rust_bridge v2 async stream & command API
│   └── mesh-cli/                  # Headless Linux/POSIX CLI & daemon (`aethermesh-cli`) for SBCs/bots
├── tools/
│   └── win-monolith/              # 100% FLOSS pure-Rust Windows portable SFX bundler
├── app/                           # Layer 4: Adaptive touch-first Android & desktop Flutter GUI
│   ├── lib/main.dart              # Responsive single-column mobile / two-pane desktop UI
│   ├── android/                   # FIFO BLE GATT + WifiAware + WifiP2p GO + MulticastLock + Service
│   ├── ios/                       # Dual-role CoreBluetooth + iOS 26 WiFiAware + NEHotspot
│   └── macos/                     # Bonjour + Bluetooth permissions
├── scripts/                       # Codegen, Flutter platform bootstrap, APK & Linux monolith scripts
└── .github/workflows/             # CI verification + 7-target monolithic Release pipeline
```

### Shared Protocol Constants

- **BLE Service UUID:** `7A4E0001-9F1C-4B2A-8C3D-E1F2A3B4C5D6`
- **BLE RX Characteristic (Write Without Response):** `7A4E0002-9F1C-4B2A-8C3D-E1F2A3B4C5D6`
- **BLE TX Characteristic (Notify):** `7A4E0003-9F1C-4B2A-8C3D-E1F2A3B4C5D6`
- **Wi-Fi Aware / Bonjour Service:** `_aethermesh._udp`
- **QUIC ALPN / Port:** `aethermesh/1` on UDP `41777`
- **LAN Multicast / Broadcast Beacon:** `239.255.77.77:41778`

---

## Portable & Monolithic Releases

Every `v*.*.*` Git tag builds and attests binaries for all major targets via GitHub Actions:

| Platform & Arch | Output Artifact | Transports Bundled |
|---|---|---|
| Linux x86_64 (Mint, Ubuntu 22.04+, Debian 12+, Fedora, Arch) | `aethermesh-linux-x86_64.AppImage` (static FUSE3 `type2-runtime`, zstd, zero `libfuse2`) | BLE + P2P Wi-Fi + LAN + Tor v3 + I2P |
| Linux ARM64 (Raspberry Pi OS, Radxa, Asahi) | `aethermesh-linux-aarch64.AppImage` | BLE + P2P Wi-Fi + LAN + Tor v3 + I2P |
| Android (Universal + Split ABIs) | `aethermesh-android-universal.apk` + `arm64-v8a` / `armeabi-v7a` / `x86_64` | BLE + Wi-Fi Aware/Direct + LAN + Tor v3 + I2P *(64-bit)*; Tor v3 *(32-bit `armeabi-v7a`)* |
| Windows x86_64 | `aethermesh-windows-x86_64-portable.exe` + `.zip` | P2P Wi-Fi Legacy AP + LAN + Tor v3 + I2P |
| Windows ARM64 | `aethermesh-windows-arm64-portable.exe` + `.zip` | P2P Wi-Fi Legacy AP + LAN + Tor v3 + I2P |
| macOS Universal (Apple Silicon + Intel) | `aethermesh-macos-universal.dmg` | BLE + LAN + Tor v3 + I2P |
| iOS ARM64 (sideloadable) | `aethermesh-ios-arm64-unsigned.ipa` | BLE + iOS 26 Wi-Fi Aware + SoftAP + LAN *(embedded Tor/I2P pending upstream iOS `libc` fixes in `sysinfo`/`netdev`)* |

### Verifying Release Binaries

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify aethermesh-linux-x86_64.AppImage --repo Foadsf/aethermesh
```

---

## Platform Setup Notes

### Linux (including Linux Mint Cinnamon)

1. Make executable and run directly (double-click in Nemo or run in terminal):
   ```bash
   chmod +x aethermesh-linux-x86_64.AppImage
   ./aethermesh-linux-x86_64.AppImage
   ```
   In containers without `/dev/fuse`, pass `--appimage-extract-and-run`.
2. Grant non-root BlueZ & `wpa_supplicant` D-Bus access:
   ```bash
   sudo usermod -aG bluetooth,netdev "$USER"
   ```
3. If `ufw` is enabled, allow local mesh discovery & QUIC on your LAN:
   ```bash
   sudo ufw allow in proto udp to any port 41777 comment 'AetherMesh QUIC'
   sudo ufw allow in proto udp to any port 41778 comment 'AetherMesh LAN beacon'
   sudo ufw allow in proto udp to any port 5353  comment 'AetherMesh mDNS'
   ```

Persistent state (`.onion` key, I2P NetDB/destination, `identity.bin`, `peers.json`) is stored under `$XDG_DATA_HOME/aethermesh` (default `~/.local/share/aethermesh`).

---

## Building From Source

### Prerequisites (Debian / Ubuntu / Linux Mint)

```bash
sudo apt update && sudo apt install -y \
  clang cmake ninja-build pkg-config \
  libgtk-3-dev liblzma-dev libdbus-1-dev \
  squashfs-tools curl

cargo install --locked flutter_rust_bridge_codegen@2.13.0 cargo-ndk
```

### Generate FFI Bindings & Test Core

```bash
./scripts/codegen.sh
cargo test --workspace
```

### Headless Linux CLI & Daemon (`aethermesh-cli` for x86-64 & aarch64 SBCs)

Build the headless CLI/daemon (works on x86-64 desktops and aarch64 SBCs such as Radxa Dragon Q6A):

```bash
# Full stack (LAN QUIC + BLE + Tor v3 + I2P)
cargo build -p mesh-cli --release

# Lightweight headless build (LAN QUIC + Tor v3, zero D-Bus/OpenSSL deps)
cargo build -p mesh-cli --release --no-default-features --features tor
```

Run the persistent daemon (with verbose logging via `-v`/`-vv`, `--log-level`, or `AETHERMESH_LOG=debug`):

```bash
aethermesh-cli -v daemon --alias q6a-bot --tor
```

Send messages, pipe command output, or stream replies as NDJSON:

```bash
# Broadcast to mesh room (reads text from argument or piped stdin)
aethermesh-cli send --channel nearby "SBC health check OK"
~/grok-mvp/bin/q6a-report | aethermesh-cli send --channel nearby --stdin

# End-to-end encrypted direct message to a peer alias or hex ID prefix
aethermesh-cli send --to foad-phone "Alert: NVMe temp 68C"

# Stream incoming messages as NDJSON (or wait for one reply with timeout)
aethermesh-cli listen --json
aethermesh-cli listen --json --once --timeout 60

# Inspect status, peers, or shareable aether:// invite URI (for Android QR/Add Peer)
aethermesh-cli status --json
aethermesh-cli peers --json
aethermesh-cli invite
aethermesh-cli connect 192.168.1.42:41777
```

### Build Monolithic Linux Executable or Android APKs

```bash
./scripts/build-linux-monolith.sh
./scripts/build-android-apk.sh
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
