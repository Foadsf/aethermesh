# Contributing to AetherMesh

Thank you for contributing to AetherMesh.

## Development Workflow

1. Generate FFI bindings after modifying `crates/mesh-ffi/src/api.rs`:
   ```bash
   ./scripts/codegen.sh
   ```
2. Run Rust formatting, Clippy, and protocol simulator tests:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   # Also test the iOS `--no-default-features` configuration (and each
   # feature combination) — CI has a matrix job for this; Cargo.lock is
   # committed, so keep it up to date (`cargo update` / `cargo metadata`)
   # and never re-add it to `.gitignore`.
   cargo test -p mesh-ffi --no-default-features
   ```
3. Run Flutter formatting, static analysis, and widget tests:
   ```bash
   cd app
   flutter pub get
   dart format --output=none --set-exit-if-changed lib/main.dart test
   flutter analyze --fatal-infos
   flutter test
   ```

## Architectural Rules

- **Layer 1 (`mesh-core`) stays hardware-agnostic:** Never call OS Bluetooth or Wi-Fi APIs inside `mesh-core`.
- **Sanitized overlay egress:** Never serialize local LAN IP addresses, `known_lan_peers`, or clearnet identifiers onto Tor v3 or I2P streams.
- **No MAC-based identities:** Always identify peers by their Ed25519 public key (`NodeId`).
- **Keep the UI effortless:** Hide networking jargon behind clean visual link indicators and optional sheets.

## Licensing

All contributions are licensed under the Apache License, Version 2.0.
