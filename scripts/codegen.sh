#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v flutter_rust_bridge_codegen >/dev/null 2>&1; then
  echo "error: flutter_rust_bridge_codegen not found on PATH." >&2
  echo "Install with: cargo install --locked flutter_rust_bridge_codegen@2.13.0" >&2
  exit 1
fi

flutter_rust_bridge_codegen generate
echo "Generated Rust <-> Dart FFI bindings cleanly."
