#!/usr/bin/env bash
# Linux/macOS reproducible contract build script (mirrors scripts/build-contract.ps1)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTRACT_DIR="$REPO_ROOT/contracts/immutable-web-container"
OUT_DIR="$REPO_ROOT/prebuilt"
OUT_WASM="$OUT_DIR/immutable_web_container.wasm"

CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
TMP_TARGET="$(mktemp -d)"
trap 'rm -rf "$TMP_TARGET"' EXIT

export CARGO_BUILD_RUSTFLAGS="--remap-path-prefix=$CARGO_DIR=/cargo --remap-path-prefix=$RUSTUP_DIR=/rustup --remap-path-prefix=$REPO_ROOT=/build"

echo "Running contract unit tests..."
cargo test --locked --manifest-path "$CONTRACT_DIR/Cargo.toml" --target-dir "$TMP_TARGET"

echo "Building reproducible WASM into fresh target dir..."
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path "$CONTRACT_DIR/Cargo.toml" --target-dir "$TMP_TARGET"

BUILT_WASM="$TMP_TARGET/wasm32-unknown-unknown/release/immutable_web_container.wasm"
for probe in "$CARGO_DIR" "$RUSTUP_DIR" "$REPO_ROOT" "${HOME:-/nonexistent}"; do
  if grep -qaF -- "$probe" "$BUILT_WASM"; then
    echo "REFUSING: compiled WASM leaks build-machine path '$probe'" >&2
    exit 1
  fi
done
if grep -qaE -- '/(home|Users)/[A-Za-z0-9._-]+/' "$BUILT_WASM"; then
  echo "REFUSING: compiled WASM contains an unremapped home-directory path." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
cp "$BUILT_WASM" "$OUT_WASM"
echo "Reproducible WASM verified and written to: $OUT_WASM ($(wc -c < "$OUT_WASM") bytes)"
