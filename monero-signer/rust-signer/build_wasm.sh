#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

export RUSTFLAGS="--remap-path-prefix=${HOME}=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"

cargo build --release --target wasm32-unknown-unknown

WASM_OUT="target/wasm32-unknown-unknown/release/xmr_counter_wasm_signer.wasm"

if strings "$WASM_OUT" | grep -iE "home/|users/|hermes|ct102" >/dev/null; then
  echo "ERROR: Local path leak detected in compiled WASM binary!" >&2
  exit 1
fi

cp "$WASM_OUT" ../monero_2of3.wasm
cp "$WASM_OUT" ../../frontend/static/xmr/monero_2of3.wasm
echo "Clean WASM copied to ../monero_2of3.wasm and ../../frontend/static/xmr/monero_2of3.wasm ($(wc -c < ../monero_2of3.wasm) bytes raw)"
