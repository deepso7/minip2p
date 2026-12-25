#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 OUTPUT_LIBRARY" >&2
  exit 2
fi
if [[ "$(uname -sm)" != "Darwin arm64" ]]; then
  echo "build-blood-macos: only macOS arm64 is supported" >&2
  exit 1
fi

mkdir -p "$(dirname "$1")"
output="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
target=aarch64-apple-darwin
cd "$(dirname "$0")/.."

export MACOSX_DEPLOYMENT_TARGET=11.0
cargo build --release --locked --target "$target" -p minip2p-blood-cabi >&2
install -m 0644 "${CARGO_TARGET_DIR:-target}/$target/release/libminip2p_blood_cabi.a" "$output"
