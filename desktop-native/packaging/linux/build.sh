#!/usr/bin/env bash
# Native Linux build only. No sudo, downloads or publishing are performed by this script.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
cd "$root"
arch="$(uname -m)"
[[ "$(uname -s)" == Linux && "$arch" =~ ^(x86_64|aarch64)$ ]] || { echo 'Requires Linux x86_64 or aarch64' >&2; exit 2; }
: "${ACP_JOBS:=2}"
[[ "$ACP_JOBS" =~ ^[1-9][0-9]*$ ]] || { echo 'ACP_JOBS must be a positive integer' >&2; exit 2; }
build="$root/build/linux-desktop-v9-$arch"
mkdir -p "$build"
python3 "$root/desktop-native/tools/verify_engine_sources.py"
cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DAC_WITH_ZSTD=ON -DAC_XF_ENABLE_LZMA=ON
cmake --build "$build" --parallel "$ACP_JOBS"
ctest --test-dir "$build" --output-on-failure -j 1 | tee "$build/ctest-linux.log"
export CARGO_TARGET_DIR="$build/cargo-target"
export CARGO_BUILD_JOBS="$ACP_JOBS"
cargo build --locked --release --manifest-path "$root/desktop-native/Cargo.toml"
mkdir -p "$build/rust-integration"
ACP_GUI_TEST_ENGINE="$build/acompress" ACP_GUI_TEST_ROOT="$build/rust-integration" cargo test --release --locked --manifest-path "$root/desktop-native/Cargo.toml" -- --include-ignored | tee "$build/rust-test-linux.log"
python3 "$root/desktop-native/tools/verify_engine_sources.py"
python3 "$root/desktop-native/tools/package_linux.py" --engine "$build/acompress" --gui "$CARGO_TARGET_DIR/release/ac-desktop-native" "$@"
