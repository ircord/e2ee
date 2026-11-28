#!/usr/bin/env bash
# The wasm32 rung of the ladder: clippy for wasm32, the wasm tests under Node
# (shared test vectors included), the web and Node packages, and a live
# exchange between the wasm build and a native device.
#
# Usage: tools/wasm.sh [check|test|build|interop|all|bindgen-version]
#        (default: all; bindgen-version prints the wasm-bindgen version
#        Cargo.lock pins, which wasm-bindgen-cli must match)
#
# Runs directly when the wasm toolchain is installed (CI installs it: the
# wasm32-unknown-unknown target, wasm-bindgen-cli at the version Cargo.lock
# pins, and Node). Otherwise it runs itself inside the container built from
# tools/wasm.Dockerfile, so the host's Rust toolchain is never changed.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

bindgen_version() {
  awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3 }' Cargo.lock
}

if [ "${1:-}" = bindgen-version ]; then
  bindgen_version
  exit 0
fi

have_toolchain() {
  command -v wasm-bindgen >/dev/null 2>&1 &&
    command -v wasm-bindgen-test-runner >/dev/null 2>&1 &&
    command -v node >/dev/null 2>&1 &&
    rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown
}

if [ "${IRCORD_E2EE_IN_CONTAINER:-}" != 1 ] && ! have_toolchain; then
  version=$(bindgen_version)
  image="ircord-e2ee-wasm:$version-$(sha256sum tools/wasm.Dockerfile | cut -c1-12)"
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build -q --build-arg "WASM_BINDGEN_VERSION=$version" \
      -t "$image" -f tools/wasm.Dockerfile tools >/dev/null
  fi
  registry="${CARGO_HOME:-$HOME/.cargo}/registry"
  mkdir -p "$registry"
  exec docker run --rm --user "$(id -u):$(id -g)" \
    -e IRCORD_E2EE_IN_CONTAINER=1 -e HOME=/tmp \
    -e CARGO_TARGET_DIR=/src/target/container \
    -v "$root:/src" -v "$registry:/usr/local/cargo/registry" \
    -w /src "$image" tools/wasm.sh "$@"
fi

target_dir=${CARGO_TARGET_DIR:-$root/target}
wasm_out="$target_dir/wasm32-unknown-unknown/wasm-release/ircord_e2ee_wasm.wasm"

check() {
  cargo clippy -p ircord-e2ee -p ircord-e2ee-wasm --target wasm32-unknown-unknown \
    --all-targets --locked -- -D warnings
}

test_wasm() {
  CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ircord-e2ee-wasm --target wasm32-unknown-unknown --locked
}

build() {
  cargo build -p ircord-e2ee-wasm --target wasm32-unknown-unknown --profile wasm-release --locked
  wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir "$target_dir/pkg/web" "$wasm_out"
  wasm-bindgen --target nodejs --out-dir "$target_dir/pkg/node" "$wasm_out"
  echo "wasm package: $(du -k "$target_dir/pkg/web/ircord_e2ee_wasm_bg.wasm" | cut -f1) KiB"
}

interop() {
  [ -f "$target_dir/pkg/node/ircord_e2ee_wasm.js" ] || build
  cargo build -p ircord-e2ee-native --bin interop-peer --locked
  node crates/wasm/interop/interop.mjs "$target_dir/pkg/node" "$target_dir/debug/interop-peer"
}

case "${1:-all}" in
  check) check ;;
  test) test_wasm ;;
  build) build ;;
  interop) build && interop ;;
  all) check && test_wasm && build && interop ;;
  *) echo "usage: tools/wasm.sh [check|test|build|interop|all]" >&2; exit 2 ;;
esac
