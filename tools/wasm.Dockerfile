# Toolchain for the wasm32 build and its tests: the Rust target,
# wasm-bindgen's test runner, and Node to run the tests in.
# Built and run by tools/wasm.sh; CI installs the same pieces directly.
FROM rust:1.99.1

# tools/wasm.sh passes the version Cargo.lock pins.
ARG WASM_BINDGEN_VERSION

RUN rustup target add wasm32-unknown-unknown \
 && rustup component add clippy rustfmt \
 && apt-get update \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}/wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
    | tar -xz -C /usr/local/bin --strip-components=1 \
      "wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl/wasm-bindgen" \
      "wasm-bindgen-${WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl/wasm-bindgen-test-runner" \
 && chmod -R a+rwX /usr/local/cargo
