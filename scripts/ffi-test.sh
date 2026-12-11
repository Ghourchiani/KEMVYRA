#!/usr/bin/env bash
# Build the KEMVYRA C ABI and run the C example against it.
#
# Used by the `ffi` Compose profile. Runs inside the dev image, where the Rust
# and C toolchains are both present.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "== cargo build --release -p kemvyra-ffi =="
cargo build --release -p kemvyra-ffi

echo "== compile and run examples/c =="
# `CARGO_TARGET_DIR` may point outside the tree (Compose profiles set it to a
# volume), so resolve the release profile dir instead of assuming
# ../../target/release.
TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
LIBDIR="${TARGET_DIR}/release"
echo "lib dir: ${LIBDIR}"
cd examples/c
make clean >/dev/null 2>&1 || true
make LIBDIR="${LIBDIR}"
LD_LIBRARY_PATH="${LIBDIR}:${LD_LIBRARY_PATH:-}" ./kemvyra-example

echo "== ffi integration smoke (Rust) =="
cd ../..
cargo test -p kemvyra-ffi
