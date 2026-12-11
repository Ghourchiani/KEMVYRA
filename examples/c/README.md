# KEMVYRA C example

A complete C11 program against the KEMVYRA v1 C ABI. It generates an ML-KEM-768
keypair, encapsulates and decapsulates, encrypts and decrypts a `.kvy` envelope,
signs a message and frees every buffer.

## Build

From this directory:

```text
cargo build --release -p kemvyra-ffi
make
./kemvyra-example
```

On Windows with MSVC or `clang`, `make` works under Git Bash / MSYS2. Without
`make`:

```powershell
cargo build --release -p kemvyra-ffi
cc -std=c11 -Wall -Wextra -O2 -I../../crates/kemvyra-ffi/include `
   example.c -L../../target/release -lkemvyra_ffi -o kemvyra-example.exe
$env:PATH = "$PWD\..\..\target\release;$env:PATH"
.\kemvyra-example.exe
```

## What it demonstrates

- `kemvyra_version` and `kemvyra_last_error` usage.
- `kemvyra_kem_keygen` → `kemvyra_kem_encapsulate` → `kemvyra_kem_decapsulate`
  with a shared-secret equality check.
- `kemvyra_encrypt` → `kemvyra_decrypt` roundtrip with plaintext comparison.
- `kemvyra_sign` producing a 3309-byte ML-DSA-65 signature.
- `kemvyra_free_buffer` on every output buffer.

Verification with `kemvyra_verify` needs the matching verifying key; the Rust
tests and the CLI cover that path end to end (see `docs/FFI-API.md` Section 5).

## Notes

- Output buffers are Rust-allocated and must be freed exactly once.
- Input buffers are borrowed and never retained.
- The FFI envelope functions use pqc mode. Hybrid envelopes come from the Rust
  API or CLI.
