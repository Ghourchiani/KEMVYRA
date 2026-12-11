# kemvyra-ffi

C ABI for [KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA): ML-KEM-768,
ML-DSA-65 and authenticated `.kvy` envelope encryption across a stable `extern
"C"` boundary.

This is the only KEMVYRA crate that uses `unsafe`, and only to move buffers
across the C boundary. Every exported function validates pointer/length pairs
before dereferencing, catches panics so unwinding never crosses into C, and
records a thread-local, library-owned error string on failure.

## Artifacts

Building the crate produces:

- `kemvyra_ffi.dll` / `libkemvyra_ffi.so` / `libkemvyra_ffi.dylib` (cdylib)
- `libkemvyra_ffi.a` (staticlib)
- `rlib` for Rust-side tests

The header is `include/kemvyra.h`. The contract is `docs/FFI-API.md`.

## Functions (v1)

```c
const char *kemvyra_version(void);
const char *kemvyra_last_error(void);

kemvyra_status kemvyra_kem_keygen(kemvyra_buffer *pk, kemvyra_buffer *sk);
kemvyra_status kemvyra_kem_encapsulate(const kemvyra_buffer *pk,
                                       kemvyra_buffer *ct, kemvyra_buffer *ss);
kemvyra_status kemvyra_kem_decapsulate(const kemvyra_buffer *sk,
                                       const kemvyra_buffer *ct, kemvyra_buffer *ss);
kemvyra_status kemvyra_encrypt(const kemvyra_buffer *plaintext,
                               const kemvyra_buffer *recipient_pk,
                               kemvyra_buffer *envelope);
kemvyra_status kemvyra_decrypt(const kemvyra_buffer *envelope,
                               const kemvyra_buffer *identity_sk,
                               kemvyra_buffer *plaintext);
kemvyra_status kemvyra_sign(const kemvyra_buffer *message,
                            const kemvyra_buffer *signing_sk,
                            kemvyra_buffer *signature);
kemvyra_status kemvyra_verify(const kemvyra_buffer *message,
                              const kemvyra_buffer *signature,
                              const kemvyra_buffer *public_key);
void kemvyra_free_buffer(kemvyra_buffer *buf);
```

## Example (C)

```c
#include "kemvyra.h"
#include <stdio.h>

int main(void) {
    kemvyra_buffer pk = {0}, sk = {0}, ct = {0}, ss = {0};
    if (kemvyra_kem_keygen(&pk, &sk) != KEMVYRA_OK) {
        fprintf(stderr, "%s\n", kemvyra_last_error());
        return 1;
    }
    if (kemvyra_kem_encapsulate(&pk, &ct, &ss) != KEMVYRA_OK) { /* ... */ }
    kemvyra_free_buffer(&pk);
    kemvyra_free_buffer(&sk);
    kemvyra_free_buffer(&ct);
    kemvyra_free_buffer(&ss);
    return 0;
}
```

The full runnable program is `examples/c/example.c`.

## Ownership rules

- Output buffers are allocated by Rust and must be freed exactly once with
  `kemvyra_free_buffer`. Always zero-initialize output buffers.
- Input buffers are borrowed for the duration of the call and never retained.
- `kemvyra_last_error()` is valid until the next call on the same thread.
- No `bool`, `String` or `Vec` crosses the boundary; only `kemvyra_buffer`.

## Security notes

- Panics are caught and mapped to `KEMVYRA_ERR_INTERNAL`.
- Error strings never contain key material.
- The FFI envelope functions use pqc mode; hybrid envelopes are produced by the
  Rust API or CLI.
- Not CMVP-validated. See `SECURITY.md` and `docs/SECURITY-LIMITATIONS.md`.

License: MIT OR Apache-2.0.
