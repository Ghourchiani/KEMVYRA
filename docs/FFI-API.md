# KEMVYRA C FFI API

> Status: **implemented, frozen at v1** (`crates/kemvyra-ffi`, header `kemvyra.h`). This document is the contract. ABI changes require a version bump and a `CHANGELOG.md` entry. Verified by `examples/c` (compile + run) and the `kemvyra-ffi` Rust tests.

## 1. Linking
- Build outputs: `libkemvyra_ffi.so` / `.dylib` / `kemvyra_ffi.dll` (cdylib) and `libkemvyra_ffi.a` (staticlib).
- Header: `crates/kemvyra-ffi/include/kemvyra.h`.
- C/C++ callers include the header and link the library. C11 or later recommended.

## 2. Error model
```c
typedef enum {
  KEMVYRA_OK = 0,
  KEMVYRA_ERR_NULL = 1,
  KEMVYRA_ERR_LENGTH = 2,
  KEMVYRA_ERR_AUTH = 3,
  KEMVYRA_ERR_FORMAT = 4,
  KEMVYRA_ERR_UNSUPPORTED = 5,
  KEMVYRA_ERR_IO = 6,
  KEMVYRA_ERR_INTERNAL = 7,
  KEMVYRA_ERR_STATE = 8,
  KEMVYRA_ERR_OVERFLOW = 9
} kemvyra_status;
```
- Every function returns `kemvyra_status` (or a value with a status out-param).
- `kemvyra_last_error()` returns a thread-local, library-owned, NUL-terminated string valid until the next FFI call on the same thread. It is informational; never contains secret material.
- Panics are caught at the boundary and mapped to `KEMVYRA_ERR_INTERNAL`; the process does not unwind into C.

## 3. Buffer ownership
```c
typedef struct { uint8_t *ptr; size_t len; } kemvyra_buffer;
```
- Output buffers are allocated by Rust and MUST be freed by `kemvyra_free_buffer(kemvyra_buffer *buf)` exactly once.
- Freeing sets `ptr = NULL`, `len = 0`; double-free is a no-op on a zeroed buffer but passing a garbage pointer is undefined. Callers must zero-initialize.
- Input buffers are caller-owned and never retained after the call returns.
- No Rust allocation crosses the boundary except via `kemvyra_buffer`.

## 4. Functions (v1)

```c
const char *kemvyra_version(void);

const char *kemvyra_last_error(void);

kemvyra_status kemvyra_kem_keygen(kemvyra_buffer *pk, kemvyra_buffer *sk);
kemvyra_status kemvyra_kem_encapsulate(const kemvyra_buffer *pk,
                                       kemvyra_buffer *ct,
                                       kemvyra_buffer *ss);
kemvyra_status kemvyra_kem_decapsulate(const kemvyra_buffer *sk,
                                       const kemvyra_buffer *ct,
                                       kemvyra_buffer *ss);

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

- All pointer/len pairs are validated: `ptr == NULL` with `len > 0` ⇒ `KEMVYRA_ERR_NULL`; `ptr != NULL` with `len == 0` is allowed for empty message where meaningful; length arithmetic checked.
- Keys and ciphertexts are validated (length, encoding, algorithm ID) before use.
- `kemvyra_version()` returns a static NUL-terminated string (no free).
- Thread safety: functions are reentrant with respect to caller data; global state is limited to the thread-local last error. Output buffers must not be shared between threads.

## 5. C example
`examples/c/example.c` demonstrates version → keygen → encrypt → decrypt → sign → verify → free. `examples/c/Makefile` builds it against the cdylib/staticlib. See `examples/c/README.md`.

## 6. ABI stability notes
- `kemvyra_buffer` layout is fixed; do not change without major version bump.
- Enum values are append-only; never reuse a numeric value.
- Function signatures are frozen for v1; new functions may be added.
- No `bool`, no Rust `String`/`Vec` across the boundary.
