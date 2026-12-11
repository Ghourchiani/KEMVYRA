//! C ABI for KEMVYRA.
//!
//! This is the only crate that uses `unsafe`, and only to move buffers across
//! the C boundary. Every exported function:
//!
//! 1. validates every pointer/length pair before dereferencing,
//! 2. catches panics so unwinding never crosses into C,
//! 3. records a thread-local, library-owned error string on failure.
//!
//! The contract is specified in `docs/FFI-API.md` and `include/kemvyra.h`.
//!
//! # Ownership
//! Output buffers are allocated by Rust and must be freed exactly once with
//! [`kemvyra_free_buffer`]. Input buffers are borrowed and never retained.
//!
//! # Example (C)
//! ```c
//! kemvyra_buffer pk = {0}, sk = {0}, ct = {0}, ss = {0};
//! if (kemvyra_kem_keygen(&pk, &sk) != KEMVYRA_OK) { /* see kemvyra_last_error() */ }
//! kemvyra_kem_encapsulate(&pk, &ct, &ss);
//! kemvyra_free_buffer(&pk); kemvyra_free_buffer(&sk);
//! kemvyra_free_buffer(&ct); kemvyra_free_buffer(&ss);
//! ```

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::cell::RefCell;
use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use kemvyra_core::{EnvelopeConfig, Error, Mode};
use kemvyra_encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use zeroize::Zeroize;

/// `KEMVYRA_OK`.
pub const KEMVYRA_OK: i32 = 0;
/// A required pointer was null or a pointer/length pair was inconsistent.
pub const KEMVYRA_ERR_NULL: i32 = 1;
/// A buffer had an invalid length for the operation.
pub const KEMVYRA_ERR_LENGTH: i32 = 2;
/// Authentication failed (AEAD tag, signature, or wrong password).
pub const KEMVYRA_ERR_AUTH: i32 = 3;
/// Input was not a valid KEMVYRA encoding.
pub const KEMVYRA_ERR_FORMAT: i32 = 4;
/// Unsupported version, algorithm or suite.
pub const KEMVYRA_ERR_UNSUPPORTED: i32 = 5;
/// An I/O operation failed.
pub const KEMVYRA_ERR_IO: i32 = 6;
/// An internal error or a caught panic.
pub const KEMVYRA_ERR_INTERNAL: i32 = 7;
/// The call was made in an invalid state.
pub const KEMVYRA_ERR_STATE: i32 = 8;
/// A length computation overflowed.
pub const KEMVYRA_ERR_OVERFLOW: i32 = 9;

/// Borrowed or owned byte buffer exchanged with C.
///
/// Layout is frozen for v1; `sizeof(kemvyra_buffer) == 2 * sizeof(size_t)` on
/// typical platforms (pointer + length).
#[repr(C)]
#[derive(Debug)]
pub struct kemvyra_buffer {
    /// Pointer to the first byte, or null for an empty buffer.
    pub ptr: *mut u8,
    /// Number of bytes.
    pub len: usize,
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").expect("no interior NUL"));
}

fn set_last_error(message: &str) {
    let sanitized: String = message
        .chars()
        .map(|c| if c == '\0' { '?' } else { c })
        .collect();
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new(sanitized).unwrap_or_else(|_| CString::default());
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::default();
    });
}

fn status_for(error: &Error) -> i32 {
    match error {
        Error::AuthenticationFailed | Error::KeyProtection => KEMVYRA_ERR_AUTH,
        Error::InvalidKey(_)
        | Error::InvalidCiphertext(_)
        | Error::InvalidFormat(_)
        | Error::Serialization(_) => KEMVYRA_ERR_FORMAT,
        Error::UnsupportedVersion(_) | Error::UnsupportedAlgorithm(_) => KEMVYRA_ERR_UNSUPPORTED,
        Error::Io(_) => KEMVYRA_ERR_IO,
        Error::AlreadyExists(_) => KEMVYRA_ERR_STATE,
        Error::Crypto(_) | Error::Internal(_) => KEMVYRA_ERR_INTERNAL,
        _ => KEMVYRA_ERR_INTERNAL,
    }
}

/// Run `body`, mapping errors and panics to a status code.
fn guard<F: FnOnce() -> std::result::Result<i32, Error>>(body: F) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(code)) => code,
        Ok(Err(error)) => {
            set_last_error(&error.to_string());
            status_for(&error)
        }
        Err(_) => {
            set_last_error("internal panic caught at the C boundary");
            KEMVYRA_ERR_INTERNAL
        }
    }
}

/// Validate an input buffer and return a slice borrowed for the call.
///
/// # Safety
/// `buf` must point to a readable `kemvyra_buffer` for the duration of the call.
unsafe fn input<'a>(buf: *const kemvyra_buffer) -> std::result::Result<&'a [u8], Error> {
    if buf.is_null() {
        return Err(Error::InvalidFormat("null buffer pointer".into()));
    }
    // SAFETY: caller guarantees `buf` is readable per the C contract.
    let buffer = unsafe { &*buf };
    if buffer.ptr.is_null() {
        if buffer.len == 0 {
            return Ok(&[]);
        }
        return Err(Error::InvalidKey(
            "null data pointer with non-zero length".into(),
        ));
    }
    if buffer.len == 0 {
        return Ok(&[]);
    }
    // SAFETY: non-null pointer with non-zero length, caller-owned for this call.
    Ok(unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) })
}

/// Check that an output slot is writable.
///
/// # Safety
/// `out` must be null or point to a writable `kemvyra_buffer`.
unsafe fn check_out(out: *mut kemvyra_buffer) -> std::result::Result<(), Error> {
    if out.is_null() {
        return Err(Error::InvalidFormat("null output buffer pointer".into()));
    }
    Ok(())
}

/// Move `bytes` into a caller-provided output buffer.
///
/// # Safety
/// `out` must be a validated, writable output slot.
unsafe fn write_out(out: *mut kemvyra_buffer, bytes: Vec<u8>) -> i32 {
    let len = bytes.len();
    if len == 0 {
        // SAFETY: checked by the caller.
        unsafe {
            (*out).ptr = ptr::null_mut();
            (*out).len = 0;
        }
        return KEMVYRA_OK;
    }
    let mut boxed = bytes.into_boxed_slice();
    let raw = boxed.as_mut_ptr();
    let capacity = boxed.len();
    std::mem::forget(boxed);
    // SAFETY: checked by the caller.
    unsafe {
        (*out).ptr = raw;
        (*out).len = capacity;
    }
    KEMVYRA_OK
}

/// Return the library version as a static NUL-terminated string.
///
/// The pointer is valid for the lifetime of the process; do not free it.
#[unsafe(no_mangle)]
pub extern "C" fn kemvyra_version() -> *const c_char {
    // A single static string; `CStr`-safe because it contains no interior NUL.
    static VERSION: &str = concat!("kemvyra-ffi ", env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr().cast()
}

/// Return the thread-local last error message.
///
/// The pointer is valid until the next KEMVYRA call on this thread; do not free.
#[unsafe(no_mangle)]
pub extern "C" fn kemvyra_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// Generate an ML-KEM-768 keypair.
///
/// `pk` receives 1184 bytes; `sk` receives the 64-byte seed.
///
/// # Safety
/// `pk` and `sk` must be non-null, writable `kemvyra_buffer` pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_kem_keygen(
    pk: *mut kemvyra_buffer,
    sk: *mut kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        unsafe { check_out(pk)? };
        // SAFETY: caller contract.
        unsafe { check_out(sk)? };
        let keys = kemvyra_kem::kem_keygen();
        // SAFETY: validated above.
        unsafe { write_out(pk, keys.public) };
        // SAFETY: validated above.
        unsafe { write_out(sk, keys.secret.to_vec()) };
        Ok(KEMVYRA_OK)
    })
}

/// Encapsulate a shared secret against an ML-KEM-768 public key.
///
/// `ct` receives 1088 bytes; `ss` receives 32 bytes.
///
/// # Safety
/// `pk` must be readable; `ct` and `ss` must be non-null, writable slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_kem_encapsulate(
    pk: *const kemvyra_buffer,
    ct: *mut kemvyra_buffer,
    ss: *mut kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let public = unsafe { input(pk)? };
        // SAFETY: caller contract.
        unsafe { check_out(ct)? };
        // SAFETY: caller contract.
        unsafe { check_out(ss)? };
        let (ciphertext, secret) = kemvyra_kem::ml_kem::encapsulate(public)?;
        // SAFETY: validated above.
        unsafe { write_out(ct, ciphertext) };
        // SAFETY: validated above.
        unsafe { write_out(ss, secret.to_vec()) };
        Ok(KEMVYRA_OK)
    })
}

/// Decapsulate an ML-KEM-768 shared secret.
///
/// `ss` receives 32 bytes. Invalid ciphertexts use ML-KEM implicit rejection;
/// authenticity is only proven by the AEAD that consumes the secret.
///
/// # Safety
/// `sk` and `ct` must be readable; `ss` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_kem_decapsulate(
    sk: *const kemvyra_buffer,
    ct: *const kemvyra_buffer,
    ss: *mut kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let secret = unsafe { input(sk)? };
        // SAFETY: caller contract.
        let ciphertext = unsafe { input(ct)? };
        // SAFETY: caller contract.
        unsafe { check_out(ss)? };
        let shared = kemvyra_kem::ml_kem::decapsulate(secret, ciphertext)?;
        // SAFETY: validated above.
        unsafe { write_out(ss, shared.to_vec()) };
        Ok(KEMVYRA_OK)
    })
}

/// Encrypt `plaintext` into a `.kvy` envelope for an ML-KEM-768 public key.
///
/// v1 uses pqc mode (ML-KEM-768 + AES-256-GCM). Hybrid envelopes are produced
/// by the CLI or the Rust API.
///
/// # Safety
/// `plaintext` and `recipient_pk` must be readable; `envelope` must be a
/// non-null, writable slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_encrypt(
    plaintext: *const kemvyra_buffer,
    recipient_pk: *const kemvyra_buffer,
    envelope: *mut kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let message = unsafe { input(plaintext)? };
        // SAFETY: caller contract.
        let public = unsafe { input(recipient_pk)? };
        // SAFETY: caller contract.
        unsafe { check_out(envelope)? };
        let recipient = RecipientPublic::pqc(public.to_vec())?;
        let (bytes, _info) = encrypt_bytes(message, &recipient, EnvelopeConfig::default())?;
        // SAFETY: validated above.
        unsafe { write_out(envelope, bytes) };
        Ok(KEMVYRA_OK)
    })
}

/// Decrypt a pqc-mode `.kvy` envelope with an ML-KEM-768 secret seed.
///
/// # Safety
/// `envelope` and `identity_sk` must be readable; `plaintext` must be a
/// non-null, writable slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_decrypt(
    envelope: *const kemvyra_buffer,
    identity_sk: *const kemvyra_buffer,
    plaintext: *mut kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let bytes = unsafe { input(envelope)? };
        // SAFETY: caller contract.
        let secret = unsafe { input(identity_sk)? };
        // SAFETY: caller contract.
        unsafe { check_out(plaintext)? };
        let identity = IdentitySecret::new(
            Mode::Pqc,
            zeroize::Zeroizing::new(secret.to_vec()),
            zeroize::Zeroizing::new(Vec::new()),
        )?;
        let (output, _info) = decrypt_bytes(bytes, &identity)?;
        // SAFETY: validated above.
        unsafe { write_out(plaintext, output) };
        Ok(KEMVYRA_OK)
    })
}

/// Sign a message with a 32-byte ML-DSA-65 signing seed.
///
/// `signature` receives 3309 bytes.
///
/// # Safety
/// `message` and `signing_sk` must be readable; `signature` must be a non-null,
/// writable slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_sign(
    message: *const kemvyra_buffer,
    signing_sk: *const kemvyra_buffer,
    signature: *mut kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let data = unsafe { input(message)? };
        // SAFETY: caller contract.
        let secret = unsafe { input(signing_sk)? };
        // SAFETY: caller contract.
        unsafe { check_out(signature)? };
        let sig = kemvyra_signatures::sign(secret, data)?;
        // SAFETY: validated above.
        unsafe { write_out(signature, sig) };
        Ok(KEMVYRA_OK)
    })
}

/// Verify an ML-DSA-65 signature.
///
/// Returns `KEMVYRA_ERR_AUTH` when the signature is invalid for this message
/// and key; malformed inputs return a format error instead.
///
/// # Safety
/// All three pointers must reference readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_verify(
    message: *const kemvyra_buffer,
    signature: *const kemvyra_buffer,
    public_key: *const kemvyra_buffer,
) -> i32 {
    guard(|| {
        // SAFETY: caller contract.
        let data = unsafe { input(message)? };
        // SAFETY: caller contract.
        let sig = unsafe { input(signature)? };
        // SAFETY: caller contract.
        let public = unsafe { input(public_key)? };
        kemvyra_signatures::verify(public, data, sig)?;
        Ok(KEMVYRA_OK)
    })
}

/// Release a buffer allocated by this library.
///
/// Safe to call on a zeroed buffer. Passing a pointer not returned by this
/// library is undefined behavior.
///
/// # Safety
/// `buf` must be null or point to a `kemvyra_buffer` previously filled by a
/// KEMVYRA function that has not already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kemvyra_free_buffer(buf: *mut kemvyra_buffer) {
    if buf.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let buffer = unsafe { &mut *buf };
    if !buffer.ptr.is_null() && buffer.len > 0 {
        // SAFETY: the pointer came from `Box<[u8]>` with capacity == len.
        let mut owned = unsafe { Vec::from_raw_parts(buffer.ptr, buffer.len, buffer.len) };
        owned.as_mut_slice().zeroize();
    }
    buffer.ptr = ptr::null_mut();
    buffer.len = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> kemvyra_buffer {
        kemvyra_buffer {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }

    unsafe fn as_slice(buffer: &kemvyra_buffer) -> &[u8] {
        if buffer.ptr.is_null() || buffer.len == 0 {
            return &[];
        }
        // SAFETY: buffer owned by the test.
        unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) }
    }

    #[test]
    fn version_and_error_strings() {
        let version = kemvyra_version();
        assert!(!version.is_null());
        // SAFETY: static NUL-terminated string.
        let text = unsafe { std::ffi::CStr::from_ptr(version) };
        assert!(text.to_str().expect("utf8").starts_with("kemvyra-ffi "));

        // Trigger an error and confirm the message is recorded.
        let bad = kemvyra_buffer {
            ptr: ptr::null_mut(),
            len: 4,
        };
        let mut out = empty();
        // SAFETY: exercising the validation path with a deliberately bad input.
        let status = unsafe { kemvyra_kem_encapsulate(&bad, &mut out, &mut out) };
        assert_eq!(status, KEMVYRA_ERR_FORMAT);
        let last = kemvyra_last_error();
        // SAFETY: thread-local NUL-terminated string.
        let text = unsafe { std::ffi::CStr::from_ptr(last) };
        assert!(text.to_str().expect("utf8").contains("null data pointer"));
    }

    #[test]
    fn null_output_rejected() {
        let keys = kemvyra_kem::kem_keygen();
        let pk = kemvyra_buffer {
            ptr: keys.public.as_ptr() as *mut u8,
            len: keys.public.len(),
        };
        // SAFETY: null output pointer must be rejected, not dereferenced.
        let status = unsafe { kemvyra_kem_encapsulate(&pk, ptr::null_mut(), ptr::null_mut()) };
        assert_eq!(status, KEMVYRA_ERR_FORMAT);
    }

    #[test]
    fn kem_and_envelope_roundtrip() {
        let mut pk = empty();
        let mut sk = empty();
        // SAFETY: valid output slots.
        assert_eq!(unsafe { kemvyra_kem_keygen(&mut pk, &mut sk) }, KEMVYRA_OK);
        assert_eq!(pk.len, kemvyra_core::algorithms::sizes::ML_KEM_768_EK);
        assert_eq!(sk.len, kemvyra_core::algorithms::sizes::ML_KEM_768_DK);

        let message = b"ffi payload";
        let plaintext = kemvyra_buffer {
            ptr: message.as_ptr() as *mut u8,
            len: message.len(),
        };
        let mut envelope = empty();
        // SAFETY: valid buffers.
        assert_eq!(
            unsafe { kemvyra_encrypt(&plaintext, &pk, &mut envelope) },
            KEMVYRA_OK
        );
        let mut decrypted = empty();
        // SAFETY: valid buffers.
        assert_eq!(
            unsafe { kemvyra_decrypt(&envelope, &sk, &mut decrypted) },
            KEMVYRA_OK
        );
        // SAFETY: owned buffers.
        assert_eq!(unsafe { as_slice(&decrypted) }, message);

        // SAFETY: freeing owned buffers exactly once.
        unsafe {
            kemvyra_free_buffer(&mut pk);
            kemvyra_free_buffer(&mut sk);
            kemvyra_free_buffer(&mut envelope);
            kemvyra_free_buffer(&mut decrypted);
        }
        assert!(pk.ptr.is_null() && pk.len == 0);
    }

    #[test]
    fn signature_roundtrip_and_rejection() {
        let keys = kemvyra_signatures::keygen();
        let secret = kemvyra_buffer {
            ptr: keys.secret.as_ptr() as *mut u8,
            len: keys.secret.len(),
        };
        let message = b"signed over ffi";
        let data = kemvyra_buffer {
            ptr: message.as_ptr() as *mut u8,
            len: message.len(),
        };
        let mut signature = empty();
        // SAFETY: valid buffers.
        assert_eq!(
            unsafe { kemvyra_sign(&data, &secret, &mut signature) },
            KEMVYRA_OK
        );
        assert_eq!(
            signature.len,
            kemvyra_core::algorithms::sizes::ML_DSA_65_SIG
        );

        let public = kemvyra_buffer {
            ptr: keys.public.as_ptr() as *mut u8,
            len: keys.public.len(),
        };
        // SAFETY: valid buffers.
        assert_eq!(
            unsafe { kemvyra_verify(&data, &signature, &public) },
            KEMVYRA_OK
        );

        let tampered = b"signed over C";
        let other = kemvyra_buffer {
            ptr: tampered.as_ptr() as *mut u8,
            len: tampered.len(),
        };
        // SAFETY: valid buffers.
        assert_eq!(
            unsafe { kemvyra_verify(&other, &signature, &public) },
            KEMVYRA_ERR_AUTH
        );
        // SAFETY: freeing owned buffer.
        unsafe { kemvyra_free_buffer(&mut signature) };
    }
}
