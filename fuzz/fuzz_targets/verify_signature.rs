#![no_main]
//! Signature verification must accept arbitrary bytes without panicking.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Split the input into a pseudo verifying key and a pseudo signature; both
    // will normally be the wrong length, which must fail cleanly.
    let split = data.len() / 2;
    let (public, signature) = data.split_at(split);
    let _ = kemvyra_signatures::verify(public, b"fuzz message", signature);
});
