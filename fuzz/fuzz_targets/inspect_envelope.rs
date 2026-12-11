#![no_main]
//! Header parsing must never panic on hostile bytes.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = kemvyra_encryption::inspect_bytes(data);
});
