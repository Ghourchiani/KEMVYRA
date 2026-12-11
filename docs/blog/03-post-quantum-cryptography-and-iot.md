# Post-quantum cryptography and IoT: the long road to embedded systems

**IoT integration is not implemented in KEMVYRA.** This article describes a
research direction, not a shipped capability. The project has no firmware, no
MQTT support, and no ESP32 or STM32 code; `docs/IOT_COMPATIBILITY.md` and
`docs/EMBEDDED_COMPATIBILITY_RESEARCH.md` are roadmap documents.

## Why embedded PQC is hard

Post-quantum algorithms are not free. The concrete numbers from FIPS 203/204,
as used by KEMVYRA:

| Item | Bytes |
|------|-------|
| ML-KEM-768 encapsulation key | 1184 |
| ML-KEM-768 ciphertext | 1088 |
| ML-DSA-65 verifying key | 1952 |
| ML-DSA-65 signature | 3309 |

A 3.3 KB signature is large for a microcontroller with tens of kilobytes of
RAM, and lattice arithmetic costs CPU cycles that a battery-powered sensor
does not have in abundance. Add the usual embedded constraints - no operating
system, a hardware RNG of varying quality, limited flash for code, and keys
that must survive power loss - and it is clear why "just port the library" is
not a plan.

## What a realistic architecture looks like

The pragmatic shape is device to gateway, not device to device:

```
constrained device  ->  gateway  ->  backend
KEM + AEAD only         full toolkit: .kvy files,
(no CLI, no files,      keys, policy, long-term
 no keystore)           storage
```

The device only needs the KEM to establish a session key with the gateway and
AEAD for its own traffic. The gateway - a more capable Linux system - runs the
full KEMVYRA toolkit: file encryption, key management, signatures. Industrial
controllers stay behind the gateway, so no new protocol is deployed to field
devices.

## What would have to change in the code

Assessed but not implemented:

1. Feature-gated `std`/`alloc` and a real `no_std` build. Today the blockers
   are an OS error type in the core crate, `getrandom`'s OS backend and
   `tempfile` in the file layer.
2. An RNG injection point, because embedded targets need a hardware RNG
   backend with health tests and no silent fallback.
3. A storage abstraction for keys (secure element or encrypted flash).
4. Per-primitive crate selection to control flash size.
5. A measurement harness: stack watermark, heap accounting, code size and
   cycles - numbers, not guesses.

## Security cautions for industrial systems

- Devices live for decades: format versions and algorithm identifiers must
  remain readable (KEMVYRA's versioned formats are designed for this).
- Side-channel attacks are much easier on a device an attacker can hold;
  constant-time claims must be measured on the target, not assumed.
- Key storage on a device without a secure element is the weak point.
- Crypto agility matters more than in a server: field devices cannot be
  replaced quickly, so algorithm migration must be a data change, not a
  firmware rewrite.
- Hybrid key exchange is valuable here: combine a classical KEM with a PQ KEM
  so a break in either does not immediately break the device.

## The honest status

KEMVYRA 0.1.0 is a desktop/CLI/C-ABI toolkit. The embedded path is
documentation only, excluded from the v1 scope and its completion percentage.
Anyone who needs PQC on a microcontroller today should look at dedicated
embedded implementations and hardware with PQC support, not at this project.

The research documents exist so that when the work is promoted - with a real
target, a cross-compilation CI job and a measurement harness - the design has
a defensible starting point.

*Sources: FIPS 203, FIPS 204, the Rust Embedded Book, `getrandom` custom
backend documentation, and the KEMVYRA embedded research document.*
