# Contributing to KEMVYRA

## Ground rules
- **Security first, correctness second, clarity third.** Cryptography and systems code is reviewed against failure, not style preferences.
- **No custom cryptography.** Use vetted primitives. Changes to algorithm selection require updates to `docs/DEPENDENCIES.md` and `DECISIONS.md`.
- **No fabricated results.** Never claim a test/benchmark passed without executing and recording it.
- **Local-only repository policy:** do not add remotes, push, or publish crates/images/releases. See `AGENTS`/`SECURITY.md` and `DECISIONS.md` DEC-000.
- **No secrets in commits.** Private keys, passphrases, and real `.kvy` files with sensitive data are forbidden (test fixtures must be synthetic).

## Workflow
1. Pick a task from `TASKS.md`; set it `IN_PROGRESS`.
2. Implement with tests. Prefer test-first for parsers and security-critical code.
3. Run formatting/lints/tests in Docker:
   ```bash
   docker compose run --rm dev cargo fmt --all -- --check
   docker compose run --rm dev cargo clippy --workspace --all-targets -- -D warnings
   docker compose run --rm test
   ```
4. Update `PROGRESS.md` with what ran and the outcome; update `TASKS.md` status.
5. Commit using Conventional Commits (see below).

## Commit convention
`type(scope): summary` — examples:
- `feat(kem): implement ML-KEM-768 encapsulation`
- `fix(encryption): reject reordered chunks`
- `test(ffi): add null-pointer lifecycle tests`
- `docs(security): document hybrid KDF assumptions`
- `build(docker): add fuzz profile`
- `ci: add cargo-deny check`
- `refactor(core): split algorithm enums`

Keep commits small and reviewable. Check `git diff --staged` before committing. Never force-add ignored files or secrets.

## Code standards
- Idiomatic Rust: `Result` errors, explicit types at boundaries, no `unwrap`/`expect` on untrusted input, no `panic!` in library paths.
- `unsafe` requires a `// SAFETY:` comment explaining invariants; minimize unsafe.
- Public items documented with `///`; crate-level docs in `lib.rs`.
- Zeroize secret material where practical; do not clone secrets unnecessarily.
- FFI: validate every pointer/length; catch panics; explicit ownership transfer; stable error codes.
- No dead code (`#![deny(dead_code)]` at workspace lints where practical); no unused dependencies.

## Testing expectations
- Unit tests for new modules; integration test for cross-crate flows; negative tests for parsers; fuzz target updates when touching binary format or FFI input.
- For crypto changes: include known-answer/vector tests where feasible and document sources; note any non-validation.

## Documentation
Update relevant docs in the same commit: `docs/CRYPTOGRAPHIC-DESIGN.md` for construction changes, `docs/ENVELOPE-FORMAT.md` for format changes, `docs/FFI-API.md` for ABI changes, `docs/TESTING.md` for suite changes.

## Review checklist (for reviewers)
- [ ] No secrets/logging of sensitive data.
- [ ] Error paths do not leak key material or accept malformed structures.
- [ ] Nonce/key separation remains unique per message/chunk.
- [ ] FFI boundary cannot unwind/panic into C; allocation/free pairs documented.
- [ ] Tests executed and recorded; docs updated.
