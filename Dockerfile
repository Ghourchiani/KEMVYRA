# KEMVYRA container images.
#
# Stages:
#   builder  — compiles the release CLI and the C ABI artifacts
#   runtime  — minimal Debian with just the binary, shared library and header (non-root)
#   dev      — Rust toolchain + C toolchain, used by the dev/test/ffi/benchmark/docs profiles
#   fuzz     — dev + cargo-fuzz
#   security — dev + cargo-deny + cargo-audit
#
# No secrets are baked into any layer. Cargo registry and target directories are
# mounted as named volumes by docker-compose.yml.

# Base image is pinned to a specific stable release. Override with
# `--build-arg RUST_VERSION=<x.y.z>` if a different stable is required. The
# workspace sets `rust-version = "1.88"` and `rust-toolchain.toml` tracks
# `stable`, so any recent stable image works.
ARG RUST_VERSION=1.98.1

# ---------------------------------------------------------------------------
FROM rust:${RUST_VERSION}-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --workspace

# ---------------------------------------------------------------------------
# The official `rust:<ver>-bookworm` image is buildpack-deps based: it already
# contains gcc, g++, make, git, pkg-config and ca-certificates. The KEMVYRA
# crates are pure Rust (no C build dependencies), and the C example compiles
# with the bundled gcc, so no extra apt layer is needed here. This keeps the
# dev image build fully local (base image only) and independent of Debian
# mirror reachability.
FROM rust:${RUST_VERSION}-bookworm AS dev
# Create the directories that Compose mounts as named volumes, owned by the
# runtime user, so a freshly-created volume inherits `dev` ownership instead of
# defaulting to root. Keep the Cargo target dir off the bind mount as well.
RUN useradd -m -u 10001 dev \
    && mkdir -p /workspace /home/dev/.cargo/registry /home/dev/.cargo/git /home/dev/target \
    && chown -R dev:dev /workspace /home/dev /usr/local/rustup /usr/local/cargo
WORKDIR /workspace
USER dev
ENV CARGO_HOME=/home/dev/.cargo \
    CARGO_TARGET_DIR=/home/dev/target \
    PATH=/home/dev/.cargo/bin:/usr/local/cargo/bin:$PATH
CMD ["bash"]

# ---------------------------------------------------------------------------
FROM dev AS fuzz
# cargo-fuzz drives `-Zsanitizer=address`, which only the nightly compiler
# accepts. The workspace `rust-toolchain.toml` pins 1.98.1; this crate-local
# toolchain file (fuzz/rust-toolchain.toml) overrides it to a dated nightly so
# the fuzz toolchain is reproducible instead of floating.
# `rustup` locates itself through CARGO_HOME, which this stage points at the
# dev user's home; override it to the image's real rustup/cargo install for the
# toolchain download (RUSTUP_HOME is already /usr/local/rustup).
RUN CARGO_HOME=/usr/local/cargo rustup toolchain install nightly-2026-12-08 --profile minimal --component rust-src --component llvm-tools-preview
RUN cargo install cargo-fuzz --locked

# ---------------------------------------------------------------------------
FROM dev AS security
RUN cargo install cargo-deny cargo-audit --locked

# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 kemvyra
COPY --from=builder /src/target/release/kemvyra /usr/local/bin/kemvyra
COPY --from=builder /src/target/release/libkemvyra_ffi.so /usr/local/lib/libkemvyra_ffi.so
COPY --from=builder /src/crates/kemvyra-ffi/include/kemvyra.h /usr/local/include/kemvyra.h
USER kemvyra
ENTRYPOINT ["kemvyra"]
CMD ["version"]
