# Multi-stage minimal container image for Locus Attest-CA.
# Pure-Rust / ring crypto stack (no OpenSSL runtime dependency).

FROM rust:1.86-slim-bookworm AS builder
WORKDIR /app

# Copy workspace manifests and required crates only.
COPY Cargo.toml Cargo.lock ./
COPY crates/locus-core crates/locus-core
COPY crates/locus-zk crates/locus-zk
COPY crates/locus-ffi crates/locus-ffi
COPY crates/locus-wasm crates/locus-wasm
COPY services/attest-ca services/attest-ca

RUN cargo build --release -p attest-ca

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home locus

USER locus
WORKDIR /app
COPY --from=builder /app/target/release/attest-ca /usr/local/bin/attest-ca
COPY --from=builder /app/services/attest-ca/migrations /app/migrations

ENV ATTEST_CA_BIND=0.0.0.0:8080
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/attest-ca"]
