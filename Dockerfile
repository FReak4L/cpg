# Build with crypto-gateway/ as the Docker context:
#   docker build -f crypto-gateway/Dockerfile crypto-gateway
FROM rust:1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
WORKDIR /src/crypto-gateway

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations

# Compile strictly the server runtime binary (NEVER ship cryptopay-offline-keygen to the live VPS!)
RUN CARGO_BUILD_JOBS=2 cargo build --release --locked -p cryptopay-server --bin cryptopay-server

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin cryptopay \
    && mkdir -p /config \
    && chown root:cryptopay /config \
    && chmod 0550 /config

WORKDIR /app
COPY --from=build --chown=root:root /src/crypto-gateway/target/release/cryptopay-server /app/cryptopay-server
RUN chmod 0555 /app/cryptopay-server

# Mount wallets.toml and wallets.toml.sig read-only into /config
USER 10001:10001
ENV CRYPTOPAY_BIND=0.0.0.0:8090 \
    CRYPTOPAY_WALLETS_TOML=/config/wallets.toml \
    CRYPTOPAY_WALLETS_SIG=/config/wallets.toml.sig
EXPOSE 8090
ENTRYPOINT ["/app/cryptopay-server"]
