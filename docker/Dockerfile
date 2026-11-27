# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder
WORKDIR /build

COPY node/Cargo.toml node/Cargo.lock ./node/
COPY node/migrations ./node/migrations
COPY node/src ./node/src

WORKDIR /build/node
RUN cargo build --release --locked --bin oxidium-node \
    && strip /build/node/target/release/oxidium-node

FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.title="Oxidium Sync Node" \
      org.opencontainers.image.description="Zero-knowledge E2EE sync relay for Oxidium with mutual Ed25519 SSH-style auth" \
      org.opencontainers.image.source="https://github.com/cryals/Oxidium-Sync" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 -r oxidium \
    && useradd -u 10001 -g oxidium -r -d /data -s /sbin/nologin oxidium \
    && mkdir -p /data \
    && chown -R 10001:10001 /data

COPY --from=builder /build/node/target/release/oxidium-node /usr/local/bin/oxidium-node

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8443

ENV OXIDIUM_NODE_BIND_ADDR=0.0.0.0:8443 \
    OXIDIUM_NODE_DATA_DIR=/data \
    OXIDIUM_NODE_LOG_FORMAT=json

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/oxidium-node", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/oxidium-node"]
CMD ["serve"]
