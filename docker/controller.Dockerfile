FROM rust:1.98-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    protobuf-compiler \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY migrations ./migrations
COPY web ./web
COPY crates ./crates

RUN cargo build --release --bin fleet-controller

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    tini \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -s /bin/bash fleet && mkdir -p /data && chown -R fleet:fleet /data

COPY --from=builder /src/target/release/fleet-controller /usr/local/bin/fleet-controller
COPY configs /etc/agy-fleet

USER fleet
ENV TZ=UTC \
    FLEET_DATA_DIR=/data \
    FLEET_GRPC_LISTEN=0.0.0.0:8443 \
    FLEET_HTTP_LISTEN=0.0.0.0:8080

EXPOSE 8443 8080
VOLUME ["/data"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/bin/fleet-controller"]
