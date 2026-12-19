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

RUN cargo build --release --bin agy-proxy --bin agy-audit-hook

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    dbus \
    git \
    gnome-keyring \
    libsecret-1-0 \
    tini \
    tmux \
    xdg-utils \
    && rm -rf /var/lib/apt/lists/*

# Install unmodified Antigravity CLI (`agy`) globally into /usr/local/bin so per-user /home/agy volumes never shadow it.
RUN curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- -d /usr/local/bin

RUN useradd -m -u 1000 -s /bin/bash agy \
    && mkdir -p /workspace /home/agy/.gemini/config /home/agy/.gemini/antigravity-cli /home/agy/.local/share/keyrings \
    && chown -R agy:agy /workspace /home/agy

COPY --from=builder /src/target/release/agy-proxy /usr/local/bin/agy-proxy
COPY --from=builder /src/target/release/agy-audit-hook /usr/local/bin/agy-audit-hook
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/hooks.json /etc/agy-fleet/hooks.json
COPY configs/settings.default.json /etc/agy-fleet/settings.default.json

RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/agy-proxy /usr/local/bin/agy-audit-hook /usr/local/bin/agy \
    && chmod 0444 /etc/agy-fleet/hooks.json /etc/agy-fleet/settings.default.json

USER agy
WORKDIR /workspace

ENV TZ=UTC \
    HOME=/home/agy \
    PATH="/usr/local/bin:/home/agy/.local/bin:/usr/bin:/bin" \
    AGY_FLEET_SOCK=/tmp/agy-proxy.sock \
    AGY_WORKSPACE_DIR=/workspace

VOLUME ["/home/agy", "/workspace"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
