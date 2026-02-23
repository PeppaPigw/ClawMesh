FROM rust:1.85-bookworm AS builder
WORKDIR /src

# Build only the Rust workspace parts needed for the worker.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p clawmesh-worker


FROM node:22-bookworm-slim AS runtime

RUN apt-get update \
  && apt-get install -y --no-install-recommends chromium ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/clawmesh

COPY --from=builder /src/target/release/clawmesh-worker /usr/local/bin/clawmesh-worker

# Agent-browser runner (Playwright core; no browser downloads).
COPY cli/clawmesh_cli/agent_browser /opt/agent-browser
RUN cd /opt/agent-browser && npm ci --ignore-scripts

COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
  && useradd -m -u 10001 clawmesh \
  && mkdir -p /data \
  && chown -R clawmesh:clawmesh /data /opt/agent-browser

USER clawmesh
ENV CLAWMESH_HOME=/data

ENTRYPOINT ["/entrypoint.sh"]
CMD ["clawmesh-worker"]
