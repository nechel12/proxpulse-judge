# One Dockerfile, two targets (the last stage is the default target):
#   runtime    — VPS: databases in the mounted /app/geo (docker-compose.yml);
#                if no .mmdb is present, the entrypoint downloads DB-IP Lite;
#   dbip-image — DB-IP Lite baked into the image, no disk needed, stateless,
#                no curl inside. Example: docker build --target dbip-image .
# The render stage below is only a legacy build-target alias: scheduled CI
# rebuilds the previous signed release, whose workflow still requests it.
# It does not make Render a supported deployment.
# DB-IP Lite is distributed under CC BY 4.0 — attribution is required:
# "IP Geolocation by DB-IP" with a link to https://db-ip.com
# (see also GET / — the service serves the licenses itself).
# MaxMind GeoLite2 must NOT be baked into the image (the EULA forbids public
# redistribution) — for MaxMind use the runtime target + a volume.
# Base images are pinned by digest; Dependabot updates them. Debian's security
# fixes are applied at build time (apt-get upgrade in base), so a fixed package
# does not wait for the next base image.
# TRUST_PROXY/TRUST_CF/TRUSTED_PROXIES are deliberately unset: the image keeps
# the safe defaults, and the environment defines the actual topology.

FROM rust:1.100-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
# prefetch dependencies for layer caching
RUN mkdir src && echo 'fn main() {}' > src/main.rs && \
    cargo build --release --locked && rm -rf src target/release/.fingerprint/proxpulse-judge* target/release/proxpulse-judge*
COPY src ./src
RUN cargo build --release --locked

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS base
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        bash ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --no-create-home --uid 10001 judge \
    && mkdir -p /app/geo /app/scripts \
    && chown -R judge:judge /app
COPY --from=build /build/target/release/proxpulse-judge /app/proxpulse-judge
COPY scripts/docker-entrypoint.sh /app/scripts/
ENV GEO_DIR=/app/geo \
    MONITOR_PORT=auto \
    RUST_LOG=info
EXPOSE 8000
# The entrypoint may download databases for up to 10 minutes first.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10m \
  CMD ["/app/proxpulse-judge", "--healthcheck"]
ENTRYPOINT ["bash", "/app/scripts/docker-entrypoint.sh"]
LABEL org.opencontainers.image.title="proxpulse-judge" \
      org.opencontainers.image.source="https://github.com/nechel12/proxpulse-judge" \
      org.opencontainers.image.licenses="Apache-2.0"

# DB-IP Lite download tools: in runtime for the entrypoint fallback,
# in dbip-image only at build time.
FROM base AS fetcher
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl gzip \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/download-dbip.sh /app/scripts/

# Fresh databases (slow stage: city ~130 MB); the script validates them with the
# same binary (--check-geo) before putting them in place.
FROM fetcher AS dbip
RUN GEO_DIR=/app/geo bash /app/scripts/download-dbip.sh

FROM base AS dbip-image
COPY --from=dbip --chown=judge:judge /app/geo /app/geo
USER judge
LABEL org.opencontainers.image.description="Self-hosted proxy-check backend with embedded DB-IP Lite geo DBs (CC BY 4.0, IP Geolocation by DB-IP https://db-ip.com)"

# Kept solely so the previous release's scheduled CI can rebuild its image.
FROM dbip-image AS render

FROM fetcher AS runtime
USER judge
VOLUME ["/app/geo"]
LABEL org.opencontainers.image.description="Self-hosted proxy-check backend; mount .mmdb geo databases at /app/geo"
