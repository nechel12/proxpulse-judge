# Changelog

## [Unreleased]

### Security

- Monthly and manual builds test and audit the exact signed release they
  rebuild. GHCR publishing serializes shared tag changes and attests the
  created OCI index's digest, even if a newer release superseded the build.
- The nginx example records request paths without query strings so it does
  not log the checker's direct IP from `/judge`.
- The compose examples give the server's full 50-second shutdown drain
  (`stop_grace_period: 55s`), and `JUDGE_IMAGE` can pin the signed image by
  digest. The Cloudflare Tunnel example is pinned to a digest too.
- A repeated `CF-Connecting-IP` or `X-Forwarded-For` header is documented:
  the merged value may fall back to the socket peer for the verdict while the
  signed echo keeps what arrived.
- Update `curve25519-dalek` to address RUSTSEC-2026-0620.
- The default public connection cap is 1024. Set `MAX_CONNECTIONS` to tune
  it and `MONITOR_PORT` for a separate, loopback-only health/readiness/metrics
  listener. Docker health checks use that listener by default.
- `/metrics` is disabled (`404`) until `METRICS_TOKEN` is set; enabling it
  requires the bearer token on every request. **Upgrade note:** existing
  unauthenticated Prometheus scrapes must configure a token and send it.
  `GET /` no longer discloses `TRUST_PROXY`/`TRUST_CF`; the local startup log
  still reports them to the operator.
- A setting that is not valid Unicode now stops startup, except `RUST_LOG`.
  Before, it counted as unset, so such a `METRICS_TOKEN` left `/metrics` open.
- A client that connects and sends nothing, or only the start of an HTTP/2
  preface, is now cut off by the 10-second header timeout. Before, it held one
  of the 4096 connection slots forever, so enough of them stopped the service,
  `/healthz` included. The judge now serves HTTP/1 only (every edge in front
  of it talks HTTP/1.1), buffers at most 64 KB per connection while reading
  headers, closes a connection whose response makes no progress for 30
  seconds (a client that stops reading), and after 5 minutes lets a
  connection finish the request in flight and then closes it.
- Forwarded client-IP headers now require `TRUSTED_PROXIES`: the immediate
  socket peer must match an IPv4/IPv6 address or CIDR before XFF,
  `CF-Connecting-IP`, `EDGE_HEADERS` or forwarded-IP rate limiting are trusted.
  Right-to-left XFF resolution skips only allowlisted further hops. Empty or
  unrestricted (`/0`) allowlists cannot enable trust. **Upgrade note:** an
  existing `TRUST_PROXY=1` installation must list its actual proxies before
  restarting; see `docs/migration-trusted-proxies.md` (and its Russian version).
- Scheduled and manual image builds rebuild the latest signed release instead
  of `main`'s HEAD, so unreleased code no longer reaches `:latest` or
  `:YYYYMM`. Forks still build their own `main`.
- The `METRICS_TOKEN` comparison no longer tells the token's length: both
  sides are hashed before the constant-time comparison.
- Image builds apply Debian's security updates, so a fixed package (such as
  the zlib fix for CVE-2026-76844 and CVE-2026-85091) no longer waits for a
  new `debian:trixie-slim` base image.

### Added

- `docker-compose.ghcr.yml` runs the prebuilt image with the same limits as
  `docker-compose.yml` but without the `./geo` volume, which hid the
  databases baked into the image; the README shows how to update it.
- Release archives include `.env.example` and `download-dbip.sh`, and the
  README shows a systemd unit for the binary, which reads no `.env`.
- The quickstart starts with one `docker run` of the prebuilt image, explains
  the answer a local request gets (Docker's gateway address, `not found` geo)
  and lists which deployment gives an anonymity verdict.

### Changed

- Render is removed from supported production deployments and its Blueprint is
  deleted: the platform cannot provide the required universal trusted-source
  guarantee for `CF-Connecting-IP`. The DB-IP image target is now named
  `dbip-image`; the old target remains only as a Docker build-stage alias so
  scheduled builds can rebuild the previous signed release. See the migration
  guides for moving to Caddy/nginx or Cloudflare Tunnel.
- Geo records are read in MaxMind's shape only, which DB-IP Lite follows key
  for key. The flat spellings (`country_code`, `lat`, `lon`, `asn`, `org`
  and the like) that neither database has are no longer read: a custom
  database that used them now loads with empty geo fields.
- The README is half as long. The deployment variants, the prebuilt image,
  database updates and logs moved to `docs/deploy.md`, signed answers to
  `docs/signing.md`, each with a Russian version; the README keeps the
  reference tables and gains one table of trust settings per topology.
- A `PORT`, `RATE_LIMIT_PER_MINUTE` or `RDNS_TIMEOUT` that is not a number in
  range now stops startup instead of silently becoming the default (`PORT=80a`
  served on 8000). `RDNS_TIMEOUT` is limited to 10 seconds, inside the
  request timeout. A typo in `TRUST_CF` stops startup even without
  `TRUST_PROXY`, and `TRUST_CF=1` without `TRUST_PROXY=1` logs a warning.

### Fixed

- With DB-IP databases the `attribution` field listed MaxMind as well: the
  type of DB-IP's ASN database names GeoLite2 for compatibility. Each
  database's own type now decides whose notice is shown.
- `Client-IP`, `X-Client-IP`, `X-Originating-IP`, `X-Cluster-Client-IP`,
  `Forwarded-For`, `Forwarded-For-IP`, `X-Forwarded`, `X-Remote-IP`,
  `X-Remote-Addr`, `Coming-From`, `X-Coming-From`, and `Xroxy-Connection` now
  mark a proxy, so such a proxy is `anonymous` instead of a false `elite`.
  **Upgrade note:** a platform in front of the judge that adds one of them
  itself (Azure App Service adds `Client-IP` and `X-Client-IP`) needs it in
  `EDGE_HEADERS`, or every check comes out `anonymous`.
- The Caddy and nginx examples serve `/judge`, `/content`, `/headers`, and `/ip`
  over plain HTTP on port 80 and redirect the rest to HTTPS. Before, they
  redirected all HTTP, so no documented deployment gave an anonymity verdict.
  The README now says which deployments and public instances answer plain HTTP.
- Without `TRUST_PROXY`, `X-Forwarded-Proto`, `-Host`, `-Port` and every
  other `X-Forwarded-*` header mark a proxy, as does an empty
  `X-Forwarded-For`; before, they always counted as the judge's own reverse
  proxy and gave `elite`. Their values are now searched for a leak with or
  without `TRUST_PROXY`, so an `X-Forwarded-Host` with the checker's real IP
  is `transparent` (a copy of `Host` our reverse proxy makes is not).
- A leaked address is found in looser notations: `for=1.2.3.4` or
  `"1.2.3.4"` in `X-Forwarded-For`, an address followed by a full stop or
  preceded by a label (`src:2001:db8::1`), and percent-encoded addresses. The
  `Host` header is no longer searched: it names the judge. Behind Cloudflare,
  only `CF-Connecting-IP` and a `True-Client-IP` that repeats it are left
  out of the search; a proxy's value in `CDN-Loop` or its own
  `True-Client-IP` is found.
- A proxy that writes its own exit address into `X-Forwarded-For` is
  `anonymous` behind Cloudflare too, as it already was behind Caddy and nginx;
  only the copy Cloudflare appends is removed.
- The Caddy and nginx examples no longer strip `CF-Connecting-IP` and
  `True-Client-IP`. With `TRUST_CF=0` the judge never takes the client address
  from them, so stripping them only hid proxies that leak the real IP there.
- `--check-geo` fails when a database file it tries cannot be used, not only
  when none loads, and `download-dbip.sh` checks City and ASN each on its
  own. Before, a good City file let a broken ASN download replace a working
  one.
- Of several dated databases of one kind (`dbip-city-lite-2026-11.mmdb`), the
  newest is used instead of the oldest.
- Logs carry no colour codes when they go to a file or Docker; a failed
  Ctrl+C handler no longer starts a shutdown at once; `requests_total` counts
  requests the client cut off; and the compose files give the 25-second drain
  its time (`stop_grace_period: 30s`).
- rDNS is skipped for more special-purpose addresses (`0.0.0.0/8`,
  `192.0.0.0/24`, `240.0.0.0/4`, `3fff::/20`, NAT64 `64:ff9b::/32`).
- Hosting words in a PTR name (`vps42.hosting.example`) mark a data-center
  address when the ASN organisation is unknown; `host` alone does not, being
  common in home-line names, and neither does a name that also has a
  home-line or mobile word.
- The image's entrypoint downloads the DB-IP fallback when no city, country
  or ASN database of a real size is present (dated and custom names count,
  as for the service), not when any `.mmdb` over 1 KB is; it removes
  folders left by an interrupted download, stops one in progress at once on
  `docker stop`, and the health check waits out a first download. The smoke
  scripts keep a failed container for its logs, check `--healthcheck`, and
  report failed requests instead of stopping silently.
- A blank `GEO_DIR` means the default folder, like the other settings,
  instead of an empty path with no databases.
- `geo/README.md` renders as text instead of nine headings, and the README
  no longer suggests logrotate for logs that go to stdout (journald keeps
  them under systemd).
- The README says how the checker learns its own IP (`api.ipify.org`, then
  this judge's `/ip`), that signatures need judge 0.6.1 or newer, and which
  version numbers are the checker's; it no longer claims that only what came
  from the proxy is echoed, mentions that hop-by-hop headers never reach the
  judge, and fixes the tunnel hostname and network steps. RELEASING
  recommends rolling back to `:vX.Y.Z` or a digest, not `:YYYYMM`, and the
  nginx example notes that `http2 on;` needs nginx 1.25.1.

## [0.6.1] — 2026-11-07

### Security

- Base image updated to a Debian 13 build with `apt` 3.0.4 (CVE-2026-109518).

### Added

- Signed answers: successful `/judge` answers carry an Ed25519 signature over
  the body, the request's `nonce` and `direct_ip` (`X-Judge-Signature`,
  `X-Judge-Key-Id`), and `/key` serves the public key. A checked proxy that is
  not on the client's direct path to the judge can no longer rewrite or replay
  an answer over plain HTTP unnoticed; the README describes the limits. Signing
  needs no setup: the key is generated at startup unless `SIGNING_KEY` sets a
  fixed one, which several replicas behind one address must share.

## [0.6.0] — 2026-10-31

### Security

- The published image no longer bakes in `TRUST_PROXY=1` and `TRUST_CF=1`.
  Run directly, it trusted `CF-Connecting-IP` from any client, so IP, geo, and
  the rate-limit key could be spoofed. **Upgrade note:** Render services
  created from `render.yaml` already set both variables; services configured
  by hand must add them.
- Rate limiting keys IPv6 clients by their `/64` network, so rotating source
  addresses within one allocation no longer bypasses the limit.
- Request headers must arrive within 10 seconds and at most 4096 connections
  are open at once (`axum::serve` set neither), closing slowloris-style
  connection exhaustion on directly exposed instances.
- Optional `METRICS_TOKEN` protects `/metrics` with a bearer token.
- All responses carry `X-Content-Type-Options: nosniff`.
- `TRUST_PROXY`/`TRUST_CF` accept `true`/`false`, `yes`/`no`, `on`/`off`; an
  unrecognized value now stops startup instead of silently meaning "off".
- Pin all GitHub Actions to commit SHAs, and base images to digests.

### Added

- `EDGE_HEADERS`: headers your own reverse proxy adds (e.g. nginx
  `X-Real-IP`) are no longer attributed to the checked proxy.
  `nginx.conf.example` and a README section cover nginx.
- `BIND_ADDR` to choose the listen address (e.g. `::` for IPv6).
- Multi-arch images (`linux/amd64`, `linux/arm64`), each built on a native
  runner and tested before it is pushed.
- Releases are created from signed tags with static Linux binaries
  (`x86_64`, `aarch64`), `SHA256SUMS`, and attestations.
- Tests read real `.mmdb` files (a minimal test writer), covering
  `maxminddb` open, lookup, decode, verify, and attribution, plus server
  tests for the header timeout and connect info.
- CI checks the minimum supported Rust version (1.88) and caches builds.
- `scripts/container-smoke.sh`, `scripts/release-notes.sh`,
  `SMOKE_EXPECT_GEO=1` and `SMOKE_METRICS_TOKEN` for `scripts/smoke.sh`.
- README: table of contents, verdict rules with a diagram, a full `/judge`
  example, and troubleshooting.

### Changed

- `/judge` and `/headers` echo headers as the checked proxy sent them: the
  `X-Forwarded-For` hops our reverse proxy appended (and `EDGE_HEADERS`) are
  removed, and the `"(stripped)"` placeholder is gone.
- Scheduled and release builds publish only images that passed the smoke
  test with the baked databases and a Trivy scan, with provenance, an SBOM,
  and a signed GitHub attestation.
- `:vX.Y.Z` images are published from signed `vX.Y.Z` tags on `main` that
  match `Cargo.toml` and are never overwritten. Manual workflow runs only
  refresh `:latest` and `:YYYYMM`, and only from `main`.
- One `Dockerfile` with `runtime` (default) and `render` targets replaces
  `Dockerfile.render`; images are based on Debian 13 (trixie), and the
  Render image no longer contains `curl`.
- `docker-compose.yml` runs the service with a read-only root filesystem,
  no capabilities, `no-new-privileges`, and a 512 MB memory limit.
- Rust edition 2024, `rust-version = 1.88`, a size-optimized release
  profile, and minimal tokio features; `src/main.rs` is split into
  `config`, `server`, `app`, `ratelimit`, and `metrics` modules.
- Dependabot groups minor/patch updates.

## [0.5.6] — 2026-10-30

### Added

- Run RustSec audits, actionlint, hadolint, and Trivy image scans in CI.

### Security

- Default `TRUST_PROXY` to `0`; deployments behind a reverse proxy must opt in
  explicitly, so direct exposure cannot spoof client IPs through XFF by default.

### Changed

- Replace per-request rate-limit history with constant-size token buckets while
  preserving the configured burst and sustained per-minute limits.
- Scheduled container builds update only `latest` and `YYYYMM`; immutable
  version tags are published only by manual release builds.

### Fixed

- Check unknown `cf-*` headers for direct-IP leaks instead of treating every
  Cloudflare-prefixed name as infrastructure.
- Classify multi-hop XFF chains without a `direct_ip` match as `anonymous`, not
  `transparent`, and stop treating legal company suffixes as business-IP signals.
- Return an exact token-bucket `Retry-After` delay instead of up to 61 seconds
  for an exhausted one-minute window.

## [0.5.5] — 2026-10-27

### Security

- Skip server-side rDNS lookups for loopback, private, link-local, CGNAT, and
  documentation IP ranges so local/container hostnames and internal PTR records
  are not exposed.
- Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) and normalize IP
  tokens in non-XFF headers (`X-Real-IP`, `Forwarded`, `X-Client-IP`) during
  leak detection.
- Decode header values with `from_utf8_lossy` so non-ASCII bytes cannot blank
  out a header and mask a leaked `direct_ip`.
- Pass `MAXMIND_LICENSE_KEY` download URLs via `curl --config -` stdin and
  extract archives with `--no-same-owner` in `scripts/download-geolite2.sh`.

### Fixed

- Classify non-IP `X-Forwarded-For` placeholders (such as Squid's `unknown`) as
  `anonymous` rather than `elite`, and strip reverse-proxy hops before
  filtering invalid XFF tokens.
- Order `rate_limit_mw` outside `concurrency_mw` so rate-limited requests do
  not consume concurrency permits.
- Fix `scripts/download-dbip.sh` previous-month date calculation on the 31st of
  months following 28–30 day months, and add BSD/macOS `date -v-1m` fallback.
- Check extracted fields in `GeoPool::lookup` before suppressing the country DB
  fallback, and inspect MMDB `database_type` metadata for attribution.
- Isolate CI workflow concurrency by event type, scope `packages: write` to the
  `build` job, and enforce `--locked` in Docker and CI builds.

## [0.5.4] — 2026-10-27

### Changed

- Upgraded `axum` from 0.7 to 0.8; handlers now use the non-optional
  `ConnectInfo` extractor, with the test harness injecting connect info.
- Upgraded `maxminddb` from 0.27 to 0.32 (metadata accessor migration).
- Enabled GitHub CodeQL code scanning for Rust and GitHub Actions.
- Dev dependency `tower` is now 0.5 to match axum 0.8.

## [0.5.3] — 2026-10-27

### Security

- Default `TRUST_CF` is now `0`; CF headers require both `TRUST_CF=1` and
  `TRUST_PROXY=1`. This prevents spoofed client IPs, geo, and rate-limit keys
  on Caddy/VPS deployments.
- CF infrastructure headers are only excluded from anonymity checks when CF
  headers are actually trusted.
- IP comparisons are normalized and exact; prefix collisions and alternate
  IPv6 forms no longer produce false verdicts.
- Duplicate forwarding headers are merged consistently.
- CDN chains are truncated at the last client occurrence, so prepended hops
  cannot hide a leak.
- `RDNS_TIMEOUT` is validated and clamped (0–60s); invalid values cannot panic
  at startup.
- Rate-limit state is bounded and sharded per key; the global sweep was
  removed.
- Dependency updates: `maxminddb` 0.27.3 (fixes
  GHSA-mj73-j457-8x9q), `sha2` 0.11.1, `serde_json` 1.0.154, updated CI
  actions.

### Added

- `GET /readyz` (readiness plus geo state) and `GET /metrics` (Prometheus
  text counters).
- Request timeout (20s) and a 512-request concurrency cap; monitoring
  endpoints are exempt.
- `download-dbip.sh` / `download-geolite2.sh` retries, timeouts, atomic
  replacement, and optional full `.mmdb` validation via `--check-geo`.
- `scripts/smoke.sh` and `scripts/load.sh`; CI now builds the image and runs
  both.
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates,
  Dependabot config, and a security/CI badge set.
- `/` exposes the repository URL; `/geo` and `/judge` expose database
  attribution.
- English README is the primary document; Russian README is linked.

### Changed

- Caddy documentation and example explicitly cover `trusted_proxies` and CF
  header stripping; `TRUST_CF` is documented per deployment.
- Public instances are described as shared, best-effort services.
- Geo source metadata, shape fallbacks, and `registered_country` handling were
  improved.

### Fixed

- Caddy 2.5+ XFF handling and nginx/Cloudflare chain semantics.
- Read-only `./geo` fallback behavior is documented and reported clearly.
- Healthcheck parses the status line and stays below the Docker timeout.
- Dynamic responses are `no-store`; only `/content` is cacheable.
- `RUST_LOG` defaults to `info`; bind/serve failures are reported instead of
  panicking.

## Earlier versions

See the git history for 0.5.2 and earlier.

[Unreleased]: https://github.com/nechel12/proxpulse-judge/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/nechel12/proxpulse-judge/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/nechel12/proxpulse-judge/compare/v0.5.6...v0.6.0
[0.5.6]: https://github.com/nechel12/proxpulse-judge/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/nechel12/proxpulse-judge/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/nechel12/proxpulse-judge/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/nechel12/proxpulse-judge/releases/tag/v0.5.3
