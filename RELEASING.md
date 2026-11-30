# Releasing

A release is a signed git tag on `main`; the `docker` workflow verifies the
tag, publishes the tested multi-arch image, and creates the GitHub release
with Linux binaries.

1. **Prepare** (a pull request or a direct commit on `main`; CI has to be green
   before the tag)
   - Update `CHANGELOG.md`: rename `[Unreleased]` to `[X.Y.Z] — YYYY-MM-DD`,
     add a fresh empty `[Unreleased]`, and update the compare links at the
     bottom. The release notes are taken from this section; a tag without it
     is rejected.
   - Bump `version` in `Cargo.toml`; run `cargo check` so `Cargo.lock`
     updates.
   - Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
     `cargo test`, and
     `for f in scripts/*.sh; do bash -n "$f"; done`.

2. **Verify locally**
   - `docker build -t proxpulse-judge:local .`, then
     `bash scripts/container-smoke.sh proxpulse-judge:local -v "$PWD/geo:/app/geo:ro"`
     (smoke and load checks).
   - Optionally build the generic DB-IP image
     (`docker build --target dbip-image -t proxpulse-judge:dbip .`, downloads
     and validates DB-IP Lite) and run
     `SMOKE_EXPECT_GEO=1 bash scripts/container-smoke.sh proxpulse-judge:dbip`.
     The script discovers the exact Docker peer for its forwarded-geo check.
     CI runs the same check on both architectures before every publish.

3. **Publish**
   - Land the release commit on `main`; wait for the `test`, `msrv`, and
     `smoke` jobs.
   - Create a signed tag on that `main` commit and push it:

     ```sh
     git tag -s vX.Y.Z -m "vX.Y.Z"
     git push origin vX.Y.Z
     ```

     The tag must be signed with the release key whose public half is
     [`docs/proxpulse-release.pub`](docs/proxpulse-release.pub). One-time
     setup: `git config gpg.format ssh` and
     `git config user.signingkey /path/to/proxpulse-release` (the private key,
     or its `.pub` when the key is loaded into `ssh-agent`).
   - The tag triggers the `docker` workflow. It rejects the tag unless it is
     signed with the release key, points to a commit on `main`, matches the
     `Cargo.toml` version, and has a `CHANGELOG.md` section. It then builds
     the `dbip-image` target (through the legacy `render` build-target alias)
     for `linux/amd64` and `linux/arm64` on native runners, runs the smoke test
     with the baked databases and a Trivy scan on each, refuses to overwrite an
      existing `:vX.Y.Z`, and pushes `:vX.Y.Z` with provenance, an SBOM, and a
      signed GitHub attestation. It updates `:latest` and `:YYYYMM` only if
      this is still the latest release on `main` when it acquires the shared
      publishing slot. The alias lets
     scheduled/manual runs rebuild the previous signed release, whose workflow
     still names the old target; it is not Render deployment support.
   - The same run builds static `x86_64`/`aarch64` musl binaries, attests
     them, and creates the GitHub release with the changelog notes,
     the binaries, and `SHA256SUMS`. The image is pushed only after both
     binaries built.
   - If a release run fails after the image was pushed (the `release` job,
     for example), use **Re-run failed jobs**, never **Re-run all jobs**: a
      full re-run refuses to publish the version again, since `:vX.Y.Z`
      already exists. The `attest` job takes the published digest directly
      from `publish` and can be re-run without touching any tag.

   Scheduled runs and manual runs (`workflow_dispatch`, from `main` only)
   rebuild the latest signed release on `main` (not `main`'s HEAD) with fresh
    databases. They test and audit that release's source and update only
    `:latest` and `:YYYYMM`, provided the build is still current at publication.
    Forks build their own
   `main` instead, because their tags are not signed with this key. Such a
   rebuild keeps the release's base image and dependencies, so when the
   monthly Trivy scan starts failing on a fixed base-image or dependency
   issue, cut a patch release with Dependabot's bumps. Its GitHub attestation
   names the workflow run on `main`; the image's
   `org.opencontainers.image.revision` label names the release commit built.

4. **Verify the release** (anyone can do this)

   ```sh
   printf 'proxpulse-release namespaces="git" %s\n' \
     "$(cut -d' ' -f1,2 docs/proxpulse-release.pub)" > /tmp/allowed_signers
   git -c gpg.ssh.allowedSignersFile=/tmp/allowed_signers tag -v vX.Y.Z
   gh attestation verify oci://ghcr.io/nechel12/proxpulse-judge:vX.Y.Z --owner nechel12
   gh release download vX.Y.Z -R nechel12/proxpulse-judge
   sha256sum -c SHA256SUMS
   gh attestation verify proxpulse-judge-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz --owner nechel12
   ```

5. **Deploy**
   - VPS: pull the release, run `bash scripts/download-dbip.sh` (or provide
     MaxMind files), then `docker compose up -d --build`.
   - Make sure `.env` matches the actual topology: Caddy/VPS uses `TRUST_CF=0`;
     Cloudflare Tunnel uses `TRUST_CF=1`. `TRUST_PROXY=1` always requires the
     real socket peer in `TRUSTED_PROXIES`; use the
     [topology matrix](docs/deploy.md#trust-settings-by-topology) and
     [migration guide](docs/migration-trusted-proxies.md). Never assume a
     Docker/cloud CIDR, and do not enable trust for a direct public socket.
   - Caddy needs the `trusted_proxies` configuration from
     `Caddyfile.example`; a Cloudflare-in-front-of-Caddy setup needs CF ranges
     instead of `0.0.0.0/0` plus origin firewalling (or Authenticated Origin
     Pulls) on ports 80/443 so clients cannot bypass Cloudflare and spoof
     `CF-Connecting-IP`. This public-edge setting does not replace the judge's
     backend allowlist. nginx: use `nginx.conf.example`; if it adds
     `X-Real-IP`/`Via`, list them in `EDGE_HEADERS`.
   - Public instances: `/metrics` stays disabled (`404`) unless `METRICS_TOKEN`
     is set. Set a token only when metrics are scraped, and send it over HTTPS.
     `SIGNING_KEY` is optional: ProxPulse picks up a new key by itself from 0.6.1
     on. In older versions a restart marks checks in progress as modified.
   - Render is not supported; migrate existing deployments to Caddy/nginx or
     Cloudflare Tunnel instead of reusing its former trust flags.
   - Run `scripts/smoke.sh https://your-instance.example` against the live
     service.

6. **Rollback**
   - Re-deploy the previous `:vX.Y.Z` tag, or an image digest
     (`ghcr.io/nechel12/proxpulse-judge@sha256:…`). `:YYYYMM` is overwritten by
     every publish within its month, so it does not pin one build.

## MaxMind downloads

`scripts/download-geolite2.sh` needs a real `MAXMIND_LICENSE_KEY`. There is no
key in this repository; test that path with your own key if you use MaxMind
data.
