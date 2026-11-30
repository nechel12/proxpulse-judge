# Deployment

**English** | [Русский](deploy.ru.md)

How to run the judge where a checker can reach it. Existing installations
upgrading from a flag-only trust configuration should first read
[Migrating to `TRUSTED_PROXIES`](migration-trusted-proxies.md).

## Prebuilt image and binaries

CI publishes a multi-arch (`linux/amd64`, `linux/arm64`) image with embedded
DB-IP Lite databases to GHCR:

```sh
docker pull ghcr.io/nechel12/proxpulse-judge:latest
```

`:latest` is always the latest signed release, never unreleased code from
`main`. Monthly scheduled builds rebuild that release with fresh databases and
update `:latest` and `:YYYYMM`; signed `vX.Y.Z` release tags additionally
publish `:vX.Y.Z`, which is never overwritten. Every image passes a smoke test
with the baked databases and a Trivy scan before it is pushed, and carries a
signed build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/nechel12/proxpulse-judge:latest --owner nechel12
```

The images contain no MaxMind data. On a VPS,
[`docker-compose.ghcr.yml`](../docker-compose.ghcr.yml) runs the image with the
same limits as `docker-compose.yml`, but without the `./geo` volume, which
would hide the baked databases:

```sh
cp .env.example .env
docker compose -f docker-compose.ghcr.yml up -d
# update to a new release or the monthly databases:
docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d
```

`JUDGE_IMAGE` follows the latest signed release by default. Set it to a digest
from `docker buildx imagetools inspect` (or the release attestation) when a
deployment must stay on one exact image:

```sh
JUDGE_IMAGE=ghcr.io/nechel12/proxpulse-judge@sha256:<digest> \
  docker compose -f docker-compose.ghcr.yml up -d
```

With your own MaxMind or DB-IP files, the default `Dockerfile` target is built
and `./geo` is mounted (`docker-compose.yml`). The other documented target,
`dbip-image`, contains DB-IP Lite without requiring a writable disk.

Each [GitHub release](https://github.com/nechel12/proxpulse-judge/releases)
also ships static Linux binaries (`x86_64`, `aarch64`) with `SHA256SUMS` and
attestations. An archive holds the binary, `.env.example` and
`download-dbip.sh`. The binary reads no `.env` file: its settings come from
the environment, for example from a systemd unit:

```sh
GEO_DIR=/opt/proxpulse-judge/geo JUDGE_BIN=./proxpulse-judge bash download-dbip.sh
```

```ini
# /etc/systemd/system/proxpulse-judge.service
[Service]
ExecStart=/opt/proxpulse-judge/proxpulse-judge
Environment=GEO_DIR=/opt/proxpulse-judge/geo
Environment=BIND_ADDR=127.0.0.1
Environment=TRUST_PROXY=1
Environment=TRUSTED_PROXIES=127.0.0.1/32,::1/128
Environment=TRUST_CF=0
DynamicUser=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The trust values above apply only when Caddy/nginx runs on the same host and
connects to this host binary over loopback. A Docker data path is different;
inspect its actual peer as described below.

## Trust settings by topology

The image and `.env.example` default to `TRUST_PROXY=0`, `TRUST_CF=0`, and an
empty `TRUSTED_PROXIES`: client identity is the socket address. Enabling
`TRUST_PROXY=1` requires a nonempty, valid allowlist or startup fails.

| Incoming path | `TRUST_PROXY` | `TRUSTED_PROXIES` | `TRUST_CF` |
|---|---|---|---|
| Direct internet connection | `0` | empty | `0` |
| Host Caddy/nginx → host judge | `1` | `127.0.0.1/32,::1/128` | `0` |
| Host Caddy/nginx → published Docker port | `1` | actual peer/gateway from inspection | `0` |
| Proxy/cloudflared container → judge container | `1` | actual network peer or narrow subnet | `0`; tunnel only: `1` |
| Host cloudflared → host judge | `1` | `127.0.0.1/32,::1/128` | `1` |
| Cloudflare → host Caddy/nginx → host judge | `1` | `127.0.0.1/32,::1/128` | `1` only with origin access restricted to Cloudflare |

Entries are comma-separated IPv4/IPv6 addresses or CIDRs; a bare address means
one host. `0.0.0.0/0` and `::/0` are forbidden: do not trust every possible
socket. The setting names the **immediate TCP peer**, not an address copied
from an incoming XFF header and not an invented cloud-provider range.

For Docker, inspect rather than guess:

```sh
docker network inspect proxpulse-net --format '{{json .IPAM.Config}}'
docker network inspect proxpulse-net --format '{{range .Containers}}{{.Name}} {{.IPv4Address}} {{.IPv6Address}}{{"\n"}}{{end}}'
```

Use the observed gateway/container address with `/32` or `/128`, or the actual
narrow subnet shown if recreation changes addresses. Never assume a private
`/12` range. See the [migration guide](migration-trusted-proxies.md) for a safe
way to observe the peer with trust temporarily disabled.

Forwarded identity is accepted only when that socket peer matches the list.
The resolver walks XFF from right to left, skips only additional allowlisted
hops and selects the first untrusted address. An invalid entry stops the walk
and falls back to the socket. With several controlled reverse proxies, list
each real further hop as well; adding untrusted addresses would create a
spoofing path. Only the resolved client and trusted infrastructure tail are
removed from the echoed chain, so earlier proxy evidence remains visible.

`CF-Connecting-IP` has priority only with `TRUST_CF=1` **and** a matching
socket peer. `TRUST_CF=1` also requires an ingress guarantee: Cloudflare Tunnel,
or firewalling/Authenticated Origin Pulls that prevents direct origin access.
A Caddy directive alone does not authenticate a CF header. `EDGE_HEADERS` and
the rate-limit client key follow the same per-socket trust decision.

## Variant A — Caddy (reverse proxy)

A **dedicated domain** is required (no HTTPS certificate is issued without
one). The subdomain can be anything, e.g. `check.yourdomain.com`: an
**A-record** for the subdomain is created in the registrar's DNS panel,
pointing at the server IP, and ports **80 and 443** must face the internet.
Example in `Caddyfile.example`:

```caddy
(judge) {
    reverse_proxy 127.0.0.1:8000 {
        trusted_proxies 0.0.0.0/0 ::/0
    }
}

check.yourdomain.com {
    import judge
}

http://check.yourdomain.com {
    @plain path /judge /content /headers /ip
    handle @plain {
        import judge
    }
    handle {
        redir https://{host}{uri} 308
    }
}
```

Caddy issues a Let's Encrypt certificate automatically. The `http://` block
keeps `/judge`, `/content`, `/headers`, and `/ip` on plain HTTP and redirects
everything else, `/key` included, to HTTPS: anonymity is only visible over
plain HTTP (see [Signed answers](signing.md#signed-answers)). Verification:

```sh
curl https://check.yourdomain.com/healthz
curl -s http://check.yourdomain.com/judge | head -c 200; echo   # JSON, not a redirect
```

`Caddyfile.example` enables Caddy's `trusted_proxies`: since Caddy 2.5 the
incoming `X-Forwarded-For` from the checked proxy is dropped by default, so the
judge would not see a real-IP leak passed via XFF. The `0.0.0.0/0 ::/0` there
only preserves the **public incoming chain at Caddy**. Caddy appends the actual
connecting peer, after which the judge independently applies its own exact
`TRUSTED_PROXIES` to the backend socket and first-untrusted-from-right
resolution. These are separate settings; `/0` remains forbidden in the judge's
allowlist. Keep the backend bound to loopback or an isolated Docker network.

For this variant use `TRUST_CF=0`: there is no Cloudflare, and CF headers are
forgeable. The judge never takes client identity from `CF-Connecting-IP` or
`True-Client-IP` then; it still searches them for the checker's real IP, so the
examples pass them through.

If Cloudflare sits **in front of** Caddy, set Caddy's `trusted_proxies` to
Cloudflare's published ranges, restrict ports 80/443 to Cloudflare IPs or use
Authenticated Origin Pulls, and set `TRUST_CF=1`. The judge's allowlist still
contains Caddy's observed backend address (loopback for the host-binary
example), not a guessed Cloudflare range. Verify both IPv4 and IPv6 paths.

### nginx instead of Caddy

[`nginx.conf.example`](../nginx.conf.example) is the equivalent configuration,
with the same plain-HTTP `location` for `/judge`, `/content`, `/headers`, and
`/ip` on port 80. The important parts:

```nginx
location ~ ^/(judge|content|headers|ip)$ { ... }   # port 80, no redirect
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

nginx appends the connecting address to the incoming XFF. With the exact
backend peer allowlisted, the judge resolves the first untrusted entry from the
right. `X-Real-IP`, `Via`, and `Forwarded` are **not** added there: the judge
treats them as proxy telltales, and every check would come out `anonymous`.
If a configuration requires them, list them in `EDGE_HEADERS` (e.g.
`EDGE_HEADERS=x-real-ip`) so they are not attributed to the checked proxy.

The nginx example logs the path without the query string. Apply the same rule
if you enable custom access logs on Caddy, a CDN or another edge: the
`/judge` query contains the checker's direct IP. In Docker, `--healthcheck`
uses the local monitoring port (`8001` by default), independently of the
public listener's connection limit. Do not publish that port.

## Variant B — Cloudflare Tunnel (no Caddy, no open ports)

```sh
cloudflared tunnel --url http://127.0.0.1:8000
```

Or use **Zero Trust → Networks → Tunnels → Create a tunnel** on the Cloudflare
website. On **Public Hostname**, choose subdomain `check`, domain
`yourdomain.com`, and service `http://127.0.0.1:8000` when cloudflared and the
judge binary run on the host. For containers, use
`http://proxpulse-judge:8000` and the shared `proxpulse-net` created by Compose:

```sh
# cloudflared 2026.11.2, multi-arch digest; update it when upgrading.
docker run -d --name cf-tunnel --restart unless-stopped \
  --network proxpulse-net \
  cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6 \
  tunnel --no-autoupdate run --token <TOKEN>
```

An existing tunnel can be connected with
`docker network connect proxpulse-net cf-tunnel`. Confirm both containers with
`docker network inspect proxpulse-net`. `localhost` inside the connector
container is the connector itself, not the judge.

For host-to-host loopback use
`TRUSTED_PROXIES=127.0.0.1/32,::1/128`. For a container or a published Docker
port, use the actual inspected peer/subnet instead. Set `TRUST_PROXY=1` and
`TRUST_CF=1`; a valid CF header is accepted only from this allowlisted socket.
Known Cloudflare infrastructure headers are excluded from anonymity detection,
while unknown `cf-*` headers are still checked for `direct_ip` leaks.

```sh
MYIP=$(curl -s https://api.ipify.org)
curl -s "http://check.yourdomain.com/judge?direct_ip=$MYIP" | head -c 300; echo
# expect "anonymity":"elite"
```

For anonymity the hostname must answer plain HTTP: Cloudflare's **Always Use
HTTPS** (SSL/TLS → Edge Certificates) stays off for it, otherwise every HTTP
request is redirected and the checker gets no anonymity verdict.

## Render is not supported

Render is excluded from supported production scenarios and its Blueprint has
been removed. Its paths do not provide the required universal guarantee for
trusting `CF-Connecting-IP`; HTTP-to-HTTPS redirection also prevents anonymity
checks. Do not solve this with a broad allowlist or a CF-only setting. Existing
users should follow the [Render migration section](migration-trusted-proxies.md#migrating-away-from-render).

The generic DB-IP image can be used with another container platform only when
its actual trusted proxy topology, `$PORT` handling and `/healthz` check are
explicitly configured; no hosted platform is implicitly trusted.

## Do databases update themselves? No

`scripts/download-dbip.sh` (no keys) or `scripts/download-geolite2.sh`
(needs `MAXMIND_LICENSE_KEY` from a free account) are manual: after download,
files land in `./geo`, and a container **restart is required** (the geo cache
lives in memory, new files are not picked up without a restart). For
automation — monthly cron + restart:

```cron
0 4 3 * * cd /opt/proxpulse-judge && bash scripts/download-dbip.sh >/tmp/dbip.log 2>&1 && docker compose restart judge
```

`docker-compose` mounts `./geo` **read-only**, so the entrypoint cannot write
there: download databases on the host (`bash scripts/download-dbip.sh`) or use
the `dbip-image`/published DB-IP image. The entrypoint fallback only works when
`GEO_DIR` is writable (e.g. `docker run` without a read-only mount); otherwise
it logs a warning and starts without geo. Custom files (MaxMind or DB-IP) take
precedence — the fallback only fires when no valid `.mmdb` is present.

## Maintenance: logs

The service logs to stdout. Docker's `json-file` driver stores them with no
size limit by default, so `docker-compose.yml` sets limits (`max-size: 10m`,
`max-file: 3` — up to ~30 MB per container). With a compose setup no further
configuration is needed. The compose service also runs with a read-only root
filesystem, no capabilities, `no-new-privileges`, and a 512 MB memory limit.

Without Docker the binary logs to stdout too: under systemd, journald keeps
and rotates the log (`journalctl -u proxpulse-judge`).
