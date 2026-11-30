# Migrating to `TRUSTED_PROXIES`

**English** | [Русский](migration-trusted-proxies.ru.md)

Forwarded client-IP headers now require an explicit allowlist of the reverse
proxies that can connect to the judge. This closes IP, geo, anonymity and
rate-limit spoofing through a socket that is not a trusted edge.

## What changes on upgrade

- The default remains safe: `TRUST_PROXY=0`, `TRUST_CF=0`, and an empty
  `TRUSTED_PROXIES`. Client identity comes from the TCP socket.
- `TRUST_PROXY=1` without at least one valid `TRUSTED_PROXIES` entry is a
  startup error, including an empty or comma-only value. This is deliberate:
  the old configuration is not silently started with a different trust model.
- Entries are comma-separated IPv4/IPv6 addresses or CIDRs. A bare address is
  exactly one host (`/32` or `/128`). `0.0.0.0/0`, `::/0`, hostnames and invalid
  prefixes are rejected. Keep `TRUST_CF=0` unless the topology guarantees that
  every request passed through Cloudflare.
- A valid list with `TRUST_PROXY=0` is ignored with a warning. An invalid list
  is still an error, so a typo cannot go unnoticed.
- The immediate socket peer must match the allowlist before XFF,
  `CF-Connecting-IP`, `EDGE_HEADERS` or forwarded-IP rate limiting are used.
  From right to left, only additional XFF hops matching the allowlist are
  skipped; the first untrusted address is the client. An invalid entry stops
  the walk and fails closed to the socket address.

**Upgrade note:** an existing installation with `TRUST_PROXY=1` must be given
its real proxy addresses before restart. Do not copy this setting to a direct,
publicly exposed judge.

## 1. Discover the actual immediate peer

Temporarily disable forwarded-header trust while keeping the existing reverse
proxy, firewall and backend binding in place:

```dotenv
TRUST_PROXY=0
TRUST_CF=0
TRUSTED_PROXIES=
```

Restart and request `/ip` **through the normal reverse-proxy path**, not by
bypassing it:

```sh
curl -fsS https://check.yourdomain.com/ip
# {"ip":"<address of the proxy that connected to the judge>"}
```

With trust disabled this answer is the socket peer. Repeat for every edge or
replica and for IPv6 where applicable. Do not take this address from an
incoming XFF or CF header. Restore trust only after the allowlist is configured;
leaving `TRUST_PROXY=0` permanently is safe but usually reports the edge rather
than the checked proxy's exit.

For a host-installed Caddy, nginx or cloudflared connecting to a host binary on
loopback, use:

```dotenv
TRUST_PROXY=1
TRUSTED_PROXIES=127.0.0.1/32,::1/128
TRUST_CF=0
```

Set `TRUST_CF=1` only for Cloudflare Tunnel or a Cloudflare-fronted origin
whose direct access is blocked by a firewall or Authenticated Origin Pulls.

## 2. Docker: inspect, do not guess

A host reverse proxy connecting to a published container port, or a reverse
proxy container on the judge's network, usually appears as a Docker gateway or
container address, not `127.0.0.1`. Inspect the network actually used:

```sh
docker network inspect proxpulse-net --format '{{json .IPAM.Config}}'
docker network inspect proxpulse-net --format '{{range .Containers}}{{.Name}} {{.IPv4Address}} {{.IPv6Address}}{{"\n"}}{{end}}'
```

Use the observed gateway as a `/32` (or IPv6 `/128`), or the **actual**, narrow
network subnet shown by the inspection when addresses are reassigned on
recreation. Do not assume `172.17.0.1`, `172.16.0.0/12`, or any other range.
Check the peer again through `/ip` with trust temporarily disabled if the
inspection does not make the path unambiguous. Restrict backend access with the
host firewall/network policy as well: an allowlist is not a substitute for
network isolation.

For a separate Docker network, substitute its real name for `proxpulse-net`.
If more than one controlled reverse proxy appears in the chain, list every
real hop, for example:

```dotenv
TRUSTED_PROXIES=<immediate-edge-ip>/32,<inner-trusted-proxy-ip>/32,<trusted-ipv6-proxy>/128
```

Use a documented, administrator-controlled CIDR instead of individual addresses
only when all of it can connect as a trusted proxy. An attacker-controlled or
untrusted hop stops right-to-left resolution; do not add it to make an incorrect
chain work.

## 3. Verify after restart

1. Confirm startup succeeds and `/healthz` responds. A missing, empty or
   malformed allowlist must fail startup rather than weaken trust.
2. Request `/ip` normally and with spoofed headers through the public edge:

   ```sh
   curl -fsS https://check.yourdomain.com/ip
   curl -fsS https://check.yourdomain.com/ip \
     -H 'X-Forwarded-For: 198.51.100.20' \
     -H 'CF-Connecting-IP: 198.51.100.21'
   ```

   Both answers must identify the real connecting client, not either reserved
   test address. For a direct instance with trust disabled, the answer must be
   the unchanged socket address.
3. Compare `/judge` and `/headers` through a known test proxy. Infrastructure
   hops should be removed, while proxy-supplied forwarding evidence must stay.
4. Confirm `/key` is fetched directly over HTTPS, and that `/judge` still
   responds over plain HTTP if anonymity is required.

See [deployment topologies](deploy.md#trust-settings-by-topology) and the
[Caddy](../Caddyfile.example) / [nginx](../nginx.conf.example) examples.

## Migrating away from Render

Render is no longer a supported production deployment or one-click Blueprint.
Its request paths do not provide the single, explicit trusted-source guarantee
required for `CF-Connecting-IP`; HTTPS redirection also prevents an HTTP
anonymity verdict. There is no supported CF-only mode and no generic cloud
CIDR to paste into `TRUSTED_PROXIES`.

1. Deploy [Caddy/nginx](deploy.md#variant-a--caddy-reverse-proxy) or
   [Cloudflare Tunnel](deploy.md#variant-b--cloudflare-tunnel-no-caddy-no-open-ports)
   and configure the allowlist as above. The DB-IP image needs no persistent
   disk; the other image accepts a read-only `./geo` volume.
2. Preserve the existing `SIGNING_KEY` by transferring it through a secret
   manager if key continuity is needed. If metrics are needed, set a
   `METRICS_TOKEN`; without it `/metrics` stays disabled. Never put either
   secret in a URL, issue or shell history.
3. Check `/readyz`, `/ip`, signed `/judge`, plain-HTTP `/judge` and HTTPS `/key`.
   Update the judge URL in ProxPulse or another checker.
4. Retire the old deployment only after the new one passes these checks.
