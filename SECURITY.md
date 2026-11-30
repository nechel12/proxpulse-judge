# Security Policy

## Supported versions

Security fixes are provided for the latest `main` (0.6.x) on a best-effort
basis. Older commits and deployments are not supported.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**
   (`https://github.com/nechel12/proxpulse-judge/security/advisories/new`).
3. Include the affected commit/version, deployment type (Caddy, Cloudflare,
   direct, or another described topology), a reproduction, and the impact.

Do not open a public issue or include real proxy credentials, API keys, or
personal data. If private reporting is unavailable, open a minimal public issue
asking the maintainer for a private channel without disclosing details.

## What to expect

- Acknowledgement within 7 days, best effort.
- Triage and a fix/mitigation plan; timelines depend on severity.
- No bug bounty.
- Credit in the advisory if desired.

## Scope

In scope:

- HTTP and header parsing, anonymity verdicts, answer signing and key handling,
  rate limiting, IP/geo handling.
- The Dockerfile, entrypoint, database download scripts, and CI workflows.
- The public source code and published container images.

Out of scope:

- Accuracy or licensing of third-party databases (DB-IP, MaxMind).
- Availability, rate limits, or data of the shared public instances.
- Proxy behavior and verdicts: the judge is advisory, and a proxy can withhold
  or forge headers.
- Deployments that disable the rate limit or set
  `TRUSTED_PROXIES`/`TRUST_PROXY`/`TRUST_CF` incorrectly. See the deployment
  notes. Direct exposure is safe only with forwarded-header trust disabled.
- Social engineering, physical access, and third-party services.

## Security model

The judge does not authenticate checker endpoints. Its secrets are the key that
signs `/judge` answers and `METRICS_TOKEN`, when set. `/metrics` is disabled
(`404`) without that token; setting it enables the endpoint and requires Bearer
authentication. The service is designed to run behind a
TLS-terminating reverse proxy with its HTTP port bound to loopback or an
isolated backend network. `TRUST_PROXY=1` requires an exact `TRUSTED_PROXIES`
allowlist; forwarded identity is used only from a matching immediate socket
peer, with first-untrusted-from-right XFF resolution. `CF-Connecting-IP`
additionally requires `TRUST_CF=1` and a deployment that prevents bypassing
Cloudflare. A misconfigured allowlist or trusted header lets clients spoof the
reported IP/geo and the rate-limit key. Repeated `X-Forwarded-For` or
`CF-Connecting-IP` headers are merged with `, ` before parsing. If the merged
value is not a valid address, the verdict falls back to the socket peer; the
signed echo still shows what arrived. This affects only that request and cannot
hide a leak from the checker. Verdicts are heuristics, not a security
boundary. A signature
proves an answer came from the judge only as far as the client can trust the
key it fetched; see "Signed answers" in the README.

## Safe harbor

Good-faith research on your own instance is welcome. Do not test against the
shared public instances in a way that affects other users, and do not access
data or systems you do not own. Follow applicable law.
