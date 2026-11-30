#!/usr/bin/env bash
# Smoke-test a running judge instance. Usage: scripts/smoke.sh [base-url]
# SMOKE_EXPECT_GEO=1 additionally requires loaded geo databases and a real
# lookup. The checked IP is sent in X-Forwarded-For, so a local deployment needs
# an exact TRUSTED_PROXIES entry; container-smoke.sh discovers it automatically.
# Behind a reverse proxy the caller's own public IP is used instead.
# With SMOKE_METRICS_TOKEN, test authorized metrics and reject a missing token;
# without it, require the disabled endpoint to answer 404 without counters.
set -euo pipefail

BASE="${1:-http://127.0.0.1:8000}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

get() {
  curl -fsS -o "$TMP/body" "$BASE$1" || fail "$1: request failed"
}

get /
grep -q '"service":"proxpulse-judge"' "$TMP/body" || fail "/: missing service"
if grep -Eq '"trust_(proxy|cf)"' "$TMP/body"; then
  fail "/: forwarded-header trust configuration disclosed"
fi

get /healthz
grep -q '"ok":true' "$TMP/body" || fail "/healthz: missing ok"

get /readyz
grep -q '"geo_ready"' "$TMP/body" || fail "/readyz: missing geo_ready"

get /ip
grep -q '"ip"' "$TMP/body" || fail "/ip: missing ip"

get /geo
grep -q '"attribution"' "$TMP/body" || fail "/geo: missing attribution"

get /judge
grep -q '"anonymity"' "$TMP/body" || fail "/judge: missing anonymity"
grep -q '"content_sha256"' "$TMP/body" || fail "/judge: missing content_sha256"

get /key
grep -q '"public_key"' "$TMP/body" || fail "/key: missing public_key"

curl -fsS -D "$TMP/headers" -o /dev/null "$BASE/judge?nonce=smoke-nonce"   || fail "/judge: request failed"
grep -qi '^x-judge-signature: ' "$TMP/headers" || fail "/judge: signature missing"
grep -qi '^x-judge-key-id: ' "$TMP/headers" || fail "/judge: key id missing"

if [ -n "${SMOKE_METRICS_TOKEN:-}" ]; then
  curl -fsS -H "Authorization: Bearer $SMOKE_METRICS_TOKEN" -o "$TMP/body" "$BASE/metrics" \
    || fail "/metrics: authorized request failed"
  grep -q 'proxpulse_requests_total' "$TMP/body" || fail "/metrics: missing counter"
  grep -q 'proxpulse_build_info' "$TMP/body" || fail "/metrics: missing build info"
  code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/metrics" || true)"
  [ "$code" = "401" ] || fail "/metrics without token: got $code"
else
  code="$(curl -s -o "$TMP/body" -w '%{http_code}' "$BASE/metrics" || true)"
  [ "$code" = "404" ] || fail "/metrics with no token configured: got $code"
  if grep -q 'proxpulse_requests_total' "$TMP/body"; then
    fail "/metrics: counters exposed without a configured token"
  fi
fi

code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/generate_204" || true)"
[ "$code" = "204" ] || fail "/generate_204: got $code"

code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/content" || true)"
[ "$code" = "200" ] || fail "/content: got $code"

curl -fsS -D "$TMP/headers" -o /dev/null "$BASE/ip" || fail "/ip: request failed"
grep -qi '^cache-control: no-store' "$TMP/headers" || fail "/ip: no-store missing"
grep -qi '^x-content-type-options: nosniff' "$TMP/headers" || fail "/ip: nosniff missing"

curl -fsS -D "$TMP/headers" -o /dev/null "$BASE/content" || fail "/content: request failed"
if grep -qi '^cache-control:' "$TMP/headers"; then
  fail "/content: unexpected cache-control"
fi

if [ "${SMOKE_EXPECT_GEO:-0}" = "1" ]; then
  get /readyz
  grep -q '"geo_ready":true' "$TMP/body" || fail "/readyz: geo databases not loaded"
  curl -fsS -H 'X-Forwarded-For: 1.1.1.1' -o "$TMP/body" "$BASE/geo" \
    || fail "/geo: request failed"
  grep -q '"country_code":"' "$TMP/body" || fail "/geo: no country_code from the databases"
  grep -q '"asn":[0-9]' "$TMP/body" || fail "/geo: no asn from the databases"
fi

echo "smoke: OK ($BASE)"
