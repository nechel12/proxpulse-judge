#!/usr/bin/env bash
# Start an image, wait for /healthz, then run smoke.sh and load.sh against it.
# Usage: scripts/container-smoke.sh <image> [extra docker run args...]
# SMOKE_EXPECT_GEO=1 is passed through to smoke.sh. For its forwarded-IP
# lookup, the exact Docker peer is discovered with trust disabled first.
set -euo pipefail

IMAGE="${1:?usage: $0 <image> [extra docker run args...]}"
shift
NAME="judge-smoke-$$"
PORT="${SMOKE_PORT:-8000}"
BASE="http://127.0.0.1:$PORT"
DIR="$(dirname "$0")"

wait_ready() {
  for _ in $(seq 1 30); do
    if curl -fsS "$BASE/healthz" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  curl -fsS "$BASE/healthz" >/dev/null
}

# No --rm: a container that dies must still be there for `docker logs`.
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8000" "$@" \
  -e TRUST_PROXY=0 -e TRUST_CF=0 "$IMAGE" >/dev/null
trap 'docker logs "$NAME" || true; docker rm -f "$NAME" >/dev/null || true' EXIT
wait_ready

if [ "${SMOKE_EXPECT_GEO:-0}" = "1" ]; then
  PEER="$(curl -fsS "$BASE/ip" | sed -n 's/.*"ip":"\([^"]*\)".*/\1/p')"
  [ -n "$PEER" ] || { echo "could not determine the Docker peer" >&2; exit 1; }
  docker rm -f "$NAME" >/dev/null
  docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8000" "$@" \
    -e TRUST_PROXY=1 -e TRUST_CF=0 -e TRUSTED_PROXIES="$PEER" "$IMAGE" >/dev/null
  wait_ready
fi

# Keep Git Bash on Windows from rewriting the container's absolute path.
MSYS_NO_PATHCONV=1 docker exec "$NAME" /app/proxpulse-judge --healthcheck || { echo "--healthcheck failed" >&2; exit 1; }

bash "$DIR/smoke.sh" "$BASE"
bash "$DIR/load.sh" "$BASE" 300 32
