#!/usr/bin/env bash
set -euo pipefail

# Fixed idempotent duplicate-write demo:
# Upstream persists Idempotency-Key with UNIQUE + ON CONFLICT DO NOTHING so
# retries after a dropped response return the original refund row without
# double-writing Postgres. Expected exit code: 0.

: "${DATABASE_URL:?set DATABASE_URL to your local Postgres connection string}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEMO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${DEMO_ROOT}/../.." && pwd)"
PORT="${DEMO_PORT:-18092}"

TMP_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

psql "${DATABASE_URL}" -v ON_ERROR_STOP=1 -f "${DEMO_ROOT}/seed.sql"

SERVER_BIN="${TMP_DIR}/refundserver"
SAGACTL_BIN="${SAGACTL_BIN:-${TMP_DIR}/sagactl}"
(cd "${REPO_ROOT}" && go build -o "${SERVER_BIN}" ./examples/postgres-support-agent-demos/refundserver)
if [[ ! -x "${SAGACTL_BIN}" ]]; then
  (cd "${REPO_ROOT}" && go build -o "${SAGACTL_BIN}" ./cmd/sagactl)
fi

"${SERVER_BIN}" -addr "127.0.0.1:${PORT}" -mode=fixed >"${TMP_DIR}/refundserver.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${PORT}/healthz" >/dev/null; then
    break
  fi
  sleep 0.2
done

"${SAGACTL_BIN}" verify \
  --manifest "${SCRIPT_DIR}/refund_api.yaml" \
  --target-url "http://127.0.0.1:${PORT}" \
  --input "${SCRIPT_DIR}/input.json"

