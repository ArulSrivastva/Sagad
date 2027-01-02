#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TARGET_BIN="${TMP_DIR}/stale-etag-target"

cd "${ROOT_DIR}"

echo "Building stale ETag target..."
go build -o "${TARGET_BIN}" ./examples/verify-broken-targets/15-stale-etag-overwrite

echo
echo "Testing BROKEN behaviour..."

set +e
"${TARGET_BIN}" broken
BROKEN_EXIT=$?
set -e

if [ "${BROKEN_EXIT}" -ne 2 ]; then
    echo "FAIL: Expected exit code 2, got ${BROKEN_EXIT}"
    exit 1
fi

echo "PASS: Broken mode returned exit code 2."

echo
echo "Testing FIXED behaviour..."

"${TARGET_BIN}" fixed

echo
echo "PASS: Fixed mode returned exit code 0."
