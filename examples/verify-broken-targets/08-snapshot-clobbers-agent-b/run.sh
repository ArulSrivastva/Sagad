#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
TARGET_BIN="${TMP_DIR}/verify-target"
SAGACTL_BIN="${TMP_DIR}/sagactl"
STATE_FILE="${TMP_DIR}/state.json"
(cd "${ROOT_DIR}" && go build -o "${TARGET_BIN}" ./examples/verify-broken-targets/target && go build -o "${SAGACTL_BIN}" ./cmd/sagactl)
"${SAGACTL_BIN}" verify \
  --probe "${TARGET_BIN} -mode=08-snapshot-clobbers-agent-b -state=${STATE_FILE} -op=probe" \
  --act   "${TARGET_BIN} -mode=08-snapshot-clobbers-agent-b -state=${STATE_FILE} -op=act" \
  --undo  "${TARGET_BIN} -mode=08-snapshot-clobbers-agent-b -state=${STATE_FILE} -op=undo" \
  --ignore-fields updated_at \
  --concurrent-act "${TARGET_BIN} -mode=08-snapshot-clobbers-agent-b -state=${STATE_FILE} -op=concurrent_act" --torture