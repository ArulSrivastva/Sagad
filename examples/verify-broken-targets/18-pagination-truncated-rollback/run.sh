#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
TARGET_BIN="${TMP_DIR}/verify-target"
SAGACTL_BIN="${TMP_DIR}/sagactl"
STATE_FILE="${TMP_DIR}/state.json"
MODE=broken
case "$#:${1:-}" in
  0:) ;;
  1:fixed) MODE=fixed ;;
  *) echo "usage: $0 [fixed]" >&2; exit 1 ;;
esac

case "${OSTYPE}" in
  msys*|cygwin*)
    TARGET_BIN+=.exe
    SAGACTL_BIN+=.exe
    # cmd /C expands these quoted native paths after receiving the command string.
    export MSYS2_ENV_CONV_EXCL='SAGAD_EXAMPLE_TARGET;SAGAD_EXAMPLE_STATE'
    native_target=$(cygpath -w "${TARGET_BIN}")
    native_state=$(cygpath -w "${STATE_FILE}")
    export SAGAD_EXAMPLE_TARGET="\"${native_target}\""
    export SAGAD_EXAMPLE_STATE="\"${native_state}\""
    base="%SAGAD_EXAMPLE_TARGET% -mode=${MODE} -state=%SAGAD_EXAMPLE_STATE%"
    ;;
  *)
    base="\"${TARGET_BIN}\" -mode=${MODE} -state=\"${STATE_FILE}\""
    ;;
esac
(
  cd "${ROOT_DIR}"
  go build -o "${TARGET_BIN}" ./examples/verify-broken-targets/18-pagination-truncated-rollback
  go build -o "${SAGACTL_BIN}" ./cmd/sagactl
)
"${SAGACTL_BIN}" verify \
  --probe "${base} -op=probe" \
  --act   "${base} -op=act" \
  --undo  "${base} -op=undo" \
  --torture
