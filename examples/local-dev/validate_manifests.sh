#!/usr/bin/env bash
# Validate OCS v0.1 YAML manifests locally using `sagactl validate`.
#
# Usage:
#   validate_manifests.sh [--strict] [--json] [--] [path...]
#
# Environment:
#   SAGACTL_BIN  Path or name of the sagactl binary (default: sagactl).
#
# Exit codes:
#   0    All discovered manifests passed validation.
#   1    Validation failed (schema/lint error, --strict drift/unverified, or no manifests found).
#   2    Invalid usage or missing target path.
#   127  sagactl binary not found or not executable.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: validate_manifests.sh [--strict] [--json] [--] [path...]

Runs `sagactl validate` against one or more manifest files or directories.
When no path is provided, defaults to ./compensators.

Options:
  --strict   Fail if any non-read-only manifest is unverified or modified after stamping.
  --json     Emit machine-readable JSON validation report to stdout.
  -h, --help Show this help message and exit.

Environment:
  SAGACTL_BIN  Override the sagactl binary path (default: sagactl).
EOF
}

flags=()
targets=()
json_mode=0
parse_opts=1

while [ "$#" -gt 0 ]; do
  if [ "$parse_opts" -eq 1 ]; then
    case "$1" in
      --strict)
        flags+=("--strict")
        shift
        continue
        ;;
      --json)
        flags+=("--json")
        json_mode=1
        shift
        continue
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      --)
        parse_opts=0
        shift
        continue
        ;;
      -*)
        echo "ERROR: unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  fi
  targets+=("$1")
  shift
done

if [ "${#targets[@]}" -eq 0 ]; then
  targets=("compensators")
fi

SAGACTL_BIN="${SAGACTL_BIN:-sagactl}"
case "$SAGACTL_BIN" in
  */*)
    if [ ! -x "$SAGACTL_BIN" ]; then
      echo "ERROR: SAGACTL_BIN is not executable: $SAGACTL_BIN" >&2
      exit 127
    fi
    ;;
  *)
    if ! command -v "$SAGACTL_BIN" >/dev/null 2>&1; then
      echo "ERROR: sagactl not found in PATH (set SAGACTL_BIN or install with: go install github.com/ArulSrivastva/Sagad/cmd/sagactl@latest)" >&2
      exit 127
    fi
    ;;
esac

for target in "${targets[@]}"; do
  if [ ! -e "$target" ]; then
    echo "ERROR: manifest path does not exist: $target" >&2
    exit 2
  fi
done

rc=0
"$SAGACTL_BIN" validate "${flags[@]}" "${targets[@]}" || rc=$?

if [ "$json_mode" -eq 0 ]; then
  if [ "$rc" -eq 0 ]; then
    echo "Manifest validation passed." >&2
  else
    echo "Manifest validation failed (exit $rc)." >&2
  fi
fi

exit "$rc"
