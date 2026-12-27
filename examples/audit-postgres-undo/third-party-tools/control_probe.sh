#!/usr/bin/env sh
set -eu
PG_AUDIT_SCHEMA="${PG_CONTROL_SCHEMA:-sagad_control}" exec sh "$(dirname "$0")/probe.sh"
