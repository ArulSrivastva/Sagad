#!/usr/bin/env sh
set -eu
if [ -z "${SAGAD_TEST_POSTGRES_DSN:-}" ]; then
  echo "ERROR: SAGAD_TEST_POSTGRES_DSN environment variable is required" >&2
  exit 1
fi
SCHEMA="${PG_AUDIT_SCHEMA:-public}"
psql "$SAGAD_TEST_POSTGRES_DSN" -Atc "
SELECT json_build_object(
  'tables', COALESCE((
    SELECT json_agg(table_name ORDER BY table_name)
    FROM information_schema.tables
    WHERE table_schema = '${SCHEMA}' AND table_type = 'BASE TABLE'
  ), '[]'::json),
  'indexes', COALESCE((
    SELECT json_agg(indexname ORDER BY indexname)
    FROM pg_indexes
    WHERE schemaname = '${SCHEMA}'
  ), '[]'::json)
);
"
